/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstdint>
#include <optional>
#include <type_traits>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsIOTask.hpp"
#include "ctsIOPatternProtocolPolicy.hpp"

//
// Pattern policies for ctsIoPatternTcp (see ctsIoPattern_BehaviorContract.md sections 3 and 9.5)
// - own the payload direction, receive slots, the send backlog and ideal send backlog (ISB),
//   the PushPull segment cursor and the Duplex directional budgets
// - NextRequest() is non-mutating; NotifyIssued() is called only after the engine acquired the
//   task's resources, with the task actually built; Completed() is called only for a successful
//   completion of a task issued while the protocol was in MoreIo
// - the role is fixed at compile time by the Protocol tag (Q6)
//
namespace ctsTraffic
{
using ctsIoPatternPatternPush = struct ctsIoPatternPatternPush_t;
using ctsIoPatternPatternPull = struct ctsIoPatternPatternPull_t;
using ctsIoPatternPatternPushPull = struct ctsIoPatternPatternPushPull_t;
using ctsIoPatternPatternDuplex = struct ctsIoPatternPatternDuplex_t;

struct ctsIoPatternRequest
{
    ctsTaskAction m_action = ctsTaskAction::None;
    // 0 means no limit beyond the protocol's remaining bytes and the sampled buffer size
    uint32_t m_maxTransfer = 0;
};

template <typename PatternTag, typename ProtocolTag>
class ctsIoPatternPatternPolicy
{
    static_assert(
        std::is_same_v<PatternTag, ctsIoPatternPatternPush> || std::is_same_v<PatternTag, ctsIoPatternPatternPull> ||
        std::is_same_v<PatternTag, ctsIoPatternPatternPushPull> || std::is_same_v<PatternTag, ctsIoPatternPatternDuplex>,
        "ctsIoPatternPatternPolicy supports only the Push, Pull, PushPull and Duplex tags");
    static_assert(
        std::is_same_v<ProtocolTag, ctsIoPatternProtocolTcpClient> || std::is_same_v<ProtocolTag, ctsIoPatternProtocolTcpServer>,
        "ctsIoPatternPatternPolicy supports only the TCP client and server protocol tags");

    static constexpr bool c_listening = std::is_same_v<ProtocolTag, ctsIoPatternProtocolTcpServer>;
    static constexpr bool c_push = std::is_same_v<PatternTag, ctsIoPatternPatternPush>;
    static constexpr bool c_pull = std::is_same_v<PatternTag, ctsIoPatternPatternPull>;
    static constexpr bool c_pushPull = std::is_same_v<PatternTag, ctsIoPatternPatternPushPull>;
    static constexpr bool c_duplex = std::is_same_v<PatternTag, ctsIoPatternPatternDuplex>;

    // Push: the client sends and the server receives; Pull is the mirror (ctsIOPattern.cpp:796-903)
    static constexpr bool c_streamSends = (c_push && !c_listening) || (c_pull && c_listening);

public:
    // totalTransfer: the protocol's sampled transfer size; Duplex rounds an odd total up (TotalTransfer())
    explicit ctsIoPatternPatternPolicy(uint64_t totalTransfer) noexcept :
        m_totalTransfer{totalTransfer},
        m_idealSendBacklog{InitialIdealSendBacklog()},
        m_receiveSlotCount{InitialReceiveSlotCount()},
        m_freeReceiveSlots{m_receiveSlotCount}
    {
        if constexpr (c_pushPull)
        {
            m_pushSegmentSize = ctsConfig::g_configSettings->PushBytes;
            m_pullSegmentSize = ctsConfig::g_configSettings->PullBytes;
            // clients start sending, servers start receiving (ctsIOPattern.cpp:906-912)
            m_sending = !c_listening;
        }
        else if constexpr (c_duplex)
        {
            // the total must be even so send and receive are balanced (ctsIOPattern.cpp:1004-1009)
            if (m_totalTransfer % 2 != 0)
            {
                ++m_totalTransfer;
            }
            m_remainingSendBytes = m_totalTransfer / 2;
            m_remainingRecvBytes = m_remainingSendBytes;
        }
    }

    ctsIoPatternPatternPolicy(const ctsIoPatternPatternPolicy&) = delete;
    ctsIoPatternPatternPolicy& operator=(const ctsIoPatternPatternPolicy&) = delete;
    ctsIoPatternPatternPolicy(ctsIoPatternPatternPolicy&&) = delete;
    ctsIoPatternPatternPolicy& operator=(ctsIoPatternPatternPolicy&&) = delete;

    // the transfer total the protocol must use; Duplex rounds an odd total up by one
    [[nodiscard]] uint64_t TotalTransfer() const noexcept
    {
        return m_totalTransfer;
    }

    // the payload receive-slot count for the Buffer policy (contract section 9.3)
    [[nodiscard]] uint32_t ReceiveSlotCount() const noexcept
    {
        return m_receiveSlotCount;
    }

    [[nodiscard]] uint32_t GetIdealSendBacklog() const noexcept
    {
        return m_idealSendBacklog;
    }

    // stores the new value only: it never initiates IO (Q8); a larger ISB takes effect at the next InitiateIo
    void SetIdealSendBacklog(uint32_t newIsb) noexcept
    {
        m_idealSendBacklog = newIsb;
    }

    // non-mutating: returns the next payload request, or nullopt when no payload IO is wanted now
    [[nodiscard]] std::optional<ctsIoPatternRequest> NextRequest() const noexcept
    {
        if constexpr (c_push || c_pull)
        {
            if constexpr (c_streamSends)
            {
                if (m_idealSendBacklog > m_sendBytesInFlight)
                {
                    return ctsIoPatternRequest{ctsTaskAction::Send, 0};
                }
            }
            else
            {
                if (m_freeReceiveSlots > 0)
                {
                    return ctsIoPatternRequest{ctsTaskAction::Recv, 0};
                }
            }
            return std::nullopt;
        }
        else if constexpr (c_pushPull)
        {
            const uint32_t segmentSize = CurrentSegmentSize();
            CTS_FAIL_FAST_IF_MSG(
                m_intraSegmentTransfer >= segmentSize,
                "Invalid ctsIoPatternPatternPolicy PushPull state: intra_segment_transfer (%u), segment_size (%u)",
                m_intraSegmentTransfer, segmentSize);
            if (!m_ioNeeded)
            {
                return std::nullopt;
            }
            return ctsIoPatternRequest{m_sending ? ctsTaskAction::Send : ctsTaskAction::Recv, segmentSize - m_intraSegmentTransfer};
        }
        else
        {
            // receives are preferred (ctsIOPattern.cpp:1032-1060)
            if (m_remainingRecvBytes > 0 && m_freeReceiveSlots > 0)
            {
                return ctsIoPatternRequest{ctsTaskAction::Recv, CapAtMaxLong(m_remainingRecvBytes)};
            }
            if (m_remainingSendBytes > 0 && m_idealSendBacklog > m_sendBytesInFlight)
            {
                return ctsIoPatternRequest{ctsTaskAction::Send, CapAtMaxLong(m_remainingSendBytes)};
            }
            return std::nullopt;
        }
    }

    // called only for a payload task the engine built and acquired resources for
    void NotifyIssued(const ctsTask& task) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            ctsTaskAction::Send != task.m_ioAction && ctsTaskAction::Recv != task.m_ioAction,
            "ctsIoPatternPatternPolicy::NotifyIssued: invalid action (%u)", static_cast<uint32_t>(task.m_ioAction));

        if constexpr (c_pushPull)
        {
            m_ioNeeded = false;
        }
        else
        {
            if (ctsTaskAction::Recv == task.m_ioAction)
            {
                CTS_FAIL_FAST_IF_MSG(m_freeReceiveSlots == 0, "ctsIoPatternPatternPolicy::NotifyIssued: Recv issued with no free receive slot");
                --m_freeReceiveSlots;
            }
            else
            {
                m_sendBytesInFlight += task.m_bufferLength;
            }

            if constexpr (c_duplex)
            {
                // reserve the full requested length; Completed() restores what was not transferred
                uint64_t& remaining = ctsTaskAction::Recv == task.m_ioAction ? m_remainingRecvBytes : m_remainingSendBytes;
                CTS_FAIL_FAST_IF_MSG(
                    task.m_bufferLength > remaining,
                    "ctsIoPatternPatternPolicy::NotifyIssued: Duplex task length (%u) exceeds the remaining budget (%llu)",
                    task.m_bufferLength, remaining);
                remaining -= task.m_bufferLength;
            }
        }
    }

    // called only for a successful completion of a task issued while the protocol was in MoreIo
    void Completed(const ctsTask& task, uint32_t completedBytes) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            completedBytes > task.m_bufferLength,
            "ctsIoPatternPatternPolicy::Completed: completed bytes (%u) exceed the task length (%u)",
            completedBytes, task.m_bufferLength);

        if constexpr (c_pushPull)
        {
            m_ioNeeded = true;
            m_intraSegmentTransfer += completedBytes;

            const uint32_t segmentSize = CurrentSegmentSize();
            CTS_FAIL_FAST_IF_MSG(
                m_intraSegmentTransfer > segmentSize,
                "Invalid ctsIoPatternPatternPolicy PushPull state: intra_segment_transfer (%u), segment_size (%u)",
                m_intraSegmentTransfer, segmentSize);
            if (segmentSize == m_intraSegmentTransfer)
            {
                m_sending = !m_sending;
                m_intraSegmentTransfer = 0;
            }
        }
        else
        {
            if (ctsTaskAction::Recv == task.m_ioAction)
            {
                ++m_freeReceiveSlots;
            }
            else if (ctsTaskAction::Send == task.m_ioAction)
            {
                // the backlog is reduced by the issued length, not the completed bytes (Q4c):
                // legacy reduces it by completed bytes, so a partial send leaves residue (P4)
                CTS_FAIL_FAST_IF_MSG(
                    task.m_bufferLength > m_sendBytesInFlight,
                    "ctsIoPatternPatternPolicy::Completed: send length (%u) exceeds the send backlog (%u)",
                    task.m_bufferLength, m_sendBytesInFlight);
                m_sendBytesInFlight -= task.m_bufferLength;
            }

            if constexpr (c_duplex)
            {
                // restore what was reserved at issue but not transferred (ctsIOPattern.cpp:1068-1092)
                uint64_t& remaining = ctsTaskAction::Recv == task.m_ioAction ? m_remainingRecvBytes : m_remainingSendBytes;
                remaining += task.m_bufferLength - completedBytes;
            }
        }
    }

private:
    static uint32_t InitialIdealSendBacklog() noexcept
    {
        // ctsIOPatternState.hpp:78-80
        // widened before multiplying: a uint32 product could wrap to a tiny (or zero) backlog
        const uint64_t backlog = ctsConfig::g_configSettings->PrePostSends == 0 ?
                                     ctsConfig::GetMaxBufferSize() :
                                     static_cast<uint64_t>(ctsConfig::GetMaxBufferSize()) * ctsConfig::g_configSettings->PrePostSends;
        return CapAtMaxLong(backlog);
    }

    static uint32_t InitialReceiveSlotCount() noexcept
    {
        // ctsIOPattern.cpp:797, :850, :907, :1001
        if constexpr (c_push || c_pull)
        {
            return c_streamSends ? 0 : ctsConfig::g_configSettings->PrePostRecvs;
        }
        else if constexpr (c_pushPull)
        {
            return 1;
        }
        else
        {
            return ctsConfig::g_configSettings->PrePostRecvs;
        }
    }

    static uint32_t CapAtMaxLong(uint64_t value) noexcept
    {
        // ctsIOPattern.cpp:1037-1040, :1053-1055
        // PP12 decision: kept; no single IO exceeds MAXLONG bytes,
        // the signed range that Winsock and ReadFile/WriteFile lengths must respect
        return value > MAXLONG ? MAXLONG : static_cast<uint32_t>(value);
    }

    [[nodiscard]] uint32_t CurrentSegmentSize() const noexcept
    {
        // the server's roles are the opposite of the client's (ctsIOPattern.cpp:921-930)
        if constexpr (c_listening)
        {
            return m_sending ? m_pullSegmentSize : m_pushSegmentSize;
        }
        else
        {
            return m_sending ? m_pushSegmentSize : m_pullSegmentSize;
        }
    }

    uint64_t m_totalTransfer = 0;
    uint32_t m_idealSendBacklog = 0;
    uint32_t m_receiveSlotCount = 0;
    uint32_t m_freeReceiveSlots = 0;
    uint32_t m_sendBytesInFlight = 0;

    // PushPull
    uint32_t m_pushSegmentSize = 0;
    uint32_t m_pullSegmentSize = 0;
    uint32_t m_intraSegmentTransfer = 0;
    bool m_sending = false;
    bool m_ioNeeded = true;

    // Duplex
    uint64_t m_remainingSendBytes = 0;
    uint64_t m_remainingRecvBytes = 0;
};
} // namespace ctsTraffic
