/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <type_traits>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
#include <ctTimer.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsIOPatternInterface.h"
#include "ctsIOPatternBufferPolicy.hpp"
#include "ctsIOPatternPatternPolicy.hpp"
#include "ctsIOPatternProtocolPolicy.hpp"
#include "ctsIOPatternRateLimitPolicy.hpp"
#include "ctsIOPatternVerificationPolicy.hpp"
#include "ctsIOTask.hpp"
#include "ctsStatistics.hpp"
// wil headers always included last
#include <wil/network.h>

//
// The policy-composed TCP IO pattern (see ctsIoPattern_BehaviorContract.md section 9)
// - composes the Protocol, Pattern, Buffer, Verification and rate-limit (pacing) policies
// - every public method requires the caller to hold the parent socket's lock (section 9.11)
// - the product path for -PatternEngine:template (TCP); -PatternEngine:legacy keeps the legacy ctsIoPattern
// - "PPn decision" comments mark code that began as parity with legacy and was kept deliberately
//   (ctsIoPatternT_RefactorPlan.md, post-parity cleanup)
//
namespace ctsTraffic
{
template <
    typename Stats,
    typename ProtocolTag,
    typename PatternTag,
    typename BufferPolicy,
    typename Verification,
    typename RateLimitTag,
    // test seam: lets tests inject a protocol double to reach states the real protocol cannot
    // (PP15: test scaffolding; keep while tests use it)
    typename ProtocolPolicy = ctsIoPatternProtocolPolicy<ProtocolTag>>
class ctsIoPatternTcp final : public ctsIoPatternInterface // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
    static_assert(
        ctsIoPatternIsValidBufferVerification<BufferPolicy, Verification>,
        "a shared receive buffer cannot be verified (ctsIOPattern.cpp:226-228)");

    static constexpr bool c_listening = std::is_same_v<ProtocolTag, ctsIoPatternProtocolTcpServer>;

public:
    // may throw std::bad_alloc, and under RIO wil::ResultException (Buffer policy)
    explicit ctsIoPatternTcp(const ctsIoPatternSharedBuffers& shared, bool requireAck = true);
    ~ctsIoPatternTcp() noexcept override = default;

    ctsIoPatternTcp(const ctsIoPatternTcp&) = delete;
    ctsIoPatternTcp& operator=(const ctsIoPatternTcp&) = delete;
    ctsIoPatternTcp(ctsIoPatternTcp&&) = delete;
    ctsIoPatternTcp& operator=(ctsIoPatternTcp&&) = delete;

    // returns the next task; an empty task (ctsTaskAction::None) when no IO is wanted now
    [[nodiscard]] ctsTask InitiateIo() noexcept override;

    // task: the task returned by InitiateIo (or a copy); every task must be completed exactly once
    ctsIoStatus CompleteIo(const ctsTask& task, uint32_t completedBytes, uint32_t statusCode) noexcept override;

    [[nodiscard]] uint32_t GetLastPatternError() const noexcept override;

    // stores the new value only: it never initiates IO (Q8)
    void SetIdealSendBacklog(uint32_t newIsb) noexcept override;

    // 0 under heap buffers; constant for the object's life under RIO
    // PP3 decision: size_t is kept; it is a count used to size a std::vector in the RIO executor
    [[nodiscard]] size_t GetRioBufferIdCount() const noexcept override;

    // PP1/PP2: this engine neither locks nor uses timer callbacks; explicit no-op overrides satisfy the pure-virtual interface
    [[nodiscard]] DWORD RegisterCallback(ctsIoPatternCallback_t) noexcept override
    {
        return ERROR_SUCCESS;
    }
    void ClearCallback() noexcept override
    {
    }
    void SetParent(const std::shared_ptr<ctsSocket>&) noexcept override
    {
    }
    void StopUnderLock() noexcept override
    {
    }
    void DrainShutdown() noexcept override
    {
    }
    // a zero-byte completion is recorded as a failure when the success would be recorded (Q24), so this prints the status as it is
    void PrintStatistics(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr) noexcept override;

    void PrintTcpInfo(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr, SOCKET socket) noexcept override;

    // PP15: test visibility only
    [[nodiscard]] const Stats& Statistics() const noexcept;
    [[nodiscard]] const ProtocolPolicy& Protocol() const noexcept;

private:
    // the order of these members is load-bearing (contract section 9.2):
    // - the Protocol samples GetTransferSize() before the pacing policy samples GetTcpBytesPerSecond() (U4)
    //   (PP4 decision: kept; the order is unobservable in the product but keeps the lockstep differential deterministic)
    // - the Pattern needs the Protocol's total; the Buffer needs the Pattern's receive-slot count
    //   and borrows the connection ID from the statistics
    Stats m_stats;
    ProtocolPolicy m_protocol;
    ctsIoPatternPatternPolicy<PatternTag, ProtocolTag> m_pattern;
    BufferPolicy m_buffer;
    // the verification policy is an empty type when no verification is requested: it takes no space then
    [[msvc::no_unique_address]] Verification m_verification;
    ctsIOPatternRateLimitPolicy<RateLimitTag> m_pacing;
    // D1: true from returning a delayed Send until CompleteIo for it (legacy ctsIoPattern::m_delayedSendPending)
    // declared last (not in the load-bearing order above) so the 1-byte member does not pad ahead of an 8-byte-aligned member
    bool m_delayedSendPending = false;

    // receive slots to allocate for 'postingSlots' concurrent receives: a verifier that holds receives (queued
    // -Verify:data) keeps a receive that completes ahead of an earlier one in its slot until it is verified, so the
    // shared pool is twice the posting concurrency (receive memory = max buffer size * PrePostRecvs * 2);
    // otherwise (no verification, or the -MsgWaitAll verifier) one slot per posted receive
    // may throw std::bad_alloc when the doubled count does not fit
    static uint32_t ReceivePoolSize(uint32_t postingSlots);

    static Verification MakeVerification(const ctsIoPatternSharedBuffers& shared, uint32_t pendingCapacity);

    // returns the slot of a resolved receive to the Buffer policy
    void ReleaseReceive(const ctsTask& task) noexcept
    {
        m_buffer.ReturnBuffer(task);
    }

    // true for a tracked payload receive whose verifier holds receives: its slot is returned when it resolves, not when it completes
    [[nodiscard]] static constexpr bool HoldsDeferredLease(const ctsTask& task) noexcept
    {
        return Verification::c_holdsReceiveSlots && ctsTaskAction::Recv == task.m_ioAction && task.m_trackIo;
    }

    void StartStatistics() noexcept;
    void EndStatistics() noexcept;

    // legacy CreateNewTask (ctsIOPattern.cpp:550-723) with the Pattern policy's request
    ctsTask NextPayloadTask() noexcept;

    // legacy CompleteIo for Send, Recv and the shutdown actions (ctsIOPattern.cpp:409-500)
    void CompleteTransfer(const ctsTask& task, uint32_t completedBytes, uint32_t statusCode) noexcept;

    // resolves a verified receive that failed before the pattern completed, so later receives are not left waiting for it
    void ResolveFailedReceive(const ctsTask& task) noexcept;

    [[nodiscard]] ctsIoStatus CurrentStatus() const noexcept;
};

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::ctsIoPatternTcp(
    const ctsIoPatternSharedBuffers& shared, bool requireAck) :
    m_protocol{requireAck},
    m_pattern{m_protocol.GetMaxTransfer()},
    m_buffer{shared, ReceivePoolSize(m_pattern.ReceiveSlotCount()), m_stats.m_connectionIdentifier},
    m_verification{MakeVerification(shared, ReceivePoolSize(m_pattern.ReceiveSlotCount()))}
{
    // Duplex may round an odd total up (ctsIOPattern.cpp:1004-1009)
    m_protocol.SetMaxTransfer(m_pattern.TotalTransfer());
    // servers generate the unique connection ID after the policies sampled their settings,
    // as legacy (ctsIOPattern.h:423-427); the Buffer policy only borrows its address
    // PP6 decision: kept; the Buffer policy only borrows the ID's address, so the position is unobservable in the product
    if constexpr (c_listening)
    {
        ctsStatistics::GenerateConnectionId(m_stats);
    }
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
ctsTask ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::InitiateIo() noexcept
{
    // statistics start tracking at the first IO request
    StartStatistics();

    ctsTask task;
    switch (m_protocol.AdvanceToNextPatternType())
    {
        case details::pattern::ctsIoPatternType::MoreIo:
            task = NextPayloadTask();
            break;

        case details::pattern::ctsIoPatternType::NoIo:
            break;

        case details::pattern::ctsIoPatternType::SendConnectionGuid:
            task = m_buffer.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, ctsTaskAction::Send);
            break;

        case details::pattern::ctsIoPatternType::RecvConnectionGuid:
            task = m_buffer.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, ctsTaskAction::Recv);
            task.m_waitAll = true;
            break;

        case details::pattern::ctsIoPatternType::SendCompletion:
            // end statistics as early as possible after the payload IO finished
            EndStatistics();
            task = m_buffer.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Send);
            break;

        case details::pattern::ctsIoPatternType::SendCompletionAck:
        case details::pattern::ctsIoPatternType::SendAckConfirmation:
            task = m_buffer.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Send);
            memcpy_s(task.m_buffer, task.m_bufferLength, details::pattern::c_completionAck, sizeof(details::pattern::c_completionAck));
            break;

        case details::pattern::ctsIoPatternType::RecvCompletion:
        case details::pattern::ctsIoPatternType::RecvCompletionAck:
        case details::pattern::ctsIoPatternType::RecvAckConfirmation:
            EndStatistics();
            task = m_buffer.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Recv);
            task.m_bufferOffset = m_protocol.GetCompletionReceiveOffset();
            task.m_bufferLength -= task.m_bufferOffset;
            task.m_waitAll = true;
            break;

        case details::pattern::ctsIoPatternType::GracefulShutdown:
            EndStatistics();
            task.m_ioAction = ctsTaskAction::GracefulShutdown;
            break;

        case details::pattern::ctsIoPatternType::HardShutdown:
            EndStatistics();
            task.m_ioAction = ctsTaskAction::HardShutdown;
            break;

        case details::pattern::ctsIoPatternType::RequestFin:
            // one final receive for the zero-byte FIN
            EndStatistics();
            task = m_buffer.AcquireControlBuffer(ctsIoPatternBufferRole::FinReceive, ctsTaskAction::Recv);
            break;

        default: // NOLINT(clang-diagnostic-covered-switch-default)
            CTS_FAIL_FAST_MSG("ctsIoPatternTcp::InitiateIo: invalid pattern type (this %p)", this);
    }

    m_protocol.NotifyNextTask(task);
    return task;
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
ctsIoStatus ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::CompleteIo(
    const ctsTask& task, uint32_t completedBytes, uint32_t statusCode) noexcept
{
    // the state the task was issued in decides whether it is returned to the Pattern policy (L3)
    // PP7 decision: kept; the protocol state at completion also reflects an error that already ended the transfer, which the
    // task's buffer type cannot, so switching would change which late completions are counted in the statistics
    const bool wasMoreIo = m_protocol.IsCurrentStateMoreIo();

    // every lease is returned on every outcome; a task without a buffer is a no-op
    // a tracked payload receive under -Verify:data is returned when the verifier resolves it (it may be held
    // until an earlier posted receive completes)
    if (!HoldsDeferredLease(task))
    {
        m_buffer.ReturnBuffer(task);
    }

    // a delayed Send releases the D1 hold on every status
    if (ctsTaskAction::Send == task.m_ioAction && task.m_timeOffsetMilliseconds > 0)
    {
        m_delayedSendPending = false;
    }

    switch (task.m_ioAction)
    {
        case ctsTaskAction::None:
            break;

        case ctsTaskAction::FatalAbort:
            PRINT_DEBUG_INFO(L"\t\tctsIoPatternTcp : completing a FatalAbort (statusCode %u)\n", statusCode);
            m_protocol.UpdateLastError(details::pattern::c_statusErrorNotAllDataTransferred);
            break;

        case ctsTaskAction::Abort:
            PRINT_DEBUG_INFO(L"\t\tctsIoPatternTcp : completing an Abort (statusCode %u)\n", statusCode);
            break;

        case ctsTaskAction::GracefulShutdown:
            [[fallthrough]];
        case ctsTaskAction::HardShutdown:
            [[fallthrough]];
        case ctsTaskAction::Recv:
            [[fallthrough]];
        case ctsTaskAction::Send:
            CompleteTransfer(task, completedBytes, statusCode);
            break;
    }

    if (task.m_ioAction != ctsTaskAction::None && NO_ERROR == statusCode)
    {
        // the process-wide counters include control bytes, as legacy (P8)
        // PP9 decision: kept; user-visible (status output), see contract section 11 "PP9"
        if (ctsTaskAction::Send == task.m_ioAction)
        {
            ctsConfig::g_configSettings->TcpStatusDetails.m_bytesSent.Add(completedBytes);
        }
        else if (ctsTaskAction::Recv == task.m_ioAction)
        {
            ctsConfig::g_configSettings->TcpStatusDetails.m_bytesRecv.Add(completedBytes);
        }

        // only tasks issued from the Pattern policy go back to it (ctsIOPattern.cpp:516-519)
        if (wasMoreIo)
        {
            if (ctsTaskAction::Send == task.m_ioAction)
            {
                m_stats.m_bytesSent.Add(completedBytes);
            }
            else if (ctsTaskAction::Recv == task.m_ioAction)
            {
                m_stats.m_bytesRecv.Add(completedBytes);
            }
            m_pattern.Completed(task, completedBytes);
        }
    }

    // record success only after every other failure point was checked; a connection that transferred nothing never
    // succeeds (Q24, an intended difference from legacy): it records NoDataTransferred, reported as TooFewBytes
    if (m_protocol.IsCompleted())
    {
        if (0 == m_stats.GetBytesTransferred())
        {
            m_protocol.UpdateLastPatternError(ctsIoPatternError::TooFewBytesNoData);
        }
        else
        {
            m_protocol.UpdateLastError(NO_ERROR);
        }
        EndStatistics();
    }

    // a failed connection discards every pending or held receive instead of leaving it waiting forever;
    // held receives return their slots here, receives still in flight return theirs when they complete
    const uint32_t finalError = m_protocol.GetLastError();
    if (NO_ERROR != finalError && c_statusIoRunning != finalError)
    {
        m_verification.Abandon([this](const ctsTask& held) noexcept { ReleaseReceive(held); });
    }

    return CurrentStatus();
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
uint32_t ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::GetLastPatternError() const noexcept
{
    return m_protocol.GetLastError();
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
void ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::SetIdealSendBacklog(uint32_t newIsb) noexcept
{
    m_pattern.SetIdealSendBacklog(newIsb);
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
size_t ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::GetRioBufferIdCount() const noexcept
{
    return m_buffer.Capacity();
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
void ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::PrintStatistics(
    const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr) noexcept
{
    ctsConfig::PrintConnectionResults(localAddr, remoteAddr, GetLastPatternError(), m_stats);
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
void ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::PrintTcpInfo(
    const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr, SOCKET socket) noexcept
{
    // guarantee the statistics were ended
    EndStatistics();
    ctsConfig::PrintTcpDetails(localAddr, remoteAddr, socket, m_stats);
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
const Stats& ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::Statistics() const noexcept
{
    return m_stats;
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
const ProtocolPolicy& ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::Protocol() const noexcept
{
    return m_protocol;
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
Verification ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::MakeVerification(
    const ctsIoPatternSharedBuffers& shared, [[maybe_unused]] uint32_t pendingCapacity)
{
    if constexpr (Verification::c_holdsReceiveSlots)
    {
        return Verification{shared, pendingCapacity};
    }
    else if constexpr (Verification::c_verifiesData)
    {
        return Verification{shared};
    }
    else
    {
        return Verification{};
    }
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
uint32_t ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::ReceivePoolSize(
    uint32_t postingSlots)
{
    // the same computation -PrePostRecvs reporting in the configuration banner uses
    const uint64_t slots = ctsIoPatternReceivePoolSlots(postingSlots, Verification::c_holdsReceiveSlots);
    if (slots > (std::numeric_limits<uint32_t>::max)())
    {
        throw std::bad_alloc{};
    }
    return static_cast<uint32_t>(slots);
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
void ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::StartStatistics() noexcept
{
    // SetConditionally keeps the first value, so repeated calls store the start once
    m_stats.m_startTime.SetConditionally(ctl::ctTimer::snap_qpc_as_msec(), 0LL);
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
void ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::EndStatistics() noexcept
{
    m_stats.m_endTime.SetConditionally(ctl::ctTimer::snap_qpc_as_msec(), 0LL);
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
ctsTask ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::NextPayloadTask() noexcept
{
    const std::optional<ctsIoPatternRequest> request = m_pattern.NextRequest();
    if (!request)
    {
        return {};
    }

    // the buffer size is sampled before any resource check, as legacy
    // PP5 decision: kept; the sample must precede the Buffer acquire, and moving the delayed-Send hold ahead of it would change the number of
    // random draws under -Buffer ranges
    const uint64_t remainingTransfer = m_protocol.GetRemainingTransfer();
    const uint64_t nextBufferSize = ctsConfig::GetBufferSize();
    uint64_t length = (std::min)(remainingTransfer, nextBufferSize);
    if (request->m_maxTransfer > 0 && request->m_maxTransfer < length)
    {
        length = request->m_maxTransfer;
    }
    CTS_FAIL_FAST_IF_MSG(
        length > MAXDWORD,
        "ctsIoPatternTcp internal error: next buffer size (%llu) is greater than MAXDWORD (%u)",
        length, MAXDWORD);
    const auto verifiedLength = static_cast<uint32_t>(length);

    // nullopt only when every RIO send ID is leased: no IO now, and nothing else changes
    // a Send is also held back while a delayed Send has not completed, so bytes reach the peer in pattern order
    if (ctsTaskAction::Send == request->m_action && m_delayedSendPending)
    {
        // tracked like legacy (CreateTrackedTask marks this None task tracked); it carries no bytes
        ctsTask held;
        held.m_trackIo = true;
        return held;
    }
    std::optional<ctsTask> acquired = m_buffer.AcquireDataBuffer(request->m_action, verifiedLength);
    if (!acquired)
    {
        return {};
    }

    ctsTask task = *acquired;
    task.m_trackIo = true;
    if (ctsTaskAction::Recv == task.m_ioAction)
    {
        // the receive is bound to its verification offset here, in posting order, not in completion order
        task.m_expectedPatternOffset = m_verification.RegisterReceive(task);
    }
    else
    {
        m_pacing.update_time_offset(task, verifiedLength);
        if (task.m_timeOffsetMilliseconds > 0)
        {
            m_delayedSendPending = true;
        }
    }

    m_pattern.NotifyIssued(task);
    return task;
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
void ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::CompleteTransfer(
    const ctsTask& task, uint32_t completedBytes, uint32_t statusCode) noexcept
{
    if (ctsTask::BufferType::TcpConnectionId == task.m_bufferType ||
        ctsTask::BufferType::CompletionMessage == task.m_bufferType)
    {
        // control framing: the protocol advances only on success, and it is never verified
        if (statusCode != NO_ERROR)
        {
            m_protocol.UpdateLastError(statusCode);
        }
        else
        {
            m_protocol.CompletedTask(task, completedBytes);
        }
        return;
    }

    if (statusCode != NO_ERROR)
    {
        // an extra receive canceled after the transfer completed is not a failure
        // PP8 decision: kept; CompletedTask below must still run for it, because it releases the receive's in-flight bytes
        if (ctsTaskAction::Recv == task.m_ioAction && m_protocol.IsCompleted())
        {
            PRINT_DEBUG_INFO(L"\t\tctsIoPatternTcp : Recv failed after the pattern completed (error %u)\n", statusCode);
        }
        else if (m_protocol.UpdateLastError(statusCode) != c_statusIoRunning)
        {
            PRINT_DEBUG_INFO(L"\t\tctsIoPatternTcp : IO failed before the pattern completed (error %u)\n", statusCode);
            ResolveFailedReceive(task);
            return;
        }
    }

    const ctsIoPatternError patternStatus = m_protocol.CompletedTask(task, completedBytes);
    if constexpr (Verification::c_verifiesData)
    {
        if (ctsTaskAction::Recv == task.m_ioAction && task.m_trackIo)
        {
            const bool verifiable =
                ctsIoPatternError::SuccessfullyCompleted == patternStatus || ctsIoPatternError::NoError == patternStatus;
            // every registered receive is resolved exactly once; a receive that could not be verified still
            // releases the receives posted after it
            const uint32_t errorBefore = m_protocol.GetLastError();
            const auto release = [this](const ctsTask& resolved) noexcept { ReleaseReceive(resolved); };
            if (!(verifiable ? m_verification.Verify(task, completedBytes, release) : m_verification.SkipReceive(task, release)))
            {
                // once the connection has failed, a mismatch (typically in a held receive resolved after a lost
                // earlier receive) must not replace the first recorded error
                if (NO_ERROR != errorBefore && c_statusIoRunning != errorBefore)
                {
                    PRINT_DEBUG_INFO(L"\t\tctsIoPatternTcp : not reporting corruption after the connection failed (error %u)\n", errorBefore);
                    return;
                }
                // corruption always fails the connection, even after a recorded success (U8)
                if (m_protocol.IsCompleted())
                {
                    PRINT_DEBUG_INFO(L"\t\tctsIoPatternTcp : corrupted data arrived after the pattern completed; failing the connection\n");
                }
                m_protocol.UpdateLastPatternError(ctsIoPatternError::CorruptedBytes);
            }
        }
    }
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
void ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::ResolveFailedReceive(
    const ctsTask& task) noexcept
{
    if constexpr (Verification::c_verifiesData)
    {
        if (ctsTaskAction::Recv == task.m_ioAction && task.m_trackIo)
        {
            // held receives return their slots; this receive is not held (it failed), so it returns its own
            m_verification.Abandon([this](const ctsTask& held) noexcept { ReleaseReceive(held); });
            if constexpr (Verification::c_holdsReceiveSlots)
            {
                // this receive failed, so it is not held: it returns its own slot (a verifier that holds no
                // receives had it returned at completion)
                ReleaseReceive(task);
            }
        }
    }
}

template <typename Stats, typename ProtocolTag, typename PatternTag, typename BufferPolicy, typename Verification, typename RateLimitTag, typename ProtocolPolicy>
ctsIoStatus ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>::CurrentStatus() const noexcept
{
    const uint32_t lastError = m_protocol.GetLastError();
    if (c_statusIoRunning == lastError)
    {
        return ctsIoStatus::ContinueIo;
    }
    if (NO_ERROR == lastError)
    {
        return ctsIoStatus::CompletedIo;
    }
    return ctsIoStatus::FailedIo;
}
} // namespace ctsTraffic
