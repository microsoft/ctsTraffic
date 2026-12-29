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
#include <utility>
#include <vector>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsIOPatternBufferPolicy.hpp"
#include "ctsIOTask.hpp"
// wil headers always included last
#include <wil/result.h>

//
// Verification policies for ctsIoPatternTcp (see ctsIoPattern_BehaviorContract.md section 9.4)
// - VerifyNone has no state; VerifyData borrows the process-wide send pattern and allocates one fixed-capacity
//   ring of pending-receive records at construction (never afterwards); VerifyDataWaitAll (-MsgWaitAll) has no
//   queue: each completion is verified at once at the offset stamped when it was posted
// - a receive that completes ahead of an earlier posted receive is never copied: the engine keeps its receive slot
//   leased until the verifier resolves it, and the verifier hands the lease back through a release callback
//
namespace ctsTraffic
{
namespace details
{
// RtlCompareMemory returns the first offset at which the buffers differ (ctsIOPattern.cpp:752-760)
// prints the corruption message on a mismatch; returns whether every byte matched
inline bool ComparePatternBytes(
    const char* pattern, uint32_t sharedSize, uint32_t patternOffset, const char* receivedBuffer, uint32_t bytes) noexcept
{
    CTS_FAIL_FAST_IF_MSG(
        static_cast<uint64_t>(patternOffset) + bytes > sharedSize,
        "ctsIoPatternVerifyData::Verify: pattern offset (%u) + bytes (%u) exceeds the shared buffer size (%u)",
        patternOffset, bytes, sharedSize);

    const char* const patternBuffer = pattern + patternOffset;
    const size_t lengthMatched = RtlCompareMemory(patternBuffer, receivedBuffer, bytes);
    const bool matched = lengthMatched == bytes;
    if (!matched)
    {
        ctsConfig::PrintErrorInfo(
            L"ctsIOPattern found data corruption: detected an invalid byte pattern in the returned buffer (length %u): "
            L"buffer received (%p), expected buffer pattern (%p) - mismatch from expected pattern at offset (%Iu) [expected 32-bit value '0x%x' didn't match '0x%x']",
            bytes,
            receivedBuffer,
            patternBuffer,
            lengthMatched,
            patternBuffer[lengthMatched],
            receivedBuffer[lengthMatched]);
    }
    return matched;
}
} // namespace details

class ctsIoPatternVerifyNone
{
public:
    static constexpr bool c_verifiesData = false;
    static constexpr bool c_holdsReceiveSlots = false;

    template <typename Release>
    static constexpr void Abandon(Release&&) noexcept
    {
    }

    [[nodiscard]] static constexpr uint32_t ExpectedReceiveOffset() noexcept
    {
        return 0;
    }

    [[nodiscard]] static constexpr bool Verify(const ctsTask&, uint32_t) noexcept
    {
        return true;
    }

    [[nodiscard]] static constexpr uint32_t RegisterReceive(const ctsTask&) noexcept
    {
        return 0;
    }

    [[nodiscard]] static constexpr bool SkipReceive(const ctsTask&) noexcept
    {
        return true;
    }

    static constexpr void Abandon() noexcept
    {
    }
};

class ctsIoPatternVerifyData
{
public:
    static constexpr bool c_verifiesData = true;
    // a receive that completes ahead of an earlier one stays leased until resolved: the pool is 2 x PrePostRecvs
    static constexpr bool c_holdsReceiveSlots = true;

    // pendingCapacity is the most receives that can be registered and unresolved at once, i.e. the receive-slot count
    // (every unresolved receive holds a slot). The ring is allocated here and never grows.
    explicit ctsIoPatternVerifyData(const ctsIoPatternSharedBuffers& shared, uint32_t pendingCapacity = c_defaultPendingCapacity) :
        m_pattern{shared.m_sendBuffer},
        m_sharedSize{shared.m_sharedBufferSize},
        m_ring(pendingCapacity)
    {
        CTS_FAIL_FAST_IF_MSG(!m_pattern, "ctsIoPatternVerifyData: null send pattern buffer");
    }

    // the send-pattern offset of the next byte of the stream that has not been verified yet
    [[nodiscard]] uint32_t ExpectedReceiveOffset() const noexcept
    {
        return m_receiveOffset;
    }

    // Registers a payload receive when it is posted, in posting order, and returns the offset to stamp into its
    // m_expectedPatternOffset: the offset its first byte has if every earlier receive still pending completes in full.
    // TCP fills pending receives in posting order, so the actual offset is only known when every earlier receive has
    // completed. Verify/SkipReceive therefore resolve receives in posting order, whatever order they complete in,
    // and a receive is identified by its buffer (a payload receive keeps its slot leased until it is resolved).
    // Every registered receive must be resolved exactly once, by Verify or SkipReceive (or discarded by Abandon).
    [[nodiscard]] uint32_t RegisterReceive(const ctsTask& task) noexcept
    {
        if (m_abandoned)
        {
            return 0;
        }

        CTS_FAIL_FAST_IF_MSG(
            m_count >= m_ring.size(),
            "ctsIoPatternVerifyData::RegisterReceive: more unresolved receives (%zu) than receive slots (%zu)",
            m_count, m_ring.size());
        const auto expected = static_cast<uint32_t>(
            (static_cast<uint64_t>(m_receiveOffset) + m_postedAhead) % ctsIoPatternSharedBuffers::c_patternOffsetLimit);
        PendingReceive& entry = m_ring[Slot(m_count)];
        entry = PendingReceive{.m_task = task, .m_key = task.m_buffer + task.m_bufferOffset, .m_length = task.m_bufferLength};
        ++m_count;
        m_postedAhead += task.m_bufferLength;
        return expected;
    }

    // Resolves a registered receive that completed with 'bytes' (a receive that was never registered is verified
    // immediately against the running offset, which must equal its m_expectedPatternOffset).
    // Returns false on a data mismatch (after printing the corruption message), including a mismatch in a receive
    // posted earlier whose completion was held until now. The offset advances on a match and on a mismatch
    // (ctsIOPattern.cpp:491-492). Only a tracked Recv is verified; anything else returns true with no advance.
    // A receive that completes before an earlier posted receive is held, with its slot still leased (its bytes are
    // not copied), and is verified when the earlier receives resolve.
    // release(task) is called once for every receive this call resolves, after its bytes were verified, so the
    // caller can return the slot: for this task, and for every held receive it releases.
    template <typename Release>
    [[nodiscard]] bool Verify(const ctsTask& task, uint32_t bytes, Release&& release) noexcept
    {
        return Resolve(task, bytes, true, std::forward<Release>(release));
    }

    [[nodiscard]] bool Verify(const ctsTask& task, uint32_t bytes) noexcept
    {
        return Resolve(task, bytes, true, [](const ctsTask&) noexcept {});
    }

    // Resolves a registered receive that transferred no verifiable data (it failed or was canceled)
    template <typename Release>
    [[nodiscard]] bool SkipReceive(const ctsTask& task, Release&& release) noexcept
    {
        return Resolve(task, 0, false, std::forward<Release>(release));
    }

    [[nodiscard]] bool SkipReceive(const ctsTask& task) noexcept
    {
        return Resolve(task, 0, false, [](const ctsTask&) noexcept {});
    }

    // The engine has failed: discard every pending and held receive without verifying it (a receive that never
    // completes would otherwise stay pending and a failure could look like corruption). release(task) is called
    // for each held (completed, unresolved) receive. A receive still in flight is released when it completes:
    // later completions of receives registered before this are accepted, not verified, and released.
    template <typename Release>
    void Abandon(Release&& release) noexcept
    {
        for (size_t index = 0; index < m_count; ++index)
        {
            const PendingReceive& entry = m_ring[Slot(index)];
            if (entry.m_completed)
            {
                release(entry.m_task);
            }
        }
        m_count = 0;
        m_head = 0;
        m_postedAhead = 0;
        m_abandoned = true;
    }

    void Abandon() noexcept
    {
        Abandon([](const ctsTask&) noexcept {});
    }

    // test visibility: registered receives not yet resolved
    [[nodiscard]] size_t UnresolvedCount() const noexcept
    {
        return m_count;
    }

private:
    static constexpr uint32_t c_defaultPendingCapacity = 16;

    struct PendingReceive // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
    {
        ctsTask m_task{}; // returned to the caller's release callback when resolved
        const char* m_key = nullptr;
        uint32_t m_length = 0;
        uint32_t m_bytes = 0;
        bool m_completed = false;
    };

    // ring position of the index'th oldest unresolved receive
    [[nodiscard]] size_t Slot(size_t index) const noexcept
    {
        const size_t position = m_head + index;
        return position >= m_ring.size() ? position - m_ring.size() : position;
    }

    template <typename Release>
    [[nodiscard]] bool Resolve(const ctsTask& task, uint32_t bytes, bool dataValid, Release&& release) noexcept
    {
        if (ctsTaskAction::Recv != task.m_ioAction || !task.m_trackIo)
        {
            return true;
        }
        if (m_abandoned)
        {
            release(task);
            return true;
        }

        const char* const receivedBuffer = task.m_buffer + task.m_bufferOffset;
        size_t found = m_count;
        for (size_t index = 0; index < m_count; ++index)
        {
            const PendingReceive& entry = m_ring[Slot(index)];
            if (!entry.m_completed && entry.m_key == receivedBuffer)
            {
                found = index;
                break;
            }
        }

        if (found == m_count)
        {
            // not registered: one receive in flight, as legacy
            CTS_FAIL_FAST_IF_MSG(
                task.m_expectedPatternOffset != m_receiveOffset,
                "ctsIoPatternVerifyData::Verify: ctsTask (%p) expected_pattern_offset (%u) does not match the current pattern_offset (%u)",
                &task, task.m_expectedPatternOffset, m_receiveOffset);
            const bool matched = dataValid ? VerifyBytes(receivedBuffer, bytes) : true;
            release(task);
            return matched;
        }

        PendingReceive& pending = m_ring[Slot(found)];
        pending.m_completed = true;
        pending.m_bytes = dataValid ? bytes : 0;
        if (found != 0)
        {
            // held: its slot stays leased until the earlier receives resolve
            return true;
        }

        // the oldest pending receive completed: verify it from its buffer, then every later one already held
        bool matched = true;
        while (m_count > 0 && m_ring[m_head].m_completed)
        {
            const PendingReceive& entry = m_ring[m_head];
            matched = VerifyBytes(entry.m_key, entry.m_bytes) && matched;
            m_postedAhead -= entry.m_length;
            release(entry.m_task);
            m_head = Slot(1);
            --m_count;
        }
        return matched;
    }

    // RtlCompareMemory returns the first offset at which the buffers differ (ctsIOPattern.cpp:752-760)
    [[nodiscard]] bool VerifyBytes(const char* receivedBuffer, uint32_t bytes) noexcept
    {
        if (bytes == 0)
        {
            return true;
        }

        const bool matched = details::ComparePatternBytes(m_pattern, m_sharedSize, m_receiveOffset, receivedBuffer, bytes);
        m_receiveOffset = (m_receiveOffset + bytes) % ctsIoPatternSharedBuffers::c_patternOffsetLimit;
        return matched;
    }

    const char* m_pattern = nullptr;
    uint32_t m_sharedSize = 0;
    uint32_t m_receiveOffset = 0;
    // bytes of receives that are registered and not yet resolved
    uint64_t m_postedAhead = 0;
    bool m_abandoned = false;
    // fixed-capacity ring of unresolved receives, oldest at m_head: sized once, never reallocated
    std::vector<PendingReceive> m_ring; // NOLINT(clang-diagnostic-padded): padding is the minimum for this member order
    size_t m_head = 0;
    size_t m_count = 0;
};

// Verification for -MsgWaitAll (IOCP and RIO receives complete in full, or end the stream):
// the offset is stamped when the receive is posted (the running posted total) and each completion is verified
// at once against its own stamped offset, in whatever order completions arrive.
// - no pending queue and no held state: the receive slot is returned at completion and the pool stays PrePostRecvs
// - a completion shorter than its posted length (the stream ended or the connection failed) is verified for the bytes
//   it has; nothing can arrive after it, so later stamps are never used. A zero-byte completion verifies trivially.
// - the ReadWrite executor cannot pass MSG_WAITALL, so the configuration rejects that combination
class ctsIoPatternVerifyDataWaitAll // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    static constexpr bool c_verifiesData = true;
    // a completed receive is never held: its slot is returned at completion
    static constexpr bool c_holdsReceiveSlots = false;

    explicit ctsIoPatternVerifyDataWaitAll(const ctsIoPatternSharedBuffers& shared) noexcept :
        m_pattern{shared.m_sendBuffer},
        m_sharedSize{shared.m_sharedBufferSize}
    {
        CTS_FAIL_FAST_IF_MSG(!m_pattern, "ctsIoPatternVerifyDataWaitAll: null send pattern buffer");
    }

    // the pattern offset the next posted receive will be stamped with
    [[nodiscard]] uint32_t ExpectedReceiveOffset() const noexcept
    {
        return m_postedOffset;
    }

    [[nodiscard]] uint32_t RegisterReceive(const ctsTask& task) noexcept
    {
        const uint32_t stamped = m_postedOffset;
        m_postedOffset = static_cast<uint32_t>(
            (static_cast<uint64_t>(m_postedOffset) + task.m_bufferLength) % ctsIoPatternSharedBuffers::c_patternOffsetLimit);
        return stamped;
    }

    // verifies 'bytes' at the offset stamped on the task; returns false on a mismatch (after printing the corruption message)
    [[nodiscard]] bool Verify(const ctsTask& task, uint32_t bytes) const noexcept
    {
        if (ctsTaskAction::Recv != task.m_ioAction || !task.m_trackIo || m_abandoned || 0 == bytes)
        {
            return true;
        }
        return details::ComparePatternBytes(
            m_pattern, m_sharedSize, task.m_expectedPatternOffset, task.m_buffer + task.m_bufferOffset, bytes);
    }

    template <typename Release>
    [[nodiscard]] bool Verify(const ctsTask& task, uint32_t bytes, Release&&) noexcept
    {
        return Verify(task, bytes);
    }

    [[nodiscard]] static constexpr bool SkipReceive(const ctsTask&) noexcept
    {
        return true;
    }

    template <typename Release>
    [[nodiscard]] static constexpr bool SkipReceive(const ctsTask&, Release&&) noexcept
    {
        return true;
    }

    // the engine has failed: later completions are accepted without verifying (a failure must not look like corruption)
    void Abandon() noexcept
    {
        m_abandoned = true;
    }

    template <typename Release>
    void Abandon(Release&&) noexcept
    {
        m_abandoned = true;
    }

private:
    const char* m_pattern = nullptr;
    uint32_t m_sharedSize = 0;
    uint32_t m_postedOffset = 0;
    bool m_abandoned = false;
};
// a shared receive cannot be verified (ctsIOPattern.cpp:226-228); the engine must static_assert this
template <typename Buffers, typename Verification>
inline constexpr bool ctsIoPatternIsValidBufferVerification =
    !(Buffers::c_sharedReceive && Verification::c_verifiesData);
} // namespace ctsTraffic
