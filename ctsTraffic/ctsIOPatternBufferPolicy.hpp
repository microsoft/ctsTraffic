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
#include <array>
#include <bit>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <tuple>
#include <type_traits>
#include <vector>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsIOPatternInterface.h"
#include "ctsIOTask.hpp"
// wil headers always included last
#include <wil/result.h>
#include <wil/resource.h>

//
// Buffer policy for ctsIoPatternTcp (see ctsIoPattern_BehaviorContract.md section 9.3)
// - owns per-connection receive storage, the completion-message storage, the send pattern offset,
//   and (under RIO) every RIO registration
// - borrows the process-wide send/receive buffers and the connection-ID storage
// - only the constructor allocates or throws; acquire and return never allocate or free (section 9.9)
//
namespace ctsTraffic
{
// Borrowed description of the process-wide shared buffers.
// The policies never allocate, free or write the buffers it points to.
struct ctsIoPatternSharedBuffers // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
    static constexpr uint32_t c_patternOffsetLimit = 0x10000; // one full wire pattern (64 KiB)

    const char* m_sendBuffer = nullptr; // pattern-filled; PAGE_READONLY under heap
    char* m_receiveBuffer = nullptr;    // shared receive sink
    uint32_t m_sharedBufferSize = 0;    // 0x10000 + GetMaxBufferSize()
    uint32_t m_maxBufferSize = 0;       // GetMaxBufferSize()
    uint32_t m_rioSendIdCount = 0;      // per-connection send pool
};

// size of each process-wide shared buffer: one full pattern plus the largest buffer
// so any send offset below c_patternOffsetLimit has room for a full-size send
constexpr uint32_t ctsIoPatternSharedBufferSize(uint32_t maxBufferSize) noexcept
{
    return ctsIoPatternSharedBuffers::c_patternOffsetLimit + maxBufferSize;
}

// receive-pool sizing: see ctsIOPatternInterface.h (ctsIoPatternReceivePoolSlots)

namespace details_ctsIOPatternBufferPolicy
{
    struct ctsIoPatternVirtualBufferDeleter
    {
        void operator()(char* ptr) const noexcept
        {
            if (ptr != nullptr)
            {
                std::ignore = VirtualFree(ptr, 0, MEM_RELEASE);
            }
        }
    };

    using ctsIoPatternVirtualBuffer = std::unique_ptr<char, ctsIoPatternVirtualBufferDeleter>;

    // inline: one instance per process across all translation units
    inline wil::srwlock g_sharedBuffersLock;
    inline ctsIoPatternVirtualBuffer g_receiverSharedBuffer;
    inline ctsIoPatternVirtualBuffer g_senderSharedBuffer;
    inline uint32_t g_sharedBufferSize = 0;

    inline uint32_t ctsIoPatternRioSendPoolSize() noexcept
    {
        const auto prePostSends = ctsConfig::g_configSettings->PrePostSends;
        if (prePostSends != 0)
        {
            return prePostSends;
        }

        // With automatic ISB, keep the existing allowance for backlog growth.
        constexpr uint32_t maxSupportedBytesInFlight = 0x1000000;
        return maxSupportedBytesInFlight / ctsConfig::GetMinBufferSize() + 1;
    }
} // namespace details_ctsIOPatternBufferPolicy

// Explicit per-epoch lifecycle of the process-wide shared IO pattern send/receive VirtualAlloc buffers.
//
// InitializeIoPatternSharedBuffers():
// - MUST be called strictly AFTER ctsConfig::Startup() succeeds and BEFORE any socket, pattern, broker, or
//   functor work begins.
// - Transactionally allocates receiver and sender buffers, tiles the 64 KiB wire pattern into the sender,
//   protects the sender as PAGE_READONLY for non-RIO epochs (RIO registration requires writable pages), swaps
//   under g_sharedBuffersLock, and frees any superseded prior-epoch buffers outside the lock.
inline void InitializeIoPatternSharedBuffers()
{
    constexpr uint32_t c_patternSize = ctsIoPatternSharedBuffers::c_patternOffsetLimit;
    const uint32_t maxBufferSize = ctsConfig::GetMaxBufferSize();
    const uint32_t sharedBufferSize = ctsIoPatternSharedBufferSize(maxBufferSize);
    THROW_WIN32_IF_MSG(
        ERROR_ARITHMETIC_OVERFLOW,
        sharedBufferSize < maxBufferSize,
        "Shared buffer size overflow (maxBufferSize=%u)", maxBufferSize);

    // Transactional allocation: if any step fails, earlier pages are freed before throwing.
    details_ctsIOPatternBufferPolicy::ctsIoPatternVirtualBuffer receiverBuffer(static_cast<char*>(
        VirtualAlloc(nullptr, sharedBufferSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)));
    THROW_LAST_ERROR_IF_NULL_MSG(receiverBuffer.get(), "VirtualAlloc(receiverSharedBuffer, %u) failed", sharedBufferSize);

    details_ctsIOPatternBufferPolicy::ctsIoPatternVirtualBuffer senderBuffer(static_cast<char*>(
        VirtualAlloc(nullptr, sharedBufferSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)));
    THROW_LAST_ERROR_IF_NULL_MSG(senderBuffer.get(), "VirtualAlloc(senderSharedBuffer, %u) failed", sharedBufferSize);

    // Fill the first 64 KiB with little-endian uint16_t values 0x0000..0x7fff (exact wire-compatible pattern),
    // then tile that block across the remainder of the sender buffer.
    const std::span<char> senderSpan(senderBuffer.get(), sharedBufferSize);
    constexpr uint16_t c_patternSlots = c_patternSize / sizeof(uint16_t);
    for (uint16_t slot = 0; slot < c_patternSlots; ++slot)
    {
        const size_t slotIndex = slot;
        const size_t offset = slotIndex * sizeof(uint16_t);
        std::memcpy(senderSpan.subspan(offset, sizeof(uint16_t)).data(), &slot, sizeof(uint16_t));
    }

    size_t destinationOffset = c_patternSize;
    uint32_t remaining = sharedBufferSize - c_patternSize;
    while (remaining > 0)
    {
        const uint32_t bytesToWrite = (std::min)(remaining, c_patternSize);
        std::memcpy(senderSpan.subspan(destinationOffset, bytesToWrite).data(), senderSpan.data(), bytesToWrite);
        destinationOffset += bytesToWrite;
        remaining -= bytesToWrite;
    }

    // Protect the sender buffer as read-only for the current epoch unless using RIO.
    if (WI_IsFlagClear(ctsConfig::g_configSettings->SocketFlags, WSA_FLAG_REGISTERED_IO))
    {
        DWORD oldSetting = 0;
        THROW_LAST_ERROR_IF_MSG(
            !VirtualProtect(senderBuffer.get(), sharedBufferSize, PAGE_READONLY, &oldSetting),
            "VirtualProtect(senderSharedBuffer, PAGE_READONLY) failed");
    }

    {
        const auto lock = details_ctsIOPatternBufferPolicy::g_sharedBuffersLock.lock_exclusive();
        details_ctsIOPatternBufferPolicy::g_receiverSharedBuffer.swap(receiverBuffer);
        details_ctsIOPatternBufferPolicy::g_senderSharedBuffer.swap(senderBuffer);
        details_ctsIOPatternBufferPolicy::g_sharedBufferSize = sharedBufferSize;
    }
    // receiverBuffer/senderBuffer now own any buffers superseded from an earlier epoch;
    // they are freed on scope exit, outside g_sharedBuffersLock.
}

// MUST be called strictly AFTER ctsSocketBroker, all sockets/patterns, and all functors have completely drained
// so no live I/O or RIO registration references these pages. Idempotent.
inline void ShutdownIoPatternSharedBuffers() noexcept
{
    // ReSharper disable once CppTooWideScope
    details_ctsIOPatternBufferPolicy::ctsIoPatternVirtualBuffer oldReceiver;
    // ReSharper disable once CppTooWideScope
    details_ctsIOPatternBufferPolicy::ctsIoPatternVirtualBuffer oldSender;
    {
        const auto lock = details_ctsIOPatternBufferPolicy::g_sharedBuffersLock.lock_exclusive();
        oldReceiver.swap(details_ctsIOPatternBufferPolicy::g_receiverSharedBuffer);
        oldSender.swap(details_ctsIOPatternBufferPolicy::g_senderSharedBuffer);
        details_ctsIOPatternBufferPolicy::g_sharedBufferSize = 0;
    }
    // freed outside g_sharedBuffersLock
}

// Returns the currently initialized process-wide shared buffers.
// Fails fast if InitializeIoPatternSharedBuffers() has not been called for the current epoch.
inline ctsIoPatternSharedBuffers ctsIoPatternAccessSharedBuffers() noexcept
{
    constexpr uint32_t c_patternSize = ctsIoPatternSharedBuffers::c_patternOffsetLimit;
    const auto lock = details_ctsIOPatternBufferPolicy::g_sharedBuffersLock.lock_shared();
    CTS_FAIL_FAST_IF_MSG(
        !details_ctsIOPatternBufferPolicy::g_senderSharedBuffer || !details_ctsIOPatternBufferPolicy::g_receiverSharedBuffer || details_ctsIOPatternBufferPolicy::g_sharedBufferSize < c_patternSize,
        "ctsIoPatternAccessSharedBuffers called before InitializeIoPatternSharedBuffers()");
    ctsIoPatternSharedBuffers shared;
    shared.m_sendBuffer = details_ctsIOPatternBufferPolicy::g_senderSharedBuffer.get();
    shared.m_receiveBuffer = details_ctsIOPatternBufferPolicy::g_receiverSharedBuffer.get();
    shared.m_sharedBufferSize = details_ctsIOPatternBufferPolicy::g_sharedBufferSize;
    shared.m_maxBufferSize = details_ctsIOPatternBufferPolicy::g_sharedBufferSize - c_patternSize; // GetMaxBufferSize() sampled at initialization
    shared.m_rioSendIdCount = details_ctsIOPatternBufferPolicy::ctsIoPatternRioSendPoolSize();
    return shared;
}

// Non-copyable/non-movable RAII epoch guard; must outlive ctsSocketBroker and all active
// sockets/patterns/functors for the epoch.
class ctsIoPatternSharedBuffersGuard final
{
public:
    [[nodiscard]] static ctsIoPatternSharedBuffersGuard Initialize()
    {
        InitializeIoPatternSharedBuffers();
        return ctsIoPatternSharedBuffersGuard{0};
    }

    ~ctsIoPatternSharedBuffersGuard() noexcept
    {
        ShutdownIoPatternSharedBuffers();
    }

    ctsIoPatternSharedBuffersGuard(const ctsIoPatternSharedBuffersGuard&) = delete;
    ctsIoPatternSharedBuffersGuard& operator=(const ctsIoPatternSharedBuffersGuard&) = delete;
    ctsIoPatternSharedBuffersGuard(ctsIoPatternSharedBuffersGuard&&) = delete;
    ctsIoPatternSharedBuffersGuard& operator=(ctsIoPatternSharedBuffersGuard&&) = delete;

private:
    explicit ctsIoPatternSharedBuffersGuard(int) noexcept
    {
    }
};

struct ctsIoPatternReceiveShared
{
    static constexpr bool c_shared = true;
};

struct ctsIoPatternReceivePrivate
{
    static constexpr bool c_shared = false;
};

struct ctsIoPatternBuffersHeap
{
    static constexpr bool c_rio = false;
};

struct ctsIoPatternBuffersRio
{
    static constexpr bool c_rio = true;
};

enum class ctsIoPatternBufferRole : uint8_t
{
    ConnectionId,
    CompletionMessage,
    FinReceive
};

template <typename ReceiveStorage, typename Registration>
class ctsIoPatternBufferPolicy // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    static constexpr bool c_sharedReceive = ReceiveStorage::c_shared;
    static constexpr bool c_rio = Registration::c_rio;

    // receiveCount: the receive-slot count the caller wants allocated, may be 0. The engine passes the Pattern
    //   policy's slot count (Pull: server 0/client PrePostRecvs; Push: server PrePostRecvs/client 0; PushPull 1;
    //    Duplex PrePostRecvs), doubled with -Verify:data so a receive
    //   held for verification keeps its slot (the pool is allocated and RIO-registered here, never grown)
    // connectionId: borrowed; must outlive *this
    // Throws std::bad_alloc; under RIO also wil::ResultException from THROW_WIN32_MSG(WSAGetLastError(), "RIORegisterBuffer")
    // On throw, every registration made so far is deregistered exactly once,
    // before any policy-owned storage is freed.
    ctsIoPatternBufferPolicy(
        const ctsIoPatternSharedBuffers& shared,
        uint32_t receiveCount,
        _Inout_updates_(ctsStatistics::ConnectionIdLength) char* connectionId) :
        m_shared{ValidateSharedBuffers(shared, receiveCount, connectionId)},
        m_connectionId{connectionId},
        m_rawRecvBuffer(c_sharedReceive ? 0 : PrivateReceiveBytes(shared.m_maxBufferSize, receiveCount)),
        m_receiveSlots{MakeReceiveSlots(receiveCount, m_shared.m_receiveBuffer, m_rawRecvBuffer.data(), m_shared.m_maxBufferSize)},
        m_rio{static_cast<size_t>(receiveCount) + 2 + shared.m_rioSendIdCount, shared.m_rioSendIdCount}
    {
        if constexpr (c_rio)
        {
            // registration order: receive slots, connection ID, completion, send pool
            for (const ReceiveSlot& slot : m_receiveSlots)
            {
                m_rio.m_ids.Register(slot.m_buffer, ReceiveSlotLength());
            }
            m_rio.m_ids.Register(m_connectionId, ctsStatistics::ConnectionIdLength);
            m_rio.m_ids.Register(m_completionMessage.data(), static_cast<DWORD>(m_completionMessage.size()));
            for (uint32_t count = 0; count < m_shared.m_rioSendIdCount; ++count)
            {
                m_rio.m_ids.Register(SendBufferForApi(), m_shared.m_sharedBufferSize);
            }
            // sorted only once every registration succeeded: a failed construction deregisters in strict reverse order
            m_rio.m_ids.SortSendPool(SendPoolFirst());
        }
    }

    // m_rio is the last member: every RIO ID is deregistered before any registered storage is freed
    ~ctsIoPatternBufferPolicy() noexcept = default;

    // borrowed and registered addresses must stay stable
    ctsIoPatternBufferPolicy(const ctsIoPatternBufferPolicy&) = delete;
    ctsIoPatternBufferPolicy& operator=(const ctsIoPatternBufferPolicy&) = delete;
    ctsIoPatternBufferPolicy(ctsIoPatternBufferPolicy&&) = delete;
    ctsIoPatternBufferPolicy& operator=(ctsIoPatternBufferPolicy&&) = delete;

    // returns nullopt when no resource is free: a RIO send when every send-pool ID is leased,
    // or a Recv when every receive slot is leased
    // the send pattern offset advances only on a successful send acquisition
    [[nodiscard]] std::optional<ctsTask> AcquireDataBuffer(ctsTaskAction action, uint32_t length) noexcept
    {
        ctsTask task;
        if (action == ctsTaskAction::Send)
        {
            CTS_FAIL_FAST_IF_MSG(length == 0, "ctsIoPatternBufferPolicy::AcquireDataBuffer: zero-length Send");
            CTS_FAIL_FAST_IF_MSG(
                static_cast<uint64_t>(m_sendOffset) + length > m_shared.m_sharedBufferSize,
                "ctsIoPatternBufferPolicy::AcquireDataBuffer: Send offset (%u) + length (%u) exceeds the shared buffer size (%u)",
                m_sendOffset, length, m_shared.m_sharedBufferSize);

            if constexpr (c_rio)
            {
                if (m_rio.m_sendFree == 0)
                {
                    return std::nullopt;
                }
                task.m_rioBufferid = m_rio.m_ids[SendPoolFirst() + AcquireSendBit()];
                task.m_bufferType = ctsTask::BufferType::Dynamic;
            }
            else
            {
                task.m_bufferType = ctsTask::BufferType::Static;
            }

            task.m_ioAction = ctsTaskAction::Send;
            task.SetSendBuffer(m_shared.m_sendBuffer);
            task.m_bufferLength = length;
            task.m_bufferOffset = m_sendOffset;

            m_sendOffset = (m_sendOffset + length) % ctsIoPatternSharedBuffers::c_patternOffsetLimit;
            return task;
        }

        CTS_FAIL_FAST_IF_MSG(
            action != ctsTaskAction::Recv,
            "ctsIoPatternBufferPolicy::AcquireDataBuffer: invalid action (%u)", static_cast<uint32_t>(action));
        // the lowest-index free slot is leased first; none free is not an error: the engine then posts fewer
        // receives until a held receive resolves and returns its slot (only possible when the pool is larger
        // than the posting concurrency, i.e. with -Verify:data)
        const auto freeSlot = std::find_if(
            m_receiveSlots.cbegin(), m_receiveSlots.cend(), [](const ReceiveSlot& slot) { return !slot.m_leased; });
        if (freeSlot == m_receiveSlots.cend())
        {
            return std::nullopt;
        }
        CTS_FAIL_FAST_IF_MSG(
            length > ReceiveSlotLength(),
            "ctsIoPatternBufferPolicy::AcquireDataBuffer: Recv length (%u) exceeds the slot size (%u)",
            length, ReceiveSlotLength());

        // m_leased is mutable: leasing never changes the slot table itself
        freeSlot->m_leased = true;

        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferType = ctsTask::BufferType::Dynamic;
        task.m_buffer = freeSlot->m_buffer;
        task.m_bufferLength = length;
        task.m_bufferOffset = 0;
        if constexpr (c_rio)
        {
            task.m_rioBufferid = m_rio.m_ids[static_cast<size_t>(freeSlot - m_receiveSlots.begin())];
        }
        return task;
    }

    // control storage is reserved at construction: acquisition cannot fail (contract section 9.3)
    [[nodiscard]] ctsTask AcquireControlBuffer(ctsIoPatternBufferRole role, ctsTaskAction action) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            action != ctsTaskAction::Send && action != ctsTaskAction::Recv,
            "ctsIoPatternBufferPolicy::AcquireControlBuffer: invalid action (%u)", static_cast<uint32_t>(action));

        ctsTask task;
        task.m_ioAction = action;
        task.m_bufferOffset = 0;
        switch (role)
        {
            case ctsIoPatternBufferRole::ConnectionId:
                CTS_FAIL_FAST_IF_MSG(m_connectionIdLeased, "ctsIoPatternBufferPolicy::AcquireControlBuffer: connection ID already leased");
                m_connectionIdLeased = true;
                task.m_buffer = m_connectionId;
                task.m_bufferLength = ctsStatistics::ConnectionIdLength;
                task.m_bufferType = ctsTask::BufferType::TcpConnectionId;
                if constexpr (c_rio)
                {
                    task.m_rioBufferid = m_rio.m_ids[ConnectionIdIndex()];
                }
                break;

            case ctsIoPatternBufferRole::CompletionMessage:
                [[fallthrough]];
            case ctsIoPatternBufferRole::FinReceive:
                CTS_FAIL_FAST_IF_MSG(
                    role == ctsIoPatternBufferRole::FinReceive && action != ctsTaskAction::Recv,
                    "ctsIoPatternBufferPolicy::AcquireControlBuffer: FIN must be a Recv");
                CTS_FAIL_FAST_IF_MSG(m_finCompletionLeased, "ctsIoPatternBufferPolicy::AcquireControlBuffer: completion storage already leased");
                m_finCompletionLeased = true;
                task.m_buffer = m_completionMessage.data();
                task.m_bufferLength = c_completionMessageSize;
                // the FIN receive has the Static type
                task.m_bufferType = role == ctsIoPatternBufferRole::FinReceive ? ctsTask::BufferType::Static : ctsTask::BufferType::CompletionMessage;
                if constexpr (c_rio)
                {
                    task.m_rioBufferid = m_rio.m_ids[CompletionIndex()];
                }
                break;

            default:
                CTS_FAIL_FAST_MSG("ctsIoPatternBufferPolicy::AcquireControlBuffer: invalid role (%u)", static_cast<uint32_t>(role));
        }
        return task;
    }

    // every lease must be returned exactly once (contract section 9.3)
    // - exact detection for control leases, private receives, RIO receives and RIO sends
    // - shared receive under heap and send under heap: exactly-once is a caller precondition
    // - a task that holds no buffer (BufferType::Null, e.g. shutdown) holds no lease: a no-op
    void ReturnBuffer(const ctsTask& task) noexcept
    {
        switch (task.m_bufferType)
        {
            case ctsTask::BufferType::Null:
                break;

            case ctsTask::BufferType::TcpConnectionId:
                CTS_FAIL_FAST_IF_MSG(
                    !m_connectionIdLeased || task.m_buffer != m_connectionId,
                    "ctsIoPatternBufferPolicy::ReturnBuffer: connection ID is not leased (task %p)", &task);
                if constexpr (c_rio)
                {
                    CTS_FAIL_FAST_IF_MSG(
                        task.m_rioBufferid != m_rio.m_ids[ConnectionIdIndex()],
                        "ctsIoPatternBufferPolicy::ReturnBuffer: connection ID task has a foreign RIO buffer ID (task %p)", &task);
                }
                m_connectionIdLeased = false;
                break;

            case ctsTask::BufferType::CompletionMessage:
                ReturnCompletion(task);
                break;

            case ctsTask::BufferType::Static:
                if (task.m_buffer == m_completionMessage.data())
                {
                    CTS_FAIL_FAST_IF_MSG(
                        task.m_ioAction != ctsTaskAction::Recv,
                        "ctsIoPatternBufferPolicy::ReturnBuffer: FIN task is not a Recv (task %p)", &task);
                    ReturnCompletion(task);
                }
                else if constexpr (c_rio)
                {
                    CTS_FAIL_FAST_MSG("ctsIoPatternBufferPolicy::ReturnBuffer: Static non-FIN task under RIO (task %p)", &task);
                }
                else
                {
                    // a heap send holds no resource
                    CTS_FAIL_FAST_IF_MSG(
                        task.m_ioAction != ctsTaskAction::Send || task.m_buffer != m_shared.m_sendBuffer,
                        "ctsIoPatternBufferPolicy::ReturnBuffer: unexpected Static task (task %p)", &task);
                }
                break;

            case ctsTask::BufferType::Dynamic:
                if (task.m_ioAction == ctsTaskAction::Send)
                {
                    if constexpr (c_rio)
                    {
                        ReturnSendId(task.m_rioBufferid);
                    }
                    else
                    {
                        CTS_FAIL_FAST_MSG("ctsIoPatternBufferPolicy::ReturnBuffer: Dynamic Send under heap (task %p)", &task);
                    }
                }
                else
                {
                    CTS_FAIL_FAST_IF_MSG(
                        task.m_ioAction != ctsTaskAction::Recv,
                        "ctsIoPatternBufferPolicy::ReturnBuffer: Dynamic task is neither Send nor Recv (task %p)", &task);
                    ReturnReceive(task);
                }
                break;

            default:
                CTS_FAIL_FAST_MSG(
                    "ctsIoPatternBufferPolicy::ReturnBuffer: unexpected buffer type (%u) (task %p)",
                    static_cast<uint32_t>(task.m_bufferType), &task);
        }
    }

    // 0 under heap; under RIO receive slots + send-pool size + 2, constant for the object's life
    // (the RIO buffer-ID count before the first lease)
    [[nodiscard]] size_t Capacity() const noexcept
    {
        if constexpr (c_rio)
        {
            return static_cast<size_t>(m_receiveSlots.size()) + m_shared.m_rioSendIdCount + 2;
        }
        else
        {
            return 0;
        }
    }

    // the completion storage: holds "DONE" until a client "DONE" receive or a FIN receive writes into it
private:
    static constexpr size_t c_npos = (std::numeric_limits<size_t>::max)();
    static constexpr uint32_t c_bitsPerWord = 64;

    struct ReceiveSlot // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
    {
        char* m_buffer = nullptr; // the shared receive sink, or this slot's span of m_rawRecvBuffer
        mutable bool m_leased = false; // lease bookkeeping only: flipped through the const slot table
    };

    // private receive storage size: computed in 64 bits so the product cannot wrap where size_t is 32 bits (Win32)
    // throws std::bad_alloc when it does not fit in size_t
    [[nodiscard]] static size_t PrivateReceiveBytes(uint32_t maxBufferSize, uint32_t receiveCount)
    {
        const uint64_t bytes = static_cast<uint64_t>(maxBufferSize) * receiveCount;
        if (bytes > (std::numeric_limits<size_t>::max)())
        {
            throw std::bad_alloc{};
        }
        return static_cast<size_t>(bytes);
    }

    // every shared slot names the one shared receive sink; private slots tile the raw receive buffer
    [[nodiscard]] static std::vector<ReceiveSlot> MakeReceiveSlots(
        uint32_t receiveCount, char* sharedSink, char* privateBase, uint32_t slotSize)
    {
        std::vector<ReceiveSlot> slots(receiveCount);
        for (uint32_t slot = 0; slot < receiveCount; ++slot)
        {
            slots[slot].m_buffer = c_sharedReceive ? sharedSink : privateBase + static_cast<size_t>(slot) * slotSize;
        }
        return slots;
    }

    // sole owner of every RIO buffer ID
    // [0, recv) receive slots | recv: connection ID | recv + 1: completion | [recv + 2, end): send pool
    class RioRegistrations
    {
    public:
        explicit RioRegistrations(size_t total)
        {
            m_ids.reserve(total);
        }

        ~RioRegistrations() noexcept
        {
            for (auto id = m_ids.rbegin(); id != m_ids.rend(); ++id)
            {
                ctsConfig::g_configSettings->rioFunctions->RIODeregisterBuffer(*id);
            }
        }

        RioRegistrations(const RioRegistrations&) = delete;
        RioRegistrations& operator=(const RioRegistrations&) = delete;
        RioRegistrations(RioRegistrations&&) = delete;
        RioRegistrations& operator=(RioRegistrations&&) = delete;

        void Register(_In_ PCHAR buffer, DWORD length)
        {
            // capacity was reserved at construction: push_back below can neither reallocate nor throw,
            // so a successful registration is always recorded for deregistration
            CTS_FAIL_FAST_IF_MSG(m_ids.size() >= m_ids.capacity(), "ctsIoPatternBufferPolicy: more RIO registrations than reserved");
            const RIO_BUFFERID id = ctsConfig::g_configSettings->rioFunctions->RIORegisterBuffer(buffer, length); // NOLINT(misc-misplaced-const)
            if (id == RIO_INVALID_BUFFERID) // NOLINT(performance-no-int-to-ptr, cppcoreguidelines-pro-type-cstyle-cast)
            {
                THROW_WIN32_MSG(WSAGetLastError(), "RIORegisterBuffer");
            }
            m_ids.push_back(id);
        }

        void SortSendPool(size_t first) noexcept
        {
            const auto poolBegin = m_ids.begin() + static_cast<ptrdiff_t>(first);
            std::sort(poolBegin, m_ids.end(), std::less<RIO_BUFFERID>{});
            CTS_FAIL_FAST_IF_MSG(
                std::adjacent_find(poolBegin, m_ids.end()) != m_ids.end(),
                "ctsIoPatternBufferPolicy: RIORegisterBuffer returned a duplicate RIO buffer ID");
        }

        [[nodiscard]] RIO_BUFFERID operator[](size_t index) const noexcept
        {
            return m_ids[index];
        }

        // returns the index relative to first in the sorted send pool, or c_npos if absent
        [[nodiscard]] size_t Find(size_t first, RIO_BUFFERID id) const noexcept
        {
            const auto poolBegin = m_ids.begin() + static_cast<ptrdiff_t>(first);
            const auto found = std::lower_bound(poolBegin, m_ids.end(), id, std::less<RIO_BUFFERID>{});
            if (found == m_ids.end() || *found != id)
            {
                return c_npos;
            }
            return static_cast<size_t>(found - poolBegin);
        }

    private:
        std::vector<RIO_BUFFERID> m_ids;
    };

    struct RioState
    {
        RioState(size_t total, uint32_t poolCount) :
            m_sendLeased((static_cast<size_t>(poolCount) + c_bitsPerWord - 1) / c_bitsPerWord, 0),
            m_sendFree{poolCount},
            m_ids{total}
        {
            // padding bits past the pool are preset to leased so a search can never return them
            if (const uint32_t usedBits = poolCount % c_bitsPerWord; usedBits != 0)
            {
                m_sendLeased.back() = ~((uint64_t{1} << usedBits) - 1);
            }
        }

        std::vector<uint64_t> m_sendLeased; // 1 bit per send-pool ID: set while leased
        uint32_t m_sendFree = 0;
        size_t m_sendCursor = 0; // word index where the next search starts // NOLINT(clang-diagnostic-padded): padding is the minimum for this member order
        RioRegistrations m_ids;  // declared last: deregisters before the bitmap is freed
    };

    struct NoRioState
    {
        NoRioState(size_t, uint32_t) noexcept
        {
        }
    };

    static const ctsIoPatternSharedBuffers& ValidateSharedBuffers(
        const ctsIoPatternSharedBuffers& shared, uint32_t receiveCount, const char* connectionId) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(!connectionId, "ctsIoPatternBufferPolicy: null connection ID storage");
        CTS_FAIL_FAST_IF_MSG(!shared.m_sendBuffer, "ctsIoPatternBufferPolicy: null send buffer");
        CTS_FAIL_FAST_IF_MSG(shared.m_maxBufferSize == 0, "ctsIoPatternBufferPolicy: zero max buffer size");
        CTS_FAIL_FAST_IF_MSG(
            static_cast<uint64_t>(ctsIoPatternSharedBuffers::c_patternOffsetLimit) + shared.m_maxBufferSize > shared.m_sharedBufferSize,
            "ctsIoPatternBufferPolicy: shared buffer size (%u) is smaller than 0x10000 + max buffer size (%u)",
            shared.m_sharedBufferSize, shared.m_maxBufferSize);
        CTS_FAIL_FAST_IF_MSG(
            c_sharedReceive && receiveCount > 0 && !shared.m_receiveBuffer,
            "ctsIoPatternBufferPolicy: null shared receive buffer");
        return shared;
    }

    // the one place left that makes the read-only send buffer writable-typed:
    // RIORegisterBuffer takes char* (task leases go through ctsTask::SetSendBuffer)
    // the bytes are never written through a send lease (contract section 9.3)
    [[nodiscard]] char* SendBufferForApi() const noexcept
    {
        return const_cast<char*>(m_shared.m_sendBuffer); // NOLINT(cppcoreguidelines-pro-type-const-cast)
    }

    [[nodiscard]] uint32_t ReceiveSlotLength() const noexcept
    {
        return c_sharedReceive ? m_shared.m_sharedBufferSize : m_shared.m_maxBufferSize;
    }

    [[nodiscard]] size_t ConnectionIdIndex() const noexcept
    {
        return m_receiveSlots.size();
    }

    [[nodiscard]] size_t CompletionIndex() const noexcept
    {
        return m_receiveSlots.size() + 1;
    }

    [[nodiscard]] size_t SendPoolFirst() const noexcept
    {
        return m_receiveSlots.size() + 2;
    }

    void ReturnCompletion(const ctsTask& task) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            !m_finCompletionLeased || task.m_buffer != m_completionMessage.data(),
            "ctsIoPatternBufferPolicy::ReturnBuffer: completion storage is not leased (task %p)", &task);
        if constexpr (c_rio)
        {
            CTS_FAIL_FAST_IF_MSG(
                task.m_rioBufferid != m_rio.m_ids[CompletionIndex()],
                "ctsIoPatternBufferPolicy::ReturnBuffer: completion task has a foreign RIO buffer ID (task %p)", &task);
        }
        m_finCompletionLeased = false;
    }

    void ReturnReceive(const ctsTask& task) noexcept
    {
        uint32_t slot = 0;
        if constexpr (c_sharedReceive)
        {
            CTS_FAIL_FAST_IF_MSG(
                task.m_buffer != m_shared.m_receiveBuffer,
                "ctsIoPatternBufferPolicy::ReturnBuffer: Recv task is not the shared receive buffer (task %p)", &task);
            if constexpr (c_rio)
            {
                // exact: each slot has its own RIO buffer ID
                while (slot < m_receiveSlots.size() && m_rio.m_ids[slot] != task.m_rioBufferid)
                {
                    ++slot;
                }
                CTS_FAIL_FAST_IF_MSG(
                    slot == m_receiveSlots.size(),
                    "ctsIoPatternBufferPolicy::ReturnBuffer: Recv task has a foreign RIO buffer ID (task %p)", &task);
            }
            else
            {
                // slots are indistinguishable: exactly-once is a caller precondition; the lowest-index leased slot is freed
                while (slot < m_receiveSlots.size() && !m_receiveSlots[slot].m_leased)
                {
                    ++slot;
                }
                CTS_FAIL_FAST_IF_MSG(
                    slot == m_receiveSlots.size(),
                    "ctsIoPatternBufferPolicy::ReturnBuffer: Recv returned with no receive leased (task %p)", &task);
            }
        }
        else
        {
            // compare as integers: the task pointer may lie outside the private storage
            const auto base = reinterpret_cast<uintptr_t>(m_rawRecvBuffer.data());
            const auto address = reinterpret_cast<uintptr_t>(task.m_buffer);
            const uintptr_t distance = address - base;
            CTS_FAIL_FAST_IF_MSG(
                address < base ||
                distance % m_shared.m_maxBufferSize != 0 ||
                distance / m_shared.m_maxBufferSize >= m_receiveSlots.size(),
                "ctsIoPatternBufferPolicy::ReturnBuffer: Recv task is not a private receive slot (task %p)", &task);
            slot = static_cast<uint32_t>(distance / m_shared.m_maxBufferSize);
            if constexpr (c_rio)
            {
                CTS_FAIL_FAST_IF_MSG(
                    task.m_rioBufferid != m_rio.m_ids[slot],
                    "ctsIoPatternBufferPolicy::ReturnBuffer: Recv task RIO buffer ID does not match its slot (task %p)", &task);
            }
        }

        CTS_FAIL_FAST_IF_MSG(
            !m_receiveSlots[slot].m_leased,
            "ctsIoPatternBufferPolicy::ReturnBuffer: receive slot (%u) is not leased (task %p)", slot, &task);
        m_receiveSlots[slot].m_leased = false;
    }

    // requires m_sendFree > 0; returns the bit index in the send pool
    [[nodiscard]] size_t AcquireSendBit() noexcept
        requires c_rio
    {
        auto& leased = m_rio.m_sendLeased;
        const size_t wordCount = leased.size();
        // starts at m_sendCursor (always < wordCount) and wraps by compare: no per-word division
        size_t word = m_rio.m_sendCursor;
        for (size_t searched = 0; searched < wordCount; ++searched)
        {
            if (leased[word] != (std::numeric_limits<uint64_t>::max)())
            {
                const auto bit = static_cast<uint32_t>(std::countr_one(leased[word]));
                leased[word] |= uint64_t{1} << bit;
                --m_rio.m_sendFree;
                m_rio.m_sendCursor = word;
                return word * c_bitsPerWord + bit;
            }
            if (++word == wordCount)
            {
                word = 0;
            }
        }
        CTS_FAIL_FAST_MSG("ctsIoPatternBufferPolicy: send pool free count (%u) with no free ID", m_rio.m_sendFree);
    }

    void ReturnSendId(RIO_BUFFERID id) noexcept
        requires c_rio
    {
        const size_t index = m_rio.m_ids.Find(SendPoolFirst(), id);
        CTS_FAIL_FAST_IF_MSG(index == c_npos, "ctsIoPatternBufferPolicy::ReturnBuffer: Send RIO buffer ID (%p) is not in the send pool", id);
        auto& word = m_rio.m_sendLeased[index / c_bitsPerWord];
        const uint64_t mask = uint64_t{1} << (index % c_bitsPerWord);
        CTS_FAIL_FAST_IF_MSG((word & mask) == 0, "ctsIoPatternBufferPolicy::ReturnBuffer: Send RIO buffer ID (%p) is not leased", id);
        word &= ~mask;
        ++m_rio.m_sendFree;
    }

    // declaration order is destruction order in reverse: m_rio must stay last
    // (members are otherwise ordered by alignment so none pads ahead of another)
    ctsIoPatternSharedBuffers m_shared;
    char* m_connectionId = nullptr;
    // receive only: one contiguous block, every private ReceiveSlot::m_buffer points into it
    std::vector<char> m_rawRecvBuffer;
    // sized once at construction, never resized: acquire and return only flip m_leased
    const std::vector<ReceiveSlot> m_receiveSlots;
    // "DONE"; writable: the client "DONE" receive and the FIN receive write into it
    std::array<char, c_completionMessageSize> m_completionMessage{'D', 'O', 'N', 'E'};
    uint32_t m_sendOffset = 0;
    bool m_connectionIdLeased = false;
    bool m_finCompletionLeased = false;
    // this must be last: every RIO registration must be deregistered before any registered storage is freed
    std::conditional_t<c_rio, RioState, NoRioState> m_rio; // NOLINT(clang-diagnostic-padded): padding is the minimum for this member order
};
} // namespace ctsTraffic
