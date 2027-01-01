/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// ReSharper disable CppInconsistentNaming
#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <optional>
#include <vector>

#include "ctsIOTask.hpp"
#include "ctsStatistics.hpp"
#include "ctsConfig.h"
#include "ctsIOPatternBufferPolicy.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

#include "..\ctsStressSupport.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

///
/// Fakes
///
namespace ctsTraffic::ctsConfig
{
ctsConfigSettings* g_configSettings;

void PrintDebug(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
{
}

void PrintException(const std::exception&) noexcept
{
}

void __cdecl PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
{
}

bool ShutdownCalled() noexcept
{
    return false;
}

uint32_t ConsoleVerbosity() noexcept
{
    return 0;
}
}

///
/// Allocation ledger: test-only replacement of the global allocation functions.
/// Records allocations and frees only on the thread that armed it, only while armed,
/// into fixed-capacity storage so recording never allocates.
///
namespace ledger
{
constexpr size_t c_capacity = 16384;

struct Entry
{
    const char* m_ptr;
    size_t m_size;
    uint64_t m_allocSeq;
    uint64_t m_freeSeq; // 0 while live
};

Entry g_entries[c_capacity]{};
size_t g_entryCount = 0;
size_t g_allocations = 0;
size_t g_frees = 0;
bool g_overflow = false;
std::atomic<DWORD> g_armedThread{0};
// shared event counter: every ledger event and every fake RIO call increments it
uint64_t g_seq = 0;

bool IsArmedHere() noexcept
{
    const DWORD armed = g_armedThread.load();
    return armed != 0 && armed == GetCurrentThreadId();
}

void Arm() noexcept
{
    g_armedThread.store(GetCurrentThreadId());
}

void Disarm() noexcept
{
    g_armedThread.store(0);
}

void Reset() noexcept
{
    Disarm();
    g_entryCount = 0;
    g_allocations = 0;
    g_frees = 0;
    g_overflow = false;
    g_seq = 0;
}

void OnAllocate(const void* ptr, size_t size) noexcept
{
    ++g_seq;
    ++g_allocations;
    if (g_entryCount == c_capacity)
    {
        g_overflow = true;
        return;
    }
    g_entries[g_entryCount++] = Entry{.m_ptr = static_cast<const char*>(ptr), .m_size = size, .m_allocSeq = g_seq, .m_freeSeq = 0};
}

void OnFree(const void* ptr) noexcept
{
    ++g_seq;
    ++g_frees;
    for (size_t i = g_entryCount; i > 0; --i)
    {
        Entry& entry = g_entries[i - 1];
        if (entry.m_ptr == ptr && entry.m_freeSeq == 0)
        {
            entry.m_freeSeq = g_seq;
            return;
        }
    }
}

// the latest allocation made before 'beforeSeq' whose block contains [begin, begin + length)
const Entry* FindContaining(const char* begin, size_t length, uint64_t beforeSeq) noexcept
{
    const auto first = reinterpret_cast<uintptr_t>(begin);
    for (size_t i = g_entryCount; i > 0; --i)
    {
        const Entry& entry = g_entries[i - 1];
        const auto blockFirst = reinterpret_cast<uintptr_t>(entry.m_ptr);
        if (entry.m_allocSeq < beforeSeq && first >= blockFirst && first + length <= blockFirst + entry.m_size)
        {
            return &entry;
        }
    }
    return nullptr;
}
}

void* __CRTDECL operator new(size_t size)
{
    void* const ptr = std::malloc(size == 0 ? 1 : size);
    if (!ptr)
    {
        throw std::bad_alloc{};
    }
    if (ledger::IsArmedHere())
    {
        ledger::OnAllocate(ptr, size);
    }
    return ptr;
}

void* __CRTDECL operator new[](size_t size)
{
    return ::operator new(size);
}

void __CRTDECL operator delete(void* ptr) noexcept
{
    if (ptr && ledger::IsArmedHere())
    {
        ledger::OnFree(ptr);
    }
    std::free(ptr);
}

void __CRTDECL operator delete(void* ptr, size_t) noexcept
{
    ::operator delete(ptr);
}

void __CRTDECL operator delete[](void* ptr) noexcept
{
    ::operator delete(ptr);
}

void __CRTDECL operator delete[](void* ptr, size_t) noexcept
{
    ::operator delete(ptr);
}

///
/// RIO fakes, installed into g_configSettings->rioFunctions for the whole test class.
/// They never allocate and never throw (they run inside noexcept destructors);
/// problems are counted and asserted by the test afterward.
///
namespace rio
{
// room for a send pool spanning three bitmap words (B25); a power of two, so MakeId stays distinct for every k
constexpr size_t c_capacity = 256;
constexpr size_t c_noFailure = SIZE_MAX;

struct Registration
{
    uint64_t m_seq;
    RIO_BUFFERID m_id;
    const char* m_buffer;
    DWORD m_length;
    bool m_deregistered;
};

struct Deregistration
{
    uint64_t m_seq;
    RIO_BUFFERID m_id;
};

Registration g_registrations[c_capacity]{};
size_t g_registrationCount = 0;
Deregistration g_deregistrations[c_capacity]{};
size_t g_deregistrationCount = 0;
size_t g_registerCalls = 0;
size_t g_failAt = c_noFailure;
size_t g_errors = 0;
size_t g_lifetimeChecks = 0;
size_t g_lifetimeViolations = 0;

LPFN_RIOREGISTERBUFFER g_originalRegister = nullptr;
LPFN_RIODEREGISTERBUFFER g_originalDeregister = nullptr;

void Reset() noexcept
{
    g_registrationCount = 0;
    g_deregistrationCount = 0;
    g_registerCalls = 0;
    g_failAt = c_noFailure;
    g_errors = 0;
    g_lifetimeChecks = 0;
    g_lifetimeViolations = 0;
}

// distinct, non-zero, and not monotonic in k, so the policy's sort of the send pool is exercised
RIO_BUFFERID MakeId(size_t k) noexcept
{
    return reinterpret_cast<RIO_BUFFERID>(static_cast<uintptr_t>(0x1000 + ((k * 7) % c_capacity + 1) * 0x10));
}

RIO_BUFFERID PASCAL FakeRegister(PCHAR buffer, DWORD length) noexcept
{
    ++ledger::g_seq;
    const size_t call = g_registerCalls++;
    if (call == g_failAt)
    {
        WSASetLastError(WSAENOBUFS);
        return RIO_INVALID_BUFFERID;
    }
    if (g_registrationCount == c_capacity)
    {
        ++g_errors;
        WSASetLastError(WSAENOBUFS);
        return RIO_INVALID_BUFFERID;
    }

    const RIO_BUFFERID id = MakeId(g_registrationCount);
    g_registrations[g_registrationCount++] = Registration{.m_seq = ledger::g_seq, .m_id = id, .m_buffer = buffer, .m_length = length, .m_deregistered = false};
    return id;
}

VOID PASCAL FakeDeregister(RIO_BUFFERID id) noexcept
{
    ++ledger::g_seq;
    const uint64_t seq = ledger::g_seq;
    if (g_deregistrationCount == c_capacity)
    {
        ++g_errors;
        return;
    }
    g_deregistrations[g_deregistrationCount++] = Deregistration{.m_seq = seq, .m_id = id};

    Registration* registration = nullptr;
    for (size_t i = 0; i < g_registrationCount; ++i)
    {
        if (g_registrations[i].m_id == id)
        {
            registration = &g_registrations[i];
            break;
        }
    }
    if (!registration || registration->m_deregistered)
    {
        // never registered, or deregistered twice
        ++g_errors;
        return;
    }
    registration->m_deregistered = true;

    // the lifetime check: storage that the registration covers must still be live
    if (const auto* entry = ledger::FindContaining(registration->m_buffer, registration->m_length, registration->m_seq))
    {
        ++g_lifetimeChecks;
        if (entry->m_freeSeq != 0)
        {
            ++g_lifetimeViolations;
        }
    }
}

const Registration* Find(RIO_BUFFERID id) noexcept
{
    for (size_t i = 0; i < g_registrationCount; ++i)
    {
        if (g_registrations[i].m_id == id)
        {
            return &g_registrations[i];
        }
    }
    return nullptr;
}
}

///
/// End of Fakes
///

using namespace ctsTraffic;

// B19: explicit instantiation of all four buffer compositions
template class ctsTraffic::ctsIoPatternBufferPolicy<ctsTraffic::ctsIoPatternReceiveShared, ctsTraffic::ctsIoPatternBuffersHeap>;
template class ctsTraffic::ctsIoPatternBufferPolicy<ctsTraffic::ctsIoPatternReceiveShared, ctsTraffic::ctsIoPatternBuffersRio>;
template class ctsTraffic::ctsIoPatternBufferPolicy<ctsTraffic::ctsIoPatternReceivePrivate, ctsTraffic::ctsIoPatternBuffersHeap>;
template class ctsTraffic::ctsIoPatternBufferPolicy<ctsTraffic::ctsIoPatternReceivePrivate, ctsTraffic::ctsIoPatternBuffersRio>;

namespace ctsUnitTest
{
constexpr uint32_t c_patternSize = 0x10000;
constexpr uint32_t c_maxBufferSize = 64;
constexpr uint32_t c_sharedSize = c_patternSize + c_maxBufferSize;
constexpr uint32_t c_sendIdCount = 3;
constexpr uint32_t c_receiveCount = 2;

using SharedHeap = ctsIoPatternBufferPolicy<ctsIoPatternReceiveShared, ctsIoPatternBuffersHeap>;
using SharedRio = ctsIoPatternBufferPolicy<ctsIoPatternReceiveShared, ctsIoPatternBuffersRio>;
using PrivateHeap = ctsIoPatternBufferPolicy<ctsIoPatternReceivePrivate, ctsIoPatternBuffersHeap>;
using PrivateRio = ctsIoPatternBufferPolicy<ctsIoPatternReceivePrivate, ctsIoPatternBuffersRio>;

static_assert(SharedHeap::c_sharedReceive && !SharedHeap::c_rio);
static_assert(SharedRio::c_sharedReceive && SharedRio::c_rio);
static_assert(!PrivateHeap::c_sharedReceive && !PrivateHeap::c_rio);
static_assert(!PrivateRio::c_sharedReceive && PrivateRio::c_rio);

// the send pattern: 16-bit little-endian counters, repeated every 0x10000 bytes
void FillPattern(char* buffer, size_t size) noexcept
{
    for (size_t i = 0; i < size; ++i)
    {
        const size_t offset = i % c_patternSize;
        const auto value = static_cast<uint16_t>(offset / 2);
        buffer[i] = static_cast<char>(offset % 2 == 0 ? value & 0xff : value >> 8);
    }
}

// test-owned borrowed storage; outlives every policy built over it
struct TestBuffers
{
    std::vector<char> m_send = std::vector<char>(c_sharedSize);
    std::vector<char> m_receive = std::vector<char>(c_sharedSize);
    char m_connectionId[ctsStatistics::ConnectionIdLength]{};
    ctsIoPatternSharedBuffers m_shared{};

    TestBuffers()
    {
        FillPattern(m_send.data(), m_send.size());
        m_shared.m_sendBuffer = m_send.data();
        m_shared.m_receiveBuffer = m_receive.data();
        m_shared.m_sharedBufferSize = c_sharedSize;
        m_shared.m_maxBufferSize = c_maxBufferSize;
        m_shared.m_rioSendIdCount = c_sendIdCount;
    }

    TestBuffers(const TestBuffers&) = delete;
    TestBuffers& operator=(const TestBuffers&) = delete;
    TestBuffers(TestBuffers&&) = delete;
    TestBuffers& operator=(TestBuffers&&) = delete;
};

void AssertSame(const void* expected, const void* actual, const wchar_t* message)
{
    Assert::IsTrue(expected == actual, message);
}

template <typename Policy>
ctsTask MustAcquire(Policy& policy, ctsTaskAction action, uint32_t length = c_maxBufferSize)
{
    const std::optional<ctsTask> task = policy.AcquireDataBuffer(action, length);
    Assert::IsTrue(task.has_value(), L"AcquireDataBuffer returned no-resource");
    return *task;
}

bool IsPoolId(const TestBuffers& buffers, RIO_BUFFERID id) noexcept
{
    const auto* registration = rio::Find(id);
    return registration && registration->m_buffer == buffers.m_send.data() && registration->m_length == c_sharedSize;
}

RIO_BUFFERID RegisteredIdFor(const char* buffer, DWORD length)
{
    // newest live registration first: earlier policies in the same test may have registered the same stack address
    for (size_t i = rio::g_registrationCount; i-- > 0;)
    {
        if (!rio::g_registrations[i].m_deregistered && rio::g_registrations[i].m_buffer == buffer && rio::g_registrations[i].m_length == length)
        {
            return rio::g_registrations[i].m_id;
        }
    }
    Assert::Fail(L"no registration for the buffer");
}

// the completion storage is only observable through its lease
template <typename Policy>
char* CompletionStorage(Policy& policy) noexcept
{
    const ctsTask lease = policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Send);
    policy.ReturnBuffer(lease);
    return lease.m_buffer;
}

template <typename Policy>
void AssertControlLeases(Policy& policy, const TestBuffers& buffers)
{
    const char* const completionStorage = CompletionStorage(policy);
    for (const auto action : {ctsTaskAction::Send, ctsTaskAction::Recv})
    {
        const ctsTask id = policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, action);
        AssertSame(buffers.m_connectionId, id.m_buffer, L"ID lease uses the borrowed ID storage");
        Assert::AreEqual(ctsStatistics::ConnectionIdLength, id.m_bufferLength);
        Assert::AreEqual(0u, id.m_bufferOffset);
        Assert::IsTrue(id.m_bufferType == ctsTask::BufferType::TcpConnectionId, L"ID lease type");
        Assert::IsTrue(id.m_ioAction == action, L"ID lease action");
        policy.ReturnBuffer(id);

        const ctsTask completion = policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, action);
        Assert::AreEqual(4u, completion.m_bufferLength);
        Assert::AreEqual(0u, completion.m_bufferOffset);
        Assert::IsTrue(completion.m_bufferType == ctsTask::BufferType::CompletionMessage, L"completion lease type");
        Assert::IsTrue(completion.m_ioAction == action, L"completion lease action");
        policy.ReturnBuffer(completion);
        AssertSame(completionStorage, completion.m_buffer, L"completion lease uses the completion storage");
    }

    const ctsTask fin = policy.AcquireControlBuffer(ctsIoPatternBufferRole::FinReceive, ctsTaskAction::Recv);
    Assert::AreEqual(4u, fin.m_bufferLength);
    Assert::IsTrue(fin.m_bufferType == ctsTask::BufferType::Static, L"FIN lease type");
    Assert::IsTrue(fin.m_ioAction == ctsTaskAction::Recv, L"FIN lease action");
    policy.ReturnBuffer(fin);
    AssertSame(completionStorage, fin.m_buffer, L"FIN lease uses the completion storage");
}

// B1
template <typename Policy>
void ReceiveSlotsAreDistinctOrShared()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    const ctsTask first = MustAcquire(policy, ctsTaskAction::Recv);
    const ctsTask second = MustAcquire(policy, ctsTaskAction::Recv);
    for (const ctsTask* task : {&first, &second})
    {
        Assert::IsTrue(task->m_ioAction == ctsTaskAction::Recv, L"receive action");
        Assert::IsTrue(task->m_bufferType == ctsTask::BufferType::Dynamic, L"receive type is Dynamic");
        Assert::AreEqual(0u, task->m_bufferOffset);
        Assert::AreEqual(c_maxBufferSize, task->m_bufferLength);
    }

    if constexpr (Policy::c_sharedReceive)
    {
        AssertSame(buffers.m_receive.data(), first.m_buffer, L"shared receive uses the receive sink");
        AssertSame(buffers.m_receive.data(), second.m_buffer, L"shared receive uses the receive sink");
    }
    else
    {
        const auto a = reinterpret_cast<uintptr_t>(first.m_buffer);
        const auto b = reinterpret_cast<uintptr_t>(second.m_buffer);
        Assert::IsTrue(a + c_maxBufferSize <= b || b + c_maxBufferSize <= a, L"private slots must not overlap");
        for (const auto slot : {a, b})
        {
            const auto sink = reinterpret_cast<uintptr_t>(buffers.m_receive.data());
            const auto send = reinterpret_cast<uintptr_t>(buffers.m_send.data());
            Assert::IsTrue(slot + c_maxBufferSize <= sink || slot >= sink + c_sharedSize, L"private slot is outside the shared sink");
            Assert::IsTrue(slot + c_maxBufferSize <= send || slot >= send + c_sharedSize, L"private slot is outside the send buffer");
        }
    }

    policy.ReturnBuffer(second);
    policy.ReturnBuffer(first);
}

// every receive slot leased: the next Recv acquisition reports no-resource (the engine posts fewer receives);
// a returned slot is leased again, and the exhaustion does not touch the Send pool
template <typename Policy>
void ReceivePoolExhaustionGivesNoResourceUntilASlotReturns()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    ctsTask leases[c_receiveCount];
    for (auto& lease : leases)
    {
        lease = MustAcquire(policy, ctsTaskAction::Recv);
    }
    Assert::IsFalse(policy.AcquireDataBuffer(ctsTaskAction::Recv, c_maxBufferSize).has_value(), L"every receive slot is leased");
    Assert::IsFalse(policy.AcquireDataBuffer(ctsTaskAction::Recv, c_maxBufferSize).has_value(), L"still exhausted");
    const ctsTask send = MustAcquire(policy, ctsTaskAction::Send);
    policy.ReturnBuffer(send);

    policy.ReturnBuffer(leases[1]);
    const ctsTask again = MustAcquire(policy, ctsTaskAction::Recv);
    AssertSame(leases[1].m_buffer, again.m_buffer, L"the returned slot is the one leased again");
    Assert::IsFalse(policy.AcquireDataBuffer(ctsTaskAction::Recv, c_maxBufferSize).has_value(), L"exhausted again");

    policy.ReturnBuffer(again);
    policy.ReturnBuffer(leases[0]);
}

// B2
template <typename Policy>
void ConnectionIdLeaseIsExact()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
    for (const auto action : {ctsTaskAction::Send, ctsTaskAction::Recv})
    {
        const ctsTask task = policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, action);
        AssertSame(buffers.m_connectionId, task.m_buffer, L"exact borrowed pointer");
        Assert::AreEqual(ctsStatistics::ConnectionIdLength, task.m_bufferLength);
        Assert::AreEqual(37u, task.m_bufferLength);
        Assert::AreEqual(0u, task.m_bufferOffset);
        Assert::IsTrue(task.m_bufferType == ctsTask::BufferType::TcpConnectionId, L"TcpConnectionId type");
        Assert::IsTrue(task.m_ioAction == action, L"action");
        if constexpr (Policy::c_rio)
        {
            Assert::IsTrue(task.m_rioBufferid == RegisteredIdFor(buffers.m_connectionId, ctsStatistics::ConnectionIdLength), L"ID lease carries the ID registration");
        }
        policy.ReturnBuffer(task);
    }
}

// B3
template <typename Policy>
void CompletionStorageHoldsDoneAndIsWritable()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    const char* const completion = CompletionStorage(policy);
    Assert::IsNotNull(completion);
    Assert::AreEqual(0, std::memcmp(completion, "DONE", 4), L"completion storage holds DONE");
    AssertSame(completion, CompletionStorage(policy), L"completion storage is stable");
    Assert::IsFalse(completion == buffers.m_receive.data(), L"completion storage is not the shared sink");

    const auto assertCompletionId = [&completion](const ctsTask& task) {
        if constexpr (Policy::c_rio)
        {
            Assert::IsTrue(task.m_rioBufferid == RegisteredIdFor(completion, 4), L"completion RIO ID");
        }
        else
        {
            UNREFERENCED_PARAMETER(task);
            UNREFERENCED_PARAMETER(completion);
        }
    };

    const ctsTask send = policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Send);
    AssertSame(completion, send.m_buffer, L"DONE send uses the completion storage");
    Assert::AreEqual(4u, send.m_bufferLength);
    Assert::IsTrue(send.m_bufferType == ctsTask::BufferType::CompletionMessage, L"CompletionMessage type");
    assertCompletionId(send);
    policy.ReturnBuffer(send);

    const ctsTask receive = policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Recv);
    AssertSame(completion, receive.m_buffer, L"DONE receive uses the completion storage");
    Assert::IsTrue(receive.m_bufferType == ctsTask::BufferType::CompletionMessage, L"CompletionMessage type");
    assertCompletionId(receive);
    std::memcpy(receive.m_buffer, "ABCD", 4);
    policy.ReturnBuffer(receive);
    Assert::AreEqual(0, std::memcmp(CompletionStorage(policy), "ABCD", 4), L"bytes received show up in the completion storage");

    const ctsTask fin = policy.AcquireControlBuffer(ctsIoPatternBufferRole::FinReceive, ctsTaskAction::Recv);
    AssertSame(completion, fin.m_buffer, L"FIN receive uses the completion storage");
    Assert::AreEqual(4u, fin.m_bufferLength);
    Assert::AreEqual(0u, fin.m_bufferOffset);
    Assert::IsTrue(fin.m_bufferType == ctsTask::BufferType::Static, L"FIN receive type is Static");
    assertCompletionId(fin);
    std::memcpy(fin.m_buffer, "WXYZ", 4);
    policy.ReturnBuffer(fin);
    Assert::AreEqual(0, std::memcmp(CompletionStorage(policy), "WXYZ", 4), L"FIN bytes show up in the completion storage");
}

// B4
template <typename Policy>
void SendPointsIntoTheSendBuffer()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    uint32_t expectedOffset = 0;
    for (const uint32_t length : {c_maxBufferSize, 10u, 1u})
    {
        const ctsTask send = MustAcquire(policy, ctsTaskAction::Send, length);
        AssertSame(buffers.m_send.data(), send.m_buffer, L"send uses the send buffer");
        Assert::AreEqual(expectedOffset, send.m_bufferOffset);
        Assert::AreEqual(length, send.m_bufferLength);
        Assert::IsTrue(send.m_ioAction == ctsTaskAction::Send, L"send action");
        if constexpr (Policy::c_rio)
        {
            Assert::IsTrue(send.m_bufferType == ctsTask::BufferType::Dynamic, L"RIO send is Dynamic");
            Assert::IsTrue(IsPoolId(buffers, send.m_rioBufferid), L"RIO send carries a send-pool ID");
        }
        else
        {
            Assert::IsTrue(send.m_bufferType == ctsTask::BufferType::Static, L"heap send is Static");
        }
        policy.ReturnBuffer(send);
        expectedOffset += length;
    }
}

// B5
template <typename Policy>
void HeapCompositionWorksOverReadOnlySendBuffer()
{
    TestBuffers buffers;
    auto* const readOnly = static_cast<char*>(VirtualAlloc(nullptr, c_sharedSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    Assert::IsNotNull(readOnly);
    const auto freeOnExit = wil::scope_exit([&] { VirtualFree(readOnly, 0, MEM_RELEASE); });
    FillPattern(readOnly, c_sharedSize);
    DWORD oldProtection{};
    Assert::IsTrue(!!VirtualProtect(readOnly, c_sharedSize, PAGE_READONLY, &oldProtection));

    ctsIoPatternSharedBuffers shared{buffers.m_shared};
    shared.m_sendBuffer = readOnly;
    {
        Policy policy{shared, c_receiveCount, buffers.m_connectionId};
        for (uint32_t i = 0; i < 8; ++i)
        {
            const ctsTask send = MustAcquire(policy, ctsTaskAction::Send);
            AssertSame(readOnly, send.m_buffer, L"send uses the read-only buffer");
            policy.ReturnBuffer(send);
        }
        const ctsTask receive = MustAcquire(policy, ctsTaskAction::Recv);
        policy.ReturnBuffer(receive);
        AssertControlLeases(policy, buffers);
    }

    MEMORY_BASIC_INFORMATION info{};
    Assert::IsTrue(VirtualQuery(readOnly, &info, sizeof info) != 0);
    Assert::AreEqual(static_cast<DWORD>(PAGE_READONLY), info.Protect, L"the send buffer is still read-only");
    Assert::AreEqual(0, std::memcmp(readOnly, buffers.m_send.data(), c_sharedSize), L"the send buffer is unchanged");
}

// B6
template <typename Policy>
void SendOffsetsAdvanceAndWrap()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    uint32_t expected = 0;
    while (expected < 0xFFC0)
    {
        const ctsTask send = MustAcquire(policy, ctsTaskAction::Send, c_maxBufferSize);
        Assert::AreEqual(expected, send.m_bufferOffset);
        policy.ReturnBuffer(send);
        expected += c_maxBufferSize;
    }
    const ctsTask toFff0 = MustAcquire(policy, ctsTaskAction::Send, 0x30);
    Assert::AreEqual(0xFFC0u, toFff0.m_bufferOffset);
    policy.ReturnBuffer(toFff0);

    const ctsTask wrapping = MustAcquire(policy, ctsTaskAction::Send, 0x20);
    Assert::AreEqual(0xFFF0u, wrapping.m_bufferOffset);
    Assert::AreEqual(0x20u, wrapping.m_bufferLength);
    policy.ReturnBuffer(wrapping);

    const ctsTask wrapped = MustAcquire(policy, ctsTaskAction::Send, 0x20);
    Assert::AreEqual(0x10u, wrapped.m_bufferOffset, L"0xFFF0 + 0x20 wraps to 0x10");
    policy.ReturnBuffer(wrapped);
}

// B7 (receive): every slot is handed out at most once while leased, a returned slot is acquirable
// again, and acquire always picks the lowest-index free slot
template <typename Policy>
void ReceiveRecyclingIsExactLowestFirst()
{
    constexpr uint32_t slotCount = 4;
    TestBuffers buffers;
    const size_t firstRegistration = rio::g_registrationCount;
    Policy policy{buffers.m_shared, slotCount, buffers.m_connectionId};

    // slot i: the shared sink or the i-th private span; RIO slot i carries the policy's i-th registration
    // private slot i's span is recorded from the fresh index-order pass, so every later check names the exact slot
    std::array<const char*, slotCount> slotBuffer{};
    const auto assertIsSlot = [&](const ctsTask& task, uint32_t slot, const wchar_t* message) {
        Assert::IsTrue(task.m_ioAction == ctsTaskAction::Recv, message);
        Assert::IsTrue(slot < slotCount, message);
        if constexpr (Policy::c_sharedReceive)
        {
            AssertSame(buffers.m_receive.data(), task.m_buffer, message);
        }
        else
        {
            AssertSame(slotBuffer[slot], task.m_buffer, message);
        }
        if constexpr (Policy::c_rio)
        {
            Assert::IsTrue(rio::g_registrations[firstRegistration + slot].m_id == task.m_rioBufferid, message);
            if constexpr (!Policy::c_sharedReceive)
            {
                AssertSame(rio::g_registrations[firstRegistration + slot].m_buffer, task.m_buffer, message);
            }
        }
    };

    std::array<ctsTask, slotCount> leased{};
    for (uint32_t slot = 0; slot < slotCount; ++slot)
    {
        leased[slot] = MustAcquire(policy, ctsTaskAction::Recv);
        if constexpr (!Policy::c_sharedReceive)
        {
            slotBuffer[slot] = leased[slot].m_buffer;
        }
        assertIsSlot(leased[slot], slot, L"a fresh policy hands out slots in index order");
    }
    if constexpr (!Policy::c_sharedReceive)
    {
        for (uint32_t slot = 1; slot < slotCount; ++slot)
        {
            AssertSame(leased[0].m_buffer + static_cast<size_t>(slot) * c_maxBufferSize, leased[slot].m_buffer, L"private slot i is the i-th span");
        }
    }
    for (uint32_t i = 0; i < slotCount; ++i)
    {
        for (uint32_t j = i + 1; j < slotCount; ++j)
        {
            if constexpr (Policy::c_rio)
            {
                Assert::IsTrue(leased[i].m_rioBufferid != leased[j].m_rioBufferid, L"no slot ID is leased twice");
            }
            if constexpr (!Policy::c_sharedReceive)
            {
                Assert::IsTrue(leased[i].m_buffer != leased[j].m_buffer, L"no private slot is leased twice");
            }
        }
    }

    // return 1 then 3: most-recently-returned-first would reissue 3; lowest-index-first reissues 1
    policy.ReturnBuffer(leased[1]);
    policy.ReturnBuffer(leased[3]);
    leased[1] = MustAcquire(policy, ctsTaskAction::Recv);
    assertIsSlot(leased[1], 1, L"the lowest-index free slot is reacquired first, not the most recently returned");
    leased[3] = MustAcquire(policy, ctsTaskAction::Recv);
    assertIsSlot(leased[3], 3, L"then the next free slot");

    // return 3 then 1: first-returned-first would reissue 3; lowest-index-first reissues 1
    policy.ReturnBuffer(leased[3]);
    policy.ReturnBuffer(leased[1]);
    leased[1] = MustAcquire(policy, ctsTaskAction::Recv);
    assertIsSlot(leased[1], 1, L"the lowest-index free slot is reacquired first, not the first returned");
    leased[3] = MustAcquire(policy, ctsTaskAction::Recv);
    assertIsSlot(leased[3], 3, L"then the next free slot");

    // a single returned slot is the one reissued
    policy.ReturnBuffer(leased[2]);
    leased[2] = MustAcquire(policy, ctsTaskAction::Recv);
    assertIsSlot(leased[2], 2, L"the only free slot is reissued");

    // return everything in a scrambled order; the same slots come back, lowest index first
    for (const uint32_t slot : {2u, 0u, 3u, 1u})
    {
        policy.ReturnBuffer(leased[slot]);
    }
    for (uint32_t slot = 0; slot < slotCount; ++slot)
    {
        leased[slot] = MustAcquire(policy, ctsTaskAction::Recv);
        assertIsSlot(leased[slot], slot, L"after a full return the same slots are reissued in index order");
    }
    for (const auto& task : leased)
    {
        policy.ReturnBuffer(task);
    }
}

// B7 (RIO send)
template <typename Policy>
void RioSendRecyclingIsExact()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    const ctsTask a = MustAcquire(policy, ctsTaskAction::Send);
    const ctsTask b = MustAcquire(policy, ctsTaskAction::Send);
    const ctsTask c = MustAcquire(policy, ctsTaskAction::Send);
    policy.ReturnBuffer(a);
    const ctsTask again = MustAcquire(policy, ctsTaskAction::Send);
    Assert::IsTrue(a.m_rioBufferid == again.m_rioBufferid, L"the only free pool ID is reissued");
    policy.ReturnBuffer(again);
    policy.ReturnBuffer(b);
    policy.ReturnBuffer(c);
}

// B8
template <typename Policy>
void RioPoolExhaustsAndRecovers()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    std::array<ctsTask, c_sendIdCount> sends{};
    for (auto& send : sends)
    {
        send = MustAcquire(policy, ctsTaskAction::Send);
    }
    Assert::IsFalse(policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize).has_value(), L"exhausted pool gives no-resource");
    Assert::IsFalse(policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize).has_value(), L"still exhausted");

    policy.ReturnBuffer(sends[1]);
    sends[1] = MustAcquire(policy, ctsTaskAction::Send);
    Assert::IsFalse(policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize).has_value(), L"exhausted again");
    for (const auto& send : sends)
    {
        policy.ReturnBuffer(send);
    }
}

template <typename Policy>
void HeapSendNeverExhausts()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
    for (uint32_t i = 0; i < 1000; ++i)
    {
        const auto send = policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize);
        Assert::IsTrue(send.has_value(), L"heap send never gives no-resource");
        policy.ReturnBuffer(*send);
    }
}

// B9
template <typename Policy>
void ReceiveRecovers()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
    const ctsTask a = MustAcquire(policy, ctsTaskAction::Recv);
    const ctsTask b = MustAcquire(policy, ctsTaskAction::Recv);
    policy.ReturnBuffer(a);
    const ctsTask c = MustAcquire(policy, ctsTaskAction::Recv);
    policy.ReturnBuffer(b);
    policy.ReturnBuffer(c);
    const ctsTask d = MustAcquire(policy, ctsTaskAction::Recv);
    const ctsTask e = MustAcquire(policy, ctsTaskAction::Recv);
    policy.ReturnBuffer(d);
    policy.ReturnBuffer(e);
}

// B10
template <typename Policy>
void OutstandingRioIdsAreDistinct()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    std::vector<ctsTask> leases;
    for (uint32_t i = 0; i < c_sendIdCount; ++i)
    {
        leases.push_back(MustAcquire(policy, ctsTaskAction::Send));
    }
    for (uint32_t i = 0; i < c_receiveCount; ++i)
    {
        leases.push_back(MustAcquire(policy, ctsTaskAction::Recv));
    }
    leases.push_back(policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, ctsTaskAction::Send));
    leases.push_back(policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Recv));

    for (size_t i = 0; i < leases.size(); ++i)
    {
        Assert::IsTrue(leases[i].m_rioBufferid != RIO_INVALID_BUFFERID, L"lease has a RIO ID");
        Assert::IsNotNull(rio::Find(leases[i].m_rioBufferid), L"lease ID was registered");
        for (size_t j = i + 1; j < leases.size(); ++j)
        {
            Assert::IsTrue(leases[i].m_rioBufferid != leases[j].m_rioBufferid, L"outstanding RIO IDs are pairwise distinct");
        }
    }
    for (const auto& lease : leases)
    {
        policy.ReturnBuffer(lease);
    }
}

// B11
template <typename Policy>
void ControlRolesCanBeReacquired()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
    for (int round = 0; round < 3; ++round)
    {
        AssertControlLeases(policy, buffers);
    }
    // the completion and FIN roles share one storage: alternate them
    policy.ReturnBuffer(policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Recv));
    policy.ReturnBuffer(policy.AcquireControlBuffer(ctsIoPatternBufferRole::FinReceive, ctsTaskAction::Recv));
    policy.ReturnBuffer(policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Send));
}

// B12: the engine stamps m_trackIo/m_expectedPatternOffset after acquisition, and a failed IO
// returns the task with no bytes transferred; the lease identity fields are unchanged
ctsTask AsErrorReturn(ctsTask task) noexcept
{
    task.m_trackIo = true;
    task.m_expectedPatternOffset = 0x1234;
    task.m_timeOffsetMilliseconds = 5;
    return task;
}

template <typename Policy>
void ErrorReturnRecyclesLikeSuccess()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    const ctsTask a = MustAcquire(policy, ctsTaskAction::Recv);
    const ctsTask b = MustAcquire(policy, ctsTaskAction::Recv);
    policy.ReturnBuffer(AsErrorReturn(a));
    const ctsTask again = MustAcquire(policy, ctsTaskAction::Recv);
    AssertSame(a.m_buffer, again.m_buffer, L"error-returned slot is reused");
    Assert::IsTrue(a.m_rioBufferid == again.m_rioBufferid, L"error-returned slot ID is reused");
    policy.ReturnBuffer(AsErrorReturn(again));
    policy.ReturnBuffer(AsErrorReturn(b));

    if constexpr (Policy::c_rio)
    {
        std::array<ctsTask, c_sendIdCount> sends{};
        for (auto& send : sends)
        {
            send = MustAcquire(policy, ctsTaskAction::Send);
        }
        policy.ReturnBuffer(AsErrorReturn(sends[2]));
        const ctsTask send = MustAcquire(policy, ctsTaskAction::Send);
        Assert::IsTrue(sends[2].m_rioBufferid == send.m_rioBufferid, L"error-returned pool ID is reused");
        policy.ReturnBuffer(AsErrorReturn(send));
        policy.ReturnBuffer(AsErrorReturn(sends[0]));
        policy.ReturnBuffer(AsErrorReturn(sends[1]));
    }
    else
    {
        policy.ReturnBuffer(AsErrorReturn(MustAcquire(policy, ctsTaskAction::Send)));
    }

    policy.ReturnBuffer(AsErrorReturn(policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, ctsTaskAction::Recv)));
    policy.ReturnBuffer(policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, ctsTaskAction::Recv));
    policy.ReturnBuffer(AsErrorReturn(policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Recv)));
    policy.ReturnBuffer(AsErrorReturn(policy.AcquireControlBuffer(ctsIoPatternBufferRole::FinReceive, ctsTaskAction::Recv)));
    policy.ReturnBuffer(policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Recv));
}

// B13
template <typename Policy>
void CapacityIsConstant()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
    const size_t expected = Policy::c_rio ? c_receiveCount + c_sendIdCount + 2 : 0u;
    Assert::AreEqual(expected, policy.Capacity());

    const ctsTask send = MustAcquire(policy, ctsTaskAction::Send);
    const ctsTask receive = MustAcquire(policy, ctsTaskAction::Recv);
    const ctsTask id = policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, ctsTaskAction::Send);
    Assert::AreEqual(expected, policy.Capacity(), L"unchanged with leases outstanding");
    policy.ReturnBuffer(id);
    policy.ReturnBuffer(receive);
    policy.ReturnBuffer(send);
    Assert::AreEqual(expected, policy.Capacity());
}

// B14
template <typename Policy>
void RegistrationOrderIsPoolThenCompletionIdThenReceives()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};

    Assert::AreEqual(size_t{c_receiveCount + 2 + c_sendIdCount}, rio::g_registrationCount);
    const auto& r = rio::g_registrations;
    if constexpr (Policy::c_sharedReceive)
    {
        for (uint32_t i = 0; i < c_receiveCount; ++i)
        {
            AssertSame(buffers.m_receive.data(), r[i].m_buffer, L"shared receive registers the sink");
            Assert::AreEqual(static_cast<DWORD>(c_sharedSize), r[i].m_length);
        }
    }
    else
    {
        for (uint32_t i = 0; i < c_receiveCount; ++i)
        {
            Assert::AreEqual(static_cast<DWORD>(c_maxBufferSize), r[i].m_length, L"private slot registers max bytes");
        }
        const auto a = reinterpret_cast<uintptr_t>(r[0].m_buffer);
        const auto b = reinterpret_cast<uintptr_t>(r[1].m_buffer);
        Assert::IsTrue(a + c_maxBufferSize <= b || b + c_maxBufferSize <= a, L"registered private slots do not overlap");
    }
    AssertSame(buffers.m_connectionId, r[c_receiveCount].m_buffer, L"then the ID");
    Assert::AreEqual(static_cast<DWORD>(ctsStatistics::ConnectionIdLength), r[c_receiveCount].m_length);
    AssertSame(CompletionStorage(policy), r[c_receiveCount + 1].m_buffer, L"then the completion");
    Assert::AreEqual(DWORD{4}, r[c_receiveCount + 1].m_length);
    for (uint32_t i = c_receiveCount + 2; i < c_receiveCount + 2 + c_sendIdCount; ++i)
    {
        AssertSame(buffers.m_send.data(), r[i].m_buffer, L"then each send-pool ID over the send buffer");
        Assert::AreEqual(static_cast<DWORD>(c_sharedSize), r[i].m_length);
    }

    // each receive lease carries its own slot's registration
    const ctsTask first = MustAcquire(policy, ctsTaskAction::Recv);
    const ctsTask second = MustAcquire(policy, ctsTaskAction::Recv);
    for (const ctsTask* task : {&first, &second})
    {
        const auto* registration = rio::Find(task->m_rioBufferid);
        Assert::IsNotNull(registration);
        Assert::IsTrue(registration < &r[c_receiveCount], L"receive lease ID is a receive-slot registration");
        AssertSame(registration->m_buffer, task->m_buffer, L"receive lease ID registers that lease's buffer");
    }
    Assert::IsTrue(first.m_rioBufferid != second.m_rioBufferid);
    policy.ReturnBuffer(first);
    policy.ReturnBuffer(second);
    Assert::AreEqual(size_t{0}, rio::g_deregistrationCount, L"nothing deregistered before destruction");
}

// B15
template <typename Policy>
void RegistrationFailureUnwindsInReverse(size_t failAt)
{
    TestBuffers buffers;
    rio::Reset();
    rio::g_failAt = failAt;

    HRESULT hr = S_OK;
    try
    {
        const auto policy = std::make_unique<Policy>(buffers.m_shared, c_receiveCount, buffers.m_connectionId);
        Assert::Fail(L"construction must throw on a registration failure");
    }
    catch (const wil::ResultException& e)
    {
        hr = e.GetErrorCode();
    }
    Assert::AreEqual(HRESULT_FROM_WIN32(WSAENOBUFS), hr);
    Assert::AreEqual(failAt + 1, rio::g_registerCalls, L"no registration after the failure");
    Assert::AreEqual(failAt, rio::g_registrationCount);
    Assert::AreEqual(failAt, rio::g_deregistrationCount, L"every registered ID is deregistered");
    for (size_t i = 0; i < failAt; ++i)
    {
        Assert::IsTrue(rio::g_deregistrations[i].m_id == rio::g_registrations[failAt - 1 - i].m_id, L"strict reverse registration order");
    }
    Assert::AreEqual(size_t{0}, rio::g_errors, L"no unknown or double deregistration");
}

// B16
template <typename Policy>
void DestructionDeregistersPoolThenCompletionIdAndReceives()
{
    TestBuffers buffers;
    {
        Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
        policy.ReturnBuffer(MustAcquire(policy, ctsTaskAction::Send));
    }
    constexpr size_t total = c_receiveCount + 2 + c_sendIdCount;
    Assert::AreEqual(total, rio::g_registrationCount);
    Assert::AreEqual(total, rio::g_deregistrationCount);
    Assert::AreEqual(size_t{0}, rio::g_errors, L"each ID deregistered once");

    const auto* d = rio::g_deregistrations;
    for (size_t i = 0; i < c_sendIdCount; ++i)
    {
        Assert::IsTrue(IsPoolId(buffers, d[i].m_id), L"the pool is deregistered first");
    }
    Assert::IsTrue(d[c_sendIdCount].m_id == rio::g_registrations[c_receiveCount + 1].m_id, L"then the completion");
    Assert::IsTrue(d[c_sendIdCount + 1].m_id == rio::g_registrations[c_receiveCount].m_id, L"then the ID");
    for (size_t i = c_sendIdCount + 2; i < total; ++i)
    {
        const auto* registration = rio::Find(d[i].m_id);
        Assert::IsNotNull(registration);
        Assert::IsTrue(registration < &rio::g_registrations[c_receiveCount], L"then the receive slots");
    }
}

// B17
template <typename Policy>
void DestructionWithLeasesOutstandingDeregistersAll()
{
    TestBuffers buffers;
    {
        Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
        for (uint32_t i = 0; i < c_sendIdCount; ++i)
        {
            (void)MustAcquire(policy, ctsTaskAction::Send);
        }
        for (uint32_t i = 0; i < c_receiveCount; ++i)
        {
            (void)MustAcquire(policy, ctsTaskAction::Recv);
        }
        (void)policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, ctsTaskAction::Recv);
        (void)policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Recv);
    }
    constexpr size_t total = c_receiveCount + 2 + c_sendIdCount;
    Assert::AreEqual(total, rio::g_deregistrationCount);
    Assert::AreEqual(size_t{0}, rio::g_errors, L"each ID deregistered once");
    for (size_t i = 0; i < total; ++i)
    {
        Assert::IsTrue(rio::g_registrations[i].m_deregistered, L"every registration was deregistered");
    }
}

// B20
template <typename Policy>
void HeapNeverCallsRio()
{
    TestBuffers buffers;
    {
        Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
        policy.ReturnBuffer(MustAcquire(policy, ctsTaskAction::Send));
        const ctsTask a = MustAcquire(policy, ctsTaskAction::Recv);
        const ctsTask b = MustAcquire(policy, ctsTaskAction::Recv);
        policy.ReturnBuffer(a);
        policy.ReturnBuffer(b);
        AssertControlLeases(policy, buffers);
        Assert::AreEqual(size_t{0}, policy.Capacity());
    }
    Assert::AreEqual(size_t{0}, rio::g_registerCalls);
    Assert::AreEqual(size_t{0}, rio::g_deregistrationCount);
}

// B21
template <typename Policy>
void ZeroReceiveSlotsHeap()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, 0, buffers.m_connectionId};
    Assert::AreEqual(size_t{0}, policy.Capacity());
    AssertControlLeases(policy, buffers);
    for (uint32_t i = 0; i < 4; ++i)
    {
        const ctsTask send = MustAcquire(policy, ctsTaskAction::Send);
        Assert::AreEqual(i * c_maxBufferSize, send.m_bufferOffset);
        policy.ReturnBuffer(send);
    }
    Assert::AreEqual(0, std::memcmp(CompletionStorage(policy), "DONE", 4));
}

// B22
template <typename Policy>
void ZeroReceiveSlotsRio()
{
    TestBuffers buffers;
    {
        Policy policy{buffers.m_shared, 0, buffers.m_connectionId};
        Assert::AreEqual(size_t{c_sendIdCount + 2}, policy.Capacity());
        Assert::AreEqual(size_t{2 + c_sendIdCount}, rio::g_registrationCount);
        const auto& r = rio::g_registrations;
        AssertSame(buffers.m_connectionId, r[0].m_buffer, L"first the ID");
        Assert::AreEqual(static_cast<DWORD>(ctsStatistics::ConnectionIdLength), r[0].m_length);
        AssertSame(CompletionStorage(policy), r[1].m_buffer, L"then the completion");
        Assert::AreEqual(DWORD{4}, r[1].m_length);
        for (size_t i = 2; i < 2 + c_sendIdCount; ++i)
        {
            AssertSame(buffers.m_send.data(), r[i].m_buffer, L"then the send pool");
            Assert::AreEqual(static_cast<DWORD>(c_sharedSize), r[i].m_length);
        }

        AssertControlLeases(policy, buffers);
        const ctsTask id = policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, ctsTaskAction::Recv);
        Assert::IsTrue(id.m_rioBufferid == r[0].m_id, L"ID lease RIO ID");
        policy.ReturnBuffer(id);
        const ctsTask completion = policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, ctsTaskAction::Send);
        Assert::IsTrue(completion.m_rioBufferid == r[1].m_id, L"completion lease RIO ID");
        policy.ReturnBuffer(completion);
        policy.ReturnBuffer(MustAcquire(policy, ctsTaskAction::Send));
    }
    Assert::AreEqual(size_t{2 + c_sendIdCount}, rio::g_deregistrationCount);
    Assert::AreEqual(size_t{0}, rio::g_errors, L"each ID deregistered once");
}

// B23
template <typename Policy>
void PoolBookkeepingUnderChurn()
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
    const auto exhausted = [&policy] { return !policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize).has_value(); };

    const ctsTask a = MustAcquire(policy, ctsTaskAction::Send);
    const ctsTask b = MustAcquire(policy, ctsTaskAction::Send);
    const ctsTask c = MustAcquire(policy, ctsTaskAction::Send);
    Assert::IsTrue(a.m_rioBufferid != b.m_rioBufferid && b.m_rioBufferid != c.m_rioBufferid && a.m_rioBufferid != c.m_rioBufferid);
    Assert::IsTrue(exhausted(), L"free count 0 after A, B, C");

    policy.ReturnBuffer(b);
    const ctsTask b2 = MustAcquire(policy, ctsTaskAction::Send);
    Assert::IsTrue(b.m_rioBufferid == b2.m_rioBufferid, L"the lease after returning B gives B");
    Assert::IsTrue(exhausted(), L"free count 0 again");

    policy.ReturnBuffer(a);
    policy.ReturnBuffer(c);
    const ctsTask x = MustAcquire(policy, ctsTaskAction::Send);
    const ctsTask y = MustAcquire(policy, ctsTaskAction::Send);
    Assert::IsTrue(x.m_rioBufferid != y.m_rioBufferid, L"distinct");
    Assert::IsTrue((x.m_rioBufferid == a.m_rioBufferid && y.m_rioBufferid == c.m_rioBufferid) ||
                       (x.m_rioBufferid == c.m_rioBufferid && y.m_rioBufferid == a.m_rioBufferid),
                   L"the two leases are A and C");
    Assert::IsTrue(x.m_rioBufferid != b2.m_rioBufferid && y.m_rioBufferid != b2.m_rioBufferid, L"B is still leased");
    Assert::IsTrue(exhausted(), L"free count 0 after the last two leases");

    policy.ReturnBuffer(x);
    policy.ReturnBuffer(y);
    policy.ReturnBuffer(b2);
}

// B25: the send-pool search starts at the cursor word and wraps past the last word to word 0
constexpr size_t c_bitsPerWord = 64;
constexpr uint32_t c_multiWordSendIdCount = 2 * c_bitsPerWord + 2; // three bitmap words, the last one partial
static_assert(c_receiveCount + 2 + c_multiWordSendIdCount <= rio::c_capacity);

template <typename Policy>
void SendPoolSearchWrapsPastTheLastWord()
{
    TestBuffers buffers;
    buffers.m_shared.m_rioSendIdCount = c_multiWordSendIdCount;
    Policy policy{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
    const auto exhausted = [&policy] { return !policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize).has_value(); };

    // from a fresh pool the k-th lease takes pool bit k (word k / 64), so sends[k] names an ID in a known word;
    // the last lease (bit 129) leaves the search cursor in the last word
    std::vector<ctsTask> sends;
    for (uint32_t i = 0; i < c_multiWordSendIdCount; ++i)
    {
        sends.push_back(MustAcquire(policy, ctsTaskAction::Send));
        Assert::IsTrue(IsPoolId(buffers, sends.back().m_rioBufferid), L"send carries a send-pool ID");
    }
    Assert::IsTrue(exhausted(), L"every pool ID is leased");
    for (size_t i = 0; i < sends.size(); ++i)
    {
        for (size_t j = i + 1; j < sends.size(); ++j)
        {
            Assert::IsTrue(sends[i].m_rioBufferid != sends[j].m_rioBufferid, L"outstanding pool IDs are distinct");
        }
    }

    constexpr size_t inWord0 = 5;
    constexpr size_t inWord1 = c_bitsPerWord + 7;
    constexpr size_t inWord2 = 2 * c_bitsPerWord + 1;
    const auto reissue = [&](size_t index, const wchar_t* message) {
        const ctsTask again = MustAcquire(policy, ctsTaskAction::Send);
        Assert::IsTrue(again.m_rioBufferid == sends[index].m_rioBufferid, message);
        sends[index] = again;
    };

    // cursor in word 2, free IDs in words 0 and 1: the wrap visits word 0 before word 1
    policy.ReturnBuffer(sends[inWord1]);
    policy.ReturnBuffer(sends[inWord0]);
    reissue(inWord0, L"from the last word the search wraps to word 0 first");
    reissue(inWord1, L"then continues forward to word 1");
    Assert::IsTrue(exhausted(), L"exhausted after reissuing both");

    // cursor in word 1, free IDs in words 0 and 2: the search starts at the cursor and reaches word 2 before wrapping
    policy.ReturnBuffer(sends[inWord0]);
    policy.ReturnBuffer(sends[inWord2]);
    reissue(inWord2, L"from word 1 the search reaches word 2 before wrapping");
    reissue(inWord0, L"then wraps to word 0");
    Assert::IsTrue(exhausted(), L"exhausted after reissuing both");

    // exhausted pool, one return in each word, from cursors in every word: the only free ID is always found
    for (const size_t index : {size_t{0}, inWord1, inWord2, inWord0, size_t{c_multiWordSendIdCount - 1}, size_t{c_bitsPerWord}, size_t{c_bitsPerWord - 1}})
    {
        policy.ReturnBuffer(sends[index]);
        reissue(index, L"the only free pool ID is found from any cursor word");
        Assert::IsTrue(exhausted(), L"exhausted again");
    }

    for (const auto& send : sends)
    {
        policy.ReturnBuffer(send);
    }
}

// B24: one full acquire/return cycle across every lease kind; no Assert while the ledger is armed
template <typename Policy>
void NoHeapOperationsInAcquireAndReturn(uint32_t receiveCount)
{
    TestBuffers buffers;
    Policy policy{buffers.m_shared, receiveCount, buffers.m_connectionId};
    std::array<ctsTask, c_sendIdCount> sends{};
    std::array<ctsTask, c_receiveCount> receives{};
    bool ok = true;

    ledger::Reset();
    ledger::Arm();
    for (int round = 0; round < 2; ++round)
    {
        for (auto& send : sends)
        {
            const auto lease = policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize);
            ok = ok && lease.has_value();
            send = lease.value_or(ctsTask{});
        }
        if constexpr (Policy::c_rio)
        {
            // pool exhaustion and recovery
            ok = ok && !policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize).has_value();
            policy.ReturnBuffer(sends[0]);
            const auto recovered = policy.AcquireDataBuffer(ctsTaskAction::Send, c_maxBufferSize);
            ok = ok && recovered.has_value();
            sends[0] = recovered.value_or(ctsTask{});
        }
        for (const auto& send : sends)
        {
            policy.ReturnBuffer(send);
        }

        for (uint32_t i = 0; i < receiveCount; ++i)
        {
            const auto lease = policy.AcquireDataBuffer(ctsTaskAction::Recv, c_maxBufferSize);
            ok = ok && lease.has_value();
            receives[i] = lease.value_or(ctsTask{});
        }
        for (uint32_t i = 0; i < receiveCount; ++i)
        {
            policy.ReturnBuffer(receives[i]);
        }

        for (const auto action : {ctsTaskAction::Send, ctsTaskAction::Recv})
        {
            policy.ReturnBuffer(policy.AcquireControlBuffer(ctsIoPatternBufferRole::ConnectionId, action));
            policy.ReturnBuffer(policy.AcquireControlBuffer(ctsIoPatternBufferRole::CompletionMessage, action));
        }
        policy.ReturnBuffer(policy.AcquireControlBuffer(ctsIoPatternBufferRole::FinReceive, ctsTaskAction::Recv));
        ok = ok && policy.Capacity() == (Policy::c_rio ? receiveCount + c_sendIdCount + 2 : 0u);
    }
    ledger::Disarm();

    Assert::IsTrue(ok, L"every lease in the cycle succeeded");
    Assert::AreEqual(size_t{0}, ledger::g_allocations, L"no allocation in acquire/return");
    Assert::AreEqual(size_t{0}, ledger::g_frees, L"no free in acquire/return");
}

TEST_CLASS(ctsIOPatternBufferPolicyUnitTest)
{
public:
    TEST_CLASS_INITIALIZE(Setup)
    {
        ctsConfig::g_configSettings = new ctsConfig::ctsConfigSettings;
        auto* const table = const_cast<RIO_EXTENSION_FUNCTION_TABLE*>(ctsConfig::g_configSettings->rioFunctions.operator->());
        rio::g_originalRegister = table->RIORegisterBuffer;
        rio::g_originalDeregister = table->RIODeregisterBuffer;
        table->RIORegisterBuffer = rio::FakeRegister;
        table->RIODeregisterBuffer = rio::FakeDeregister;
    }

    TEST_CLASS_CLEANUP(Cleanup)
    {
        auto* const table = const_cast<RIO_EXTENSION_FUNCTION_TABLE*>(ctsConfig::g_configSettings->rioFunctions.operator->());
        table->RIORegisterBuffer = rio::g_originalRegister;
        table->RIODeregisterBuffer = rio::g_originalDeregister;
        delete ctsConfig::g_configSettings;
        ctsConfig::g_configSettings = nullptr;
    }

    TEST_METHOD_INITIALIZE(ResetFakes)
    {
        ledger::Reset();
        rio::Reset();
    }

    TEST_METHOD_CLEANUP(DisarmLedger)
    {
        ledger::Disarm();
    }

    TEST_METHOD(B01_ReceiveLeasesUsePrivateSlotsOrTheSharedSink)
    {
        ReceiveSlotsAreDistinctOrShared<SharedHeap>();
        ReceiveSlotsAreDistinctOrShared<SharedRio>();
        ReceiveSlotsAreDistinctOrShared<PrivateHeap>();
        ReceiveSlotsAreDistinctOrShared<PrivateRio>();
    }

    TEST_METHOD(B02_ConnectionIdLeaseUsesBorrowedStorage)
    {
        ConnectionIdLeaseIsExact<SharedHeap>();
        ConnectionIdLeaseIsExact<SharedRio>();
        ConnectionIdLeaseIsExact<PrivateHeap>();
        ConnectionIdLeaseIsExact<PrivateRio>();
    }

    TEST_METHOD(B03_CompletionStorageHoldsDoneAndServesFin)
    {
        CompletionStorageHoldsDoneAndIsWritable<SharedHeap>();
        CompletionStorageHoldsDoneAndIsWritable<SharedRio>();
        CompletionStorageHoldsDoneAndIsWritable<PrivateHeap>();
        CompletionStorageHoldsDoneAndIsWritable<PrivateRio>();
    }

    TEST_METHOD(B04_SendPointsIntoSendBufferAtCurrentOffset)
    {
        SendPointsIntoTheSendBuffer<SharedHeap>();
        SendPointsIntoTheSendBuffer<SharedRio>();
        SendPointsIntoTheSendBuffer<PrivateHeap>();
        SendPointsIntoTheSendBuffer<PrivateRio>();
    }

    TEST_METHOD(B05_HeapCompositionsWorkOverReadOnlySendBuffer)
    {
        HeapCompositionWorksOverReadOnlySendBuffer<SharedHeap>();
        HeapCompositionWorksOverReadOnlySendBuffer<PrivateHeap>();
    }

    TEST_METHOD(B06_SendOffsetsAdvanceAndWrap)
    {
        SendOffsetsAdvanceAndWrap<SharedHeap>();
        SendOffsetsAdvanceAndWrap<SharedRio>();
        SendOffsetsAdvanceAndWrap<PrivateHeap>();
        SendOffsetsAdvanceAndWrap<PrivateRio>();
    }

    TEST_METHOD(B07_RecyclingIsExact)
    {
        ReceiveRecyclingIsExactLowestFirst<SharedHeap>();
        ReceiveRecyclingIsExactLowestFirst<SharedRio>();
        ReceiveRecyclingIsExactLowestFirst<PrivateHeap>();
        ReceiveRecyclingIsExactLowestFirst<PrivateRio>();
        RioSendRecyclingIsExact<SharedRio>();
        RioSendRecyclingIsExact<PrivateRio>();
    }

    TEST_METHOD(B08_RioPoolExhaustionAndRecovery_HeapNeverExhausts)
    {
        RioPoolExhaustsAndRecovers<SharedRio>();
        RioPoolExhaustsAndRecovers<PrivateRio>();
        HeapSendNeverExhausts<SharedHeap>();
        HeapSendNeverExhausts<PrivateHeap>();
    }

    TEST_METHOD(B09_ReceiveRecoversAfterReturn)
    {
        ReceiveRecovers<SharedHeap>();
        ReceiveRecovers<SharedRio>();
        ReceiveRecovers<PrivateHeap>();
        ReceiveRecovers<PrivateRio>();
    }

    TEST_METHOD(B10_OutstandingRioIdsArePairwiseDistinct)
    {
        OutstandingRioIdsAreDistinct<SharedRio>();
        OutstandingRioIdsAreDistinct<PrivateRio>();
    }

    TEST_METHOD(B11_ControlRolesCanBeReacquiredAfterReturn)
    {
        ControlRolesCanBeReacquired<SharedHeap>();
        ControlRolesCanBeReacquired<SharedRio>();
        ControlRolesCanBeReacquired<PrivateHeap>();
        ControlRolesCanBeReacquired<PrivateRio>();
    }

    TEST_METHOD(B12_ErrorReturnRecyclesLikeSuccess)
    {
        ErrorReturnRecyclesLikeSuccess<SharedHeap>();
        ErrorReturnRecyclesLikeSuccess<SharedRio>();
        ErrorReturnRecyclesLikeSuccess<PrivateHeap>();
        ErrorReturnRecyclesLikeSuccess<PrivateRio>();
    }

    TEST_METHOD(B13_CapacityIsConstant)
    {
        CapacityIsConstant<SharedHeap>();
        CapacityIsConstant<SharedRio>();
        CapacityIsConstant<PrivateHeap>();
        CapacityIsConstant<PrivateRio>();
    }

    TEST_METHOD(B14_RegistrationOrder_PrivateRio)
    {
        RegistrationOrderIsPoolThenCompletionIdThenReceives<PrivateRio>();
    }

    TEST_METHOD(B14_RegistrationOrder_SharedRio)
    {
        RegistrationOrderIsPoolThenCompletionIdThenReceives<SharedRio>();
    }

    TEST_METHOD(B15_RegistrationFailureUnwindsInStrictReverseOrder)
    {
        // 0: first receive, 2: ID, 3: completion, 4: first send, 6: last send
        for (const size_t failAt : {size_t{0}, size_t{2}, size_t{3}, size_t{4}, size_t{6}})
        {
            RegistrationFailureUnwindsInReverse<PrivateRio>(failAt);
            RegistrationFailureUnwindsInReverse<SharedRio>(failAt);
        }
    }

    TEST_METHOD(B16_DestructionDeregistersPoolThenCompletionIdAndReceives)
    {
        DestructionDeregistersPoolThenCompletionIdAndReceives<PrivateRio>();
        rio::Reset();
        DestructionDeregistersPoolThenCompletionIdAndReceives<SharedRio>();
    }

    TEST_METHOD(B17_DestructionWithLeasesOutstandingDeregistersEveryId)
    {
        DestructionWithLeasesOutstandingDeregistersAll<PrivateRio>();
        rio::Reset();
        DestructionWithLeasesOutstandingDeregistersAll<SharedRio>();
    }

    TEST_METHOD(B18_DestructionDeregistersBeforeStorageIsFreed)
    {
        TestBuffers buffers;
        ledger::Arm();
        auto policy = std::make_unique<PrivateRio>(buffers.m_shared, c_receiveCount, buffers.m_connectionId);
        policy.reset();
        ledger::Disarm();

        Assert::IsFalse(ledger::g_overflow);
        constexpr size_t total = c_receiveCount + 2 + c_sendIdCount;
        Assert::AreEqual(total, rio::g_registrationCount);
        Assert::AreEqual(total, rio::g_deregistrationCount);
        Assert::AreEqual(size_t{0}, rio::g_errors);
        Assert::AreEqual(size_t{0}, rio::g_lifetimeViolations, L"no ID was deregistered after its storage was freed");
        Assert::IsTrue(rio::g_lifetimeChecks >= c_receiveCount + 1, L"private slots and completion were checked");

        const uint64_t lastDeregistration = rio::g_deregistrations[total - 1].m_seq;
        const auto& r = rio::g_registrations;
        const auto* privateBlock = ledger::FindContaining(r[0].m_buffer, r[0].m_length, r[0].m_seq);
        Assert::IsNotNull(privateBlock, L"the private receive block was allocated while armed");
        Assert::IsTrue(privateBlock->m_freeSeq != 0, L"the private receive block was freed");
        Assert::IsTrue(privateBlock->m_freeSeq > lastDeregistration, L"the private receive block was freed after the last deregistration");

        const auto* completionBlock = ledger::FindContaining(r[c_receiveCount + 1].m_buffer, 4, r[c_receiveCount + 1].m_seq);
        Assert::IsNotNull(completionBlock, L"the completion storage is inside a policy-owned allocation");
        Assert::IsTrue(completionBlock->m_freeSeq != 0, L"the completion storage was freed");
        Assert::IsTrue(completionBlock->m_freeSeq > lastDeregistration, L"the completion storage was freed after the last deregistration");
    }

    TEST_METHOD(B18f_RegistrationFailureDeregistersBeforeStorageIsFreed)
    {
        TestBuffers buffers;
        constexpr size_t firstSend = c_receiveCount + 2;
        rio::g_failAt = firstSend;

        HRESULT hr = S_OK;
        ledger::Arm();
        try
        {
            auto policy = std::make_unique<PrivateRio>(buffers.m_shared, c_receiveCount, buffers.m_connectionId);
            policy.reset();
        }
        catch (const wil::ResultException& e)
        {
            hr = e.GetErrorCode();
        }
        ledger::Disarm();

        Assert::AreEqual(HRESULT_FROM_WIN32(WSAENOBUFS), hr, L"construction threw the registration error");
        Assert::IsFalse(ledger::g_overflow);
        Assert::AreEqual(firstSend, rio::g_registrationCount);
        Assert::AreEqual(firstSend, rio::g_deregistrationCount);
        Assert::AreEqual(size_t{0}, rio::g_errors);
        for (size_t i = 0; i < firstSend; ++i)
        {
            Assert::IsTrue(rio::g_deregistrations[i].m_id == rio::g_registrations[firstSend - 1 - i].m_id, L"strict reverse order");
        }
        Assert::AreEqual(size_t{0}, rio::g_lifetimeViolations, L"each ID deregistered while its storage was live");

        const uint64_t lastDeregistration = rio::g_deregistrations[firstSend - 1].m_seq;
        const auto& r = rio::g_registrations;
        const auto* privateBlock = ledger::FindContaining(r[0].m_buffer, r[0].m_length, r[0].m_seq);
        Assert::IsNotNull(privateBlock);
        Assert::IsTrue(privateBlock->m_freeSeq > lastDeregistration, L"private block freed after the last deregistration");
        const auto* objectBlock = ledger::FindContaining(r[c_receiveCount + 1].m_buffer, 4, r[c_receiveCount + 1].m_seq);
        Assert::IsNotNull(objectBlock);
        Assert::IsTrue(objectBlock->m_freeSeq > lastDeregistration, L"object allocation freed after the last deregistration");
    }

    TEST_METHOD(B18n_NegativeControl_WrongMemberOrderIsDetected)
    {
        // deliberately wrong: the storage is declared after the registration owner, so it is freed first
        struct RegistrationOwner
        {
            RIO_BUFFERID m_id = RIO_INVALID_BUFFERID;
            ~RegistrationOwner() noexcept
            {
                if (m_id != RIO_INVALID_BUFFERID)
                {
                    ctsConfig::g_configSettings->rioFunctions->RIODeregisterBuffer(m_id);
                }
            }
        };
        struct WrongOrder
        {
            RegistrationOwner m_owner;
            std::vector<char> m_storage;
        };

        ledger::Arm();
        auto wrong = std::make_unique<WrongOrder>();
        wrong->m_storage.resize(c_maxBufferSize);
        wrong->m_owner.m_id = ctsConfig::g_configSettings->rioFunctions->RIORegisterBuffer(wrong->m_storage.data(), c_maxBufferSize);
        wrong.reset();
        ledger::Disarm();

        Assert::AreEqual(size_t{1}, rio::g_deregistrationCount);
        Assert::AreEqual(size_t{1}, rio::g_lifetimeChecks, L"the storage was found in the ledger");
        Assert::AreEqual(size_t{1}, rio::g_lifetimeViolations, L"the oracle reports the wrong order");
    }

    TEST_METHOD(B19_AllFourCompositionsInstantiate)
    {
        // the explicit instantiations above compile every member of all four compositions
        TestBuffers buffers;
        SharedHeap sharedHeap{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
        SharedRio sharedRio{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
        PrivateHeap privateHeap{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
        PrivateRio privateRio{buffers.m_shared, c_receiveCount, buffers.m_connectionId};
        Assert::AreEqual(size_t{0}, sharedHeap.Capacity());
        Assert::AreEqual(size_t{c_receiveCount + c_sendIdCount + 2}, sharedRio.Capacity());
        Assert::AreEqual(size_t{0}, privateHeap.Capacity());
        Assert::AreEqual(size_t{c_receiveCount + c_sendIdCount + 2}, privateRio.Capacity());
    }

    TEST_METHOD(B20_HeapNeverCallsRio)
    {
        HeapNeverCallsRio<SharedHeap>();
        HeapNeverCallsRio<PrivateHeap>();
    }

    TEST_METHOD(B21_ZeroReceiveSlots_Heap)
    {
        ZeroReceiveSlotsHeap<SharedHeap>();
        ZeroReceiveSlotsHeap<PrivateHeap>();
        Assert::AreEqual(size_t{0}, rio::g_registerCalls);
    }

    TEST_METHOD(B22_ZeroReceiveSlots_Rio)
    {
        ZeroReceiveSlotsRio<SharedRio>();
        rio::Reset();
        ZeroReceiveSlotsRio<PrivateRio>();
    }

    TEST_METHOD(B22b_ReceivePoolExhaustionGivesNoResourceUntilASlotReturns)
    {
        ReceivePoolExhaustionGivesNoResourceUntilASlotReturns<SharedHeap>();
        ReceivePoolExhaustionGivesNoResourceUntilASlotReturns<SharedRio>();
        ReceivePoolExhaustionGivesNoResourceUntilASlotReturns<PrivateHeap>();
        ReceivePoolExhaustionGivesNoResourceUntilASlotReturns<PrivateRio>();
    }

    CTS_STRESS_TEST_METHOD(B23_PoolBookkeepingUnderChurn)
    {
        PoolBookkeepingUnderChurn<SharedRio>();
        PoolBookkeepingUnderChurn<PrivateRio>();
    }

    TEST_METHOD(B24_NoHeapOperationsInAcquireOrReturn)
    {
        NoHeapOperationsInAcquireAndReturn<SharedHeap>(c_receiveCount);
        NoHeapOperationsInAcquireAndReturn<SharedRio>(c_receiveCount);
        NoHeapOperationsInAcquireAndReturn<PrivateHeap>(c_receiveCount);
        NoHeapOperationsInAcquireAndReturn<PrivateRio>(c_receiveCount);
        NoHeapOperationsInAcquireAndReturn<SharedHeap>(0);
        NoHeapOperationsInAcquireAndReturn<SharedRio>(0);
        NoHeapOperationsInAcquireAndReturn<PrivateHeap>(0);
        NoHeapOperationsInAcquireAndReturn<PrivateRio>(0);
    }

    TEST_METHOD(B24_LedgerDetectsAnAllocation)
    {
        // positive control for B24: the ledger sees allocations made by this DLL's code
        ledger::Arm();
        auto probe = std::make_unique<std::array<char, 16>>();
        probe.reset();
        ledger::Disarm();
        Assert::AreEqual(size_t{1}, ledger::g_allocations);
        Assert::AreEqual(size_t{1}, ledger::g_frees);
    }

    TEST_METHOD(B25_SendPoolSearchWrapsPastTheLastWord)
    {
        SendPoolSearchWrapsPastTheLastWord<SharedRio>();
        rio::Reset();
        SendPoolSearchWrapsPastTheLastWord<PrivateRio>();
    }
};
}
