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
#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <new>
#include <vector>

#include "ctsIOTask.hpp"
#include "ctsStatistics.hpp"
#include "ctsConfig.h"
#include "ctsIOPatternBufferPolicy.hpp"
#include "ctsIOPatternVerificationPolicy.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

///
/// Fakes
///
static uint32_t g_printErrorInfoCount = 0;
static wchar_t g_lastErrorInfo[1024]{};

namespace ctsTraffic::ctsConfig
{
ctsConfigSettings* g_configSettings;

void PrintDebug(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
{
}

void PrintException(const std::exception&) noexcept
{
}

void __cdecl PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR text, ...) noexcept
{
    ++g_printErrorInfoCount;
    va_list args;
    va_start(args, text);
    (void)_vsnwprintf_s(g_lastErrorInfo, _TRUNCATE, text, args);
    va_end(args);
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
/// Allocation counter (V11): test-only replacement of the global allocation functions.
/// Counts only on the thread that armed it, only while armed.
///
namespace ledger
{
size_t g_allocations = 0;
size_t g_frees = 0;
std::atomic<DWORD> g_armedThread{0};

bool IsArmedHere() noexcept
{
    const DWORD armed = g_armedThread.load();
    return armed != 0 && armed == GetCurrentThreadId();
}

void Arm() noexcept
{
    g_allocations = 0;
    g_frees = 0;
    g_armedThread.store(GetCurrentThreadId());
}

void Disarm() noexcept
{
    g_armedThread.store(0);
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
        ++ledger::g_allocations;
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
        ++ledger::g_frees;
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
/// End of Fakes
///

using namespace ctsTraffic;

namespace ctsUnitTest
{
constexpr uint32_t c_patternSize = 0x10000;
constexpr uint32_t c_maxBufferSize = 64;
constexpr uint32_t c_sharedSize = c_patternSize + c_maxBufferSize;

// V9, V10: the verification types and the legality constant
static_assert(!ctsIoPatternVerifyNone::c_verifiesData);
static_assert(ctsIoPatternVerifyData::c_verifiesData);

using SharedHeap = ctsIoPatternBufferPolicy<ctsIoPatternReceiveShared, ctsIoPatternBuffersHeap>;
using SharedRio = ctsIoPatternBufferPolicy<ctsIoPatternReceiveShared, ctsIoPatternBuffersRio>;
using PrivateHeap = ctsIoPatternBufferPolicy<ctsIoPatternReceivePrivate, ctsIoPatternBuffersHeap>;
using PrivateRio = ctsIoPatternBufferPolicy<ctsIoPatternReceivePrivate, ctsIoPatternBuffersRio>;

static_assert(ctsIoPatternIsValidBufferVerification<SharedHeap, ctsIoPatternVerifyNone>);
static_assert(ctsIoPatternIsValidBufferVerification<SharedRio, ctsIoPatternVerifyNone>);
static_assert(ctsIoPatternIsValidBufferVerification<PrivateHeap, ctsIoPatternVerifyNone>);
static_assert(ctsIoPatternIsValidBufferVerification<PrivateRio, ctsIoPatternVerifyNone>);
static_assert(!ctsIoPatternIsValidBufferVerification<SharedHeap, ctsIoPatternVerifyData>);
static_assert(!ctsIoPatternIsValidBufferVerification<SharedRio, ctsIoPatternVerifyData>);
static_assert(ctsIoPatternIsValidBufferVerification<PrivateHeap, ctsIoPatternVerifyData>);
static_assert(ctsIoPatternIsValidBufferVerification<PrivateRio, ctsIoPatternVerifyData>);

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

// these tests observe results and offsets, not which receive slots are returned
constexpr auto c_release = [](const ctsTask&) noexcept {};

// a receive posted and then completed, as the engine drives the verifier
static bool PostAndVerify(ctsIoPatternVerifyData& verifier, const ctsTask& task, uint32_t bytes) noexcept
{
    (void)verifier.RegisterReceive(task);
    return verifier.Verify(task, bytes, c_release);
}

TEST_CLASS(ctsIOPatternVerificationPolicyUnitTest)
{
private:
    std::vector<char> m_send = std::vector<char>(c_sharedSize);
    std::vector<char> m_receive = std::vector<char>(c_maxBufferSize);
    ctsIoPatternSharedBuffers m_shared{};

    void Initialize()
    {
        FillPattern(m_send.data(), m_send.size());
        m_shared.m_sendBuffer = m_send.data();
        m_shared.m_receiveBuffer = nullptr;
        m_shared.m_sharedBufferSize = c_sharedSize;
        m_shared.m_maxBufferSize = c_maxBufferSize;
        m_shared.m_rioSendIdCount = 1;
        g_printErrorInfoCount = 0;
        g_lastErrorInfo[0] = L'\0';
    }

    // a tracked payload receive as the engine builds it, holding the expected bytes
    ctsTask MakeReceive(uint32_t expectedOffset, uint32_t length)
    {
        std::memcpy(m_receive.data(), m_send.data() + expectedOffset, length);
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferType = ctsTask::BufferType::Dynamic;
        task.m_buffer = m_receive.data();
        task.m_bufferOffset = 0;
        task.m_bufferLength = length;
        task.m_expectedPatternOffset = expectedOffset;
        task.m_trackIo = true;
        return task;
    }

    void AdvanceTo(ctsIoPatternVerifyData& verifier, uint32_t target)
    {
        while (verifier.ExpectedReceiveOffset() < target)
        {
            const uint32_t step = std::min(c_maxBufferSize, target - verifier.ExpectedReceiveOffset());
            const ctsTask task = MakeReceive(verifier.ExpectedReceiveOffset(), step);
            Assert::IsTrue(PostAndVerify(verifier, task, step));
        }
        Assert::AreEqual(target, verifier.ExpectedReceiveOffset());
    }

public:
    TEST_CLASS_INITIALIZE(Setup)
    {
        ctsConfig::g_configSettings = new ctsConfig::ctsConfigSettings;
    }

    TEST_CLASS_CLEANUP(Cleanup)
    {
        delete ctsConfig::g_configSettings;
        ctsConfig::g_configSettings = nullptr;
    }

    TEST_METHOD_INITIALIZE(ResetFixture)
    {
        Initialize();
    }

    TEST_METHOD_CLEANUP(DisarmLedger)
    {
        ledger::Disarm();
    }

    TEST_METHOD(V01_MatchAtOffsetZeroAdvances)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset());
        const ctsTask task = MakeReceive(0, c_maxBufferSize);
        Assert::IsTrue(PostAndVerify(verifier, task, c_maxBufferSize));
        Assert::AreEqual(c_maxBufferSize, verifier.ExpectedReceiveOffset());
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(V02_CorruptionIsReportedOnce)
    {
        for (const uint32_t position : {0u, c_maxBufferSize / 2, c_maxBufferSize - 1})
        {
            Initialize();
            ctsIoPatternVerifyData verifier{m_shared};
            const ctsTask task = MakeReceive(0, c_maxBufferSize);
            m_receive[position] = static_cast<char>(m_receive[position] ^ 0xff);
            Assert::IsFalse(PostAndVerify(verifier, task, c_maxBufferSize), L"corrupt data does not verify");
            Assert::AreEqual(1u, g_printErrorInfoCount, L"PrintErrorInfo called exactly once");
            Assert::IsNotNull(std::wcsstr(g_lastErrorInfo, L"data corruption"), g_lastErrorInfo);
        }
    }

    TEST_METHOD(V03_ShortReceiveComparesOnlyBytes)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        constexpr uint32_t bytes = 10;
        const ctsTask task = MakeReceive(0, c_maxBufferSize);
        // corrupt every byte past the transferred count
        for (uint32_t i = bytes; i < c_maxBufferSize; ++i)
        {
            m_receive[i] = static_cast<char>(m_receive[i] ^ 0xff);
        }
        Assert::IsTrue(PostAndVerify(verifier, task, bytes));
        Assert::AreEqual(bytes, verifier.ExpectedReceiveOffset());
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(V04_OffsetWrapsAt0x10000)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        AdvanceTo(verifier, 0xFFF0);
        const ctsTask wrapping = MakeReceive(0xFFF0, 0x20);
        Assert::IsTrue(PostAndVerify(verifier, wrapping, 0x20), L"bytes across the pattern boundary verify");
        Assert::AreEqual(0x10u, verifier.ExpectedReceiveOffset(), L"0xFFF0 + 0x20 wraps to 0x10");

        const ctsTask next = MakeReceive(0x10, c_maxBufferSize);
        Assert::IsTrue(PostAndVerify(verifier, next, c_maxBufferSize), L"verification continues after the wrap");
        Assert::AreEqual(0x10u + c_maxBufferSize, verifier.ExpectedReceiveOffset());
    }

    TEST_METHOD(V05_OffsetAdvancesOnCorruption)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        const ctsTask corrupt = MakeReceive(0, c_maxBufferSize);
        m_receive[3] = static_cast<char>(m_receive[3] ^ 0xff);
        Assert::IsFalse(PostAndVerify(verifier, corrupt, c_maxBufferSize));
        Assert::AreEqual(c_maxBufferSize, verifier.ExpectedReceiveOffset(), L"offset advances on a mismatch");

        const ctsTask next = MakeReceive(c_maxBufferSize, 16);
        Assert::IsTrue(PostAndVerify(verifier, next, 16), L"the next receive verifies at the advanced offset");
        Assert::AreEqual(c_maxBufferSize + 16, verifier.ExpectedReceiveOffset());
    }

    TEST_METHOD(V06_ZeroBytesVerifiesWithoutAdvancing)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        const ctsTask empty = MakeReceive(0, c_maxBufferSize);
        Assert::IsTrue(PostAndVerify(verifier, empty, 0));
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset());

        AdvanceTo(verifier, c_maxBufferSize);
        const ctsTask emptyLater = MakeReceive(c_maxBufferSize, c_maxBufferSize);
        Assert::IsTrue(PostAndVerify(verifier, emptyLater, 0));
        Assert::AreEqual(c_maxBufferSize, verifier.ExpectedReceiveOffset());
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(V07_SendOrUntrackedReceiveIsIgnored)
    {
        ctsIoPatternVerifyData verifier{m_shared};

        ctsTask send = MakeReceive(0, c_maxBufferSize);
        send.m_ioAction = ctsTaskAction::Send;
        m_receive[0] = static_cast<char>(m_receive[0] ^ 0xff);
        Assert::IsTrue(verifier.Verify(send, c_maxBufferSize, c_release), L"a send task is not verified");
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset());

        ctsTask untracked = MakeReceive(0, c_maxBufferSize);
        untracked.m_trackIo = false;
        m_receive[0] = static_cast<char>(m_receive[0] ^ 0xff);
        Assert::IsTrue(verifier.Verify(untracked, c_maxBufferSize, c_release), L"an untracked receive is not verified");
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset());
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(V08_ChainedReceivesVerify)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        uint32_t expected = 0;
        for (const uint32_t length : {c_maxBufferSize, 1u, 17u, c_maxBufferSize, 30u, 2u})
        {
            const ctsTask task = MakeReceive(verifier.ExpectedReceiveOffset(), length);
            Assert::IsTrue(PostAndVerify(verifier, task, length));
            expected += length;
            Assert::AreEqual(expected, verifier.ExpectedReceiveOffset());
        }
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(V09_VerifyNoneAlwaysPasses)
    {
        const ctsTask corrupt = MakeReceive(0, c_maxBufferSize);
        for (auto& byte : m_receive)
        {
            byte = static_cast<char>(byte ^ 0xff);
        }
        Assert::IsTrue(ctsIoPatternVerifyNone::Verify(corrupt, c_maxBufferSize, c_release));
        Assert::AreEqual(0u, ctsIoPatternVerifyNone::ExpectedReceiveOffset());
        ctsIoPatternVerifyNone none;
        Assert::IsTrue(none.Verify(corrupt, c_maxBufferSize, c_release));
        Assert::AreEqual(0u, none.ExpectedReceiveOffset());
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(V10_LegalityConstant)
    {
        // the static_asserts at namespace scope are the test; this repeats them at run time for the report
        Assert::IsTrue(ctsIoPatternIsValidBufferVerification<PrivateHeap, ctsIoPatternVerifyData>);
        Assert::IsTrue(ctsIoPatternIsValidBufferVerification<PrivateRio, ctsIoPatternVerifyData>);
        Assert::IsFalse(ctsIoPatternIsValidBufferVerification<SharedHeap, ctsIoPatternVerifyData>);
        Assert::IsFalse(ctsIoPatternIsValidBufferVerification<SharedRio, ctsIoPatternVerifyData>);
        Assert::IsTrue(ctsIoPatternIsValidBufferVerification<SharedHeap, ctsIoPatternVerifyNone>);
        Assert::IsTrue(ctsIoPatternIsValidBufferVerification<SharedRio, ctsIoPatternVerifyNone>);
        Assert::IsTrue(ctsIoPatternIsValidBufferVerification<PrivateHeap, ctsIoPatternVerifyNone>);
        Assert::IsTrue(ctsIoPatternIsValidBufferVerification<PrivateRio, ctsIoPatternVerifyNone>);
    }

    TEST_METHOD(V11_NoHeapOperationsOnMatchOrVerifyNone)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        const ctsTask first = MakeReceive(0, c_maxBufferSize);
        ctsTask second = first;
        second.m_expectedPatternOffset = c_maxBufferSize;
        bool ok = true;

        ledger::Arm();
        ok = ok && PostAndVerify(verifier, first, c_maxBufferSize);
        ok = ok && verifier.ExpectedReceiveOffset() == c_maxBufferSize;
        ok = ok && PostAndVerify(verifier, second, 0);
        ok = ok && ctsIoPatternVerifyNone::Verify(first, c_maxBufferSize, c_release);
        ok = ok && ctsIoPatternVerifyNone::ExpectedReceiveOffset() == 0;
        ledger::Disarm();

        Assert::IsTrue(ok, L"verification succeeded");
        Assert::AreEqual(size_t{0}, ledger::g_allocations, L"no allocation in Verify");
        Assert::AreEqual(size_t{0}, ledger::g_frees, L"no free in Verify");
    }

    TEST_METHOD(V11_CounterDetectsAnAllocation)
    {
        // positive control for V11
        ledger::Arm();
        auto* probe = new int{1};
        delete probe;
        ledger::Disarm();
        Assert::AreEqual(size_t{1}, ledger::g_allocations);
        Assert::AreEqual(size_t{1}, ledger::g_frees);
    }

    //
    // PP11: registered receives resolve in posting order, whatever order they complete in
    //
private:
    // a tracked payload receive with its own buffer, holding the send pattern from streamOffset
    static ctsTask MakeOwnReceive(std::vector<char>& buffer, const std::vector<char>& send, uint32_t streamOffset, uint32_t length)
    {
        buffer.assign(send.begin() + streamOffset, send.begin() + streamOffset + length);
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferType = ctsTask::BufferType::Dynamic;
        task.m_buffer = buffer.data();
        task.m_bufferOffset = 0;
        task.m_bufferLength = length;
        task.m_trackIo = true;
        return task;
    }

public:
    TEST_METHOD(PP11_RegisterReceiveReturnsTheOffsetAssumingEarlierReceivesCompleteInFull)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        std::vector<char> a, b, c;
        const ctsTask first = MakeOwnReceive(a, m_send, 0, 16);
        const ctsTask second = MakeOwnReceive(b, m_send, 16, 32);
        const ctsTask third = MakeOwnReceive(c, m_send, 48, 8);
        Assert::AreEqual(0u, verifier.RegisterReceive(first));
        Assert::AreEqual(16u, verifier.RegisterReceive(second));
        Assert::AreEqual(48u, verifier.RegisterReceive(third));
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset(), L"nothing resolved yet");
    }

    TEST_METHOD(PP11_RegisteredOffsetWrapsAt0x10000)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        AdvanceTo(verifier, 0xFFF0);
        std::vector<char> a, b;
        const ctsTask first = MakeOwnReceive(a, m_send, 0xFFF0, 0x20);
        const ctsTask second = MakeOwnReceive(b, m_send, 0xFFF0 + 0x20, 0x20);
        Assert::AreEqual(0xFFF0u, verifier.RegisterReceive(first));
        Assert::AreEqual(0x10u, verifier.RegisterReceive(second), L"0xFFF0 + 0x20 wraps");
        Assert::IsTrue(verifier.Verify(first, 0x20, c_release));
        Assert::IsTrue(verifier.Verify(second, 0x20, c_release));
        Assert::AreEqual(0x30u, verifier.ExpectedReceiveOffset());
    }

    TEST_METHOD(PP11_OutOfOrderCompletionsAreResolvedInPostingOrder)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        std::vector<char> a, b, c;
        const ctsTask first = MakeOwnReceive(a, m_send, 0, 16);
        const ctsTask second = MakeOwnReceive(b, m_send, 16, 16);
        const ctsTask third = MakeOwnReceive(c, m_send, 32, 16);
        for (const ctsTask* task : {&first, &second, &third})
        {
            (void)verifier.RegisterReceive(*task);
        }

        Assert::IsTrue(verifier.Verify(third, 16, c_release), L"held");
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset(), L"a held receive does not advance the offset");
        Assert::IsTrue(verifier.Verify(second, 16, c_release), L"held");
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset());
        Assert::IsTrue(verifier.Verify(first, 16, c_release), L"the oldest completes: all three resolve");
        Assert::AreEqual(48u, verifier.ExpectedReceiveOffset());
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(PP11_PartialCompletionsUseTheActualRunningOffset)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        std::vector<char> a, b, c;
        const ctsTask first = MakeOwnReceive(a, m_send, 0, 16);
        const ctsTask second = MakeOwnReceive(b, m_send, 10, 16); // the bytes that follow a 10-byte first receive
        (void)verifier.RegisterReceive(first);
        (void)verifier.RegisterReceive(second);

        Assert::IsTrue(verifier.Verify(first, 10, c_release));
        Assert::AreEqual(10u, verifier.ExpectedReceiveOffset());
        const ctsTask third = MakeOwnReceive(c, m_send, 26, 16);
        Assert::AreEqual(26u, verifier.RegisterReceive(third), L"prediction: the second still pending in full");
        Assert::IsTrue(verifier.Verify(second, 16, c_release));
        Assert::AreEqual(26u, verifier.ExpectedReceiveOffset());
        Assert::IsTrue(verifier.Verify(third, 16, c_release));
        Assert::AreEqual(42u, verifier.ExpectedReceiveOffset());
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(PP11_HeldReceiveAtThePredictedOffsetFailsWhenAnEarlierReceiveWasShort)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        std::vector<char> a, b;
        const ctsTask first = MakeOwnReceive(a, m_send, 0, 16);
        const ctsTask second = MakeOwnReceive(b, m_send, 16, 16); // right only if the first completed in full
        (void)verifier.RegisterReceive(first);
        (void)verifier.RegisterReceive(second);

        Assert::IsTrue(verifier.Verify(second, 16, c_release), L"not verified while held");
        Assert::IsFalse(verifier.Verify(first, 10, c_release), L"the held receive fails when it drains");
        Assert::AreEqual(1u, g_printErrorInfoCount);
        Assert::AreEqual(26u, verifier.ExpectedReceiveOffset(), L"the offset advances on a mismatch");
    }

    TEST_METHOD(PP11_SkipReceiveResolvesAFailedReceiveAsZeroBytes)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        std::vector<char> a, b;
        const ctsTask first = MakeOwnReceive(a, m_send, 0, 16);
        const ctsTask second = MakeOwnReceive(b, m_send, 0, 16); // the stream did not move past the failed receive
        (void)verifier.RegisterReceive(first);
        (void)verifier.RegisterReceive(second);

        Assert::IsTrue(verifier.Verify(second, 16, c_release), L"held");
        Assert::IsTrue(verifier.SkipReceive(first, c_release), L"the failed receive transferred nothing");
        Assert::AreEqual(16u, verifier.ExpectedReceiveOffset(), L"the held receive verified at offset 0");
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(PP11_SkipReceiveReleasesLaterReceivesThatCompletedFirst)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        std::vector<char> a, b;
        const ctsTask first = MakeOwnReceive(a, m_send, 0, 16);
        const ctsTask second = MakeOwnReceive(b, m_send, 0, 16);
        (void)verifier.RegisterReceive(first);
        (void)verifier.RegisterReceive(second);

        Assert::IsTrue(verifier.SkipReceive(second, c_release), L"a failed receive that is not the oldest is held too");
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset());
        Assert::IsTrue(verifier.Verify(first, 16, c_release));
        Assert::AreEqual(16u, verifier.ExpectedReceiveOffset());
    }

    // B-2
    TEST_METHOD(B2_AbandonDiscardsPendingAndHeldReceivesWithoutVerifyingThem)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        std::vector<char> a, b, c;
        const ctsTask first = MakeOwnReceive(a, m_send, 0, 16);
        const ctsTask second = MakeOwnReceive(b, m_send, 16, 16);
        const ctsTask third = MakeOwnReceive(c, m_send, 32, 16);
        for (const ctsTask* task : {&first, &second, &third})
        {
            (void)verifier.RegisterReceive(*task);
        }
        std::fill(c.begin(), c.end(), static_cast<char>(0x5a)); // wrong, and held
        Assert::IsTrue(verifier.Verify(third, 16, c_release));

        verifier.Abandon(c_release);
        std::fill(a.begin(), a.end(), static_cast<char>(0xa5));
        Assert::IsTrue(verifier.Verify(first, 16, c_release), L"accepted unverified");
        Assert::IsTrue(verifier.Verify(second, 3, c_release), L"accepted unverified, any length");
        Assert::IsTrue(verifier.SkipReceive(third, c_release));
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset(), L"the offset no longer advances");
        Assert::AreEqual(0u, g_printErrorInfoCount, L"nothing is reported");
    }

    TEST_METHOD(B2_AbandonWithNothingPendingStillAcceptsLaterCompletionsUnverified)
    {
        ctsIoPatternVerifyData verifier{m_shared};
        verifier.Abandon(c_release);
        std::vector<char> a;
        ctsTask unregistered = MakeOwnReceive(a, m_send, 0, 16);
        a[0] = static_cast<char>(a[0] ^ 0xff);
        unregistered.m_expectedPatternOffset = 1234; // would fail fast if it were checked
        Assert::IsTrue(verifier.Verify(unregistered, 16, c_release));
        Assert::AreEqual(0u, verifier.ExpectedReceiveOffset());
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    // MsgWaitAll policy: stamped at post time, verified at completion in any order, nothing held
    static ctsTask PostWaitAll(ctsIoPatternVerifyDataWaitAll& verifier, std::vector<char>& buffer, const std::vector<char>& send, uint32_t streamOffset, uint32_t length)
    {
        ctsTask task = MakeOwnReceive(buffer, send, streamOffset, length);
        task.m_expectedPatternOffset = verifier.RegisterReceive(task);
        return task;
    }

    TEST_METHOD(WA_RegisterStampsTheRunningPostedTotalAndWraps)
    {
        ctsIoPatternVerifyDataWaitAll verifier{m_shared};
        Assert::IsFalse(ctsIoPatternVerifyDataWaitAll::c_holdsReceiveSlots);
        std::vector<char> a, b, c;
        const ctsTask first = PostWaitAll(verifier, a, m_send, 0, 0xFFF0);
        const ctsTask second = PostWaitAll(verifier, b, m_send, 0xFFF0, 0x20);
        const ctsTask third = PostWaitAll(verifier, c, m_send, 0x10, 0x20);
        Assert::AreEqual(0u, first.m_expectedPatternOffset);
        Assert::AreEqual(0xFFF0u, second.m_expectedPatternOffset);
        Assert::AreEqual(0x10u, third.m_expectedPatternOffset, L"0xFFF0 + 0x20 wraps");
    }

    TEST_METHOD(WA_CompletionsVerifyImmediatelyInAnyOrder)
    {
        ctsIoPatternVerifyDataWaitAll verifier{m_shared};
        std::vector<char> a, b, c;
        const ctsTask first = PostWaitAll(verifier, a, m_send, 0, 16);
        const ctsTask second = PostWaitAll(verifier, b, m_send, 16, 16);
        const ctsTask third = PostWaitAll(verifier, c, m_send, 32, 16);
        Assert::IsTrue(verifier.Verify(third, 16, c_release));
        Assert::IsTrue(verifier.Verify(first, 16, c_release));
        Assert::IsTrue(verifier.Verify(second, 16, c_release));
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(WA_CorruptionIsDetectedImmediatelyWhileEarlierReceivesAreStillPending)
    {
        ctsIoPatternVerifyDataWaitAll verifier{m_shared};
        std::vector<char> a, b;
        (void)PostWaitAll(verifier, a, m_send, 0, 16);
        const ctsTask second = PostWaitAll(verifier, b, m_send, 16, 16);
        b[3] = static_cast<char>(b[3] ^ 0xff);
        Assert::IsFalse(verifier.Verify(second, 16, c_release), L"no need to wait for the older receive");
        Assert::AreEqual(1u, g_printErrorInfoCount);
    }

    TEST_METHOD(WA_FinalShorterReceiveVerifiesItsBytes)
    {
        ctsIoPatternVerifyDataWaitAll verifier{m_shared};
        std::vector<char> a, b;
        const ctsTask first = PostWaitAll(verifier, a, m_send, 0, 16);
        const ctsTask last = PostWaitAll(verifier, b, m_send, 16, 16); // posted for 16, only 5 remain
        for (size_t i = 5; i < b.size(); ++i)
        {
            b[i] = static_cast<char>(b[i] ^ 0xff);
        }
        Assert::IsTrue(verifier.Verify(first, 16, c_release));
        Assert::IsTrue(verifier.Verify(last, 5, c_release), L"only the transferred bytes are compared");
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(WA_ShortCompletionAtCloseDoesNotAffectEarlierCompletions)
    {
        ctsIoPatternVerifyDataWaitAll verifier{m_shared};
        std::vector<char> a, b, c;
        const ctsTask first = PostWaitAll(verifier, a, m_send, 0, 16);
        const ctsTask second = PostWaitAll(verifier, b, m_send, 16, 16);
        const ctsTask third = PostWaitAll(verifier, c, m_send, 32, 16);
        Assert::IsTrue(verifier.Verify(second, 7, c_release), L"the stream ended inside the second receive");
        Assert::IsTrue(verifier.Verify(first, 16, c_release));
        Assert::IsTrue(verifier.Verify(third, 0, c_release), L"nothing arrives after the end of the stream");
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(WA_ZeroByteAndSkippedReceivesVerifyTrivially)
    {
        ctsIoPatternVerifyDataWaitAll verifier{m_shared};
        std::vector<char> a;
        ctsTask task = PostWaitAll(verifier, a, m_send, 0, 16);
        a[0] = static_cast<char>(a[0] ^ 0xff);
        Assert::IsTrue(verifier.Verify(task, 0, c_release));
        Assert::IsTrue(verifier.SkipReceive(task, c_release));
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(WA_SendsAndUntrackedReceivesAreIgnored)
    {
        ctsIoPatternVerifyDataWaitAll verifier{m_shared};
        std::vector<char> a;
        ctsTask task = PostWaitAll(verifier, a, m_send, 0, 16);
        a[0] = static_cast<char>(a[0] ^ 0xff);
        task.m_trackIo = false;
        Assert::IsTrue(verifier.Verify(task, 16, c_release));
        task.m_trackIo = true;
        task.m_ioAction = ctsTaskAction::Send;
        Assert::IsTrue(verifier.Verify(task, 16, c_release));
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }

    TEST_METHOD(WA_AbandonAcceptsLaterCompletionsUnverified)
    {
        ctsIoPatternVerifyDataWaitAll verifier{m_shared};
        std::vector<char> a;
        const ctsTask task = PostWaitAll(verifier, a, m_send, 0, 16);
        a[0] = static_cast<char>(a[0] ^ 0xff);
        verifier.Abandon(c_release);
        Assert::IsTrue(verifier.Verify(task, 16, c_release), L"a failure must not look like corruption");
        Assert::AreEqual(0u, g_printErrorInfoCount);
    }
};
}
