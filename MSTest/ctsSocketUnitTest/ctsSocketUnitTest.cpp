/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

#include <ctString.hpp>

#include "ctsSocket.h"
#include "ctsSocketState.h"
#include "ctsIOPattern.h"
#include "ctsWinsockLayer.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace std;

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
// Test writer must define specialization of ToString<const Q& q> types used in Assert

template <>
inline std::wstring ToString<shared_ptr<ctl::ctThreadIocp>>(const shared_ptr<ctl::ctThreadIocp>& _tp)
{
    return wil::str_printf<std::wstring>(L"ctl::ctThreadIocp -> 0x%p", _tp.get());
}

template <>
inline std::wstring ToString<wil::network::socket_address>(const wil::network::socket_address& _addr)
{
    return _addr.format_complete_address();
}
}


///
/// Fakes
///
namespace ctsTraffic
{
static DWORD g_printedSocketError = NO_ERROR;
static bool g_printedPatternStatistics = false;

class CompletionPattern final : public ctsIoPatternInterface
{
public:
    explicit CompletionPattern(uint32_t error) noexcept : m_error(error) {}

    void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override
    {
        g_printedSocketError = m_error;
        g_printedPatternStatistics = true;
    }
    void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override {}
    uint32_t GetLastPatternError() const noexcept override { return m_error; }
    void SetIdealSendBacklog(uint32_t) noexcept override {}
    size_t GetRioBufferIdCount() const noexcept override { return 0; }
    ctsTask InitiateIo() noexcept override { return {}; }
    ctsIoStatus CompleteIo(const ctsTask&, uint32_t, uint32_t) noexcept override { return ctsIoStatus::FailedIo; }

private:
    uint32_t m_error;
};

static shared_ptr<ctsIoPatternInterface> g_socketPattern;
static DWORD g_socketStateError = NO_ERROR;

shared_ptr<ctsIoPatternInterface> ctsIoPatternInterface::MakeIoPattern(bool)
{
    Logger::WriteMessage(L"ctsIOPattern::MakeIOPattern\n");
    return std::move(g_socketPattern);
}

[[nodiscard]] wil::cs_leave_scope_exit ctsIoPattern::AcquireIoPatternLock() const noexcept
{
    return {};
}

void ctsSocketState::CompleteState(DWORD error) noexcept
{
    g_socketStateError = error;
    Logger::WriteMessage(L"ctsSocketState::complete_state\n");
}

// ctsSocket::Shutdown is private (friend ctsSocketState); these fakes let the timer tests
// reach it the same way the product does: ctsSocketState calling into its ctsSocket
ctsSocket* g_shutdownTarget = nullptr;

ctsSocketState::ctsSocketState(std::weak_ptr<ctsSocketBroker> pBroker) :
    m_broker(std::move(pBroker))
{
}

ctsSocketState::~ctsSocketState() noexcept = default;

void ctsSocketState::Start() noexcept
{
    g_shutdownTarget->Shutdown();
}

wsIOResult ctsSetLingerToResetSocket(SOCKET) noexcept
{
    return wsIOResult();
}

namespace ctsConfig
{
    ctsConfigSettings* g_configSettings;

    void PrintDebug(PCWSTR _text, ...) noexcept
    {
        va_list args;
        va_start(args, _text);
        std::wstring outputString;
        wil::details::str_vprintf_nothrow<std::wstring>(outputString, _text, args);
        Logger::WriteMessage(wil::str_printf<std::wstring>(L"PrintDebug: %ws\n", outputString.c_str()).c_str());

        va_end(args);
    }

    void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t) noexcept
    {
        Logger::WriteMessage(L"ctsConfig::PrintConnectionResults(address, error)\n");
    }

    void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsTcpStatistics&) noexcept
    {
        Logger::WriteMessage(L"ctsConfig::PrintConnectionResults(ctsTcpStatistics)\n");
    }

    void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsUdpStatistics&) noexcept
    {
        Logger::WriteMessage(L"ctsConfig::PrintConnectionResults(ctsUdpStatistics)\n");
    }

    void PrintConnectionResults(uint32_t error) noexcept
    {
        g_printedSocketError = error;
        Logger::WriteMessage(L"ctsConfig::PrintConnectionResults(error)\n");
    }

    void PrintErrorIfFailed(_In_ PCSTR _text, uint32_t _why) noexcept
    {
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(L"ctsConfig::PrintErrorIfFailed(%hs, %u)", _text, _why).c_str());
    }

    DWORD PrintThrownException() noexcept
    {
        try
        {
            throw;
        }
        catch (const wil::ResultException& e)
        {
            Logger::WriteMessage(
                wil::str_printf<std::wstring>(L"ctsConfig::PrintException(%hs)",
                    e.what()).c_str());
            return Win32FromHresult(e.GetErrorCode());
        }
        catch (const std::exception& e)
        {
            Logger::WriteMessage(
                wil::str_printf<std::wstring>(L"ctsConfig::PrintException(%hs)",
                    e.what()).c_str());
            return WSAENOBUFS;
        }
        catch (...)
        {
            FAIL_FAST();
        }
    }

    bool ShutdownCalled() noexcept
    {
        return false;
    }

    uint32_t ConsoleVerbosity() noexcept
    {
        return 0;
    }
}}

///
/// End of Fakes
///


using namespace ctsTraffic;

namespace ctsUnitTest
{
TEST_CLASS(ctsSocketUnitTest)
{
public:
    TEST_CLASS_INITIALIZE(Setup)
    {
        WSADATA wsa;
        const int startup = WSAStartup(WINSOCK_VERSION, &wsa);
        Assert::AreEqual(0, startup);

        ctsConfig::g_configSettings = new ctsConfig::ctsConfigSettings;
    }

    TEST_CLASS_CLEANUP(Cleanup)
    {
        delete ctsConfig::g_configSettings;
        WSACleanup();
    }

    TEST_METHOD(CompleteStatePreservesSetupErrorUntilPatternHasAResult)
    {
        const auto sends = ctsConfig::g_configSettings->PrePostSends;
        const auto restoreSends = wil::scope_exit([sends]() noexcept { ctsConfig::g_configSettings->PrePostSends = sends; });
        ctsConfig::g_configSettings->PrePostSends = 1;
        const auto parent = make_shared<ctsSocketState>(weak_ptr<ctsSocketBroker>{});

        const struct
        {
            uint32_t patternError;
            DWORD executorError;
            DWORD expected;
            bool printPatternStatistics;
        } cases[] = {
            {c_statusIoRunning, WSAEINVAL, WSAEINVAL, false},
            {WSAECONNRESET, WSAEINVAL, WSAECONNRESET, true},
            {NO_ERROR, WSAEINVAL, NO_ERROR, true},
            {c_statusIoRunning, NO_ERROR, c_statusIoRunning, true},
            {c_statusIoRunning, c_statusIoRunning, c_statusIoRunning, true},
        };
        for (const auto& test : cases)
        {
            const auto socket = make_shared<ctsSocket>(parent);
            g_socketPattern = make_shared<CompletionPattern>(test.patternError);
            socket->SetIoPattern();
            g_socketStateError = ERROR_GEN_FAILURE;
            socket->CompleteState(test.executorError);
            Assert::AreEqual(test.expected, g_socketStateError);
            g_printedSocketError = ERROR_GEN_FAILURE;
            g_printedPatternStatistics = false;
            socket->PrintPatternResults(g_socketStateError);
            Assert::AreEqual(test.expected, g_printedSocketError);
            Assert::AreEqual(test.printPatternStatistics, g_printedPatternStatistics);
        }
    }

    TEST_METHOD(SocketGuardReturnsSocket)
    {
        const auto socket_value(this->create_socket());

        shared_ptr<ctsSocketState> default_socket_state_object;
        const auto test(make_shared<ctsSocket>(default_socket_state_object));

        // set the socket
        test->SetSocket(socket_value);

        // get the socket under lock
        const auto socket_guard(test->AcquireSocketLock());
        Assert::AreEqual(socket_value, socket_guard.GetSocket());
    }

    TEST_METHOD(SocketGuardIsMovable)
    {
        const auto socket_value(this->create_socket());

        shared_ptr<ctsSocketState> default_socket_state_object;
        const auto test(make_shared<ctsSocket>(default_socket_state_object));

        // set the socket
        test->SetSocket(socket_value);

        // validate the object guard
        const auto socket_guard(test->AcquireSocketLock());
        Assert::AreEqual(socket_value, socket_guard.GetSocket());
    }

    TEST_METHOD(CloseSocket)
    {
        const auto socket_value(this->create_socket());

        shared_ptr<ctsSocketState> default_socket_state_object;
        const auto test(make_shared<ctsSocket>(default_socket_state_object));

        test->SetSocket(socket_value);
        {
            const auto socket_guard(test->AcquireSocketLock());
            Assert::AreEqual(socket_value, socket_guard.GetSocket());
        }

        test->CloseSocket();
        {
            const auto socket_guard(test->AcquireSocketLock());
            Assert::AreEqual(INVALID_SOCKET, socket_guard.GetSocket());
        }
    }

    TEST_METHOD(DtorClosesSocket)
    {
        const auto socket_value(this->create_socket());

        shared_ptr<ctsSocketState> default_socket_state_object;
        auto test(make_shared<ctsSocket>(default_socket_state_object));

        test->SetSocket(socket_value);
        {
            const auto socket_guard(test->AcquireSocketLock());
            Assert::AreEqual(socket_value, socket_guard.GetSocket());
        }

        test.reset();

        // since can't directly tell if the socket was closed, as the ctsSocket object is now destroyed
        // - trying to use it should fail with an invalid socket error
        wil::network::socket_address local_addr(AF_INET);
        local_addr.set_address_loopback();
        local_addr.set_port(55555);
        const auto error = ::bind(socket_value, local_addr.sockaddr(), local_addr.size());
        const auto gle = WSAGetLastError();
        Assert::AreEqual(SOCKET_ERROR, error);
        Assert::AreEqual(static_cast<int>(WSAENOTSOCK), gle);
    }

    TEST_METHOD(ThreadPool)
    {
        const auto socket_value(this->create_socket());

        shared_ptr<ctsSocketState> default_socket_state_object;
        const auto test(make_shared<ctsSocket>(default_socket_state_object));

        // when the socket is INVALID_SOCKET, should return a nullptr
        const auto tp1(test->GetIocpThreadpool());
        Assert::AreEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), tp1);

        // once given a real socket, should return a valid TP handle
        test->SetSocket(socket_value);
        const auto tp2(test->GetIocpThreadpool());
        Assert::AreNotEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), tp2);
    }

    TEST_METHOD(LocalAddrs)
    {
        shared_ptr<ctsSocketState> default_socket_state_object;
        const auto test(make_shared<ctsSocket>(default_socket_state_object));

        wil::network::socket_address test_address(AF_INET);

        test_address.set_address_loopback();
        test_address.set_port(55555);

        test->SetLocalSockaddr(test_address);
        Assert::AreEqual(test_address, test->GetLocalSockaddr());
        Assert::AreNotEqual(test->GetRemoteSockaddr(), test->GetLocalSockaddr());
    }

    TEST_METHOD(TargetAddrs)
    {
        shared_ptr<ctsSocketState> default_socket_state_object;
        const auto test(make_shared<ctsSocket>(default_socket_state_object));

        wil::network::socket_address test_address(AF_INET);

        test_address.set_address_loopback();
        test_address.set_port(55555);

        test->SetLocalSockaddr(test_address);
        Assert::AreEqual(test_address, test->GetLocalSockaddr());
        Assert::AreNotEqual(test->GetRemoteSockaddr(), test->GetLocalSockaddr());
    }

    TEST_METHOD(IOCounters)
    {
        shared_ptr<ctsSocketState> default_socket_state_object;
        const auto test(make_shared<ctsSocket>(default_socket_state_object));

        constexpr uint32_t zero{ 0 };
        constexpr uint32_t one{ 1 };
		constexpr uint32_t two{ 2 };

        Logger::WriteMessage(L"Incrementing to 1\n");
        Assert::AreEqual(one, test->IncrementIo());
        Assert::AreEqual(one, test->GetPendedIoCount());

        Logger::WriteMessage(L"Incrementing to 2\n");
        Assert::AreEqual(two, test->IncrementIo());
        Assert::AreEqual(two, test->GetPendedIoCount());

        Logger::WriteMessage(L"Decrementing to 1\n");
        Assert::AreEqual(one, test->DecrementIo());
        Assert::AreEqual(one, test->GetPendedIoCount());

        Logger::WriteMessage(L"Decrementing to 0\n");
        Assert::AreEqual(zero, test->DecrementIo());
        Assert::AreEqual(zero, test->GetPendedIoCount());

        // todo: not sure how to validate going below 0 invokes fail-fast
    }

    // F1: the single timer slot is reusable: tasks scheduled one after another (each after the previous fired,
    // equal and unequal delays) each run exactly once with their own task, none before its own delay
    TEST_METHOD(SetTimer_SequentialTasksEachRunOnce)
    {
        const auto socket = MakeTimerSocket();
        const auto recorder = std::make_shared<TimerRecorder>();

        constexpr int64_t delays[]{50, 50, 80, 30};
        for (uint32_t tag = 0; tag < std::size(delays); ++tag)
        {
            Schedule(socket, recorder, tag, delays[tag]);
            recorder->WaitForCount(tag + 1);
        }

        recorder->AssertEachTagOnce(std::size(delays));
        recorder->AssertNoneEarly();
    }

    // F2: one pending task per socket: a second SetTimer while one is pending throws and schedules nothing;
    // the first task is untouched (runs exactly once, with its own task, at its own delay)
    TEST_METHOD(SetTimer_SecondWhilePendingThrowsAndFirstStillRuns)
    {
        const auto socket = MakeTimerSocket();
        const auto recorder = std::make_shared<TimerRecorder>();

        Schedule(socket, recorder, 0, 1000);
        // shorter delay: if the second replaced or re-armed the slot, tag 1 would run, or tag 0 would run early
        Assert::IsFalse(TrySchedule(socket, recorder, 1, 50), L"a second SetTimer while one was pending did not throw");

        recorder->WaitForCount(1);
        Sleep(200); // past the rejected task's 50 ms, to catch it running late
        const auto fired = recorder->Snapshot();
        Assert::AreEqual(static_cast<size_t>(1), fired.size(), L"expected exactly one callback");
        Assert::AreEqual(0u, fired[0].m_tag, L"the callback did not run with the first task");
        recorder->AssertNoneEarly();

        // the slot is free again once the first task has run
        Assert::IsTrue(TrySchedule(socket, recorder, 2, 20), L"SetTimer after the pending task ran threw");
        recorder->WaitForCount(2);
        Assert::AreEqual(static_cast<size_t>(2), recorder->Snapshot().size());
        Assert::AreEqual(2u, recorder->Snapshot()[1].m_tag);
    }

    // F3: a callback that schedules another task: the new task also runs exactly once
    TEST_METHOD(SetTimer_ReentrantScheduleRunsOnce)
    {
        const auto socket = MakeTimerSocket();
        const auto recorder = std::make_shared<TimerRecorder>();

        ctsTask first{};
        first.m_bufferLength = 0;
        first.m_timeOffsetMilliseconds = 30;
        recorder->MarkScheduled(0, 30);
        socket->SetTimer(first, [recorder](std::weak_ptr<ctsSocket> weakSocket, const ctsTask& task) {
            recorder->Record(task.m_bufferLength);
            if (const auto shared = weakSocket.lock())
            {
                ctsTask second{};
                second.m_bufferLength = 1;
                second.m_timeOffsetMilliseconds = 20;
                recorder->MarkScheduled(1, 20);
                shared->SetTimer(second, [recorder](std::weak_ptr<ctsSocket>, const ctsTask& innerTask) {
                    recorder->Record(innerTask.m_bufferLength);
                });
            }
        });

        recorder->WaitForCount(2);
        recorder->AssertEachTagOnce(2);
        recorder->AssertNoneEarly();
    }

    // F4: concurrent SetTimer from several threads: in each round exactly one call wins the slot, the rest throw,
    // and only the winner's task runs, exactly once. Deterministic: the delay is far longer than the test,
    // so the slot cannot free before every thread has called; Shutdown then runs the pending task once.
    TEST_METHOD(SetTimer_ConcurrentSchedulersOneWinsEachRound)
    {
        constexpr uint32_t threadCount = 4;
        constexpr uint32_t rounds = 25;
        for (uint32_t round = 0; round < rounds; ++round)
        {
            const auto socket = MakeTimerSocket();
            socket->SetSocket(this->create_socket());
            const auto recorder = std::make_shared<TimerRecorder>();

            std::atomic<bool> go{false};
            std::atomic<uint32_t> winners{0};
            std::atomic<uint32_t> winningTag{0};
            std::vector<std::thread> threads;
            for (uint32_t t = 0; t < threadCount; ++t)
            {
                threads.emplace_back([&, t]() {
                    while (!go.load())
                    {
                        std::this_thread::yield();
                    }
                    if (TrySchedule(socket, recorder, t, 600'000))
                    {
                        ++winners;
                        winningTag = t;
                    }
                });
            }
            go = true;
            for (auto& thread : threads)
            {
                thread.join();
            }

            Assert::AreEqual(1u, winners.load(), wil::str_printf<std::wstring>(L"round %u: %u SetTimer calls succeeded", round, winners.load()).c_str());
            Assert::AreEqual(static_cast<size_t>(0), recorder->Snapshot().size(), wil::str_printf<std::wstring>(L"round %u: a task ran before its delay", round).c_str());

            ShutdownSocket(socket);
            const auto fired = recorder->Snapshot();
            Assert::AreEqual(static_cast<size_t>(1), fired.size(), wil::str_printf<std::wstring>(L"round %u: wrong callback count", round).c_str());
            Assert::AreEqual(winningTag.load(), fired[0].m_tag, wil::str_printf<std::wstring>(L"round %u: a losing task ran", round).c_str());
        }
    }

    // F5a: a task still pending at Shutdown runs exactly once, with its own task, before Shutdown returns;
    // no callback runs after Shutdown returns
    TEST_METHOD(SetTimer_PendingTaskRunsOnceBeforeShutdownReturns)
    {
        const auto socket = MakeTimerSocket();
        socket->SetSocket(this->create_socket());
        const auto recorder = std::make_shared<TimerRecorder>();

        Schedule(socket, recorder, 0, 300);
        ShutdownSocket(socket);

        const auto atShutdownReturn = recorder->Snapshot();
        Assert::AreEqual(static_cast<size_t>(1), atShutdownReturn.size(), L"the pending task must run before Shutdown returns");
        recorder->AssertEachTagOnce(1);

        Sleep(700);
        Assert::AreEqual(atShutdownReturn.size(), recorder->Snapshot().size(), L"a callback ran after Shutdown returned");
    }

    // F5b: SetTimer after Shutdown throws, and nothing runs afterward
    TEST_METHOD(SetTimer_AfterShutdownThrowsAndNeverRuns)
    {
        const auto socket = MakeTimerSocket();
        const auto recorder = std::make_shared<TimerRecorder>();

        ShutdownSocket(socket);

        bool threw = false;
        try
        {
            Schedule(socket, recorder, 0, 20);
        }
        catch (...)
        {
            threw = true;
        }

        Sleep(300);
        Assert::AreEqual(static_cast<size_t>(0), recorder->Snapshot().size(), L"a callback scheduled after Shutdown ran");
        Assert::IsTrue(threw, L"SetTimer after Shutdown did not throw");
    }

private:
    static int64_t NowMs() noexcept
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    struct FiredRecord
    {
        uint32_t m_tag;
        int64_t m_firedMs;
    };

    class TimerRecorder
    {
    public:
        void MarkScheduled(uint32_t tag, int64_t delayMs)
        {
            const auto lock = std::scoped_lock(m_lock);
            // sampled before SetTimer: a conservative start for the "not early" check
            m_scheduled[tag] = {NowMs(), delayMs};
        }

        void Record(uint32_t tag)
        {
            const auto lock = std::scoped_lock(m_lock);
            m_fired.push_back({.m_tag = tag, .m_firedMs = NowMs()});
        }

        std::vector<FiredRecord> Snapshot()
        {
            const auto lock = std::scoped_lock(m_lock);
            return m_fired;
        }

        // waits up to 5 seconds for the expected count, then a further 300 ms to catch duplicates
        void WaitForCount(size_t expected)
        {
            const auto deadline = NowMs() + 5000;
            while (Snapshot().size() < expected && NowMs() < deadline)
            {
                Sleep(5);
            }
            Sleep(300);
        }

        void AssertEachTagOnce(uint32_t tagCount)
        {
            const auto fired = Snapshot();
            std::vector<uint32_t> counts(tagCount, 0);
            for (const auto& record : fired)
            {
                Assert::IsTrue(record.m_tag < tagCount, L"callback ran with an unknown task");
                ++counts[record.m_tag];
            }
            for (uint32_t tag = 0; tag < tagCount; ++tag)
            {
                Assert::AreEqual(1u, counts[tag],
                    wil::str_printf<std::wstring>(L"task %u ran %u times (%zu callbacks total for %u tasks)",
                        tag, counts[tag], fired.size(), tagCount).c_str());
            }
        }

        void AssertNoneEarly()
        {
            const auto fired = Snapshot();
            const auto lock = std::scoped_lock(m_lock);
            const auto toleranceMs = TimerToleranceMs();
            for (const auto& record : fired)
            {
                const auto& [scheduledMs, delayMs] = m_scheduled.at(record.m_tag);
                // the timer is only as precise as the system clock tick (~15.6 ms), so a callback may fire up to a tick early
                Assert::IsTrue(record.m_firedMs - scheduledMs >= delayMs - toleranceMs,
                    wil::str_printf<std::wstring>(L"task %u ran after %lld ms, before its %lld ms delay (tolerance %lld ms)",
                        record.m_tag, record.m_firedMs - scheduledMs, delayMs, toleranceMs).c_str());
            }
        }

        static int64_t TimerToleranceMs() noexcept
        {
            DWORD adjustment = 0;
            DWORD incrementHns = 0;
            BOOL disabled = FALSE;
            int64_t tickMs = 16;
            if (GetSystemTimeAdjustment(&adjustment, &incrementHns, &disabled))
            {
                tickMs = static_cast<int64_t>(incrementHns) / 10'000;
            }
            return (std::max)(int64_t{16}, 2 * tickMs);
        }

    private:
        std::mutex m_lock;
        std::vector<FiredRecord> m_fired;
        std::map<uint32_t, std::pair<int64_t, int64_t>> m_scheduled;
    };

    static std::shared_ptr<ctsSocket> MakeTimerSocket()
    {
        const shared_ptr<ctsSocketState> noParent;
        return make_shared<ctsSocket>(noParent);
    }

    static void Schedule(const std::shared_ptr<ctsSocket>& socket, const std::shared_ptr<TimerRecorder>& recorder, uint32_t tag, int64_t delayMs)
    {
        ctsTask task{};
        task.m_ioAction = ctsTaskAction::Send;
        task.m_bufferLength = tag;
        task.m_timeOffsetMilliseconds = delayMs;
        recorder->MarkScheduled(tag, delayMs);
        socket->SetTimer(task, [recorder](std::weak_ptr<ctsSocket>, const ctsTask& firedTask) {
            recorder->Record(firedTask.m_bufferLength);
        });
    }

    // returns false if SetTimer threw
    static bool TrySchedule(const std::shared_ptr<ctsSocket>& socket, const std::shared_ptr<TimerRecorder>& recorder, uint32_t tag, int64_t delayMs) noexcept
    {
        try
        {
            Schedule(socket, recorder, tag, delayMs);
            return true;
        }
        catch (...)
        {
            return false;
        }
    }

    static void ShutdownSocket(const std::shared_ptr<ctsSocket>& socket)
    {
        g_shutdownTarget = socket.get();
        const auto state = std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{});
        state->Start();
        g_shutdownTarget = nullptr;
    }

    [[nodiscard]] SOCKET create_socket() const
    {
        // create a valid UDP socket
        const SOCKET socket_value(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
        const auto gle = WSAGetLastError();
        Logger::WriteMessage(wil::str_printf<std::wstring>(L"Created SOCKET value 0x%x (gle %d)\n", socket_value, gle).c_str());
        Assert::AreNotEqual(INVALID_SOCKET, socket_value);

        return socket_value;
    }
};
}
