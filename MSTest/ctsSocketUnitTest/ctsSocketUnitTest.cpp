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
#include <functional>
#include <map>
#include <mutex>
#include <span>
#include <thread>
#include <vector>

#include <ctString.hpp>

#include "ctsSocket.h"
#include "ctsSocketState.h"
#include "ctsIOPattern.h"
#include "ctsIOPatternUdpClient.h"
#include "ctsIOPatternUdpServices.h"
#include "ctsWinsockLayer.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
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

class TrackingPattern final : public ctsIoPatternInterface
{
public:
    void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override {}
    void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override {}
    uint32_t GetLastPatternError() const noexcept override { return NO_ERROR; }
    void SetParent(const std::shared_ptr<ctsSocket>&) noexcept override
    {
        m_setParentCalls.fetch_add(1, std::memory_order_acq_rel);
    }
    void SetIdealSendBacklog(uint32_t) noexcept override {}
    size_t GetRioBufferIdCount() const noexcept override { return 0; }
    ctsTask InitiateIo() noexcept override { return {}; }
    ctsIoStatus CompleteIo(const ctsTask&, uint32_t, uint32_t) noexcept override { return ctsIoStatus::CompletedIo; }

    std::atomic<uint32_t> m_setParentCalls{0};
};

class IsbTrackingPattern final : public ctsIoPatternInterface
{
public:
    void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override {}
    void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override {}
    uint32_t GetLastPatternError() const noexcept override { return NO_ERROR; }
    void SetIdealSendBacklog(uint32_t isb) noexcept override
    {
        m_isbCalls.fetch_add(1, std::memory_order_acq_rel);
        m_lastIsb.store(isb, std::memory_order_release);
    }
    size_t GetRioBufferIdCount() const noexcept override { return 0; }
    ctsTask InitiateIo() noexcept override { return {}; }
    ctsIoStatus CompleteIo(const ctsTask&, uint32_t, uint32_t) noexcept override { return ctsIoStatus::CompletedIo; }

    std::atomic<uint32_t> m_isbCalls{0};
    std::atomic<uint32_t> m_lastIsb{0};
};

static shared_ptr<ctsIoPatternInterface> g_socketPattern;
static std::function<void()> g_onMakeIoPattern;
static DWORD g_socketStateError = NO_ERROR;

shared_ptr<ctsIoPatternInterface> ctsIoPatternInterface::MakeIoPattern(bool)
{
    Logger::WriteMessage(L"ctsIOPattern::MakeIOPattern\n");
    if (g_onMakeIoPattern)
    {
        auto hook = std::move(g_onMakeIoPattern);
        hook();
    }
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

static std::atomic<uint32_t> g_lingerResetCount{0};
static std::atomic<SOCKET> g_lastLingerResetSocket{INVALID_SOCKET};

wsIOResult ctsSetLingerToResetSocket(SOCKET socket) noexcept
{
    g_lingerResetCount.fetch_add(1, std::memory_order_acq_rel);
    g_lastLingerResetSocket.store(socket, std::memory_order_release);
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

    const MediaStreamSettings& GetMediaStream() noexcept
    {
        static constexpr MediaStreamSettings defaults{.DatagramMaxSize = 1400};
        return defaults;
    }

    void PrintJitterUpdate(const JitterFrameEntry&, const JitterFrameEntry&) noexcept
    {
    }

    void PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
    {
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

    TEST_METHOD(GetIocpThreadpoolReturnsNullAfterCloseSocketAndAfterShutdown)
    {
        // Closed socket must return nullptr even after m_tpIocp was previously created.
        {
            const auto test = MakeTimerSocket();
            test->SetSocket(this->create_socket());
            const auto tpBeforeClose = test->GetIocpThreadpool();
            Assert::AreNotEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), tpBeforeClose);

            test->CloseSocket();
            const auto tpAfterClose = test->GetIocpThreadpool();
            Assert::AreEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), tpAfterClose);
        }

        // Shut-down socket must return nullptr after Shutdown().
        {
            const auto test = MakeTimerSocket();
            test->SetSocket(this->create_socket());
            const auto tpBeforeShutdown = test->GetIocpThreadpool();
            Assert::AreNotEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), tpBeforeShutdown);

            ShutdownSocket(test);
            Assert::IsTrue(test->IsShutdown());
            const auto tpAfterShutdown = test->GetIocpThreadpool();
            Assert::AreEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), tpAfterShutdown);
        }
    }

    TEST_METHOD(SetSocketAfterShutdownRejectsAndClosesLateHandle)
    {
        const auto test = MakeTimerSocket();
        ShutdownSocket(test);
        Assert::IsTrue(test->IsShutdown());

        const SOCKET lateSocket = this->create_socket();
        int sockType = 0;
        int optLen = sizeof(sockType);
        Assert::AreEqual(0, ::getsockopt(lateSocket, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen));

        test->SetSocket(lateSocket);

        Assert::AreEqual(INVALID_SOCKET, test->AcquireSocketLock().GetSocket());
        Assert::AreEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), test->GetIocpThreadpool());

        // Transferred handle must have been closed rather than leaked.
        optLen = sizeof(sockType);
        const int afterResult = ::getsockopt(lateSocket, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen);
        const int gle = WSAGetLastError();
        Assert::AreEqual(SOCKET_ERROR, afterResult);
        Assert::AreEqual(static_cast<int>(WSAENOTSOCK), gle);
    }

    TEST_METHOD(ConcurrentSetSocketAndShutdownAlwaysLeavesSocketClosed)
    {
        struct RaceSync
        {
            std::atomic<bool> m_workerReady{false};
            std::atomic<bool> m_go{false};
        };

        constexpr uint32_t rounds = 128;
        for (uint32_t round = 0; round < rounds; ++round)
        {
            const auto socketObj = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
            const SOCKET rawSocket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            Assert::AreNotEqual(INVALID_SOCKET, rawSocket,
                wil::str_printf<std::wstring>(L"round %u: failed to create TCP socket (gle %d)", round, WSAGetLastError()).c_str());
            wil::unique_socket socketGuard{rawSocket};

            int sockType = 0;
            int optLen = sizeof(sockType);
            Assert::AreEqual(0, ::getsockopt(rawSocket, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen),
                wil::str_printf<std::wstring>(L"round %u: pre-race getsockopt failed", round).c_str());
            Assert::AreEqual(SOCK_STREAM, sockType,
                wil::str_printf<std::wstring>(L"round %u: expected SOCK_STREAM before race", round).c_str());

            const auto sync = std::make_shared<RaceSync>();
            std::thread worker;
            const auto joinWorker = wil::scope_exit([&worker, &sync]() noexcept {
                sync->m_go.store(true, std::memory_order_release);
                if (worker.joinable())
                {
                    worker.join();
                }
            });

            if ((round % 2u) == 0u)
            {
                worker = std::thread([socketObj, sync]() {
                    sync->m_workerReady.store(true, std::memory_order_release);
                    while (!sync->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    ShutdownSocket(socketObj);
                });
                while (!sync->m_workerReady.load(std::memory_order_acquire))
                {
                    std::this_thread::yield();
                }
                sync->m_go.store(true, std::memory_order_release);
                socketObj->SetSocket(socketGuard.release());
            }
            else
            {
                worker = std::thread([socketObj, sync, rawSocket]() noexcept {
                    sync->m_workerReady.store(true, std::memory_order_release);
                    while (!sync->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    socketObj->SetSocket(rawSocket);
                });
                (void)socketGuard.release();
                while (!sync->m_workerReady.load(std::memory_order_acquire))
                {
                    std::this_thread::yield();
                }
                sync->m_go.store(true, std::memory_order_release);
                ShutdownSocket(socketObj);
            }

            worker.join();

            Assert::IsTrue(socketObj->IsShutdown(),
                wil::str_printf<std::wstring>(L"round %u: ctsSocket must report IsShutdown after race", round).c_str());
            Assert::AreEqual(INVALID_SOCKET, socketObj->AcquireSocketLock().GetSocket(),
                wil::str_printf<std::wstring>(L"round %u: stored socket must be INVALID_SOCKET after race", round).c_str());
            Assert::AreEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), socketObj->GetIocpThreadpool(),
                wil::str_printf<std::wstring>(L"round %u: GetIocpThreadpool must return nullptr after race", round).c_str());

            optLen = sizeof(sockType);
            const int afterResult = ::getsockopt(rawSocket, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen);
            const int gle = WSAGetLastError();
            Assert::AreEqual(SOCKET_ERROR, afterResult,
                wil::str_printf<std::wstring>(L"round %u: raw TCP handle remained open after race", round).c_str());
            Assert::AreEqual(static_cast<int>(WSAENOTSOCK), gle,
                wil::str_printf<std::wstring>(L"round %u: expected WSAENOTSOCK for closed handle", round).c_str());
        }
    }

    TEST_METHOD(SetIoPatternAfterOrDuringShutdownDoesNotSetParentOrStorePattern)
    {
        const auto savedPrePostSends = ctsConfig::g_configSettings->PrePostSends;
        const auto restoreGlobals = wil::scope_exit([savedPrePostSends]() noexcept {
            ctsConfig::g_configSettings->PrePostSends = savedPrePostSends;
            g_onMakeIoPattern = nullptr;
            g_socketPattern.reset();
        });
        ctsConfig::g_configSettings->PrePostSends = 1;

        // Case 1: Shutdown runs before SetIoPattern().
        {
            const auto test = MakeTimerSocket();
            const auto pattern = make_shared<TrackingPattern>();
            g_socketPattern = pattern;

            ShutdownSocket(test);
            test->SetIoPattern();

            Assert::AreEqual(0u, pattern->m_setParentCalls.load(std::memory_order_acquire));
            Assert::IsTrue(test->AcquireSocketLock().GetPattern() == nullptr);
            Assert::IsTrue(g_socketPattern == pattern, L"SetIoPattern after Shutdown must exit before MakeIoPattern");
            g_socketPattern.reset();
        }

        // Case 2: Shutdown races during MakeIoPattern() before SetIoPattern() re-acquires the lock.
        {
            const auto test = MakeTimerSocket();
            const auto pattern = make_shared<TrackingPattern>();
            g_socketPattern = pattern;
            g_onMakeIoPattern = [test]() {
                ShutdownSocket(test);
            };

            test->SetIoPattern();

            Assert::IsTrue(test->IsShutdown());
            Assert::IsTrue(g_socketPattern == nullptr, L"MakeIoPattern must have returned the pattern before Shutdown check");
            Assert::AreEqual(0u, pattern->m_setParentCalls.load(std::memory_order_acquire));
            Assert::IsTrue(test->AcquireSocketLock().GetPattern() == nullptr);
        }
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

            struct SchedulerSync
            {
                std::atomic<bool> m_go{false};
                std::atomic<uint32_t> m_winners{0};
                std::atomic<uint32_t> m_winningTag{0};
            };

            const auto sync = std::make_shared<SchedulerSync>();
            std::vector<std::thread> threads;
            threads.reserve(threadCount);
            const auto joinThreads = wil::scope_exit([&threads, &sync]() noexcept {
                sync->m_go.store(true, std::memory_order_release);
                for (auto& thread : threads)
                {
                    if (thread.joinable())
                    {
                        thread.join();
                    }
                }
            });
            for (uint32_t t = 0; t < threadCount; ++t)
            {
                threads.emplace_back([socket, recorder, sync, t]() noexcept {
                    while (!sync->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    if (TrySchedule(socket, recorder, t, 600'000))
                    {
                        sync->m_winners.fetch_add(1, std::memory_order_acq_rel);
                        sync->m_winningTag.store(t, std::memory_order_release);
                    }
                });
            }
            sync->m_go.store(true, std::memory_order_release);
            for (auto& thread : threads)
            {
                thread.join();
            }

            Assert::AreEqual(1u, sync->m_winners.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: %u SetTimer calls succeeded", round, sync->m_winners.load(std::memory_order_acquire)).c_str());
            Assert::AreEqual(static_cast<size_t>(0), recorder->Snapshot().size(), wil::str_printf<std::wstring>(L"round %u: a task ran before its delay", round).c_str());

            ShutdownSocket(socket);
            const auto fired = recorder->Snapshot();
            Assert::AreEqual(static_cast<size_t>(1), fired.size(), wil::str_printf<std::wstring>(L"round %u: wrong callback count", round).c_str());
            Assert::AreEqual(sync->m_winningTag.load(std::memory_order_acquire), fired[0].m_tag, wil::str_printf<std::wstring>(L"round %u: a losing task ran", round).c_str());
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

    // Stage T race 1: a timer callback racing Shutdown runs exactly once and never after Shutdown returns.
    TEST_METHOD(SetTimer_CallbackRacingShutdown_RunsExactlyOnceAndNeverAfterShutdown)
    {
        constexpr uint32_t rounds = 30;
        for (uint32_t round = 0; round < rounds; ++round)
        {
            auto socket = MakeTimerSocket();
            socket->SetSocket(this->create_socket());

            struct RaceState
            {
                std::atomic<uint32_t> m_runs{0};
                std::atomic<bool> m_go{false};
                std::atomic<bool> m_shutdownReturned{false};
                std::atomic<bool> m_ranAfterShutdown{false};
                wil::unique_event m_entered{wil::EventOptions::ManualReset};
                wil::unique_event m_allowExit{wil::EventOptions::ManualReset};
                wil::unique_event m_shutdownFinished{wil::EventOptions::ManualReset};
                bool m_holdInsideCallback{false};
            };

            auto state = std::make_shared<RaceState>();
            state->m_holdInsideCallback = (round % 2u) == 0u;
            const auto releaseOnExit = wil::scope_exit([&state]() noexcept {
                state->m_allowExit.SetEvent();
            });

            ctsTask task{};
            task.m_ioAction = ctsTaskAction::Send;
            task.m_bufferLength = round;
            task.m_timeOffsetMilliseconds = state->m_holdInsideCallback ? 1 : 0;

            if (state->m_holdInsideCallback)
            {
                // Even rounds: force Shutdown to collide with an actively executing callback.
                socket->SetTimer(task, [state](std::weak_ptr<ctsSocket>, const ctsTask&) noexcept {
                    if (state->m_shutdownReturned.load(std::memory_order_acquire))
                    {
                        state->m_ranAfterShutdown.store(true, std::memory_order_release);
                    }
                    state->m_runs.fetch_add(1, std::memory_order_acq_rel);
                    state->m_entered.SetEvent();
                    (void)state->m_allowExit.wait(5000);
                });

                Assert::IsTrue(state->m_entered.wait(5000),
                    wil::str_printf<std::wstring>(L"round %u: callback did not start", round).c_str());

                std::thread shutdownThread([socket, state]() {
                    ShutdownSocket(socket);
                    state->m_shutdownReturned.store(true, std::memory_order_release);
                    state->m_shutdownFinished.SetEvent();
                });
                const auto joinOnExit = wil::scope_exit([&shutdownThread, &state]() noexcept {
                    state->m_allowExit.SetEvent();
                    if (shutdownThread.joinable())
                    {
                        shutdownThread.join();
                    }
                });

                // Shutdown must wait for the in-flight callback before returning.
                Assert::IsFalse(state->m_shutdownFinished.wait(20),
                    wil::str_printf<std::wstring>(L"round %u: Shutdown returned while callback was still active", round).c_str());

                state->m_allowExit.SetEvent();
                Assert::IsTrue(state->m_shutdownFinished.wait(5000),
                    wil::str_printf<std::wstring>(L"round %u: Shutdown hung waiting for callback", round).c_str());
                shutdownThread.join();
            }
            else
            {
                // Odd rounds: race an immediate 0ms timer fire against Shutdown from another thread.
                std::thread shutdownThread([socket, state]() {
                    while (!state->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    ShutdownSocket(socket);
                    state->m_shutdownReturned.store(true, std::memory_order_release);
                });
                const auto joinOnExit = wil::scope_exit([&shutdownThread, &state]() noexcept {
                    state->m_go.store(true, std::memory_order_release);
                    if (shutdownThread.joinable())
                    {
                        shutdownThread.join();
                    }
                });

                socket->SetTimer(task, [state](std::weak_ptr<ctsSocket>, const ctsTask&) noexcept {
                    if (state->m_shutdownReturned.load(std::memory_order_acquire))
                    {
                        state->m_ranAfterShutdown.store(true, std::memory_order_release);
                    }
                    state->m_runs.fetch_add(1, std::memory_order_acq_rel);
                });
                state->m_go.store(true, std::memory_order_release);
                shutdownThread.join();
            }

            Assert::AreEqual(1u, state->m_runs.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: callback must run exactly once", round).c_str());
            Assert::IsFalse(state->m_ranAfterShutdown.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: callback ran after Shutdown returned", round).c_str());

            socket.reset();
            Assert::AreEqual(1u, state->m_runs.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: callback ran during or after destruction", round).c_str());
        }
    }

    // Stage T race 2: concurrent SetTimer calls racing Shutdown yield only contract error codes,
    // at most one task is accepted, accepted tasks run once, and rejected tasks never run.
    TEST_METHOD(SetTimer_ConcurrentScheduleRacingShutdown_AcceptedTasksRunOnceRejectedNeverRun)
    {
        constexpr uint32_t schedulerCount = 4;
        constexpr uint32_t rounds = 30;
        for (uint32_t round = 0; round < rounds; ++round)
        {
            const auto socket = MakeTimerSocket();
            socket->SetSocket(this->create_socket());
            const auto recorder = std::make_shared<TimerRecorder>();

            struct RaceSync
            {
                std::atomic<uint32_t> m_ready{0};
                std::atomic<bool> m_go{false};
                std::vector<DWORD> m_results;

                explicit RaceSync(uint32_t count) : m_results(count, ERROR_INVALID_FUNCTION) {}
            };

            const auto sync = std::make_shared<RaceSync>(schedulerCount);
            std::vector<std::thread> threads;
            threads.reserve(schedulerCount + 1);
            const auto joinThreads = wil::scope_exit([&threads, &sync]() noexcept {
                sync->m_go.store(true, std::memory_order_release);
                for (auto& thread : threads)
                {
                    if (thread.joinable())
                    {
                        thread.join();
                    }
                }
            });

            for (uint32_t t = 0; t < schedulerCount; ++t)
            {
                threads.emplace_back([socket, recorder, sync, t]() {
                    sync->m_ready.fetch_add(1, std::memory_order_acq_rel);
                    while (!sync->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    sync->m_results[t] = TryScheduleWithError(socket, recorder, t, 60'000);
                });
            }
            threads.emplace_back([socket, sync]() {
                sync->m_ready.fetch_add(1, std::memory_order_acq_rel);
                while (!sync->m_go.load(std::memory_order_acquire))
                {
                    std::this_thread::yield();
                }
                ShutdownSocket(socket);
            });

            while (sync->m_ready.load(std::memory_order_acquire) < schedulerCount + 1)
            {
                std::this_thread::yield();
            }
            sync->m_go.store(true, std::memory_order_release);

            for (auto& thread : threads)
            {
                thread.join();
            }

            uint32_t acceptedCount = 0;
            uint32_t winningTag = schedulerCount;
            for (uint32_t t = 0; t < schedulerCount; ++t)
            {
                const DWORD err = sync->m_results[t];
                Assert::IsTrue(
                    err == NO_ERROR || err == WSAECONNABORTED || err == WSAEALREADY,
                    wil::str_printf<std::wstring>(L"round %u thread %u: unexpected SetTimer error %lu", round, t, err).c_str());
                if (err == NO_ERROR)
                {
                    ++acceptedCount;
                    winningTag = t;
                }
            }

            Assert::IsTrue(acceptedCount <= 1u,
                wil::str_printf<std::wstring>(L"round %u: more than one SetTimer call succeeded (%u)", round, acceptedCount).c_str());

            const auto fired = recorder->Snapshot();
            Assert::AreEqual(static_cast<size_t>(acceptedCount), fired.size(),
                wil::str_printf<std::wstring>(L"round %u: fired count (%zu) != accepted count (%u)", round, fired.size(), acceptedCount).c_str());
            if (acceptedCount == 1u)
            {
                Assert::AreEqual(winningTag, fired[0].m_tag,
                    wil::str_printf<std::wstring>(L"round %u: rejected task tag %u ran instead of accepted tag %u", round, fired[0].m_tag, winningTag).c_str());
            }
        }
    }

    // Stage T race 3: a callback that reentrantly reschedules via SetTimer while another thread runs
    // Shutdown and drops the last references must never UAF, hang, or run after Shutdown returns.
    TEST_METHOD(SetTimer_ReentrantRescheduleRacingShutdownAndDestruction_NoUafNoHang)
    {
        constexpr uint32_t rounds = 25;
        constexpr uint32_t maxChainLength = 8;
        for (uint32_t round = 0; round < rounds; ++round)
        {
            struct ChainState
            {
                std::atomic<uint32_t> m_runs{0};
                std::atomic<uint32_t> m_runsAfterShutdown{0};
                std::atomic<DWORD> m_unexpectedError{NO_ERROR};
                std::atomic<bool> m_shutdownReturned{false};
                wil::unique_event m_firstEntered{wil::EventOptions::ManualReset};
                std::function<void(std::weak_ptr<ctsSocket>, const ctsTask&)> m_callback;
            };

            auto state = std::make_shared<ChainState>();
            auto weakState = std::weak_ptr<ChainState>(state);
            state->m_callback = [weakState](std::weak_ptr<ctsSocket> weakSocket, const ctsTask&) {
                const auto sharedState = weakState.lock();
                if (!sharedState)
                {
                    return;
                }
                if (sharedState->m_shutdownReturned.load(std::memory_order_acquire))
                {
                    sharedState->m_runsAfterShutdown.fetch_add(1, std::memory_order_acq_rel);
                }
                const uint32_t runIndex = sharedState->m_runs.fetch_add(1, std::memory_order_acq_rel) + 1;
                if (runIndex == 1)
                {
                    sharedState->m_firstEntered.SetEvent();
                }
                if (runIndex >= maxChainLength)
                {
                    return;
                }

                if (const auto lockedSocket = weakSocket.lock())
                {
                    ctsTask nextTask{};
                    nextTask.m_ioAction = ctsTaskAction::Send;
                    nextTask.m_bufferLength = runIndex;
                    nextTask.m_timeOffsetMilliseconds = 1;
                    try
                    {
                        auto cbCopy = sharedState->m_callback;
                        lockedSocket->SetTimer(nextTask, std::move(cbCopy));
                    }
                    catch (const wil::ResultException& e)
                    {
                        const DWORD err = ctsConfig::Win32FromHresult(e.GetErrorCode());
                        if (err != WSAECONNABORTED)
                        {
                            sharedState->m_unexpectedError.store(err, std::memory_order_release);
                        }
                    }
                }
            };

            auto socket = MakeTimerSocket();
            socket->SetSocket(this->create_socket());

            ctsTask initialTask{};
            initialTask.m_ioAction = ctsTaskAction::Send;
            initialTask.m_bufferLength = 0;
            initialTask.m_timeOffsetMilliseconds = 1;
            {
                auto cbCopy = state->m_callback;
                socket->SetTimer(initialTask, std::move(cbCopy));
            }

            // Racing thread waits for the first callback to enter, then shuts down and drops its reference.
            std::thread shutdownThread([sock = socket, state]() mutable {
                (void)state->m_firstEntered.wait(5000);
                ShutdownSocket(sock);
                state->m_shutdownReturned.store(true, std::memory_order_release);
                sock.reset();
            });
            const auto joinOnExit = wil::scope_exit([&shutdownThread, &state]() noexcept {
                if (shutdownThread.joinable())
                {
                    state->m_firstEntered.SetEvent();
                    shutdownThread.join();
                }
            });

            // Drop main thread's reference while shutdown thread owns the socket, then join so destruction completes.
            socket.reset();
            shutdownThread.join();

            // Break the self-reference cycle in ChainState after Shutdown has drained all callbacks.
            state->m_callback = nullptr;

            Assert::IsTrue(state->m_runs.load(std::memory_order_acquire) >= 1u,
                wil::str_printf<std::wstring>(L"round %u: initial callback never ran", round).c_str());
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), state->m_unexpectedError.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: reentrant SetTimer returned unexpected error", round).c_str());
            Assert::AreEqual(0u, state->m_runsAfterShutdown.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: callback ran after Shutdown returned", round).c_str());
        }
    }

    // Q20/Q25 real-timer teardown: ctsSocket owning ctsIoPatternUdpClient<> with real threadpool timers
    // actively firing and acquiring ctsSocket::m_lock via AcquireSocketLock while another thread runs
    // Shutdown() and releases ctsSocket. Proves zero deadlock, zero callbacks after Shutdown, clean destruction.
    TEST_METHOD(UdpClientRealTimers_ShutdownAndDestructionDuringActiveFiring_NoDeadlockNoCallbackAfterShutdown)
    {
        constexpr uint32_t c_frameBytes = 100;
        constexpr uint32_t c_maxDatagram = 1400;
        constexpr uint32_t rounds = 15;

        const uint32_t sharedSize = ctsIoPatternSharedBufferSize(c_maxDatagram);
        std::vector<char> sendBuf(sharedSize, 0x5A);
        std::vector<char> recvBuf(sharedSize, 0);
        const ctsIoPatternSharedBuffers sharedBuffers{
            .m_sendBuffer = sendBuf.data(),
            .m_receiveBuffer = recvBuf.data(),
            .m_sharedBufferSize = sharedSize,
            .m_maxBufferSize = c_maxDatagram
        };

        const details::pattern::ctsIoPatternUdpClientSettings settings{
            .m_framesPerSecond = 200,
            .m_finalFrame = 200,
            .m_bufferedFrames = 2,
            .m_frameSizeBytes = c_frameBytes,
            .m_maxDatagramBytes = c_maxDatagram,
            .m_receivesToPost = 2
        };

        struct TeardownState
        {
            std::atomic<uint32_t> m_timerLockAcquisitions{0};
            std::atomic<uint32_t> m_activityAfterShutdown{0};
            std::atomic<bool> m_shutdownReturned{false};
            wil::unique_event m_timerActive{wil::EventOptions::ManualReset};
            wil::unique_event m_lateActivity{wil::EventOptions::ManualReset};
        };

        // Delegates every call to production ctsIoPatternUdpDefaultServices() (real threadpool timers
        // and real ctsSocket::AcquireLock) while observing timer entry and post-shutdown quietness.
        class ObservingProductionServices final : public details::pattern::ctsIoPatternUdpServices
        {
        public:
            explicit ObservingProductionServices(std::shared_ptr<TeardownState> state) noexcept :
                m_inner(details::pattern::ctsIoPatternUdpDefaultServices()),
                m_state(std::move(state))
            {
            }

            void AddBitsReceived(int64_t bits) noexcept override { m_inner.AddBitsReceived(bits); }
            void IncrementFrames(details::pattern::ctsIoPatternUdpFrameCounter counter) noexcept override { m_inner.IncrementFrames(counter); }
            void AddDroppedFrames(int64_t frames) noexcept override { m_inner.AddDroppedFrames(frames); }
            void PrintJitter(
                const details::pattern::ctsIoPatternUdpFrameEntry& current,
                const details::pattern::ctsIoPatternUdpFrameEntry& previous) noexcept override
            {
                m_inner.PrintJitter(current, previous);
            }
            void PrintError(const wchar_t* text) noexcept override { m_inner.PrintError(text); }
            std::unique_ptr<details::pattern::ctsIoPatternUdpTimer> CreateTimer(std::function<void()> timerCallback) override
            {
                return m_inner.CreateTimer(std::move(timerCallback));
            }
            details::pattern::ctsIoPatternUdpSocketLock AcquireSocketLock(const std::weak_ptr<ctsSocket>& parent) noexcept override
            {
                if (m_state->m_shutdownReturned.load(std::memory_order_acquire))
                {
                    m_state->m_activityAfterShutdown.fetch_add(1, std::memory_order_acq_rel);
                    m_state->m_lateActivity.SetEvent();
                }
                auto guard = m_inner.AcquireSocketLock(parent);
                if (guard && m_state->m_timerLockAcquisitions.fetch_add(1, std::memory_order_acq_rel) == 0)
                {
                    m_state->m_timerActive.SetEvent();
                }
                return guard;
            }
            void PrintConnectionResults(
                const wil::network::socket_address& localAddr,
                const wil::network::socket_address& remoteAddr,
                uint32_t error,
                const ctsUdpStatistics& stats) noexcept override
            {
                m_inner.PrintConnectionResults(localAddr, remoteAddr, error, stats);
            }

        private:
            details::pattern::ctsIoPatternUdpServices& m_inner;
            std::shared_ptr<TeardownState> m_state;
        };

        for (uint32_t round = 0; round < rounds; ++round)
        {
            auto state = std::make_shared<TeardownState>();
            ObservingProductionServices services(state);

            auto client = std::make_shared<ctsIoPatternUdpClient<>>(
                services,
                sharedBuffers,
                settings,
                false);
            client->RegisterCallback([state](const ctsTask&) noexcept {
                if (state->m_shutdownReturned.load(std::memory_order_acquire))
                {
                    state->m_activityAfterShutdown.fetch_add(1, std::memory_order_acq_rel);
                    state->m_lateActivity.SetEvent();
                }
            });

            g_socketPattern = client;
            auto sock = MakeTimerSocket();
            sock->SetSocket(this->create_socket());
            sock->SetIoPattern();
            Assert::IsTrue(g_socketPattern == nullptr, L"SetIoPattern must consume g_socketPattern");

            {
                const auto lock = sock->AcquireSocketLock();

                // Post receives to arm both real threadpool timers (START + renderer).
                auto firstRecv = client->InitiateIo();
                Assert::IsTrue(firstRecv.m_ioAction == ctsTaskAction::Recv);
                const auto secondRecv = client->InitiateIo();
                Assert::IsTrue(secondRecv.m_ioAction == ctsTaskAction::Recv);

                // Feed frame 1 so the real renderer timer ticks every ~5 ms while acquiring ctsSocket::m_lock.
                const std::span<char> frameSpan(firstRecv.RecvBuffer(), firstRecv.m_bufferLength);
                details::pattern::ctsIoPatternUdpFraming::EncodeDataHeader(
                    frameSpan, details::pattern::ctsIoPatternUdpDataHeader{.m_sequenceNumber = 1, .m_qpc = 100, .m_qpf = 1000});
                Assert::IsTrue(client->CompleteIo(firstRecv, firstRecv.m_bufferLength, NO_ERROR) == ctsIoStatus::ContinueIo);
            }

            // Wait until the real threadpool timer has acquired ctsSocket::m_lock and is actively ticking.
            Assert::IsTrue(state->m_timerActive.wait(5000),
                wil::str_printf<std::wstring>(L"round %u: real UDP client timer never acquired socket lock", round).c_str());

            // Release local pattern ref so ctsSocket owns the pattern lifetime; another thread shuts down and drops sock.
            client.reset();
            std::thread shutdownThread([s = std::move(sock), state]() mutable {
                ShutdownSocket(s);
                state->m_shutdownReturned.store(true, std::memory_order_release);
                s.reset();
            });
            const auto joinOnExit = wil::scope_exit([&shutdownThread]() noexcept {
                if (shutdownThread.joinable())
                {
                    shutdownThread.join();
                }
            });
            shutdownThread.join();

            // Verify zero timer callbacks execute after Shutdown returns and socket is destroyed.
            Assert::IsFalse(state->m_lateActivity.wait(30),
                wil::str_printf<std::wstring>(L"round %u: UDP client timer fired after Shutdown returned", round).c_str());
            Assert::AreEqual(0u, state->m_activityAfterShutdown.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: timer activity after Shutdown must be zero", round).c_str());
            Assert::IsTrue(state->m_timerLockAcquisitions.load(std::memory_order_acquire) >= 1u,
                wil::str_printf<std::wstring>(L"round %u: expected at least one real timer AcquireSocketLock call", round).c_str());
        }
    }

    TEST_METHOD(Shutdown_AfdRioCloseHangResetsOnlyRioTcpSockets)
    {
        auto& cfg = *ctsConfig::g_configSettings;
        const auto savedProtocol = cfg.Protocol;
        const auto savedSocketFlags = cfg.SocketFlags;
        const auto savedWorkarounds = cfg.Workarounds;
        const auto restoreConfig = wil::scope_exit([&cfg, &savedProtocol, &savedSocketFlags, &savedWorkarounds]() noexcept {
            cfg.Protocol = savedProtocol;
            cfg.SocketFlags = savedSocketFlags;
            cfg.Workarounds = savedWorkarounds;
        });

        const auto createTestSocket = [](int type, int protocol, DWORD flags) -> SOCKET {
            const SOCKET s = WSASocketW(AF_INET, type, protocol, nullptr, 0, flags);
            Assert::AreNotEqual(INVALID_SOCKET, s,
                wil::str_printf<std::wstring>(L"fixture: WSASocketW failed (gle %d)", WSAGetLastError()).c_str());
            return s;
        };

        const struct
        {
            const wchar_t* label;
            ctsConfig::ProtocolType protocol;
            uint32_t socketFlags;
            ctsConfig::WorkaroundType workarounds;
            int winsockType;
            int winsockProto;
            DWORD winsockFlags;
            uint32_t expectedLingerResetCalls;
        } cases[] = {
            {
                L"TCP + RIO + AfdRioCloseHang triggers SO_LINGER reset on Shutdown",
                ctsConfig::ProtocolType::TCP,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                ctsConfig::WorkaroundType::AfdRioCloseHang,
                SOCK_STREAM,
                IPPROTO_TCP,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                1u
            },
            {
                L"TCP + RIO + NoWorkaroundSet preserves default graceful Shutdown (no reset)",
                ctsConfig::ProtocolType::TCP,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                ctsConfig::WorkaroundType::NoWorkaroundSet,
                SOCK_STREAM,
                IPPROTO_TCP,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                0u
            },
            {
                L"TCP + non-RIO + AfdRioCloseHang does not reset non-RIO sockets",
                ctsConfig::ProtocolType::TCP,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                ctsConfig::WorkaroundType::AfdRioCloseHang,
                SOCK_STREAM,
                IPPROTO_TCP,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                0u
            },
            {
                L"UDP + RIO flag + AfdRioCloseHang does not reset UDP sockets",
                ctsConfig::ProtocolType::UDP,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                ctsConfig::WorkaroundType::AfdRioCloseHang,
                SOCK_DGRAM,
                IPPROTO_UDP,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                0u
            },
        };

        for (const auto& testCase : cases)
        {
            cfg.Protocol = testCase.protocol;
            cfg.SocketFlags = testCase.socketFlags;
            cfg.Workarounds = testCase.workarounds;

            g_lingerResetCount.store(0u, std::memory_order_release);
            g_lastLingerResetSocket.store(INVALID_SOCKET, std::memory_order_release);

            const auto sock = MakeTimerSocket();
            const SOCKET rawHandle = createTestSocket(testCase.winsockType, testCase.winsockProto, testCase.winsockFlags);
            sock->SetSocket(rawHandle);

            ShutdownSocket(sock);

            Assert::AreEqual(testCase.expectedLingerResetCalls, g_lingerResetCount.load(std::memory_order_acquire), testCase.label);
            if (testCase.expectedLingerResetCalls > 0u)
            {
                Assert::AreEqual(rawHandle, g_lastLingerResetSocket.load(std::memory_order_acquire), testCase.label);
            }
            const auto guard = sock->AcquireSocketLock();
            Assert::AreEqual(INVALID_SOCKET, guard.GetSocket(), testCase.label);
        }

        // Unaffected baseline: explicit CloseSocket(error != 0) still resets even when Workarounds == NoWorkaroundSet
        cfg.Protocol = ctsConfig::ProtocolType::TCP;
        cfg.SocketFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
        cfg.Workarounds = ctsConfig::WorkaroundType::NoWorkaroundSet;

        g_lingerResetCount.store(0u, std::memory_order_release);
        g_lastLingerResetSocket.store(INVALID_SOCKET, std::memory_order_release);
        {
            const auto sock = MakeTimerSocket();
            const SOCKET rawHandle = createTestSocket(SOCK_STREAM, IPPROTO_TCP, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            sock->SetSocket(rawHandle);
            sock->CloseSocket(WSAECONNABORTED);
            Assert::AreEqual(1u, g_lingerResetCount.load(std::memory_order_acquire),
                L"CloseSocket(WSAECONNABORTED) must still invoke ctsSetLingerToResetSocket");
            Assert::AreEqual(rawHandle, g_lastLingerResetSocket.load(std::memory_order_acquire));
        }

        g_lingerResetCount.store(0u, std::memory_order_release);
        {
            const auto sock = MakeTimerSocket();
            const SOCKET rawHandle = createTestSocket(SOCK_STREAM, IPPROTO_TCP, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            sock->SetSocket(rawHandle);
            sock->CloseSocket(NO_ERROR);
            Assert::AreEqual(0u, g_lingerResetCount.load(std::memory_order_acquire),
                L"CloseSocket(NO_ERROR) must not invoke ctsSetLingerToResetSocket");
        }
    }

    TEST_METHOD(InitiateIsbNotification_InlineIocpOnAndOff_DrainsCleanlyOnShutdown)
    {
        const auto savedPrePostSends = ctsConfig::g_configSettings->PrePostSends;
        const auto savedOptions = ctsConfig::g_configSettings->Options;
        const auto restoreGlobals = wil::scope_exit([&savedPrePostSends, &savedOptions]() noexcept {
            ctsConfig::g_configSettings->PrePostSends = savedPrePostSends;
            ctsConfig::g_configSettings->Options = savedOptions;
            g_socketPattern.reset();
        });

        ctsConfig::g_configSettings->PrePostSends = 0;

        constexpr uint32_t roundsPerMode = 16;
        constexpr uint32_t burstBytes = 65536;
        std::vector<char> sendPayload(burstBytes, 'I');

        for (const bool enableInlineIocp : {true, false})
        {
            if (enableInlineIocp)
            {
                ctsConfig::g_configSettings->Options = savedOptions | ctsConfig::OptionType::HandleInlineIocp;
            }
            else
            {
                ctsConfig::g_configSettings->Options = savedOptions & ~ctsConfig::OptionType::HandleInlineIocp;
            }

            for (uint32_t round = 0; round < roundsPerMode; ++round)
            {
                auto [client, peer] = CreateConnectedLoopbackPair(enableInlineIocp);
                const bool transferTraffic = (round % 2u) == 1u;

                const DWORD peerTimeoutMs = 5000;
                Assert::AreEqual(0,
                    ::setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO,
                        reinterpret_cast<const char*>(&peerTimeoutMs), sizeof(peerTimeoutMs)),
                    L"fixture: peer SO_RCVTIMEO");

                std::thread peerThread;
                const auto peerReceived = std::make_shared<std::atomic<uint32_t>>(0u);
                const auto cleanupPeer = wil::scope_exit([&peer, &peerThread]() noexcept {
                    peer.reset();
                    if (peerThread.joinable())
                    {
                        peerThread.join();
                    }
                });

                const auto sendBurst = [&sendPayload](SOCKET s, uint32_t length) {
                    uint32_t sentTotal = 0;
                    while (sentTotal < length)
                    {
                        const int sent = ::send(
                            s,
                            sendPayload.data() + sentTotal,
                            static_cast<int>(length - sentTotal),
                            0);
                        Assert::IsTrue(sent > 0,
                            wil::str_printf<std::wstring>(L"loopback send failed (gle %d)", WSAGetLastError()).c_str());
                        sentTotal += static_cast<uint32_t>(sent);
                    }
                };

                if (transferTraffic)
                {
                    const uint32_t expectedTotal = burstBytes * 2u;
                    const SOCKET peerSocket = peer.get();
                    peerThread = std::thread([peerSocket, expectedTotal, peerReceived]() noexcept {
                        std::vector<char> recvBuf(16384);
                        uint32_t total = 0;
                        while (total < expectedTotal)
                        {
                            const int n = ::recv(peerSocket, recvBuf.data(), static_cast<int>(recvBuf.size()), 0);
                            if (n <= 0)
                            {
                                break;
                            }
                            total += static_cast<uint32_t>(n);
                        }
                        peerReceived->store(total, std::memory_order_release);
                    });

                    // Exercise TCP send window / ISB progression before SetIoPattern() arms ISB notification.
                    sendBurst(client.get(), burstBytes);
                }

                const auto sock = MakeTimerSocket();
                sock->SetSocket(client.release());

                const auto pattern = make_shared<IsbTrackingPattern>();
                g_socketPattern = pattern;
                sock->SetIoPattern();

                Assert::AreNotEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), sock->GetIocpThreadpool(),
                    L"PrePostSends == 0 must create and arm the socket IOCP threadpool for ISB notifications");

                if (transferTraffic)
                {
                    {
                        const auto guard = sock->AcquireSocketLock();
                        Assert::AreNotEqual(INVALID_SOCKET, guard.GetSocket());
                        sendBurst(guard.GetSocket(), burstBytes);
                    }
                    peerThread.join();
                    Assert::AreEqual(burstBytes * 2u, peerReceived->load(std::memory_order_acquire),
                        L"peer must drain both loopback bursts cleanly");
                }

                // Shutdown closes the socket and executes tpIocp->drain(); any leaked inline ISB request deadlocks here.
                ShutdownSocket(sock);

                Assert::IsTrue(sock->IsShutdown(), L"ctsSocket must report IsShutdown after Shutdown");
                Assert::AreEqual(INVALID_SOCKET, sock->AcquireSocketLock().GetSocket(), L"socket handle must be closed after Shutdown");
                Assert::AreEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), sock->GetIocpThreadpool(), L"IOCP threadpool must be drained and cleared after Shutdown");

                if (pattern->m_isbCalls.load(std::memory_order_acquire) > 0u)
                {
                    Assert::IsTrue(pattern->m_lastIsb.load(std::memory_order_acquire) > 0u,
                        L"observed ISB callback value must be positive");
                }
            }
        }
    }

    TEST_METHOD(InitiateIsbNotification_UnconnectedSocketFailsSynchronouslyAndDrainsCleanly)
    {
        const auto savedPrePostSends = ctsConfig::g_configSettings->PrePostSends;
        const auto savedOptions = ctsConfig::g_configSettings->Options;
        const auto restoreGlobals = wil::scope_exit([&savedPrePostSends, &savedOptions]() noexcept {
            ctsConfig::g_configSettings->PrePostSends = savedPrePostSends;
            ctsConfig::g_configSettings->Options = savedOptions;
            g_socketPattern.reset();
        });

        ctsConfig::g_configSettings->PrePostSends = 0;

        for (const bool enableInlineIocp : {true, false})
        {
            if (enableInlineIocp)
            {
                ctsConfig::g_configSettings->Options = savedOptions | ctsConfig::OptionType::HandleInlineIocp;
            }
            else
            {
                ctsConfig::g_configSettings->Options = savedOptions & ~ctsConfig::OptionType::HandleInlineIocp;
            }

            wil::unique_socket unconnected(::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED));
            Assert::IsTrue(!!unconnected, L"fixture: unconnected TCP socket");
            if (enableInlineIocp)
            {
                Assert::IsTrue(
                    FALSE != SetFileCompletionNotificationModes(
                        reinterpret_cast<HANDLE>(unconnected.get()), // NOLINT(performance-no-int-to-ptr)
                        FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                    L"fixture: SetFileCompletionNotificationModes(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)");
            }

            const auto sock = MakeTimerSocket();
            sock->SetSocket(unconnected.release());

            const auto pattern = make_shared<IsbTrackingPattern>();
            g_socketPattern = pattern;
            sock->SetIoPattern();

            // idealsendbacklognotify fails synchronously with WSAENOTCONN on an unconnected socket;
            // InitiateIsbNotification must cancel the IOCP request so Shutdown/drain completes cleanly.
            ShutdownSocket(sock);

            Assert::IsTrue(sock->IsShutdown());
            Assert::AreEqual(INVALID_SOCKET, sock->AcquireSocketLock().GetSocket());
            Assert::AreEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), sock->GetIocpThreadpool());
            Assert::AreEqual(0u, pattern->m_isbCalls.load(std::memory_order_acquire));
        }
    }

private:
    static std::pair<wil::unique_socket, wil::unique_socket> CreateConnectedLoopbackPair(bool enableInlineIocp)
    {
        wil::unique_socket listener(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        Assert::IsTrue(!!listener, L"fixture: listen socket");

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Assert::AreEqual(0, ::bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)), L"fixture: bind");
        Assert::AreEqual(0, ::listen(listener.get(), 1), L"fixture: listen");

        int length = sizeof(address);
        Assert::AreEqual(0, ::getsockname(listener.get(), reinterpret_cast<sockaddr*>(&address), &length), L"fixture: getsockname");

        wil::unique_socket client(::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED));
        Assert::IsTrue(!!client, L"fixture: client socket");
        if (enableInlineIocp)
        {
            Assert::IsTrue(
                FALSE != SetFileCompletionNotificationModes(
                    reinterpret_cast<HANDLE>(client.get()), // NOLINT(performance-no-int-to-ptr)
                    FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                L"fixture: SetFileCompletionNotificationModes(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)");
        }

        Assert::AreEqual(0, ::connect(client.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)), L"fixture: connect");
        wil::unique_socket peer(::accept(listener.get(), nullptr, nullptr));
        Assert::IsTrue(!!peer, L"fixture: accept");

        return {std::move(client), std::move(peer)};
    }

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

    // returns NO_ERROR on success or the Win32 error code from wil::ResultException; does not swallow unknown exceptions
    static DWORD TryScheduleWithError(
        const std::shared_ptr<ctsSocket>& socket,
        const std::shared_ptr<TimerRecorder>& recorder,
        uint32_t tag,
        int64_t delayMs)
    {
        try
        {
            Schedule(socket, recorder, tag, delayMs);
            return NO_ERROR;
        }
        catch (const wil::ResultException& e)
        {
            return ctsConfig::Win32FromHresult(e.GetErrorCode());
        }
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
