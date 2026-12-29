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
#include <type_traits>
#include <vector>

#include <ctString.hpp>

#include "ctsSocket.h"
#include "ctsSocketState.h"
#include "ctsIOPattern.h"
#include "ctsIOPatternUdpClient.h"
#include "ctsIOPatternUdpServices.h"
#include "ctsMediaStreamClient.h"
#include "ctsWinsockLayer.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>

#include "..\ctsStressSupport.h"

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
    [[nodiscard]] DWORD RegisterCallback(ctsIoPatternCallback_t) noexcept override { return ERROR_SUCCESS; }
    void ClearCallback() noexcept override {}
    uint32_t GetLastPatternError() const noexcept override { return m_error; }
    void SetParent(const std::shared_ptr<ctsSocket>&) noexcept override {}
    void StopUnderLock() noexcept override {}
    void DrainShutdown() noexcept override {}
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
    [[nodiscard]] DWORD RegisterCallback(ctsIoPatternCallback_t) noexcept override { return ERROR_SUCCESS; }
    void ClearCallback() noexcept override {}
    uint32_t GetLastPatternError() const noexcept override { return NO_ERROR; }
    void SetParent(const std::shared_ptr<ctsSocket>&) noexcept override
    {
        m_setParentCalls.fetch_add(1, std::memory_order_acq_rel);
    }
    void StopUnderLock() noexcept override
    {
        m_stopCalls.fetch_add(1, std::memory_order_acq_rel);
    }
    void DrainShutdown() noexcept override
    {
        m_drainCalls.fetch_add(1, std::memory_order_acq_rel);
    }
    void SetIdealSendBacklog(uint32_t) noexcept override {}
    size_t GetRioBufferIdCount() const noexcept override { return 0; }
    ctsTask InitiateIo() noexcept override { return {}; }
    ctsIoStatus CompleteIo(const ctsTask&, uint32_t, uint32_t) noexcept override { return ctsIoStatus::CompletedIo; }

    std::atomic<uint32_t> m_setParentCalls{0};
    std::atomic<uint32_t> m_stopCalls{0};
    std::atomic<uint32_t> m_drainCalls{0};
};

class IsbTrackingPattern final : public ctsIoPatternInterface
{
public:
    void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override {}
    void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override {}
    [[nodiscard]] DWORD RegisterCallback(ctsIoPatternCallback_t) noexcept override { return ERROR_SUCCESS; }
    void ClearCallback() noexcept override {}
    uint32_t GetLastPatternError() const noexcept override { return NO_ERROR; }
    void SetParent(const std::shared_ptr<ctsSocket>&) noexcept override {}
    void StopUnderLock() noexcept override {}
    void DrainShutdown() noexcept override {}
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
static uint32_t g_socketStateCompleteCalls = 0;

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
    ++g_socketStateCompleteCalls;
    Logger::WriteMessage(L"ctsSocketState::complete_state\n");
}

// ctsSocket::Shutdown and ctsSocket::ShutdownAsync are private (friend ctsSocketState); these
// thread-local fakes let tests drive them concurrently the same way ctsSocketState does.
thread_local ctsSocket* t_shutdownTarget = nullptr;
thread_local ctsSocket::ShutdownCallbackFn t_shutdownAsyncCallback;
thread_local bool t_useAsyncShutdown = false;

ctsSocketState::ctsSocketState(std::weak_ptr<ctsSocketBroker> pBroker) :
    m_broker(std::move(pBroker))
{
}

ctsSocketState::~ctsSocketState() noexcept = default;

void ctsSocketState::Start() noexcept
{
    if (t_useAsyncShutdown)
    {
        auto cb = std::move(t_shutdownAsyncCallback);
        t_useAsyncShutdown = false;
        t_shutdownTarget->ShutdownAsync(std::move(cb));
    }
    else
    {
        t_shutdownTarget->Shutdown();
    }
}

static std::atomic<uint32_t> g_lingerResetCount{0};
static std::atomic<SOCKET> g_lastLingerResetSocket{INVALID_SOCKET};

wsIOResult ctsSetLingerToResetSocket(SOCKET socket) noexcept
{
    g_lingerResetCount.fetch_add(1, std::memory_order_acq_rel);
    g_lastLingerResetSocket.store(socket, std::memory_order_release);
    return wsIOResult();
}

wsIOResult ctsWSARecvFrom(
    const std::shared_ptr<ctsSocket>&,
    SOCKET,
    const ctsTask&,
    ctl::ctThreadIocpCallback_t) noexcept
{
    return wsIOResult();
}

wsIOResult ctsWSASendTo(
    const std::shared_ptr<ctsSocket>&,
    SOCKET,
    const ctsTask&,
    ctl::ctThreadIocpCallback_t) noexcept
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

    void PrintNewConnection(const wil::network::socket_address&, const wil::network::socket_address&) noexcept
    {
    }

    int32_t SetPostConnectOptions(SOCKET, const wil::network::socket_address&) noexcept
    {
        return 0;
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
            {.patternError = c_statusIoRunning, .executorError = WSAEINVAL, .expected = WSAEINVAL, .printPatternStatistics = false},
            {.patternError = WSAECONNRESET, .executorError = WSAEINVAL, .expected = WSAECONNRESET, .printPatternStatistics = true},
            {.patternError = NO_ERROR, .executorError = WSAEINVAL, .expected = NO_ERROR, .printPatternStatistics = true},
            {.patternError = c_statusIoRunning, .executorError = NO_ERROR, .expected = c_statusIoRunning, .printPatternStatistics = true},
            {.patternError = c_statusIoRunning, .executorError = c_statusIoRunning, .expected = c_statusIoRunning, .printPatternStatistics = true},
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

    CTS_STRESS_TEST_METHOD(ConcurrentSetSocketAndShutdownAlwaysLeavesSocketClosed)
    {
        struct RaceSync
        {
            std::atomic<bool> m_workerReady{false};
            std::atomic<bool> m_go{false};
        };

        const uint32_t rounds = ctsUnitTest::StressIterations(128);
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

    TEST_METHOD(SetIoPatternAfterShutdownIsNoOpAndConcurrentShutdownDrainsInstalledPattern)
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

        // Case 2: a concurrent Shutdown() cannot interleave with pattern construction. It blocks on m_lock
        // until SetIoPattern() has installed the pattern, then stops and drains that installed pattern.
        {
            const auto test = MakeTimerSocket();
            const auto pattern = make_shared<TrackingPattern>();
            const auto shutdownReturned = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
            bool shutdownCompletedDuringConstruction = true;
            std::thread shutdownThread;
            const auto joinShutdown = wil::scope_exit([&shutdownThread]() noexcept {
                if (shutdownThread.joinable())
                {
                    shutdownThread.join();
                }
            });

            g_socketPattern = pattern;
            // runs synchronously inside MakeIoPattern() (under m_lock), so the reference captures outlive it
            g_onMakeIoPattern = [test, shutdownReturned, &shutdownThread, &shutdownCompletedDuringConstruction]() {
                shutdownThread = std::thread([test, shutdownReturned]() noexcept {
                    ShutdownSocket(test);
                    shutdownReturned->SetEvent();
                });
                shutdownCompletedDuringConstruction = shutdownReturned->wait(100);
            };

            test->SetIoPattern();

            Assert::IsFalse(shutdownCompletedDuringConstruction,
                L"Shutdown() must block on m_lock while SetIoPattern() constructs and installs the pattern");
            Assert::IsTrue(shutdownReturned->wait(5000), L"Shutdown() never completed after SetIoPattern() released m_lock");
            shutdownThread.join();

            Assert::IsTrue(test->IsShutdown());
            Assert::AreEqual(1u, pattern->m_setParentCalls.load(std::memory_order_acquire));
            Assert::AreEqual(1u, pattern->m_stopCalls.load(std::memory_order_acquire),
                L"Shutdown() must stop the pattern SetIoPattern() installed");
            Assert::AreEqual(1u, pattern->m_drainCalls.load(std::memory_order_acquire),
                L"Shutdown() must drain the pattern SetIoPattern() installed");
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
        const auto reentrantFailed = std::make_shared<std::atomic<bool>>(false);

        ctsTask first{};
        first.m_bufferLength = 0;
        first.m_timeOffsetMilliseconds = 30;
        recorder->MarkScheduled(0, 30);
        socket->SetTimer(first, [recorder, reentrantFailed](std::weak_ptr<ctsSocket> weakSocket, const ctsTask& task) noexcept {
            recorder->Record(task.m_bufferLength);
            if (const auto shared = weakSocket.lock())
            {
                ctsTask second{};
                second.m_bufferLength = 1;
                second.m_timeOffsetMilliseconds = 20;
                try
                {
                    recorder->MarkScheduled(1, 20);
                    shared->SetTimer(second, [recorder](std::weak_ptr<ctsSocket>, const ctsTask& innerTask) noexcept {
                        recorder->Record(innerTask.m_bufferLength);
                    });
                }
                catch (...)
                {
                    reentrantFailed->store(true, std::memory_order_release);
                }
            }
        });

        recorder->WaitForCount(2);
        Assert::IsFalse(reentrantFailed->load(std::memory_order_acquire), L"reentrant SetTimer threw unexpectedly");
        recorder->AssertEachTagOnce(2);
        recorder->AssertNoneEarly();
    }

    // F4: concurrent SetTimer from several threads: in each round exactly one call wins the slot, the rest throw,
    // and only the winner's task runs, exactly once. Deterministic: the delay is far longer than the test,
    // so the slot cannot free before every thread has called; Shutdown then runs the pending task once.
    CTS_STRESS_TEST_METHOD(SetTimer_ConcurrentSchedulersOneWinsEachRound)
    {
        constexpr uint32_t threadCount = 4;
        const uint32_t rounds = ctsUnitTest::StressIterations(25);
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
    CTS_STRESS_TEST_METHOD(SetTimer_ConcurrentScheduleRacingShutdown_AcceptedTasksRunOnceRejectedNeverRun)
    {
        constexpr uint32_t schedulerCount = 4;
        const uint32_t rounds = ctsUnitTest::StressIterations(30);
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
                std::atomic<bool> m_unexpectedException{false};
                std::atomic<bool> m_shutdownReturned{false};
                wil::unique_event m_firstEntered{wil::EventOptions::ManualReset};

                static ctsSocket::TimerCallbackFn MakeCallback(std::weak_ptr<ChainState> weakState)
                {
                    return [weakState = std::move(weakState)](std::weak_ptr<ctsSocket> weakSocket, const ctsTask&) noexcept {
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
                                lockedSocket->SetTimer(nextTask, MakeCallback(sharedState));
                            }
                            catch (const wil::ResultException& e)
                            {
                                const DWORD err = ctsConfig::Win32FromHresult(e.GetErrorCode());
                                if (err != WSAECONNABORTED)
                                {
                                    sharedState->m_unexpectedError.store(err, std::memory_order_release);
                                }
                            }
                            catch (...)
                            {
                                sharedState->m_unexpectedException.store(true, std::memory_order_release);
                            }
                        }
                    };
                }
            };

            auto state = std::make_shared<ChainState>();

            auto socket = MakeTimerSocket();
            socket->SetSocket(this->create_socket());

            ctsTask initialTask{};
            initialTask.m_ioAction = ctsTaskAction::Send;
            initialTask.m_bufferLength = 0;
            initialTask.m_timeOffsetMilliseconds = 1;
            socket->SetTimer(initialTask, ChainState::MakeCallback(state));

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

            Assert::IsTrue(state->m_runs.load(std::memory_order_acquire) >= 1u,
                wil::str_printf<std::wstring>(L"round %u: initial callback never ran", round).c_str());
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), state->m_unexpectedError.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: reentrant SetTimer returned unexpected error", round).c_str());
            Assert::IsFalse(state->m_unexpectedException.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: reentrant SetTimer threw non-ResultException", round).c_str());
            Assert::AreEqual(0u, state->m_runsAfterShutdown.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(L"round %u: callback ran after Shutdown returned", round).c_str());
        }
    }

    // Q20/Q25 real-timer teardown: ctsSocket owning ctsIoPatternUdpClient<> with real threadpool timers
    // actively firing and acquiring ctsSocket::m_lock via AcquireSocketLock while another thread runs
    // Shutdown() and releases ctsSocket. Proves zero deadlock, zero callbacks after Shutdown, clean destruction.
    CTS_STRESS_TEST_METHOD(UdpClientRealTimers_ShutdownAndDestructionDuringActiveFiring_NoDeadlockNoCallbackAfterShutdown)
    {
        constexpr uint32_t c_frameBytes = 100;
        constexpr uint32_t c_maxDatagram = 1400;
        const uint32_t rounds = ctsUnitTest::StressIterations(15);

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
            .m_finalFrame = 200,
            .m_bufferedFrames = 2,
            .m_framesPerSecond = 200,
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
        class ObservingProductionServices final
        {
        public:
            // production threadpool timer, constructed from the services as the engine requires
            class Timer final
            {
            public:
                Timer(ObservingProductionServices&, details::pattern::ctsIoPatternUdpTimerCallback_t timerCallback) :
                    m_timer(details::pattern::ctsIoPatternUdpDefaultServices(), std::move(timerCallback))
                {
                }

                void Arm(int64_t delayMs) noexcept { m_timer.Arm(delayMs); }
                void DisarmPermanently() noexcept { m_timer.DisarmPermanently(); }
                void CancelAndWait() noexcept { m_timer.CancelAndWait(); }

            private:
                details::pattern::ctsIoPatternUdpThreadpoolTimer m_timer;
            };

            explicit ObservingProductionServices(std::shared_ptr<TeardownState> state) noexcept :
                m_inner(details::pattern::ctsIoPatternUdpDefaultServices()),
                m_state(std::move(state))
            {
            }

            void AddBitsReceived(int64_t bits) noexcept { m_inner.AddBitsReceived(bits); }
            void IncrementFrames(details::pattern::ctsIoPatternUdpFrameCounter counter) noexcept { m_inner.IncrementFrames(counter); }
            void AddDroppedFrames(int64_t frames) noexcept { m_inner.AddDroppedFrames(frames); }
            void PrintJitter(
                const details::pattern::ctsIoPatternUdpFrameEntry& current,
                const details::pattern::ctsIoPatternUdpFrameEntry& previous) noexcept
            {
                m_inner.PrintJitter(current, previous);
            }
            void PrintError(const wchar_t* text) noexcept { m_inner.PrintError(text); }
            details::pattern::ctsIoPatternUdpSocketLock AcquireSocketLock(const std::weak_ptr<ctsSocket>& parent) noexcept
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
                const ctsUdpStatistics& stats) noexcept
            {
                m_inner.PrintConnectionResults(localAddr, remoteAddr, error, stats);
            }

        private:
            details::pattern::ctsIoPatternUdpProductionServices& m_inner;
            std::shared_ptr<TeardownState> m_state;
        };

        for (uint32_t round = 0; round < rounds; ++round)
        {
            auto state = std::make_shared<TeardownState>();
            ObservingProductionServices services(state);

            auto client = std::make_shared<ctsIoPatternUdpClient<ObservingProductionServices>>(
                services,
                sharedBuffers,
                settings,
                false);
            Assert::AreEqual(
                static_cast<DWORD>(ERROR_SUCCESS),
                client->RegisterCallback([state](const ctsTask&) noexcept {
                    if (state->m_shutdownReturned.load(std::memory_order_acquire))
                    {
                        state->m_activityAfterShutdown.fetch_add(1, std::memory_order_acq_rel);
                        state->m_lateActivity.SetEvent();
                    }
                }));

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
                .label = L"TCP + RIO + AfdRioCloseHang triggers SO_LINGER reset on Shutdown",
                .protocol = ctsConfig::ProtocolType::TCP,
                .socketFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                .workarounds = ctsConfig::WorkaroundType::AfdRioCloseHang,
                .winsockType = SOCK_STREAM,
                .winsockProto = IPPROTO_TCP,
                .winsockFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                .expectedLingerResetCalls = 1u
            },
            {
                .label = L"TCP + RIO + NoWorkaroundSet preserves default graceful Shutdown (no reset)",
                .protocol = ctsConfig::ProtocolType::TCP,
                .socketFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                .workarounds = ctsConfig::WorkaroundType::NoWorkaroundSet,
                .winsockType = SOCK_STREAM,
                .winsockProto = IPPROTO_TCP,
                .winsockFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                .expectedLingerResetCalls = 0u
            },
            {
                .label = L"TCP + non-RIO + AfdRioCloseHang does not reset non-RIO sockets",
                .protocol = ctsConfig::ProtocolType::TCP,
                .socketFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                .workarounds = ctsConfig::WorkaroundType::AfdRioCloseHang,
                .winsockType = SOCK_STREAM,
                .winsockProto = IPPROTO_TCP,
                .winsockFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                .expectedLingerResetCalls = 0u
            },
            {
                .label = L"UDP + RIO flag + AfdRioCloseHang does not reset UDP sockets",
                .protocol = ctsConfig::ProtocolType::UDP,
                .socketFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO,
                .workarounds = ctsConfig::WorkaroundType::AfdRioCloseHang,
                .winsockType = SOCK_DGRAM,
                .winsockProto = IPPROTO_UDP,
                .winsockFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                .expectedLingerResetCalls = 0u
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

    TEST_METHOD(ShutdownVsShutdownAsync_AsyncWinsFirstSyncWaitsForCompletion)
    {
        struct RaceState
        {
            char m_buf[32]{};
            WSABUF m_wsaBuf{};
            sockaddr_in m_from{};
            int m_fromLen = sizeof(sockaddr_in);
            DWORD m_flags = 0;
            wil::unique_event m_ioCallbackEntered{wil::EventOptions::ManualReset};
            wil::unique_event m_allowIoCallbackExit{wil::EventOptions::ManualReset};
            wil::unique_event m_asyncCallbackFired{wil::EventOptions::ManualReset};
            wil::unique_event m_syncShutdownReturned{wil::EventOptions::ManualReset};
            std::atomic<uint32_t> m_asyncCallbackCount{0};
            std::atomic<bool> m_syncFinishedBeforeIoRelease{false};
        };

        auto state = std::make_shared<RaceState>();
        const auto sock = MakeTimerSocket();
        const SOCKET rawSock = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        Assert::AreNotEqual(INVALID_SOCKET, rawSock);
        sockaddr_in bindAddr{};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bindAddr.sin_port = 0;
        Assert::AreEqual(0, ::bind(rawSock, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)));
        sock->SetSocket(rawSock);

        const auto iocp = sock->GetIocpThreadpool();
        Assert::IsNotNull(iocp.get());

        state->m_wsaBuf.buf = state->m_buf;
        state->m_wsaBuf.len = sizeof(state->m_buf);
        OVERLAPPED* const ov = iocp->new_request([state](OVERLAPPED*) noexcept {
            state->m_ioCallbackEntered.SetEvent();
            (void)state->m_allowIoCallbackExit.wait(5000);
        });
        DWORD bytes = 0;
        const int rc = WSARecvFrom(
            rawSock, &state->m_wsaBuf, 1, &bytes, &state->m_flags,
            reinterpret_cast<sockaddr*>(&state->m_from), &state->m_fromLen, ov, nullptr);
        Assert::AreEqual(SOCKET_ERROR, rc);
        Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());

        const auto releaseOnExit = wil::scope_exit([&state]() noexcept {
            state->m_allowIoCallbackExit.SetEvent();
        });

        // Async ShutdownAsync wins first: closes socket (triggering IoCompletionCallback) and returns
        // immediately without blocking while IoCompletionCallback is paused on m_allowIoCallbackExit.
        const auto asyncStart = std::chrono::steady_clock::now();
        ShutdownSocketAsync(sock, [state]() noexcept {
            state->m_asyncCallbackCount.fetch_add(1, std::memory_order_acq_rel);
            state->m_asyncCallbackFired.SetEvent();
        });
        const auto asyncReturnMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - asyncStart).count();
        Assert::IsTrue(asyncReturnMs < 500, L"ShutdownAsync must return promptly without waiting for IOCP drain");
        Assert::IsTrue(state->m_ioCallbackEntered.wait(5000), L"in-flight IOCP callback did not enter");
        Assert::AreEqual(0u, state->m_asyncCallbackCount.load(std::memory_order_acquire));

        // Now synchronous Shutdown() races in while async shutdown is still draining -> must wait on m_shutdownPending.
        std::thread syncThread([sock, state]() noexcept {
            ShutdownSocket(sock);
            if (!state->m_allowIoCallbackExit.is_signaled())
            {
                state->m_syncFinishedBeforeIoRelease.store(true, std::memory_order_release);
            }
            state->m_syncShutdownReturned.SetEvent();
        });
        const auto joinSync = wil::scope_exit([&syncThread, &state]() noexcept {
            state->m_allowIoCallbackExit.SetEvent();
            if (syncThread.joinable())
            {
                syncThread.join();
            }
        });

        Assert::IsFalse(state->m_syncShutdownReturned.wait(50),
            L"synchronous Shutdown must wait for in-flight ShutdownAsync to finish");

        // Release IOCP callback -> async finalizes, fires onDrained, and wakes synchronous Shutdown.
        state->m_allowIoCallbackExit.SetEvent();

        Assert::IsTrue(state->m_asyncCallbackFired.wait(5000), L"ShutdownAsync callback never fired");
        Assert::IsTrue(state->m_syncShutdownReturned.wait(5000), L"synchronous Shutdown did not wake after ShutdownAsync finished");
        syncThread.join();

        Assert::IsFalse(state->m_syncFinishedBeforeIoRelease.load(std::memory_order_acquire));
        Assert::AreEqual(1u, state->m_asyncCallbackCount.load(std::memory_order_acquire));
        Assert::IsTrue(sock->IsShutdown());
        Assert::AreEqual(shared_ptr<ctl::ctThreadIocp>(nullptr), sock->GetIocpThreadpool());
    }

    TEST_METHOD(ShutdownVsShutdownAsync_SyncWinsFirstAsyncRegistersNonBlockinglyAndPostCompletionRunsInline)
    {
        // Case 1: Sync Shutdown() wins first and is actively draining an in-flight IOCP callback;
        // ShutdownAsync(cb) must register cb and return non-blockingly, and cb must fire once sync finishes.
        {
            struct SyncFirstState
            {
                char m_buf[32]{};
                WSABUF m_wsaBuf{};
                sockaddr_in m_from{};
                int m_fromLen = sizeof(sockaddr_in);
                DWORD m_flags = 0;
                wil::unique_event m_ioCallbackEntered{wil::EventOptions::ManualReset};
                wil::unique_event m_allowIoCallbackExit{wil::EventOptions::ManualReset};
                wil::unique_event m_syncShutdownReturned{wil::EventOptions::ManualReset};
                wil::unique_event m_asyncCallbackFired{wil::EventOptions::ManualReset};
                std::atomic<uint32_t> m_asyncCallbackCount{0};
            };

            auto state = std::make_shared<SyncFirstState>();
            const auto sock = MakeTimerSocket();
            const SOCKET rawSock = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
            Assert::AreNotEqual(INVALID_SOCKET, rawSock);
            sockaddr_in bindAddr{};
            bindAddr.sin_family = AF_INET;
            bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bindAddr.sin_port = 0;
            Assert::AreEqual(0, ::bind(rawSock, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)));
            sock->SetSocket(rawSock);

            const auto iocp = sock->GetIocpThreadpool();
            Assert::IsNotNull(iocp.get());

            state->m_wsaBuf.buf = state->m_buf;
            state->m_wsaBuf.len = sizeof(state->m_buf);
            OVERLAPPED* const ov = iocp->new_request([state](OVERLAPPED*) noexcept {
                state->m_ioCallbackEntered.SetEvent();
                (void)state->m_allowIoCallbackExit.wait(5000);
            });
            DWORD bytes = 0;
            const int rc = WSARecvFrom(
                rawSock, &state->m_wsaBuf, 1, &bytes, &state->m_flags,
                reinterpret_cast<sockaddr*>(&state->m_from), &state->m_fromLen, ov, nullptr);
            Assert::AreEqual(SOCKET_ERROR, rc);
            Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());

            std::thread syncThread([sock, state]() noexcept {
                ShutdownSocket(sock);
                state->m_syncShutdownReturned.SetEvent();
            });
            const auto joinSync = wil::scope_exit([&syncThread, &state]() noexcept {
                state->m_allowIoCallbackExit.SetEvent();
                if (syncThread.joinable())
                {
                    syncThread.join();
                }
            });

            // Wait until sync Shutdown has closed the socket and entered IOCP drain.
            Assert::IsTrue(state->m_ioCallbackEntered.wait(5000), L"sync Shutdown did not trigger IOCP callback");
            Assert::IsFalse(state->m_syncShutdownReturned.wait(25), L"sync Shutdown returned while IOCP callback still active");

            // Call ShutdownAsync while sync Shutdown is in progress -> must NOT block!
            const auto asyncStart = std::chrono::steady_clock::now();
            ShutdownSocketAsync(sock, [state]() noexcept {
                state->m_asyncCallbackCount.fetch_add(1, std::memory_order_acq_rel);
                state->m_asyncCallbackFired.SetEvent();
            });
            const auto asyncReturnMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - asyncStart).count();
            Assert::IsTrue(asyncReturnMs < 500, L"ShutdownAsync blocked while sync Shutdown was in progress");
            Assert::AreEqual(0u, state->m_asyncCallbackCount.load(std::memory_order_acquire),
                L"ShutdownAsync callback must not fire before sync Shutdown completes");

            // Release IOCP callback -> sync Shutdown finishes and fires the registered ShutdownAsync callback.
            state->m_allowIoCallbackExit.SetEvent();

            Assert::IsTrue(state->m_asyncCallbackFired.wait(5000), L"registered ShutdownAsync callback never fired");
            Assert::IsTrue(state->m_syncShutdownReturned.wait(5000), L"sync Shutdown never returned");
            syncThread.join();
            Assert::AreEqual(1u, state->m_asyncCallbackCount.load(std::memory_order_acquire));
        }

        // Case 2: Sync Shutdown() already completed -> ShutdownAsync(cb) fires cb inline immediately.
        {
            const auto sock = MakeTimerSocket();
            sock->SetSocket(this->create_socket());
            ShutdownSocket(sock);
            Assert::IsTrue(sock->IsShutdown());

            std::atomic<uint32_t> inlineCalls{0};
            ShutdownSocketAsync(sock, [&inlineCalls]() noexcept {
                inlineCalls.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::AreEqual(1u, inlineCalls.load(std::memory_order_acquire),
                L"ShutdownAsync after completed sync Shutdown must invoke callback inline immediately");
        }
    }

    TEST_METHOD(NoexceptCallbackContracts_RejectThrowingCallables)
    {
        auto throwingTimerCb = [](std::weak_ptr<ctsSocket>, const ctsTask&) {};
        auto noexceptTimerCb = [](std::weak_ptr<ctsSocket>, const ctsTask&) noexcept {};
        static_assert(!std::is_constructible_v<ctsSocket::TimerCallbackFn, decltype(throwingTimerCb)>);
        static_assert(std::is_constructible_v<ctsSocket::TimerCallbackFn, decltype(noexceptTimerCb)>);

        auto throwingShutdownCb = []() {};
        auto noexceptShutdownCb = []() noexcept {};
        static_assert(!std::is_constructible_v<ctsSocket::ShutdownCallbackFn, decltype(throwingShutdownCb)>);
        static_assert(std::is_constructible_v<ctsSocket::ShutdownCallbackFn, decltype(noexceptShutdownCb)>);
    }

    TEST_METHOD(SetTimer_EmptyCallbackThrowsWsaEinvalWithoutLeakingTimerState)
    {
        const auto socket = MakeTimerSocket();
        socket->SetSocket(this->create_socket());

        ctsTask task{};
        task.m_ioAction = ctsTaskAction::Send;
        task.m_bufferLength = 0;
        task.m_timeOffsetMilliseconds = 20;

        for (const bool passNullptr : {true, false})
        {
            DWORD caughtError = NO_ERROR;
            try
            {
                socket->SetTimer(task, passNullptr ? ctsSocket::TimerCallbackFn{nullptr} : ctsSocket::TimerCallbackFn{});
            }
            catch (const wil::ResultException& ex)
            {
                caughtError = ctsConfig::Win32FromHresult(ex.GetErrorCode());
            }
            Assert::AreEqual(static_cast<DWORD>(WSAEINVAL), caughtError,
                L"SetTimer with an empty callback must throw WSAEINVAL");
        }

        // Rejected empty callbacks must not occupy the single timer slot or leak timer state:
        // a valid SetTimer must succeed immediately and run exactly once.
        const auto recorder = std::make_shared<TimerRecorder>();
        Schedule(socket, recorder, 0, 20);
        recorder->WaitForCount(1);
        recorder->AssertEachTagOnce(1);
        recorder->AssertNoneEarly();
    }

    TEST_METHOD(ShutdownAsync_WithPendingSocketTimerDrainsInlineAndRunsTaskOnceBeforeOnDrained)
    {
        struct TimerDrainState
        {
            wil::unique_event m_timerEntered{wil::EventOptions::ManualReset};
            wil::unique_event m_releaseTimer{wil::EventOptions::ManualReset};
            wil::unique_event m_asyncDrained{wil::EventOptions::ManualReset};
            wil::unique_event m_syncShutdownReturned{wil::EventOptions::ManualReset};
            std::atomic<DWORD> m_timerThreadId{0};
            std::atomic<DWORD> m_asyncThreadId{0};
            std::atomic<uint32_t> m_timerRuns{0};
            std::atomic<uint32_t> m_asyncCallbackCount{0};
            std::atomic<bool> m_onDrainedObservedTimerDone{false};
        };

        auto state = std::make_shared<TimerDrainState>();
        const auto sock = MakeTimerSocket();
        sock->SetSocket(this->create_socket());

        // Arm a socket timer far in the future: ShutdownAsync cancels m_tpTimer inline and then
        // CompleteShutdown() runs the still-pending task exactly once on the ShutdownAsync thread.
        ctsTask task{};
        task.m_ioAction = ctsTaskAction::Send;
        task.m_timeOffsetMilliseconds = 10000;
        sock->SetTimer(task, [state](std::weak_ptr<ctsSocket>, const ctsTask&) noexcept {
            state->m_timerThreadId.store(GetCurrentThreadId(), std::memory_order_release);
            state->m_timerEntered.SetEvent();
            (void)state->m_releaseTimer.wait(5000);
            state->m_timerRuns.fetch_add(1, std::memory_order_acq_rel);
        });

        std::thread asyncCaller([sock, state]() noexcept {
            state->m_asyncThreadId.store(GetCurrentThreadId(), std::memory_order_release);
            ShutdownSocketAsync(sock, [state]() noexcept {
                state->m_onDrainedObservedTimerDone.store(
                    state->m_timerRuns.load(std::memory_order_acquire) == 1u,
                    std::memory_order_release);
                state->m_asyncCallbackCount.fetch_add(1, std::memory_order_acq_rel);
                state->m_asyncDrained.SetEvent();
            });
        });
        std::thread syncWaiter;
        const auto joinThreads = wil::scope_exit([&asyncCaller, &syncWaiter, state]() noexcept {
            state->m_releaseTimer.SetEvent();
            if (asyncCaller.joinable())
            {
                asyncCaller.join();
            }
            if (syncWaiter.joinable())
            {
                syncWaiter.join();
            }
        });

        Assert::IsTrue(state->m_timerEntered.wait(5000),
            L"Pending socket timer task did not execute during ShutdownAsync");
        Assert::AreEqual(state->m_asyncThreadId.load(std::memory_order_acquire),
            state->m_timerThreadId.load(std::memory_order_acquire),
            L"Without IOCP, the pending timer task must run inline on the ShutdownAsync caller thread");
        Assert::AreEqual(0u, state->m_asyncCallbackCount.load(std::memory_order_acquire),
            L"onDrained must not fire before the pending timer task completes");

        // A concurrent synchronous Shutdown() while ShutdownAsync owns Draining must wait until Drained.
        syncWaiter = std::thread([sock, state]() noexcept {
            ShutdownSocket(sock);
            state->m_syncShutdownReturned.SetEvent();
        });
        Assert::IsFalse(state->m_syncShutdownReturned.wait(50),
            L"Synchronous Shutdown() must wait until ShutdownAsync reaches Drained");

        state->m_releaseTimer.SetEvent();
        Assert::IsTrue(state->m_asyncDrained.wait(5000), L"ShutdownAsync onDrained never fired after timer release");
        Assert::IsTrue(state->m_syncShutdownReturned.wait(5000), L"Synchronous Shutdown() never woke on Drained");
        asyncCaller.join();
        syncWaiter.join();

        Assert::IsTrue(state->m_onDrainedObservedTimerDone.load(std::memory_order_acquire),
            L"Pending timer task must have run exactly once before onDrained");
        Assert::AreEqual(1u, state->m_timerRuns.load(std::memory_order_acquire));
        Assert::AreEqual(1u, state->m_asyncCallbackCount.load(std::memory_order_acquire));
        Assert::IsTrue(sock->IsShutdown());

        // ShutdownAsync called after ShutdownState::Drained must invoke onDrained immediately inline.
        auto postDrainedCalls = std::make_shared<std::atomic<uint32_t>>(0u);
        ShutdownSocketAsync(sock, [postDrainedCalls]() noexcept {
            postDrainedCalls->fetch_add(1, std::memory_order_acq_rel);
        });
        Assert::AreEqual(1u, postDrainedCalls->load(std::memory_order_acquire),
            L"ShutdownAsync after Drained must invoke onDrained immediately");
    }

    TEST_METHOD(ShutdownAsync_RunsPatternDrainShutdownInlineAfterStopUnderLock)
    {
        struct PatternDrainState
        {
            wil::unique_event m_drainEntered{wil::EventOptions::ManualReset};
            wil::unique_event m_releaseDrain{wil::EventOptions::ManualReset};
            wil::unique_event m_asyncDrained{wil::EventOptions::ManualReset};
            wil::unique_event m_syncShutdownReturned{wil::EventOptions::ManualReset};
            std::atomic<uint32_t> m_stopCalls{0};
            std::atomic<uint32_t> m_drainStarted{0};
            std::atomic<uint32_t> m_drainFinished{0};
            std::atomic<DWORD> m_drainThreadId{0};
            std::atomic<DWORD> m_asyncThreadId{0};
            std::atomic<uint32_t> m_onDrainedCalls{0};
            std::atomic<bool> m_stopBeforeDrain{false};
            std::atomic<bool> m_drainBeforeOnDrained{false};
        };

        struct BlockingDrainPattern final : ctsIoPatternInterface
        {
            explicit BlockingDrainPattern(std::shared_ptr<PatternDrainState> state) noexcept :
                m_state(std::move(state))
            {
            }

            void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override {}
            void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override {}
            [[nodiscard]] DWORD RegisterCallback(ctsIoPatternCallback_t) noexcept override { return ERROR_SUCCESS; }
            void ClearCallback() noexcept override {}
            uint32_t GetLastPatternError() const noexcept override { return NO_ERROR; }
            void SetParent(const std::shared_ptr<ctsSocket>&) noexcept override {}
            void StopUnderLock() noexcept override
            {
                m_state->m_stopCalls.fetch_add(1, std::memory_order_acq_rel);
            }
            void DrainShutdown() noexcept override
            {
                m_state->m_stopBeforeDrain.store(
                    m_state->m_stopCalls.load(std::memory_order_acquire) >= 1u,
                    std::memory_order_release);
                m_state->m_drainThreadId.store(GetCurrentThreadId(), std::memory_order_release);
                m_state->m_drainStarted.fetch_add(1, std::memory_order_acq_rel);
                m_state->m_drainEntered.SetEvent();
                (void)m_state->m_releaseDrain.wait(5000);
                m_state->m_drainFinished.fetch_add(1, std::memory_order_acq_rel);
            }
            void SetIdealSendBacklog(uint32_t) noexcept override {}
            size_t GetRioBufferIdCount() const noexcept override { return 0; }
            ctsTask InitiateIo() noexcept override { return {}; }
            ctsIoStatus CompleteIo(const ctsTask&, uint32_t, uint32_t) noexcept override { return ctsIoStatus::CompletedIo; }

            std::shared_ptr<PatternDrainState> m_state;
        };

        auto state = std::make_shared<PatternDrainState>();
        const auto sock = MakeTimerSocket();
        sock->SetSocket(this->create_socket());
        g_socketPattern = std::make_shared<BlockingDrainPattern>(state);
        sock->SetIoPattern();

        std::thread asyncCaller([sock, state]() noexcept {
            state->m_asyncThreadId.store(GetCurrentThreadId(), std::memory_order_release);
            ShutdownSocketAsync(sock, [state]() noexcept {
                state->m_drainBeforeOnDrained.store(
                    state->m_drainFinished.load(std::memory_order_acquire) == 1u,
                    std::memory_order_release);
                state->m_onDrainedCalls.fetch_add(1, std::memory_order_acq_rel);
                state->m_asyncDrained.SetEvent();
            });
        });
        std::thread syncWaiter;
        const auto joinThreads = wil::scope_exit([&asyncCaller, &syncWaiter, state]() noexcept {
            state->m_releaseDrain.SetEvent();
            if (asyncCaller.joinable())
            {
                asyncCaller.join();
            }
            if (syncWaiter.joinable())
            {
                syncWaiter.join();
            }
        });

        Assert::IsTrue(state->m_drainEntered.wait(5000), L"Pattern DrainShutdown() never ran");
        Assert::AreEqual(state->m_asyncThreadId.load(std::memory_order_acquire),
            state->m_drainThreadId.load(std::memory_order_acquire),
            L"Pattern DrainShutdown() must run inline on the ShutdownAsync caller thread");
        Assert::AreEqual(0u, state->m_onDrainedCalls.load(std::memory_order_acquire),
            L"onDrained must not fire before pattern DrainShutdown() completes");

        // Concurrent synchronous Shutdown() while DrainShutdown() runs outside m_lock must wait on m_shutdownCv.
        syncWaiter = std::thread([sock, state]() noexcept {
            ShutdownSocket(sock);
            state->m_syncShutdownReturned.SetEvent();
        });
        Assert::IsFalse(state->m_syncShutdownReturned.wait(50),
            L"Synchronous Shutdown() must block on ShutdownState::Draining until DrainShutdown finishes");

        state->m_releaseDrain.SetEvent();
        Assert::IsTrue(state->m_asyncDrained.wait(5000),
            L"onDrained did not fire after pattern DrainShutdown() completed");
        Assert::IsTrue(state->m_syncShutdownReturned.wait(5000),
            L"Synchronous Shutdown() did not wake when ShutdownAsync transitioned to Drained");
        asyncCaller.join();
        syncWaiter.join();

        Assert::IsTrue(state->m_stopBeforeDrain.load(std::memory_order_acquire),
            L"StopUnderLock() must run before DrainShutdown()");
        Assert::IsTrue(state->m_drainBeforeOnDrained.load(std::memory_order_acquire),
            L"DrainShutdown() must complete before onDrained runs");
        Assert::AreEqual(1u, state->m_drainStarted.load(std::memory_order_acquire));
        Assert::AreEqual(1u, state->m_drainFinished.load(std::memory_order_acquire));
        Assert::AreEqual(1u, state->m_onDrainedCalls.load(std::memory_order_acquire));
        Assert::IsTrue(sock->IsShutdown());
    }

    // Saturates a bounded pTpEnvironment (1 and 2 threads) with continuously firing socket timers
    // and pattern timers whose callbacks take the socket lock, then runs every ShutdownAsync() from
    // a work item on that same pool. Every socket must reach onDrained: draining timers from a
    // pTpEnvironment worker must never need a second pTpEnvironment thread.
    CTS_STRESS_TEST_METHOD(ShutdownAsync_FromSaturatedBoundedPoolDrainsTimersWithoutDeadlock)
    {
        struct SpinningTimerPattern final : ctsIoPatternInterface
        {
            explicit SpinningTimerPattern(PTP_CALLBACK_ENVIRON env)
            {
                m_timer = CreateThreadpoolTimer(TimerCallback, this, env);
                THROW_LAST_ERROR_IF(!m_timer);
            }

            ~SpinningTimerPattern() noexcept override
            {
                DrainShutdown();
            }

            SpinningTimerPattern(const SpinningTimerPattern&) = delete;
            SpinningTimerPattern& operator=(const SpinningTimerPattern&) = delete;
            SpinningTimerPattern(SpinningTimerPattern&&) = delete;
            SpinningTimerPattern& operator=(SpinningTimerPattern&&) = delete;

            void Start() const noexcept
            {
                FILETIME dueNow{};
                SetThreadpoolTimer(m_timer, &dueNow, 1, 0);
            }

            static void NTAPI TimerCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER) noexcept
            {
                auto* const self = static_cast<SpinningTimerPattern*>(context);
                self->m_fires.fetch_add(1, std::memory_order_relaxed);
                if (self->m_stopped.load(std::memory_order_acquire))
                {
                    return;
                }
                // mimic production pattern timers: take the socket lock briefly
                if (const auto parent = self->m_parent.lock())
                {
                    const auto socketLock = parent->AcquireSocketLock();
                    YieldProcessor();
                }
            }

            void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override {}
            void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override {}
            [[nodiscard]] DWORD RegisterCallback(ctsIoPatternCallback_t) noexcept override { return ERROR_SUCCESS; }
            void ClearCallback() noexcept override {}
            uint32_t GetLastPatternError() const noexcept override { return NO_ERROR; }
            void SetParent(const std::shared_ptr<ctsSocket>& parent) noexcept override { m_parent = parent; }
            void StopUnderLock() noexcept override
            {
                m_stopped.store(true, std::memory_order_release);
                if (m_timer)
                {
                    SetThreadpoolTimer(m_timer, nullptr, 0, 0);
                }
            }
            void DrainShutdown() noexcept override
            {
                m_stopped.store(true, std::memory_order_release);
                if (const PTP_TIMER timer = std::exchange(m_timer, nullptr))
                {
                    SetThreadpoolTimer(timer, nullptr, 0, 0);
                    WaitForThreadpoolTimerCallbacks(timer, TRUE);
                    CloseThreadpoolTimer(timer);
                }
            }
            void SetIdealSendBacklog(uint32_t) noexcept override {}
            size_t GetRioBufferIdCount() const noexcept override { return 0; }
            ctsTask InitiateIo() noexcept override { return {}; }
            ctsIoStatus CompleteIo(const ctsTask&, uint32_t, uint32_t) noexcept override { return ctsIoStatus::CompletedIo; }

            PTP_TIMER m_timer = nullptr;
            std::weak_ptr<ctsSocket> m_parent;
            std::atomic<bool> m_stopped{false};
            std::atomic<uint32_t> m_fires{0};
        };

        struct Tracker
        {
            std::atomic<uint32_t> m_socketTimerFires{0};
            std::atomic<uint32_t> m_drained{0};
            uint32_t m_expected = 0;
            wil::unique_event m_allDrained{wil::EventOptions::ManualReset};
        };

        struct ShutdownItem
        {
            std::shared_ptr<ctsSocket> m_socket;
            std::shared_ptr<Tracker> m_tracker;
            wil::unique_threadpool_work m_work;
        };

        struct Run
        {
            wil::unique_any<PTP_POOL, decltype(&::CloseThreadpool), ::CloseThreadpool> m_pool;
            TP_CALLBACK_ENVIRON m_env{};
            std::vector<std::shared_ptr<SpinningTimerPattern>> m_patterns;
            std::vector<std::unique_ptr<ShutdownItem>> m_items;
        };

        auto& cfg = *ctsConfig::g_configSettings;
        const auto savedTpEnvironment = cfg.pTpEnvironment;
        const auto savedSends = cfg.PrePostSends;
        const auto restoreConfig = wil::scope_exit([&cfg, savedTpEnvironment, savedSends]() noexcept {
            cfg.pTpEnvironment = savedTpEnvironment;
            cfg.PrePostSends = savedSends;
            g_socketPattern.reset();
        });
        cfg.PrePostSends = 1;

        constexpr uint32_t c_socketCount = 32;
        for (uint32_t pass = 0; pass < ctsUnitTest::StressIterations(2); ++pass)
        {
            // alternate 1- and 2-thread pools
            const DWORD maxThreads = (pass % 2 == 0) ? 1ul : 2ul;
            // heap-owned so a deadlocked run can be leaked instead of hanging the test host in teardown
            auto run = std::make_unique<Run>();
            run->m_pool.reset(CreateThreadpool(nullptr));
            Assert::IsNotNull(run->m_pool.get(), L"fixture: CreateThreadpool");
            SetThreadpoolThreadMaximum(run->m_pool.get(), maxThreads);
            Assert::IsTrue(!!SetThreadpoolThreadMinimum(run->m_pool.get(), 1), L"fixture: SetThreadpoolThreadMinimum");
            InitializeThreadpoolEnvironment(&run->m_env);
            SetThreadpoolCallbackPool(&run->m_env, run->m_pool.get());
            cfg.pTpEnvironment = &run->m_env;

            const auto tracker = std::make_shared<Tracker>();
            tracker->m_expected = c_socketCount;

            for (uint32_t i = 0; i < c_socketCount; ++i)
            {
                auto item = std::make_unique<ShutdownItem>();
                item->m_tracker = tracker;
                item->m_socket = MakeTimerSocket();
                item->m_socket->SetSocket(this->create_socket());

                auto pattern = std::make_shared<SpinningTimerPattern>(&run->m_env);
                g_socketPattern = pattern;
                item->m_socket->SetIoPattern();
                pattern->Start();
                run->m_patterns.push_back(std::move(pattern));

                ArmSpinningSocketTimer(item->m_socket, tracker);

                item->m_work.reset(CreateThreadpoolWork(
                    [](PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept {
                        auto* const workItem = static_cast<ShutdownItem*>(context);
                        const auto workTracker = workItem->m_tracker;
                        ShutdownSocketAsync(workItem->m_socket, [workTracker]() noexcept {
                            if (workTracker->m_drained.fetch_add(1, std::memory_order_acq_rel) + 1 == workTracker->m_expected)
                            {
                                workTracker->m_allDrained.SetEvent();
                            }
                        });
                    },
                    item.get(),
                    &run->m_env));
                Assert::IsNotNull(item->m_work.get(), L"fixture: CreateThreadpoolWork");
                run->m_items.push_back(std::move(item));
            }

            // let both timer kinds saturate the bounded pool before closing
            const auto saturateDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (tracker->m_socketTimerFires.load(std::memory_order_acquire) < c_socketCount * 4 &&
                   std::chrono::steady_clock::now() < saturateDeadline)
            {
                Sleep(5);
            }
            Assert::IsTrue(tracker->m_socketTimerFires.load(std::memory_order_acquire) >= c_socketCount * 4,
                L"fixture: socket timers did not saturate the bounded pool");

            for (const auto& item : run->m_items)
            {
                SubmitThreadpoolWork(item->m_work.get());
            }

            if (!tracker->m_allDrained.wait(30000))
            {
                // leave everything alive: tearing down a deadlocked pool would hang the test host
                (void)run.release();
                Assert::Fail(wil::str_printf<std::wstring>(
                    L"ShutdownAsync deadlocked on a %lu-thread pTpEnvironment: %u of %u sockets drained",
                    maxThreads, tracker->m_drained.load(std::memory_order_acquire), c_socketCount).c_str());
            }

            for (const auto& item : run->m_items)
            {
                Assert::IsTrue(item->m_socket->IsShutdown());
                WaitForThreadpoolWorkCallbacks(item->m_work.get(), FALSE);
            }
            for (const auto& pattern : run->m_patterns)
            {
                Assert::IsNull(pattern->m_timer, L"pattern DrainShutdown() must have run");
            }

            run->m_items.clear();
            run->m_patterns.clear();
            cfg.pTpEnvironment = savedTpEnvironment;
            DestroyThreadpoolEnvironment(&run->m_env);
        }
    }

    TEST_METHOD(MediaStreamClient_PropagatesRegisterCallbackErrorWithoutInitiatingIo)
    {
        static_assert(noexcept(std::declval<ctsIoPatternInterface&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(std::is_same_v<DWORD, decltype(std::declval<ctsIoPatternInterface&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>()))>);

        struct RegisterCallbackErrorPattern final : ctsIoPatternInterface
        {
            explicit RegisterCallbackErrorPattern(DWORD errorToReturn) noexcept :
                m_errorToReturn(errorToReturn)
            {
            }

            void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override {}
            void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override {}
            [[nodiscard]] DWORD RegisterCallback(ctsIoPatternCallback_t) noexcept override
            {
                m_registerCalls.fetch_add(1, std::memory_order_acq_rel);
                return m_errorToReturn;
            }
            void ClearCallback() noexcept override
            {
                m_clearCalls.fetch_add(1, std::memory_order_acq_rel);
            }
            uint32_t GetLastPatternError() const noexcept override { return static_cast<uint32_t>(c_statusIoRunning); }
            void SetParent(const std::shared_ptr<ctsSocket>&) noexcept override {}
            void StopUnderLock() noexcept override {}
            void DrainShutdown() noexcept override {}
            void SetIdealSendBacklog(uint32_t) noexcept override {}
            size_t GetRioBufferIdCount() const noexcept override { return 0; }
            ctsTask InitiateIo() noexcept override
            {
                m_initiateCalls.fetch_add(1, std::memory_order_acq_rel);
                return {};
            }
            ctsIoStatus CompleteIo(const ctsTask&, uint32_t, uint32_t) noexcept override { return ctsIoStatus::CompletedIo; }

            DWORD m_errorToReturn;
            std::atomic<uint32_t> m_registerCalls{0};
            std::atomic<uint32_t> m_clearCalls{0};
            std::atomic<uint32_t> m_initiateCalls{0};
        };

        const auto savedSends = ctsConfig::g_configSettings->PrePostSends;
        const auto restoreSends = wil::scope_exit([savedSends]() noexcept {
            ctsConfig::g_configSettings->PrePostSends = savedSends;
            g_socketPattern.reset();
        });
        ctsConfig::g_configSettings->PrePostSends = 1;

        const auto parent = make_shared<ctsSocketState>(weak_ptr<ctsSocketBroker>{});
        const auto sock = make_shared<ctsSocket>(parent);
        const SOCKET rawUdpSocket = ::WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        Assert::AreNotEqual(INVALID_SOCKET, rawUdpSocket, L"fixture: UDP socket creation failed");
        sock->SetSocket(rawUdpSocket);

        const auto pattern = make_shared<RegisterCallbackErrorPattern>(ERROR_OUTOFMEMORY);
        g_socketPattern = pattern;
        sock->SetIoPattern();

        g_socketStateError = NO_ERROR;
        g_socketStateCompleteCalls = 0;

        ctsMediaStreamClient(sock);

        Assert::AreEqual(1u, pattern->m_registerCalls.load(std::memory_order_acquire),
            L"ctsMediaStreamClient must invoke RegisterCallback exactly once");
        Assert::AreEqual(0u, pattern->m_initiateCalls.load(std::memory_order_acquire),
            L"ctsMediaStreamClient must not call InitiateIo when RegisterCallback fails");
        Assert::AreEqual(1u, pattern->m_clearCalls.load(std::memory_order_acquire),
            L"CompleteState must clear callbacks when completing the socket on RegisterCallback failure");
        Assert::AreEqual(1u, g_socketStateCompleteCalls,
            L"ctsMediaStreamClient must complete socket state exactly once on RegisterCallback failure");
        Assert::AreEqual(static_cast<DWORD>(ERROR_OUTOFMEMORY), g_socketStateError,
            L"ctsMediaStreamClient must propagate ERROR_OUTOFMEMORY from RegisterCallback to CompleteState");

        {
            const auto locked = sock->AcquireSocketLock();
            Assert::AreEqual(0u, sock->GetPendedIoCount(),
                L"RegisterCallback failure path must not leak a pended IO refcount");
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

        void Record(uint32_t tag) noexcept
        {
            try
            {
                const auto lock = std::scoped_lock(m_lock);
                m_fired.push_back({.m_tag = tag, .m_firedMs = NowMs()});
            }
            catch (...)
            {
                m_recordFailed.store(true, std::memory_order_release);
            }
        }

        std::vector<FiredRecord> Snapshot()
        {
            Assert::IsFalse(m_recordFailed.load(std::memory_order_acquire), L"TimerRecorder::Record failed inside noexcept timer callback");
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
        std::atomic<bool> m_recordFailed{false};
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
        socket->SetTimer(task, [recorder](std::weak_ptr<ctsSocket>, const ctsTask& firedTask) noexcept {
            recorder->Record(firedTask.m_bufferLength);
        });
    }

    // re-arms a 0 ms socket timer from its own callback until SetTimer() throws after shutdown
    template <typename TTracker>
    static void ArmSpinningSocketTimer(const std::shared_ptr<ctsSocket>& socket, const std::shared_ptr<TTracker>& tracker)
    {
        ctsTask task{};
        task.m_ioAction = ctsTaskAction::Send;
        task.m_timeOffsetMilliseconds = 0;
        socket->SetTimer(task, [tracker](std::weak_ptr<ctsSocket> weakSocket, const ctsTask&) noexcept {
            tracker->m_socketTimerFires.fetch_add(1, std::memory_order_acq_rel);
            if (const auto rearm = weakSocket.lock())
            {
                try
                {
                    ArmSpinningSocketTimer(rearm, tracker);
                }
                catch (...)
                {
                    // expected once the socket is shutting down
                }
            }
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
        t_shutdownTarget = socket.get();
        t_useAsyncShutdown = false;
        const auto state = std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{});
        state->Start();
        t_shutdownTarget = nullptr;
    }

    static void ShutdownSocketAsync(const std::shared_ptr<ctsSocket>& socket, ctsSocket::ShutdownCallbackFn onDrained)
    {
        t_shutdownTarget = socket.get();
        t_shutdownAsyncCallback = std::move(onDrained);
        t_useAsyncShutdown = true;
        const auto state = std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{});
        state->Start();
        t_shutdownTarget = nullptr;
        t_shutdownAsyncCallback = nullptr;
        t_useAsyncShutdown = false;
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
