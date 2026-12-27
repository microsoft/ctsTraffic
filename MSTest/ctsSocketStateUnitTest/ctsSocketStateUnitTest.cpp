/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>
#include "CppUnitTest.h"

#include <Windows.h>
#include <ctString.hpp>

#include "ctsConfig.h"
#include "ctsIOPattern.h"
#include "ctsSocket.h"
#include "ctsSocketState.h"
#include "ctsSocketBroker.h"
#include "ctsWinsockLayer.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
template <>
inline std::wstring ToString<ctsTraffic::ctsSocketState::InternalState>(const ctsTraffic::ctsSocketState::InternalState& q)
{
{
    switch (q)
    {
        case ctsTraffic::ctsSocketState::InternalState::InitiatingIo: return L"InitiatingIo";
        case ctsTraffic::ctsSocketState::InternalState::Creating: return L"Creating";
        case ctsTraffic::ctsSocketState::InternalState::InitiatedIo: return L"InitiatedIo";
        case ctsTraffic::ctsSocketState::InternalState::Closed: return L"Closed";
        case ctsTraffic::ctsSocketState::InternalState::Closing: return L"Closing";
        case ctsTraffic::ctsSocketState::InternalState::Connected: return L"Connected";
        case ctsTraffic::ctsSocketState::InternalState::Connecting: return L"Connecting";
        case ctsTraffic::ctsSocketState::InternalState::Created: return L"Created";
        default: return {};
    }
}
}
}

#include "..\ctsStressSupport.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace std;

///
/// Fakes
///

namespace ctsTraffic
{
shared_ptr<ctsIoPatternInterface> ctsIoPatternInterface::MakeIoPattern(bool)
{
    Logger::WriteMessage(L"ctsIOPattern::MakeIOPattern\n");
    return nullptr;
}

wsIOResult ctsSetLingerToResetSocket(SOCKET) noexcept
{
    return wsIOResult();
}

namespace ctsConfig
{
    ctsConfigSettings* g_configSettings;

    void PrintDebug(PCWSTR text, ...) noexcept
    {
        va_list args;
        va_start(args, text);
        std::wstring outputString;
        wil::details::str_vprintf_nothrow<std::wstring>(outputString, text, args);
        Logger::WriteMessage(wil::str_printf<std::wstring>(L"PrintDebug: %ws\n", outputString.c_str()).c_str());

        va_end(args);
    }

    void PrintConnectionResults(const wil::network::socket_address&, uint32_t) noexcept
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

    void PrintConnectionResults(uint32_t) noexcept
    {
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

    bool IsListening() noexcept
    {
        return false;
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

/// ctsSocketBroker stubs - when ctsSocketState calls out to update the broker
static std::function<void(bool)> g_brokerClosingHook;

void ctsSocketBroker::InitiatingIo() noexcept
{
}

void ctsSocketBroker::Closing(bool wasActive, _In_opt_ ctsSocketState*) noexcept
{
    if (g_brokerClosingHook)
    {
        g_brokerClosingHook(wasActive);
    }
}

[[nodiscard]] wil::cs_leave_scope_exit ctsIoPattern::AcquireIoPatternLock() const noexcept
{
    return {};
}
}

///
/// End of Fakes
///


using namespace ctsTraffic;

static std::atomic<long> g_CallbackCount = 0L;

static DWORD g_CreateReturnCode = 0UL;
static DWORD g_ConnectReturnCode = 0UL;
static DWORD g_IOReturnCode = 0UL;
static DWORD g_ShouldNeverHitErrorCode = 0xffffffffUL;

void ResetStatics(DWORD _create = g_ShouldNeverHitErrorCode, DWORD _connect = g_ShouldNeverHitErrorCode, DWORD _io = g_ShouldNeverHitErrorCode)
{
    g_CallbackCount = 0L;
    g_CreateReturnCode = _create;
    g_ConnectReturnCode = _connect;
    g_IOReturnCode = _io;
}

void CreateFunctionHook(std::weak_ptr<ctsSocket> socket) noexcept
{
    const auto sharedSocket(socket.lock());
    Assert::IsNotNull(sharedSocket.get());

    Assert::AreNotEqual(g_ShouldNeverHitErrorCode, g_CreateReturnCode);

    g_CallbackCount.fetch_add(1);
    if (sharedSocket)
    {
        sharedSocket->CompleteState(g_CreateReturnCode);
    }
}

void ConnectFunctionHook(std::weak_ptr<ctsSocket> socket) noexcept
{
    const auto sharedSocket(socket.lock());
    Assert::IsNotNull(sharedSocket.get());

    Assert::AreNotEqual(g_ShouldNeverHitErrorCode, g_ConnectReturnCode);

    const SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    Assert::AreNotEqual(INVALID_SOCKET, s);
    sharedSocket->SetSocket(s);

    g_CallbackCount.fetch_add(1);
    if (sharedSocket)
    {
        sharedSocket->CompleteState(g_ConnectReturnCode);
    }
}

void IoFunctionHook(std::weak_ptr<ctsSocket> socket) noexcept
{
    const auto sharedSocket(socket.lock());
    Assert::IsNotNull(sharedSocket.get());

    Assert::AreNotEqual(g_ShouldNeverHitErrorCode, g_IOReturnCode);

    g_CallbackCount.fetch_add(1);
    if (sharedSocket)
    {
        sharedSocket->CompleteState(g_IOReturnCode);
    }
}


namespace ctsUnitTest
{
TEST_CLASS(ctsSocketStateUnitTest)
{
public:
    TEST_CLASS_INITIALIZE(Setup)
    {
        WSADATA wsadata;
        const int wsError = WSAStartup(WINSOCK_VERSION, &wsadata);
        Assert::AreEqual(0, wsError);

        ctsConfig::g_configSettings = new ctsConfig::ctsConfigSettings;
        ctsConfig::g_configSettings->CreateFunction = CreateFunctionHook;
        ctsConfig::g_configSettings->ConnectFunction = ConnectFunctionHook;
        ctsConfig::g_configSettings->IoFunction = IoFunctionHook;
    }

    TEST_CLASS_CLEANUP(Cleanup)
    {
        delete ctsConfig::g_configSettings;
        WSACleanup();
    }

    TEST_METHOD(AllIOSucceed)
    {
        // expect all to pass
        ResetStatics(0, 0, 0);

        const auto test(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        test->Start();

        for (auto count = 0; count < 1000; ++count)
        {
            Sleep(25);
            if (test->GetCurrentState() == ctsSocketState::InternalState::Closed)
            {
                break;
            }
        }
        Assert::AreEqual(ctsSocketState::InternalState::Closed, test->GetCurrentState());

        Assert::AreEqual(3L, g_CallbackCount.load());
    }

    TEST_METHOD(CreateFails)
    {
        // create should fail, the others never invoked
        ResetStatics(1);

        const auto test(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        test->Start();

        do
        {
            Sleep(100);
        }
        while (ctsSocketState::InternalState::Closed != test->GetCurrentState());

        Assert::AreEqual(1L, g_CallbackCount.load());
    }

    TEST_METHOD(ConnectFails)
    {
        // connect should fail, IO should never invoked
        ResetStatics(0, 1);

        const auto test(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        test->Start();

        do
        {
            Sleep(100);
        }
        while (ctsSocketState::InternalState::Closed != test->GetCurrentState());

        Assert::AreEqual(2L, g_CallbackCount.load());
    }

    TEST_METHOD(IOFails)
    {
        // IO should fail
        ResetStatics(0, 0, 1);

        const auto test(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        test->Start();

        do
        {
            Sleep(100);
        }
        while (ctsSocketState::InternalState::Closed != test->GetCurrentState());

        Assert::AreEqual(3L, g_CallbackCount.load());
    }

    CTS_STRESS_TEST_METHOD(SynchronousCompleteStateIsSingleFlightAndDestroysWithoutDeadlock)
    {
        struct RoundState
        {
            std::atomic<int> m_activeCallbacks{0};
            std::atomic<int> m_maxConcurrentCallbacks{0};
            std::atomic<int> m_closingCalls{0};
            std::atomic<bool> m_cancelBroker{false};
            wil::unique_event m_connectEntered{wil::EventOptions::ManualReset};
            wil::unique_event m_ioEntered{wil::EventOptions::ManualReset};
            wil::unique_event m_closingEntered{wil::EventOptions::ManualReset};
            wil::unique_event m_destroyed{wil::EventOptions::ManualReset};

            void EnterCallback() noexcept
            {
                const int active = m_activeCallbacks.fetch_add(1, std::memory_order_acq_rel) + 1;
                int observedMax = m_maxConcurrentCallbacks.load(std::memory_order_acquire);
                while (active > observedMax &&
                    !m_maxConcurrentCallbacks.compare_exchange_weak(
                        observedMax, active, std::memory_order_acq_rel, std::memory_order_acquire))
                {
                }
            }

            void LeaveCallback() noexcept
            {
                m_activeCallbacks.fetch_sub(1, std::memory_order_acq_rel);
            }
        };

        const auto savedCreate = ctsConfig::g_configSettings->CreateFunction;
        const auto savedConnect = ctsConfig::g_configSettings->ConnectFunction;
        const auto savedIo = ctsConfig::g_configSettings->IoFunction;
        const auto savedClosing = ctsConfig::g_configSettings->ClosingFunction;
        auto restoreHooks = wil::scope_exit([&]() noexcept {
            ctsConfig::g_configSettings->CreateFunction = savedCreate;
            ctsConfig::g_configSettings->ConnectFunction = savedConnect;
            ctsConfig::g_configSettings->IoFunction = savedIo;
            ctsConfig::g_configSettings->ClosingFunction = savedClosing;
        });

        const int c_totalRounds = static_cast<int>(ctsUnitTest::StressIterations(45));
        constexpr int c_probeRounds = 30;
        constexpr DWORD c_overlapProbeMs = 5;
        constexpr DWORD c_stageProbeMs = 2;
        constexpr DWORD c_roundTimeoutMs = 5000;

        for (int roundIndex = 0; roundIndex < c_totalRounds; ++roundIndex)
        {
            // Cycle across synchronous completion in Create (0), Connect (1), and Io (2).
            const int terminalStage = roundIndex % 3;
            const bool probeOverlap = roundIndex < c_probeRounds;
            const DWORD ioError = (roundIndex % 2 == 0) ? NO_ERROR : WSAECONNRESET;

            auto round = std::make_shared<RoundState>();

            ctsConfig::g_configSettings->CreateFunction =
                [round, terminalStage, probeOverlap](std::weak_ptr<ctsSocket> socket) noexcept {
                    round->EnterCallback();
                    auto leaveGuard = wil::scope_exit([round]() noexcept { round->LeaveCallback(); });

                    const auto sharedSocket = socket.lock();
                    if (!sharedSocket)
                    {
                        return;
                    }

                    if (terminalStage == 0)
                    {
                        sharedSocket->CompleteState(WSAECONNREFUSED);
                        if (probeOverlap)
                        {
                            (void)round->m_closingEntered.wait(c_overlapProbeMs);
                        }
                    }
                    else
                    {
                        sharedSocket->CompleteState(NO_ERROR);
                        if (probeOverlap)
                        {
                            (void)round->m_connectEntered.wait(c_stageProbeMs);
                        }
                    }
                };

            ctsConfig::g_configSettings->ConnectFunction =
                [round, terminalStage, probeOverlap](std::weak_ptr<ctsSocket> socket) noexcept {
                    round->EnterCallback();
                    auto leaveGuard = wil::scope_exit([round]() noexcept { round->LeaveCallback(); });
                    round->m_connectEntered.SetEvent();

                    const auto sharedSocket = socket.lock();
                    if (!sharedSocket)
                    {
                        return;
                    }

                    const SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                    if (s != INVALID_SOCKET)
                    {
                        sharedSocket->SetSocket(s);
                    }

                    if (terminalStage == 1)
                    {
                        sharedSocket->CompleteState(WSAECONNREFUSED);
                        if (probeOverlap)
                        {
                            (void)round->m_closingEntered.wait(c_overlapProbeMs);
                        }
                    }
                    else
                    {
                        sharedSocket->CompleteState(NO_ERROR);
                        if (probeOverlap)
                        {
                            (void)round->m_ioEntered.wait(c_stageProbeMs);
                        }
                    }
                };

            ctsConfig::g_configSettings->IoFunction =
                [round, probeOverlap, ioError](std::weak_ptr<ctsSocket> socket) noexcept {
                    round->EnterCallback();
                    auto leaveGuard = wil::scope_exit([round]() noexcept { round->LeaveCallback(); });
                    round->m_ioEntered.SetEvent();

                    const auto sharedSocket = socket.lock();
                    if (!sharedSocket)
                    {
                        return;
                    }

                    sharedSocket->CompleteState(ioError);
                    if (probeOverlap)
                    {
                        (void)round->m_closingEntered.wait(c_overlapProbeMs);
                    }
                };

            ctsConfig::g_configSettings->ClosingFunction =
                [round](std::weak_ptr<ctsSocket>) noexcept {
                    round->EnterCallback();
                    auto leaveGuard = wil::scope_exit([round]() noexcept { round->LeaveCallback(); });
                    round->m_closingCalls.fetch_add(1, std::memory_order_acq_rel);
                    round->m_closingEntered.SetEvent();
                };

            std::shared_ptr<ctsSocketState> socketState(
                new ctsSocketState(std::weak_ptr<ctsSocketBroker>()),
                [round](ctsSocketState* state) noexcept {
                    delete state;
                    round->m_destroyed.SetEvent();
                });

            // Simulate broker ownership: start the state machine and drop the broker's
            // reference on a separate thread the instant Closing finishes and state reaches Closed.
            std::thread brokerThread([round, socketState = std::move(socketState)]() mutable noexcept {
                socketState->Start();
                (void)round->m_closingEntered.wait(c_roundTimeoutMs);

                const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(c_roundTimeoutMs);
                while (socketState->GetCurrentState() != ctsSocketState::InternalState::Closed &&
                    !round->m_cancelBroker.load(std::memory_order_acquire) &&
                    std::chrono::steady_clock::now() < deadline)
                {
                    ::SwitchToThread();
                }

                socketState.reset();
            });

            auto joinBroker = wil::scope_exit([round, &brokerThread]() noexcept {
                round->m_cancelBroker.store(true, std::memory_order_release);
                round->m_closingEntered.SetEvent();
                if (brokerThread.joinable())
                {
                    brokerThread.join();
                }
            });

            const bool destroyed = round->m_destroyed.wait(c_roundTimeoutMs);
            round->m_cancelBroker.store(true, std::memory_order_release);
            round->m_closingEntered.SetEvent();
            brokerThread.join();

            Assert::IsTrue(
                destroyed,
                wil::str_printf<std::wstring>(
                    L"round %d (stage %d): ~ctsSocketState timed out / self-deadlocked", roundIndex, terminalStage)
                    .c_str());
            Assert::AreEqual(
                1,
                round->m_maxConcurrentCallbacks.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(
                    L"round %d (stage %d): ThreadPoolWorker ran overlapping state callbacks concurrently",
                    roundIndex,
                    terminalStage)
                    .c_str());
            Assert::AreEqual(0, round->m_activeCallbacks.load(std::memory_order_acquire));
            Assert::AreEqual(1, round->m_closingCalls.load(std::memory_order_acquire));
        }
    }

    TEST_METHOD(NullSocketClosing_ReachesClosedAndNotifiesBrokerWithoutNullDeref)
    {
        const auto savedCreate = ctsConfig::g_configSettings->CreateFunction;
        const auto savedConnect = ctsConfig::g_configSettings->ConnectFunction;
        const auto savedIo = ctsConfig::g_configSettings->IoFunction;
        const auto savedClosing = ctsConfig::g_configSettings->ClosingFunction;
        const auto restoreHooks = wil::scope_exit([&savedCreate, &savedConnect, &savedIo, &savedClosing]() noexcept {
            ctsConfig::g_configSettings->CreateFunction = savedCreate;
            ctsConfig::g_configSettings->ConnectFunction = savedConnect;
            ctsConfig::g_configSettings->IoFunction = savedIo;
            ctsConfig::g_configSettings->ClosingFunction = savedClosing;
            g_brokerClosingHook = nullptr;
        });

        struct BrokerObserver
        {
            std::atomic<uint32_t> m_brokerClosingCalls{0};
            std::atomic<bool> m_sawInitiatedIo{true};
            std::atomic<uint32_t> m_closingFnCalls{0};
            wil::unique_event m_brokerNotified{wil::EventOptions::ManualReset};
        };

        auto observer = std::make_shared<BrokerObserver>();
        g_brokerClosingHook = [observer](bool initiatedIo) noexcept {
            observer->m_sawInitiatedIo.store(initiatedIo, std::memory_order_release);
            observer->m_brokerClosingCalls.fetch_add(1, std::memory_order_acq_rel);
            observer->m_brokerNotified.SetEvent();
        };
        ctsConfig::g_configSettings->ClosingFunction = [observer](std::weak_ptr<ctsSocket>) noexcept {
            observer->m_closingFnCalls.fetch_add(1, std::memory_order_acq_rel);
        };

        // Construct a real non-null fake broker pointer without running ctsSocketBroker's constructor;
        // ctsSocketState only calls parent->Closing(initiatedIo, this), which hits our unit-test stub above.
        auto dummyStorage = std::make_shared<int>(0);
        const std::shared_ptr<ctsSocketBroker> fakeBroker(
            dummyStorage, reinterpret_cast<ctsSocketBroker*>(dummyStorage.get()));

        const auto state = std::make_shared<ctsSocketState>(fakeBroker);
        Assert::AreEqual(ctsSocketState::InternalState::Creating, state->GetCurrentState());

        // Trigger CompleteState(error) BEFORE Start() ever constructs m_socket -> enters Closing with m_socket == nullptr.
        state->CompleteState(ERROR_OUTOFMEMORY);

        Assert::IsTrue(observer->m_brokerNotified.wait(5000),
            L"null-socket Closing must notify broker->Closing");
        Assert::AreEqual(ctsSocketState::InternalState::Closed, state->GetCurrentState());
        Assert::AreEqual(1u, observer->m_brokerClosingCalls.load(std::memory_order_acquire));
        Assert::IsFalse(observer->m_sawInitiatedIo.load(std::memory_order_acquire),
            L"null-socket Closing before IO must report initiatedIo == false");
        Assert::AreEqual(0u, observer->m_closingFnCalls.load(std::memory_order_acquire),
            L"ClosingFunction must not be invoked when m_socket is null");
    }

    CTS_STRESS_TEST_METHOD(SingleThreadPool_ConcurrentClosingWithInFlightIocpCompletesWithoutDeadlock)
    {
        wil::unique_any<PTP_POOL, decltype(&::CloseThreadpool), ::CloseThreadpool> pool(CreateThreadpool(nullptr));
        Assert::IsNotNull(pool.get());
        SetThreadpoolThreadMaximum(pool.get(), 1);
        Assert::IsTrue(!!SetThreadpoolThreadMinimum(pool.get(), 1));

        TP_CALLBACK_ENVIRON env{};
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool.get());
        const auto destroyEnv = wil::scope_exit([&env]() noexcept {
            DestroyThreadpoolEnvironment(&env);
        });

        const auto savedTpEnv = ctsConfig::g_configSettings->pTpEnvironment;
        const auto savedCreate = ctsConfig::g_configSettings->CreateFunction;
        const auto savedConnect = ctsConfig::g_configSettings->ConnectFunction;
        const auto savedIo = ctsConfig::g_configSettings->IoFunction;
        const auto savedClosing = ctsConfig::g_configSettings->ClosingFunction;
        const auto restoreConfig = wil::scope_exit(
            [&savedTpEnv, &savedCreate, &savedConnect, &savedIo, &savedClosing]() noexcept {
                ctsConfig::g_configSettings->pTpEnvironment = savedTpEnv;
                ctsConfig::g_configSettings->CreateFunction = savedCreate;
                ctsConfig::g_configSettings->ConnectFunction = savedConnect;
                ctsConfig::g_configSettings->IoFunction = savedIo;
                ctsConfig::g_configSettings->ClosingFunction = savedClosing;
                g_brokerClosingHook = nullptr;
            });

        ctsConfig::g_configSettings->pTpEnvironment = &env;

        constexpr size_t c_socketCount = 12;

        struct PerSocketIo
        {
            char m_buf[32]{};
            WSABUF m_wsaBuf{};
            sockaddr_in m_from{};
            int m_fromLen = sizeof(sockaddr_in);
            DWORD m_flags = 0;
        };

        struct BatchState
        {
            std::vector<std::unique_ptr<PerSocketIo>> m_ioBuffers;
            std::atomic<size_t> m_nextIndex{0};
            std::atomic<size_t> m_ioCallbacksRun{0};
            std::atomic<size_t> m_brokerClosings{0};
            wil::unique_event m_allClosed{wil::EventOptions::ManualReset};
        };

        auto batch = std::make_shared<BatchState>();
        batch->m_ioBuffers.reserve(c_socketCount);
        for (size_t i = 0; i < c_socketCount; ++i)
        {
            batch->m_ioBuffers.push_back(std::make_unique<PerSocketIo>());
        }

        g_brokerClosingHook = [batch](bool) noexcept {
            if (batch->m_brokerClosings.fetch_add(1, std::memory_order_acq_rel) + 1 == c_socketCount)
            {
                batch->m_allClosed.SetEvent();
            }
        };

        ctsConfig::g_configSettings->CreateFunction = [](std::weak_ptr<ctsSocket> weakSock) noexcept {
            if (const auto s = weakSock.lock())
            {
                const SOCKET raw = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
                if (raw != INVALID_SOCKET)
                {
                    sockaddr_in addr{};
                    addr.sin_family = AF_INET;
                    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    addr.sin_port = 0;
                    if (0 == ::bind(raw, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)))
                    {
                        s->SetSocket(raw);
                        s->CompleteState(NO_ERROR);
                        return;
                    }
                    ::closesocket(raw);
                }
                s->CompleteState(WSAENOBUFS);
            }
        };

        ctsConfig::g_configSettings->ConnectFunction = [](std::weak_ptr<ctsSocket> weakSock) noexcept {
            if (const auto s = weakSock.lock())
            {
                s->CompleteState(NO_ERROR);
            }
        };

        ctsConfig::g_configSettings->IoFunction = [batch](std::weak_ptr<ctsSocket> weakSock) noexcept {
            if (const auto s = weakSock.lock())
            {
                const size_t idx = batch->m_nextIndex.fetch_add(1, std::memory_order_acq_rel);
                auto& io = *batch->m_ioBuffers[idx];
                io.m_wsaBuf.buf = io.m_buf;
                io.m_wsaBuf.len = sizeof(io.m_buf);

                // Post a real pending overlapped WSARecvFrom on the SAME 1-thread pTpEnvironment
                // so Closing MUST drain the in-flight IOCP completion asynchronously without deadlocking.
                const auto iocp = s->GetIocpThreadpool();
                if (iocp)
                {
                    OVERLAPPED* const ov = iocp->new_request([batch](OVERLAPPED*) noexcept {
                        batch->m_ioCallbacksRun.fetch_add(1, std::memory_order_acq_rel);
                    });
                    DWORD bytes = 0;
                    const auto guard = s->AcquireSocketLock();
                    const int rc = WSARecvFrom(
                        guard.GetSocket(), &io.m_wsaBuf, 1, &bytes, &io.m_flags,
                        reinterpret_cast<sockaddr*>(&io.m_from), &io.m_fromLen, ov, nullptr);
                    if (rc != SOCKET_ERROR || WSAGetLastError() != WSA_IO_PENDING)
                    {
                        iocp->cancel_request(ov);
                    }
                }
                // Transition directly to Closing while the IOCP receive is still in flight.
                s->CompleteState(NO_ERROR);
            }
        };

        ctsConfig::g_configSettings->ClosingFunction = [](std::weak_ptr<ctsSocket>) noexcept {};

        auto dummyStorage = std::make_shared<int>(0);
        const std::shared_ptr<ctsSocketBroker> fakeBroker(
            dummyStorage, reinterpret_cast<ctsSocketBroker*>(dummyStorage.get()));

        std::vector<std::shared_ptr<ctsSocketState>> states;
        states.reserve(c_socketCount);
        const auto startTime = std::chrono::steady_clock::now();
        for (size_t i = 0; i < c_socketCount; ++i)
        {
            states.push_back(std::make_shared<ctsSocketState>(fakeBroker));
        }
        for (auto& st : states)
        {
            st->Start();
        }

        Assert::IsTrue(batch->m_allClosed.wait(2000),
            L"1-thread bounded pTpEnvironment deadlocked or timed out (>2s) closing concurrent sockets with in-flight IOCP");
        const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - startTime).count();
        Assert::IsTrue(elapsedMs < 2000,
            wil::str_printf<std::wstring>(L"expected < 2000ms, took %lld ms", elapsedMs).c_str());

        for (const auto& st : states)
        {
            Assert::AreEqual(ctsSocketState::InternalState::Closed, st->GetCurrentState());
        }
        Assert::AreEqual(c_socketCount, batch->m_ioCallbacksRun.load(std::memory_order_acquire),
            L"every socket's in-flight IOCP completion must have drained before Closed");

        // Destroy all states cleanly and verify zero hang.
        states.clear();
    }

    CTS_STRESS_TEST_METHOD(EarlyClosedPublicationVsBrokerRefreshDestruction_NoUafOrDeadlock)
    {
        // Simulates ctsSocketBroker::RefreshSockets() destroying a Closed ctsSocketState on a
        // separate broker thread BOTH:
        //  (A) racing directly against an in-progress broker->Closing() callback (early Closed publication),
        //      proving m_asyncClosingPending fences ~ctsSocketState() until FinishClosing() completes, and
        //  (B) submitted asynchronously from broker->Closing() (matching m_tpFlatQueue.submit).
        const auto savedCreate = ctsConfig::g_configSettings->CreateFunction;
        const auto savedConnect = ctsConfig::g_configSettings->ConnectFunction;
        const auto savedIo = ctsConfig::g_configSettings->IoFunction;
        const auto savedClosing = ctsConfig::g_configSettings->ClosingFunction;
        const auto restoreHooks = wil::scope_exit([&savedCreate, &savedConnect, &savedIo, &savedClosing]() noexcept {
            ctsConfig::g_configSettings->CreateFunction = savedCreate;
            ctsConfig::g_configSettings->ConnectFunction = savedConnect;
            ctsConfig::g_configSettings->IoFunction = savedIo;
            ctsConfig::g_configSettings->ClosingFunction = savedClosing;
            g_brokerClosingHook = nullptr;
        });

        const int c_rounds = static_cast<int>(ctsUnitTest::StressIterations(24));
        for (int round = 0; round < c_rounds; ++round)
        {
            const bool pauseInsideBrokerClosing = (round % 2) == 0;

            struct RefreshState
            {
                std::mutex m_vecMutex;
                std::shared_ptr<ctsSocketState> m_brokerOwnedState;
                wil::unique_event m_enteredBrokerClosing{wil::EventOptions::ManualReset};
                wil::unique_event m_brokerClosingReturned{wil::EventOptions::ManualReset};
                wil::unique_event m_destroyed{wil::EventOptions::ManualReset};
                std::atomic<bool> m_destroyedBeforeClosingReturned{false};
                std::atomic<bool> m_stopPoller{false};
            };

            auto rs = std::make_shared<RefreshState>();

            ctsConfig::g_configSettings->CreateFunction = [](std::weak_ptr<ctsSocket> weakSock) noexcept {
                if (const auto s = weakSock.lock())
                {
                    const SOCKET raw = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
                    if (raw != INVALID_SOCKET)
                    {
                        s->SetSocket(raw);
                    }
                    s->CompleteState(NO_ERROR);
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = [](std::weak_ptr<ctsSocket> weakSock) noexcept {
                if (const auto s = weakSock.lock())
                {
                    s->CompleteState(NO_ERROR);
                }
            };
            ctsConfig::g_configSettings->IoFunction = [](std::weak_ptr<ctsSocket> weakSock) noexcept {
                if (const auto s = weakSock.lock())
                {
                    s->CompleteState(NO_ERROR);
                }
            };
            ctsConfig::g_configSettings->ClosingFunction = [](std::weak_ptr<ctsSocket>) noexcept {};

            g_brokerClosingHook = [rs, pauseInsideBrokerClosing](bool) noexcept {
                rs->m_enteredBrokerClosing.SetEvent();
                if (pauseInsideBrokerClosing)
                {
                    // Hold FinishClosing() active briefly so the concurrent broker refresh thread
                    // observes InternalState::Closed and enters ~ctsSocketState() -> Shutdown()
                    // while FinishClosing() is still running on this thread.
                    std::this_thread::sleep_for(std::chrono::milliseconds(15));
                }
                rs->m_brokerClosingReturned.SetEvent();
            };

            auto dummyStorage = std::make_shared<int>(0);
            const std::shared_ptr<ctsSocketBroker> fakeBroker(
                dummyStorage, reinterpret_cast<ctsSocketBroker*>(dummyStorage.get()));

            std::shared_ptr<ctsSocketState> rawState(
                new ctsSocketState(fakeBroker),
                [rs](ctsSocketState* ptr) noexcept {
                    // ~ctsSocketState() -> Shutdown() -> m_asyncClosingPending.WaitUntilZero()
                    // must fence FinishClosing() so delete ptr never returns before
                    // broker->Closing() has returned.
                    delete ptr;
                    if (!rs->m_brokerClosingReturned.is_signaled())
                    {
                        rs->m_destroyedBeforeClosingReturned.store(true, std::memory_order_release);
                    }
                    rs->m_destroyed.SetEvent();
                });
            {
                const std::scoped_lock lock(rs->m_vecMutex);
                rs->m_brokerOwnedState = rawState;
            }

            std::thread refreshPoller([rs]() noexcept {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                while (!rs->m_stopPoller.load(std::memory_order_acquire) &&
                       std::chrono::steady_clock::now() < deadline)
                {
                    std::shared_ptr<ctsSocketState> toDestroy;
                    {
                        const std::scoped_lock lock(rs->m_vecMutex);
                        if (rs->m_brokerOwnedState &&
                            rs->m_brokerOwnedState->GetCurrentState() == ctsSocketState::InternalState::Closed)
                        {
                            toDestroy = std::move(rs->m_brokerOwnedState);
                        }
                    }
                    if (toDestroy)
                    {
                        toDestroy.reset();
                        return;
                    }
                    ::SwitchToThread();
                }
            });
            const auto joinPoller = wil::scope_exit([&rs, &refreshPoller]() noexcept {
                rs->m_stopPoller.store(true, std::memory_order_release);
                if (refreshPoller.joinable())
                {
                    refreshPoller.join();
                }
            });

            rawState->Start();
            rawState.reset();

            Assert::IsTrue(rs->m_enteredBrokerClosing.wait(5000),
                wil::str_printf<std::wstring>(L"round %d: broker->Closing never fired", round).c_str());
            Assert::IsTrue(rs->m_destroyed.wait(5000),
                wil::str_printf<std::wstring>(L"round %d: ctsSocketState destruction timed out / deadlocked", round).c_str());
            rs->m_stopPoller.store(true, std::memory_order_release);
            refreshPoller.join();
            Assert::IsFalse(rs->m_destroyedBeforeClosingReturned.load(std::memory_order_acquire),
                wil::str_printf<std::wstring>(
                    L"round %d: ~ctsSocketState destroyed object before FinishClosing() exited broker->Closing (UAF!)", round).c_str());
        }
    }
};
}
