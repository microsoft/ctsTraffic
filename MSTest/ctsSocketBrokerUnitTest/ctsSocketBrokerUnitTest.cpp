/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include "CppUnitTest.h"

// cpp headers
#include <vector>
#include <memory>
#include <algorithm>
#include <atomic>
#include <thread>
// os headers
#include <Windows.h>
// project headers
#include "ctsSocketBroker.h"
#include "ctsSocketState.h"
#include "ctsConfig.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

///
/// Fakes
///
namespace ctsTraffic::ctsConfig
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

unsigned long PrintThrownException() noexcept
{
    Logger::WriteMessage(L"ctsConfig::PrintThrownException\n");
    return 0;
}

void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t) noexcept
{
    Logger::WriteMessage(L"ctsConfig::PrintConnectionResults(error)\n");
}

void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsTcpStatistics&) noexcept
{
    Logger::WriteMessage(L"ctsConfig::PrintConnectionResults(ctsTcpStatistics)\n");
}

void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsUdpStatistics&) noexcept
{
    Logger::WriteMessage(L"ctsConfig::PrintConnectionResults(ctsUdpStatistics)\n");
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
/// End of Fakes
///


using namespace ctsTraffic;

///
/// Broker contains logic processing these ctsConfig global settings
/// to control the quotas involved in initiating new socket connections
///

// ctsConfig::Settings::AcceptFunction
// ctsConfig::Settings::ServerExitLimit
// ctsConfig::Settings::Iterations
// ctsConfig::Settings::ConnectionLimit
// ctsConfig::Settings::ConnectionThrottleLimit
// ctsConfig::Settings::CtrlCHandle


/// class used to communicate between the test and the created ctsSocketState objects
class SocketStatePool
{
public:
    SocketStatePool() = default;
    ~SocketStatePool() noexcept = default;

    /// Add/remove ctsSocketState objects
    void add_object(const std::shared_ptr<ctsSocketState>& stateObject)
    {
        m_work.QueueAdd(stateObject);
    }

    void remove_deleted_objects() noexcept
    {
        const auto holdLock = m_lock.lock();

        std::erase_if(m_stateObjects, [&](const std::weak_ptr<ctsSocketState>& weakPtr) {
            return weakPtr.expired();
        });
    }

    void print_objects() noexcept
    {
        const auto holdLock = m_lock.lock();

        const auto creatingObjects = std::ranges::count_if(m_stateObjects, [](const auto& object) {
            if (const auto sharedState = object.lock(); sharedState)
            {
                return sharedState->GetCurrentState() == ctsSocketState::InternalState::Creating;
            }
            return false;
        });
        Logger::WriteMessage(wil::str_printf<std::wstring>(L"\tSocketStatePool Creating objects : %ld\n", creatingObjects).c_str());

        const auto initiatingIoObjects = std::ranges::count_if(m_stateObjects, [](const auto& object) {
            if (const auto sharedState = object.lock(); sharedState)
            {
                return sharedState->GetCurrentState() == ctsSocketState::InternalState::InitiatingIo;
            }
            return false;
        });
        Logger::WriteMessage(wil::str_printf<std::wstring>(L"\tSocketStatePool InitiatingIo objects : %ld\n", initiatingIoObjects).c_str());

        const auto closedObjects = std::ranges::count_if(m_stateObjects, [](const auto& object) {
            if (const auto sharedState = object.lock(); sharedState)
            {
                return sharedState->GetCurrentState() == ctsSocketState::InternalState::Closed;
            }
            return false;
        });
        Logger::WriteMessage(wil::str_printf<std::wstring>(L"\tSocketStatePool Closed objects : %ld\n", closedObjects).c_str());

        const auto nullObjects = std::ranges::count_if(m_stateObjects, [](const auto& object) {
            return object.expired();
        });
        Logger::WriteMessage(wil::str_printf<std::wstring>(L"\tSocketStatePool null objects : %ld\n", nullObjects).c_str());
    }

    struct ShutdownGate
    {
        wil::unique_event m_entered{wil::EventOptions::ManualReset};
        wil::unique_event m_release{wil::EventOptions::ManualReset};
    };

    void reset() noexcept
    {
        const auto holdLock = m_lock.lock();
        m_stateObjects.clear();
        m_shutdownPointers.clear();
        m_shutdownGate.reset();
        m_shutdownCount.store(0, std::memory_order_release);
    }

    // waits for in-flight add callbacks without clearing pool state
    void wait_for_pending_adds() const noexcept
    {
        WaitForThreadpoolWorkCallbacks(m_work.m_tpWork.get(), FALSE);
    }

    // waits for in-flight add callbacks, then forgets every object so the next test starts clean
    void drain() noexcept
    {
        wait_for_pending_adds();
        reset();
    }

    void set_shutdown_gate(std::shared_ptr<ShutdownGate> gate) noexcept
    {
        const auto holdLock = m_lock.lock();
        m_shutdownGate = std::move(gate);
    }

    void on_shutdown(const ctsSocketState* state) noexcept
    {
        m_shutdownCount.fetch_add(1, std::memory_order_acq_rel);
        std::shared_ptr<ShutdownGate> gate;
        {
            const auto holdLock = m_lock.lock();
            m_shutdownPointers.push_back(state);
            gate = m_shutdownGate;
        }
        if (gate)
        {
            gate->m_entered.SetEvent();
            (void)gate->m_release.wait(10'000);
        }
    }

    [[nodiscard]] uint32_t shutdown_count() const noexcept
    {
        return m_shutdownCount.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool was_shutdown(const ctsSocketState* state) noexcept
    {
        const auto holdLock = m_lock.lock();
        return std::ranges::find(m_shutdownPointers, state) != m_shutdownPointers.end();
    }

    [[nodiscard]] std::vector<std::shared_ptr<ctsSocketState>> snapshot_objects()
    {
        const auto holdLock = m_lock.lock();
        std::vector<std::shared_ptr<ctsSocketState>> snapshot;
        snapshot.reserve(m_stateObjects.size());
        for (const auto& weakState : m_stateObjects)
        {
            if (auto sharedState = weakState.lock())
            {
                snapshot.push_back(std::move(sharedState));
            }
        }
        return snapshot;
    }

    /// Interact with states of contained ctsSocketState objects
    void complete_state(DWORD errorCode)
    {
        const auto holdLock = m_lock.lock();
        for (auto& socketState : m_stateObjects)
        {
            if (const auto sharedState = socketState.lock())
            {
                sharedState->CompleteState(errorCode);
            }
        }
    }

    // polls (outside the pool lock between samples) until the predicate holds or the deadline passes;
    // transient overshoot is expected while the broker/threadpool settle, so only the final state is asserted
    template <typename Counter>
    static size_t poll_until(size_t expected, Counter&& counter)
    {
        constexpr DWORD c_deadlineMs = 8000;
        const auto start = GetTickCount64();
        // a short settle before the first sample, as the broker/threadpool work is asynchronous
        Sleep(25);
        size_t observed = counter();
        while (observed != expected && GetTickCount64() - start < c_deadlineMs)
        {
            Sleep(10);
            observed = counter();
        }
        return observed;
    }

    void validate_expected_count(size_t count)
    {
        const auto observed = poll_until(count, [&] {
            const auto holdLock = m_lock.lock();
            return m_stateObjects.size();
        });

        if (count != observed)
        {
            print_objects();
        }
        Assert::AreEqual(count, observed);
    }

    size_t count_in_state(ctsSocketState::InternalState state, bool countExpiredAsClosed)
    {
        const auto holdLock = m_lock.lock();
        size_t matchedState = 0;
        for (auto& socketState : m_stateObjects)
        {
            if (const auto sharedState = socketState.lock())
            {
                if (state == sharedState->GetCurrentState())
                {
                    ++matchedState;
                }
            }
            else if (countExpiredAsClosed && state == ctsSocketState::InternalState::Closed)
            {
                // closed objects get removed in the threadpool thread - treat them equivalent
                ++matchedState;
            }
        }
        return matchedState;
    }

    void validate_expected_count(size_t count, ctsSocketState::InternalState state)
    {
        const auto observed = poll_until(count, [&] { return count_in_state(state, true); });
        if (count != observed)
        {
            print_objects();
        }
        Assert::AreEqual(count, observed);
    }

    void wait_for_start(size_t count)
    {
        // an expired entry is a state object that already closed; it is not "Creating"
        const auto observed = poll_until(count, [&] { return count_in_state(ctsSocketState::InternalState::Creating, false); });
        if (count != observed)
        {
            print_objects();
        }
        Assert::AreEqual(count, observed);
    }

    // non-copyable
    SocketStatePool(const SocketStatePool&) = delete;
    SocketStatePool& operator=(const SocketStatePool&) = delete;
    SocketStatePool(SocketStatePool&&) = delete;
    SocketStatePool& operator=(SocketStatePool&&) = delete;

private:
    wil::critical_section m_lock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
    std::vector<std::weak_ptr<ctsSocketState>> m_stateObjects;
    std::vector<const ctsSocketState*> m_shutdownPointers;
    std::shared_ptr<ShutdownGate> m_shutdownGate;
    std::atomic<uint32_t> m_shutdownCount{0};

    struct AsyncAddObject
    {
        SocketStatePool& m_parent;
        wil::critical_section m_workLock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
        std::vector<std::shared_ptr<ctsSocketState>> m_stateObjectsToAdd;
        wil::shared_threadpool_work m_tpWork;

        explicit AsyncAddObject(SocketStatePool& parent) :
            m_parent(parent)
        {
            m_tpWork.reset(CreateThreadpoolWork(WorkCallback, this, nullptr));
        }

        void QueueAdd(const std::shared_ptr<ctsSocketState>& newObject)
        {
            const auto lock = m_workLock.lock();
            m_stateObjectsToAdd.push_back(newObject);
            SubmitThreadpoolWork(m_tpWork.get());
        }

        static VOID CALLBACK WorkCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept
        {
            auto* pThis = static_cast<AsyncAddObject*>(context);

            std::shared_ptr<ctsSocketState> objectToAdd;
            {
                const auto holdLock = pThis->m_workLock.lock();
                if (!pThis->m_stateObjectsToAdd.empty())
                {
                    objectToAdd = *pThis->m_stateObjectsToAdd.rbegin();
                    pThis->m_stateObjectsToAdd.pop_back();
                }
            }

            const auto parentLock = pThis->m_parent.m_lock.lock();
            pThis->m_parent.m_stateObjects.push_back(objectToAdd);
        }
    } m_work{*this};
};

SocketStatePool* g_socketPool;


///
/// Faking the ctsSocketState that the broker instantiates based off of quota
/// - don't need to actually do any work - just need to control indications back to the broker
/// - but we do need to track all instances created so we can control each socketstate
///
ctsSocketState::ctsSocketState(std::weak_ptr<ctsSocketBroker> broker) :
    m_broker(std::move(broker))
{
}

ctsSocketState::~ctsSocketState() noexcept
{
}

void ctsSocketState::Start() noexcept
{
    g_socketPool->add_object(this->shared_from_this());
}

void ctsSocketState::CompleteState(DWORD error) noexcept
{
    // m_state is read from the polling thread and written from broker threads: access it under its own guard
    // (the broker is called outside the guard, as the real class does)
    InternalState newState{};
    bool callInitiatingIo = false;
    bool wasActive = false;
    {
        const auto lock = m_stateGuard.lock();
        if (NO_ERROR == error)
        {
            // walk states from Creating -> InitiatingIO -> Closed
            // Skipping Connecting, since that state doesn't affect ctsSocketBroker
            switch (m_state)
            {
                case InternalState::Creating:
                    m_state = InternalState::InitiatingIo;
                    callInitiatingIo = true;
                    break;

                case InternalState::InitiatingIo:
                    m_state = InternalState::Closed;
                    wasActive = true;
                    break;

                default:
                    newState = m_state;
                    break;
            }
            if (!callInitiatingIo && !wasActive)
            {
                Assert::Fail(
                    wil::str_printf<std::wstring>(L"Unexpected ctsSocketState: 0x%x\n", newState).c_str());
            }
        }
        else
        {
            // move straight to Closed
            wasActive = InternalState::InitiatingIo == m_state;
            m_state = InternalState::Closed;
        }
    }

    const auto parent = m_broker.lock();
    if (callInitiatingIo)
    {
        parent->InitiatingIo();
    }
    else
    {
        parent->Closing(wasActive);
    }
}

ctsSocketState::InternalState ctsSocketState::GetCurrentState() const noexcept
{
    const auto lock = m_stateGuard.lock();
    return m_state;
}

void ctsSocketState::Shutdown() noexcept
{
    if (g_socketPool)
    {
        g_socketPool->on_shutdown(this);
    }
}


namespace ctsUnitTest
{
TEST_CLASS(ctsSocketBrokerUnitTest)
{
public:
    TEST_CLASS_INITIALIZE(Setup)
    {
        g_socketPool = new SocketStatePool;

        ctsConfig::g_configSettings = new ctsConfig::ctsConfigSettings;
        ctsConfig::g_configSettings->CtrlCHandle = ::CreateEvent(nullptr, TRUE, FALSE, nullptr);
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        ctsConfig::g_configSettings->PrePostSends = 1;
        Assert::AreNotEqual(static_cast<HANDLE>(nullptr), ctsConfig::g_configSettings->CtrlCHandle);
    }

    TEST_CLASS_CLEANUP(Cleanup)
    {
        delete ctsConfig::g_configSettings;
        ctsConfig::g_configSettings = nullptr;
        delete g_socketPool;
        g_socketPool = nullptr;
    }

    TEST_METHOD_INITIALIZE(MethodSetup)
    {
        // a hang must fail the run instead of blocking it: fail fast if the test does not finish in time
        s_watchdogDone.ResetEvent();
        s_watchdog = std::thread([] {
            if (!s_watchdogDone.wait(c_watchdogMs))
            {
                Logger::WriteMessage(L"ctsSocketBrokerUnitTest watchdog: a test did not finish in time\n");
                TerminateProcess(GetCurrentProcess(), 0xDEAD0001);
            }
        });
    }

    TEST_METHOD_CLEANUP(MethodCleanup)
    {
        s_watchdogDone.SetEvent();
        if (s_watchdog.joinable())
        {
            s_watchdog.join();
        }
        // let the broker's timer drain, then wait out the pool's pending adds
        Sleep(250);
        g_socketPool->drain();
    }

    static constexpr DWORD c_watchdogMs = 120'000;
    inline static wil::unique_event s_watchdogDone{wil::EventOptions::ManualReset};
    inline static std::thread s_watchdog;

    TEST_METHOD(OneSuccessfulClientConnection)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 1;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 1;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(1);

        Logger::WriteMessage(L"Starting IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Closing sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ManySuccessfulClientConnection)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 100;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 100;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(100);

        Logger::WriteMessage(L"Starting IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::InitiatingIo);

        g_socketPool->print_objects();

        Logger::WriteMessage(L"Closing sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(OneSuccessfulServerConnectionWithExit)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = 1;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->AcceptLimit = 1;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(1);

        Logger::WriteMessage(L"Starting IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Closing sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ManySuccessfulServerConnectionWithExit)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = 100;
        ctsConfig::g_configSettings->Iterations = 100;
        ctsConfig::g_configSettings->AcceptLimit = 100;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(100);

        Logger::WriteMessage(L"Starting IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Closing sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(OneSuccessfulServerConnectionWithoutExit)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = MAXULONGLONG;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->AcceptLimit = 1;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(1);

        Logger::WriteMessage(L"Starting IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Closing sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Closed);

        Assert::IsFalse(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(2);
    }

    TEST_METHOD(ManySuccessfulServerConnectionWithoutExit)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = MAXULONGLONG;
        ctsConfig::g_configSettings->Iterations = 100;
        ctsConfig::g_configSettings->AcceptLimit = 100;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;

        auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(100);
        g_socketPool->print_objects();

        Logger::WriteMessage(L"Starting IO on 100 sockets - letting 100 more be created\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::InitiatingIo);

        // more are being accepted while we complete these - wait for that to be done
        g_socketPool->wait_for_start(100);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::InitiatingIo);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::Creating);

        g_socketPool->print_objects();

        Logger::WriteMessage(L"Closing 100 sockets - letting 100 move to initatingIo\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::Closed);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Sleeping to let the callbacks cleanup closed sockets\n");
        Sleep(500);

        g_socketPool->print_objects();

        Logger::WriteMessage(L"Removing deleted objects\n");
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::InitiatingIo);

        g_socketPool->print_objects();
        g_socketPool->validate_expected_count(200);

        testBroker.reset();

        // should create the next socket to accept on the next Timer callback
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(OneFailedClientConnection_FailedConnect)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 1;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 1;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(1);

        Logger::WriteMessage(L"Connecting sockets\n");
        g_socketPool->complete_state(WSAECONNREFUSED);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ManyFailedClientConnection_FailedConnect)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 100;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 100;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(100);

        Logger::WriteMessage(L"Connecting sockets\n");
        g_socketPool->complete_state(WSAECONNREFUSED);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(OneFailedServerConnectionWithExit)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = 1;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->AcceptLimit = 1;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(1);

        Logger::WriteMessage(L"Connecting sockets\n");
        g_socketPool->complete_state(WSAECONNREFUSED);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ManyFailedServerConnectionWithExit)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = 100;
        ctsConfig::g_configSettings->Iterations = 100;
        ctsConfig::g_configSettings->AcceptLimit = 100;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(100);

        Logger::WriteMessage(L"Connecting sockets\n");
        g_socketPool->complete_state(WSAECONNREFUSED);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(OneFailedClientConnection_FailedIO)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 1;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 1;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(1);

        Logger::WriteMessage(L"Starting IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Failing IO on sockets\n");
        g_socketPool->complete_state(WSAENOBUFS);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ManyFailedClientConnection_FailedIO)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 100;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 100;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(100);

        Logger::WriteMessage(L"Starting IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Failing IO on sockets\n");
        g_socketPool->complete_state(WSAENOBUFS);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(OneFailedServerConnectionWithExit_FailedIO)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = 1;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->AcceptLimit = 1;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(1);

        Logger::WriteMessage(L"Initiating IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Failing IO on sockets\n");
        g_socketPool->complete_state(WSAENOBUFS);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ManyFailedServerConnectionWithExit_FailedIO)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = 100;
        ctsConfig::g_configSettings->Iterations = 100;
        ctsConfig::g_configSettings->AcceptLimit = 100;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;


        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(100);

        Logger::WriteMessage(L"Initiating IO on sockets\n");
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"Failing IO on sockets\n");
        g_socketPool->complete_state(WSAENOBUFS);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(MoreSuccessfulClientConnectionsThanConnectionThrottleLimit)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 15;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 5;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();

        Logger::WriteMessage(L"1. Expecting 5 creating, 10 waiting\n");
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(5);

        Logger::WriteMessage(L"2. Expecting 5 creating, 5 initiating IO, 5 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"3. Expecting 5 creating, 5 initiating IO, 5 completed\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"4. Expecting 5 initiating IO, 10 completed\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"6. Expecting 15 completed\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(15, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(MoreFailedClientConnectionsThanConnectionThrottleLimit_FailedConnect)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 15;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 5;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();

        Logger::WriteMessage(L"1. Expecting 5 creating, 10 waiting\n");
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(5);

        Logger::WriteMessage(L"2. Expecting 5 creating, 5 waiting, 5 closed\n");
        g_socketPool->complete_state(WSAECONNREFUSED); // fail connect

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);

        Logger::WriteMessage(L"3. Expecting 5 creating, 10 closed\n");
        g_socketPool->complete_state(WSAECONNREFUSED); // fail connect

        g_socketPool->validate_expected_count(10, ctsSocketState::InternalState::Closed);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);

        Logger::WriteMessage(L"4. Expecting 15 closed\n");
        g_socketPool->complete_state(WSAECONNREFUSED); // fail connect

        g_socketPool->validate_expected_count(15, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(MoreFailedClientConnectionsThanConnectionThrottleLimit_FailedIO)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 15;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 5;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();

        Logger::WriteMessage(L"1. Expecting 5 creating, 10 waiting\n");
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(5);

        Logger::WriteMessage(L"2. Expecting 5 creating, 5 initiating IO, 5 waiting\n");
        g_socketPool->complete_state(NO_ERROR); // successful connect

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"3. Expecting 5 creating, 10 closed\n");
        g_socketPool->complete_state(WSAECONNREFUSED); // fail connect

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);

        Logger::WriteMessage(L"4. Expecting 15 closed\n");
        g_socketPool->complete_state(WSAECONNREFUSED); // fail connect

        g_socketPool->validate_expected_count(15, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(MoreSuccessfulServerConnectionsThanAcceptLimit)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = 15;
        ctsConfig::g_configSettings->Iterations = 15;
        ctsConfig::g_configSettings->AcceptLimit = 5;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;

        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();

        Logger::WriteMessage(L"1. Expecting 5 creating, 10 waiting\n");
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(5);

        Logger::WriteMessage(L"2. Expecting 5 creating, 5 initiating IO, 5 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"3. Expecting 5 creating, 5 initiating IO, 5 completed\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"4. Expecting 5 initiating IO, 10 completed\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"6. Expecting 15 completed\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(15, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ServerExitLimitShouldOverrideIterations)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // not a client (connecting), a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = [](std::weak_ptr<ctsSocket>) noexcept {
        };
        ctsConfig::g_configSettings->ServerExitLimit = 1;
        ctsConfig::g_configSettings->Iterations = 15;
        ctsConfig::g_configSettings->AcceptLimit = 5;
        // these are not applicable to server
        ctsConfig::g_configSettings->ConnectionLimit = 0;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 0;

        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();

        Logger::WriteMessage(L"1. Expecting 1 creating\n");
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(1);

        Logger::WriteMessage(L"2. Expecting 1 initiating IO\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"3. Expecting 1 completed\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }


    TEST_METHOD(ManySuccessfulClientConnectionsMixingIterationsAndConnections)
    {
        g_socketPool->reset();

        // Initialize config for this test
        // a client (connecting), not a server (accepting)
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 10;
        ctsConfig::g_configSettings->ConnectionLimit = 10;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 5;
        // these are not applicable to client
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();

        Logger::WriteMessage(L"1. Expecting 5 creating, 95 waiting\n");
        // wait for all to be started as this is async
        g_socketPool->wait_for_start(5);
        g_socketPool->validate_expected_count(0, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"2. Expecting 5 creating, 5 initiating IO, 90 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"3. Expecting 5 creating, 5 initiating IO, 85 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"4. Expecting 5 creating, 5 initiating IO, 80 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"5. Failing all sockets: 5 creating, 75 waiting\n");
        g_socketPool->complete_state(WSAENOBUFS);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(0, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"6. Expecting 5 creating, 5 initiating IO, 70 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"7. Expecting 5 creating, 5 initiating IO, 65 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"8. Failing all sockets: 5 creating, 60 waiting\n");
        g_socketPool->complete_state(WSAENOBUFS);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(0, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"9. Expecting 10 creating, 10 initiating IO, 55 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"10. Expecting 10 creating, 10 initiating IO, 50 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"11. Expecting 10 creating, 10 initiating IO, 45 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"12. Failing all sockets: 5 creating, 40 waiting\n");
        g_socketPool->complete_state(WSAENOBUFS);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(0, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"13. Expecting 10 creating, 10 initiating IO, 35 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"14. Expecting 10 creating, 10 initiating IO, 30 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"15. Expecting 10 creating, 10 initiating IO, 25 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"16. Expecting 10 creating, 10 initiating IO, 20 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"17. Failing all sockets: 5 creating, 15 waiting\n");
        g_socketPool->complete_state(WSAENOBUFS);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(0, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"18. Expecting 10 creating, 10 initiating IO, 10 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"19. Expecting 10 creating, 10 initiating IO, 5 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"20. Expecting 5 creating, 5 initiating IO, 0 waiting\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::Creating);
        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"21. Expecting 5 initiating IO\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(5, ctsSocketState::InternalState::InitiatingIo);

        Logger::WriteMessage(L"22. Expecting all done\n");
        g_socketPool->complete_state(NO_ERROR);

        g_socketPool->validate_expected_count(100, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(250));
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ShutdownDrainsActiveSocketsIsIdempotentAndSuppressesSubsequentCalls)
    {
        g_socketPool->reset();

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 2;
        ctsConfig::g_configSettings->ConnectionLimit = 4;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 2;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        auto testBroker = std::make_shared<ctsSocketBroker>();
        testBroker->Start();
        g_socketPool->wait_for_start(2);

        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(2, ctsSocketState::InternalState::InitiatingIo);
        g_socketPool->wait_for_start(2);

        Assert::AreEqual(0u, g_socketPool->shutdown_count());

        testBroker->Shutdown();

        Assert::AreEqual(4u, g_socketPool->shutdown_count(), L"Shutdown must shut down every active ctsSocketState in the pool");
        Assert::IsTrue(testBroker->Wait(0), L"Shutdown must signal the broker done event");
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);

        // Post-Shutdown calls must be safe no-ops and must not spawn new sockets or submit to the canceled queue.
        testBroker->Start();
        testBroker->InitiatingIo();
        testBroker->Closing(true);
        testBroker->Closing(false);
        g_socketPool->wait_for_pending_adds();
        Assert::AreEqual(size_t{0}, g_socketPool->snapshot_objects().size(), L"Start after Shutdown must not spawn sockets");
        Assert::AreEqual(4u, g_socketPool->shutdown_count());

        // Second explicit Shutdown and destructor must both be idempotent no-ops.
        testBroker->Shutdown();
        Assert::AreEqual(4u, g_socketPool->shutdown_count(), L"repeated Shutdown must not shut down sockets again");

        testBroker.reset();
        Assert::AreEqual(4u, g_socketPool->shutdown_count(), L"destructor after Shutdown must not shut down sockets again");
    }

    TEST_METHOD(ConcurrentShutdownBlocksUntilFirstDrainCompletes)
    {
        g_socketPool->reset();

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 1;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 1;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker = std::make_shared<ctsSocketBroker>();
        testBroker->Start();
        g_socketPool->wait_for_start(1);

        auto gate = std::make_shared<SocketStatePool::ShutdownGate>();
        auto firstDone = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
        auto secondDone = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
        g_socketPool->set_shutdown_gate(gate);

        std::thread firstThread;
        std::thread secondThread;
        const auto cleanup = wil::scope_exit([&]() noexcept {
            gate->m_release.SetEvent();
            g_socketPool->set_shutdown_gate(nullptr);
            if (secondThread.joinable())
            {
                secondThread.join();
            }
            if (firstThread.joinable())
            {
                firstThread.join();
            }
        });

        firstThread = std::thread([broker = testBroker, firstDone]() noexcept {
            broker->Shutdown();
            firstDone->SetEvent();
        });

        Assert::IsTrue(gate->m_entered.wait(5000), L"first Shutdown did not reach ctsSocketState::Shutdown");

        secondThread = std::thread([broker = testBroker, secondDone]() noexcept {
            broker->Shutdown();
            secondDone->SetEvent();
        });

        Assert::IsFalse(secondDone->wait(150), L"concurrent Shutdown returned before the first thread finished draining");
        Assert::IsFalse(firstDone->wait(0), L"first Shutdown returned while paused inside ctsSocketState::Shutdown");

        gate->m_release.SetEvent();
        Assert::IsTrue(firstDone->wait(5000), L"first Shutdown did not finish after gate release");
        Assert::IsTrue(secondDone->wait(5000), L"second Shutdown did not unblock after first drain completed");

        secondThread.join();
        firstThread.join();
        Assert::AreEqual(1u, g_socketPool->shutdown_count(), L"ctsSocketState::Shutdown must run once across concurrent Shutdown calls");
    }

    TEST_METHOD(RefreshSocketsCallsShutdownOnRemovedClosedSocketEvenWithExternalReference)
    {
        g_socketPool->reset();

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 2;
        ctsConfig::g_configSettings->ConnectionLimit = 1;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 1;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker = std::make_shared<ctsSocketBroker>();
        testBroker->Start();
        g_socketPool->wait_for_start(1);

        std::shared_ptr<ctsSocketState> pinnedSocket;
        {
            const auto snapshot = g_socketPool->snapshot_objects();
            Assert::AreEqual(size_t{1}, snapshot.size());
            pinnedSocket = snapshot.front();
        }

        // Transition the pinned socket through InitiatingIo -> Closed so RefreshSockets removes it.
        pinnedSocket->CompleteState(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);
        pinnedSocket->CompleteState(NO_ERROR);

        // Wait for RefreshSockets to drop the broker's reference in removedObjects.clear();
        // pinnedSocket keeps the object alive so ~ctsSocketState() has not run.
        const auto observedRefs = SocketStatePool::poll_until(1, [&] {
            return static_cast<size_t>(pinnedSocket.use_count());
        });
        Assert::AreEqual(size_t{1}, observedRefs, L"broker must drop its reference to the removed Closed socket");
        Assert::IsTrue(
            g_socketPool->was_shutdown(pinnedSocket.get()),
            L"RefreshSockets must call Shutdown() on removed Closed sockets even when an external shared_ptr keeps them alive");

        g_socketPool->wait_for_start(1);
        testBroker->Shutdown();
        Assert::AreEqual(2u, g_socketPool->shutdown_count());
    }
};
}
