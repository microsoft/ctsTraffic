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
#include <stdexcept>
#include <thread>
#include <unordered_set>
#include <utility>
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

#include "..\ctsStressSupport.h"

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

void PrintErrorInfo(PCWSTR text, ...) noexcept
{
    va_list args;
    va_start(args, text);
    std::wstring outputString;
    wil::details::str_vprintf_nothrow<std::wstring>(outputString, text, args);
    va_end(args);
    Logger::WriteMessage(wil::str_printf<std::wstring>(L"PrintErrorInfo: %ws\n", outputString.c_str()).c_str());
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

        std::erase_if(m_stateObjects, [](const std::weak_ptr<ctsSocketState>& weakPtr) noexcept {
            return weakPtr.expired();
        });
        std::erase_if(m_trackedObjects, [](const TrackedObject& entry) noexcept {
            return entry.m_state.expired();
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
        {
            const auto holdLock = m_lock.lock();
            m_stateObjects.clear();
            m_trackedObjects.clear();
            m_shutdownPointers.clear();
            m_shutdownGate.reset();
            m_shutdownCount.store(0, std::memory_order_release);
        }
        m_work.ResetSequence();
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

    [[nodiscard]] size_t shutdown_count_for(const ctsSocketState* state) noexcept
    {
        const auto holdLock = m_lock.lock();
        return static_cast<size_t>(std::ranges::count(m_shutdownPointers, state));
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

    [[nodiscard]] std::vector<std::pair<uint64_t, std::shared_ptr<ctsSocketState>>> snapshot_objects_with_id()
    {
        const auto holdLock = m_lock.lock();
        std::erase_if(m_trackedObjects, [](const TrackedObject& entry) noexcept {
            return entry.m_state.expired();
        });
        std::vector<std::pair<uint64_t, std::shared_ptr<ctsSocketState>>> snapshot;
        snapshot.reserve(m_trackedObjects.size());
        for (const auto& entry : m_trackedObjects)
        {
            if (auto sharedState = entry.m_state.lock())
            {
                snapshot.emplace_back(entry.m_id, std::move(sharedState));
            }
        }
        std::ranges::sort(snapshot, [](const auto& lhs, const auto& rhs) noexcept {
            return lhs.first < rhs.first;
        });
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
    struct TrackedObject
    {
        uint64_t m_id = 0;
        std::weak_ptr<ctsSocketState> m_state;
    };

    wil::critical_section m_lock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
    std::vector<std::weak_ptr<ctsSocketState>> m_stateObjects;
    std::vector<TrackedObject> m_trackedObjects;
    std::vector<const ctsSocketState*> m_shutdownPointers;
    std::shared_ptr<ShutdownGate> m_shutdownGate;
    std::atomic<uint32_t> m_shutdownCount{0};

    struct AsyncAddObject
    {
        struct QueuedObject
        {
            uint64_t m_id = 0;
            std::shared_ptr<ctsSocketState> m_state;
        };

        SocketStatePool& m_parent;
        wil::critical_section m_workLock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
        std::vector<QueuedObject> m_stateObjectsToAdd;
        uint64_t m_nextId = 0;
        wil::shared_threadpool_work m_tpWork;

        explicit AsyncAddObject(SocketStatePool& parent) :
            m_parent(parent)
        {
            m_tpWork.reset(CreateThreadpoolWork(WorkCallback, this, nullptr));
        }

        void ResetSequence() noexcept
        {
            const auto lock = m_workLock.lock();
            m_nextId = 0;
        }

        void QueueAdd(const std::shared_ptr<ctsSocketState>& newObject)
        {
            const auto lock = m_workLock.lock();
            const uint64_t id = m_nextId++;
            m_stateObjectsToAdd.push_back({.m_id = id, .m_state = newObject});
            SubmitThreadpoolWork(m_tpWork.get());
        }

        static VOID CALLBACK WorkCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept
        {
            auto* pThis = static_cast<AsyncAddObject*>(context);

            QueuedObject itemToAdd;
            {
                const auto holdLock = pThis->m_workLock.lock();
                if (!pThis->m_stateObjectsToAdd.empty())
                {
                    itemToAdd = std::move(pThis->m_stateObjectsToAdd.back());
                    pThis->m_stateObjectsToAdd.pop_back();
                }
            }

            if (!itemToAdd.m_state)
            {
                return;
            }

            const auto parentLock = pThis->m_parent.m_lock.lock();
            pThis->m_parent.m_stateObjects.push_back(itemToAdd.m_state);
            pThis->m_parent.m_trackedObjects.push_back({.m_id = itemToAdd.m_id, .m_state = itemToAdd.m_state});
        }
    } m_work{*this};
};

SocketStatePool* g_socketPool;
// when set, the fake ctsSocketState constructor throws (simulates broker socket-creation failure)
std::atomic<bool> g_failSocketStateCreation{false};


///
/// Faking the ctsSocketState that the broker instantiates based off of quota
/// - don't need to actually do any work - just need to control indications back to the broker
/// - but we do need to track all instances created so we can control each socketstate
///
ctsSocketState::ctsSocketState(std::weak_ptr<ctsSocketBroker> broker) :
    m_broker(std::move(broker))
{
    if (g_failSocketStateCreation)
    {
        throw std::runtime_error("ctsSocketBrokerUnitTest: injected ctsSocketState creation failure");
    }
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
        if (m_state == InternalState::Closed)
        {
            // match real ctsSocketState::CompleteState: ignore completions once Closed
            return;
        }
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

    if (const auto parent = m_broker.lock())
    {
        if (callInitiatingIo)
        {
            parent->InitiatingIo();
        }
        else
        {
            parent->Closing(wasActive, this);
        }
    }
}

ctsSocketState::InternalState ctsSocketState::GetCurrentState() const noexcept
{
    const auto lock = m_stateGuard.lock();
    return m_state;
}

// ReSharper disable once CppMemberFunctionMayBeConst - this stub defines the product's non-const ctsSocketState::Shutdown()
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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

    TEST_METHOD(SocketCreationFailureWithNoLiveSocketsEndsRunInsteadOfHanging)
    {
        g_socketPool->reset();

        // a client needing 2 connections, 1 at a time: the 2nd can only be created by a refresh
        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 2;
        ctsConfig::g_configSettings->ConnectionLimit = 1;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 1;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto clearFailure = wil::scope_exit([]() noexcept { g_failSocketStateCreation = false; });
        const auto testBroker(std::make_shared<ctsSocketBroker>());
        testBroker->Start();
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
        g_socketPool->wait_for_start(1);

        // every later creation fails, then close the only live socket: no live socket remains to retry
        g_failSocketStateCreation = true;
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::InitiatingIo);
        g_socketPool->complete_state(NO_ERROR);
        g_socketPool->validate_expected_count(1, ctsSocketState::InternalState::Closed);

        Assert::IsTrue(testBroker->Wait(5000), L"the broker must end the run when it cannot create sockets and none are live");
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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

        testBroker->Shutdown();
        testBroker.reset();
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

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
        testBroker->Closing(true, nullptr);
        testBroker->Closing(false, nullptr);
        g_socketPool->wait_for_pending_adds();
        Assert::AreEqual(size_t{0}, g_socketPool->snapshot_objects().size(), L"Start after Shutdown must not spawn sockets");
        Assert::AreEqual(4u, g_socketPool->shutdown_count());

        // Second explicit Shutdown and destructor must both be idempotent no-ops.
        testBroker->Shutdown();
        Assert::AreEqual(4u, g_socketPool->shutdown_count(), L"repeated Shutdown must not shut down sockets again");

        testBroker.reset();
        Assert::AreEqual(4u, g_socketPool->shutdown_count(), L"destructor after Shutdown must not shut down sockets again");
    }

    CTS_STRESS_TEST_METHOD(ConcurrentShutdownBlocksUntilFirstDrainCompletes)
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
        // owner contract: Shutdown() before the last reference is released (also on Assert failure)
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });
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

    TEST_METHOD(OutOfOrderClosingReapsOnlyClosedSocketsAndPreservesLiveSwapIndices)
    {
        g_socketPool->reset();

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 6;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 6;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker = std::make_shared<ctsSocketBroker>();
        testBroker->Start();
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

        g_socketPool->wait_for_start(6);
        g_socketPool->wait_for_pending_adds();

        // Snapshot in exact creation order so sockets[0..5] correspond to broker m_socketPool[0..5].
        auto orderedEntries = g_socketPool->snapshot_objects_with_id();
        Assert::AreEqual(size_t{6}, orderedEntries.size());
        std::vector<std::shared_ptr<ctsSocketState>> sockets;
        sockets.reserve(6);
        for (auto& entry : orderedEntries)
        {
            sockets.push_back(std::move(entry.second));
        }
        orderedEntries.clear();

        // Transition s0, s2, s4 to InitiatingIo to mix active and pending closures.
        sockets[0]->CompleteState(NO_ERROR);
        sockets[2]->CompleteState(NO_ERROR);
        sockets[4]->CompleteState(NO_ERROR);
        g_socketPool->validate_expected_count(3, ctsSocketState::InternalState::InitiatingIo);

        // Close first (idx=0 -> swaps s5 into idx=0), middle (idx=2 -> swaps s4 into idx=2),
        // and current lastLive (idx=3 -> s3, no-swap branch).
        sockets[0]->CompleteState(NO_ERROR);
        sockets[2]->CompleteState(NO_ERROR);
        sockets[3]->CompleteState(WSAECONNRESET);

        // Wait until RefreshSockets has reaped all 3 closed sockets and released its shared_ptr refs.
        const auto reapedClosed = SocketStatePool::poll_until(3, [&sockets]() noexcept -> size_t {
            size_t count = 0;
            for (const size_t idx : {size_t{0}, size_t{2}, size_t{3}})
            {
                if (sockets[idx].use_count() == 1 && g_socketPool->shutdown_count_for(sockets[idx].get()) == 1)
                {
                    ++count;
                }
            }
            return count;
        });
        Assert::AreEqual(size_t{3}, reapedClosed, L"All three closed sockets must be reaped and shut down");
        Assert::AreEqual(3u, g_socketPool->shutdown_count(), L"Only closed sockets may have Shutdown() called");

        // Live sockets (s5 relocated to idx=0, s1 at idx=1, s4 relocated to idx=2) must remain owned and un-shutdown.
        for (const size_t liveIdx : {size_t{1}, size_t{4}, size_t{5}})
        {
            Assert::IsTrue(sockets[liveIdx].use_count() >= 2, L"Broker must keep owning live sockets");
            Assert::AreEqual(size_t{0}, g_socketPool->shutdown_count_for(sockets[liveIdx].get()),
                L"Live sockets must not receive Shutdown() while still live");
        }
        Assert::IsFalse(testBroker->Wait(50), L"Broker must not signal completion while live sockets remain");

        // Now close relocated live sockets:
        // - s5 (relocated into idx=0; swaps s4 from idx=2 into idx=0)
        // - s4 (double-relocated: idx=4 -> idx=2 -> idx=0; swaps s1 from idx=1 into idx=0)
        // - s1 (final live socket at idx=0 == lastLiveIndex)
        sockets[5]->CompleteState(WSAECONNRESET);
        sockets[4]->CompleteState(NO_ERROR);
        sockets[1]->CompleteState(WSAECONNRESET);

        Assert::IsTrue(testBroker->Wait(5000), L"Broker must complete cleanly after all relocated live sockets close");
        Assert::AreEqual(6u, g_socketPool->shutdown_count(), L"Every socket must receive Shutdown() exactly once");
        for (const auto& socket : sockets)
        {
            Assert::AreEqual(size_t{1}, g_socketPool->shutdown_count_for(socket.get()));
            Assert::AreEqual(1L, socket.use_count(), L"Broker must drop all references to reaped sockets");
        }

        sockets.clear();
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(RetainedClosedSocketIgnoresDuplicateErrorCompletion)
    {
        g_socketPool->reset();

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 3;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 3;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker = std::make_shared<ctsSocketBroker>();
        testBroker->Start();
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

        g_socketPool->wait_for_start(3);
        g_socketPool->wait_for_pending_adds();

        auto orderedEntries = g_socketPool->snapshot_objects_with_id();
        Assert::AreEqual(size_t{3}, orderedEntries.size());
        std::vector<std::shared_ptr<ctsSocketState>> sockets;
        sockets.reserve(3);
        for (auto& entry : orderedEntries)
        {
            sockets.push_back(std::move(entry.second));
        }
        orderedEntries.clear();

        // Close sockets[0] and wait until RefreshSockets reaps it while we retain a shared_ptr.
        sockets[0]->CompleteState(NO_ERROR);
        sockets[0]->CompleteState(NO_ERROR);
        const auto observedRefs = SocketStatePool::poll_until(1, [&sockets]() noexcept -> size_t {
            return static_cast<size_t>(sockets[0].use_count());
        });
        Assert::AreEqual(size_t{1}, observedRefs, L"Closed socket must be reaped by broker");
        Assert::AreEqual(size_t{1}, g_socketPool->shutdown_count_for(sockets[0].get()));
        Assert::AreEqual(1u, g_socketPool->shutdown_count());

        // Duplicate error completion on the retained closed+reaped socket must be ignored (no double-Closing / fail-fast).
        sockets[0]->CompleteState(WSAECONNRESET);
        Assert::IsTrue(sockets[0]->GetCurrentState() == ctsSocketState::InternalState::Closed);
        Assert::AreEqual(1u, g_socketPool->shutdown_count(), L"Duplicate error completion must not re-close or re-shutdown");
        Assert::IsFalse(testBroker->Wait(50), L"Broker must still be active with two live sockets remaining");

        // Remaining live sockets continue and complete cleanly.
        sockets[1]->CompleteState(NO_ERROR);
        sockets[2]->CompleteState(NO_ERROR);
        g_socketPool->validate_expected_count(2, ctsSocketState::InternalState::InitiatingIo);

        sockets[1]->CompleteState(NO_ERROR);
        sockets[2]->CompleteState(NO_ERROR);

        Assert::IsTrue(testBroker->Wait(5000), L"Live sockets must complete cleanly after duplicate completion on closed socket");
        Assert::AreEqual(3u, g_socketPool->shutdown_count());
        for (const auto& socket : sockets)
        {
            Assert::AreEqual(size_t{1}, g_socketPool->shutdown_count_for(socket.get()));
            Assert::AreEqual(1L, socket.use_count());
        }

        sockets.clear();
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(ShutdownDrainsBothLiveAndClosedPendingReapSockets)
    {
        g_socketPool->reset();

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 1;
        ctsConfig::g_configSettings->ConnectionLimit = 6;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 6;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker = std::make_shared<ctsSocketBroker>();
        testBroker->Start();

        auto gate = std::make_shared<SocketStatePool::ShutdownGate>();
        auto shutdownDone = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
        std::thread shutdownThread;
        const auto cleanup = wil::scope_exit([testBroker, gate, &shutdownThread]() noexcept {
            g_socketPool->set_shutdown_gate(nullptr);
            gate->m_release.SetEvent();
            if (shutdownThread.joinable())
            {
                shutdownThread.join();
            }
            testBroker->Shutdown();
        });

        g_socketPool->wait_for_start(6);
        g_socketPool->wait_for_pending_adds();

        auto orderedEntries = g_socketPool->snapshot_objects_with_id();
        Assert::AreEqual(size_t{6}, orderedEntries.size());
        std::vector<std::shared_ptr<ctsSocketState>> sockets;
        sockets.reserve(6);
        for (auto& entry : orderedEntries)
        {
            sockets.push_back(std::move(entry.second));
        }
        orderedEntries.clear();

        // Block RefreshSockets() inside sockets[0]->Shutdown() using ShutdownGate.
        g_socketPool->set_shutdown_gate(gate);
        sockets[0]->CompleteState(WSAECONNRESET);
        Assert::IsTrue(gate->m_entered.wait(5000), L"RefreshSockets did not enter gated Shutdown() for first closed socket");

        // Close sockets[1] (active) and sockets[2] (pending) while RefreshSockets() is blocked so they
        // remain in the closed-pending-reap tail [m_liveSocketCount, m_socketPool.size()), while
        // sockets[3..5] stay live in [0, m_liveSocketCount).
        sockets[1]->CompleteState(NO_ERROR);
        sockets[1]->CompleteState(NO_ERROR);
        sockets[2]->CompleteState(WSAECONNRESET);
        Assert::AreEqual(1u, g_socketPool->shutdown_count(),
            L"Only the first reaped socket should be in Shutdown() while RefreshSockets is blocked");

        // Start broker->Shutdown() while RefreshSockets() is still blocked so m_tpFlatQueue.cancel()
        // discards any queued refresh and Shutdown() itself must drain both live and closed-pending-reap sockets.
        shutdownThread = std::thread([broker = testBroker, shutdownDone]() noexcept {
            broker->Shutdown();
            shutdownDone->SetEvent();
        });

        Assert::IsTrue(testBroker->Wait(5000), L"broker->Shutdown() did not signal m_doneEvent");
        Assert::IsFalse(shutdownDone->wait(100), L"broker->Shutdown() must wait for blocked RefreshSockets() to drain");

        // Clear gate for subsequent Shutdown() calls and release the blocked RefreshSockets() worker.
        g_socketPool->set_shutdown_gate(nullptr);
        gate->m_release.SetEvent();

        Assert::IsTrue(shutdownDone->wait(5000), L"broker->Shutdown() hung after releasing ShutdownGate");
        shutdownThread.join();

        Assert::AreEqual(6u, g_socketPool->shutdown_count(),
            L"Every socket (in-flight reap, closed-pending-reap, and live) must receive Shutdown() once");
        for (const auto& socket : sockets)
        {
            Assert::AreEqual(size_t{1}, g_socketPool->shutdown_count_for(socket.get()),
                L"Each socket must receive Shutdown() exactly once");
            Assert::AreEqual(1L, socket.use_count(),
                L"Broker must release all references to both live and closed-pending-reap sockets");
        }

        sockets.clear();
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(InitiatingIoAtConnectionLimitDoesNotPreventLaterRefreshOnClosing)
    {
        g_socketPool->reset();

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = 2;
        ctsConfig::g_configSettings->ConnectionLimit = 4;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = 4;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        const auto testBroker = std::make_shared<ctsSocketBroker>();
        testBroker->Start();
        const auto shutdownBroker = wil::scope_exit([testBroker]() noexcept { testBroker->Shutdown(); });

        g_socketPool->wait_for_start(4);
        g_socketPool->wait_for_pending_adds();

        auto wave1 = g_socketPool->snapshot_objects();
        Assert::AreEqual(size_t{4}, wave1.size());

        // Move all 4 sockets through InitiatingIo() at ConnectionLimit: ScheduleRefreshLocked() schedules nothing on every call.
        for (const auto& socket : wave1)
        {
            socket->CompleteState(NO_ERROR);
        }
        g_socketPool->validate_expected_count(4, ctsSocketState::InternalState::InitiatingIo);
        g_socketPool->validate_expected_count(0, ctsSocketState::InternalState::Creating);
        Assert::AreEqual(0u, g_socketPool->shutdown_count());

        // Close wave-1 sockets one by one; each close must schedule RefreshSockets to reap and spawn one replacement.
        for (size_t i = 0; i < wave1.size(); ++i)
        {
            wave1[i]->CompleteState(NO_ERROR);
            const auto expectedReaped = static_cast<size_t>(i + 1);
            const auto observedShutdowns = SocketStatePool::poll_until(expectedReaped, []() noexcept -> size_t {
                return g_socketPool->shutdown_count();
            });
            Assert::AreEqual(expectedReaped, observedShutdowns, L"Closing must reap each wave-1 socket");
            Assert::AreEqual(size_t{1}, g_socketPool->shutdown_count_for(wave1[i].get()));
            const auto observedRefs = SocketStatePool::poll_until(1, [&wave1, i]() noexcept -> size_t {
                return static_cast<size_t>(wave1[i].use_count());
            });
            Assert::AreEqual(size_t{1}, observedRefs, L"Broker must release reaped wave-1 socket");
            g_socketPool->wait_for_start(expectedReaped);
        }

        g_socketPool->wait_for_pending_adds();
        wave1.clear();
        g_socketPool->remove_deleted_objects();

        auto wave2 = g_socketPool->snapshot_objects();
        Assert::AreEqual(size_t{4}, wave2.size(), L"All 4 replacement sockets must have been spawned");

        // Move all wave-2 sockets through InitiatingIo() (again ScheduleRefreshLocked() schedules nothing), then close one by one.
        for (const auto& socket : wave2)
        {
            socket->CompleteState(NO_ERROR);
        }
        g_socketPool->validate_expected_count(4, ctsSocketState::InternalState::InitiatingIo);

        for (size_t i = 0; i < wave2.size(); ++i)
        {
            wave2[i]->CompleteState(NO_ERROR);
            if (i + 1 < wave2.size())
            {
                Assert::IsFalse(testBroker->Wait(20), L"Broker must not finish before final socket closes");
            }
        }

        Assert::IsTrue(testBroker->Wait(5000), L"Final closing must wake RefreshSockets and signal Wait()");
        Assert::AreEqual(8u, g_socketPool->shutdown_count(), L"All 8 sockets across both iterations must be shut down");
        for (const auto& socket : wave2)
        {
            Assert::AreEqual(size_t{1}, g_socketPool->shutdown_count_for(socket.get()));
            Assert::AreEqual(1L, socket.use_count());
        }

        wave2.clear();
        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(RapidConcurrentClosingAndInitiatingIoNeverLosesRefreshWakeup)
    {
        g_socketPool->reset();

        constexpr uint32_t c_connectionLimit = 16;
        constexpr uint32_t c_throttleLimit = 4;
        constexpr uint32_t c_iterations = 20;
        constexpr uint32_t c_totalConnections = c_connectionLimit * c_iterations;
        constexpr size_t c_workerCount = 4;

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = c_iterations;
        ctsConfig::g_configSettings->ConnectionLimit = c_connectionLimit;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = c_throttleLimit;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        struct DriverState
        {
            wil::critical_section m_claimLock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
            std::unordered_set<uint64_t> m_claimedIds;
            std::atomic<bool> m_stop{false};
            std::atomic<uint32_t> m_drivenCount{0};
        };

        const auto driverState = std::make_shared<DriverState>();
        const auto testBroker = std::make_shared<ctsSocketBroker>();
        std::vector<std::thread> workers;
        workers.reserve(c_workerCount);

        const auto cleanup = wil::scope_exit([driverState, testBroker, &workers]() noexcept {
            driverState->m_stop.store(true, std::memory_order_release);
            for (auto& worker : workers)
            {
                if (worker.joinable())
                {
                    worker.join();
                }
            }
            testBroker->Shutdown();
        });

        testBroker->Start();

        for (size_t w = 0; w < c_workerCount; ++w)
        {
            workers.emplace_back([driverState]() noexcept {
                while (!driverState->m_stop.load(std::memory_order_acquire))
                {
                    const auto entries = g_socketPool->snapshot_objects_with_id();
                    uint64_t claimedId = 0;
                    std::shared_ptr<ctsSocketState> claimedSocket;
                    {
                        const auto lock = driverState->m_claimLock.lock();
                        for (const auto& [id, socket] : entries)
                        {
                            if (driverState->m_claimedIds.insert(id).second)
                            {
                                claimedId = id;
                                claimedSocket = socket;
                                break;
                            }
                        }
                    }

                    if (!claimedSocket)
                    {
                        SwitchToThread();
                        continue;
                    }

                    // Single-flight per socket across concurrent worker threads hammering InitiatingIo() and Closing().
                    switch (claimedId % 3)
                    {
                        case 0:
                            claimedSocket->CompleteState(NO_ERROR);
                            claimedSocket->CompleteState(NO_ERROR);
                            break;

                        case 1:
                            claimedSocket->CompleteState(NO_ERROR);
                            claimedSocket->CompleteState(WSAENOBUFS);
                            break;

                        default:
                            claimedSocket->CompleteState(WSAECONNREFUSED);
                            break;
                    }
                    driverState->m_drivenCount.fetch_add(1, std::memory_order_acq_rel);
                }
            });
        }

        const bool completed = testBroker->Wait(30'000);
        driverState->m_stop.store(true, std::memory_order_release);
        for (auto& worker : workers)
        {
            worker.join();
        }

        Assert::IsTrue(completed, L"Broker Wait() timed out: lost refresh wakeup under concurrent InitiatingIo/Closing");
        g_socketPool->wait_for_pending_adds();
        Assert::AreEqual(c_totalConnections, driverState->m_drivenCount.load(std::memory_order_acquire),
            L"Every expected socket connection must have been created and driven to completion");
        Assert::AreEqual(c_totalConnections, g_socketPool->shutdown_count(),
            L"Every created socket must receive Shutdown()");

        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }

    TEST_METHOD(HighConcurrencyChurnReapsPromptly)
    {
        g_socketPool->reset();

        constexpr uint32_t c_connectionLimit = 256;
        constexpr uint32_t c_throttleLimit = 64;
        constexpr uint32_t c_iterations = 4;
        constexpr uint32_t c_totalConnections = c_connectionLimit * c_iterations;
        constexpr size_t c_workerCount = 8;

        ctsConfig::g_configSettings->AcceptFunction = nullptr;
        ctsConfig::g_configSettings->Iterations = c_iterations;
        ctsConfig::g_configSettings->ConnectionLimit = c_connectionLimit;
        ctsConfig::g_configSettings->ConnectionThrottleLimit = c_throttleLimit;
        ctsConfig::g_configSettings->ServerExitLimit = 0;
        ctsConfig::g_configSettings->AcceptLimit = 0;

        struct DriverState
        {
            wil::critical_section m_claimLock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
            std::unordered_set<uint64_t> m_claimedIds;
            std::atomic<bool> m_stop{false};
            std::atomic<uint32_t> m_drivenCount{0};
        };

        const auto driverState = std::make_shared<DriverState>();
        const auto testBroker = std::make_shared<ctsSocketBroker>();
        std::vector<std::thread> workers;
        workers.reserve(c_workerCount);

        const auto cleanup = wil::scope_exit([driverState, testBroker, &workers]() noexcept {
            driverState->m_stop.store(true, std::memory_order_release);
            for (auto& worker : workers)
            {
                if (worker.joinable())
                {
                    worker.join();
                }
            }
            testBroker->Shutdown();
        });

        testBroker->Start();

        // Phase 1: Close the initial 64-socket wave and prove closed sockets are reaped promptly mid-run,
        // before the remaining 960 connections complete.
        g_socketPool->wait_for_start(c_throttleLimit);
        g_socketPool->wait_for_pending_adds();
        {
            auto initialWave = g_socketPool->snapshot_objects_with_id();
            Assert::AreEqual(static_cast<size_t>(c_throttleLimit), initialWave.size());
            {
                const auto lock = driverState->m_claimLock.lock();
                for (const auto& [id, socket] : initialWave)
                {
                    (void)socket;
                    driverState->m_claimedIds.insert(id);
                }
            }
            for (size_t i = 0; i < initialWave.size(); ++i)
            {
                if ((i % 2) == 0)
                {
                    initialWave[i].second->CompleteState(NO_ERROR);
                    initialWave[i].second->CompleteState(NO_ERROR);
                }
                else
                {
                    initialWave[i].second->CompleteState(WSAECONNRESET);
                }
                driverState->m_drivenCount.fetch_add(1, std::memory_order_acq_rel);
            }
        }

        const auto initialReaped = SocketStatePool::poll_until(c_throttleLimit, []() noexcept -> size_t {
            return g_socketPool->shutdown_count();
        });
        Assert::AreEqual(static_cast<size_t>(c_throttleLimit), initialReaped,
            L"Initial closed wave must be reaped promptly while broker is still churning");
        Assert::IsFalse(testBroker->Wait(0), L"Broker must still be running after initial wave");

        // Phase 2: Churn the remaining 960 sockets concurrently across 8 worker threads.
        for (size_t w = 0; w < c_workerCount; ++w)
        {
            workers.emplace_back([driverState]() noexcept {
                while (!driverState->m_stop.load(std::memory_order_acquire))
                {
                    const auto entries = g_socketPool->snapshot_objects_with_id();
                    std::vector<std::pair<uint64_t, std::shared_ptr<ctsSocketState>>> batch;
                    batch.reserve(4);
                    {
                        const auto lock = driverState->m_claimLock.lock();
                        for (const auto& [id, socket] : entries)
                        {
                            if (driverState->m_claimedIds.insert(id).second)
                            {
                                batch.emplace_back(id, socket);
                                if (batch.size() == 4)
                                {
                                    break;
                                }
                            }
                        }
                    }

                    if (batch.empty())
                    {
                        SwitchToThread();
                        continue;
                    }

                    for (const auto& [id, socket] : batch)
                    {
                        switch (id % 3)
                        {
                            case 0:
                                socket->CompleteState(NO_ERROR);
                                socket->CompleteState(NO_ERROR);
                                break;

                            case 1:
                                socket->CompleteState(NO_ERROR);
                                socket->CompleteState(WSAENOBUFS);
                                break;

                            default:
                                socket->CompleteState(WSAECONNREFUSED);
                                break;
                        }
                        driverState->m_drivenCount.fetch_add(1, std::memory_order_acq_rel);
                    }
                }
            });
        }

        const bool completed = testBroker->Wait(30'000);
        driverState->m_stop.store(true, std::memory_order_release);
        for (auto& worker : workers)
        {
            worker.join();
        }

        Assert::IsTrue(completed, L"High-concurrency 1024-socket churn timed out");
        g_socketPool->wait_for_pending_adds();
        Assert::AreEqual(c_totalConnections, driverState->m_drivenCount.load(std::memory_order_acquire));
        Assert::AreEqual(c_totalConnections, g_socketPool->shutdown_count(),
            L"All 1024 sockets must be reaped and shut down");

        g_socketPool->remove_deleted_objects();
        g_socketPool->validate_expected_count(0);
    }
};
}
