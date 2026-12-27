/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <memory>
#include <type_traits>
#include <vector>
#include <atomic>

#include <ctString.hpp>

#include <ctsConfig.h>
#include "ctsIOPattern.h"
#include "ctsSocket.h"
#include "ctsSocketState.h"

#include "ctsMediaStreamServer.h"
#include "ctsMediaStreamServerConnectedSocket.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

namespace
{
    // Resolves a name/address literal to socket_address results (replacement for ctSockaddr::ResolveName)
    inline std::vector<wil::network::socket_address> ResolveTestAddresses(PCWSTR name)
    {
        std::vector<wil::network::socket_address> addrs;
        const auto results = wil::network::resolve_name(name);
        for (const auto& addr : wil::network::addr_info_iterator{ results.get() })
        {
            addrs.push_back(addr);
        }
        return addrs;
    }
}

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
template <>
inline std::wstring ToString<wil::network::socket_address>(const wil::network::socket_address& _value)
{
    return _value.format_complete_address();
}
}

uint64_t g_transferSize = 0ULL;
bool g_isListening = false;

///
/// Fakes
///
namespace ctsTraffic
{
int64_t g_tcpBytesPerSecond = 0LL;

namespace ctsConfig
{
    ctsConfigSettings* g_configSettings;

    void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t) noexcept
    {
    }

    void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsTcpStatistics&) noexcept
    {
    }

    void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsUdpStatistics&) noexcept
    {
    }

    void PrintDebug(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
    {
    }

    void PrintException(const std::exception&) noexcept
    {
    }

    void PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
    {
    }

    bool IsListening() noexcept
    {
        return g_isListening;
    }

    uint64_t GetTransferSize() noexcept
    {
        return g_transferSize;
    }

    uint32_t GetMaxBufferSize() noexcept
    {
        return static_cast<uint32_t>(g_transferSize);
    }

    float GetStatusTimeStamp() noexcept
    {
        return 0.0f;
    }

    bool ShutdownCalled() noexcept
    {
        return false;
    }

    uint32_t ConsoleVerbosity() noexcept
    {
        return 0;
    }

    int64_t GetTcpBytesPerSecond() noexcept
    {
        return g_tcpBytesPerSecond;
    }
}

HANDLE g_RemovedSocketEvent = nullptr;
std::atomic<uint32_t> g_IOCount = 0;
std::atomic<uint32_t> g_IOPended = 0;
uint32_t g_IOStatusCode = ERROR_SUCCESS;
uint32_t g_IOTimeOffset = 0;
ctsTaskAction g_TaskAction = ctsTaskAction::None;
ctsIoStatus g_IOStatus = ctsIoStatus::ContinueIo;

ctsIoPattern::ctsIoPattern(uint32_t) :
    // (bytes/sec) * (1 sec/1000 ms) * (x ms/Quantum) == (bytes/quantum)
    m_bytesSendingPerQuantum(ctsConfig::GetTcpBytesPerSecond() * ctsConfig::g_configSettings->TcpBytesPerSecondPeriod / 1000LL),
    m_quantumStartTimeMs(ctl::ctTimer::snap_qpc_as_msec())
{
    Logger::WriteMessage(L"ctsIOPattern::ctsIOPattern\n");
}

ctsTask ctsIoPattern::InitiateIo() noexcept
{
    Logger::WriteMessage(L"ctsIOPattern::initiate_io\n");

    const uint32_t pended_io = g_IOPended.load();
    const uint32_t remaining_io = g_IOCount.load();

    ctsTask return_task;
    if (pended_io == 0 && remaining_io > 0)
    {
        return_task.m_ioAction = ctsTaskAction::Send;
        return_task.m_timeOffsetMilliseconds = g_IOTimeOffset;
        ++g_IOPended;
    }
    else
    {
        return_task.m_ioAction = ctsTaskAction::None;
        return_task.m_timeOffsetMilliseconds = 0;
    }
    return return_task;
}

ctsIoStatus ctsIoPattern::CompleteIo(const ctsTask&, uint32_t, uint32_t _status_code) noexcept
{
    Assert::AreEqual(g_IOStatusCode, _status_code);
    Logger::WriteMessage(L"ctsIOPattern::complete_io\n");
    --g_IOPended;
    --g_IOCount;

    return g_IOStatus;
}

[[nodiscard]] wil::cs_leave_scope_exit ctsIoPattern::AcquireIoPatternLock() const noexcept
{
    return {};
}

// test IO pattern for fakes for this test
class ctsMediaStreamServerUnitTestIOPattern : public ctsIoPattern
{
public:
    // default the base class 1 recv buffer
    ctsMediaStreamServerUnitTestIOPattern() :
        ctsIoPattern(1)
    {
        Logger::WriteMessage(L"ctsMediaStreamServerUnitTestIOPattern::ctsMediaStreamServerUnitTestIOPattern\n");
    }

    // none of these are called - required to be defined
    void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override
    {
        Logger::WriteMessage(L"ctsMediaStreamServerUnitTestIOPattern::print_stats\n");
        Assert::IsFalse(true);
    }

    ctsTask GetNextTaskFromPattern() override
    {
        Logger::WriteMessage(L"ctsMediaStreamServerUnitTestIOPattern::next_task\n");
        Assert::IsFalse(true);
        return ctsTask();
    }

    ctsIoPatternError CompleteTaskBackToPattern(const ctsTask&, uint32_t) noexcept override
    {
        Logger::WriteMessage(L"ctsMediaStreamServerUnitTestIOPattern::completed_task\n");
        Assert::IsFalse(true);
        return ctsIoPatternError::NoError;
    }

    void StartStatistics() noexcept override
    {
        Logger::WriteMessage(L"ctsMediaStreamServerUnitTestIOPattern::start_stats\n");
        Assert::IsFalse(true);
    }

    void EndStatistics() noexcept override
    {
        Logger::WriteMessage(L"ctsMediaStreamServerUnitTestIOPattern::end_stats\n");
        Assert::IsFalse(true);
    }

    char* GetConnectionIdentifier() noexcept override
    {
        Logger::WriteMessage(L"ctsMediaStreamServerUnitTestIOPattern::connection_id\n");
        Assert::IsFalse(true);
        return nullptr;
    }

    void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override
    {
        Logger::WriteMessage(L"ctsMediaStreamServerUnitTestIOPattern::PrintTcpInfo\n");
    }

};

// ctsSocketState fakes
ctsSocketState::ctsSocketState(std::weak_ptr<ctsSocketBroker>)
{
}

ctsSocketState::~ctsSocketState() noexcept
{
}

// ctsSocket fakes
ctsSocket::ctsSocket(std::weak_ptr<ctsSocketState>) noexcept
{
    m_pattern = std::make_shared<ctsMediaStreamServerUnitTestIOPattern>();
}

ctsSocket::~ctsSocket() noexcept
{
}

void ctsSocket::SetSocket(SOCKET _s, bool) noexcept
{
    m_socket.reset(_s);
}

void ctsSocket::CompleteState(DWORD) const noexcept
{
    SetEvent(g_RemovedSocketEvent);
}

ctsSocket::SocketReference ctsSocket::AcquireSocketLock() const noexcept
{
    return SocketReference({}, m_socket.get(), m_pattern);
}

// one callout fake to ctsMediaStreamServerImpl
void ctsMediaStreamServerImpl::RemoveSocket(const wil::network::socket_address&)
{
}
}

///
/// End of Fakes
///

using namespace ctsTraffic;

namespace ctsUnitTest
{
TEST_CLASS(ctsMediaStreamServerConnectedSocketUnitTest)
{
public:
    TEST_CLASS_INITIALIZE(Setup)
    {
        WSADATA wsadata;
        const auto startup = WSAStartup(WINSOCK_VERSION, &wsadata);
        Assert::AreEqual(0, startup);

        g_RemovedSocketEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        Assert::IsNotNull(g_RemovedSocketEvent);

        ctsConfig::g_configSettings = new ctsConfig::ctsConfigSettings;
        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::TCP;
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::GracefulShutdown;
    }

    TEST_CLASS_CLEANUP(Cleanup)
    {
        CloseHandle(g_RemovedSocketEvent);
        WSACleanup();
        delete ctsConfig::g_configSettings;
    }

    struct IoObservation
    {
        std::atomic<uint32_t> m_callbackInvoked{0};
        std::atomic<bool> m_remoteAddressMismatch{false};
        std::atomic<bool> m_socketMismatch{false};
    };

    TEST_METHOD(SingleIO)
    {
        g_IOCount = 1;
        g_IOStatus = ctsIoStatus::ContinueIo;
        g_IOStatusCode = ERROR_SUCCESS;
        g_TaskAction = ctsTaskAction::None;
        g_IOTimeOffset = 0;
        ResetEvent(g_RemovedSocketEvent);

        const std::vector test_addr(ResolveTestAddresses(L"1.1.1.1"));
        Assert::AreEqual(static_cast<size_t>(1), test_addr.size());

        auto socket_state(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        const auto test_socket(std::make_shared<ctsSocket>(socket_state));
        test_socket->SetSocket(INVALID_SOCKET);

        const auto obs = std::make_shared<IoObservation>();
        const auto expected_addr = test_addr[0];
        ctsMediaStreamServerConnectedSocket test_connected_socket(
            std::weak_ptr(test_socket),
            INVALID_SOCKET,
            expected_addr,
            [obs, test_socket, expected_addr](ctsMediaStreamServerConnectedSocket* _socket_object) noexcept -> wsIOResult {
                obs->m_callbackInvoked.fetch_add(1, std::memory_order_acq_rel);

                const auto socket_guard(test_socket->AcquireSocketLock());
                const SOCKET cts_socket = socket_guard.GetSocket();
                const SOCKET connected_socket = _socket_object->GetSendingSocket();

                if (!(expected_addr == _socket_object->GetRemoteAddress()))
                {
                    obs->m_remoteAddressMismatch.store(true, std::memory_order_release);
                }
                if (cts_socket != connected_socket)
                {
                    obs->m_socketMismatch.store(true, std::memory_order_release);
                }

                g_IOStatusCode = WSAENOBUFS;
                return wsIOResult(WSAENOBUFS);
            });

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;
        // directly scheduling the first task
        g_IOPended = 1;
        test_connected_socket.ScheduleTask(test_task);
        // not 'done' yet, just stopped sending for the time-being
        Assert::AreEqual(static_cast<DWORD>(WAIT_TIMEOUT), WaitForSingleObject(g_RemovedSocketEvent, 0));
        Assert::IsFalse(obs->m_remoteAddressMismatch.load(std::memory_order_acquire), L"remote address mismatch in IO functor");
        Assert::IsFalse(obs->m_socketMismatch.load(std::memory_order_acquire), L"sending socket mismatch in IO functor");
        constexpr uint32_t ExpectedCallbacks = 1;
        Assert::AreEqual(ExpectedCallbacks, obs->m_callbackInvoked.load(std::memory_order_acquire));
    }

    TEST_METHOD(MultipleIO)
    {
        g_IOCount = 10;
        g_IOStatus = ctsIoStatus::ContinueIo;
        g_IOStatusCode = ERROR_SUCCESS;
        g_TaskAction = ctsTaskAction::None;
        g_IOTimeOffset = 0;
        ResetEvent(g_RemovedSocketEvent);

        const std::vector test_addr(ResolveTestAddresses(L"1.1.1.1"));
        Assert::AreEqual(static_cast<size_t>(1), test_addr.size());

        auto socket_state(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        const auto test_socket(std::make_shared<ctsSocket>(socket_state));
        test_socket->SetSocket(INVALID_SOCKET);

        const auto obs = std::make_shared<IoObservation>();
        const auto expected_addr = test_addr[0];
        ctsMediaStreamServerConnectedSocket test_connected_socket(
            std::weak_ptr(test_socket),
            INVALID_SOCKET,
            expected_addr,
            [obs, test_socket, expected_addr](ctsMediaStreamServerConnectedSocket* _socket_object) noexcept -> wsIOResult {
                obs->m_callbackInvoked.fetch_add(1, std::memory_order_acq_rel);

                const auto socket_guard(test_socket->AcquireSocketLock());
                const SOCKET cts_socket = socket_guard.GetSocket();
                const SOCKET connected_socket = _socket_object->GetSendingSocket();

                if (!(expected_addr == _socket_object->GetRemoteAddress()))
                {
                    obs->m_remoteAddressMismatch.store(true, std::memory_order_release);
                }
                if (cts_socket != connected_socket)
                {
                    obs->m_socketMismatch.store(true, std::memory_order_release);
                }

                g_IOStatusCode = WSAENOBUFS;
                return wsIOResult(WSAENOBUFS);
            });

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;
        // directly scheduling the first task
        g_IOPended = 1;
        test_connected_socket.ScheduleTask(test_task);
        // not 'done' yet, just stopped sending for the time-being
        Assert::AreEqual(static_cast<DWORD>(WAIT_TIMEOUT), WaitForSingleObject(g_RemovedSocketEvent, 0));
        Assert::IsFalse(obs->m_remoteAddressMismatch.load(std::memory_order_acquire), L"remote address mismatch in IO functor");
        Assert::IsFalse(obs->m_socketMismatch.load(std::memory_order_acquire), L"sending socket mismatch in IO functor");
        constexpr uint32_t ExpectedCallbacks = 10;
        Assert::AreEqual(ExpectedCallbacks, obs->m_callbackInvoked.load(std::memory_order_acquire));
    }

    TEST_METHOD(MultipleScheduledIO)
    {
        g_IOCount = 10;
        g_IOStatus = ctsIoStatus::ContinueIo;
        g_IOStatusCode = ERROR_SUCCESS;
        g_TaskAction = ctsTaskAction::None;
        g_IOTimeOffset = 100; // 100ms apart
        ResetEvent(g_RemovedSocketEvent);

        const std::vector test_addr(ResolveTestAddresses(L"1.1.1.1"));
        Assert::AreEqual(static_cast<size_t>(1), test_addr.size());

        auto socket_state(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        const auto test_socket(std::make_shared<ctsSocket>(socket_state));
        test_socket->SetSocket(INVALID_SOCKET);

        const auto obs = std::make_shared<IoObservation>();
        const auto expected_addr = test_addr[0];
        ctsMediaStreamServerConnectedSocket test_connected_socket(
            std::weak_ptr(test_socket),
            INVALID_SOCKET,
            expected_addr,
            [obs, test_socket, expected_addr](ctsMediaStreamServerConnectedSocket* _socket_object) noexcept -> wsIOResult {
                const uint32_t count = obs->m_callbackInvoked.fetch_add(1, std::memory_order_acq_rel) + 1;

                const auto socket_guard(test_socket->AcquireSocketLock());
                const SOCKET cts_socket = socket_guard.GetSocket();
                const SOCKET connected_socket = _socket_object->GetSendingSocket();

                if (!(expected_addr == _socket_object->GetRemoteAddress()))
                {
                    obs->m_remoteAddressMismatch.store(true, std::memory_order_release);
                }
                if (cts_socket != connected_socket)
                {
                    obs->m_socketMismatch.store(true, std::memory_order_release);
                }

                if (count == 10)
                {
                    g_IOStatus = ctsIoStatus::CompletedIo;
                }
                g_IOStatusCode = WSAENOBUFS;
                return wsIOResult(WSAENOBUFS);
            });

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;
        // directly scheduling the first task
        g_IOPended = 1;
        test_connected_socket.ScheduleTask(test_task);
        // should complete within 1 second (a few ms after 900ms)
        Assert::AreEqual(WAIT_OBJECT_0, WaitForSingleObject(g_RemovedSocketEvent, 1250));
        Assert::IsFalse(obs->m_remoteAddressMismatch.load(std::memory_order_acquire), L"remote address mismatch in IO functor");
        Assert::IsFalse(obs->m_socketMismatch.load(std::memory_order_acquire), L"sending socket mismatch in IO functor");
        constexpr uint32_t ExpectedCallbacks = 10;
        Assert::AreEqual(ExpectedCallbacks, obs->m_callbackInvoked.load(std::memory_order_acquire));
    }

    TEST_METHOD(FailSingleIO)
    {
        // should fail the first one
        g_IOCount = 2;
        g_IOStatus = ctsIoStatus::FailedIo;
        g_IOStatusCode = ERROR_SUCCESS;
        g_TaskAction = ctsTaskAction::None;
        ResetEvent(g_RemovedSocketEvent);

        const std::vector test_addr(ResolveTestAddresses(L"1.1.1.1"));
        Assert::AreEqual(static_cast<size_t>(1), test_addr.size());

        auto socket_state(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        const auto test_socket(std::make_shared<ctsSocket>(socket_state));
        test_socket->SetSocket(INVALID_SOCKET);

        const auto obs = std::make_shared<IoObservation>();
        const auto expected_addr = test_addr[0];
        ctsMediaStreamServerConnectedSocket test_connected_socket(
            std::weak_ptr(test_socket),
            INVALID_SOCKET,
            expected_addr,
            [obs, test_socket, expected_addr](ctsMediaStreamServerConnectedSocket* _socket_object) noexcept -> wsIOResult {
                obs->m_callbackInvoked.fetch_add(1, std::memory_order_acq_rel);

                const auto socket_guard(test_socket->AcquireSocketLock());
                const SOCKET cts_socket = socket_guard.GetSocket();
                const SOCKET connected_socket = _socket_object->GetSendingSocket();

                if (!(expected_addr == _socket_object->GetRemoteAddress()))
                {
                    obs->m_remoteAddressMismatch.store(true, std::memory_order_release);
                }
                if (cts_socket != connected_socket)
                {
                    obs->m_socketMismatch.store(true, std::memory_order_release);
                }

                g_IOStatusCode = WSAENOBUFS;
                return wsIOResult(WSAENOBUFS);
            });

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;
        // directly scheduling the first task
        g_IOPended = 1;
        test_connected_socket.ScheduleTask(test_task);
        // 'done' since it failed
        Assert::AreEqual(WAIT_OBJECT_0, WaitForSingleObject(g_RemovedSocketEvent, 0));
        Assert::IsFalse(obs->m_remoteAddressMismatch.load(std::memory_order_acquire), L"remote address mismatch in IO functor");
        Assert::IsFalse(obs->m_socketMismatch.load(std::memory_order_acquire), L"sending socket mismatch in IO functor");
        constexpr uint32_t ExpectedCallbacks = 1;
        Assert::AreEqual(ExpectedCallbacks, obs->m_callbackInvoked.load(std::memory_order_acquire));
    }

    TEST_METHOD(FailAfterMultipleIO)
    {
        // will fail after 5
        g_IOCount = 10;
        g_IOStatus = ctsIoStatus::ContinueIo;
        g_IOStatusCode = ERROR_SUCCESS;
        g_TaskAction = ctsTaskAction::None;
        g_IOTimeOffset = 100; // 100ms apart
        ResetEvent(g_RemovedSocketEvent);

        const std::vector test_addr(ResolveTestAddresses(L"1.1.1.1"));
        Assert::AreEqual(static_cast<size_t>(1), test_addr.size());

        auto socket_state(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        const auto test_socket(std::make_shared<ctsSocket>(socket_state));
        test_socket->SetSocket(INVALID_SOCKET);

        const auto obs = std::make_shared<IoObservation>();
        const auto expected_addr = test_addr[0];
        ctsMediaStreamServerConnectedSocket test_connected_socket(
            std::weak_ptr(test_socket),
            INVALID_SOCKET,
            expected_addr,
            [obs, test_socket, expected_addr](ctsMediaStreamServerConnectedSocket* _socket_object) noexcept -> wsIOResult {
                const uint32_t count = obs->m_callbackInvoked.fetch_add(1, std::memory_order_acq_rel) + 1;

                const auto socket_guard(test_socket->AcquireSocketLock());
                const SOCKET cts_socket = socket_guard.GetSocket();
                const SOCKET connected_socket = _socket_object->GetSendingSocket();

                if (!(expected_addr == _socket_object->GetRemoteAddress()))
                {
                    obs->m_remoteAddressMismatch.store(true, std::memory_order_release);
                }
                if (cts_socket != connected_socket)
                {
                    obs->m_socketMismatch.store(true, std::memory_order_release);
                }

                if (count == 5)
                {
                    g_IOStatus = ctsIoStatus::FailedIo;
                }
                g_IOStatusCode = WSAENOBUFS;
                return wsIOResult(WSAENOBUFS);
            });

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;
        // directly scheduling the first task
        g_IOPended = 1;
        test_connected_socket.ScheduleTask(test_task);
        // should complete within 500ms - failing after 5 IO
        Assert::AreEqual(WAIT_OBJECT_0, WaitForSingleObject(g_RemovedSocketEvent, 500));
        Assert::IsFalse(obs->m_remoteAddressMismatch.load(std::memory_order_acquire), L"remote address mismatch in IO functor");
        Assert::IsFalse(obs->m_socketMismatch.load(std::memory_order_acquire), L"sending socket mismatch in IO functor");
        constexpr uint32_t ExpectedCallbacks = 5;
        Assert::AreEqual(ExpectedCallbacks, obs->m_callbackInvoked.load(std::memory_order_acquire));
    }

    TEST_METHOD(NoexceptIoFunctorContract_RejectsThrowingCallables)
    {
        auto throwingFunctor = [](ctsMediaStreamServerConnectedSocket*) -> wsIOResult { return wsIOResult{}; };
        auto noexceptFunctor = [](ctsMediaStreamServerConnectedSocket*) noexcept -> wsIOResult { return wsIOResult{}; };
        static_assert(!std::is_constructible_v<ctsMediaStreamConnectedSocketIoFunctor, decltype(throwingFunctor)>);
        static_assert(std::is_constructible_v<ctsMediaStreamConnectedSocketIoFunctor, decltype(noexceptFunctor)>);
    }

    TEST_METHOD(Constructor_RejectsEmptyIoFunctorWithInvalidParameter)
    {
        const std::vector test_addr(ResolveTestAddresses(L"1.1.1.1"));
        Assert::AreEqual(static_cast<size_t>(1), test_addr.size());

        auto socket_state(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>()));
        const auto test_socket(std::make_shared<ctsSocket>(socket_state));
        test_socket->SetSocket(INVALID_SOCKET);

        for (const bool passNullptr : {true, false})
        {
            bool threwInvalidParam = false;
            try
            {
                ctsMediaStreamServerConnectedSocket connected_socket(
                    std::weak_ptr(test_socket),
                    INVALID_SOCKET,
                    test_addr[0],
                    passNullptr ? ctsMediaStreamConnectedSocketIoFunctor{nullptr} : ctsMediaStreamConnectedSocketIoFunctor{});
                (void)connected_socket;
            }
            catch (const wil::ResultException& ex)
            {
                threwInvalidParam = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
            }
            Assert::IsTrue(threwInvalidParam, L"empty IO functor must throw ERROR_INVALID_PARAMETER");
        }
    }
};
}
