/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// Executor failure cases for delayed (paced) sends: compiles the real ctsSendRecvIocp.cpp and ctsReadWriteIocp.cpp
// against link-time fakes of the ctsSocket and ctsIoPattern members they call. Real loopback TCP sockets carry the IO.

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <vector>

#include "ctsSocket.h"
#include "ctsIOPattern.h"
#include "ctsConfig.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
template <>
inline std::wstring ToString<ctsTraffic::ctsTaskAction>(const ctsTraffic::ctsTaskAction& action)
{
    return ctsTraffic::ctsTask::PrintTaskAction(action);
}
}

namespace ctsTraffic
{
void ctsSendRecvIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;
void ctsReadWriteIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;

using TimerCallback = std::function<void(std::weak_ptr<ctsSocket>, const ctsTask&)>;

// what the fakes return and record; reset per test
struct ExecutorScript
{
    struct Completion
    {
        ctsTask m_task;
        uint32_t m_bytes;
        uint32_t m_status;
    };

    struct Timer
    {
        ctsTask m_task;
        TimerCallback m_callback;
    };

    std::mutex m_lock;
    std::deque<ctsTask> m_tasks;
    uint32_t m_initiateCount = 0;
    std::vector<Completion> m_completions;
    ctsIoStatus m_completeResult = ctsIoStatus::FailedIo;
    uint32_t m_lastPatternError = 0;
    bool m_setTimerThrows = false;
    std::vector<Timer> m_timers;
    uint32_t m_completeStateCount = 0;
    DWORD m_completeStateError = 0;
    uint32_t m_ioCountAtCompleteState = 0;
};

ExecutorScript* g_script = nullptr;

///
/// ctsIoPattern fakes
///
class FakePattern final : public ctsIoPattern
{
public:
    FakePattern() : ctsIoPattern(0)
    {
    }

    void PrintStatistics(const wil::network::socket_address&, const wil::network::socket_address&) noexcept override
    {
    }

    void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override
    {
    }

    [[nodiscard]] uint32_t GetLastPatternError() const noexcept override
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        return g_script->m_lastPatternError;
    }

private:
    ctsTask GetNextTaskFromPattern() override
    {
        return {};
    }

    ctsIoPatternError CompleteTaskBackToPattern(const ctsTask&, uint32_t) noexcept override
    {
        return ctsIoPatternError::NoError;
    }

    void StartStatistics() noexcept override
    {
    }

    void EndStatistics() noexcept override
    {
    }

    char* GetConnectionIdentifier() noexcept override
    {
        return nullptr;
    }
};

ctsIoPattern::ctsIoPattern(uint32_t) :
    m_bytesSendingPerQuantum(0)
{
}

ctsTask ctsIoPattern::InitiateIo() noexcept
{
    const auto lock = std::scoped_lock(g_script->m_lock);
    ++g_script->m_initiateCount;
    if (g_script->m_tasks.empty())
    {
        return {};
    }
    const ctsTask task = g_script->m_tasks.front();
    g_script->m_tasks.pop_front();
    return task;
}

ctsIoStatus ctsIoPattern::CompleteIo(const ctsTask& originalTask, uint32_t currentTransfer, uint32_t statusCode) noexcept
{
    const auto lock = std::scoped_lock(g_script->m_lock);
    g_script->m_completions.push_back({.m_task = originalTask, .m_bytes = currentTransfer, .m_status = statusCode});
    return g_script->m_completeResult;
}

///
/// ctsSocket fakes (the members the executors call)
///
ctsSocket::ctsSocket(std::weak_ptr<ctsSocketState> parent) noexcept :
    m_parent(std::move(parent))
{
}

_No_competing_thread_ ctsSocket::~ctsSocket() noexcept
{
    m_tpIocp.reset();
    m_socket.reset();
    m_pattern.reset();
}

[[nodiscard]] ctsSocket::SocketReference ctsSocket::AcquireSocketLock() const noexcept
{
    auto lock = m_lock.lock();
    const SOCKET lockedSocketValue = m_socket.get();
    return {std::move(lock), lockedSocketValue, m_pattern};
}

void ctsSocket::SetSocket(SOCKET socket) noexcept
{
    const auto lock = m_lock.lock();
    m_socket.reset(socket);
}

int ctsSocket::CloseSocket(uint32_t) noexcept
{
    const auto lock = m_lock.lock();
    m_socket.reset();
    return 0;
}

const std::shared_ptr<ctl::ctThreadIocp>& ctsSocket::GetIocpThreadpool()
{
    const auto lock = m_lock.lock();
    if (m_socket && !m_tpIocp)
    {
        m_tpIocp = std::make_shared<ctl::ctThreadIocp>(m_socket.get(), ctsConfig::g_configSettings->pTpEnvironment);
    }
    return m_tpIocp;
}

void ctsSocket::CompleteState(DWORD errorCode) const noexcept
{
    const auto socketLock = m_lock.lock();
    const auto lock = std::scoped_lock(g_script->m_lock);
    ++g_script->m_completeStateCount;
    g_script->m_completeStateError = errorCode;
    g_script->m_ioCountAtCompleteState = m_ioCount;
}

void ctsSocket::SetIoPattern()
{
    m_pattern = std::make_shared<FakePattern>();
}

uint32_t ctsSocket::IncrementIo() noexcept
{
    const auto lock = m_lock.lock();
    return ++m_ioCount;
}

uint32_t ctsSocket::DecrementIo() noexcept
{
    const auto lock = m_lock.lock();
    if (0 == m_ioCount)
    {
        FAIL_FAST_MSG("ctsSocket: io count fell below zero");
    }
    return --m_ioCount;
}

uint32_t ctsSocket::GetPendedIoCount() const noexcept
{
    const auto lock = m_lock.lock();
    return m_ioCount;
}

void ctsSocket::SetTimer(const ctsTask& task, std::function<void(std::weak_ptr<ctsSocket>, const ctsTask&)>&& func)
{
    const auto lock = std::scoped_lock(g_script->m_lock);
    if (g_script->m_setTimerThrows)
    {
        throw std::bad_alloc();
    }
    g_script->m_timers.push_back({.m_task = task, .m_callback = std::move(func)});
}

///
/// ctsConfig fakes
///
namespace ctsConfig
{
    ctsConfigSettings* g_configSettings;

    void PrintDebug(PCWSTR, ...) noexcept
    {
    }

    void PrintErrorIfFailed(_In_ PCSTR, uint32_t) noexcept
    {
    }

    DWORD PrintThrownException() noexcept
    {
        try
        {
            throw;
        }
        catch (const wil::ResultException& e)
        {
            return Win32FromHresult(e.GetErrorCode());
        }
        catch (const std::exception&)
        {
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

    uint64_t GetTransferSize() noexcept
    {
        return 0;
    }

    uint32_t GetMaxBufferSize() noexcept
    {
        return 0;
    }
}
}

///
/// End of Fakes
///

using namespace ctsTraffic;

namespace ctsUnitTest
{
TEST_CLASS(ctsIoExecutorUnitTest)
{
public:
    TEST_CLASS_INITIALIZE(Setup)
    {
        WSADATA wsa;
        Assert::AreEqual(0, WSAStartup(WINSOCK_VERSION, &wsa));
        ctsConfig::g_configSettings = new ctsConfig::ctsConfigSettings;
        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::TCP;
        ctsConfig::g_configSettings->PrePostSends = 1;
    }

    TEST_CLASS_CLEANUP(Cleanup)
    {
        delete ctsConfig::g_configSettings;
        ctsConfig::g_configSettings = nullptr;
        WSACleanup();
    }

    TEST_METHOD_INITIALIZE(MethodInitialize)
    {
        g_script = new ExecutorScript;
    }

    TEST_METHOD_CLEANUP(MethodCleanup)
    {
        delete g_script;
        g_script = nullptr;
    }

    //
    // X2 (SendRecv): SetTimer throws; the same task comes back through CompleteIo exactly once with a nonzero status
    //
    TEST_METHOD(X2_SendRecvSetTimerThrowsFailedIoReturnsTheTaskAndStops)
    {
        Connection connection;
        const ctsTask delayed = DelayedSend(connection);
        Script({delayed}, ctsIoStatus::FailedIo, true);

        ctsSendRecvIocp(connection.m_socket);

        AssertReturnedOnceWithError(delayed);
        Assert::AreEqual(1u, InitiateCount(), L"FailedIo: no further task is requested");
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount(), L"IO count back to its prior value");
        AssertCompleteStateOnce();
        connection.AssertPeerReceivedNothing();
    }

    TEST_METHOD(X2_SendRecvSetTimerThrowsContinueIoAsksForTheNextTask)
    {
        Connection connection;
        const ctsTask delayed = DelayedSend(connection);
        Script({delayed}, ctsIoStatus::ContinueIo, true);

        ctsSendRecvIocp(connection.m_socket);

        AssertReturnedOnceWithError(delayed);
        Assert::AreEqual(2u, InitiateCount(), L"ContinueIo: exactly one more task is requested (the script returns None)");
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount(), L"IO count back to its prior value");
        AssertCompleteStateOnce();
    }

    TEST_METHOD(X2_SendRecvSetTimerThrowsWithOtherIoPendingKeepsTheCount)
    {
        Connection connection;
        const ctsTask delayed = DelayedSend(connection);
        Script({delayed}, ctsIoStatus::FailedIo, true);
        connection.m_socket->IncrementIo(); // stands for another IO still in flight

        ctsSendRecvIocp(connection.m_socket);

        AssertReturnedOnceWithError(delayed);
        Assert::AreEqual(1u, InitiateCount(), L"FailedIo: no further task is requested");
        Assert::AreEqual(1u, connection.m_socket->GetPendedIoCount(), L"IO count back to its prior value");
        Assert::AreEqual(0u, CompleteStateCount(), L"CompleteState must not run while other IO is pending");
        connection.m_socket->DecrementIo();
    }

    //
    // X4 (ReadWrite): a delayed send waits for its timer; closed before the timer fires, it completes with 10053
    //
    TEST_METHOD(X4_ReadWriteDelayedSendWaitsForItsTimerAndCompletesAbortedAfterClose)
    {
        Connection connection;
        const ctsTask delayed = DelayedSend(connection);
        Script({delayed}, ctsIoStatus::FailedIo, false);

        ctsReadWriteIocp(connection.m_socket);

        connection.AssertPeerReceivedNothing();
        Assert::AreEqual(static_cast<size_t>(1), TimerCount(), L"the delayed send must be scheduled through SetTimer");
        Assert::AreEqual(static_cast<size_t>(0), CompletionCount(), L"the delayed send must not complete before its timer");
        Assert::AreEqual(0u, CompleteStateCount(), L"CompleteState must not run while the delayed send is scheduled");

        connection.m_socket->CloseSocket();
        FireTimer(0, connection.m_socket);

        Assert::AreEqual(static_cast<size_t>(1), CompletionCount(), L"the delayed send completes exactly once");
        const auto completion = CompletionAt(0);
        AssertSameTask(delayed, completion.m_task);
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNABORTED), completion.m_status, L"closed before the timer: 10053");
        Assert::AreEqual(0u, completion.m_bytes);
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount(), L"IO count back to 0");
        AssertCompleteStateOnce();
        connection.AssertPeerReceivedNoData();
    }

    //
    // X5 (ReadWrite): SetTimer throws; the task comes back through CompleteIo with the error and the loop stops
    //
    TEST_METHOD(X5_ReadWriteSetTimerThrowsReturnsTheTaskAndStops)
    {
        Connection connection;
        const ctsTask delayed = DelayedSend(connection);
        ctsTask next = delayed;
        next.m_timeOffsetMilliseconds = 0;
        Script({delayed, next}, ctsIoStatus::FailedIo, true);

        ctsReadWriteIocp(connection.m_socket);

        connection.AssertPeerReceivedNothing();
        AssertReturnedOnceWithError(delayed);
        Assert::AreEqual(1u, InitiateCount(), L"FailedIo: the loop stops");
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount(), L"IO count back to 0");
        AssertCompleteStateOnce();
    }

private:
    static constexpr uint32_t c_sendLength = 10;
    static constexpr int64_t c_delayMs = 50;

    // a connected loopback TCP pair: m_socket owns the client side; m_peer is the accepted side
    struct Connection
    {
        std::shared_ptr<ctsSocket> m_socket;
        wil::unique_socket m_peer;
        char m_buffer[c_sendLength]{};

        Connection()
        {
            wil::unique_socket listener(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
            Assert::IsTrue(!!listener, L"fixture: listen socket");
            sockaddr_in address{};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            Assert::AreEqual(0, bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof address), L"fixture: bind");
            Assert::AreEqual(0, listen(listener.get(), 1), L"fixture: listen");
            int length = sizeof address;
            Assert::AreEqual(0, getsockname(listener.get(), reinterpret_cast<sockaddr*>(&address), &length), L"fixture: getsockname");

            wil::unique_socket client(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED));
            Assert::IsTrue(!!client, L"fixture: client socket");
            Assert::AreEqual(0, connect(client.get(), reinterpret_cast<sockaddr*>(&address), sizeof address), L"fixture: connect");
            m_peer.reset(accept(listener.get(), nullptr, nullptr));
            Assert::IsTrue(!!m_peer, L"fixture: accept");

            m_socket = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
            m_socket->SetSocket(client.release());
            m_socket->SetIoPattern();
        }

        Connection(const Connection&) = delete;
        Connection& operator=(const Connection&) = delete;
        Connection(Connection&&) = delete;
        Connection& operator=(Connection&&) = delete;

        // closes the socket and waits for any IO still in flight, so the last reference is released on this thread
        ~Connection() noexcept
        {
            m_socket->CloseSocket();
            for (uint32_t wait = 0; wait < 500 && (m_socket->GetPendedIoCount() != 0 || m_socket.use_count() > 1); ++wait)
            {
                Sleep(10);
            }
            m_socket.reset();
        }

        // nothing readable on the peer within 300 ms
        void AssertPeerReceivedNothing() const
        {
            fd_set readSet{};
            FD_SET(m_peer.get(), &readSet);
            constexpr timeval timeout{.tv_sec = 0, .tv_usec = 300'000};
            const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
            Assert::AreEqual(0, ready, L"the peer received data before the delayed send's timer fired");
        }

        // after the client side is closed: the peer sees the close (0 or an error), never payload bytes
        void AssertPeerReceivedNoData() const
        {
            const DWORD timeoutMs = 2000;
            setsockopt(m_peer.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof timeoutMs);
            char buffer[c_sendLength]{};
            const int received = recv(m_peer.get(), buffer, sizeof buffer, 0);
            Assert::IsTrue(received <= 0, L"the delayed send reached the peer");
        }
    };

    static ctsTask DelayedSend(Connection& connection)
    {
        ctsTask task{};
        task.m_ioAction = ctsTaskAction::Send;
        task.m_buffer = connection.m_buffer;
        task.m_bufferLength = c_sendLength;
        task.m_timeOffsetMilliseconds = c_delayMs;
        task.m_bufferType = ctsTask::BufferType::Static;
        task.m_trackIo = true;
        return task;
    }

    static void Script(std::initializer_list<ctsTask> tasks, ctsIoStatus completeResult, bool setTimerThrows)
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        g_script->m_tasks.assign(tasks.begin(), tasks.end());
        g_script->m_completeResult = completeResult;
        g_script->m_lastPatternError = ctsIoStatus::FailedIo == completeResult ? static_cast<uint32_t>(WSAENOBUFS) : 0u;
        g_script->m_setTimerThrows = setTimerThrows;
    }

    static uint32_t InitiateCount()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        return g_script->m_initiateCount;
    }

    static size_t CompletionCount()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        return g_script->m_completions.size();
    }

    static ExecutorScript::Completion CompletionAt(size_t index)
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        return g_script->m_completions.at(index);
    }

    static size_t TimerCount()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        return g_script->m_timers.size();
    }

    static uint32_t CompleteStateCount()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        return g_script->m_completeStateCount;
    }

    // invokes a recorded timer callback on this thread, as the timer would
    static void FireTimer(size_t index, const std::shared_ptr<ctsSocket>& socket)
    {
        ExecutorScript::Timer timer;
        {
            const auto lock = std::scoped_lock(g_script->m_lock);
            timer = g_script->m_timers.at(index);
        }
        timer.m_callback(socket, timer.m_task);
    }

    static void AssertSameTask(const ctsTask& expected, const ctsTask& actual)
    {
        Assert::AreEqual(expected.m_ioAction, actual.m_ioAction, L"same task: action");
        Assert::IsTrue(expected.m_buffer == actual.m_buffer, L"same task: buffer");
        Assert::AreEqual(expected.m_bufferLength, actual.m_bufferLength, L"same task: length");
        Assert::AreEqual(expected.m_timeOffsetMilliseconds, actual.m_timeOffsetMilliseconds, L"same task: delay");
    }

    static void AssertReturnedOnceWithError(const ctsTask& expected)
    {
        Assert::AreEqual(static_cast<size_t>(1), CompletionCount(), L"the task must be returned through CompleteIo exactly once");
        const auto completion = CompletionAt(0);
        AssertSameTask(expected, completion.m_task);
        Assert::AreNotEqual(0u, completion.m_status, L"returned with a nonzero status");
        Assert::AreEqual(0u, completion.m_bytes, L"no bytes transferred");
    }

    static void AssertCompleteStateOnce()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        Assert::AreEqual(1u, g_script->m_completeStateCount, L"CompleteState runs exactly once");
        Assert::AreEqual(0u, g_script->m_ioCountAtCompleteState, L"CompleteState runs only when the IO count is 0");
    }
};
}
