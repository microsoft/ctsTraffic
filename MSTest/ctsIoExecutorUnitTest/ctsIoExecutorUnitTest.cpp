/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// Compiles the real executors against link-time fakes of the ctsSocket and ctsIoPattern members they call.
// Real loopback TCP sockets carry the IO.

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <chrono>
#include <condition_variable>
#include <cstring>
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
void ctsRioIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;
void ResetRioIocpForTest() noexcept;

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

    struct RioReceive
    {
        RIO_BUF m_buffer;
        DWORD m_flags;
    };

    std::mutex m_lock;
    std::condition_variable m_changed;
    std::deque<ctsTask> m_tasks;
    uint32_t m_initiateCount = 0;
    bool m_serialIo = false;
    bool m_ioPending = false;
    bool m_failOnCompletionError = false;
    std::vector<Completion> m_completions;
    std::vector<RioReceive> m_rioReceives;
    bool m_failSecondRioReceive = false;
    uint32_t m_rioCompletionQueueCloses = 0;
    ctsIoStatus m_completeResult = ctsIoStatus::FailedIo;
    uint32_t m_lastPatternError = 0;
    bool m_setTimerThrows = false;
    bool m_acceptSingleTimer = false;
    size_t m_timerAttempts = 0;
    std::vector<Timer> m_timers;
    uint32_t m_completeStateCount = 0;
    DWORD m_completeStateError = 0;
    uint32_t m_ioCountAtCompleteState = 0;
    int m_abortiveCloseError = 0;
    uint32_t m_abortiveCloseCount = 0;
};

ExecutorScript* g_script = nullptr;
LPFN_RIORECEIVE g_receive = nullptr;
LPFN_RIOCLOSECOMPLETIONQUEUE g_closeCompletionQueue = nullptr;

INT PASCAL FailRioNotify(RIO_CQ) noexcept
{
    return WSAEINVAL;
}

void PASCAL RecordRioCompletionQueueClose(RIO_CQ queue) noexcept
{
    ++g_script->m_rioCompletionQueueCloses;
    g_closeCompletionQueue(queue);
    SetLastError(ERROR_INVALID_HANDLE);
}

BOOL PASCAL RecordRioReceive(RIO_RQ queue, PRIO_BUF buffer, ULONG count, DWORD flags, PVOID context) noexcept
{
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        if (count == 1)
        {
            g_script->m_rioReceives.push_back({*buffer, flags});
            if (g_script->m_failSecondRioReceive && g_script->m_rioReceives.size() == 2)
            {
                WSASetLastError(WSAEINVAL);
                return FALSE;
            }
        }
    }
    return g_receive(queue, buffer, count, flags, context);
}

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

    [[nodiscard]] size_t GetRioBufferIdCount() const noexcept override
    {
        return 2; // The connection GUID and completion message registrations of a TCP pattern.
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
    if (g_script->m_tasks.empty() || (g_script->m_serialIo && g_script->m_ioPending))
    {
        return {};
    }
    const ctsTask task = g_script->m_tasks.front();
    g_script->m_tasks.pop_front();
    g_script->m_ioPending = true;
    return task;
}

ctsIoStatus ctsIoPattern::CompleteIo(const ctsTask& originalTask, uint32_t currentTransfer, uint32_t statusCode) noexcept
{
    const auto lock = std::scoped_lock(g_script->m_lock);
    g_script->m_completions.push_back({.m_task = originalTask, .m_bytes = currentTransfer, .m_status = statusCode});
    g_script->m_ioPending = false;
    g_script->m_changed.notify_all();
    if (g_script->m_failOnCompletionError && statusCode != NO_ERROR)
    {
        g_script->m_lastPatternError = statusCode;
        return ctsIoStatus::FailedIo;
    }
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

void ctsSocket::SetSocket(SOCKET socket, bool) noexcept
{
    const auto lock = m_lock.lock();
    m_socket.reset(socket);
}

int ctsSocket::CloseSocket(uint32_t errorCode) noexcept
{
    const auto socketLock = m_lock.lock();
    int status = 0;
    if (m_socket && errorCode == static_cast<uint32_t>(SOCKET_ERROR))
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        ++g_script->m_abortiveCloseCount;
        status = g_script->m_abortiveCloseError;
    }
    m_socket.reset();
    return status;
}

const wil::network::socket_address& ctsSocket::GetRemoteSockaddr() const noexcept
{
    return m_targetSockaddr;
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
    g_script->m_changed.notify_all();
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
    const bool extraTimer = g_script->m_acceptSingleTimer && ++g_script->m_timerAttempts > 1;
    if (g_script->m_setTimerThrows || extraTimer)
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

    void PrintException(DWORD, _In_ PCWSTR, _In_ PCWSTR) noexcept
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
        Assert::AreEqual(0ul, g_script->m_completeStateError, L"a tolerated timer error must not reach CompleteState");
    }

    TEST_METHOD(SendRecvCompletionPropagatesFollowOnPostingFailure)
    {
        char buffer[4]{};
        Connection connection;
        const auto recv = FixedSizeReceive(buffer);
        const auto delayed = DelayedSend(connection);
        Script({recv, delayed}, ctsIoStatus::ContinueIo, true);
        g_script->m_failOnCompletionError = true;
        g_script->m_serialIo = true;

        ctsSendRecvIocp(connection.m_socket);
        Assert::AreEqual(3, send(connection.m_peer.get(), "ACK", 3, 0));

        const auto failure = WaitForCompletion(1);
        AssertSameTask(delayed, failure.m_task);
        Assert::AreEqual(static_cast<uint32_t>(WSAENOBUFS), failure.m_status);
        WaitForCompleteState();
        Assert::AreEqual(static_cast<DWORD>(WSAENOBUFS), g_script->m_completeStateError);
    }

    TEST_METHOD(SendRecvTimerPropagatesFollowOnPostingFailure)
    {
        Connection connection;
        // A synchronous task leaves only the timer's reference while the next post is attempted.
        const ctsTask shutdown{.m_timeOffsetMilliseconds = c_delayMs, .m_ioAction = ctsTaskAction::GracefulShutdown};
        const auto delayed = DelayedSend(connection);
        Script({shutdown, delayed}, ctsIoStatus::ContinueIo, false);
        g_script->m_failOnCompletionError = true;

        ctsSendRecvIocp(connection.m_socket);
        Assert::AreEqual(size_t{1}, TimerCount());
        g_script->m_setTimerThrows = true;
        FireTimer(0, connection.m_socket);

        const auto failure = WaitForCompletion(1);
        AssertSameTask(delayed, failure.m_task);
        Assert::AreEqual(static_cast<uint32_t>(WSAENOBUFS), failure.m_status);
        WaitForCompleteState();
        Assert::AreEqual(static_cast<DWORD>(WSAENOBUFS), g_script->m_completeStateError);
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

    TEST_METHOD(X4_SendRecvDelayedSendWaitsForItsTimerAndCompletesAbortedAfterClose)
    {
        Connection connection;
        AssertDelayedSendAbortsAfterClose(connection, DelayedSend(connection), ctsSendRecvIocp);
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
        Assert::AreEqual(static_cast<DWORD>(WSAECONNABORTED), g_script->m_completeStateError);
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

    TEST_METHOD(ReadWriteContinuesWhenPatternToleratesTimerFailure)
    {
        Connection connection;
        const auto delayed = DelayedSend(connection);
        Script({delayed}, ctsIoStatus::ContinueIo, true);

        ctsReadWriteIocp(connection.m_socket);

        AssertReturnedOnceWithError(delayed);
        Assert::AreEqual(2u, InitiateCount(), L"ContinueIo: request the next task");
        AssertCompleteStateOnce();
        Assert::AreEqual(0ul, g_script->m_completeStateError);
    }

    TEST_METHOD(ReadWriteWithNoOutstandingIoCompletesImmediately)
    {
        Connection connection;

        ctsReadWriteIocp(connection.m_socket);

        Assert::AreEqual(1u, InitiateCount());
        AssertCompleteStateOnce();
    }

    TEST_METHOD(SendRecvGracefulShutdownFailureCompletesTheTaskWithZeroBytes)
    {
        auto socketState = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
        wil::unique_socket unconnected(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        Assert::IsTrue(!!unconnected);
        socketState->SetSocket(unconnected.release());
        socketState->SetIoPattern();
        AssertShutdownFailure(socketState, ctsTaskAction::GracefulShutdown, WSAENOTCONN);
        Assert::AreEqual(0u, g_script->m_abortiveCloseCount);
    }

    TEST_METHOD(SendRecvHardShutdownFailureCompletesTheTaskWithZeroBytes)
    {
        Connection connection;
        g_script->m_abortiveCloseError = WSAEINVAL;
        AssertShutdownFailure(connection.m_socket, ctsTaskAction::HardShutdown, WSAEINVAL);
        Assert::AreEqual(1u, g_script->m_abortiveCloseCount);
    }

    TEST_METHOD(SendRecvWaitsForFixedSizeReceiveWithGlobalWaitAllOff)
    {
        char buffer[4] = {'A'};
        Connection connection;
        AssertFixedSizeReceiveWaits(connection, FixedSizeReceive(buffer), ctsSendRecvIocp);
    }

    TEST_METHOD(RioWaitsForFixedSizeReceiveWithGlobalWaitAllOff)
    {
        char buffer[4] = {'A'};
        WithRioBuffer(buffer, sizeof buffer, [&](const Connection& connection, RIO_BUFFERID id) {
            auto task = FixedSizeReceive(buffer);
            task.m_rioBufferid = id;
            AssertFixedSizeReceiveWaits(connection, task, ctsRioIocp);

            const auto lock = std::scoped_lock(g_script->m_lock);
            Assert::AreEqual(size_t{1}, g_script->m_rioReceives.size());
            const auto& submitted = g_script->m_rioReceives.front();
            Assert::IsTrue(submitted.m_buffer.BufferId == id);
            Assert::AreEqual(1ul, submitted.m_buffer.Offset);
            Assert::AreEqual(3ul, submitted.m_buffer.Length);
            Assert::AreEqual(static_cast<DWORD>(RIO_MSG_WAITALL), submitted.m_flags);
        });
    }

    TEST_METHOD(RioInitializationRollsBackWhenFirstNotifyFailsAndCanRetry)
    {
        const auto& rio = ctsConfig::g_configSettings->rioFunctions;
        Assert::IsTrue(static_cast<bool>(rio), L"RIO extension table available");
        auto* const table = const_cast<RIO_EXTENSION_FUNCTION_TABLE*>(rio.operator->());
        const auto notify = table->RIONotify;
        g_closeCompletionQueue = table->RIOCloseCompletionQueue;
        table->RIOCloseCompletionQueue = RecordRioCompletionQueueClose;
        table->RIONotify = FailRioNotify;
        const auto cleanup = wil::scope_exit([&]() {
            ResetRioIocpForTest();
            table->RIONotify = notify;
            table->RIOCloseCompletionQueue = g_closeCompletionQueue;
        });

        {
            Connection connection(WSA_FLAG_REGISTERED_IO);
            ctsRioIocp(connection.m_socket);
            AssertCompleteStateOnce();
            Assert::AreEqual(static_cast<DWORD>(WSAEINVAL), g_script->m_completeStateError);
            Assert::AreEqual(1u, g_script->m_rioCompletionQueueCloses, L"close the failed queue only once");
            Assert::AreEqual(0u, InitiateCount(), L"no socket I/O before initialization succeeds");
        }

        table->RIONotify = notify;
        g_script->m_completeStateCount = 0;
        char buffer[4] = {'A'};
        WithRioBuffer(buffer, sizeof buffer, [&](const Connection& retry, RIO_BUFFERID id) {
            auto task = FixedSizeReceive(buffer);
            task.m_rioBufferid = id;
            AssertFixedSizeReceiveWaits(retry, task, ctsRioIocp);
            Assert::AreEqual(0ul, g_script->m_completeStateError);
            Assert::AreEqual(1u, g_script->m_rioCompletionQueueCloses, L"the retry keeps its queue open");
        });
    }

    TEST_METHOD(RioSynchronousFollowOnFailureCompletesWithPatternError)
    {
        char buffer[4]{};
        WithRioBuffer(buffer, sizeof buffer, [&](const Connection& connection, RIO_BUFFERID id) {
            auto task = FixedSizeReceive(buffer);
            task.m_rioBufferid = id;
            Script({task, task}, ctsIoStatus::ContinueIo, false);
            g_script->m_serialIo = true;
            g_script->m_failSecondRioReceive = true;
            g_script->m_failOnCompletionError = true;

            ctsRioIocp(connection.m_socket);
            Assert::AreEqual(3, send(connection.m_peer.get(), "ACK", 3, 0));
            const auto failed = WaitForCompletion(1);
            Assert::AreEqual(static_cast<uint32_t>(WSAEINVAL), failed.m_status);
            Assert::AreEqual(0u, failed.m_bytes);
            WaitForCompleteState();
            Assert::AreEqual(static_cast<DWORD>(WSAEINVAL), g_script->m_completeStateError);
        });
    }

    TEST_METHOD(RioSetTimerThrowsReturnsTheTaskAndStops)
    {
        char buffer[c_sendLength]{};
        WithRioBuffer(buffer, sizeof buffer, [&](Connection& connection, RIO_BUFFERID id) {
            auto delayed = DelayedSend(connection);
            delayed.m_buffer = buffer;
            delayed.m_rioBufferid = id;
            auto next = delayed;
            next.m_timeOffsetMilliseconds = 0;
            Script({delayed, next}, ctsIoStatus::ContinueIo, true);
            g_script->m_failOnCompletionError = true;

            ctsRioIocp(connection.m_socket);

            const auto cleanup = wil::scope_exit([&]() {
                if (TimerCount() == 1)
                {
                    connection.m_socket->CloseSocket();
                    FireTimer(0, connection.m_socket);
                }
            });
            Assert::AreEqual(size_t{0}, TimerCount(), L"SetTimer threw before enqueuing a callback");
            AssertReturnedOnceWithError(delayed);
            Assert::AreEqual(static_cast<uint32_t>(WSAENOBUFS), CompletionAt(0).m_status, L"the raw timer error returned to the pattern");
            Assert::AreEqual(1u, InitiateCount(), L"FailedIo: do not request the follow-on send");
            Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount());
            AssertCompleteStateOnce();
            Assert::AreEqual(static_cast<uint32_t>(WSAENOBUFS), g_script->m_lastPatternError);
            Assert::AreEqual(0ul, g_script->m_completeStateError, L"CompleteState receives no executor error; the pattern owns the failure");
            connection.AssertPeerReceivedNothing();
        });
    }

    TEST_METHOD(RioDelayedSendWaitsForItsTimerAndCompletesAbortedAfterClose)
    {
        char buffer[c_sendLength]{};
        WithRioBuffer(buffer, sizeof buffer, [&](Connection& connection, RIO_BUFFERID id) {
            auto delayed = DelayedSend(connection);
            delayed.m_buffer = buffer;
            delayed.m_rioBufferid = id;
            AssertDelayedSendAbortsAfterClose(connection, delayed, ctsRioIocp);
        });
    }

    TEST_METHOD(RioDelayedSendDrainsWhenTheFixtureRejectsAnExtraTimer)
    {
        char buffer[c_sendLength]{};
        WithRioBuffer(buffer, sizeof buffer, [&](Connection& connection, RIO_BUFFERID id) {
            auto delayed = DelayedSend(connection);
            delayed.m_buffer = buffer;
            delayed.m_rioBufferid = id;
            Assert::ExpectException<std::bad_alloc>([&]() {
                WithDelayedSendTimer(connection, delayed, [&]() {
                    ctsRioIocp(connection.m_socket);
                    Assert::AreEqual(size_t{1}, TimerAttemptCount());
                    Assert::AreEqual(size_t{1}, TimerCount());
                    Assert::AreEqual(1u, connection.m_socket->GetPendedIoCount());
                    Assert::AreEqual(size_t{0}, CompletionCount());
                    connection.m_socket->SetTimer(delayed, [](std::weak_ptr<ctsSocket>, const ctsTask&) {
                        Assert::Fail(L"the rejected timer callback must not run");
                    });
                });
            });
            Assert::AreEqual(size_t{2}, TimerAttemptCount());
            Assert::AreEqual(size_t{0}, TimerCount());
            AssertClosedDelayedSend(connection, delayed);
        });
    }

    TEST_METHOD(RioWithNoOutstandingIoCompletesImmediately)
    {
        const auto stopRio = wil::scope_exit([]() { ResetRioIocpForTest(); });
        Connection connection(WSA_FLAG_REGISTERED_IO);

        ctsRioIocp(connection.m_socket);

        Assert::AreEqual(1u, InitiateCount());
        AssertCompleteStateOnce();
    }

    TEST_METHOD(ReadWriteReturnsPartialFixedSizeReceiveWithoutWaitAll)
    {
        char buffer[4] = {'A'};
        Connection connection;
        const auto task = FixedSizeReceive(buffer);
        Script({task}, ctsIoStatus::CompletedIo, false);
        Assert::AreEqual(1, send(connection.m_peer.get(), "C", 1, 0));
        ctsReadWriteIocp(connection.m_socket);

        const auto completion = WaitForCompletion(0);
        AssertSameTask(task, completion.m_task);
        Assert::AreEqual(0u, completion.m_status);
        Assert::AreEqual(1u, completion.m_bytes);
        Assert::IsTrue(memcmp(buffer, "AC", 2) == 0);
        WaitForCompleteState();
    }

    TEST_METHOD(RioSplitControlReceiveUsesRegisteredBufferAndRemainingLength)
    {
        char buffer[4]{};
        WithRioBuffer(buffer, sizeof buffer, [&](const Connection& connection, RIO_BUFFERID id) {
            AssertRioSplitReceive(connection, id, buffer);
        });
    }

private:
    struct Connection;

    static void AssertRioSplitReceive(const Connection& connection, RIO_BUFFERID id, char (&buffer)[4])
    {

        ctsTask expected[sizeof buffer]{};
        for (uint32_t i = 0; i < sizeof buffer; ++i)
        {
            auto& task = expected[i];
            task.m_ioAction = ctsTaskAction::Recv;
            task.m_buffer = buffer;
            task.m_bufferOffset = i;
            task.m_bufferLength = static_cast<uint32_t>(sizeof buffer) - i;
            task.m_rioBufferid = id;
            task.m_bufferType = ctsTask::BufferType::CompletionMessage;
            g_script->m_tasks.push_back(task);
        }
        g_script->m_completeResult = ctsIoStatus::ContinueIo;
        g_script->m_serialIo = true;
        ctsRioIocp(connection.m_socket);

        const char message[] = "ACK!";
        for (size_t i = 0; i < sizeof buffer; ++i)
        {
            if (i + 1 == sizeof buffer)
            {
                const auto lock = std::scoped_lock(g_script->m_lock);
                g_script->m_completeResult = ctsIoStatus::CompletedIo;
            }
            // Only release one stream byte at a time; the next receive cannot consume it early.
            Assert::AreEqual(1, send(connection.m_peer.get(), message + i, 1, 0));
            const auto completion = WaitForCompletion(i);
            AssertSameTask(expected[i], completion.m_task);
            Assert::AreEqual(1u, completion.m_bytes);
            Assert::AreEqual(0u, completion.m_status);
            Assert::IsTrue(memcmp(buffer, message, i + 1) == 0, L"RIO writes each byte at its registered offset");
        }
        WaitForCompleteState();
        Assert::AreEqual(0ul, g_script->m_completeStateError);
        Assert::AreEqual(sizeof buffer, CompletionCount());
        const auto lock = std::scoped_lock(g_script->m_lock);
        Assert::AreEqual(sizeof buffer, g_script->m_rioReceives.size());
        for (size_t i = 0; i < sizeof buffer; ++i)
        {
            const auto& submitted = g_script->m_rioReceives[i];
            Assert::IsTrue(submitted.m_buffer.BufferId == id);
            Assert::AreEqual(static_cast<ULONG>(i), submitted.m_buffer.Offset);
            Assert::AreEqual(static_cast<ULONG>(sizeof buffer - i), submitted.m_buffer.Length);
            Assert::AreEqual(0ul, submitted.m_flags);
        }
    }

    static constexpr uint32_t c_sendLength = 10;
    static constexpr int64_t c_delayMs = 50;

    // a connected loopback TCP pair: m_socket owns the client side; m_peer is the accepted side
    struct Connection
    {
        std::shared_ptr<ctsSocket> m_socket;
        wil::unique_socket m_peer;
        char m_buffer[c_sendLength]{};

        explicit Connection(DWORD socketFlags = 0)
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

            wil::unique_socket client(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | socketFlags));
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

    template <typename Test>
    static void WithRioBuffer(char* buffer, DWORD length, Test test)
    {
        Assert::IsTrue(static_cast<bool>(ctsConfig::g_configSettings->rioFunctions), L"RIO extension table available");
        const auto& rio = ctsConfig::g_configSettings->rioFunctions;
        const auto id = rio->RIORegisterBuffer(buffer, length);
        Assert::IsTrue(id != RIO_INVALID_BUFFERID, L"registered the task buffer");
        const auto deregister = wil::scope_exit([&]() { rio->RIODeregisterBuffer(id); });
        auto* const table = const_cast<RIO_EXTENSION_FUNCTION_TABLE*>(rio.operator->());
        g_receive = table->RIOReceive;
        table->RIOReceive = RecordRioReceive;
        const auto restoreReceive = wil::scope_exit([&]() { table->RIOReceive = g_receive; });
        const auto stopRio = wil::scope_exit([]() { ResetRioIocpForTest(); });
        Connection connection(WSA_FLAG_REGISTERED_IO);
        test(connection, id);
    }

    static ctsTask FixedSizeReceive(char (&buffer)[4])
    {
        return {
            .m_buffer = buffer,
            .m_bufferLength = 3,
            .m_bufferOffset = 1,
            .m_ioAction = ctsTaskAction::Recv,
            .m_bufferType = ctsTask::BufferType::CompletionMessage,
            .m_waitAll = true
        };
    }

    static void AssertFixedSizeReceiveWaits(const Connection& connection, const ctsTask& task,
        void (*executor)(const std::weak_ptr<ctsSocket>&) noexcept)
    {
        Assert::IsFalse((ctsConfig::g_configSettings->Options & ctsConfig::MsgWaitAll) != 0);
        Script({task}, ctsIoStatus::CompletedIo, false);
        Assert::AreEqual(1, send(connection.m_peer.get(), "C", 1, 0));
        executor(connection.m_socket);
        {
            auto lock = std::unique_lock(g_script->m_lock);
            Assert::IsFalse(g_script->m_changed.wait_for(lock, std::chrono::milliseconds(200),
                [] { return !g_script->m_completions.empty() || g_script->m_completeStateCount != 0; }),
                L"the executor must not complete after receiving only the first byte");
        }
        Assert::AreEqual(2, send(connection.m_peer.get(), "K!", 2, 0));
        const auto completion = WaitForCompletion(0);
        AssertSameTask(task, completion.m_task);
        Assert::AreEqual(0u, completion.m_status);
        Assert::AreEqual(task.m_bufferLength, completion.m_bytes);
        Assert::IsTrue(memcmp(task.m_buffer, "ACK!", 4) == 0);
        WaitForCompleteState();
        Assert::AreEqual(size_t{1}, CompletionCount());
    }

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

    template <typename Test>
    static void WithDelayedSendTimer(const Connection& connection, const ctsTask& delayed, Test test)
    {
        Script({delayed}, ctsIoStatus::ContinueIo, false);
        g_script->m_failOnCompletionError = true;
        g_script->m_acceptSingleTimer = true;

        const auto closeAndFire = wil::scope_exit([&]() {
            ExecutorScript::Timer timer;
            {
                const auto lock = std::scoped_lock(g_script->m_lock);
                if (g_script->m_timers.empty())
                {
                    return;
                }
                // Consume only the accepted callback: firing it may release the RIO context.
                timer = std::move(g_script->m_timers.front());
                g_script->m_timers.clear();
            }
            connection.m_socket->CloseSocket();
            timer.m_callback(connection.m_socket, timer.m_task);
        });
        test();
    }

    static void AssertDelayedSendAbortsAfterClose(const Connection& connection, const ctsTask& delayed,
        void (*executor)(const std::weak_ptr<ctsSocket>&) noexcept)
    {
        WithDelayedSendTimer(connection, delayed, [&]() {
            executor(connection.m_socket);
            Assert::AreEqual(size_t{1}, TimerAttemptCount(), L"the delayed send must attempt SetTimer exactly once");
            Assert::AreEqual(size_t{1}, TimerCount(), L"the delayed send must be scheduled through SetTimer");
            Assert::AreEqual(1u, connection.m_socket->GetPendedIoCount(), L"the timer owns one pending IO");
            Assert::AreEqual(size_t{0}, CompletionCount(), L"the delayed send must not complete before its timer");
            Assert::AreEqual(0u, CompleteStateCount(), L"CompleteState must not run while the delayed send is scheduled");
            connection.AssertPeerReceivedNothing();
        });
        AssertClosedDelayedSend(connection, delayed);
    }

    static void AssertClosedDelayedSend(const Connection& connection, const ctsTask& delayed)
    {
        AssertReturnedOnceWithError(delayed);
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNABORTED), CompletionAt(0).m_status, L"closed before the timer: 10053");
        Assert::AreEqual(1u, InitiateCount(), L"no follow-on work after close");
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount());
        AssertCompleteStateOnce();
        Assert::AreEqual(static_cast<DWORD>(WSAECONNABORTED), g_script->m_completeStateError);
        connection.AssertPeerReceivedNoData();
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

    static ExecutorScript::Completion WaitForCompletion(size_t index)
    {
        auto lock = std::unique_lock(g_script->m_lock);
        Assert::IsTrue(g_script->m_changed.wait_for(lock, std::chrono::seconds(5),
            [index] { return g_script->m_completions.size() > index || g_script->m_completeStateCount != 0; }),
            L"timed out waiting for the receive");
        Assert::IsTrue(g_script->m_completions.size() > index, L"the executor stopped before completing the receive");
        return g_script->m_completions.at(index);
    }

    static void WaitForCompleteState()
    {
        {
            auto lock = std::unique_lock(g_script->m_lock);
            Assert::IsTrue(g_script->m_changed.wait_for(lock, std::chrono::seconds(5),
                [] { return g_script->m_completeStateCount != 0; }), L"the final receive drained");
        }
        AssertCompleteStateOnce();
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

    static size_t TimerAttemptCount()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        return g_script->m_timerAttempts;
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
        Assert::AreEqual(expected.m_bufferOffset, actual.m_bufferOffset, L"same task: offset");
        Assert::IsTrue(expected.m_rioBufferid == actual.m_rioBufferid, L"same task: RIO buffer ID");
        Assert::AreEqual(expected.m_waitAll, actual.m_waitAll, L"same task: wait-all");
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

    static void AssertShutdownFailure(const std::shared_ptr<ctsSocket>& socket, ctsTaskAction action, DWORD expected)
    {
        const ctsTask shutdown{.m_ioAction = action};
        Script({shutdown, ctsTask{.m_ioAction = ctsTaskAction::Recv}}, ctsIoStatus::FailedIo, false);
        ctsSendRecvIocp(socket);
        AssertReturnedOnceWithError(shutdown);
        Assert::AreEqual(static_cast<uint32_t>(expected), CompletionAt(0).m_status);
        Assert::AreEqual(1u, InitiateCount(), L"no receive after shutdown fails");
        AssertCompleteStateOnce();
        Assert::AreEqual(static_cast<DWORD>(WSAENOBUFS), g_script->m_completeStateError, L"report the error chosen by the pattern");
    }

    static void AssertCompleteStateOnce()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        Assert::AreEqual(1u, g_script->m_completeStateCount, L"CompleteState runs exactly once");
        Assert::AreEqual(0u, g_script->m_ioCountAtCompleteState, L"CompleteState runs only when the IO count is 0");
    }
};
}
