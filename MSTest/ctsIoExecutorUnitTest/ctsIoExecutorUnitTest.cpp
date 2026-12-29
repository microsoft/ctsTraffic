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

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <thread>
#include <vector>

#include "ctsSocket.h"
#include "ctsIOPattern.h"
#include "ctsConfig.h"
#include "ctsTCPFunctions.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

#include "..\ctsStressSupport.h"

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
using TimerCallback = ctsSocket::TimerCallbackFn;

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

    struct CompleteStateRecord
    {
        const ctsSocket* m_socket;
        DWORD m_error;
        uint32_t m_ioCount;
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
    std::vector<CompleteStateRecord> m_completeStateRecords;
    int m_abortiveCloseError = 0;
    uint32_t m_abortiveCloseCount = 0;
    bool m_returnNullIocp = false;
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
            g_script->m_rioReceives.push_back({.m_buffer = *buffer, .m_flags = flags});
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

std::shared_ptr<ctl::ctThreadIocp> ctsSocket::GetIocpThreadpool()
{
    const auto lock = m_lock.lock();
    if (!m_socket)
    {
        return {};
    }
    {
        const auto scriptLock = std::scoped_lock(g_script->m_lock);
        if (g_script->m_returnNullIocp)
        {
            return {};
        }
    }
    if (!m_tpIocp)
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
    g_script->m_completeStateRecords.push_back({.m_socket = this, .m_error = errorCode, .m_ioCount = m_ioCount});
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

void ctsSocket::SetTimer(const ctsTask& task, TimerCallbackFn func)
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

    // Placed as the first RIO test so g_lifecycleState starts Uninitialized in full-suite runs.
    TEST_METHOD(RioIocp_UninitializedAndStoppedFailFastWithConnAborted)
    {
        const auto stopRio = wil::scope_exit([]() noexcept { ctsTraffic::ShutdownRioIocp(); });

        // Before InitializeRioIocp(): ctsRioIocp must fail immediately with WSAECONNABORTED without running pattern IO.
        {
            Connection connection(WSA_FLAG_REGISTERED_IO);
            ctsRioIocp(connection.m_socket);
            AssertCompleteStateOnce();
            Assert::AreEqual(static_cast<DWORD>(WSAECONNABORTED), g_script->m_completeStateError,
                L"ctsRioIocp before InitializeRioIocp must immediately complete with WSAECONNABORTED");
            Assert::AreEqual(0u, InitiateCount(),
                L"ctsRioIocp before InitializeRioIocp must not call InitiateIo");
        }

        // Transition Running -> Stopped via explicit InitializeRioIocp / ShutdownRioIocp.
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp());
        ctsTraffic::ShutdownRioIocp();

        // After ShutdownRioIocp(): ctsRioIocp must again fail immediately with WSAECONNABORTED without resurrecting.
        delete g_script;
        g_script = new ExecutorScript;
        {
            Connection connection(WSA_FLAG_REGISTERED_IO);
            ctsRioIocp(connection.m_socket);
            AssertCompleteStateOnce();
            Assert::AreEqual(static_cast<DWORD>(WSAECONNABORTED), g_script->m_completeStateError,
                L"ctsRioIocp after ShutdownRioIocp must immediately complete with WSAECONNABORTED");
            Assert::AreEqual(0u, InitiateCount(),
                L"ctsRioIocp after ShutdownRioIocp must not call InitiateIo");
        }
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
            ctsTraffic::ShutdownRioIocp();
            table->RIONotify = notify;
            table->RIOCloseCompletionQueue = g_closeCompletionQueue;
        });

        Assert::AreEqual(static_cast<DWORD>(WSAEINVAL), ctsTraffic::InitializeRioIocp(),
            L"InitializeRioIocp must return the injected RIONotify error directly");
        Assert::AreEqual(1u, g_script->m_rioCompletionQueueCloses, L"close the failed queue only once");

        // After failed InitializeRioIocp(), ctsRioIocp must immediately fail with WSAECONNABORTED without retrying init.
        {
            Connection connection(WSA_FLAG_REGISTERED_IO);
            ctsRioIocp(connection.m_socket);
            AssertCompleteStateOnce();
            Assert::AreEqual(static_cast<DWORD>(WSAECONNABORTED), g_script->m_completeStateError);
            Assert::AreEqual(1u, g_script->m_rioCompletionQueueCloses, L"ctsRioIocp must not attempt lazy re-init");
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
            std::atomic<bool> rejectedTimerRan{false};
            Assert::ExpectException<std::bad_alloc>([&]() {
                WithDelayedSendTimer(connection, delayed, [&]() {
                    ctsRioIocp(connection.m_socket);
                    Assert::AreEqual(size_t{1}, TimerAttemptCount());
                    Assert::AreEqual(size_t{1}, TimerCount());
                    Assert::AreEqual(1u, connection.m_socket->GetPendedIoCount());
                    Assert::AreEqual(size_t{0}, CompletionCount());
                    connection.m_socket->SetTimer(delayed, [&rejectedTimerRan](std::weak_ptr<ctsSocket>, const ctsTask&) noexcept {
                        rejectedTimerRan.store(true, std::memory_order_release);
                    });
                });
            });
            Assert::IsFalse(rejectedTimerRan.load(std::memory_order_acquire), L"the rejected timer callback must not run");
            Assert::AreEqual(size_t{2}, TimerAttemptCount());
            Assert::AreEqual(size_t{0}, TimerCount());
            AssertClosedDelayedSend(connection, delayed);
        });
    }

    TEST_METHOD(RioWithNoOutstandingIoCompletesImmediately)
    {
        const auto stopRio = wil::scope_exit([]() noexcept { ctsTraffic::ShutdownRioIocp(); });
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp());
        Connection connection(WSA_FLAG_REGISTERED_IO);

        ctsRioIocp(connection.m_socket);

        Assert::AreEqual(1u, InitiateCount());
        AssertCompleteStateOnce();
    }

    TEST_METHOD(RioShutdown_UninitializedAndRepeatedCallsAreIdempotent)
    {
        constexpr uint32_t threadCount = 4;
        struct ConcurrentSync
        {
            std::atomic<uint32_t> m_ready{0};
            std::atomic<bool> m_go{false};
            std::atomic<bool> m_abort{false};
            std::array<std::atomic<uint32_t>, threadCount> m_observedCompleteStates{};
            std::array<std::atomic<size_t>, threadCount> m_observedCompletions{};
        };

        const auto runConcurrentShutdowns = [](const std::function<void()>& beforeRelease,
            uint32_t expectedCompleteStates, size_t expectedCompletions) {
            const auto sync = std::make_shared<ConcurrentSync>();
            std::vector<std::thread> threads;
            threads.reserve(threadCount);
            const auto joinThreads = wil::scope_exit([&threads, &sync]() noexcept {
                if (!sync->m_go.load(std::memory_order_acquire))
                {
                    sync->m_abort.store(true, std::memory_order_release);
                    sync->m_go.store(true, std::memory_order_release);
                }
                for (auto& thread : threads)
                {
                    if (thread.joinable())
                    {
                        thread.join();
                    }
                }
            });

            for (uint32_t i = 0; i < threadCount; ++i)
            {
                threads.emplace_back([sync, i]() noexcept {
                    sync->m_ready.fetch_add(1, std::memory_order_acq_rel);
                    while (!sync->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    if (sync->m_abort.load(std::memory_order_acquire))
                    {
                        return;
                    }
                    ctsTraffic::ShutdownRioIocp();
                    sync->m_observedCompleteStates[i].store(CompleteStateCount(), std::memory_order_release);
                    sync->m_observedCompletions[i].store(CompletionCount(), std::memory_order_release);
                });
            }

            while (sync->m_ready.load(std::memory_order_acquire) < threadCount)
            {
                std::this_thread::yield();
            }
            if (beforeRelease)
            {
                beforeRelease();
            }
            sync->m_go.store(true, std::memory_order_release);

            for (auto& thread : threads)
            {
                thread.join();
            }

            for (uint32_t i = 0; i < threadCount; ++i)
            {
                Assert::AreEqual(expectedCompleteStates,
                    sync->m_observedCompleteStates[i].load(std::memory_order_acquire),
                    L"every concurrent ShutdownRioIocp caller must observe all pended sockets completed before returning");
                Assert::AreEqual(expectedCompletions,
                    sync->m_observedCompletions[i].load(std::memory_order_acquire),
                    L"every concurrent ShutdownRioIocp caller must observe all pended completions drained before returning");
            }
        };

        // Uninitialized / already shut down: repeated sequential and concurrent calls must be safe no-ops.
        ctsTraffic::ShutdownRioIocp();
        ctsTraffic::ShutdownRioIocp();
        runConcurrentShutdowns({}, 0u, size_t{0});

        // Initialize RIO into LifecycleState::Running with real pended receives, close the sockets right before
        // releasing concurrent ShutdownRioIocp() callers so they contend on LifecycleState::ShuttingDown,
        // then follow with repeated sequential ShutdownRioIocp() calls.
        Assert::IsTrue(static_cast<bool>(ctsConfig::g_configSettings->rioFunctions), L"RIO extension table available");
        const auto& rio = ctsConfig::g_configSettings->rioFunctions;

        char buffer1[4]{};
        char buffer2[4]{};
        const auto id1 = rio->RIORegisterBuffer(buffer1, sizeof buffer1);
        Assert::IsTrue(id1 != RIO_INVALID_BUFFERID, L"registered first RIO buffer");
        const auto deregister1 = wil::scope_exit([&rio, id1]() noexcept { rio->RIODeregisterBuffer(id1); });

        const auto id2 = rio->RIORegisterBuffer(buffer2, sizeof buffer2);
        Assert::IsTrue(id2 != RIO_INVALID_BUFFERID, L"registered second RIO buffer");
        const auto deregister2 = wil::scope_exit([&rio, id2]() noexcept { rio->RIODeregisterBuffer(id2); });

        // Declared before Connection instances so any failure unwinds sockets before ShutdownRioIocp().
        const auto stopRio = wil::scope_exit([]() noexcept { ctsTraffic::ShutdownRioIocp(); });
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp());
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp()); // idempotent while Running
        {
            Connection conn1(WSA_FLAG_REGISTERED_IO);
            Connection conn2(WSA_FLAG_REGISTERED_IO);
            g_script->m_failOnCompletionError = true;

            auto task1 = FixedSizeReceive(buffer1);
            task1.m_rioBufferid = id1;
            Script({task1}, ctsIoStatus::ContinueIo, false);
            ctsRioIocp(conn1.m_socket);

            auto task2 = FixedSizeReceive(buffer2);
            task2.m_rioBufferid = id2;
            Script({task2}, ctsIoStatus::ContinueIo, false);
            ctsRioIocp(conn2.m_socket);

            Assert::AreEqual(1u, conn1.m_socket->GetPendedIoCount(), L"first RIO receive must be pended before shutdown");
            Assert::AreEqual(1u, conn2.m_socket->GetPendedIoCount(), L"second RIO receive must be pended before shutdown");
            Assert::AreEqual(0u, CompleteStateCount(), L"CompleteState must not fire while RIO receives remain pended");

            // Invoke concurrent shutdowns FIRST while LifecycleState::Running; close sockets right before releasing
            // the barrier so ShutdownRioIocp()'s closed-socket precondition holds while active drain work contends callers.
            runConcurrentShutdowns([&conn1, &conn2]() noexcept {
                conn1.m_socket->CloseSocket();
                conn2.m_socket->CloseSocket();
            }, 2u, size_t{2});

            Assert::AreEqual(0u, conn1.m_socket->GetPendedIoCount(), L"concurrent ShutdownRioIocp must drain first socket");
            Assert::AreEqual(0u, conn2.m_socket->GetPendedIoCount(), L"concurrent ShutdownRioIocp must drain second socket");
            Assert::AreEqual(1l, conn1.m_socket.use_count(), L"concurrent ShutdownRioIocp must release first RioSocketContext");
            Assert::AreEqual(1l, conn2.m_socket.use_count(), L"concurrent ShutdownRioIocp must release second RioSocketContext");
            for (size_t i = 0; i < 2; ++i)
            {
                const auto completion = CompletionAt(i);
                Assert::AreNotEqual(0u, completion.m_status, L"aborted RIO receive must report nonzero status");
                Assert::AreEqual(0u, completion.m_bytes, L"aborted RIO receive must transfer zero bytes");
            }
        }

        // Follow with repeated sequential shutdowns after returning to Stopped, and verify ctsRioIocp fails fast.
        ctsTraffic::ShutdownRioIocp();
        ctsTraffic::ShutdownRioIocp();

        delete g_script;
        g_script = new ExecutorScript;
        {
            Connection postShutdown(WSA_FLAG_REGISTERED_IO);
            ctsRioIocp(postShutdown.m_socket);
            AssertCompleteStateOnce();
            Assert::AreEqual(static_cast<DWORD>(WSAECONNABORTED), g_script->m_completeStateError,
                L"ctsRioIocp after ShutdownRioIocp must immediately complete with WSAECONNABORTED");
            Assert::AreEqual(0u, InitiateCount());
        }
    }

    TEST_METHOD(RioShutdown_DrainsAbortedPendingReceivesAndAllowsCleanReinitialization)
    {
        Assert::IsTrue(static_cast<bool>(ctsConfig::g_configSettings->rioFunctions), L"RIO extension table available");
        const auto& rio = ctsConfig::g_configSettings->rioFunctions;

        char buffer1[4]{};
        char buffer2[4]{};
        const auto id1 = rio->RIORegisterBuffer(buffer1, sizeof buffer1);
        Assert::IsTrue(id1 != RIO_INVALID_BUFFERID, L"registered first RIO buffer");
        const auto deregister1 = wil::scope_exit([&rio, id1]() noexcept { rio->RIODeregisterBuffer(id1); });

        const auto id2 = rio->RIORegisterBuffer(buffer2, sizeof buffer2);
        Assert::IsTrue(id2 != RIO_INVALID_BUFFERID, L"registered second RIO buffer");
        const auto deregister2 = wil::scope_exit([&rio, id2]() noexcept { rio->RIODeregisterBuffer(id2); });

        // Declared before Connection instances so any failure unwinds sockets before ShutdownRioIocp().
        const auto stopRio = wil::scope_exit([]() noexcept { ctsTraffic::ShutdownRioIocp(); });
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp());
        {
            Connection conn1(WSA_FLAG_REGISTERED_IO);
            Connection conn2(WSA_FLAG_REGISTERED_IO);

            g_script->m_failOnCompletionError = true;

            auto task1 = FixedSizeReceive(buffer1);
            task1.m_rioBufferid = id1;
            Script({task1}, ctsIoStatus::ContinueIo, false);
            ctsRioIocp(conn1.m_socket);

            auto task2 = FixedSizeReceive(buffer2);
            task2.m_rioBufferid = id2;
            Script({task2}, ctsIoStatus::ContinueIo, false);
            ctsRioIocp(conn2.m_socket);

            Assert::AreEqual(1u, conn1.m_socket->GetPendedIoCount(), L"first RIO receive must be pended before close");
            Assert::AreEqual(1u, conn2.m_socket->GetPendedIoCount(), L"second RIO receive must be pended before close");
            Assert::AreEqual(0u, CompleteStateCount(), L"CompleteState must not fire while RIO receives remain pended");

            // Precondition: close all RIO sockets first, then immediately invoke ShutdownRioIocp() so
            // ShutdownRioIocp() itself must drain aborted completions, release RioSocketContext references, and join workers.
            conn1.m_socket->CloseSocket();
            conn2.m_socket->CloseSocket();
            ctsTraffic::ShutdownRioIocp();

            Assert::AreEqual(0u, conn1.m_socket->GetPendedIoCount(), L"ShutdownRioIocp must drain first socket's pended RIO I/O");
            Assert::AreEqual(0u, conn2.m_socket->GetPendedIoCount(), L"ShutdownRioIocp must drain second socket's pended RIO I/O");
            Assert::AreEqual(1l, conn1.m_socket.use_count(), L"ShutdownRioIocp must release first RioSocketContext's ctsSocket reference");
            Assert::AreEqual(1l, conn2.m_socket.use_count(), L"ShutdownRioIocp must release second RioSocketContext's ctsSocket reference");
            Assert::AreEqual(2u, CompleteStateCount(), L"both aborted RIO sockets must fire CompleteState before ShutdownRioIocp returns");
            Assert::AreEqual(0u, g_script->m_ioCountAtCompleteState, L"pended IO count must be zero at CompleteState");
            Assert::AreEqual(size_t{2}, CompletionCount(), L"both aborted RIO receives must complete");
            for (size_t i = 0; i < 2; ++i)
            {
                const auto completion = CompletionAt(i);
                Assert::AreNotEqual(0u, completion.m_status, L"aborted RIO receive must report a nonzero error status");
                Assert::AreEqual(0u, completion.m_bytes, L"aborted RIO receive must transfer zero bytes");
            }
        }

        // Calling ctsRioIocp() while Stopped must immediately fail with WSAECONNABORTED without resurrecting.
        delete g_script;
        g_script = new ExecutorScript;
        {
            Connection stoppedConn(WSA_FLAG_REGISTERED_IO);
            ctsRioIocp(stoppedConn.m_socket);
            AssertCompleteStateOnce();
            Assert::AreEqual(static_cast<DWORD>(WSAECONNABORTED), g_script->m_completeStateError,
                L"ctsRioIocp after ShutdownRioIocp must complete immediately with WSAECONNABORTED");
            Assert::AreEqual(0u, InitiateCount());
        }

        // Subsequent explicit InitializeRioIocp() + ctsRioIocp() in the same process must cleanly re-initialize and complete a real RIO transfer.
        delete g_script;
        g_script = new ExecutorScript;
        char retryBuffer[4] = {'A'};
        WithRioBuffer(retryBuffer, sizeof retryBuffer, [&](const Connection& retry, RIO_BUFFERID retryId) {
            auto task = FixedSizeReceive(retryBuffer);
            task.m_rioBufferid = retryId;
            AssertFixedSizeReceiveWaits(retry, task, ctsRioIocp);
            Assert::AreEqual(0ul, g_script->m_completeStateError);
        });
    }

    CTS_STRESS_TEST_METHOD(RioShutdown_ConcurrentEntrantsRacingShutdownCompleteCleanly)
    {
        Assert::IsTrue(static_cast<bool>(ctsConfig::g_configSettings->rioFunctions), L"RIO extension table available");
        const auto& rio = ctsConfig::g_configSettings->rioFunctions;

        char buffer1[4]{};
        char buffer2[4]{};
        const auto id1 = rio->RIORegisterBuffer(buffer1, sizeof buffer1);
        Assert::IsTrue(id1 != RIO_INVALID_BUFFERID, L"registered first RIO buffer");
        const auto deregister1 = wil::scope_exit([&rio, id1]() noexcept { rio->RIODeregisterBuffer(id1); });

        const auto id2 = rio->RIORegisterBuffer(buffer2, sizeof buffer2);
        Assert::IsTrue(id2 != RIO_INVALID_BUFFERID, L"registered second RIO buffer");
        const auto deregister2 = wil::scope_exit([&rio, id2]() noexcept { rio->RIODeregisterBuffer(id2); });

        struct RaceSync
        {
            std::atomic<uint32_t> m_ready{0};
            std::atomic<bool> m_go{false};
            std::atomic<bool> m_abort{false};
        };

        // Declared before per-round connections so any failure unwinds sockets before ShutdownRioIocp().
        const auto stopRio = wil::scope_exit([]() noexcept { ctsTraffic::ShutdownRioIocp(); });

        const uint32_t roundCount = ctsUnitTest::StressIterations(10);
        constexpr uint32_t closedEntrantCount = 2;
        constexpr uint32_t openEntrantCount = 2;
        constexpr uint32_t totalThreads = 1 + closedEntrantCount + openEntrantCount;

        for (uint32_t round = 0; round < roundCount; ++round)
        {
            delete g_script;
            g_script = new ExecutorScript;

            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp());
            {
                Connection activeConn1(WSA_FLAG_REGISTERED_IO);
                Connection activeConn2(WSA_FLAG_REGISTERED_IO);
                g_script->m_failOnCompletionError = true;

                auto task1 = FixedSizeReceive(buffer1);
                task1.m_rioBufferid = id1;
                Script({task1}, ctsIoStatus::ContinueIo, false);
                ctsRioIocp(activeConn1.m_socket);

                auto task2 = FixedSizeReceive(buffer2);
                task2.m_rioBufferid = id2;
                Script({task2}, ctsIoStatus::ContinueIo, false);
                ctsRioIocp(activeConn2.m_socket);

                Assert::AreEqual(1u, activeConn1.m_socket->GetPendedIoCount(), L"first active RIO receive must be pended");
                Assert::AreEqual(1u, activeConn2.m_socket->GetPendedIoCount(), L"second active RIO receive must be pended");
                Assert::AreEqual(0u, CompleteStateCount(), L"active RIO receives must remain pended before race");

                // Prepare racing entrants that can never leave an unclosed pended RIO receive hanging:
                // - openEntrants have an open RIO socket while g_script->m_tasks is empty (0 pended IO if Running/Uninitialized,
                //   or WSAECONNABORTED if ShuttingDown);
                // - closedEntrants have INVALID_SOCKET (always WSAECONNABORTED with 0 pended IO in every lifecycle state).
                Connection openEntrant1(WSA_FLAG_REGISTERED_IO);
                Connection openEntrant2(WSA_FLAG_REGISTERED_IO);
                std::array<std::shared_ptr<ctsSocket>, closedEntrantCount> closedEntrants;
                for (auto& sock : closedEntrants)
                {
                    sock = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
                    sock->SetIoPattern();
                }

                const auto sync = std::make_shared<RaceSync>();
                std::vector<std::thread> threads;
                threads.reserve(totalThreads);
                const auto joinThreads = wil::scope_exit([&threads, &sync]() noexcept {
                    if (!sync->m_go.load(std::memory_order_acquire))
                    {
                        sync->m_abort.store(true, std::memory_order_release);
                        sync->m_go.store(true, std::memory_order_release);
                    }
                    for (auto& thread : threads)
                    {
                        if (thread.joinable())
                        {
                            thread.join();
                        }
                    }
                });

                threads.emplace_back([sync]() noexcept {
                    sync->m_ready.fetch_add(1, std::memory_order_acq_rel);
                    while (!sync->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    if (sync->m_abort.load(std::memory_order_acquire))
                    {
                        return;
                    }
                    ctsTraffic::ShutdownRioIocp();
                });

                const std::array<std::weak_ptr<ctsSocket>, closedEntrantCount + openEntrantCount> entrantWeaks{
                    closedEntrants[0],
                    closedEntrants[1],
                    openEntrant1.m_socket,
                    openEntrant2.m_socket
                };

                for (const auto& weakSocket : entrantWeaks)
                {
                    threads.emplace_back([sync, weakSocket]() noexcept {
                        sync->m_ready.fetch_add(1, std::memory_order_acq_rel);
                        while (!sync->m_go.load(std::memory_order_acquire))
                        {
                            std::this_thread::yield();
                        }
                        if (sync->m_abort.load(std::memory_order_acquire))
                        {
                            return;
                        }
                        ctsRioIocp(weakSocket);
                    });
                }

                while (sync->m_ready.load(std::memory_order_acquire) < totalThreads)
                {
                    std::this_thread::yield();
                }

                // Satisfy ShutdownRioIocp()'s closed-socket precondition immediately before releasing the race.
                activeConn1.m_socket->CloseSocket();
                activeConn2.m_socket->CloseSocket();
                sync->m_go.store(true, std::memory_order_release);

                for (auto& thread : threads)
                {
                    thread.join();
                }

                // Clean up idempotently after the race completes.
                ctsTraffic::ShutdownRioIocp();

                Assert::AreEqual(0u, activeConn1.m_socket->GetPendedIoCount());
                Assert::AreEqual(0u, activeConn2.m_socket->GetPendedIoCount());
                Assert::AreEqual(1l, activeConn1.m_socket.use_count(), L"first active socket leaked RioSocketContext reference");
                Assert::AreEqual(1l, activeConn2.m_socket.use_count(), L"second active socket leaked RioSocketContext reference");
                Assert::AreEqual(0u, openEntrant1.m_socket->GetPendedIoCount());
                Assert::AreEqual(0u, openEntrant2.m_socket->GetPendedIoCount());
                Assert::AreEqual(1l, openEntrant1.m_socket.use_count(), L"first open entrant leaked RioSocketContext reference");
                Assert::AreEqual(1l, openEntrant2.m_socket.use_count(), L"second open entrant leaked RioSocketContext reference");
                for (const auto& sock : closedEntrants)
                {
                    Assert::AreEqual(0u, sock->GetPendedIoCount());
                    Assert::AreEqual(1l, sock.use_count(), L"closed entrant leaked RioSocketContext reference");
                }

                Assert::AreEqual(size_t{2}, CompletionCount(), L"only the two pended active receives must complete");
                for (size_t i = 0; i < 2; ++i)
                {
                    const auto completion = CompletionAt(i);
                    Assert::AreNotEqual(0u, completion.m_status, L"aborted active receive must report nonzero status");
                    Assert::AreEqual(0u, completion.m_bytes, L"aborted active receive must transfer zero bytes");
                }

                const auto records = CompleteStateRecords();
                Assert::AreEqual(size_t{2 + closedEntrantCount + openEntrantCount}, records.size(),
                    L"every active and racing entrant socket must call CompleteState exactly once");

                const auto findUniqueRecord = [&records](const ctsSocket* target) -> ExecutorScript::CompleteStateRecord {
                    size_t matches = 0;
                    ExecutorScript::CompleteStateRecord found{};
                    for (const auto& rec : records)
                    {
                        if (rec.m_socket == target)
                        {
                            found = rec;
                            ++matches;
                        }
                    }
                    Assert::AreEqual(size_t{1}, matches, L"socket must complete exactly once");
                    Assert::AreEqual(0u, found.m_ioCount, L"pended IO count must be zero at CompleteState");
                    return found;
                };

                Assert::AreNotEqual(0ul, findUniqueRecord(activeConn1.m_socket.get()).m_error,
                    L"first aborted active socket must complete with nonzero error");
                Assert::AreNotEqual(0ul, findUniqueRecord(activeConn2.m_socket.get()).m_error,
                    L"second aborted active socket must complete with nonzero error");
                for (const auto& sock : closedEntrants)
                {
                    Assert::AreEqual(static_cast<DWORD>(WSAECONNABORTED), findUniqueRecord(sock.get()).m_error,
                        L"closed racing entrant must complete with WSAECONNABORTED");
                }
                for (const auto* openSock : {openEntrant1.m_socket.get(), openEntrant2.m_socket.get()})
                {
                    const DWORD err = findUniqueRecord(openSock).m_error;
                    Assert::IsTrue(
                        static_cast<DWORD>(NO_ERROR) == err || static_cast<DWORD>(WSAECONNABORTED) == err,
                        L"open no-IO racing entrant must complete with NO_ERROR (Running) or WSAECONNABORTED (ShuttingDown/Stopped)");
                }
            }
        }

        // Verify a real RIO transfer succeeds cleanly after all racing shutdown rounds.
        delete g_script;
        g_script = new ExecutorScript;
        char retryBuffer[4] = {'A'};
        WithRioBuffer(retryBuffer, sizeof retryBuffer, [&retryBuffer](const Connection& retry, RIO_BUFFERID retryId) {
            auto task = FixedSizeReceive(retryBuffer);
            task.m_rioBufferid = retryId;
            AssertFixedSizeReceiveWaits(retry, task, ctsRioIocp);
            Assert::AreEqual(0ul, g_script->m_completeStateError);
        });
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

    TEST_METHOD(ReadWriteNullIocpThreadpoolAbortsAndStopsOnContinueIo)
    {
        AssertNullIocpBehavior(ctsReadWriteIocp, ctsIoStatus::ContinueIo, WSAECONNABORTED);
    }

    TEST_METHOD(ReadWriteNullIocpThreadpoolPreservesCompletedIoStatus)
    {
        AssertNullIocpBehavior(ctsReadWriteIocp, ctsIoStatus::CompletedIo, NO_ERROR);
    }

    TEST_METHOD(ReadWriteNullIocpThreadpoolPreservesFailedIoPatternError)
    {
        AssertNullIocpBehavior(ctsReadWriteIocp, ctsIoStatus::FailedIo, WSAENOBUFS);
    }

    TEST_METHOD(SendRecvNullIocpThreadpoolAbortsAndStopsOnContinueIo)
    {
        AssertNullIocpBehavior(ctsSendRecvIocp, ctsIoStatus::ContinueIo, WSAECONNABORTED);
    }

    TEST_METHOD(SendRecvNullIocpThreadpoolPreservesCompletedIoStatus)
    {
        AssertNullIocpBehavior(ctsSendRecvIocp, ctsIoStatus::CompletedIo, NO_ERROR);
    }

    TEST_METHOD(SendRecvNullIocpThreadpoolPreservesFailedIoPatternError)
    {
        AssertNullIocpBehavior(ctsSendRecvIocp, ctsIoStatus::FailedIo, WSAENOBUFS);
    }

    TEST_METHOD(ReadWriteInlineIocp_SynchronousWriteFileCompletesInlineAndDrains)
    {
        const auto savedOptions = ctsConfig::g_configSettings->Options;
        const auto restoreOptions = wil::scope_exit([&savedOptions]() noexcept {
            ctsConfig::g_configSettings->Options = savedOptions;
        });
        ctsConfig::g_configSettings->Options = savedOptions | ctsConfig::OptionType::HandleInlineIocp;

        Connection connection(0, true);
        char sendBuffer[40]{};
        std::memset(sendBuffer, '!', sizeof sendBuffer);
        constexpr char payload[] = "InlineWriteFilePayload0123456789";
        static_assert(sizeof(payload) - 1 == 32);
        std::memcpy(sendBuffer + 4, payload, 32);

        const ctsTask sendTask{
            .m_buffer = sendBuffer,
            .m_bufferLength = 32,
            .m_bufferOffset = 4,
            .m_ioAction = ctsTaskAction::Send,
            .m_bufferType = ctsTask::BufferType::Static,
            .m_trackIo = true
        };
        Script({sendTask}, ctsIoStatus::CompletedIo, false);

        ctsReadWriteIocp(connection.m_socket);

        Assert::AreEqual(size_t{1}, CompletionCount(),
            L"small loopback WriteFile with HandleInlineIocp must complete synchronously inline");
        const auto completion = CompletionAt(0);
        AssertSameTask(sendTask, completion.m_task);
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), completion.m_status);
        Assert::AreEqual(32u, completion.m_bytes);
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount(), L"inline WriteFile must decrement IO count");
        AssertCompleteStateOnce();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), g_script->m_completeStateError);

        char peerReceived[32]{};
        RecvExact(connection.m_peer.get(), peerReceived, sizeof peerReceived);
        Assert::IsTrue(std::memcmp(peerReceived, payload, sizeof peerReceived) == 0,
            L"peer must receive exact WriteFile payload from buffer offset");

        DrainConnectionIocp(connection);
    }

    TEST_METHOD(ReadWriteInlineIocp_SynchronousReadFileCompletesInlineAndDrains)
    {
        const auto savedOptions = ctsConfig::g_configSettings->Options;
        const auto restoreOptions = wil::scope_exit([&savedOptions]() noexcept {
            ctsConfig::g_configSettings->Options = savedOptions;
        });
        ctsConfig::g_configSettings->Options = savedOptions | ctsConfig::OptionType::HandleInlineIocp;

        Connection connection(0, true);
        constexpr char payload[] = "InlineReadFilePayload_9876543210";
        static_assert(sizeof(payload) - 1 == 32);
        Assert::AreEqual(32, send(connection.m_peer.get(), payload, 32, 0), L"fixture: pre-fill peer send");
        {
            const auto locked = connection.m_socket->AcquireSocketLock();
            WaitUntilReadable(locked.GetSocket());
        }

        char recvBuffer[40]{};
        std::memset(recvBuffer, '#', sizeof recvBuffer);
        const ctsTask recvTask{
            .m_buffer = recvBuffer,
            .m_bufferLength = 32,
            .m_bufferOffset = 4,
            .m_ioAction = ctsTaskAction::Recv,
            .m_bufferType = ctsTask::BufferType::Static,
            .m_trackIo = true
        };
        Script({recvTask}, ctsIoStatus::CompletedIo, false);

        ctsReadWriteIocp(connection.m_socket);

        Assert::AreEqual(size_t{1}, CompletionCount(),
            L"pre-filled loopback ReadFile with HandleInlineIocp must complete synchronously inline");
        const auto completion = CompletionAt(0);
        AssertSameTask(recvTask, completion.m_task);
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), completion.m_status);
        Assert::AreEqual(32u, completion.m_bytes);
        Assert::IsTrue(std::memcmp(recvBuffer, "####", 4) == 0, L"leading sentinel bytes must remain untouched");
        Assert::IsTrue(std::memcmp(recvBuffer + 4, payload, 32) == 0, L"ReadFile must populate exact payload at offset");
        Assert::IsTrue(std::memcmp(recvBuffer + 36, "####", 4) == 0, L"trailing sentinel bytes must remain untouched");
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount(), L"inline ReadFile must decrement IO count");
        AssertCompleteStateOnce();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), g_script->m_completeStateError);

        DrainConnectionIocp(connection);
    }

    TEST_METHOD(ReadWriteInlineIocp_SynchronousReadFileEofCompletesInlineWithZeroBytes)
    {
        const auto savedOptions = ctsConfig::g_configSettings->Options;
        const auto restoreOptions = wil::scope_exit([&savedOptions]() noexcept {
            ctsConfig::g_configSettings->Options = savedOptions;
        });
        ctsConfig::g_configSettings->Options = savedOptions | ctsConfig::OptionType::HandleInlineIocp;

        Connection connection(0, true);
        Assert::AreEqual(0, shutdown(connection.m_peer.get(), SD_SEND), L"fixture: peer graceful FIN");
        {
            const auto locked = connection.m_socket->AcquireSocketLock();
            WaitUntilReadable(locked.GetSocket());
        }

        char recvBuffer[32]{};
        const ctsTask recvTask{
            .m_buffer = recvBuffer,
            .m_bufferLength = sizeof recvBuffer,
            .m_bufferOffset = 0,
            .m_ioAction = ctsTaskAction::Recv,
            .m_bufferType = ctsTask::BufferType::Static,
            .m_trackIo = true
        };
        Script({recvTask}, ctsIoStatus::CompletedIo, false);

        ctsReadWriteIocp(connection.m_socket);

        Assert::AreEqual(size_t{1}, CompletionCount(),
            L"buffered FIN ReadFile with HandleInlineIocp must complete synchronously inline");
        const auto completion = CompletionAt(0);
        AssertSameTask(recvTask, completion.m_task);
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), completion.m_status);
        Assert::AreEqual(0u, completion.m_bytes);
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount());
        AssertCompleteStateOnce();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), g_script->m_completeStateError);

        DrainConnectionIocp(connection);
    }

    TEST_METHOD(ReadWriteSynchronousFailureAfterPeerResetIsReportedAsWinsockConnReset)
    {
        for (const auto action : {ctsTaskAction::Recv, ctsTaskAction::Send})
        {
            // the script records completions for the whole test method: start each pass clean
            delete g_script;
            g_script = new ExecutorScript;

            Connection connection(0, true);
            const linger rudeClose{.l_onoff = 1, .l_linger = 0};
            Assert::AreEqual(0, setsockopt(connection.m_peer.get(), SOL_SOCKET, SO_LINGER,
                reinterpret_cast<const char*>(&rudeClose), sizeof rudeClose), L"fixture: SO_LINGER 0");
            connection.m_peer.reset();
            {
                // the RST makes the socket readable (the receive fails)
                const auto locked = connection.m_socket->AcquireSocketLock();
                WaitUntilReadable(locked.GetSocket());
            }

            char buffer[16]{};
            const ctsTask task{
                .m_buffer = buffer,
                .m_bufferLength = sizeof buffer,
                .m_bufferOffset = 0,
                .m_ioAction = action,
                .m_bufferType = ctsTask::BufferType::Static,
                .m_trackIo = true
            };
            Script({task}, ctsIoStatus::CompletedIo, false);

            ctsReadWriteIocp(connection.m_socket);

            // ReadFile/WriteFile fail synchronously with ERROR_NETNAME_DELETED (64): the pattern only
            // recognizes the Winsock form, exactly as the overlapped completion path reports it
            Assert::AreEqual(size_t{1}, CompletionCount());
            Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), CompletionAt(0).m_status,
                action == ctsTaskAction::Recv ? L"ReadFile" : L"WriteFile");
            Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount());
            AssertCompleteStateOnce();
            DrainConnectionIocp(connection);
        }
    }

    TEST_METHOD(ReadWriteInlineIocp_ChainedSendAndRecvContinueIoCompletesAndDrains)
    {
        const auto savedOptions = ctsConfig::g_configSettings->Options;
        const auto restoreOptions = wil::scope_exit([&savedOptions]() noexcept {
            ctsConfig::g_configSettings->Options = savedOptions;
        });
        ctsConfig::g_configSettings->Options = savedOptions | ctsConfig::OptionType::HandleInlineIocp;

        Connection connection(0, true);
        constexpr char peerToClient[] = "PeerToClient16B!";
        static_assert(sizeof(peerToClient) - 1 == 16);
        Assert::AreEqual(16, send(connection.m_peer.get(), peerToClient, 16, 0), L"fixture: pre-fill peer send");
        {
            const auto locked = connection.m_socket->AcquireSocketLock();
            WaitUntilReadable(locked.GetSocket());
        }

        char sendBuffer[24]{};
        constexpr char clientToPeer[] = "ClientToPeer_24BytesData";
        static_assert(sizeof(clientToPeer) - 1 == 24);
        std::memcpy(sendBuffer, clientToPeer, 24);

        char recvBuffer[16]{};
        const ctsTask sendTask{
            .m_buffer = sendBuffer,
            .m_bufferLength = 24,
            .m_bufferOffset = 0,
            .m_ioAction = ctsTaskAction::Send,
            .m_bufferType = ctsTask::BufferType::Static,
            .m_trackIo = true
        };
        const ctsTask recvTask{
            .m_buffer = recvBuffer,
            .m_bufferLength = 16,
            .m_bufferOffset = 0,
            .m_ioAction = ctsTaskAction::Recv,
            .m_bufferType = ctsTask::BufferType::Static,
            .m_trackIo = true
        };
        Script({sendTask, recvTask}, ctsIoStatus::ContinueIo, false);

        ctsReadWriteIocp(connection.m_socket);

        Assert::AreEqual(size_t{2}, CompletionCount(), L"both chained inline tasks must complete before returning");
        Assert::AreEqual(3u, InitiateCount(), L"ContinueIo must poll once more until pattern returns None");
        AssertSameTask(sendTask, CompletionAt(0).m_task);
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), CompletionAt(0).m_status);
        Assert::AreEqual(24u, CompletionAt(0).m_bytes);
        AssertSameTask(recvTask, CompletionAt(1).m_task);
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), CompletionAt(1).m_status);
        Assert::AreEqual(16u, CompletionAt(1).m_bytes);
        Assert::IsTrue(std::memcmp(recvBuffer, peerToClient, 16) == 0);
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount());
        AssertCompleteStateOnce();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), g_script->m_completeStateError);

        char peerReceived[24]{};
        RecvExact(connection.m_peer.get(), peerReceived, sizeof peerReceived);
        Assert::IsTrue(std::memcmp(peerReceived, clientToPeer, sizeof peerReceived) == 0);

        DrainConnectionIocp(connection);
    }

    TEST_METHOD(ReadWriteInlineIocp_FailedIoStopsLoopAndReportsPatternError)
    {
        const auto savedOptions = ctsConfig::g_configSettings->Options;
        const auto restoreOptions = wil::scope_exit([&savedOptions]() noexcept {
            ctsConfig::g_configSettings->Options = savedOptions;
        });
        ctsConfig::g_configSettings->Options = savedOptions | ctsConfig::OptionType::HandleInlineIocp;

        Connection connection(0, true);
        constexpr char peerToClient[] = "FailOnInlineRecv";
        static_assert(sizeof(peerToClient) - 1 == 16);
        Assert::AreEqual(16, send(connection.m_peer.get(), peerToClient, 16, 0), L"fixture: pre-fill peer send");
        {
            const auto locked = connection.m_socket->AcquireSocketLock();
            WaitUntilReadable(locked.GetSocket());
        }

        char recvBuffer[16]{};
        char sendBuffer[24]{};
        std::memset(sendBuffer, 'X', sizeof sendBuffer);
        const ctsTask recvTask{
            .m_buffer = recvBuffer,
            .m_bufferLength = 16,
            .m_bufferOffset = 0,
            .m_ioAction = ctsTaskAction::Recv,
            .m_bufferType = ctsTask::BufferType::Static,
            .m_trackIo = true
        };
        const ctsTask followOnSend{
            .m_buffer = sendBuffer,
            .m_bufferLength = 24,
            .m_bufferOffset = 0,
            .m_ioAction = ctsTaskAction::Send,
            .m_bufferType = ctsTask::BufferType::Static,
            .m_trackIo = true
        };
        Script({recvTask, followOnSend}, ctsIoStatus::FailedIo, false);

        ctsReadWriteIocp(connection.m_socket);

        Assert::AreEqual(size_t{1}, CompletionCount(), L"only the inline recv task should complete before stopping");
        Assert::AreEqual(1u, InitiateCount(), L"FailedIo must stop initiating follow-on tasks");
        AssertSameTask(recvTask, CompletionAt(0).m_task);
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), CompletionAt(0).m_status);
        Assert::AreEqual(16u, CompletionAt(0).m_bytes);
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount());
        AssertCompleteStateOnce();
        Assert::AreEqual(static_cast<DWORD>(WSAENOBUFS), g_script->m_completeStateError,
            L"CompleteState must receive pattern error when inline completion returns FailedIo");
        connection.AssertPeerReceivedNothing();

        DrainConnectionIocp(connection);
    }

    TEST_METHOD(ReadWriteInlineIocpOff_SynchronousWriteFileCompletesViaIocpCallback)
    {
        const auto savedOptions = ctsConfig::g_configSettings->Options;
        const auto restoreOptions = wil::scope_exit([&savedOptions]() noexcept {
            ctsConfig::g_configSettings->Options = savedOptions;
        });
        ctsConfig::g_configSettings->Options = savedOptions & ~ctsConfig::OptionType::HandleInlineIocp;

        Connection connection(0, false);
        char sendBuffer[32]{};
        constexpr char payload[] = "IocpCallbackWriteFilePayload0123";
        static_assert(sizeof(payload) - 1 == 32);
        std::memcpy(sendBuffer, payload, 32);

        const ctsTask sendTask{
            .m_buffer = sendBuffer,
            .m_bufferLength = 32,
            .m_bufferOffset = 0,
            .m_ioAction = ctsTaskAction::Send,
            .m_bufferType = ctsTask::BufferType::Static,
            .m_trackIo = true
        };
        Script({sendTask}, ctsIoStatus::CompletedIo, false);

        ctsReadWriteIocp(connection.m_socket);

        const auto completion = WaitForCompletion(0);
        AssertSameTask(sendTask, completion.m_task);
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), completion.m_status);
        Assert::AreEqual(32u, completion.m_bytes);
        WaitForCompleteState();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), g_script->m_completeStateError);
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount());

        char peerReceived[32]{};
        RecvExact(connection.m_peer.get(), peerReceived, sizeof peerReceived);
        Assert::IsTrue(std::memcmp(peerReceived, payload, sizeof peerReceived) == 0);

        DrainConnectionIocp(connection);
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

        explicit Connection(DWORD socketFlags = 0, bool enableInlineIocp = false)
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
            if (enableInlineIocp)
            {
                Assert::IsTrue(
                    FALSE != SetFileCompletionNotificationModes(
                        reinterpret_cast<HANDLE>(client.get()), // NOLINT(performance-no-int-to-ptr)
                        FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                    L"fixture: SetFileCompletionNotificationModes(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)");
            }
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
        const auto restoreReceive = wil::scope_exit([table]() noexcept { table->RIOReceive = g_receive; });
        const auto stopRio = wil::scope_exit([]() noexcept { ctsTraffic::ShutdownRioIocp(); });
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp());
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

    static std::vector<ExecutorScript::CompleteStateRecord> CompleteStateRecords()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        return g_script->m_completeStateRecords;
    }

    // invokes a recorded timer callback on this thread, as the timer would
    static void FireTimer(size_t index, const std::shared_ptr<ctsSocket>& socket)
    {
        ExecutorScript::Timer timer;
        {
            const auto lock = std::scoped_lock(g_script->m_lock);
            timer = std::move(g_script->m_timers.at(index));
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

    static void AssertNullIocpBehavior(
        void (*executor)(const std::weak_ptr<ctsSocket>&) noexcept,
        ctsIoStatus completeResult,
        DWORD expectedCompleteStateError)
    {
        Connection connection;
        ctsTask first = DelayedSend(connection);
        first.m_timeOffsetMilliseconds = 0;
        ctsTask second = first;
        Script({first, second}, completeResult, false);
        {
            const auto lock = std::scoped_lock(g_script->m_lock);
            g_script->m_returnNullIocp = true;
        }

        executor(connection.m_socket);

        AssertReturnedOnceWithError(first);
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNABORTED), CompletionAt(0).m_status);
        Assert::AreEqual(1u, InitiateCount(), L"null IOCP must stop initiating follow-on tasks");
        Assert::AreEqual(0u, connection.m_socket->GetPendedIoCount(), L"IO count back to 0");
        AssertCompleteStateOnce();
        Assert::AreEqual(expectedCompleteStateError, g_script->m_completeStateError);
        connection.AssertPeerReceivedNothing();
    }

    static void WaitUntilReadable(SOCKET sock)
    {
        fd_set readSet{};
        FD_SET(sock, &readSet);
        constexpr timeval timeout{.tv_sec = 5, .tv_usec = 0};
        const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
        Assert::AreEqual(1, ready, L"fixture: expected socket to become readable before ReadFile");
    }

    static void RecvExact(SOCKET sock, char* buffer, int length)
    {
        const DWORD timeoutMs = 5000;
        Assert::AreEqual(0, setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof timeoutMs),
            L"fixture: SO_RCVTIMEO");
        int received = 0;
        while (received < length)
        {
            const int n = recv(sock, buffer + received, length - received, 0);
            Assert::IsTrue(n > 0, L"fixture: expected peer to receive full payload");
            received += n;
        }
    }

    static void DrainConnectionIocp(const Connection& connection)
    {
        const auto tpIocp = connection.m_socket->GetIocpThreadpool();
        connection.m_socket->CloseSocket();
        if (tpIocp)
        {
            tpIocp->drain();
        }
    }

    static void AssertCompleteStateOnce()
    {
        const auto lock = std::scoped_lock(g_script->m_lock);
        Assert::AreEqual(1u, g_script->m_completeStateCount, L"CompleteState runs exactly once");
        Assert::AreEqual(0u, g_script->m_ioCountAtCompleteState, L"CompleteState runs only when the IO count is 0");
    }
};
}
