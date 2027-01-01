/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <array>
#include <memory>
#include <tuple>
#include <utility>
#include <vector>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
#include <ctPendingCounter.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsSocket.h"
#include "ctsIOTask.hpp"
#include "ctsTCPFunctions.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>
#include <wil/resource.h>

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic { namespace Rioiocp
    {
        //
        // constants for everything related to ctsRioIocp
        //
        constexpr uint32_t c_rioResultArrayLength = 20;
        constexpr ULONG_PTR c_exitCompletionKey = 0xffffffff;

        namespace
        {
            // Functor lifecycle state machine (guarded by g_lifecycleLock):
            //   Inactive -> Running (InitializeRioIocp; rolls back via DeleteAllCompletionQueues on error)
            //   Running  -> ShuttingDown -> Inactive (ShutdownRioIocp; drains g_activeContexts + workers)
            // InitializeRioIocp / ShutdownRioIocp must be called serially from one thread; observing
            // ShuttingDown on entry means a concurrent caller, which fails fast. A sequential
            // re-initialization after a completed shutdown is valid.
            enum class LifecycleState : uint8_t
            {
                Inactive,
                Running,
                ShuttingDown
            };
        }

        //
        // forward-declaring CQ-functions leveraging the below variables
        //
        static uint32_t MakeRoomInCq(uint32_t newSlots) noexcept;
        static void ReleaseRoomInCompletionQueue(uint32_t slots) noexcept;
        static uint32_t DequeFromCompletionQueue(_Out_writes_(c_rioResultArrayLength) RIORESULT* rioResults) noexcept;
        static void DeleteAllCompletionQueues() noexcept;
        //
        // Forward-declaring the IOCP threadpool function
        //
        static DWORD WINAPI RioIocpThreadProc(LPVOID) noexcept; // NOLINT(bugprone-exception-escape)

        //
        // Lock hierarchy (strict DAG):
        //   g_lifecycleLock -> ctsSocket::m_lock -> RioSocketContext::m_lock -> g_queueLock
        //   g_lifecycleLock -> ctsSocket::m_lock -> g_activeContexts (never nested with g_queueLock)
        //
        static SRWLOCK g_lifecycleLock = SRWLOCK_INIT;
        static LifecycleState g_lifecycleState = LifecycleState::Inactive;

        static SRWLOCK g_queueLock = SRWLOCK_INIT;
        static ctl::ctPendingCounter g_activeContexts;

        static RIO_NOTIFICATION_COMPLETION g_rioNotifySettings{};
        static OVERLAPPED g_rioNotifyOverlapped{};
        // ReSharper disable once CppZeroConstantCanBeReplacedWithNullptr
        static RIO_CQ g_rioCompletionQueue = RIO_INVALID_CQ;
        static uint32_t g_rioCompletionQueueSize = 0;
        static uint32_t g_rioCompletionQueueUsed = 0;
        static std::vector<wil::unique_handle> g_rioWorkerThreads; // NOLINT(clang-diagnostic-exit-time-destructors)

        static uint32_t MakeRoomInCq(uint32_t newSlots) noexcept
        {
            const auto lock = wil::AcquireSRWLockExclusive(&g_queueLock);

            const ULONG newCqUsed = g_rioCompletionQueueUsed + newSlots;
            if (g_rioCompletionQueueSize < newCqUsed)
            {
                // fail hard if we are already at the max CQ size and can't grow it for more IO
                CTS_FAIL_FAST_IF_MSG(
                    (RIO_MAX_CQ_SIZE == g_rioCompletionQueueSize) || (newCqUsed > RIO_MAX_CQ_SIZE),
                    "ctsRioIocp: attempting to grow the CQ beyond RIO_MAX_CQ_SIZE");

                // multiply new_cq_used by 1.25 for better growth patterns
                auto newCqSize = static_cast<ULONG>(newCqUsed * 1.25);
                if (newCqSize > RIO_MAX_CQ_SIZE)
                {
                    static_assert(MAXLONG / 1.5 > RIO_MAX_CQ_SIZE, "rio_cq_size can overflow");
                    newCqSize = RIO_MAX_CQ_SIZE;
                }

                PRINT_DEBUG_INFO(
                    L"\t\tctsRioIocp: Resizing the CQ from %u to %lu (used slots = %u increasing used slots to %lu)\n",
                    g_rioCompletionQueueSize,
                    newCqSize,
                    g_rioCompletionQueueUsed,
                    newCqUsed);

                if (!g_configSettings->rioFunctions->RIOResizeCompletionQueue(g_rioCompletionQueue, newCqSize))
                {
                    const auto gle = WSAGetLastError();
                    ctsConfig::PrintErrorIfFailed("ctRIOResizeCompletionQueue", gle);
                    return gle;
                }

                g_rioCompletionQueueSize = newCqSize;
            }

            g_rioCompletionQueueUsed = newCqUsed;
            return ERROR_SUCCESS;
        }

        //
        // Release slots in the CQ
        //
        static void ReleaseRoomInCompletionQueue(uint32_t slots) noexcept
        {
            const auto lock = wil::AcquireSRWLockExclusive(&g_queueLock);

            CTS_FAIL_FAST_IF_MSG(
                g_rioCompletionQueueUsed < slots,
                "ctsRioIocp::release_room_in_cq(%u): underflow - current rio_cq_used value (%u)",
                slots, g_rioCompletionQueueUsed);

            PRINT_DEBUG_INFO(
                L"\t\tctsRioIocp: Reducing the CQ used slots from %u to %u\n",
                g_rioCompletionQueueUsed,
                g_rioCompletionQueueUsed - slots);

            g_rioCompletionQueueUsed -= slots;
        }

        //
        // Safely dequeues from the CQ into the supplied RIORESULT vector
        // - will always post a Notify with proper synchronization
        //
        static uint32_t DequeFromCompletionQueue(_Out_writes_(c_rioResultArrayLength) RIORESULT* rioResults) noexcept
        {
            const auto lock = wil::AcquireSRWLockExclusive(&g_queueLock);

            const auto dequeResultCount = g_configSettings->rioFunctions->RIODequeueCompletion(g_rioCompletionQueue, rioResults, c_rioResultArrayLength);

            // We were notified there were completions, but we can't dequeue any IO
            // - something has gone horribly wrong - likely our CQ is corrupt
            // Will kill the test into the debugger to investigate
            CTS_FAIL_FAST_IF_MSG(
                // ReSharper disable once CppRedundantParentheses
                (0 == dequeResultCount) || (RIO_CORRUPT_CQ == dequeResultCount),
                "ctRIODequeueCompletion on(%p) returned [%lu] : expected to have dequeued IO after being signaled",
                g_rioCompletionQueue, dequeResultCount);

            // Immediately after invoking Dequeue, post another Notify
            const auto notifyResult = g_configSettings->rioFunctions->RIONotify(g_rioCompletionQueue);

            // if notify fails, we can't reliably know when the next IO completes
            // - this will cause everything to come to a grinding halt
            // Will kill the test into the debugger to investigate
            CTS_FAIL_FAST_IF_MSG(
                notifyResult != 0,
                "RIONotify(%p) failed [%d]", g_rioCompletionQueue, notifyResult);

            return dequeResultCount;
        }

        //
        // Shutdown all IOCP threads and close the CQ
        //
        static void DeleteAllCompletionQueues() noexcept
        {
            // send an exit key to every started worker thread, then wait on each to exit
            if (g_rioNotifySettings.Iocp.IocpHandle != nullptr)
            {
                for (size_t loopWorkers = 0; loopWorkers < g_rioWorkerThreads.size(); ++loopWorkers)
                {
                    CTS_FAIL_FAST_IF_MSG(
                        !PostQueuedCompletionStatus(
                            g_rioNotifySettings.Iocp.IocpHandle,
                            0,
                            c_exitCompletionKey,
                            nullptr),
                        "PostQueuedCompletionStatus(%p) failed [%lu] to tear down the threadpool",
                        g_rioNotifySettings.Iocp.IocpHandle, GetLastError());
                }
            }

            // Wait individually: the worker pool can exceed MAXIMUM_WAIT_OBJECTS.
            for (const auto& worker : g_rioWorkerThreads)
            {
                if (WaitForSingleObject(worker.get(), INFINITE) != WAIT_OBJECT_0)
                {
                    FAIL_FAST_MSG(
                        "WaitForSingleObject(%p) failed [%lu] to wait on a RIO worker",
                        worker.get(), GetLastError());
                }
            }

            g_rioWorkerThreads.clear();

            // ReSharper disable once CppZeroConstantCanBeReplacedWithNullptr
            if (g_rioCompletionQueue != RIO_INVALID_CQ)
            {
                g_configSettings->rioFunctions->RIOCloseCompletionQueue(g_rioCompletionQueue);
                // ReSharper disable once CppZeroConstantCanBeReplacedWithNullptr
                g_rioCompletionQueue = RIO_INVALID_CQ;
            }

            if (g_rioNotifySettings.Iocp.IocpHandle != nullptr)
            {
                CloseHandle(g_rioNotifySettings.Iocp.IocpHandle);
                g_rioNotifySettings.Iocp.IocpHandle = nullptr;
            }

            g_rioNotifySettings = {};
            g_rioNotifyOverlapped = {};
            g_rioCompletionQueueSize = 0;
            g_rioCompletionQueueUsed = 0;
        }

        //
        // Initialization routine for the global CQ and its corresponding IOCP thread pool
        // Caller holds g_lifecycleLock exclusively.
        //
        static DWORD InitializeRioIocp() noexcept
        {
            auto cleanupOnError = wil::scope_exit([]() noexcept {
                DeleteAllCompletionQueues();
            });

            g_rioNotifySettings = {};
            g_rioNotifyOverlapped = {};
            g_rioNotifySettings.Type = RIO_IOCP_COMPLETION;
            g_rioNotifySettings.Iocp.CompletionKey = nullptr;
            g_rioNotifySettings.Iocp.Overlapped = &g_rioNotifyOverlapped;
            g_rioNotifySettings.Iocp.IocpHandle = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);
            if (!g_rioNotifySettings.Iocp.IocpHandle)
            {
                const auto gle = GetLastError();
                ctsConfig::PrintException(gle, L"CreateIoCompletionPort", L"ctsRioIocp");
                return gle;
            }

            constexpr uint32_t rioDefaultCqSize = 1000;
            // with RIO, we don't associate the IOCP handle with the socket like 'typical' sockets
            // - instead we directly pass the IOCP handle through RIOCreateCompletionQueue
            g_rioCompletionQueue = g_configSettings->rioFunctions->RIOCreateCompletionQueue(rioDefaultCqSize, &g_rioNotifySettings);
            // ReSharper disable once CppZeroConstantCanBeReplacedWithNullptr
            if (RIO_INVALID_CQ == g_rioCompletionQueue)
            {
                const auto gle = static_cast<DWORD>(WSAGetLastError());
                ctsConfig::PrintException(gle, L"ctRIOCreateCompletionQueue", L"ctsRioIocp");
                return gle;
            }
            // now that the CQ is created, update info
            g_rioCompletionQueueSize = rioDefaultCqSize;
            g_rioCompletionQueueUsed = 0;

            // reserve space for handles
#ifdef CTSTRAFFIC_UNIT_TESTS
            constexpr DWORD workerCapacity = 1;
#else
            SYSTEM_INFO systemInfo{};
            GetSystemInfo(&systemInfo);
            const DWORD workerCapacity = systemInfo.dwNumberOfProcessors > 0 ? systemInfo.dwNumberOfProcessors : 1;
#endif

            try
            {
                g_rioWorkerThreads.reserve(workerCapacity);
            }
            catch (const std::bad_alloc&)
            {
                ctsConfig::PrintException(ERROR_OUTOFMEMORY, L"reserve", L"ctsRioIocp");
                return WSAENOBUFS;
            }

            for (DWORD count = 0; count < workerCapacity; ++count)
            {
                wil::unique_handle worker{CreateThread(nullptr, 0, RioIocpThreadProc, nullptr, 0, nullptr)};
                if (!worker)
                {
                    const auto gle = GetLastError();
                    ctsConfig::PrintException(gle, L"CreateThread", L"ctsRioIocp");
                    return gle;
                }
                g_rioWorkerThreads.push_back(std::move(worker));
            }

            // if everything succeeds, post a Notify to catch the first set of IO
            const auto notify = g_configSettings->rioFunctions->RIONotify(g_rioCompletionQueue);
            if (notify != NO_ERROR)
            {
                ctsConfig::PrintException(static_cast<DWORD>(notify), L"ctRIONotify", L"ctsRioIocp");
                return static_cast<DWORD>(notify);
            }

            cleanupOnError.release();
            return NO_ERROR;
        }
    }

    namespace
    {
        //
        // RioSocketContext
        //
        // This ptr is passed through RIO APIs as the SOCKET context for that IO operation
        // 
        // This stores all relevant information regarding the RIO SOCKET
        // Including encapsulating the RIO_RQ associated with the socket
        // 
        class RioSocketContext
        {
            // First member: constructed first (increments g_activeContexts) and destroyed last,
            // strictly after ~RioSocketContext deregisters m_rioRemoteAddress and releases CQ slots
            // and after m_socket releases ctsSocket/IO pattern/RioRegistrations.
            ctl::ctPendingCounter::ScopedRef m_rundownGuard{Rioiocp::g_activeContexts.AcquireScoped()};
            wil::critical_section m_lock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
            // Strong ownership keeps ctsSocket -> IO pattern -> RioRegistrations alive until
            // all pended RIO completions and timers for this context have drained.
            std::shared_ptr<ctsSocket> m_socket;
            wil::network::socket_address m_remoteSockaddr;
            RIO_BUF m_rioRemoteAddress{}; // NOLINT(clang-diagnostic-padded): padding is the minimum for this member order
            RIO_RQ m_rioRequestQueue = RIO_INVALID_RQ;

            static constexpr uint32_t c_rioRqGrowthFactor = 4;
            uint32_t m_requestQueueSendSize = c_rioRqGrowthFactor / 2;
            uint32_t m_requestQueueRecvSize = c_rioRqGrowthFactor / 2;
            uint32_t m_outstandingSends = 0;
            uint32_t m_outstandingRecvs = 0;
            // delayed tasks scheduled with ctsSocket::SetTimer whose callback has not run yet
            // - each holds an IO count on the socket, and keeps this context alive until its callback runs
            uint32_t m_pendingTimers = 0;
            // pre-allocate all ctsTasks needed, so we don't alloc/free with each IO request
            std::vector<ctsTask> m_tasks;

            // Guarantees that there is room in the RQ for the next IO request
            // Returns NO_ERROR for success, or a Win32 error on failure
            // Requires m_lock to be held
            std::tuple<DWORD, ctsTask*> MakeRoomInRequestQueue(const ctsTask& nextTask) noexcept
            {
                auto newSendSize = m_requestQueueSendSize;
                auto newRecvSize = m_requestQueueRecvSize;

                switch (nextTask.m_ioAction)
                {
                case ctsTaskAction::Send:
                    if (m_outstandingSends >= m_requestQueueSendSize)
                    {
                        newSendSize = m_requestQueueSendSize + c_rioRqGrowthFactor;
                    }
                    break;
                case ctsTaskAction::Recv:
                    if (m_outstandingRecvs >= m_requestQueueRecvSize)
                    {
                        newRecvSize = m_requestQueueRecvSize + c_rioRqGrowthFactor;
                    }
                    break;
                default:
                    FAIL_FAST();
                }

                // guarantee room in the RQ for this next IO
                if (newSendSize > m_requestQueueSendSize || newRecvSize > m_requestQueueRecvSize)
                {
                    const auto makeRoomError = Rioiocp::MakeRoomInCq(c_rioRqGrowthFactor);
                    if (makeRoomError != NO_ERROR)
                    {
                        return std::make_tuple(makeRoomError, nullptr);
                    }

                    if (!g_configSettings->rioFunctions->RIOResizeRequestQueue(
                        m_rioRequestQueue,
                        newRecvSize,
                        newSendSize))
                    {
                        const auto gle = WSAGetLastError();
                        ctsConfig::PrintErrorIfFailed("RIOResizeRequestQueue", gle);
                        Rioiocp::ReleaseRoomInCompletionQueue(c_rioRqGrowthFactor);
                        return std::make_tuple(gle, nullptr);
                    }

                    // since it succeeded, update members with the new sizes
                    m_requestQueueSendSize = newSendSize;
                    m_requestQueueRecvSize = newRecvSize;
                }

                switch (nextTask.m_ioAction)
                {
                case ctsTaskAction::Send:
                    ++m_outstandingSends;
                    break;
                case ctsTaskAction::Recv:
                    ++m_outstandingRecvs;
                    break;
                default:
                    FAIL_FAST();
                }

                if (m_tasks.empty())
                {
                    FAIL_FAST();
                }

                ctsTask* pReturnTask{nullptr};
                for (auto& possibleTask : m_tasks)
                {
                    if (possibleTask.m_rioBufferid == RIO_INVALID_BUFFERID)
                    {
                        FAIL_FAST_IF(nextTask.m_rioBufferid == RIO_INVALID_BUFFERID); // NOLINT(performance-no-int-to-ptr, cppcoreguidelines-pro-type-cstyle-cast)
                        // populate the task with the new task value
                        possibleTask = nextTask;
                        // return to the caller the address of this task to use for the request context
                        // possibleTask is now tracked as in-use because m_rioBufferid is set to a valid id
                        pReturnTask = &possibleTask;
                        break;
                    }
                }

                FAIL_FAST_IF(pReturnTask == nullptr);
                return std::make_tuple(NO_ERROR, pReturnTask);
            }

            // Guarantees that there is room in the RQ for the next IO request
            // Requires m_lock to be held
            void ReleaseRoomInRequestQueue(ctsTask* const pCompletedTask) noexcept
            {
                switch (pCompletedTask->m_ioAction)
                {
                case ctsTaskAction::Send:
                    --m_outstandingSends;
                    break;
                case ctsTaskAction::Recv:
                    --m_outstandingRecvs;
                    break;
                default:
                    FAIL_FAST();
                }

                // pCompletedTask is pointing to a ctsTask in m_tasks
                // update the task, so it's now available to be used for future IO
                pCompletedTask->m_rioBufferid = RIO_INVALID_BUFFERID;
            }

        public:
            explicit RioSocketContext(std::shared_ptr<ctsSocket> socket) :
                m_socket(std::move(socket))
            {
                m_rioRemoteAddress.BufferId = RIO_INVALID_BUFFERID;
                m_rioRemoteAddress.Length = 0;
                m_rioRemoteAddress.Offset = 0;

                if (!m_socket)
                {
                    THROW_WIN32_MSG(WSAECONNABORTED, "ctsRioIocp: null socket given to RioSocketContext");
                }

                // lock the socket when doing IO on it
                const auto lockedSocket(m_socket->AcquireSocketLock());
                const auto socketHandle = lockedSocket.GetSocket();
                if (INVALID_SOCKET == socketHandle)
                {
                    THROW_WIN32_MSG(WSAECONNABORTED, "ctsRioIocp: invalid socket given to RioSocketContext");
                }

                // hold a reference on the ioPattern to ask for the RIO IO count
                auto lockedPattern(lockedSocket.GetPattern());
                if (!lockedPattern)
                {
                    THROW_WIN32_MSG(WSAECONNABORTED, "ctsRioIocp: failed to get a lock on the ctsIoPatter");
                }

                // guarantee we have the maximum number of possible IOs that could be sent or received
                m_tasks.resize(lockedPattern->GetRioBufferIdCount());

                if (Rioiocp::MakeRoomInCq(c_rioRqGrowthFactor) != NO_ERROR)
                {
                    THROW_WIN32_MSG(WSAENOBUFS, "ctsRioIocp: failed to make room in the cq");
                }
                auto releaseRoomInCqOnFailure = wil::scope_exit([]() noexcept {
                    Rioiocp::ReleaseRoomInCompletionQueue(c_rioRqGrowthFactor);
                });

                constexpr uint32_t rioMaxDataBuffers = 1; // this is the only value accepted as of Win8
                // create the RQ for this socket
                // don't need a scope guard to close the RQ on error - the RQ is freed when the RIO socket is closed
                m_rioRequestQueue = g_configSettings->rioFunctions->RIOCreateRequestQueue(
                    socketHandle,
                    m_requestQueueRecvSize, rioMaxDataBuffers,
                    m_requestQueueSendSize, rioMaxDataBuffers,
                    Rioiocp::g_rioCompletionQueue,
                    Rioiocp::g_rioCompletionQueue,
                    this);
                // ReSharper disable once CppZeroConstantCanBeReplacedWithNullptr
                if (RIO_INVALID_RQ == m_rioRequestQueue)
                {
                    THROW_WIN32_MSG(WSAGetLastError(), "RIOCreateRequestQueue");
                }

                // now register the target remote address for UDP for RIOSendTo
                if (ctsConfig::ProtocolType::UDP == g_configSettings->Protocol)
                {
                    m_remoteSockaddr = m_socket->GetRemoteSockaddr();
                    m_rioRemoteAddress.Length = static_cast<ULONG>(sizeof SOCKADDR_INET);
                    m_rioRemoteAddress.BufferId =
                        g_configSettings->rioFunctions->RIORegisterBuffer(
                            reinterpret_cast<PCHAR>(m_remoteSockaddr.sockaddr_inet()),
                            static_cast<DWORD>(sizeof SOCKADDR_INET));
                    if (RIO_INVALID_BUFFERID == m_rioRemoteAddress.BufferId)
                    {
                        THROW_WIN32_MSG(WSAGetLastError(), "RIORegisterBuffer");
                    }
                }

                // no failures
                releaseRoomInCqOnFailure.release();
            }

            ~RioSocketContext() noexcept
            {
                if (m_rioRemoteAddress.BufferId != RIO_INVALID_BUFFERID)
                {
                    g_configSettings->rioFunctions->RIODeregisterBuffer(m_rioRemoteAddress.BufferId);
                }

                // release all the space in the CQ for this RQ; m_socket and m_rundownGuard destroy after this body
                Rioiocp::ReleaseRoomInCompletionQueue(m_requestQueueSendSize + m_requestQueueRecvSize);
            }

            RioSocketContext(const RioSocketContext&) = delete;
            RioSocketContext(RioSocketContext&&) = delete;
            RioSocketContext& operator=(const RioSocketContext&) = delete;
            RioSocketContext& operator=(RioSocketContext&&) = delete;

            // 
            // Should be called once for every IO that was completed
            // Returns the current # of outstanding IO on the socket
            //
            uint32_t CompleteRequest(ctsTask* const pTask, ULONG transferred, LONG status) noexcept
            {
                // Must lock the socket before doing anything on it
                const auto lockedSocket(m_socket->AcquireSocketLock());
                const auto lockedPattern(lockedSocket.GetPattern());
                if (!lockedPattern)
                {
                    const auto lock = m_lock.lock();
                    // release the RQ and the ctsTask back to the RioSocketContext object before returning
                    ReleaseRoomInRequestQueue(pTask);
                    return m_outstandingRecvs + m_outstandingSends + m_pendingTimers;
                }

                // take a lock on our RioSocketContext before evaluating changes
                const auto lock = m_lock.lock();

                // decrement the counter in our RQ for the completed IO
                const auto* const functionName = pTask->m_ioAction == ctsTaskAction::Recv ?
                                                     "RIOReceive" : "RIOSend";

                if (status != NO_ERROR)
                {
                    PRINT_DEBUG_INFO(
                        L"\t\tctsRioIocp Failed: %hs (%ld) [ctsRioIocp]\n", functionName, status);
                }

                switch (const auto protocolStatus = lockedPattern->CompleteIo(*pTask, transferred, status))
                {
                case ctsIoStatus::ContinueIo:
                    InitiateRequest();
                    break;

                case ctsIoStatus::CompletedIo:
                    break;

                case ctsIoStatus::FailedIo:
                    ctsConfig::PrintErrorIfFailed(functionName, status);
                    break;

                default:
                    FAIL_FAST_MSG("ctsRioIocp: unknown ctsSocket::IOStatus - %d\n", protocolStatus);
                }

                // release the RQ and the ctsTask back to the RioSocketContext object before returning
                ReleaseRoomInRequestQueue(pTask);

                // finally decrement the IO counter for the completed IO that triggered this complete_io function call
                const auto currentIo = m_socket->DecrementIo();
                if (0 == currentIo)
                {
                    const auto patternError = lockedPattern->GetLastPatternError();
                    const auto error = c_statusIoRunning == patternError && INVALID_SOCKET == lockedSocket.GetSocket() ?
                        WSAECONNABORTED : patternError;
                    m_socket->CompleteState(error);
                }

                FAIL_FAST_IF(currentIo != m_outstandingRecvs + m_outstandingSends + m_pendingTimers);
                return currentIo;
            }

            //
            // The ctsSocket timer callback for a delayed task
            // - releases the IO count and the context reference the task held, on every path
            // - deletes this context if nothing else references it
            //
            void RunTimerTask(const std::weak_ptr<ctsSocket>&, const ctsTask& task) noexcept
            {
                uint32_t remaining{};
                {
                    const auto lockedSocket(m_socket->AcquireSocketLock());
                    // issues the task as is (it is never delayed again), then continues requesting IO
                    InitiateRequest(&task);

                    const auto lock = m_lock.lock();
                    --m_pendingTimers;
                    // release the IO count taken when the task was scheduled
                    remaining = m_socket->DecrementIo();
                    if (0 == remaining)
                    {
                        // CompleteState reports the pattern's error when there is a pattern
                        const bool aborted = INVALID_SOCKET == lockedSocket.GetSocket() || !lockedSocket.GetPattern();
                        m_socket->CompleteState(aborted ? WSAECONNABORTED : NO_ERROR);
                    }
                    FAIL_FAST_IF(remaining != m_outstandingRecvs + m_outstandingSends + m_pendingTimers);
                }

                if (0 == remaining)
                {
                    delete this;
                }
            }

            // Attempts to send/recv IO on the socket
            // - pResumedTask: a delayed task whose delay has elapsed; it is issued first, as is (it is never delayed again)
            void InitiateRequest(_In_opt_ const ctsTask* pResumedTask = nullptr) noexcept
            {
                // hold onto the RIO socket lock while posting IO on it
                const auto lockedSocket(m_socket->AcquireSocketLock());
                auto rioSocket = lockedSocket.GetSocket();
                const auto lockedPattern(lockedSocket.GetPattern());
                if (INVALID_SOCKET == rioSocket || !lockedPattern)
                {
                    if (pResumedTask && lockedPattern)
                    {
                        // the socket was closed while the task was delayed: return it to the pattern
                        lockedPattern->CompleteIo(*pResumedTask, 0, WSAECONNABORTED);
                    }
                    return;
                }

                // loop until complete_io() doesn't offer IO
                auto continueIo = true;
                // take a lock on our RioSocketContext before evaluating changes
                const auto lock = m_lock.lock();
                while (continueIo)
                {
                    // push IO until None is returned, after the resumed task (if any) is issued
                    const bool resumed = pResumedTask != nullptr;
                    const ctsTask nextTask = resumed ? *pResumedTask : lockedPattern->InitiateIo();
                    pResumedTask = nullptr;
                    if (ctsTaskAction::None == nextTask.m_ioAction)
                    {
                        break;
                    }

                    if (ctsTaskAction::GracefulShutdown == nextTask.m_ioAction)
                    {
                        auto error = NO_ERROR;
                        if (0 != shutdown(rioSocket, SD_SEND))
                        {
                            error = WSAGetLastError();
                            PRINT_DEBUG_INFO(L"\t\tctsRioIocp Failed: shutdown(SD_SEND) (%lu)\n", error);
                        }
                        else
                        {
                            PRINT_DEBUG_INFO(L"\t\tctsRioIocp initiated shutdown(SD_SEND) (%lu)\n", error);
                        }
                        continueIo = lockedPattern->CompleteIo(nextTask, 0, error) == ctsIoStatus::ContinueIo;
                        continue;
                    }

                    if (ctsTaskAction::HardShutdown == nextTask.m_ioAction)
                    {
                        // pass through -1 to force an RST with the closesocket
                        const auto error = m_socket->CloseSocket(static_cast<uint32_t>(SOCKET_ERROR));
                        rioSocket = INVALID_SOCKET;

                        continueIo = lockedPattern->CompleteIo(nextTask, 0, error) == ctsIoStatus::ContinueIo;
                        continue;
                    }

                    // if we're here, we're attempting IO
                    // pre-increment IO tracking on the socket before issuing the IO
                    m_socket->IncrementIo();

                    if (!resumed && nextTask.m_timeOffsetMilliseconds > 0)
                    {
                        // the IO count and a reference on this context are held until RunTimerTask runs
                        ++m_pendingTimers;
                        try
                        {
                            m_socket->SetTimer(
                                nextTask,
                                [this](const std::weak_ptr<ctsSocket>& weakSocket, const ctsTask& task) noexcept { RunTimerTask(weakSocket, task); });
                            // RunTimerTask continues requesting IO, as ctsSendRecvIocp
                            break;
                        }
                        catch (...)
                        {
                            // the task was not scheduled: release what it held, and return it to the pattern
                            const auto error = ctsConfig::PrintThrownException();
                            --m_pendingTimers;
                            m_socket->DecrementIo();
                            continueIo = lockedPattern->CompleteIo(nextTask, 0, error) == ctsIoStatus::ContinueIo;
                            continue;
                        }
                    }

                    // must ensure we have room in the RQ & CQ before initiating the IO
                    // as well as getting a ctsTask* that we'll be using for this IO
                    // it can't be nextTask because that's on the stack, and the ctsTask
                    // is used for the per-Request context pointer for each IO request
                    const auto* pRioFunction = "RIOResizeRequestQueue";
                    auto [error, pNextTask] = MakeRoomInRequestQueue(nextTask);

                    if (NO_ERROR == error)
                    {
                        // with the IOTask, we can construct the RIO_BUF to send/recv
                        RIO_BUF rioBuffer{};
                        rioBuffer.BufferId = pNextTask->m_rioBufferid;
                        rioBuffer.Length = pNextTask->m_bufferLength;
                        rioBuffer.Offset = pNextTask->m_bufferOffset;

                        // invoke the requested IO now that we have room in our queues
                        switch (pNextTask->m_ioAction)
                        {
                        case ctsTaskAction::Recv:
                            {
                                pRioFunction = "RIOReceive";
                                const bool waitAll = pNextTask->m_waitAll || (g_configSettings->Options & ctsConfig::OptionType::MsgWaitAll);
                                const DWORD flags = waitAll ? RIO_MSG_WAITALL : 0;
                                if (!g_configSettings->rioFunctions->RIOReceive(m_rioRequestQueue, &rioBuffer, 1, flags, pNextTask))
                                {
                                    error = WSAGetLastError();
                                }
                                break;
                            }
                        case ctsTaskAction::Send:
                            {
                                pRioFunction = "RIOSend";
                                if (!g_configSettings->rioFunctions->RIOSend(m_rioRequestQueue, &rioBuffer, 1, 0, pNextTask))
                                {
                                    error = WSAGetLastError();
                                }
                                break;
                            }
                        default: FAIL_FAST();
                        }

                        if (error != NO_ERROR)
                        {
                            // IO failed so release the task back to the RQ
                            ReleaseRoomInRequestQueue(pNextTask);
                        }
                    }

                    // if IO was not initiated, complete the IO back the IO pattern
                    if (error != NO_ERROR)
                    {
                        ctsConfig::PrintErrorIfFailed(pRioFunction, error);

                        continueIo = lockedPattern->CompleteIo(nextTask, 0, error) == ctsIoStatus::ContinueIo;
                        m_socket->DecrementIo();
                    }
                } // while (...)
            }
        };

        std::pair<uint32_t, DWORD> IssueInitialIo(const std::shared_ptr<ctsSocket>& sharedSocket) noexcept
        {
            uint32_t ioCount = 0;
            DWORD error = NO_ERROR;
            RioSocketContext* socketContext = nullptr;
            try
            {
                // Snapshot the count before a completion can drain it and delete the context.
                const auto lockedSocket = sharedSocket->AcquireSocketLock();
                // Allocate the socket context to pass through every IO on this socket
                socketContext = new RioSocketContext(sharedSocket);
                // kick off IO on this RIO socket
                socketContext->InitiateRequest();
                ioCount = sharedSocket->GetPendedIoCount();
            }
            catch (...)
            {
                error = ctsConfig::PrintThrownException();
            }

            if (0 == ioCount)
            {
                delete socketContext;
            }
            return {ioCount, error};
        }
    }

    //
    // Worker thread for dequeuing RIO completions from the IOCP-notified CQ
    //
    static DWORD WINAPI Rioiocp::RioIocpThreadProc(LPVOID) noexcept // NOLINT(bugprone-exception-escape)
    {
        std::array<RIORESULT, c_rioResultArrayLength> rioResultArray{};

        for (;;)
        {
            DWORD transferred = 0;
            ULONG_PTR pKey = 0;
            OVERLAPPED* pOverlapped = nullptr;
            //
            // Wait for the IOCP to be queued from RIO that we have results in our CQ
            //
            if (!GetQueuedCompletionStatus(
                g_rioNotifySettings.Iocp.IocpHandle,
                &transferred,
                &pKey,
                &pOverlapped,
                INFINITE))
            {
                const auto gle = GetLastError();
                // With INFINITE timeout and IocpHandle kept open until all workers exit,
                // any GQCS failure is unrecoverable; fail fast rather than stranding ShutdownRioIocp().
                CTS_FAIL_FAST_MSG(
                    "GetQueuedCompletionStatus(%p) failed [%lu] - OVERLAPPED [%p]",
                    Rioiocp::g_rioNotifySettings.Iocp.IocpHandle, gle, pOverlapped);
            }

            if (c_exitCompletionKey == pKey)
            {
                break;
            }

            //
            // Dequeue from the RIO CQ under g_queueLock (also re-arms RIONotify)
            //
            const ULONG completionCount = DequeFromCompletionQueue(rioResultArray.data());

            // Now that we have dequeued the IO
            // - iterate through each one and take next steps:
            //   - once we have no more IO on that socket (returned from complete_io)
            //   - delete the socket context
            for (ULONG iterResults = 0; iterResults < completionCount; ++iterResults)
            {
                const auto bytesTransferred = rioResultArray[iterResults].BytesTransferred;
                const auto status = rioResultArray[iterResults].Status;
                auto* const requestContext = reinterpret_cast<ctsTask*>(rioResultArray[iterResults].RequestContext); // NOLINT(performance-no-int-to-ptr)
                auto* const socketContext = reinterpret_cast<RioSocketContext*>(rioResultArray[iterResults].SocketContext); // NOLINT(performance-no-int-to-ptr)

                // Complete the dequeued IO to track the IO
                // - will kick off another IO if required
                // Returns the # of IO outstanding on that socket
                // - if zero, we're done with it
                if (0 == socketContext->CompleteRequest(requestContext, bytesTransferred, status))
                {
                    delete socketContext;
                }
            } // for (iter_results)
        } // for (;;)

        return 0;
    } // RioIocpThreadProc

    // Preconditions:
    // - Must not be called concurrently with itself or ShutdownRioIocp() (fails fast if detected).
    // State transitions:
    // - Idempotent no-op (returns NO_ERROR) if already Running.
    // - Inactive -> Running: creates IOCP, RIO CQ, worker threads, and arms initial RIONotify.
    //   On failure, DeleteAllCompletionQueues() rolls back partial state and leaves state Inactive.
    [[nodiscard]] DWORD InitializeRioIocp() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&Rioiocp::g_lifecycleLock);
        CTS_FAIL_FAST_IF_MSG(
            Rioiocp::LifecycleState::ShuttingDown == Rioiocp::g_lifecycleState,
            "InitializeRioIocp: concurrent lifecycle call - Initialize/ShutdownRioIocp must be called serially");
        if (Rioiocp::LifecycleState::Running == Rioiocp::g_lifecycleState)
        {
            return NO_ERROR;
        }

        const DWORD error = Rioiocp::InitializeRioIocp();
        if (NO_ERROR != error)
        {
            return error;
        }
        Rioiocp::g_lifecycleState = Rioiocp::LifecycleState::Running;
        return NO_ERROR;
    }

    // Locking / Threading:
    // - Acquires shared g_lifecycleLock; admits only in LifecycleState::Running (otherwise sets
    //   WSAECONNABORTED). CompleteState() runs strictly outside g_lifecycleLock when ioCount == 0.
    void ctsRioIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept
    {
        // attempt to get a reference to the socket
        const auto sharedSocket(weakSocket.lock());
        if (!sharedSocket)
        {
            return;
        }

        uint32_t ioCount = 0;
        DWORD error = NO_ERROR;
        {
            const auto sharedLock = wil::AcquireSRWLockShared(&Rioiocp::g_lifecycleLock);
            if (Rioiocp::LifecycleState::Running == Rioiocp::g_lifecycleState)
            {
                std::tie(ioCount, error) = IssueInitialIo(sharedSocket);
            }
            else
            {
                error = WSAECONNABORTED;
            }
        }

        // complete the socket state back to the parent strictly outside g_lifecycleLock
        if (0 == ioCount)
        {
            sharedSocket->CompleteState(error);
        }
    }

    // Preconditions:
    // - Must NOT be called from inside a RioIocpThreadProc worker thread (would self-wait).
    // - Must not be called concurrently with itself or InitializeRioIocp() (fails fast if detected).
    // State transitions:
    // - Idempotent no-op if Inactive (never initialized, or already shut down).
    // - Running -> ShuttingDown -> Inactive: releases g_lifecycleLock, waits for all RioSocketContexts
    //   to finish tearing down via g_activeContexts.WaitUntilZero(), verifies g_rioCompletionQueueUsed == 0,
    //   signals/joins all RIO workers and closes CQ/IOCP via DeleteAllCompletionQueues(), then transitions
    //   to Inactive. While ShuttingDown, ctsRioIocp() completes new sockets with WSAECONNABORTED.
    void ShutdownRioIocp() noexcept
    {
        {
            const auto lock = wil::AcquireSRWLockExclusive(&Rioiocp::g_lifecycleLock);
            CTS_FAIL_FAST_IF_MSG(
                Rioiocp::LifecycleState::ShuttingDown == Rioiocp::g_lifecycleState,
                "ShutdownRioIocp: concurrent lifecycle call - Initialize/ShutdownRioIocp must be called serially");
            if (Rioiocp::LifecycleState::Inactive == Rioiocp::g_lifecycleState)
            {
                return;
            }
            Rioiocp::g_lifecycleState = Rioiocp::LifecycleState::ShuttingDown;
        }

        // Wait outside all locks until every RioSocketContext has finished tearing down
        // (including m_rioRemoteAddress deregistration, CQ release, and ctsSocket/pattern release).
        constexpr DWORD c_stuckContextHintMs = 30000;
        if (!Rioiocp::g_activeContexts.WaitUntilZeroFor(c_stuckContextHintMs))
        {
            if (!WI_IsFlagSet(ctsConfig::g_configSettings->Workarounds, ctsConfig::WorkaroundType::RioAbortiveClose))
            {
                ctsConfig::PrintSummary(
                    L"Still waiting for outstanding RIO requests to complete after closing their sockets. "
                    L"If this does not finish, rerun with -Workaround:RioAbortiveClose\n");
            }
            Rioiocp::g_activeContexts.WaitUntilZero();
        }

        {
            const auto queueLock = wil::AcquireSRWLockExclusive(&Rioiocp::g_queueLock);
            CTS_FAIL_FAST_IF_MSG(
                Rioiocp::g_rioCompletionQueueUsed != 0,
                "ctsRioIocp::ShutdownRioIocp: CQ slots still used (%u) after all contexts drained",
                Rioiocp::g_rioCompletionQueueUsed);
        }

        Rioiocp::DeleteAllCompletionQueues();

        {
            const auto lock = wil::AcquireSRWLockExclusive(&Rioiocp::g_lifecycleLock);
            Rioiocp::g_lifecycleState = Rioiocp::LifecycleState::Inactive;
        }
    }
}
