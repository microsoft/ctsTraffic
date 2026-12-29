/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

/*
  ctThreadIocp_shard.hpp

  IO Completion Port backed replacement for ctThreadIocp that uses
  std::thread worker threads. Threads can be affinitized to a set of
  CPU indices provided by the caller.

*/
#pragma once

#include <algorithm>
#include <limits>
#include <memory>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

// reuse the callback info/type from the original header
#include "ctCpuAffinity.hpp"
#include "ctFailfast.hpp"
#include "ctThreadIocp.hpp"
#include "ctThreadIocp_base.hpp"

#include <wil/resource.h>

namespace ctl
{
    // ctThreadIocp_shard
    // - creates an IO Completion Port and associates the provided HANDLE/SOCKET
    // - preallocates per-worker OVERLAPPED_ENTRY batch buffers before spawning
    //   `numThreads` worker threads that call GetQueuedCompletionStatusEx
    // - when an OVERLAPPED* (that was returned from new_request) completes,
    //   the stored callback is invoked on a worker thread and
    //   the callback info object is deleted
    // - threads may be affinitized by providing a list of `GroupAffinity`; each
    //   worker will use the GroupAffinity at position (threadIndex % groupAffinities.size())
    // - callers may call shutdown() explicitly to close admission, drain in-flight
    //   requests, and join all workers; ~ctThreadIocp_shard() calls shutdown() idempotently
    class ctThreadIocp_shard : public ctThreadIocp_base
    {
    public:
        // Preconditions:
        // - _handle must be a valid overlapped-capable HANDLE/SOCKET not yet associated with an IOCP.
        // - batchSize (normalized to 1 if 0) must be <= ULONG_MAX (throws ERROR_INVALID_PARAMETER otherwise).
        // Postconditions:
        // - IOCP is created and associated with _handle, all per-worker OVERLAPPED_ENTRY batch buffers
        //   are pre-allocated, and all numThreads (defaulting to max(1, hardware_concurrency)) workers
        //   are running. On any failure, partial state is rolled back via shutdown() / RAII before throwing.
        explicit ctThreadIocp_shard(HANDLE _handle, size_t numThreads = 0, const std::vector<GroupAffinity>& groupAffinities = {}, size_t batchSize = 1)
            : m_batchSize(batchSize > 0 ? batchSize : 1)
        {
            THROW_WIN32_IF(ERROR_INVALID_PARAMETER, m_batchSize > (std::numeric_limits<ULONG>::max)());
            Init(_handle, numThreads, groupAffinities);
        }

        // SOCKET overload forwards to HANDLE constructor
        explicit ctThreadIocp_shard(SOCKET _socket, size_t numThreads = 0, const std::vector<GroupAffinity>& groupAffinities = {}, size_t batchSize = 1)
            : ctThreadIocp_shard(reinterpret_cast<HANDLE>(_socket), numThreads, groupAffinities, batchSize) // NOLINT(performance-no-int-to-ptr)
        {}

        // Preconditions: must NOT run on one of this shard's own worker threads (inherits shutdown()).
        // Postconditions: idempotently drains admitted requests, joins all workers, and closes m_iocp.
        ~ctThreadIocp_shard() noexcept override
        {
            shutdown();
        }

        ctThreadIocp_shard(const ctThreadIocp_shard&) = delete;
        ctThreadIocp_shard& operator=(const ctThreadIocp_shard&) = delete;
        ctThreadIocp_shard(ctThreadIocp_shard&&) = delete;
        ctThreadIocp_shard& operator=(ctThreadIocp_shard&&) = delete;

        // Preconditions:
        // - _callback must be non-empty (throws ERROR_INVALID_PARAMETER otherwise).
        // - Must be called before shutdown() closes admission (throws ERROR_OPERATION_ABORTED once m_closing).
        // Postconditions:
        // - Increments m_pendingRequests (rolling back if allocation throws) and returns an owned OVERLAPPED*
        //   valid until its completion callback runs or cancel_request() is called.
        OVERLAPPED* new_request(ctThreadIocpCallback_t _callback) const override
        {
            THROW_WIN32_IF(ERROR_INVALID_PARAMETER, !_callback);

            {
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                if (m_closing)
                {
                    THROW_WIN32_MSG(ERROR_OPERATION_ABORTED, "ctThreadIocp_shard::new_request called after shutdown");
                }
                CTS_FAIL_FAST_IF_MSG(
                    m_pendingRequests == (std::numeric_limits<size_t>::max)(),
                    "ctThreadIocp_shard::new_request: pending request count overflow");
                ++m_pendingRequests;
            }

            auto rollback = wil::scope_exit([&]() noexcept {
                DecrementPendingRequest();
                });

            auto* new_callback = new ctThreadIocpCallbackInfo(std::move(_callback));
            rollback.release();
            ZeroMemory(&new_callback->ov, sizeof OVERLAPPED);
            return &new_callback->ov;
        }

        // Preconditions:
        // - pOverlapped must be returned by new_request() for a Win32 API call that failed immediately
        //   with an error other than ERROR_IO_PENDING.
        // Postconditions:
        // - Deletes the associated ctThreadIocpCallbackInfo and decrements m_pendingRequests (waking
        //   shutdown() if m_closing && m_pendingRequests == 0).
        void cancel_request(const OVERLAPPED* pOverlapped) const noexcept override
        {
            const auto* const old_request = reinterpret_cast<const ctThreadIocpCallbackInfo*>(pOverlapped);
            delete old_request;
            DecrementPendingRequest();
        }

        // Preconditions:
        // - Must NOT be called from inside any of this shard's own worker threads (fails fast via
        //   WorkThreadInfo::thread_id check to prevent self-join deadlock).
        // - Callers must close or cancel the underlying HANDLE/SOCKET before/during shutdown() so
        //   admitted I/O requests complete and m_pendingRequests reaches 0.
        // State transitions:
        // - Open (!m_closing && !m_shutdownComplete) -> Closing (m_closing && !m_shutdownComplete)
        //   -> Closed (m_closing && m_shutdownComplete).
        // Postconditions:
        // - Idempotent and safe for concurrent callers: non-owners sleep on m_cv until m_shutdownComplete.
        // - Admission for new_request() is permanently closed; all admitted requests have completed or
        //   been cancelled; one shutdown sentinel is posted and chained through the workers (each worker
        //   re-posts one before exiting; workers' bounded 250ms GetQueuedCompletionStatusEx timeout is
        //   the backstop if a post fails); all workers are joined (by the single owning caller,
        //   outside m_lock); m_workerInfo is cleared; and m_iocp.reset() runs STRICTLY post-join
        //   under m_lock.
        void shutdown() noexcept
        {
            {
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                if (m_shutdownComplete)
                {
                    return;
                }

                const auto currentThreadId = std::this_thread::get_id();
                for (const auto& worker : m_workerInfo)
                {
                    // thread_id (immutable once published) rather than thread.get_id():
                    // the owning caller joins `thread` outside m_lock
                    CTS_FAIL_FAST_IF_MSG(
                        worker->thread_id == currentThreadId,
                        "ctThreadIocp_shard::shutdown() cannot be called from inside its own worker thread");
                }

                if (m_closing)
                {
                    while (!m_shutdownComplete)
                    {
                        SleepConditionVariableSRW(&m_cv, &m_lock, INFINITE, 0);
                    }
                    return;
                }

                m_closing = true;
                while (m_pendingRequests > 0)
                {
                    SleepConditionVariableSRW(&m_cv, &m_lock, INFINITE, 0);
                }
            }

            // All admitted requests have completed and admission is permanently closed.
            // Post ONE sentinel: each worker that dequeues it re-posts one before exiting
            // (a chain), so every worker wakes without shutdown() tracking worker counts.
            // If the post fails, workers still exit within c_workerWaitTimeoutMs because their
            // loop re-checks (m_closing && m_pendingRequests == 0) after every timeout.
            // m_iocp is never closed while a worker is running (reset strictly post-join).
            PostShutdownSentinel();

            // Only this (owning) caller reaches here, and m_workerInfo's structure is immutable
            // until the final section below, so it is safe to iterate and join without m_lock.
            // Concurrent shutdown() callers are asleep on m_cv and only read thread_id.
            for (const auto& worker : m_workerInfo)
            {
                if (worker->thread.joinable())
                {
                    worker->thread.join();
                }
            }

            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
            m_workerInfo.clear();
            m_iocp.reset();
            m_shutdownComplete = true;
            WakeAllConditionVariable(&m_cv);
        }

    private:
        // Locking / Threading: acquires m_lock shared so m_iocp cannot close concurrently.
        // Postconditions: queues one shutdown sentinel (key == c_shutdownCompletionKey, no OVERLAPPED*,
        // so no request is ever owned or deleted by it), unless m_iocp is already closed (post-shutdown,
        // a no-op) or PostQueuedCompletionStatus fails (logged). Failure is deliberately not reported to
        // callers: the sentinel is only a wake-up optimization, and every worker re-checks
        // (m_closing && m_pendingRequests == 0) after each c_workerWaitTimeoutMs timeout.
        // Invariant: at most one sentinel is outstanding at a time (shutdown() posts the first; each
        // worker re-posts one before exiting). The last worker's re-post is left unconsumed and is
        // discarded when m_iocp is closed after all workers are joined.
        void PostShutdownSentinel() const noexcept
        {
            const auto lock = wil::AcquireSRWLockShared(&m_lock);
            if (!m_iocp)
            {
                return;
            }
            if (!PostQueuedCompletionStatus(m_iocp.get(), 0, c_shutdownCompletionKey, nullptr))
            {
                LOG_LAST_ERROR();
            }
        }

        static constexpr ULONG_PTR c_shutdownCompletionKey = (std::numeric_limits<ULONG_PTR>::max)();
        static constexpr DWORD c_workerWaitTimeoutMs = 250UL;

        mutable SRWLOCK m_lock = SRWLOCK_INIT;
        mutable CONDITION_VARIABLE m_cv = CONDITION_VARIABLE_INIT;

        const size_t m_batchSize;

        _Guarded_by_(m_lock) wil::unique_handle m_iocp;
        _Guarded_by_(m_lock) bool m_closing{ false };
        _Guarded_by_(m_lock) bool m_shutdownComplete{ false };
        _Guarded_by_(m_lock) mutable size_t m_pendingRequests { 0 };

        // Per-worker state. Held by unique_ptr so each worker's address (captured by its thread)
        // stays stable and the vector never needs to move/copy a WorkThreadInfo.
        // - buffer / group_affinity are fully built before any worker starts and are read only
        //   by that worker.
        // - thread / thread_id are written only by Init() (under m_lock, before any worker can
        //   run user code) and joined only by the single owning shutdown() caller.
        struct WorkThreadInfo
        {
            explicit WorkThreadInfo(size_t batch_size, const std::optional<GroupAffinity>& affinity) :
                group_affinity(affinity),
                buffer(batch_size)
            {
            }
            ~WorkThreadInfo() noexcept
            {
                if (thread.joinable())
                {
                    thread.join();
                }
            }

            WorkThreadInfo(const WorkThreadInfo&) = delete;
            WorkThreadInfo& operator=(const WorkThreadInfo&) = delete;
            WorkThreadInfo(WorkThreadInfo&&) = delete;
            WorkThreadInfo& operator=(WorkThreadInfo&&) = delete;

            const std::optional<GroupAffinity> group_affinity;
            std::vector<OVERLAPPED_ENTRY> buffer;
            std::thread::id thread_id{};
            std::thread thread{};
        };
        _Guarded_by_(m_lock) std::vector<std::unique_ptr<WorkThreadInfo>> m_workerInfo;

        void DecrementPendingRequest() const noexcept
        {
            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
            CTS_FAIL_FAST_IF_MSG(
                0 == m_pendingRequests,
                "ctThreadIocp_shard::DecrementPendingRequest: underflow");
            --m_pendingRequests;
            if (0 == m_pendingRequests && m_closing)
            {
                WakeAllConditionVariable(&m_cv);
            }
        }

        // Preconditions:
        // - Invoked only from constructors after m_batchSize is validated.
        // Postconditions:
        // - Pre-allocates all numThreads WorkThreadInfo objects (each with its OVERLAPPED_ENTRY batch
        //   buffer) BEFORE spawning any worker thread so workers perform zero post-launch allocations.
        // - Publishes m_iocp and m_workerInfo, then spawns the workers, all under m_lock (workers block
        //   on the lock until publication is complete).
        // - On partial thread-spawn failure, rollbackWorkers invokes shutdown() (after m_lock is released)
        //   to join the already-spawned workers and close m_iocp.
        void Init(HANDLE _handle, size_t numThreads, const std::vector<GroupAffinity>& groupAffinities)
        {
            // Create the IOCP into a local RAII handle first so it will be closed
            // automatically if association or buffer preallocation fails.
            wil::unique_handle iocp(CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0));
            THROW_LAST_ERROR_IF_NULL(iocp.get());

            // associate the user handle/socket with our IOCP
            const auto* const assoc = CreateIoCompletionPort(_handle, iocp.get(), 0, 0);
            THROW_LAST_ERROR_IF_NULL(assoc);

            if (numThreads == 0)
            {
                numThreads = std::max<size_t>(1, std::thread::hardware_concurrency());
            }

            // No thread exists yet: any throw here just destroys the locals.
            std::vector<std::unique_ptr<WorkThreadInfo>> workerInfo;
            workerInfo.reserve(numThreads);
            for (size_t i = 0; i < numThreads; ++i)
            {
                std::optional<GroupAffinity> affinity;
                if (!groupAffinities.empty())
                {
                    affinity = groupAffinities[i % groupAffinities.size()];
                }
                workerInfo.push_back(std::make_unique<WorkThreadInfo>(m_batchSize, affinity));
            }

            // Declared before the lock so it runs after the lock is released (shutdown() takes m_lock).
            auto rollbackWorkers = wil::scope_exit([&]() noexcept {
                shutdown();
                });

            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
            m_iocp = std::move(iocp);
            m_workerInfo = std::move(workerInfo);
            for (size_t i = 0; i < m_workerInfo.size(); ++i)
            {
                auto& info = *m_workerInfo[i];
                info.thread = std::thread([this, &info, i] { WorkerLoop(info, i); });
                info.thread_id = info.thread.get_id();
            }

            rollbackWorkers.release();
        }

        // Preconditions: info is owned by m_workerInfo and outlives this thread (joined before clear()).
        // Postconditions / Threading:
        // - Touches only its own `info` (no access to m_workerInfo), so no lock is needed for it.
        // - Uses bounded GetQueuedCompletionStatusEx timeout (c_workerWaitTimeoutMs = 250ms) so exit
        //   still converges when m_closing && m_pendingRequests == 0 even if PQCS fails persistently.
        // - Destroys each ctThreadIocpCallbackInfo before DecrementPendingRequest().
        // - On shutdown sentinel exit, re-posts one sentinel (the chain) so the next worker wakes.
        void WorkerLoop(WorkThreadInfo& info, size_t index) const noexcept
        {
            // if group affinities were provided, use SetThreadGroupAffinity which respects groups
            if (info.group_affinity.has_value())
            {
                const GroupAffinity& ga = info.group_affinity.value();
                GROUP_AFFINITY gaff{};
                gaff.Group = ga.Group;
                gaff.Mask = ga.Mask;
                // ignore return value; affinity is best-effort
                SetThreadGroupAffinity(GetCurrentThread(), &gaff, nullptr);
                // TODO: leaving in the printf for now until I find a better way to
                // communicate how threads are being created and affinitized
                wprintf(L"Worker thread %lu : index %zu set to Group %u, Mask 0x%llx\n",
                    GetCurrentThreadId(),
                    index,
                    static_cast<unsigned>(gaff.Group),
                    static_cast<unsigned long long>(gaff.Mask));
            }

            auto* completion_port_entries = info.buffer.data();
            const auto completion_port_entries_size = static_cast<ULONG>(info.buffer.size());
            for (;;)
            {
                HANDLE iocpHandle = nullptr;
                {
                    const auto lock = wil::AcquireSRWLockShared(&m_lock);
                    if (m_closing && m_pendingRequests == 0)
                    {
                        break;
                    }
                    iocpHandle = m_iocp.get();
                }

                if (iocpHandle == nullptr)
                {
                    break;
                }

                ULONG numRemoved = 0;
                const BOOL ok = GetQueuedCompletionStatusEx(
                    iocpHandle,
                    completion_port_entries,
                    completion_port_entries_size,
                    &numRemoved,
                    c_workerWaitTimeoutMs,
                    FALSE);
                if (!ok)
                {
                    const DWORD gle = GetLastError();
                    if (gle == WAIT_TIMEOUT)
                    {
                        continue;
                    }
                    // an unexpected dequeue failure would leave this worker gone while
                    // shutdown() waits for it (and the requests it owns): fail fast instead
                    CTS_FAIL_FAST_MSG(
                        "ctThreadIocp_shard::WorkerLoop: GetQueuedCompletionStatusEx failed (%lu)",
                        gle);
                }

                size_t shutdownSentinelCount = 0;
                for (ULONG i = 0; i < numRemoved; ++i)
                {
                    const OVERLAPPED_ENTRY& e = completion_port_entries[i];
                    if (e.lpOverlapped)
                    {
                        // Declared before `request` so reverse destruction destroys `request`
                        // (and its callback captures) before decrementing `m_pendingRequests`.
                        const auto completeRequest = wil::scope_exit([&]() noexcept {
                            DecrementPendingRequest();
                            });
                        const std::unique_ptr<ctThreadIocpCallbackInfo> request(
                            reinterpret_cast<ctThreadIocpCallbackInfo*>(e.lpOverlapped));
                        if (request->callback)
                        {
                            request->callback(e.lpOverlapped);
                        }
                    }
                    else if (e.lpCompletionKey == c_shutdownCompletionKey)
                    {
                        ++shutdownSentinelCount;
                    }
                }

                if (shutdownSentinelCount > 0)
                {
                    bool shouldExit = false;
                    {
                        const auto lock = wil::AcquireSRWLockShared(&m_lock);
                        shouldExit = m_closing && (m_pendingRequests == 0);
                    }
                    if (shouldExit)
                    {
                        // At most one sentinel is outstanding (see PostShutdownSentinel), so
                        // re-post exactly one for the next worker before exiting.
                        PostShutdownSentinel();
                        break;
                    }
                }
            }
        }
    };

} // namespace ctl
