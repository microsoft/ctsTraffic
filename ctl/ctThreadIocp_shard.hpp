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
    //   with it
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
            : m_groupAffinities(groupAffinities), m_batchSize(batchSize ? batchSize : 1)
        {
            THROW_WIN32_IF(ERROR_INVALID_PARAMETER, m_batchSize > (std::numeric_limits<ULONG>::max)());
            Init(_handle, numThreads);
        }

        // SOCKET overload forwards to HANDLE constructor
        explicit ctThreadIocp_shard(SOCKET _socket, size_t numThreads = 0, const std::vector<GroupAffinity>& groupAffinities = {}, size_t batchSize = 1)
            : ctThreadIocp_shard(reinterpret_cast<HANDLE>(_socket), numThreads, groupAffinities, batchSize) // NOLINT(performance-no-int-to-ptr)
        {
        }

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
        //   m_workerThreadIds check to prevent self-join deadlock).
        // - Callers must close or cancel the underlying HANDLE/SOCKET before/during shutdown() so
        //   admitted I/O requests complete and m_pendingRequests reaches 0.
        // State transitions:
        // - Open (!m_closing && !m_shutdownComplete) -> Closing (m_closing && !m_shutdownComplete)
        //   -> Closed (m_closing && m_shutdownComplete).
        // Postconditions:
        // - Idempotent and safe for concurrent callers: non-owners sleep on m_cv until m_shutdownComplete.
        // - Admission for new_request() is permanently closed; all admitted requests have completed or
        //   been cancelled; all worker threads are woken (PQCS retry loop with 10ms..100ms backoff plus
        //   workers' bounded 250ms GetQueuedCompletionStatusEx timeout fallback) and joined; m_workers
        //   and m_workerBuffers are cleared; and m_iocp.reset() runs STRICTLY post-join under m_lock.
        void shutdown() noexcept
        {
            {
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                if (m_shutdownComplete)
                {
                    return;
                }

                const auto currentThreadId = std::this_thread::get_id();
                for (const auto& workerId : m_workerThreadIds)
                {
                    CTS_FAIL_FAST_IF_MSG(
                        workerId == currentThreadId,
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
            // Wake every remaining worker thread with shutdown sentinels; if posting fails
            // transiently or a batching worker cannot re-post extra sentinels, retry with
            // bounded backoff. Workers also use a bounded GetQueuedCompletionStatusEx timeout
            // so shutdown always terminates even under persistent PostQueuedCompletionStatus
            // failure, without ever closing m_iocp while worker threads are still running.
            constexpr DWORD c_minRetryBackoffMs = 10UL;
            constexpr DWORD c_maxRetryBackoffMs = 100UL;
            DWORD retryBackoffMs = c_minRetryBackoffMs;
            for (;;)
            {
                size_t remainingWorkers = 0;
                HANDLE iocpHandle = nullptr;
                {
                    const auto lock = wil::AcquireSRWLockShared(&m_lock);
                    remainingWorkers = m_activeWorkers;
                    iocpHandle = m_iocp.get();
                }

                if (remainingWorkers == 0 || iocpHandle == nullptr)
                {
                    break;
                }

                bool allPosted = true;
                for (size_t i = 0; i < remainingWorkers; ++i)
                {
                    if (!PostQueuedCompletionStatus(iocpHandle, 0, c_shutdownCompletionKey, nullptr))
                    {
                        LOG_LAST_ERROR();
                        allPosted = false;
                        break;
                    }
                }

                const DWORD waitMs = allPosted ? c_maxRetryBackoffMs : retryBackoffMs;
                if (allPosted)
                {
                    retryBackoffMs = c_minRetryBackoffMs;
                }
                else
                {
                    retryBackoffMs = (std::min)(retryBackoffMs * 2UL, c_maxRetryBackoffMs);
                }

                {
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    if (m_activeWorkers == 0)
                    {
                        break;
                    }
                    SleepConditionVariableSRW(&m_cv, &m_lock, waitMs, 0);
                    if (m_activeWorkers == 0)
                    {
                        break;
                    }
                }
            }

            for (auto& t : m_workers)
            {
                if (t.joinable())
                {
                    t.join();
                }
            }
            m_workers.clear();
            m_workerBuffers.clear();

            {
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                m_iocp.reset();
                m_shutdownComplete = true;
                WakeAllConditionVariable(&m_cv);
            }
        }

        // Locking / Threading: acquires m_lock shared so m_iocp cannot close concurrently.
        // Postconditions: returns false if m_iocp is already closed (post-shutdown) or if
        // PostQueuedCompletionStatus fails; otherwise queues the custom completion packet.
        // Preconditions (internal-only contract despite public visibility): a non-null `ov`
        // MUST be an OVERLAPPED* previously returned by new_request() on this instance whose
        // IO will never complete through the port; workers treat every non-null OVERLAPPED*
        // as an owned request and delete it. Posting any other pointer is undefined behavior.
        bool post_completion(ULONG_PTR key = 0, DWORD bytes = 0, OVERLAPPED* ov = nullptr) const noexcept
        {
            const auto lock = wil::AcquireSRWLockShared(&m_lock);
            if (!m_iocp)
            {
                return false;
            }
            return !!PostQueuedCompletionStatus(m_iocp.get(), bytes, key, ov);
        }

    private:
        static constexpr ULONG_PTR c_shutdownCompletionKey = (std::numeric_limits<ULONG_PTR>::max)();
        static constexpr DWORD c_workerWaitTimeoutMs = 250UL;

        mutable SRWLOCK m_lock = SRWLOCK_INIT;
        mutable CONDITION_VARIABLE m_cv = CONDITION_VARIABLE_INIT;
        _Guarded_by_(m_lock) wil::unique_handle m_iocp;
        _Guarded_by_(m_lock) bool m_closing{ false };
        _Guarded_by_(m_lock) bool m_shutdownComplete{ false };
        _Guarded_by_(m_lock) mutable size_t m_pendingRequests{ 0 };
        _Guarded_by_(m_lock) size_t m_activeWorkers{ 0 };

        std::vector<GroupAffinity> m_groupAffinities;
        const size_t m_batchSize;
        // Declared before m_workers so per-worker buffers are guaranteed alive for the entire
        // lifetime of every worker thread, including during partial Init() rollback.
        std::vector<std::vector<OVERLAPPED_ENTRY>> m_workerBuffers;
        std::vector<std::thread::id> m_workerThreadIds;
        std::vector<std::thread> m_workers;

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
        // - Pre-allocates all numThreads OVERLAPPED_ENTRY batch buffers (m_workerBuffers) and thread
        //   vectors BEFORE spawning any worker thread so workers perform zero post-launch buffer allocations.
        // - On partial thread-spawn failure, rollbackActiveWorker adjusts m_activeWorkers and
        //   rollbackWorkers invokes shutdown() to join already-spawned workers and close m_iocp.
        void Init(HANDLE _handle, size_t numThreads)
        {
            // Create the IOCP into a local RAII handle first so it will be closed
            // automatically if association, buffer preallocation, or thread creation fails.
            wil::unique_handle iocp(CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0));
            THROW_LAST_ERROR_IF_NULL(iocp.get());

            // associate the user handle/socket with our IOCP
            const auto* const assoc = CreateIoCompletionPort(_handle, iocp.get(), 0, 0);
            THROW_LAST_ERROR_IF_NULL(assoc);

            if (numThreads == 0)
            {
                numThreads = std::max<size_t>(1, std::thread::hardware_concurrency());
            }

            // Preallocate all per-worker OVERLAPPED_ENTRY batch buffers and thread metadata
            // BEFORE spawning any worker thread so no worker can fail on allocation post-launch.
            m_workerBuffers.reserve(numThreads);
            for (size_t i = 0; i < numThreads; ++i)
            {
                m_workerBuffers.emplace_back(m_batchSize);
            }
            m_workerThreadIds.reserve(numThreads);
            m_workers.reserve(numThreads);

            {
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                m_iocp = std::move(iocp);
            }

            auto rollbackWorkers = wil::scope_exit([&]() noexcept {
                shutdown();
            });

            for (size_t threadCount = 0; threadCount < numThreads; ++threadCount)
            {
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    ++m_activeWorkers;
                }
                auto rollbackActiveWorker = wil::scope_exit([&]() noexcept {
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    --m_activeWorkers;
                });

                m_workers.emplace_back(&ctThreadIocp_shard::WorkerLoop, this, threadCount);
                rollbackActiveWorker.release();
                m_workerThreadIds.push_back(m_workers.back().get_id());
            }

            rollbackWorkers.release();
        }

        // Preconditions: m_workerBuffers[index] is pre-allocated and m_activeWorkers was incremented
        // before spawning this thread.
        // Postconditions / Threading:
        // - Uses bounded GetQueuedCompletionStatusEx timeout (c_workerWaitTimeoutMs = 250ms) so exit
        //   still converges when m_closing && m_pendingRequests == 0 even if PQCS fails persistently.
        // - Destroys each ctThreadIocpCallbackInfo before DecrementPendingRequest().
        // - On shutdown sentinel exit, re-posts any extra sentinels consumed in the same batch so
        //   sibling workers are not starved, then decrements m_activeWorkers (waking m_cv at 0).
        void WorkerLoop(size_t index) noexcept
        {
            const auto workerExitGuard = wil::scope_exit([&]() noexcept {
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                CTS_FAIL_FAST_IF_MSG(
                    0 == m_activeWorkers,
                    "ctThreadIocp_shard::WorkerLoop: active worker count underflow");
                --m_activeWorkers;
                if (0 == m_activeWorkers)
                {
                    WakeAllConditionVariable(&m_cv);
                }
            });

            // if group affinities were provided, use SetThreadGroupAffinity which respects groups
            if (!m_groupAffinities.empty())
            {
                const GroupAffinity& ga = m_groupAffinities[index % m_groupAffinities.size()];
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

            auto& entries = m_workerBuffers[index];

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
                    entries.data(),
                    static_cast<ULONG>(entries.size()),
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
                    LOG_WIN32(gle);
                    break;
                }

                size_t shutdownSentinelCount = 0;
                for (ULONG i = 0; i < numRemoved; ++i)
                {
                    const OVERLAPPED_ENTRY& e = entries[i];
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
                        // Re-post extra shutdown sentinels consumed in this batch so sibling workers are not starved.
                        for (size_t extra = 1; extra < shutdownSentinelCount; ++extra)
                        {
                            if (!post_completion(c_shutdownCompletionKey, 0, nullptr))
                            {
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        }
    };

} // namespace ctl
