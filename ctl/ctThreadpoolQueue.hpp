// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once
#include <functional>
#include <utility>
#include <Windows.h>

#include <wil/resource.h>

namespace ctl
{
	// A single-threaded, single-slot, latest-wins coalescing work queue.
	//
	// - At most one functor is ever pending (queued, not yet started). Submitting while one is already pending
	//   replaces it in place: the displaced functor is destroyed without running.
	// - A functor that has started running is unaffected by later submits; the next submit queues a new pending
	//   functor that runs after the running one returns (never concurrently with it).
	// - Callers that need every submitted functor to run must NOT use this class.
	class ctThreadpoolQueue
	{
	public:
		explicit ctThreadpoolQueue() :
			m_tpEnvironment(0, 1)
		{
			// create a single-threaded threadpool
			m_tpHandle = m_tpEnvironment.create_tp(WorkCallback, this);
		}

		// Postconditions:
		// - Returns true iff the functor was accepted: it is now the pending functor and will run on the
		//   queue's thread unless a later submit() displaces it first.
		// - Returns false if cancel() has already closed admission, m_tpHandle is null, or an exception was
		//   caught and logged; the functor is never run in that case.
		// - Never allocates or destroys a functor while holding m_lock.
		template <typename FunctorType>
		bool submit(FunctorType&& functor) noexcept try
		{
			return EnqueueItem(SimpleFunctionT(std::forward<FunctorType>(functor)));
		}
		catch (...)
		{
			LOG_CAUGHT_EXCEPTION();
			return false;
		}

		// Preconditions:
		// - Must NOT be called from inside WorkCallback (IsRunningInQueue() == true): draining the
		//   single-threaded pool from its own worker callback will self-deadlock.
		// State transitions:
		// - Open (!m_canceled) -> Canceling (m_canceled && !m_cancelComplete) -> Canceled (m_cancelComplete).
		// Postconditions:
		// - Idempotent and safe for concurrent callers (non-owners wait on m_cancelCv until m_cancelComplete).
		// - Admission is permanently closed; a pending unstarted functor is discarded strictly outside m_lock;
		//   then tpHandleToClose and m_tpEnvironment are drained/closed strictly outside m_lock so
		//   an active WorkCallback acquiring m_lock cannot lock-order deadlock.
		// - Any functor already running has returned before cancel() returns.
		void cancel() noexcept
		{
			FAIL_FAST_IF_MSG(IsRunningInQueue(), "ctThreadpoolQueue::cancel() called from inside its own callback: it would wait for itself");

			SimpleFunctionT discardedItem;
			wil::unique_threadpool_work tpHandleToClose;
			{
				const auto queueLock = wil::AcquireSRWLockExclusive(&m_lock);
				if (m_canceled)
				{
					while (!m_cancelComplete)
					{
						SleepConditionVariableSRW(&m_cancelCv, &m_lock, INFINITE, 0);
					}
					return;
				}

				m_canceled = true;
				discardedItem.swap(m_pendingItem);
				tpHandleToClose = std::move(m_tpHandle);
			}

			discardedItem = nullptr;

			// Drain and close threadpool work callbacks strictly outside m_lock to avoid
			// lock-order deadlock with an active WorkCallback acquiring m_lock.
			tpHandleToClose.reset();
			m_tpEnvironment.reset();

			{
				const auto queueLock = wil::AcquireSRWLockExclusive(&m_lock);
				m_cancelComplete = true;
				WakeAllConditionVariable(&m_cancelCv);
			}
		}

		// True only on the queue's own worker thread while a functor is running.
		bool IsRunningInQueue() const noexcept
		{
			const auto currentThreadId = GetThreadId(GetCurrentThread());
			return currentThreadId == static_cast<DWORD>(InterlockedCompareExchange64(&m_threadpoolThreadId, 0ll, 0ll));
		}

		// Preconditions: inherits cancel()'s callback-thread restriction (never destroy from inside WorkCallback).
		~ctThreadpoolQueue() noexcept
		{
			cancel();
		}

		ctThreadpoolQueue(const ctThreadpoolQueue&) = delete;
		ctThreadpoolQueue& operator=(const ctThreadpoolQueue&) = delete;
		ctThreadpoolQueue(ctThreadpoolQueue&&) = delete;
		ctThreadpoolQueue& operator=(ctThreadpoolQueue&&) = delete;

	private:
		struct TpEnvironment
		{
			using unique_tp_pool = wil::unique_any<PTP_POOL, decltype(&CloseThreadpool), CloseThreadpool>;
			unique_tp_pool m_threadPool;

			using unique_tp_env = wil::unique_struct<TP_CALLBACK_ENVIRON, decltype(&DestroyThreadpoolEnvironment), DestroyThreadpoolEnvironment>;
			unique_tp_env m_tpEnvironment;

			TpEnvironment(DWORD countMinThread, DWORD countMaxThread)
			{
				InitializeThreadpoolEnvironment(&m_tpEnvironment);

				m_threadPool.reset(CreateThreadpool(nullptr));
				THROW_LAST_ERROR_IF_NULL(m_threadPool.get());

				// Set min and max thread counts for custom thread pool
				THROW_LAST_ERROR_IF(!SetThreadpoolThreadMinimum(m_threadPool.get(), countMinThread));
				SetThreadpoolThreadMaximum(m_threadPool.get(), countMaxThread);
				SetThreadpoolCallbackPool(&m_tpEnvironment, m_threadPool.get());
			}

			wil::unique_threadpool_work create_tp(PTP_WORK_CALLBACK callback, void* pv)
			{
				wil::unique_threadpool_work newThreadpool(CreateThreadpoolWork(callback, pv, m_threadPool ? &m_tpEnvironment : nullptr));
				THROW_LAST_ERROR_IF_NULL(newThreadpool.get());
				return newThreadpool;
			}

			void reset() noexcept
			{
				m_tpEnvironment.reset();
				m_threadPool.reset();
			}
		};

		using SimpleFunctionT = std::function<void()>;

		// the lock must be destroyed *after* the TP object (thus must be declared first)
		// since the lock is used in the TP callback
		// the lock is mutable to allow us to acquire the lock in const methods
		mutable SRWLOCK m_lock = SRWLOCK_INIT;
		mutable CONDITION_VARIABLE m_cancelCv = CONDITION_VARIABLE_INIT;
		TpEnvironment m_tpEnvironment;
		_Guarded_by_(m_lock) wil::unique_threadpool_work m_tpHandle;
		// an empty std::function means nothing is pending
		_Guarded_by_(m_lock) SimpleFunctionT m_pendingItem;
		_Guarded_by_(m_lock) bool m_canceled{ false };
		_Guarded_by_(m_lock) bool m_cancelComplete{ false };
		mutable LONG64 m_threadpoolThreadId{ 0 }; // useful for callers to assert they are running within the queue

		// Locking / Threading:
		// - Acquires m_lock exclusively to serialize admission, replacement, and SubmitThreadpoolWork()
		//   against cancel() so no item can be stranded on a closing TP_WORK.
		// - When nothing is pending, installs the item and submits one TP_WORK; when something is pending,
		//   swaps the item in place (reusing the already-submitted TP_WORK) so exactly one WorkCallback
		//   runs per pending item. The displaced functor is destroyed strictly outside m_lock.
		// Postconditions: returns false iff queue is already canceled or m_tpHandle is null.
		bool EnqueueItem(SimpleFunctionT item)
		{
			{
				const auto queueLock = wil::AcquireSRWLockExclusive(&m_lock);
				if (m_canceled || !m_tpHandle)
				{
					return false;
				}

				const bool wasPending = static_cast<bool>(m_pendingItem);
				m_pendingItem.swap(item);
				if (!wasPending)
				{
					SubmitThreadpoolWork(m_tpHandle.get());
				}
			}

			// 'item' now holds the displaced functor (empty if none) and is destroyed here, outside m_lock.
			return true;
		}

		// Locking / Threading:
		// - Acquires m_lock exclusively only to take the pending item and publish m_threadpoolThreadId.
		// - Executes the dequeued functor strictly outside m_lock and resets m_threadpoolThreadId on exit.
		static void CALLBACK WorkCallback(PTP_CALLBACK_INSTANCE, void* context, PTP_WORK) noexcept try
		{
			auto* pThis = static_cast<ctThreadpoolQueue*>(context);

			SimpleFunctionT work;
			{
				const auto queueLock = wil::AcquireSRWLockExclusive(&pThis->m_lock);

				if (pThis->m_canceled || !pThis->m_pendingItem)
				{
					// pThis object is being canceled/destroyed and the queue was cleared
					return;
				}

				work.swap(pThis->m_pendingItem);

				InterlockedExchange64(&pThis->m_threadpoolThreadId, GetThreadId(GetCurrentThread()));
			}

			// run the task outside the ctThreadpoolQueue lock
			const auto resetThreadIdOnExit = wil::scope_exit([pThis]() noexcept { InterlockedExchange64(&pThis->m_threadpoolThreadId, 0ll); });
			work();
		}
		CATCH_LOG()
	};
} // namespace
