// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once
#include <deque>
#include <functional>
#include <memory>
#include <variant>
#include <Windows.h>

#include <wil/resource.h>

namespace ctl
{
	// forward-declare classes that can instantiate a ctThreadpoolQueueWaitableResult object
	enum class ctThreadpoolGrowthPolicy : std::uint8_t
	{
		Growable,
		Flat
	};

	template <ctThreadpoolGrowthPolicy GrowthPolicy>
	class ctThreadpoolQueue;

	class ctThreadpoolQueueWaitableResultInterface
	{
	public:
		ctThreadpoolQueueWaitableResultInterface() = default;
		virtual ~ctThreadpoolQueueWaitableResultInterface() = default;

		ctThreadpoolQueueWaitableResultInterface(ctThreadpoolQueueWaitableResultInterface&&) noexcept = delete;
		ctThreadpoolQueueWaitableResultInterface& operator=(ctThreadpoolQueueWaitableResultInterface&&) noexcept = delete;
		ctThreadpoolQueueWaitableResultInterface(const ctThreadpoolQueueWaitableResultInterface&) = delete;
		ctThreadpoolQueueWaitableResultInterface& operator=(const ctThreadpoolQueueWaitableResultInterface&) = delete;

	private:
		// limit who can run() and abort()
		template <ctThreadpoolGrowthPolicy GrowthPolicy>
		friend class ctThreadpoolQueue;

		virtual void run() noexcept = 0;
		virtual void abort() noexcept = 0;
	};

	template <typename TReturn>
	class ctThreadpoolQueueWaitableResult final : public ctThreadpoolQueueWaitableResultInterface
	{
	public:
		// throws a wil exception on failure
		template <typename FunctorType>
		explicit ctThreadpoolQueueWaitableResult(FunctorType&& functor) :
			m_function(std::forward<FunctorType>(functor))
		{
		}

		~ctThreadpoolQueueWaitableResult() override = default;

		// Preconditions:
		// - Must NOT block indefinitely from inside the owning ctThreadpoolQueue's own WorkCallback
		//   (IsRunningInQueue() == true) while waiting on an item queued behind it (single-threaded pool deadlock).
		// Postconditions:
		// - Returns ERROR_TIMEOUT if not signaled within timeout (repeatable probe; m_internalError unchanged).
		// - Once signaled, returns NO_ERROR if the functor completed without throwing, ERROR_CANCELLED if
		//   aborted before starting (via cancel() or Flat displacement), or the caught Win32/HRESULT error.
		DWORD wait(DWORD timeout) const noexcept
		{
			if (!m_completionSignal.wait(timeout))
			{
				// not setting m_internalError to timeout
				// since the caller is allowed to try to wait() again later
				return ERROR_TIMEOUT;
			}
			const auto lock = m_lock.lock();
			return m_internalError;
		}

		// waitable event handle, signaled when the callback has run to completion (or failed)
		HANDLE notification_event() const noexcept
		{
			return m_completionSignal.get();
		}

		// Preconditions: valid only after wait() has returned NO_ERROR (RanToCompletion).
		const TReturn& read_result() const noexcept
		{
			return m_result;
		}

		// Preconditions: valid only after wait() has returned NO_ERROR; call at most once (moves out m_result).
		TReturn move_result() noexcept
		{
			TReturn moveOut(std::move(m_result));
			return moveOut;
		}

		// non-copyable
		ctThreadpoolQueueWaitableResult(const ctThreadpoolQueueWaitableResult&) = delete;
		ctThreadpoolQueueWaitableResult& operator=(const ctThreadpoolQueueWaitableResult&) = delete;
		ctThreadpoolQueueWaitableResult(ctThreadpoolQueueWaitableResult&&) noexcept = delete;
		ctThreadpoolQueueWaitableResult& operator=(ctThreadpoolQueueWaitableResult&&) noexcept = delete;

	private:
		// State transitions (guarded by m_lock):
		// - NotYetRun -> Running -> RanToCompletion (on WorkCallback execution; functor runs outside m_lock)
		// - NotYetRun -> Canceled (on abort(), setting m_internalError = ERROR_CANCELLED)
		void run() noexcept override
		{
			// we are now running in the TP callback
			{
				const auto lock = m_lock.lock();
				if (m_runStatus != RunStatus::NotYetRun)
				{
					// return early - the caller has already canceled this
					return;
				}
				m_runStatus = RunStatus::Running;
			}

			DWORD error = NO_ERROR;
			try
			{
				m_result = std::move(m_function());
			}
			catch (...)
			{
				const HRESULT hr = wil::ResultFromCaughtException();
				// HRESULT_TO_WIN32
				error = HRESULT_FACILITY(hr) == FACILITY_WIN32 ? HRESULT_CODE(hr) : hr;
			}

			const auto lock = m_lock.lock();
			WI_ASSERT(m_runStatus == RunStatus::Running);
			m_runStatus = RunStatus::RanToCompletion;
			m_internalError = error;
			m_completionSignal.SetEvent();
		}

		void abort() noexcept override
		{
			const auto lock = m_lock.lock();
			// only override the error if we know we haven't started running their functor
			if (m_runStatus == RunStatus::NotYetRun)
			{
				m_runStatus = RunStatus::Canceled;
				m_internalError = ERROR_CANCELLED;
				m_completionSignal.SetEvent();
			}
		}

		std::function<TReturn()> m_function;
		wil::unique_event m_completionSignal{ wil::EventOptions::ManualReset };
		mutable wil::critical_section m_lock{ 200 };
		TReturn m_result{};
		DWORD m_internalError = NO_ERROR;

		enum class RunStatus : std::uint8_t
		{
			NotYetRun,
			Running,
			RanToCompletion,
			Canceled
		} m_runStatus{ RunStatus::NotYetRun };
	};


	template <ctThreadpoolGrowthPolicy GrowthPolicy>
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
		// - On Growable queues, appends functor FIFO; on Flat queues, replaces any queued unstarted item
		//   in-place and aborts that displaced waitable item (returning ERROR_CANCELLED to its waiters).
		// - If cancel() has already started, immediately aborts the returned waitable result (ERROR_CANCELLED).
		// - Returns nullptr if allocation or enqueue throws.
		template <typename TReturn, typename FunctorType>
		std::shared_ptr<ctThreadpoolQueueWaitableResult<TReturn>> submit_with_results(FunctorType&& functor) noexcept try
		{
			auto returnResult{ std::make_shared<ctThreadpoolQueueWaitableResult<TReturn>>(std::forward<FunctorType>(functor)) };
			if (!EnqueueItem(FunctionVariantT(std::in_place_type<WaitableFunctionT>, returnResult)))
			{
				static_cast<ctThreadpoolQueueWaitableResultInterface*>(returnResult.get())->abort();
			}
			return returnResult;
		}
		catch (...)
		{
			LOG_CAUGHT_EXCEPTION();
			return nullptr;
		}

		// Postconditions:
		// - Enqueues functor (FIFO for Growable; single-slot latest-wins replacement for Flat).
		// - Returns true iff EnqueueItem() accepted the item; returns false if cancel() has already
		//   closed admission, m_tpHandle is null, or an exception was caught and logged.
		template <typename FunctorType>
		bool submit(FunctorType&& functor) noexcept try
		{
			return EnqueueItem(FunctionVariantT(std::in_place_type<SimpleFunctionT>, std::forward<FunctorType>(functor)));
		}
		catch (...)
		{
			LOG_CAUGHT_EXCEPTION();
			return false;
		}

		// Preconditions:
		// - GrowthPolicy MUST be Growable (fails fast on Flat because later submissions could displace it).
		// - Functor must return HRESULT.
		// - Must NOT be called from inside this queue's own callback thread (IsRunningInQueue() == true),
		//   which would self-deadlock the single-threaded pool.
		// Postconditions:
		// - Blocks until functor executes or is aborted, returning its HRESULT (or HRESULT_FROM_WIN32 error).
		template <typename FunctorType>
		HRESULT submit_and_wait(FunctorType&& functor) noexcept try
		{
			if constexpr (GrowthPolicy == ctThreadpoolGrowthPolicy::Growable)
			{
				FAIL_FAST_IF_MSG(IsRunningInQueue(), "ctThreadpoolQueue::submit_and_wait() called from inside its own callback: it would wait for itself");

				HRESULT hr = HRESULT_FROM_WIN32(ERROR_OUTOFMEMORY);
				if (const auto waitableResult = submit_with_results<HRESULT>(std::forward<FunctorType>(functor)))
				{
					hr = HRESULT_FROM_WIN32(waitableResult->wait(INFINITE));
					if (SUCCEEDED(hr))
					{
						hr = waitableResult->read_result();
					}
				}
				return hr;
			}
			else
			{
				// this is not applicable for flat queues
				FAIL_FAST_MSG("submit_and_wait only supported with Growable queues");
			}
		}
		CATCH_RETURN()

		// Preconditions:
		// - Must NOT be called from inside WorkCallback (IsRunningInQueue() == true): draining the
		//   single-threaded pool from its own worker callback will self-deadlock.
		// State transitions:
		// - Open (!m_canceled) -> Canceling (m_canceled && !m_cancelComplete) -> Canceled (m_cancelComplete).
		// Postconditions:
		// - Idempotent and safe for concurrent callers (non-owners wait on m_cancelCv until m_cancelComplete).
		// - Admission is permanently closed; all queued unstarted waitable items are aborted strictly outside
		//   m_lock; then tpHandleToClose and m_tpEnvironment are drained/closed strictly outside m_lock so
		//   an active WorkCallback acquiring m_lock cannot lock-order deadlock.
		void cancel() noexcept
		{
			FAIL_FAST_IF_MSG(IsRunningInQueue(), "ctThreadpoolQueue::cancel() called from inside its own callback: it would wait for itself");

			std::deque<FunctionVariantT> itemsToAbort;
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
				itemsToAbort = std::move(m_workItems);
				m_workItems.clear();
				tpHandleToClose = std::move(m_tpHandle);
			}

			// Immediately release anyone waiting on queued work items not yet run, outside m_lock.
			for (const auto& work : itemsToAbort)
			{
				AbortIfWaitable(work);
			}
			itemsToAbort.clear();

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
		using WaitableFunctionT = std::shared_ptr<ctThreadpoolQueueWaitableResultInterface>;
		using FunctionVariantT = std::variant<SimpleFunctionT, WaitableFunctionT>;

		// the lock must be destroyed *after* the TP object (thus must be declared first)
		// since the lock is used in the TP callback
		// the lock is mutable to allow us to acquire the lock in const methods
		mutable SRWLOCK m_lock = SRWLOCK_INIT;
		mutable CONDITION_VARIABLE m_cancelCv = CONDITION_VARIABLE_INIT;
		TpEnvironment m_tpEnvironment;
		_Guarded_by_(m_lock) wil::unique_threadpool_work m_tpHandle;
		_Guarded_by_(m_lock) std::deque<FunctionVariantT> m_workItems;
		_Guarded_by_(m_lock) bool m_canceled{ false };
		_Guarded_by_(m_lock) bool m_cancelComplete{ false };
		mutable LONG64 m_threadpoolThreadId{ 0 }; // useful for callers to assert they are running within the queue

		static void AbortIfWaitable(const FunctionVariantT& work) noexcept
		{
			if (const auto* pWaitableWorkItem = std::get_if<WaitableFunctionT>(&work))
			{
				if (*pWaitableWorkItem)
				{
					(*pWaitableWorkItem)->abort();
				}
			}
		}

		// Locking / Threading:
		// - Acquires m_lock exclusively to serialize admission, Flat replacement, and SubmitThreadpoolWork()
		//   against cancel() so no item can be stranded on a closing TP_WORK.
		// - Growable: appends to m_workItems and submits 1:1 SubmitThreadpoolWork() under m_lock.
		// - Flat: when empty, appends and submits; when non-empty, swaps replacement in-place into
		//   m_workItems.front() (zero allocation, strong OOM safety, reuses the pending TP submission)
		//   and aborts any displaced waitable item strictly outside m_lock so waiters never hang.
		// Postconditions: returns false iff queue is already canceled or m_tpHandle is null.
		bool EnqueueItem(FunctionVariantT item)
		{
			FunctionVariantT displacedItem;
			bool hasDisplaced = false;
			{
				const auto queueLock = wil::AcquireSRWLockExclusive(&m_lock);
				if (m_canceled || !m_tpHandle)
				{
					return false;
				}

				if constexpr (GrowthPolicy == ctThreadpoolGrowthPolicy::Flat)
				{
					if (m_workItems.empty())
					{
						m_workItems.emplace_back(std::move(item));
						SubmitThreadpoolWork(m_tpHandle.get());
					}
					else
					{
						displacedItem.swap(item);
						m_workItems.front().swap(displacedItem);
						hasDisplaced = true;
					}
				}
				else
				{
					m_workItems.emplace_back(std::move(item));
					SubmitThreadpoolWork(m_tpHandle.get());
				}
			}

			if (hasDisplaced)
			{
				AbortIfWaitable(displacedItem);
			}
			return true;
		}

		// Locking / Threading:
		// - Acquires m_lock exclusively only to pop the front work item and publish m_threadpoolThreadId.
		// - Executes the dequeued functor strictly outside m_lock and resets m_threadpoolThreadId on exit.
		static void CALLBACK WorkCallback(PTP_CALLBACK_INSTANCE, void* context, PTP_WORK) noexcept try
		{
			auto* pThis = static_cast<ctThreadpoolQueue*>(context);

			FunctionVariantT work;
			{
				const auto queueLock = wil::AcquireSRWLockExclusive(&pThis->m_lock);

				if (pThis->m_canceled || pThis->m_workItems.empty())
				{
					// pThis object is being canceled/destroyed and the queue was cleared
					return;
				}

				std::swap(work, pThis->m_workItems.front());
				pThis->m_workItems.pop_front();

				InterlockedExchange64(&pThis->m_threadpoolThreadId, GetThreadId(GetCurrentThread()));
			}

			// run the tasks outside the ctThreadpoolQueue lock
			const auto resetThreadIdOnExit = wil::scope_exit([pThis]() noexcept { InterlockedExchange64(&pThis->m_threadpoolThreadId, 0ll); });
			if (work.index() == 0)
			{
				const auto& workItem = std::get<SimpleFunctionT>(work);
				workItem();
			}
			else
			{
				const auto& waitableWorkItem = std::get<WaitableFunctionT>(work);
				waitableWorkItem->run();
			}
		}
		CATCH_LOG()
	};
} // namespace
