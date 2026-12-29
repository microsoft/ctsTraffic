/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// ReSharper disable CppInconsistentNaming
#pragma once

// cpp headers
#include <atomic>
#include <functional>
#include <memory>
#include <utility>
// os headers
#include <excpt.h>
#include <Windows.h>
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>

#include "ctFailfast.hpp"
#include "ctRundownCounter.hpp"
#include "ctThreadIocp_base.hpp"

namespace ctl
{
//
// not using an unnamed namespace as debugging this is unnecessarily difficult with Windows debuggers
//
//
// ctThreadIocpCallback_t is defined in ctThreadIocp_base.hpp (included above)
//
using ctThreadIocpDrainCallback_t = std::move_only_function<void() noexcept>;

//
// structure passed to the ctThreadIocp IO completion function
// - to allow the callback function to find the callback
//   associated with that completed OVERLAPPED* 
//
struct ctThreadIocpCallbackInfo
{
    OVERLAPPED ov{};
    PVOID padding{}; // required padding before the callback for the below static_assert alignment/sizing to be correct
    ctThreadIocpCallback_t callback;

    explicit ctThreadIocpCallbackInfo(ctThreadIocpCallback_t&& _callback) noexcept :
        callback(std::move(_callback))
    {
        ZeroMemory(&ov, sizeof ov);
    }

    ~ctThreadIocpCallbackInfo() noexcept = default;
    // non-copyable
    ctThreadIocpCallbackInfo(const ctThreadIocpCallbackInfo&) = delete;
    ctThreadIocpCallbackInfo& operator=(const ctThreadIocpCallbackInfo&) = delete;
    ctThreadIocpCallbackInfo(ctThreadIocpCallbackInfo&&) = delete;
    ctThreadIocpCallbackInfo& operator=(ctThreadIocpCallbackInfo&&) = delete;
};

// asserting at compile time, as we assume this when we reinterpret_cast in the callback
static_assert(sizeof(ctThreadIocpCallbackInfo) == sizeof(OVERLAPPED) + sizeof(PVOID) + sizeof(ctThreadIocpCallback_t));


// ctThreadIocp
//
// class that encapsulates the new-to-Vista ThreadPool APIs around OVERLAPPED IO completion ports
//
// it creates a handle to the system-managed thread pool, 
// - and exposes a method to get an OVERLAPPED* for asynchronous Win32 API calls which use OVERLAPPED I/O
//
// Basic usage:
// - construct a ctThreadIocp object by passing in the HANDLE/SOCKET on which overlapped IO calls will be made
// - call new_request to get an OVERLAPPED* for an asynchronous Win32 API call the associated HANDLE/SOCKET
//   - additionally pass a function to be invoked on IO completion 
// - if the Win32 API succeeds or returns ERROR_IO_PENDING:
//    - the user's callback function will be called on completion [if succeeds or fails]
//    - from the callback function, the user then calls GetOverlappedResult/WSAGetOverlappedResult 
//      on the given OVERLAPPED* to get further details of the IO request [status, bytes transferred]
// - if the Win32 API fails with an error other than ERROR_IO_PENDING
//    - the user *must* call cancel_request, providing the OVERLAPPED* used in the failed API call
//    - that OVERLAPPED* is no longer valid and cannot be reused 
//      [new_request must be called again for another OVERLAPPED*]
//
// Additional notes regarding OVERLAPPED I/O and threadpool lifetime:
// - the user must call new_request to get a new OVERLAPPED* before every Win32 API being made
//   - an OVERLAPPED* is valid only for that one API call and is invalid once the corresponding callback completes
// - if the IO call must be canceled after it completed successfully or returned ERROR_IO_PENDING,
//   the user should take care to call the appropriate API (CancelIo, CancelIoEx, CloseHandle, closesocket)
//   - the user should then expect the callback to be invoked for all IO requests on that HANDLE/SOCKET
// - passing _ptp_env == nullptr binds the TP_IO to Win32's default process threadpool (valid for
//   single-process executables and test hosts where all ctThreadIocp instances are explicitly drained
//   via drain() or close_async() before process/DLL teardown).
// - IoCompletionCallback calls DisassociateCurrentThreadFromCallback() after the user callback returns
//   and before decrementing the rundown counter. Consequently, once all outstanding requests drain to
//   zero (either observed by drain() or signaled to close_async()'s continuation), Win32's active
//   callback count on the TP_IO is 0, so CloseThreadpoolIo() / WaitForThreadpoolIoCallbacks() complete
//   without blocking even when invoked from the disassociated continuation thread.
class ctThreadIocp : public ctThreadIocp_base
{
public:
    //
    // These constructors can fail under low resources
    // - wil::ResultException (from the ThreadPool APIs)
    //
    explicit ctThreadIocp(HANDLE _handle, _In_opt_ PTP_CALLBACK_ENVIRON _ptp_env = nullptr) :
        m_state(std::make_shared<State>())
    {
        m_state->m_tpIo.reset(CreateThreadpoolIo(_handle, IoCompletionCallback, m_state.get(), _ptp_env));
        THROW_LAST_ERROR_IF_NULL(m_state->m_tpIo);
    }

    explicit ctThreadIocp(SOCKET _socket, _In_opt_ PTP_CALLBACK_ENVIRON _ptp_env = nullptr) :
        ctThreadIocp(reinterpret_cast<HANDLE>(_socket), _ptp_env) // NOLINT(performance-no-int-to-ptr)
    {
    }

    // Preconditions:
    // - If not already drained via close_async(), caller must satisfy drain()'s re-entrancy
    //   and threadpool-disjointness preconditions (never destroy an undrained ctThreadIocp from
    //   inside its own IoCompletionCallback or on a saturated shared bounded threadpool).
    // Postconditions:
    // - All admitted requests are drained and m_state / m_tpIo are released.
    ~ctThreadIocp() noexcept override
    {
        drain();
        m_state.reset();
    }

    ctThreadIocp(ctThreadIocp&& rhs) noexcept :
        m_state(std::move(rhs.m_state))
    {
    }

    ctThreadIocp& operator=(ctThreadIocp&& rhs) noexcept
    {
        if (this != &rhs)
        {
            drain();
            m_state.reset();
            m_state = std::move(rhs.m_state);
        }
        return *this;
    }

    // Preconditions:
    // - Caller must close or cancel the underlying HANDLE/SOCKET before calling drain() so
    //   pending I/O requests can complete.
    // - Must NOT be called from inside this object's own IoCompletionCallback (the callback would wait
    //   for itself). Debug builds (_DEBUG) detect this via IsCurrentThreadInCallback() and fail fast;
    //   Release builds do NOT check and the call blocks forever. Safe to call from a close_async()
    //   continuation after the callback frame has exited and DisassociateCurrentThreadFromCallback()
    //   has run on the callback thread.
    // - Must NOT run on the same bounded threadpool (PTP_CALLBACK_ENVIRON) as the callbacks it
    //   drains (use close_async() instead to avoid pool-exhaustion deadlock). Cross-object
    //   teardown (callback of IOCP A draining IOCP B) is valid only when A and B do not share
    //   a saturated bounded threadpool.
    // Postconditions:
    // - No-op on a moved-from object (!m_state).
    // - Admission for new_request() is permanently closed; all admitted requests have either
    //   been cancelled via cancel_request() or completed through IoCompletionCallback; and
    //   WaitForThreadpoolIoCallbacks(m_tpIo, FALSE) has returned with zero active callbacks.
    // Locking / Threading:
    // - Idempotent and safe for concurrent callers; blocks until rundown reaches 0 and TP_IO
    //   callbacks finish.
    void drain() const noexcept
    {
        if (!m_state)
        {
            return;
        }
#if defined(_DEBUG)
        CTS_FAIL_FAST_IF_MSG(
            m_state->IsCurrentThreadInCallback(),
            "ctThreadIocp::drain() cannot be called from inside its own IoCompletionCallback");
#endif
        m_state->m_rundown.ShutdownAndWait();
        if (m_state->m_tpIo)
        {
            WaitForThreadpoolIoCallbacks(m_state->m_tpIo.get(), FALSE);
        }
    }

    // Preconditions:
    // - Single-call invariant: must be called at most once per live ctThreadIocp instance
    //   (a second call fails fast via m_closeAsyncArmed). This guard is deliberately separate from
    //   ctRundownCounter's own once-only check: it fires BEFORE m_drainedCallback / m_asyncKeepAlive are
    //   overwritten below, which the rundown counter's check (inside CloseAsync) would be too late to prevent.
    // - Caller must not touch `this` after calling close_async() if onDrained may destroy *this.
    // Postconditions:
    // - Permanently closes admission for new_request() without blocking the calling thread.
    // - If 0 requests are outstanding (or *this is moved-from), onDrained runs inline before
    //   close_async() returns; otherwise the last IoCompletionCallback (strictly after
    //   DisassociateCurrentThreadFromCallback) or cancel_request() invokes onDrained once.
    // - Safe to invoke from inside a bounded threadpool worker without blocking pool threads.
    void close_async(ctThreadIocpDrainCallback_t onDrained) const noexcept
    {
        auto state = m_state;
        if (!state)
        {
            if (onDrained)
            {
                onDrained();
            }
            return;
        }

        const bool alreadyArmed = state->m_closeAsyncArmed.exchange(true, std::memory_order_acq_rel);
        CTS_FAIL_FAST_IF_MSG(
            alreadyArmed,
            "ctThreadIocp::close_async: called more than once on the same ctThreadIocp");

        state->m_drainedCallback = std::move(onDrained);
        state->m_asyncKeepAlive = state;
        auto* const rawState = state.get();
        state.reset();

        // Do not touch `this` after CloseAsync: if m_count == 0, OnRundownDrained runs inline
        // and may destroy *this before CloseAsync returns.
        rawState->m_rundown.CloseAsync(&OnRundownDrained, rawState);
    }

    //
    // new_request is expected to be called before each call to a Win32 function taking an OVERLAPPED*
    // - which the caller expects to have their noexcept callback invoked with the following signature:
    //     void callback_function(OVERLAPPED* _overlapped) noexcept
    //
    // The OVERLAPPED* returned is always owned by the object - never by the caller
    // - the caller is expected to pass it directly to a Win32 API
    // - after the callback completes, the OVERLAPPED* is no longer valid
    //
    // If the API which is given the associated HANDLE/SOCKET + OVERLAPPED* succeeds or returns ERROR_IO_PENDING,
    // - the OVERLAPPED* is now in-use and should not be touched until it's passed to the user's callback function
    //   [unless the user needs to cancel the IO request with another Win32 API call like CancelIoEx or closesocket]
    //
    // If the API which is given the associated HANDLE/SOCKET + OVERLAPPED* fails with an error other than ERROR_IO_PENDING
    // - the caller should immediately call cancel_request() with the corresponding OVERLAPPED*
    //
    // Throws wil::ResultException(ERROR_INVALID_PARAMETER) if _callback is empty, or
    // wil::ResultException(ERROR_OPERATION_ABORTED) if close_async() or drain() has already
    // closed admission. Callers can invoke new_request concurrently over the same HANDLE/SOCKET.
    //
    OVERLAPPED* new_request(ctThreadIocpCallback_t _callback) const override
    {
        THROW_WIN32_IF(ERROR_INVALID_PARAMETER, !_callback);

        const auto state = m_state;
        if (!state || !state->m_rundown.TryIncrement())
        {
            THROW_WIN32_MSG(ERROR_OPERATION_ABORTED, "ctThreadIocp::new_request called after shutdown/close");
        }

        // Roll back the rundown ref if allocating ctThreadIocpCallbackInfo throws so
        // TryIncrement() and StartThreadpoolIo() remain strictly 1:1 paired.
        auto rollback = wil::scope_exit([&]() noexcept {
            state->m_rundown.Decrement();
        });

        auto* new_callback = new ctThreadIocpCallbackInfo(std::move(_callback));

        // All remaining calls are noexcept; commit admission and pair with StartThreadpoolIo.
        rollback.release();
        StartThreadpoolIo(state->m_tpIo.get());
        ZeroMemory(&new_callback->ov, sizeof OVERLAPPED);
        return &new_callback->ov;
    }

    // Preconditions:
    // - *this must not be moved-from (fails fast if !m_state).
    // - pOverlapped must be an OVERLAPPED* returned by new_request() whose Win32 I/O call
    //   failed synchronously with an error other than ERROR_IO_PENDING (or completed inline
    //   with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS).
    // Postconditions:
    // - Calls CancelThreadpoolIo(), deletes the associated ctThreadIocpCallbackInfo (pOverlapped
    //   is invalid thereafter), and decrements m_rundown last (may invoke close_async()
    //   continuation inline and destroy *this).
    // - Does NOT cancel an already-pending kernel I/O (use CancelIoEx/CloseHandle/closesocket).
    void cancel_request(const OVERLAPPED* pOverlapped) const noexcept override
    {
        const auto state = m_state;
        CTS_FAIL_FAST_IF_MSG(
            !state,
            "ctThreadIocp::cancel_request called on moved-from ctThreadIocp");
        CancelThreadpoolIo(state->m_tpIo.get());
        const auto* const old_request = reinterpret_cast<const ctThreadIocpCallbackInfo*>(pOverlapped);
        delete old_request;
        // Decrement last: if close_async() is armed, its continuation may run inline and destroy *this.
        state->m_rundown.Decrement();
    }

    ctThreadIocp() = delete;
    ctThreadIocp(const ctThreadIocp&) = delete;
    ctThreadIocp& operator=(const ctThreadIocp&) = delete;

private:
    // Shared heap state owned by ctThreadIocp and pinned on the stack of every active
    // IoCompletionCallback (plus m_asyncKeepAlive while close_async() is pending).
    // Debug builds (_DEBUG) also track active callback threads via an intrusive, allocation-free
    // doubly-linked list (ActiveCallbackNode / ScopedActiveCallback) protected by m_activeCallbackLock
    // so drain() can fail fast on same-thread re-entrant teardown. Release builds omit the list
    // (it costs two exclusive SRW acquisitions per I/O completion).
    struct State : std::enable_shared_from_this<State>
    {
#if defined(_DEBUG)
        // Intrusive stack-allocated node linking one active IoCompletionCallback frame on
        // m_threadId into State::m_activeCallbackHead (guarded by m_activeCallbackLock).
        struct ActiveCallbackNode
        {
            DWORD m_threadId = 0;
            ActiveCallbackNode* m_prev = nullptr;
            ActiveCallbackNode* m_next = nullptr;
        };

        // RAII frame guard around InvokeCallbackSeh(): pushes the current thread's
        // ActiveCallbackNode on construction and pops it on destruction (strictly before
        // DisassociateCurrentThreadFromCallback and m_rundown.Decrement()).
        class ScopedActiveCallback
        {
        public:
            explicit ScopedActiveCallback(State& state) noexcept :
                m_state(state),
                m_node{ .m_threadId = GetCurrentThreadId(), .m_prev = nullptr, .m_next = nullptr }
            {
                m_state.PushActiveCallback(m_node);
            }

            ~ScopedActiveCallback() noexcept
            {
                m_state.PopActiveCallback(m_node);
            }

            ScopedActiveCallback(const ScopedActiveCallback&) = delete;
            ScopedActiveCallback& operator=(const ScopedActiveCallback&) = delete;
            ScopedActiveCallback(ScopedActiveCallback&&) = delete;
            ScopedActiveCallback& operator=(ScopedActiveCallback&&) = delete;

        private:
            State& m_state;
            ActiveCallbackNode m_node;
        };

        // Locking / Threading: acquires m_activeCallbackLock exclusively only for O(1) list link.
        void PushActiveCallback(ActiveCallbackNode& node) noexcept
        {
            const auto lock = m_activeCallbackLock.lock_exclusive();
            node.m_prev = nullptr;
            node.m_next = m_activeCallbackHead;
            if (m_activeCallbackHead != nullptr)
            {
                m_activeCallbackHead->m_prev = &node;
            }
            m_activeCallbackHead = &node;
        }

        // Preconditions: node is currently linked in m_activeCallbackHead (fails fast on corruption).
        // Locking / Threading: acquires m_activeCallbackLock exclusively only for O(1) list unlink.
        void PopActiveCallback(ActiveCallbackNode& node) noexcept
        {
            const auto lock = m_activeCallbackLock.lock_exclusive();
            if (node.m_prev != nullptr)
            {
                node.m_prev->m_next = node.m_next;
            }
            else
            {
                CTS_FAIL_FAST_IF_MSG(
                    m_activeCallbackHead != &node,
                    "ctThreadIocp::State::PopActiveCallback: active callback list corruption");
                m_activeCallbackHead = node.m_next;
            }
            if (node.m_next != nullptr)
            {
                node.m_next->m_prev = node.m_prev;
            }
            node.m_prev = nullptr;
            node.m_next = nullptr;
        }

        // Locking / Threading: acquires m_activeCallbackLock shared and scans active callback frames.
        // Postconditions: returns true iff the calling thread is currently inside InvokeCallbackSeh()
        // for this State (returns false once ScopedActiveCallback exits, before disassociation).
        [[nodiscard]] bool IsCurrentThreadInCallback() const noexcept
        {
            const DWORD currentThreadId = GetCurrentThreadId();
            const auto lock = m_activeCallbackLock.lock_shared();
            for (const auto* node = m_activeCallbackHead; node != nullptr; node = node->m_next)
            {
                if (node->m_threadId == currentThreadId)
                {
                    return true;
                }
            }
            return false;
        }
#endif

        // Declared before m_tpIo so m_tpIo is always closed before m_rundown (and, in Debug,
        // m_activeCallbackLock) is destroyed.
        ctRundownCounter m_rundown;
#if defined(_DEBUG)
        mutable wil::srwlock m_activeCallbackLock;
        ActiveCallbackNode* m_activeCallbackHead = nullptr;
#endif
        ctThreadIocpDrainCallback_t m_drainedCallback;
        std::shared_ptr<State> m_asyncKeepAlive;
        wil::unique_threadpool_io_nocancel m_tpIo{};
        std::atomic<bool> m_closeAsyncArmed{ false };
    };

    std::shared_ptr<State> m_state;

    static void OnRundownDrained(void* context) noexcept
    {
        auto* const rawState = static_cast<State*>(context);
        CTS_FAIL_FAST_IF_MSG(
            nullptr == rawState,
            "ctThreadIocp::OnRundownDrained: null State context");

        // Move keep-alive and callback to stack locals and release m_asyncKeepAlive before
        // invoking onDrained so destroying ctThreadIocp inside onDrained releases State immediately
        // on the inline drain path without retaining an extra reference.
        auto keepAlive = std::move(rawState->m_asyncKeepAlive);
        auto onDrained = std::move(rawState->m_drainedCallback);
        keepAlive.reset();
        if (onDrained)
        {
            onDrained();
        }
    }

    static void InvokeCallbackSeh(PVOID _overlapped) noexcept
    {
        // this code may look really odd
        // the Win32 TP APIs eat stack overflow exceptions and reuses the thread for the next TP request
        // it is *not* expected that callers can/will harden their callback functions to be resilient to running out of stack at any moment
        // since we *do* hit this in stress, and we face ugly lock-related breaks since an SEH was swallowed while a callback held a lock,
        // we're working really hard to break and never let TP swallowing SEH exceptions
        const EXCEPTION_POINTERS* exr = nullptr;
        __try
        {
            auto* _request = static_cast<ctThreadIocpCallbackInfo*>(_overlapped);
            if (_request->callback)
            {
                _request->callback(static_cast<OVERLAPPED*>(_overlapped));
            }
            delete _request;
        }
        // ReSharper disable once CppAssignedValueIsNeverUsed (exr is used in the except handler)
        __except (exr = GetExceptionInformation(), EXCEPTION_EXECUTE_HANDLER)
        {
            __try
            {
                RaiseException(
                    exr->ExceptionRecord->ExceptionCode,
                    EXCEPTION_NONCONTINUABLE,
                    exr->ExceptionRecord->NumberParameters,
                    exr->ExceptionRecord->ExceptionInformation);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                __debugbreak();
            }
        }
    }

    static void CALLBACK IoCompletionCallback(
        PTP_CALLBACK_INSTANCE _instance,
        PVOID _context,
        PVOID _overlapped,
        ULONG /*_ioResult*/,
        ULONG_PTR /*_numberOfBytesTransferred*/,
        PTP_IO /*_io*/) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            nullptr == _context,
            "ctThreadIocp::IoCompletionCallback: null State context");

        // Hold a stack shared_ptr<State> for the entire callback lifetime so State remains valid
        // even if the user callback or close_async() continuation destroys ctThreadIocp.
        const auto state = static_cast<State*>(_context)->shared_from_this();
        {
#if defined(_DEBUG)
            const State::ScopedActiveCallback activeCallback(*state);
#endif
            InvokeCallbackSeh(_overlapped);
        }

        // Ordering invariants on this callback frame:
        // 1. (Debug) ScopedActiveCallback has already popped (IsCurrentThreadInCallback() is now false).
        // 2. DisassociateCurrentThreadFromCallback(_instance) must run ONCE per callback instance
        //    and STRICTLY BEFORE state->m_rundown.Decrement() so any close_async() continuation
        //    (or unblocked drain()) invoked when rundown reaches 0 can safely destroy ctThreadIocp
        //    and close/wait on m_tpIo from this thread without self-deadlock.
        DisassociateCurrentThreadFromCallback(_instance);
        state->m_rundown.Decrement();
    }
};
} // namespace ctl
