/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstdint>
#include <memory>
#include <functional>
#include <optional>
#include <type_traits>
#include <utility>
// os headers
#include <Windows.h>
// ctl headers
#include <ctThreadIocp.hpp>
// project headers
#include "ctsIOPatternInterface.h"
#include "ctsIOTask.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

namespace ctsTraffic
{
namespace details::pattern
{
class ctsIoPatternUdpProductionServices;
}

//
// forward declare ctsSocketState
// - can't include ctsSocketState.h in this header to avoid circular declarations
//
class ctsSocketState;

//
// A safe socket container
// - ensures has a lock on the socket while in scope
//
class ctsSocket : public std::enable_shared_from_this<ctsSocket>
{
public:
    class SocketReference
    {
    public:
        SocketReference(SocketReference&&) = default;
        SocketReference& operator=(SocketReference&&) = delete;
        SocketReference(const SocketReference&) = delete;
        SocketReference& operator=(const SocketReference&) = delete;
        ~SocketReference() = default;

        [[nodiscard]] SOCKET GetSocket() const noexcept
        {
            return m_socket;
        }

        [[nodiscard]] std::shared_ptr<ctsIoPatternInterface> GetPattern() const noexcept
        {
            return m_patternWeakRef.lock();
        }

    private:
        friend class ctsSocket;

        SocketReference(wil::cs_leave_scope_exit&& socketLock, SOCKET socket, std::weak_ptr<ctsIoPatternInterface> patternWeakRef) noexcept :
            m_socketLock(std::move(socketLock)), m_socket(socket), m_patternWeakRef(std::move(patternWeakRef))
        {
        }

        const wil::cs_leave_scope_exit m_socketLock;
        const SOCKET m_socket = INVALID_SOCKET;
        const std::weak_ptr<ctsIoPatternInterface> m_patternWeakRef;
    };

    [[nodiscard]] SocketReference AcquireSocketLock() const noexcept;

    //
    // constructor requiring a parent ctsSocketState weak reference
    //
    explicit ctsSocket(std::weak_ptr<ctsSocketState> parent) noexcept;

    _No_competing_thread_ ~ctsSocket() noexcept;

    //
    // Assigns the object a new SOCKET value and fully initializes the object for use
    //
    // Must still be the default initialized SOCKET value
    // - if set_socket() is called twice, will RaiseException
    //
    // Cannot call any method in this object before this method succeeds
    //
    // A no-fail operation
    //
    void SetSocket(SOCKET socket, bool requireAck = true) noexcept;

    //
    // Safely closes the encapsulated socket 
    // - this is not necessary nor recommended for typical usage patterns
    // This is the *only* safe way to close the socket.
    // - calling closesocket() is not allowed for callers to invoke directly
    // - as doing so changes this SOCKET state outside of this container's knowledge
    //
    // It's made available for injectors who may want to close the SOCKET at random times
    // 
    int CloseSocket(uint32_t errorCode = NO_ERROR) noexcept;

    //
    // Provides access to the IOCP ThreadPool associated with the SOCKET
    // - if not already associated with the TP, will associate on the first call
    // - returns nullptr when the socket is closed (INVALID_SOCKET) or Shutdown() has been called
    //
    // This can fail under low-resource conditions
    // - can throw std::bad_alloc or wil::ResultException
    //
    [[nodiscard]] std::shared_ptr<ctl::ctThreadIocp> GetIocpThreadpool();

    //
    // Callers are expected to call this when their 'stage' is complete for this SOCKET
    // The only successful DWORD value is NO_ERROR (0)
    // Any other DWORD indicates error
    //
    // Contract:
    // - Exactly one call per stage dispatched by ctsSocketState (Create/Connect/Io); may be called
    //   inline from inside the functor or later from any completion thread.
    // - Precondition: GetPendedIoCount() == 0 (fails fast otherwise) - the last IO out completes the stage.
    // - May be called while holding the (recursive) socket lock; m_lock is released before forwarding
    //   to ctsSocketState::CompleteState (lock order: socket lock -> m_stateGuard, never the reverse).
    // - Overrides errorCode with the pattern's protocol error when appropriate, clears the pattern's
    //   OOB callback, then forwards only if the parent ctsSocketState is still alive; the parent ignores
    //   calls after it entered Closing/Closed or Shutdown() (tolerated, but a duplicate is a caller bug).
    //
    void CompleteState(DWORD errorCode) const noexcept;

    //
    // Gets/Sets the local address of the SOCKET
    //
    const wil::network::socket_address& GetLocalSockaddr() const noexcept;
    void SetLocalSockaddr(const wil::network::socket_address& localAddress) noexcept;

    //
    // Gets/Sets the target address of the SOCKET, if there is one
    //
    const wil::network::socket_address& GetRemoteSockaddr() const noexcept;
    void SetRemoteSockaddr(const wil::network::socket_address& targetAddress) noexcept;

    // Preconditions:
    // - Should be called while ShutdownState::Open (returns silently if already Draining/Drained,
    //   destroying any locally created pattern outside m_lock).
    // Postconditions:
    // - Creates the configured IO pattern; if pattern->NeedsTimerDrain() is true, lazily pre-allocates
    //   m_asyncDrainWork on the default process threadpool (nullptr, disjoint from bounded
    //   pTpEnvironment) in this throwing path so ShutdownAsync() never allocates or fails.
    // - Attaches parent weak_ptr, installs m_pattern under m_lock, and starts ISB notifications
    //   if PrePostSends == 0.
    void SetIoPattern();
    [[nodiscard]] bool IsShutdown() const noexcept;

    //
    // methods for functors to use for ref-counting the # of IO they have issued on this socket
    // - Increment before issuing an IO; Decrement exactly once when that IO completes (callback)
    //   or fails/completes synchronously (after cancel_request()).
    // - The count is a functor-side completion protocol ("last IO out calls CompleteState", enforced by
    //   CompleteState's fail-fast); teardown does NOT wait on it - ctThreadIocp rundown is what
    //   guarantees IOCP callbacks have drained.
    //
    uint32_t IncrementIo() noexcept;
    uint32_t DecrementIo() noexcept;
    uint32_t GetPendedIoCount() const noexcept;

    //
    // method for the parent to instruct the ctsSocket to print the connection data
    // - which it is tracking, including the internal statistics
    //
    void PrintPatternResults(uint32_t lastError) const noexcept;

    using TimerCallbackFn = std::move_only_function<void(std::weak_ptr<ctsSocket>, const ctsTask&) noexcept>;
    using ShutdownCallbackFn = std::move_only_function<void() noexcept>;

    // Preconditions:
    // - func must be non-empty (throws WSAEINVAL).
    // - Must be called while ShutdownState::Open (throws WSAECONNABORTED after Shutdown/ShutdownAsync).
    // - At most one task may be pending (D1 invariant; throws WSAEALREADY without altering the pending task).
    // Postconditions:
    // - Lazily pre-allocates m_asyncDrainWork (default process threadpool, disjoint from bounded
    //   pTpEnvironment) and m_tpTimer (on pTpEnvironment) in this throwing path before arming m_timerTask,
    //   so ShutdownAsync() can offload timer teardown without allocating or failing.
    // - On success, func is invoked exactly once under m_lock (after task.m_timeOffsetMilliseconds elapses,
    //   or during CompleteShutdown() after socket close if still pending). func may call SetTimer() again.
    // - If SetTimer throws, nothing is scheduled and func is never invoked.
    void SetTimer(const ctsTask& task, TimerCallbackFn func);

    // not copyable or movable
    ctsSocket(const ctsSocket&) = delete;
    ctsSocket& operator=(const ctsSocket&) = delete;
    ctsSocket(ctsSocket&&) = delete;
    ctsSocket& operator=(ctsSocket&&) = delete;

private:
    // ctsSocketState is given friend-access to call Shutdown / ShutdownAsync
    friend class ctsSocketState;
    // Synchronous teardown:
    // - Preconditions: must NOT run on the bounded pTpEnvironment whose callbacks it drains or inside
    //   its own ctThreadIocp::IoCompletionCallback.
    // - State transitions: Open -> Draining -> Drained (if already Draining/Drained, waits on
    //   m_shutdownCv until Drained).
    // - Postconditions: socket closed, pattern StopUnderLock() (under m_lock) + DrainShutdown()
    //   (outside m_lock), timer and IOCP drained outside m_lock, pending timer task run once,
    //   m_shutdownCv notified, and any registered ShutdownAsync callback invoked outside m_lock.
    void Shutdown() noexcept;
    // Non-blocking teardown safe for bounded pTpEnvironment workers:
    // - Preconditions: *this must be owned by std::shared_ptr (fails fast otherwise); must NOT be
    //   called concurrently with another ShutdownAsync() while Draining (fails fast on duplicate);
    //   m_asyncDrainWork must have been pre-allocated by SetTimer()/SetIoPattern() if timer drain is needed.
    // - State transitions: Open -> Draining -> Drained (offloading blocking timer teardown to
    //   m_asyncDrainWork on the default process threadpool, then draining IOCP via close_async);
    //   if Draining under Shutdown(), attaches onDrained; if already Drained, invokes onDrained inline.
    void ShutdownAsync(ShutdownCallbackFn drainCallback) noexcept;

    // ctsIoPattern and ctsIoPatternUdpProductionServices are given friend-access to acquire the socket lock
    friend class ctsIoPattern;
    friend class details::pattern::ctsIoPatternUdpProductionServices;

    auto AcquireLock() const noexcept
    {
        return m_lock.lock();
    }

    void InitiateIsbNotification() noexcept;

    // private members for this socket instance
    // mutable is required to EnterCriticalSection/LeaveCriticalSection in const methods
    mutable wil::critical_section m_lock;
    _Guarded_by_(m_lock) wil::unique_socket m_socket;

    // maintain a weak-reference to the parent and child
    std::weak_ptr<ctsSocketState> m_parent;
    // maintain a shared_ptr to the pattern
    _Guarded_by_(m_lock) std::shared_ptr<ctsIoPatternInterface> m_pattern;

    _Guarded_by_(m_lock) std::shared_ptr<ctl::ctThreadIocp> m_tpIocp;

    struct TimerTask
    {
        ctsTask m_task;
        TimerCallbackFn m_callback;
    };

    // Monotone shutdown state machine (guarded by m_lock):
    //   Open -> Draining -> Drained (never reverts to Open).
    // Synchronous Shutdown() callers observing Draining wait on m_shutdownCv until Drained.
    enum class ShutdownState : uint8_t
    {
        Open,
        Draining,
        Drained
    };

    struct ShutdownHandles
    {
        std::shared_ptr<ctsIoPatternInterface> m_pattern;
        std::shared_ptr<ctl::ctThreadIocp> m_tpIocp;
        wil::unique_threadpool_timer m_tpTimer;
    };

    // Single-writer / single-consumer handoff between the winner of Open -> Draining in ShutdownAsync()
    // (before SubmitThreadpoolWork) and AsyncDrainWorkCallback() on the default process threadpool.
    struct AsyncDrainState
    {
        std::shared_ptr<ctsSocket> m_self;
        ShutdownHandles m_handles;
    };

    // one threadpool timer, armed for the one pending task
    // - no queue or ordering is needed: D1 bounds the depth at one, and SetTimer throws on a second task
    _Guarded_by_(m_lock) wil::unique_threadpool_timer m_tpTimer;
    _Guarded_by_(m_lock) std::optional<TimerTask> m_timerTask;

    // Off-pool work item (default process threadpool, disjoint from bounded pTpEnvironment)
    // created lazily in throwing paths (SetIoPattern when NeedsTimerDrain(), SetTimer) so
    // ShutdownAsync() can offload blocking timer teardown without allocating or failing.
    _Guarded_by_(m_lock) wil::unique_threadpool_work m_asyncDrainWork;
    AsyncDrainState m_asyncDrainState;

    wil::network::socket_address m_localSockaddr;
    wil::network::socket_address m_targetSockaddr;

    uint32_t m_ioCount = 0L;

    wil::condition_variable m_shutdownCv;
    _Guarded_by_(m_lock) ShutdownState m_shutdownState{ ShutdownState::Open };
    // Engaged on ShutdownAsync() even when the callback is empty so .has_value() detects
    // concurrent duplicate ShutdownAsync() calls.
    _Guarded_by_(m_lock) std::optional<ShutdownCallbackFn> m_shutdownDoneCallback;
    _Guarded_by_(m_lock) bool m_requireAck = true;

    // m_lock must be held; closes m_socket if open
    _Requires_lock_held_(m_lock) int CloseSocketUnderLock(uint32_t errorCode) noexcept;

    // Preconditions: m_lock held and m_shutdownState == ShutdownState::Open.
    // State transitions: Open -> Draining.
    // Postconditions: closes m_socket, invokes m_pattern->StopUnderLock() (never blocks),
    // and extracts pattern/IOCP/timer handles for strictly lock-free draining by the caller.
    _Requires_lock_held_(m_lock) ShutdownHandles BeginShutdownUnderLock() noexcept;

    // Preconditions: caller owns the Draining -> Drained transition after all pattern, timer,
    // and IOCP callbacks have drained; m_lock must NOT be held on entry.
    // State transitions: Draining -> Drained.
    // Postconditions: under m_lock, runs any pending timer task once, sets ShutdownState::Drained,
    // extracts m_shutdownDoneCallback, and calls m_shutdownCv.notify_all() for Shutdown() waiters.
    [[nodiscard]] ShutdownCallbackFn CompleteShutdown() noexcept;

    // Preconditions: pattern and socket timers (if any) have already drained; localSelf keeps *this alive.
    // Postconditions: asynchronously drains localTpIocp via close_async() (or finalizes inline if null),
    // releases localTpIocp, runs CompleteShutdown(), drops localSelf, and invokes shutdownCallback outside m_lock.
    static void FinishAsyncDrainAfterTimers(
        std::shared_ptr<ctsSocket> localSelf,
        std::shared_ptr<ctl::ctThreadIocp> localTpIocp) noexcept;

    // m_lock must be held; runs the pending task, if any
    _Requires_lock_held_(m_lock) void RunTimerTask() noexcept;

    static void NTAPI ThreadPoolTimerCallback(PTP_CALLBACK_INSTANCE, PVOID pContext, PTP_TIMER) noexcept;
    static void NTAPI AsyncDrainWorkCallback(PTP_CALLBACK_INSTANCE instance, PVOID pContext, PTP_WORK) noexcept;
};
} // namespace
