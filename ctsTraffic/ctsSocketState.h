/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstddef>
#include <memory>
// os headers
#include <Windows.h>
// ctl headers
#include <ctPendingCounter.hpp>
// wil headers
#include <wil/resource.h>

#include "ctsConfig.h"

namespace ctsTraffic
{
//
// forward declare ctsSocketBroker
// - can't include ctsSocketBroker.h in this header to avoid circular declarations
//
class ctsSocketBroker;

//
// forward declare ctsSocket
// - can't include ctsSocket.h in this header to avoid circular declarations
//
class ctsSocket;

//
// ctsSocketState class
//
// Encapsulates a ctsSocket instance
// - tracking socket state and corresponding statistics
//
class ctsSocketState : public std::enable_shared_from_this<ctsSocketState> // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    // State names describe what has been DISPATCHED, not what has completed:
    // - Creating     : queued; worker will construct ctsSocket and invoke CreateFunction.
    // - Created      : CreateFunction has been invoked (may still be running / pending).
    // - Connecting   : queued; worker will invoke ConnectFunction (only if one is configured).
    // - Connected    : ConnectFunction has been invoked (may still be running / pending).
    // - InitiatingIo : queued; worker will notify broker, create the IO pattern, invoke IoFunction.
    //                  The connection is counted as "active" from this state onward.
    // - InitiatedIo  : IoFunction has been invoked (may still be running / pending).
    // - Closing      : queued; worker records stats, closes the socket, then ctsSocket::ShutdownAsync().
    // - Closed       : FinishClosing() ran; the broker may now erase this instance.
    // CompleteState(NO_ERROR) is only valid in Created / Connected / InitiatedIo (fails fast in the
    // queued states); CompleteState(error) from any non-terminal state moves to Closing.
    // Transitions are strictly forward and the ThreadPoolWorker is single-flight per instance.
    enum class InternalState : std::uint8_t
    {
        Creating,
        Created,
        Connecting,
        Connected,
        InitiatingIo,
        InitiatedIo,
        Closing,
        Closed
    };

    // constructor requires a parent ctsSocketBroker
    explicit ctsSocketState(std::weak_ptr<ctsSocketBroker> pBroker);

    ~ctsSocketState() noexcept;

    //
    // explicit method to 'start' the state machine
    // - this is required to ensure the object is fully instantiated before
    //   it is passed to the threadpool thread
    //
    void Start() noexcept;

    //
    // Completes the current socket state
    //
    void CompleteState(DWORD error) noexcept;

    //
    // Accessor to current state information
    //
    InternalState GetCurrentState() const noexcept;

    ctsSocketState(const ctsSocketState&) = delete;
    ctsSocketState& operator=(const ctsSocketState&) = delete;
    ctsSocketState(ctsSocketState&&) = delete;
    ctsSocketState& operator=(ctsSocketState&&) = delete;

private:
    friend class ctsSocketBroker;
    // Owner-only synchronous teardown (called by ctsSocketBroker::Shutdown() and the destructor):
    // - Preconditions: must NOT run on a pTpEnvironment worker or from inside this instance's
    //   ThreadPoolWorker / FinishClosing continuation (it waits for both).
    // - Postconditions: no further state transitions or functor dispatches; the owned ctsSocket is
    //   fully drained (ctsSocket::Shutdown()); any in-flight FinishClosing() has returned; and the
    //   TP work object is drained and closed. Idempotent.
    // - Note: a Shutdown() that races Closing skips broker->Closing() bookkeeping; this is only
    //   acceptable because the broker is itself shutting down.
    void Shutdown() noexcept;
    // Final continuation of Closing (from ctsSocket::ShutdownAsync's callback, or inline when no
    // ctsSocket exists). Publishes Closed, calls broker->Closing(initiatedIo, this), and decrements
    // m_asyncClosingPending LAST. It temporarily holds a strong broker reference, so the broker's
    // owner must call ctsSocketBroker::Shutdown() explicitly rather than relying on its destructor.
    void FinishClosing(bool initiatedIo) noexcept;

    //
    // private members of ctsSocketState
    // - CS's are mutable to allow taking a CS in a const function
    //
    mutable wil::critical_section m_stateGuard{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
    _Guarded_by_(m_stateGuard) wil::unique_threadpool_work m_threadPoolWorker{};
    std::weak_ptr<ctsSocketBroker> m_broker{};
    _Guarded_by_(m_stateGuard) std::shared_ptr<ctsSocket> m_socket{};
    ctl::ctPendingCounter m_asyncClosingPending;
    // Broker-owned pool index in ctsSocketBroker::m_socketPool (read/written exclusively by
    // ctsSocketBroker under ctsSocketBroker::m_lock; never touched by ctsSocketState).
    static constexpr size_t c_invalidBrokerPoolIndex = static_cast<size_t>(-1);
    size_t m_brokerPoolIndex = c_invalidBrokerPoolIndex;

    _Guarded_by_(m_stateGuard) uint32_t m_lastError = 0UL;

    _Guarded_by_(m_stateGuard) InternalState m_state = InternalState::Creating;
    _Guarded_by_(m_stateGuard) bool m_initiatedIo = false;

    // The single-flight ThreadPoolWorker is a tiny state machine (all transitions under m_stateGuard):
    // - Idle       : no callback is queued or running; the next request must SubmitThreadpoolWork().
    // - Running    : a callback is queued or running and has consumed every request so far.
    // - RunPending : a callback is queued or running and a new request arrived: it must loop again.
    // Idle -> RunPending (RequestWorkUnderLock submits) -> Running (worker consumes) -> RunPending | Idle.
    // FinishClosing() returns it to Idle after Closing. Shutdown is not a worker state: it is the moved-out
    // (empty) m_threadPoolWorker, so IsShutdownUnderLock() is the single shutdown test.
    enum class WorkState : std::uint8_t
    {
        Idle,
        Running,
        RunPending
    };
    _Guarded_by_(m_stateGuard) WorkState m_workState = WorkState::Idle;

    _Requires_lock_held_(m_stateGuard) bool IsShutdownUnderLock() const noexcept
    {
        return !m_threadPoolWorker;
    }
    _Requires_lock_held_(m_stateGuard) void RequestWorkUnderLock() noexcept;

    //
    // static threadpool callback function
    //
    static VOID NTAPI ThreadPoolWorker(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept;
};
} // namespace
