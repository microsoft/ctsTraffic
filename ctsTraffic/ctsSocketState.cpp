/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// parent header
#include "ctsSocketState.h"
// cpp headers
#include <memory>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsSocket.h"
#include "ctsSocketBroker.h"
#include "ctsConfig.h"
#include "ctsIOPattern.h"

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic
{
namespace
{
    [[nodiscard]] wil::unique_threadpool_work CreateSocketStateThreadpoolWork(
        _In_ PTP_WORK_CALLBACK callback,
        _Inout_opt_ PVOID context)
    {
        // Deadlock invariant: anything that synchronously drains (ctsSocketState::Closing,
        // ctThreadIocp::drain(), ~ctThreadIocp()) must never share a bounded threadpool with
        // what it drains (IOCP completions or timers). Timer callbacks themselves are fast
        // and non-blocking (they only kick off the next I/O, never Shutdown()/drain()), so
        // timers and IOCP completions can safely share pTpEnvironment, whereas ctsSocketState
        // lifecycle transitions must run on a disjoint pool (pSocketStateTpEnvironment) so
        // concurrent Closing workers cannot saturate pTpEnvironment and starve the completions
        // they wait on. Falls back to nullptr (process default pool) when pSocketStateTpEnvironment
        // is unset in standalone unit tests.
        const auto tpEnvironment = g_configSettings ? g_configSettings->pSocketStateTpEnvironment : nullptr;
        wil::unique_threadpool_work worker(CreateThreadpoolWork(callback, context, tpEnvironment));
        THROW_LAST_ERROR_IF_NULL(worker.get());
        return worker;
    }
} // namespace

ctsSocketState::ctsSocketState(std::weak_ptr<ctsSocketBroker> pBroker) :
    m_threadPoolWorker(CreateSocketStateThreadpoolWork(ThreadPoolWorker, this)),
    m_broker(std::move(pBroker))
{
}

ctsSocketState::~ctsSocketState() noexcept
{
    Shutdown();
}

void ctsSocketState::Shutdown() noexcept
{
    //
    // In order for a graceful shutdown without risking socket extension:
    // - stop future state transitions under m_stateGuard and snapshot m_socket / move m_threadPoolWorker
    // - invoke Shutdown() on ctsSocket strictly outside m_stateGuard to close the socket and drain all callbacks
    // - wait for any running ctsSocketState TP callbacks to complete and close the TP work object
    //
    std::shared_ptr<ctsSocket> socket;
    wil::unique_threadpool_work worker;
    {
        const auto lock = m_stateGuard.lock();
        m_shutdown = true;
        m_workPending = false;
        socket = m_socket;
        worker = std::move(m_threadPoolWorker);
    }

    if (socket)
    {
        socket->Shutdown();
    }
    worker.reset();
}

void ctsSocketState::Start() noexcept
{
    const auto lock = m_stateGuard.lock();
    CTS_FAIL_FAST_IF_MSG(
        m_state != InternalState::Creating,
        "ctsSocketState::start must only be called once at the initial state of the object (this == %p)", this);
    if (m_shutdown || !m_threadPoolWorker)
    {
        return;
    }
    m_workPending = true;
    if (!m_workerActive)
    {
        m_workerActive = true;
        SubmitThreadpoolWork(m_threadPoolWorker.get());
    }
}

void ctsSocketState::CompleteState(DWORD error) noexcept
{
    //
    // must guard the entire switch statement with a state guard
    //
    const auto lock = m_stateGuard.lock();
    if (m_shutdown || !m_threadPoolWorker)
    {
        return;
    }
    if (NO_ERROR == error)
    {
        switch (m_state)
        {
            case InternalState::Created:
            {
                // if no connectFunction specified, go straight to IO
                if (g_configSettings->ConnectFunction)
                {
                    m_state = InternalState::Connecting;
                }
                else
                {
                    m_state = InternalState::InitiatingIo;
                    g_configSettings->ConnectionStatusDetails.m_activeConnectionCount.Increment();
                }
                break;
            }

            case InternalState::Connected:
            {
                m_state = InternalState::InitiatingIo;
                g_configSettings->ConnectionStatusDetails.m_activeConnectionCount.Increment();
                break;
            }

            case InternalState::InitiatedIo:
                m_initiatedIo = true;
                m_state = InternalState::Closing;
                break;

            case InternalState::Closing:
            case InternalState::Closed:
                // these 2 states should generally not be "completed" by the functor that was invoked
                // it's possible though, for example if the IO pattern had a functor that went off racing the state machine
                // deliberately not changing any internal values these since the socket is already being close
                PRINT_DEBUG_INFO(
                    L"\t\tctsSocketState::complete_state called while closing (InternalState %d)\n", m_state);
                return;

            default:
                //    
                // these are transitory states - complete() should never see these
                // case Creating:
                // case Connecting:
                // case InitiatingIO:
                //
                FAIL_FAST_MSG(
                    "ctsSocketState::complete_state - invalid internal state [%d]", m_state);
        }
    }
    else
    {
        if (m_state == InternalState::Closing || m_state == InternalState::Closed)
        {
            PRINT_DEBUG_INFO(
                L"\t\tctsSocketState::complete_state called while closing (InternalState %d, error %lu)\n",
                m_state, error);
            return;
        }
        m_lastError = error;
        if (m_state > InternalState::Connected)
        {
            m_initiatedIo = true;
        }
        m_state = InternalState::Closing;
    }

    m_workPending = true;
    if (!m_workerActive)
    {
        m_workerActive = true;
        SubmitThreadpoolWork(m_threadPoolWorker.get());
    }
}

ctsSocketState::InternalState ctsSocketState::GetCurrentState() const noexcept
{
    const auto lock = m_stateGuard.lock();
    return m_state;
}

VOID NTAPI ctsSocketState::ThreadPoolWorker(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept
{
    //
    // invoke the corresponding function object
    // - these cannot throw: they must complete
    //   if they do throw, it will go unhandled and break in the debugger
    // must track the state change before the functor is invoked
    // - since this could complete inline if it fails, and complete_state
    //   needs to know that we already tried to run the functor for this state
    // strictly single-flight per ctsSocketState: at most one callback runs at a time,
    // so synchronous CompleteState() cannot schedule a concurrent Closing callback that
    // allows RefreshSockets() to leave this thread holding the final shared_ptr.
    //
    auto* thisPtr = static_cast<ctsSocketState*>(context);
    if (!thisPtr)
    {
        return;
    }

    for (;;)
    {
        auto lock = thisPtr->m_stateGuard.lock();
        if (thisPtr->m_shutdown || !thisPtr->m_workPending)
        {
            thisPtr->m_workPending = false;
            thisPtr->m_workerActive = false;
            return;
        }
        thisPtr->m_workPending = false;
        const InternalState currentState = thisPtr->m_state;
        auto socket = thisPtr->m_socket;

        switch (currentState)
        {
            case InternalState::Creating:
            {
                try
                {
                    auto newSocket = std::make_shared<ctsSocket>(thisPtr->shared_from_this());
                    thisPtr->m_socket = newSocket;
                    thisPtr->m_state = InternalState::Created;
                    lock.reset();

                    g_configSettings->CreateFunction(newSocket);
                    PRINT_DEBUG_INFO(L"\t\tctsSocketState Created\n");
                }
                catch (...)
                {
                    lock.reset();
                    thisPtr->CompleteState(wil::ResultFromCaughtException());
                }
                break;
            }

            case InternalState::Connecting:
            {
                thisPtr->m_state = InternalState::Connected;
                lock.reset();

                g_configSettings->ConnectFunction(socket);
                PRINT_DEBUG_INFO(L"\t\tctsSocketState Connected\n");
                break;
            }

            case InternalState::InitiatingIo:
            {
                // release m_stateGuard before calling into broker or ctsSocket (avoids AB/BA lock order inversion)
                lock.reset();

                // notify the broker when initiating IO
                if (const auto parent = thisPtr->m_broker.lock())
                {
                    parent->InitiatingIo();
                }

                try
                {
                    if (!socket)
                    {
                        break;
                    }

                    socket->SetIoPattern();
                    if (socket->IsShutdown())
                    {
                        break;
                    }

                    {
                        const auto postPatternLock = thisPtr->m_stateGuard.lock();
                        if (thisPtr->m_shutdown)
                        {
                            thisPtr->m_workPending = false;
                            thisPtr->m_workerActive = false;
                            return;
                        }
                        thisPtr->m_state = InternalState::InitiatedIo;
                    }

                    g_configSettings->IoFunction(socket);
                    PRINT_DEBUG_INFO(L"\t\tctsSocketState InitiatedIO\n");
                }
                catch (...)
                {
                    lock.reset();
                    PRINT_DEBUG_INFO(L"\t\tctsSocketState InitiatingIo failed\n");
                    thisPtr->CompleteState(wil::ResultFromCaughtException());
                }
                break;
            }

            // Processing all closing tasks on the single-flight threadpool worker
            // - this guarantees no other locks are taken
            // - this guarantees ctsSocket won't hold the final reference to the ctsSocketState
            //   on a threadpool thread - in which case it would deadlock on itself
            case InternalState::Closing:
            {
                const bool initiatedIo = thisPtr->m_initiatedIo;
                const uint32_t lastError = thisPtr->m_lastError;
                lock.reset();

                if (initiatedIo)
                {
                    // Update the status counter if we previously tracked this connection as active
                    g_configSettings->ConnectionStatusDetails.m_activeConnectionCount.Decrement();

                    // Update the historic stats for this connection
                    if (0 == lastError)
                    {
                        g_configSettings->ConnectionStatusDetails.m_successfulCompletionCount.Increment();
                    }
                    else if (ctsIoPatternInterface::IsProtocolError(lastError))
                    {
                        g_configSettings->ConnectionStatusDetails.m_protocolErrorCount.Increment();
                    }
                    else
                    {
                        g_configSettings->ConnectionStatusDetails.m_connectionErrorCount.Increment();
                    }
                }
                else
                {
                    // if this socket never started IO, it never created an io_pattern to track stats
                    // - in this case, directly track the failures in the global stats
                    g_configSettings->ConnectionStatusDetails.m_connectionErrorCount.Increment();
                }

                if (socket)
                {
                    socket->CloseSocket(lastError);
                    socket->PrintPatternResults(lastError);

                    if (g_configSettings->ClosingFunction)
                    {
                        g_configSettings->ClosingFunction(socket);
                    }

                    // Drain all pattern/socket timers and IOCP callbacks before notifying the broker
                    // so no callback thread can drop the last reference to ctsSocketState or ctsSocket.
                    socket->Shutdown();
                    socket.reset();
                }

                // update the state last, since ctsBroker looks for this state value
                // - to know when to delete the ctsSocketState instance
                {
                    const auto closeLock = thisPtr->m_stateGuard.lock();
                    thisPtr->m_state = InternalState::Closed;
                    thisPtr->m_workPending = false;
                    thisPtr->m_workerActive = false;
                }

                if (const auto parent = thisPtr->m_broker.lock())
                {
                    parent->Closing(initiatedIo);
                }

                PRINT_DEBUG_INFO(L"\t\tctsSocketState Closed\n");
                return;
            }

            default:
            {
                lock.reset();
                // the callback should never see any other states
                FAIL_FAST_MSG(
                    "ctsSocketState::ThreadPoolWorker - invalid socket state [%d]",
                    currentState);
            }
        }
    }
}
} // namespace
