/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// parent header
#include "ctsSocket.h"
// OS headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsSocketState.h"
#include "ctsWinsockLayer.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>
#include <wil/win32_helpers.h>

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic
{
    using namespace ctl;
    using namespace std;

    // default values are assigned in the class declaration
    ctsSocket::ctsSocket(weak_ptr<ctsSocketState> parent) noexcept :
        m_lock(ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock),
        m_parent(std::move(parent))
    {
    }

    _No_competing_thread_ ctsSocket::~ctsSocket() noexcept
    {
        // shutdown() tears down the socket object
        Shutdown();

        /*
        // wait for all IO to be completed before deleting the pattern if this is RIO
        // as the IO requests are still using the RIO Buffers we gave it
        if (WI_IsFlagSet(ctsConfig::g_configSettings->SocketFlags, WSA_FLAG_REGISTERED_IO))
        {
            while (GetPendedIoCount() != 0)
            {
                YieldProcessor();
            }
        }
        */

        // if the IO pattern is still alive, must delete it once in the destructor before this object goes away
        // - can't reset this in ctsSocket::shutdown since ctsSocket::shutdown can be called from the parent ctsSocketState 
        //   and there may be callbacks still running holding onto a reference to this ctsSocket object
        //   which causes the potential to AV in the io_pattern
        //   (a race-condition touching the io_pattern with deleting the io_pattern)
        m_pattern.reset();
    }

    [[nodiscard]] ctsSocket::SocketReference ctsSocket::AcquireSocketLock() const noexcept
    {
        auto lock = m_lock.lock();
        const SOCKET lockedSocketValue = m_socket.get();
        return {std::move(lock), lockedSocketValue, m_pattern};
    }

    void ctsSocket::SetSocket(SOCKET socket, bool requireAck) noexcept
    {
        // own the incoming handle before taking m_lock so if Shutdown() already ran,
        // lock unwinds first and ~ownedSocket() closes the late handle outside m_lock
        wil::unique_socket ownedSocket{socket};
        const auto lock = m_lock.lock();
        if (m_shutdownState != ShutdownState::Open)
        {
            return;
        }

        CTS_FAIL_FAST_IF_MSG(
            !!m_socket,
            "ctsSocket::set_socket trying to set a SOCKET (%Iu) when it has already been set in this object (%Iu)",
            ownedSocket.get(), m_socket.get());

        m_requireAck = requireAck;
        m_socket = std::move(ownedSocket);
    }

    int ctsSocket::CloseSocket(uint32_t errorCode) noexcept
    {
        const auto lock = m_lock.lock();
        return CloseSocketUnderLock(errorCode);
    }

    _Requires_lock_held_(m_lock) int ctsSocket::CloseSocketUnderLock(uint32_t errorCode) noexcept
    {
        auto error = 0l;
        if (m_socket)
        {
            if (errorCode != 0)
            {
                // always try to RST if we are closing due to an error
                // to best-effort notify the opposite endpoint
                const wsIOResult result = ctsSetLingerToResetSocket(m_socket.get());
                error = static_cast<int>(result.m_errorCode);
            }

            if (m_pattern)
            {
                // if the user asked for TCP details, capture them before we close the socket
                m_pattern->PrintTcpInfo(m_localSockaddr, m_targetSockaddr, m_socket.get());
            }

            m_socket.reset();
        }
        return error;
    }

    shared_ptr<ctThreadIocp> ctsSocket::GetIocpThreadpool()
    {
        // use the SOCKET cs to also guard creation of this TP object
        const auto lock = m_lock.lock();
        // must verify a valid socket and active state first to avoid returning an IOCP for a closed or shut-down socket
        if (!m_socket || m_shutdownState != ShutdownState::Open)
        {
            return {};
        }

        if (!m_tpIocp)
        {
            // can throw
            m_tpIocp = make_shared<ctThreadIocp>(m_socket.get(), g_configSettings->pTpEnvironment);
        }
        return m_tpIocp;
    }

    // A real executor error takes precedence only if the pattern has no terminal result.
    static bool ShouldUsePatternResult(uint32_t executorError, uint32_t patternError) noexcept
    {
        return c_statusIoRunning != patternError || NO_ERROR == executorError || c_statusIoRunning == executorError;
    }

    void ctsSocket::PrintPatternResults(uint32_t lastError) const noexcept
    {
        {
            const auto lock = m_lock.lock();
            if (m_pattern && ShouldUsePatternResult(lastError, m_pattern->GetLastPatternError()))
            {
                m_pattern->PrintStatistics(GetLocalSockaddr(), GetRemoteSockaddr());
                return;
            }
        }

        // Setup failed before the pattern could record a result.
        ctsConfig::PrintConnectionResults(lastError);
    }

    void ctsSocket::CompleteState(DWORD errorCode) const noexcept
    {
        DWORD recordedError = errorCode;
        {
            const auto lock = m_lock.lock();
            CTS_FAIL_FAST_IF_MSG(
                m_ioCount != 0,
                "ctsSocket::complete_state is called with outstanding IO (%ld)", m_ioCount);

            if (m_pattern)
            {
                const auto patternError = m_pattern->GetLastPatternError();
                if (ShouldUsePatternResult(errorCode, patternError))
                {
                    recordedError = patternError;
                }
                // no longer allow any more callbacks
                m_pattern->ClearCallback();
            }
        }

        // this function releases its own lock before calling the parent; callers (such as a timer callback)
        // may still hold the socket lock, which is a recursive lock
        if (const auto refParent = m_parent.lock())
        {
            refParent->CompleteState(recordedError);
        }
    }

    const wil::network::socket_address& ctsSocket::GetLocalSockaddr() const noexcept
    {
        return m_localSockaddr;
    }

    void ctsSocket::SetLocalSockaddr(const wil::network::socket_address& localAddress) noexcept
    {
        m_localSockaddr = localAddress;
    }

    const wil::network::socket_address& ctsSocket::GetRemoteSockaddr() const noexcept
    {
        return m_targetSockaddr;
    }

    void ctsSocket::SetRemoteSockaddr(const wil::network::socket_address& targetAddress) noexcept
    {
        m_targetSockaddr = targetAddress;
    }

    // Preconditions: expects ShutdownState::Open (no-op if already shutting down, destroying any
    // locally constructed pattern strictly outside m_lock).
    // Postconditions: if pattern->NeedsTimerDrain() is true, lazily pre-allocates m_asyncDrainWork
    // on the default process threadpool (nullptr) before installing m_pattern so ShutdownAsync()
    // can offload timer drain without allocating or failing.
    void ctsSocket::SetIoPattern()
    {
        bool requireAck = true;
        {
            const auto lock = m_lock.lock();
            if (m_shutdownState != ShutdownState::Open)
            {
                return;
            }
            requireAck = m_requireAck;
        }

        auto pattern = ctsIoPatternInterface::MakeIoPattern(requireAck);
        if (!pattern)
        {
            // in test scenarios
            return;
        }

        wil::unique_threadpool_work asyncDrainWork;
        if (pattern->NeedsTimerDrain())
        {
            // Default process threadpool (nullptr) is strictly disjoint from bounded pTpEnvironment.
            asyncDrainWork.reset(CreateThreadpoolWork(AsyncDrainWorkCallback, this, nullptr));
            THROW_LAST_ERROR_IF(!asyncDrainWork);
        }

        {
            const auto lock = m_lock.lock();
            if (m_shutdownState != ShutdownState::Open)
            {
                // release m_lock before local pattern destructs (its destructor may drain timers)
                return;
            }

            if (asyncDrainWork && !m_asyncDrainWork)
            {
                m_asyncDrainWork = std::move(asyncDrainWork);
            }

            pattern->SetParent(shared_from_this());
            m_pattern = std::move(pattern);
        }

        if (g_configSettings->PrePostSends == 0)
        {
            // user didn't specify a specific # of sends to pend
            // start ISB notifications (best-effort)
            InitiateIsbNotification();
        }
    }

    bool ctsSocket::IsShutdown() const noexcept
    {
        const auto lock = m_lock.lock();
        return m_shutdownState != ShutdownState::Open;
    }

    void ctsSocket::InitiateIsbNotification() noexcept try
    {
        // High enough to avoid false positives on healthy Winsock/afd.sys stacks during
        // bursts of immediate ISB updates, while immediately catching perpetual synchronous
        // completion OS/provider regressions instead of looping forever.
        constexpr uint32_t c_maxInlineIsbIterations = 128;
        const auto sharedThis = shared_from_this();

        for (uint32_t iteration = 0; iteration < c_maxInlineIsbIterations; ++iteration)
        {
            const auto lockedSocket(sharedThis->AcquireSocketLock());
            const auto localSocket = lockedSocket.GetSocket();
            if (localSocket == INVALID_SOCKET || IsShutdown())
            {
                return;
            }

            const auto sharedIocp = GetIocpThreadpool();
            if (!sharedIocp)
            {
                return;
            }

            // Capture a weak_ptr to avoid keeping ctsSocket alive via a reference cycle
            // if the socket is destroyed before completion, locking safely when invoked.
            OVERLAPPED* ov = sharedIocp->new_request(
                [weakThis = std::weak_ptr(sharedThis)](OVERLAPPED* pOverlapped) noexcept
                {
                    const auto lambdaSharedThis = weakThis.lock();
                    if (!lambdaSharedThis)
                    {
                        return;
                    }

                    bool shouldReissue = false;
                    {
                        // Hold the socket lock to serialize overlapped result inspection and
                        // ISB queries with socket close/shutdown, ignore expected abort/cancel
                        // errors during teardown, and push the updated ISB to m_pattern.
                        DWORD gle = NO_ERROR;
                        const auto lambdaLockedSocket(lambdaSharedThis->AcquireSocketLock());
                        const auto lambdaSocket = lambdaLockedSocket.GetSocket();
                        if (lambdaSocket != INVALID_SOCKET)
                        {
                            DWORD transferred = 0; // unneeded
                            DWORD flags = 0; // unneeded
                            if (!WSAGetOverlappedResult(lambdaSocket, pOverlapped, &transferred, FALSE, &flags))
                            {
                                gle = WSAGetLastError();
                                if (gle != ERROR_OPERATION_ABORTED && gle != WSAEINTR)
                                {
                                    // aborted is expected whenever the socket is closed
                                    ctsConfig::PrintErrorIfFailed("WSAIoctl(SIO_IDEAL_SEND_BACKLOG_CHANGE)", gle);
                                }
                            }
                        }
                        else
                        {
                            gle = WSAECANCELLED;
                        }

                        if (gle == NO_ERROR)
                        {
                            // if the request succeeded, handle the ISB change
                            // and issue the next
                            ULONG isb = 0;
                            if (0 == idealsendbacklogquery(lambdaSocket, &isb))
                            {
                                const auto lock = lambdaSharedThis->m_lock.lock();
                                if (lambdaSharedThis->m_pattern)
                                {
                                    PRINT_DEBUG_INFO(L"\t\tctsSocket::process_isb_notification : setting ISB to %lu bytes\n", isb);
                                    lambdaSharedThis->m_pattern->SetIdealSendBacklog(isb);
                                }
                                shouldReissue = true;
                            }
                            else
                            {
                                gle = WSAGetLastError();
                                if (gle != ERROR_OPERATION_ABORTED && gle != WSAEINTR)
                                {
                                    ctsConfig::PrintErrorIfFailed("WSAIoctl(SIO_IDEAL_SEND_BACKLOG_QUERY)", gle);
                                }
                            }
                        }
                    }

                    // SIO_IDEAL_SEND_BACKLOG_CHANGE is one-shot; re-arm outside the inner scope
                    // after releasing the socket lock to avoid re-entrantly holding it across
                    // InitiateIsbNotification(). Because this runs asynchronously on an IOCP
                    // threadpool callback stack, re-arming does not cause unbounded stack recursion.
                    if (shouldReissue)
                    {
                        lambdaSharedThis->InitiateIsbNotification();
                    }
                }); // lambda for new_request

            if (SOCKET_ERROR == idealsendbacklognotify(localSocket, ov, nullptr))
            {
                const auto gle = WSAGetLastError();
                // expect this to be pending
                if (gle != WSA_IO_PENDING)
                {
                    // if the ISB notification failed, tell the TP to no longer track that IO
                    sharedIocp->cancel_request(ov);
                    if (gle != ERROR_OPERATION_ABORTED && gle != WSAEINTR)
                    {
                        ctsConfig::PrintErrorIfFailed("WSAIoctl(SIO_IDEAL_SEND_BACKLOG_CHANGE)", gle);
                    }
                }
                return;
            }

            if (g_configSettings->Options & ctsConfig::OptionType::HandleInlineIocp)
            {
                // With FILE_SKIP_COMPLETION_PORT_ON_SUCCESS, synchronous success will not
                // queue an IOCP completion; release the tracked request before querying/re-arming.
                sharedIocp->cancel_request(ov);

                ULONG isb = 0;
                if (0 == idealsendbacklogquery(localSocket, &isb))
                {
                    const auto lock = m_lock.lock();
                    if (m_pattern)
                    {
                        PRINT_DEBUG_INFO(L"\t\tctsSocket::process_isb_notification : setting ISB to %lu bytes\n", isb);
                        m_pattern->SetIdealSendBacklog(isb);
                    }
                }
                else
                {
                    const auto gle = WSAGetLastError();
                    if (gle != ERROR_OPERATION_ABORTED && gle != WSAEINTR)
                    {
                        ctsConfig::PrintErrorIfFailed("WSAIoctl(SIO_IDEAL_SEND_BACKLOG_QUERY)", gle);
                    }
                    return;
                }
                continue;
            }

            // Synchronous success without FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: completion arrives on the IOCP.
            return;
        }

        CTS_FAIL_FAST_MSG(
            "ctsSocket::InitiateIsbNotification exceeded %u consecutive inline ISB completions (this == %p)",
            c_maxInlineIsbIterations,
            this);
    }
    catch (...)
    {
        ctsConfig::PrintThrownException();
    }

    // AcquireSocketLock() must have been called when calling this
    uint32_t ctsSocket::IncrementIo() noexcept
    {
        ++m_ioCount;
        return m_ioCount;
    }

    // AcquireSocketLock() must have been called when calling this
    uint32_t ctsSocket::DecrementIo() noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            m_ioCount == 0,
            "ctsSocket: io count fell below zero (%lu)\n", m_ioCount);
        --m_ioCount;
        return m_ioCount;
    }

    // AcquireSocketLock() must have been called when calling this
    uint32_t ctsSocket::GetPendedIoCount() const noexcept
    {
        return m_ioCount;
    }

    // Preconditions: m_lock held; m_shutdownState == ShutdownState::Open.
    // State transitions: Open -> Draining.
    // Postconditions: closes m_socket, runs non-blocking m_pattern->StopUnderLock() under m_lock,
    // and returns extracted handles so DrainShutdown()/timer/IOCP teardown runs strictly outside m_lock.
    _Requires_lock_held_(m_lock) ctsSocket::ShutdownHandles ctsSocket::BeginShutdownUnderLock() noexcept
    {
        ShutdownHandles handles;
        m_shutdownState = ShutdownState::Draining;
        const uint32_t shutdownCloseError =
            (ctsConfig::ProtocolType::TCP == ctsConfig::g_configSettings->Protocol &&
             WI_IsFlagSet(ctsConfig::g_configSettings->SocketFlags, WSA_FLAG_REGISTERED_IO) &&
             WI_IsFlagSet(ctsConfig::g_configSettings->Workarounds, ctsConfig::WorkaroundType::AfdRioCloseHang))
            ? WSAECONNABORTED
            : NO_ERROR;
        CloseSocketUnderLock(shutdownCloseError);
        if (m_pattern)
        {
            m_pattern->StopUnderLock();
            handles.m_pattern = m_pattern;
        }
        handles.m_tpIocp = std::move(m_tpIocp);
        handles.m_tpTimer = std::move(m_tpTimer);
        return handles;
    }

    // Preconditions: all pattern, socket-timer, and IOCP callbacks have already drained; m_lock NOT held.
    // State transitions: Draining -> Drained.
    // Postconditions: executes any pending timer task once under m_lock, transitions to Drained,
    // wakes all synchronous Shutdown() waiters on m_shutdownCv, and returns any ShutdownAsync callback
    // for the caller to invoke outside m_lock.
    [[nodiscard]] ctsSocket::ShutdownCallbackFn ctsSocket::CompleteShutdown() noexcept
    {
        // A pending timer task must still run exactly once, so the caller can return it.
        // The socket is closed: the callback completes its task without starting IO.
        ShutdownCallbackFn shutdownCallback;
        {
            const auto lock = m_lock.lock();
            RunTimerTask();
            m_shutdownState = ShutdownState::Drained;
            if (m_shutdownDoneCallback.has_value())
            {
                shutdownCallback = std::move(*m_shutdownDoneCallback);
                m_shutdownDoneCallback.reset();
            }
            m_shutdownCv.notify_all();
        }

        return shutdownCallback;
    }

    void ctsSocket::FinishAsyncDrainAfterTimers(
        std::shared_ptr<ctsSocket> localSelf,
        std::shared_ptr<ctl::ctThreadIocp> localTpIocp) noexcept
    {
        const auto* const rawIocp = localTpIocp.get();
        auto finalizer = [localSelf = std::move(localSelf),
                          localTpIocp = std::move(localTpIocp)]() mutable noexcept {
            // 1. Release ctThreadIocp reference first (rundown is 0 and callback thread disassociated).
            localTpIocp.reset();

            // 2. Run pending timer task, transition to Drained, extract m_shutdownDoneCallback,
            //    and wake any concurrent synchronous Shutdown() waiters.
            auto shutdownCallback = localSelf->CompleteShutdown();

            // 3. Release shared_ptr<ctsSocket> BEFORE invoking the continuation so no
            //    callback thread keeps ctsSocket alive past teardown.
            localSelf.reset();

            // 4. Invoke the single drained continuation outside m_lock without holding ctsSocket alive.
            if (shutdownCallback)
            {
                shutdownCallback();
            }
        };

        if (rawIocp)
        {
            // Do not touch any local state after close_async: if rundown count is already 0,
            // finalizer runs inline before close_async returns.
            rawIocp->close_async(std::move(finalizer));
        }
        else
        {
            finalizer();
        }
    }

    // Preconditions:
    // - Runs on the default process threadpool (nullptr callback environment, disjoint from bounded
    //   pTpEnvironment) after ShutdownAsync() moved ownership into m_asyncDrainState and submitted m_asyncDrainWork.
    // Postconditions / Ordering:
    // - Moves m_asyncDrainState to stack locals first, then calls DisassociateCurrentThreadFromCallback()
    //   strictly before releasing localSelf or finalizing IOCP so destroying *this on this thread cannot
    //   self-deadlock in ~unique_threadpool_work().
    // - Calls m_pattern->DrainShutdown() and m_tpTimer.reset() strictly outside m_lock, then chains
    //   into FinishAsyncDrainAfterTimers().
    void NTAPI ctsSocket::AsyncDrainWorkCallback(PTP_CALLBACK_INSTANCE instance, PVOID pContext, PTP_WORK) noexcept
    {
        auto* const pThis = static_cast<ctsSocket*>(pContext);
        CTS_FAIL_FAST_IF_MSG(!pThis, "ctsSocket::AsyncDrainWorkCallback invoked with null context");

        // Move all owned state onto local stack variables first; never access pThis or m_asyncDrainState afterwards.
        auto localSelf = std::move(pThis->m_asyncDrainState.m_self);
        auto localHandles = std::move(pThis->m_asyncDrainState.m_handles);

        // Disassociate BEFORE releasing localSelf or running close_async/finalizer so if this thread
        // drops the final shared_ptr<ctsSocket>, ~ctsSocket() -> ~unique_threadpool_work() ->
        // WaitForThreadpoolWorkCallbacks cannot self-deadlock on this callback instance.
        DisassociateCurrentThreadFromCallback(instance);

        if (localHandles.m_pattern)
        {
            localHandles.m_pattern->DrainShutdown();
            localHandles.m_pattern.reset();
        }
        localHandles.m_tpTimer.reset();

        FinishAsyncDrainAfterTimers(std::move(localSelf), std::move(localHandles.m_tpIocp));
    }

    // Preconditions:
    // - Must NOT run on the bounded pTpEnvironment whose callbacks it drains or inside its own IOCP callback.
    // State transitions:
    // - Open -> Draining -> Drained (owner); Draining -> waits on m_shutdownCv until Drained; Drained -> no-op.
    // Locking / Threading:
    // - StopUnderLock() and socket close run under m_lock; DrainShutdown(), m_tpTimer.reset(),
    //   m_tpIocp->drain(), and shutdownCallback() all run strictly outside m_lock.
    void ctsSocket::Shutdown() noexcept
    {
        // Close the socket and stop accepting new handles/pattern/IOCP/timer callbacks under m_lock,
        // then drain all callbacks strictly outside m_lock to prevent deadlocks with callbacks that acquire m_lock.
        ShutdownHandles handles;
        {
            const auto lock = m_lock.lock();
            if (m_shutdownState != ShutdownState::Open)
            {
                // ShutdownAsync() or another Shutdown() already owns draining; wait until Drained.
                while (m_shutdownState != ShutdownState::Drained)
                {
                    m_shutdownCv.wait(lock);
                }
                return;
            }

            // Open -> Draining: we are the first shutdown caller and own synchronous teardown.
            handles = BeginShutdownUnderLock();
        }

        if (handles.m_pattern)
        {
            handles.m_pattern->DrainShutdown();
            handles.m_pattern.reset();
        }

        handles.m_tpTimer.reset();
        if (handles.m_tpIocp)
        {
            // Explicitly drain before releasing our shared_ptr so no active IoCompletionCallback
            // can drop the final reference from inside its own callback.
            handles.m_tpIocp->drain();
            handles.m_tpIocp.reset();
        }

        if (auto shutdownCallback = CompleteShutdown())
        {
            shutdownCallback();
        }
    }

    // Preconditions:
    // - *this must be managed by std::shared_ptr (fails fast if weak_from_this().lock() is null).
    // - At most one ShutdownAsync() may be registered while Draining (fails fast on duplicate).
    // - When timer teardown is needed, m_asyncDrainWork must already exist (pre-allocated in
    //   SetIoPattern()/SetTimer(); fails fast if null).
    // State transitions & Non-blocking contract:
    // - Open -> Draining: offloads blocking timer teardown to default-TP m_asyncDrainWork (if needed)
    //   and drains IOCP via close_async() without ever blocking a bounded pTpEnvironment worker.
    // - Draining (owned by Shutdown()): attaches onDrained to m_shutdownDoneCallback for Shutdown() to run.
    // - Drained: invokes onDrained() immediately outside m_lock.
    void ctsSocket::ShutdownAsync(ShutdownCallbackFn drainCallback) noexcept
    {
        // True non-blocking shutdown for ctsSocketState::Closing running on bounded pTpEnvironment.
        // Never calls WaitForThreadpoolTimerCallbacks synchronously on a pTpEnvironment worker:
        // when pattern or socket timer teardown is required, hands off to m_asyncDrainWork on the
        // default process threadpool (nullptr callback environment).
        ShutdownHandles handles;
        PTP_WORK drainWork = nullptr;
        bool startingDrain = false;
        bool alreadyDrained = false;
        {
            const auto lock = m_lock.lock();
            if (m_shutdownState == ShutdownState::Open)
            {
                // Open -> Draining: claim ownership and engage m_shutdownDoneCallback (even if empty).
                handles = BeginShutdownUnderLock();
                m_shutdownDoneCallback.emplace(std::move(drainCallback));
                drainWork = m_asyncDrainWork.get();
                startingDrain = true;
            }
            else if (m_shutdownState == ShutdownState::Drained)
            {
                // Already drained: invoke drainCallback() immediately outside m_lock.
                alreadyDrained = true;
            }
            else
            {
                // Draining: fail fast on concurrent duplicate ShutdownAsync() (even with empty callback);
                // otherwise synchronous Shutdown() owns draining and will invoke onDrained when done.
                CTS_FAIL_FAST_IF_MSG(
                    m_shutdownDoneCallback.has_value(),
                    "ctsSocket::ShutdownAsync: concurrent duplicate ShutdownAsync");
                m_shutdownDoneCallback.emplace(std::move(drainCallback));
            }
        }

        if (alreadyDrained)
        {
            if (drainCallback)
            {
                drainCallback();
            }
            return;
        }

        if (!startingDrain)
        {
            return;
        }

        auto localSelf = weak_from_this().lock();
        CTS_FAIL_FAST_IF_MSG(
            !localSelf,
            "ctsSocket::ShutdownAsync called on a ctsSocket not owned by std::shared_ptr");

        const bool needsOffPoolTimerDrain =
            static_cast<bool>(handles.m_tpTimer) ||
            (handles.m_pattern && handles.m_pattern->NeedsTimerDrain());

        if (needsOffPoolTimerDrain)
        {
            CTS_FAIL_FAST_IF_MSG(
                !drainWork,
                "ctsSocket::ShutdownAsync: timer drain requested without pre-created m_asyncDrainWork");
            m_asyncDrainState.m_self = std::move(localSelf);
            m_asyncDrainState.m_handles = std::move(handles);
            // Do not touch `this` after SubmitThreadpoolWork: AsyncDrainWorkCallback may already be running.
            SubmitThreadpoolWork(drainWork);
            return;
        }

        // Fast path (no active socket timer and pattern requires no blocking timer drain):
        // drop pattern reference and finalize IOCP inline with zero extra thread hops.
        handles.m_pattern.reset();
        FinishAsyncDrainAfterTimers(std::move(localSelf), std::move(handles.m_tpIocp));
    }

    // Preconditions:
    // - func non-empty (throws WSAEINVAL); ShutdownState::Open (throws WSAECONNABORTED);
    //   no pending m_timerTask (throws WSAEALREADY — D1 single-pending-send invariant).
    // Postconditions:
    // - Lazily pre-allocates m_asyncDrainWork (default process TP, nullptr) and m_tpTimer
    //   (pTpEnvironment) before arming m_timerTask so ShutdownAsync() never allocates or fails.
    // - On throw, m_timerTask is left unchanged and func is never invoked.
    void ctsSocket::SetTimer(const ctsTask& task, TimerCallbackFn func)
    {
        THROW_WIN32_IF(WSAEINVAL, !func);

        const auto lock = m_lock.lock();
        if (m_shutdownState != ShutdownState::Open)
        {
            THROW_WIN32_MSG(WSAECONNABORTED, "ctsSocket::SetTimer called after Shutdown");
        }

        // D1 bounds the depth at one: never overwrite the pending task, which would then never be completed
        if (m_timerTask.has_value())
        {
            THROW_WIN32_MSG(WSAEALREADY, "ctsSocket::SetTimer called while a task is already pending (violates D1: no further Send while a delayed Send is pending)");
        }

        if (!m_asyncDrainWork)
        {
            // Default process threadpool (nullptr) is strictly disjoint from bounded pTpEnvironment.
            m_asyncDrainWork.reset(CreateThreadpoolWork(AsyncDrainWorkCallback, this, nullptr));
            THROW_LAST_ERROR_IF(!m_asyncDrainWork);
        }

        if (!m_tpTimer)
        {
            m_tpTimer.reset(
                CreateThreadpoolTimer(ThreadPoolTimerCallback, this, g_configSettings->pTpEnvironment));
            THROW_LAST_ERROR_IF(!m_tpTimer);
        }

        m_timerTask.emplace(TimerTask{.m_task = task, .m_callback = std::move(func)});

        // a negative FILETIME is relative to now; zero expires immediately
        FILETIME relativeTimeout = wil::filetime::from_int64(
            -1 * wil::filetime_duration::one_millisecond * (std::max)(task.m_timeOffsetMilliseconds, 0LL));
        SetThreadpoolTimer(m_tpTimer.get(), &relativeTimeout, 0, 0);
    }

    _Requires_lock_held_(m_lock) void ctsSocket::RunTimerTask() noexcept
    {
        if (!m_timerTask.has_value())
        {
            return;
        }

        // take the task out before invoking it: the callback can schedule the next task
        TimerTask timerTask{std::move(m_timerTask.value())};
        m_timerTask.reset();
        if (timerTask.m_callback)
        {
            timerTask.m_callback(weak_from_this(), timerTask.m_task);
        }
    }

    void NTAPI ctsSocket::ThreadPoolTimerCallback(PTP_CALLBACK_INSTANCE, PVOID pContext, PTP_TIMER) noexcept
    {
        auto* pThis = static_cast<ctsSocket*>(pContext);
        if (!pThis)
        {
            return;
        }

        // invoke the callback while holding the socket lock (which the callback takes anyway)
        // - so it cannot run at the same time as Shutdown
        const auto lock = pThis->m_lock.lock();
        if (pThis->m_shutdownState != ShutdownState::Open)
        {
            return;
        }

        pThis->RunTimerTask();
    }
} // namespace
