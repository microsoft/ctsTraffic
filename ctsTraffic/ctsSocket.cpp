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
        if (m_shutdown)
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
        if (!m_socket || m_shutdown)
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
                m_pattern->RegisterCallback(nullptr);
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

    void ctsSocket::SetIoPattern()
    {
        bool requireAck = true;
        {
            const auto lock = m_lock.lock();
            if (m_shutdown)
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

        {
            const auto lock = m_lock.lock();
            if (m_shutdown)
            {
                // release m_lock before local pattern destructs (its destructor may drain timers)
                return;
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
        return m_shutdown;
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

    void ctsSocket::Shutdown() noexcept
    {
        // Close the socket and stop accepting new handles/pattern/IOCP/timer callbacks under m_lock,
        // then drain all callbacks strictly outside m_lock to prevent deadlocks with callbacks that acquire m_lock.
        // Must wait for these threadpool objects from Shutdown() (called by ctsSocketState before
        // releasing ownership) rather than relying on ~ctsSocket(), which could run on a TP thread.
        std::shared_ptr<ctsIoPatternInterface> pattern;
        std::shared_ptr<ctThreadIocp> tpIocp;
        wil::unique_threadpool_timer tpTimer;
        {
            const auto lock = m_lock.lock();
            m_shutdown = true;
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
                pattern = m_pattern;
            }
            tpIocp = std::move(m_tpIocp);
            tpTimer = std::move(m_tpTimer);
        }

        if (pattern)
        {
            pattern->DrainShutdown();
        }
        tpTimer.reset();
        if (tpIocp)
        {
            // Explicitly drain before releasing our shared_ptr rather than relying on ~ctThreadIocp():
            // IOCP callbacks (ctsSendRecvIocp, ctsReadWriteIocp, InitiateIsbNotification) acquire temporary
            // shared_ptr<ctThreadIocp> copies via GetIocpThreadpool() while running inside
            // ctThreadIocp::IoCompletionCallback (before m_pending->Decrement()). If Shutdown() reset
            // its reference first, a callback thread could drop the final reference from inside
            // IoCompletionCallback and self-deadlock in ~ctThreadIocp() -> drain().
            tpIocp->drain();
        }
        tpIocp.reset();

        // a pending task must still be run exactly once, so the caller can return it
        // - the socket is closed: the callback completes its task without starting IO
        const auto lock = m_lock.lock();
        RunTimerTask();
    }

    ///
    /// SetTimer schedules the callback function to be invoked with the given ctsSocket and ctsTask
    /// - can throw under low resource conditions, after Shutdown, or if a task is already pending (D1)
    ///
    void ctsSocket::SetTimer(const ctsTask& task, function<void(weak_ptr<ctsSocket>, const ctsTask&)>&& func)
    {
        const auto lock = m_lock.lock();
        if (m_shutdown)
        {
            THROW_WIN32_MSG(WSAECONNABORTED, "ctsSocket::SetTimer called after Shutdown");
        }

        // D1 bounds the depth at one: never overwrite the pending task, which would then never be completed
        if (m_timerTask.has_value())
        {
            THROW_WIN32_MSG(WSAEALREADY, "ctsSocket::SetTimer called while a task is already pending (violates D1: no further Send while a delayed Send is pending)");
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
        const TimerTask timerTask{std::move(m_timerTask.value())};
        m_timerTask.reset();
        try
        {
            timerTask.m_callback(weak_from_this(), timerTask.m_task);
        }
        catch (...)
        {
            // the callback has not completed its task: log it rather than terminate the process
            ctsConfig::PrintThrownException();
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
        if (pThis->m_shutdown)
        {
            return;
        }

        pThis->RunTimerTask();
    }
} // namespace
