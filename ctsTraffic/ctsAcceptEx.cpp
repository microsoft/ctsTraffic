/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <algorithm>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <queue>
#include <tuple>
#include <utility>
#include <vector>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
#include <ctThreadIocp.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsSocket.h"
#include "ctsTCPFunctions.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>
#include <wil/resource.h>

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic
{
    //
    // Requirements:
    // - must be able to accept a connection from all listening sockets (cannot round-robin listeners)
    // - must return one accepted socket only after ctsAcceptEx() is invoked for a ctsSocket
    // - must never permanently lose accept capacity: a server must keep accepting for days or weeks
    //   regardless of transient or persistent AcceptEx / socket-creation / allocation failures
    //
    // Design: target-count replenishment
    //
    // Each listener keeps up to c_pendedAcceptRequests AcceptEx calls outstanding. Nothing is a
    // long-lived token that must be handed from owner to owner: every AcceptEx uses a fresh
    // ctsAcceptContext owned by its ctThreadIocp request (freed after its completion callback or
    // cancel_request), and each listener tracks only a count, ctsListenSocketInfo::m_outstanding.
    //
    // Invariant (under ctsAcceptExImpl::m_lock): m_outstanding == the number of AcceptEx calls for
    // that listener that are reserved-and-being-posted or pending in the kernel. Every reservation
    // (TryReserveLocked / TryReserveNextLocked) is released exactly once: by PostReserved() when the
    // post does not leave an AcceptEx pending, otherwise by that AcceptEx's completion callback.
    //
    // Any failure simply leaves m_outstanding below target, and replenishment recomputes the deficit
    // (c_pendedAcceptRequests - m_outstanding), so capacity self-heals:
    // - Completion fast path: a completion reposts one AcceptEx on its own listener from the
    //   completion thread, so posting stays parallel under high connection rates.
    // - Pump: m_pumpWork (on pTpEnvironment) posts up to c_maxPostsPerPumpRun AcceptEx calls
    //   round-robin across listeners (fair under backpressure) and resubmits itself while a deficit
    //   remains. It is requested when a consumer frees queue headroom, after inline / transient
    //   results, and by the retry timer.
    // - Retry: failures are paced per listener with an exponential backoff (c_retryInitialDelayMs ..
    //   c_retryMaxDelayMs). A non-transient synchronous failure or a thrown exception blocks the
    //   listener immediately; any other failure (sync transient, or an async completion error) blocks
    //   it once c_maxConsecutiveFailuresBeforeBackoff failures accumulate without a usable accepted
    //   connection, which is the only thing that resets pacing. m_retryTimer unblocks it and pumps.
    //   Persistent errors therefore cannot spin the CPU and never permanently reduce capacity.
    // - Backpressure: no AcceptEx is posted while m_acceptedConnections holds
    //   c_maxQueuedAcceptedConnections unconsumed *accepted sockets*; ctsAcceptEx() pops reopen
    //   headroom. Queued errors (no live waiter) are capped separately (c_maxQueuedAcceptErrors,
    //   then printed and dropped) and never consume headroom, so errors cannot stop posting.
    //
    // Accepted connections are decoupled from waiting ctsSocket objects:
    // - ctsAcceptEx(): if a connection (or a delivered accept error) is queued, complete the socket
    //   with it; otherwise queue a weak_ptr waiter.
    // - AcceptEx completion: complete the first live waiter, otherwise queue the connection.
    //
    namespace details
    {
        // target number of outstanding AcceptEx requests per listener
        constexpr uint32_t c_pendedAcceptRequests = 100;
        // upper bound on unconsumed queued accepted connections before posting stops (backpressure)
        constexpr size_t c_maxQueuedAcceptedConnections = size_t{c_pendedAcceptRequests} * 2;
        // maximum AcceptEx posts per m_pumpWork invocation before it yields and resubmits
        constexpr uint32_t c_maxPostsPerPumpRun = 32;
        // upper bound on queued accept *errors* (no live waiter); further errors are printed and dropped.
        // Errors do not consume c_maxQueuedAcceptedConnections headroom, so they can never stop posting.
        constexpr size_t c_maxQueuedAcceptErrors = c_maxQueuedAcceptedConnections;
        // consecutive failures of any kind (sync or async, transient or not) on one listener before it
        // backs off; a non-transient synchronous failure (PostResult::Failed) backs off immediately
        constexpr uint32_t c_maxConsecutiveFailuresBeforeBackoff = c_pendedAcceptRequests;
        // per-listener exponential backoff after a failed post
        constexpr DWORD c_retryInitialDelayMs = 100;
        constexpr DWORD c_retryMaxDelayMs = 5000;
        // tolerance for threadpool timers firing slightly before GetTickCount64() reaches the due tick
        constexpr ULONGLONG c_retryTimerSlackMs = 16;

        namespace
        {
            enum class PostResult : uint32_t // 32-bit so PostOutcome has no padding between its members
            {
                Pending,          // AcceptEx is pending; its completion callback owns the reservation
                InlineCompleted,  // AcceptEx completed inline (HandleInlineIocp); connection delivered here
                TransientError,   // peer reset/aborted before accept completed; report and post again now
                Failed,           // non-transient error or exception; report and retry after backoff
                ListenerClosed    // listener is shutting down; nothing to post
            };

            struct PostOutcome
            {
                PostResult m_result = PostResult::Failed;
                DWORD m_error = NO_ERROR;
            };

            // Functor lifecycle (guarded by g_acceptExLock):
            //   Inactive -> Initializing -> Running (InitializeAcceptEx; rolls back Initializing -> Inactive on error)
            //   Running  -> ShuttingDown -> Inactive (ShutdownAcceptEx)
            // InitializeAcceptEx / ShutdownAcceptEx must be called serially from one thread; observing
            // Initializing or ShuttingDown on entry means a concurrent caller, which fails fast.
            enum class LifecycleState : uint8_t
            {
                Inactive,
                Initializing,
                Running,
                ShuttingDown
            };
        }

        [[nodiscard]] static bool IsTransientAcceptExError(DWORD error) noexcept
        {
            return error == WSAECONNRESET ||
                   error == ERROR_NETNAME_DELETED ||
                   error == WSAECONNABORTED;
        }

        struct ctsAcceptExImpl;
        class ctsAcceptContext;

        static SRWLOCK g_acceptExLock = SRWLOCK_INIT;
        static LifecycleState g_acceptExState = LifecycleState::Inactive;
        static std::shared_ptr<ctsAcceptExImpl> g_pimpl;

        namespace
        {
            // struct to capture relevant details of an accepted connection
            struct ctsAcceptedConnection // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
            {
                wil::unique_socket m_acceptSocket;
                wil::network::socket_address m_localAddr;
                wil::network::socket_address m_remoteAddr;
                const char* m_errorFunction = "AcceptEx";
                DWORD m_lastError = 0;
                bool m_requireAck = true;
            };

            void CompleteAcceptedSocket(
                const std::shared_ptr<ctsSocket>& sharedSocket,
                ctsAcceptedConnection acceptedConnection) noexcept
            {
                ctsConfig::PrintErrorIfFailed(acceptedConnection.m_errorFunction, acceptedConnection.m_lastError);
                if (0 == acceptedConnection.m_lastError)
                {
                    // set the local addr
                    wil::network::socket_address localAddr;
                    int localAddrLen = localAddr.size();
                    if (0 == getsockname(acceptedConnection.m_acceptSocket.get(), localAddr.sockaddr(), &localAddrLen))
                    {
                        sharedSocket->SetLocalSockaddr(localAddr);
                    }

                    ctsConfig::SetPostConnectOptions(acceptedConnection.m_acceptSocket.get(), acceptedConnection.m_remoteAddr);

                    // socket ownership was successfully transferred
                    sharedSocket->SetSocket(acceptedConnection.m_acceptSocket.release(), acceptedConnection.m_requireAck);
                    sharedSocket->SetRemoteSockaddr(acceptedConnection.m_remoteAddr);
                    sharedSocket->CompleteState(0);

                    ctsConfig::PrintNewConnection(localAddr, acceptedConnection.m_remoteAddr);
                }
                else
                {
                    sharedSocket->CompleteState(acceptedConnection.m_lastError);
                }
            }

            // Struct to track listening sockets
            // - must have a unique IOCP class for each listener
            struct ctsListenSocketInfo // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
            {
                // constructor throws a wil::ResultException or bad_alloc on failure
                explicit ctsListenSocketInfo(const ctsConfig::ListenEndpoint& endpoint) :
                    m_sockaddr(endpoint.Address), m_requireAck(endpoint.RequireAck)
                {
                    wil::unique_socket tempSocket(
                        ctsConfig::CreateSocket(m_sockaddr.family(), SOCK_STREAM, IPPROTO_TCP, g_configSettings->SocketFlags));

                    auto error = ctsConfig::SetPreBindOptions(tempSocket.get(), m_sockaddr);
                    if (error != 0)
                    {
                        THROW_WIN32_MSG(error, "ctsConfig::SetPreBindOptions (ctsAcceptEx)");
                    }

                    if (SOCKET_ERROR == bind(tempSocket.get(), m_sockaddr.sockaddr(), m_sockaddr.size()))
                    {
                        error = WSAGetLastError();
                        wil::network::socket_address_string addrBuffer{};
                        m_sockaddr.format_complete_address_nothrow(addrBuffer);
                        THROW_WIN32_MSG(error, "bind %hs (ctsAcceptEx)", addrBuffer);
                    }

                    if (SOCKET_ERROR == listen(tempSocket.get(), ctsConfig::GetListenBacklog()))
                    {
                        error = WSAGetLastError();
                        THROW_WIN32_MSG(error, "listen (ctsAcceptEx)");
                    }

                    m_iocp = std::make_unique<ctl::ctThreadIocp>(tempSocket.get(), g_configSettings->pTpEnvironment);

                    // now save the socket after everything succeeded
                    m_listenSocket = std::move(tempSocket);
                }

                // Preconditions: must not run on pTpEnvironment or inside this listener's IOCP callback.
                // Postconditions: idempotent; closes the listening socket (aborting pending AcceptEx calls)
                // and drains every outstanding IOCP request strictly outside m_ioLock.
                void Shutdown() noexcept
                {
                    // localIocp is the sole owner (std::unique_ptr); letting it destroy outside
                    // m_ioLock invokes ~ctThreadIocp() -> drain() once without holding the lock.
                    // ReSharper disable once CppTooWideScope
                    std::unique_ptr<ctl::ctThreadIocp> localIocp;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&m_ioLock);
                        m_shuttingDown = true;
                        m_listenSocket.reset();
                        localIocp.swap(m_iocp);
                    }
                }

                ~ctsListenSocketInfo() noexcept
                {
                    Shutdown();
                }

                ctsListenSocketInfo(const ctsListenSocketInfo&) = delete;
                ctsListenSocketInfo& operator=(const ctsListenSocketInfo&) = delete;
                ctsListenSocketInfo(ctsListenSocketInfo&&) = delete;
                ctsListenSocketInfo& operator=(ctsListenSocketInfo&&) = delete;

                // guards m_shuttingDown / m_listenSocket / m_iocp against Shutdown() while posting or completing
                // (members are ordered by alignment so none pads ahead of another)
                SRWLOCK m_ioLock = SRWLOCK_INIT;
                wil::unique_socket m_listenSocket;
                std::unique_ptr<ctl::ctThreadIocp> m_iocp;

                // replenishment state - guarded by ctsAcceptExImpl::m_lock (NOT m_ioLock)
                ULONGLONG m_retryDueTick = 0; // 0 == not blocked; otherwise posting resumes at this tick

                wil::network::socket_address m_sockaddr;

                // 4-byte replenishment state - also guarded by ctsAcceptExImpl::m_lock (NOT m_ioLock)
                uint32_t m_outstanding = 0;
                DWORD m_retryDelayMs = c_retryInitialDelayMs;
                uint32_t m_consecutiveFailures = 0; // reset only by a usable accepted connection

                bool m_shuttingDown = false; // guarded by m_ioLock
                const bool m_requireAck;
            };
        }

        // State for exactly one AcceptEx call. Created per post and never reused: the ctThreadIocp
        // request lambda holds a strong reference until its completion callback returns (or until
        // cancel_request() on a synchronous failure), so no stale per-slot state can leak between posts.
        class ctsAcceptContext
        {
        public:
            explicit ctsAcceptContext(const std::shared_ptr<ctsListenSocketInfo>& listener) noexcept :
                m_listener(listener)
            {
            }

            ~ctsAcceptContext() noexcept = default;

            ctsAcceptContext(const ctsAcceptContext&) = delete;
            ctsAcceptContext& operator=(const ctsAcceptContext&) = delete;
            ctsAcceptContext(ctsAcceptContext&&) = delete;
            ctsAcceptContext& operator=(ctsAcceptContext&&) = delete;

            // Posts one AcceptEx on the listener. self must own *this.
            // Postconditions:
            // - Pending: the IOCP request owns a reference to self; the completion callback will run.
            // - Any other result: no IOCP request remains outstanding for self.
            // - Returns ListenerClosed (NO_ERROR) if the listener is gone or shutting down.
            // Exceptions: may throw from CreateSocket / SetPreBindOptions / new_request (bad_alloc);
            // no IOCP request remains outstanding when it throws.
            [[nodiscard]] static PostOutcome Initiate(
                const std::shared_ptr<ctsAcceptContext>& self,
                const std::weak_ptr<ctsAcceptExImpl>& weakImpl);

            // Returns the accepted connection (or its error) for a completed AcceptEx.
            // Returns std::nullopt if the listener is gone or shutting down (any accepted socket is closed).
            [[nodiscard]] std::optional<ctsAcceptedConnection> GetAcceptedSocket() noexcept;

            [[nodiscard]] std::shared_ptr<ctsListenSocketInfo> GetListener() const noexcept
            {
                return m_listener.lock();
            }

        private:
            static constexpr size_t c_singleOutputBufferSize = sizeof(SOCKADDR_INET) + 16;

            // serializes Initiate() against a completion racing on another thread before Initiate returns
            SRWLOCK m_lock = SRWLOCK_INIT;
            wil::unique_socket m_acceptSocket;
            // the raw (non-owning) OVERLAPPED* for the AcceptEx request
            OVERLAPPED* m_pOverlapped = nullptr;
            // weak: a strong reference would let the last listener reference drop inside its own IOCP callback
            const std::weak_ptr<ctsListenSocketInfo> m_listener;
            char m_outputBuffer[c_singleOutputBufferSize * 2]{};
        };

        static void AcceptCompletionCallback(
            const std::weak_ptr<ctsAcceptExImpl>& weakImpl,
            const std::shared_ptr<ctsAcceptContext>& context) noexcept;
        static PostResult PostReserved(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            const std::shared_ptr<ctsListenSocketInfo>& listener) noexcept;
        static void DeliverAcceptedConnection(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            ctsAcceptedConnection&& acceptedConnection) noexcept;

        //
        // Impl object to carry around the real member data of ctsAcceptEx
        // - explicitly initialized and shut down through InitializeAcceptEx / ShutdownAcceptEx
        //
        struct ctsAcceptExImpl : std::enable_shared_from_this<ctsAcceptExImpl> // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
        {
            SRWLOCK m_lock = SRWLOCK_INIT;
            _Guarded_by_(m_lock) std::vector<std::shared_ptr<ctsListenSocketInfo>> m_listeners;
            _Guarded_by_(m_lock) std::queue<std::weak_ptr<ctsSocket>> m_pendedAcceptRequests;
            _Guarded_by_(m_lock) std::queue<ctsAcceptedConnection> m_acceptedConnections;
            _Guarded_by_(m_lock) wil::unique_threadpool_work m_pumpWork;
            _Guarded_by_(m_lock) wil::unique_threadpool_timer m_retryTimer;
            // number of failed (m_lastError != 0) entries currently in m_acceptedConnections
            _Guarded_by_(m_lock) size_t m_queuedErrors = 0;
            _Guarded_by_(m_lock) size_t m_nextListener = 0;
            _Guarded_by_(m_lock) ULONGLONG m_retryTimerDueTick = 0;
            _Guarded_by_(m_lock) bool m_pumpScheduled = false;
            _Guarded_by_(m_lock) bool m_retryTimerArmed = false;
            _Guarded_by_(m_lock) bool m_shuttingDown = false;

            ctsAcceptExImpl() :
                m_pumpWork(CreateThreadpoolWork(
                    &PumpWorkCallback,
                    this,
                    g_configSettings ? g_configSettings->pTpEnvironment : nullptr)),
                m_retryTimer(CreateThreadpoolTimer(
                    &RetryTimerCallback,
                    this,
                    g_configSettings ? g_configSettings->pTpEnvironment : nullptr))
            {
                THROW_LAST_ERROR_IF_NULL(m_pumpWork.get());
                THROW_LAST_ERROR_IF_NULL(m_retryTimer.get());
            }

            ~ctsAcceptExImpl() noexcept
            {
                Shutdown();
            }

            ctsAcceptExImpl(const ctsAcceptExImpl&) = delete;
            ctsAcceptExImpl& operator=(const ctsAcceptExImpl&) = delete;
            ctsAcceptExImpl(ctsAcceptExImpl&&) = delete;
            ctsAcceptExImpl& operator=(ctsAcceptExImpl&&) = delete;

            // Preconditions: called once on a newly constructed (make_shared) impl, off pTpEnvironment.
            // Postconditions:
            // - Returns an error only if no listener could be bound; the caller must then call Shutdown().
            // - On success every bound listener is published and the initial AcceptEx fill has been
            //   attempted. Post failures are NOT start failures: they are reported and retried with backoff.
            [[nodiscard]] DWORD Start()
            {
                std::vector<std::shared_ptr<ctsListenSocketInfo>> tempListeners;
                DWORD lastError = NO_ERROR;
                tempListeners.reserve(g_configSettings->ListenAddresses.size());

                for (const auto& endpoint : g_configSettings->ListenAddresses)
                {
                    try
                    {
                        auto listenSocketInfo = std::make_shared<ctsListenSocketInfo>(endpoint);
                        PRINT_DEBUG_INFO(L"\t\tListening to %ws\n", endpoint.Address.format_complete_address().c_str());
                        tempListeners.push_back(std::move(listenSocketInfo));
                    }
                    catch (...)
                    {
                        lastError = ctsConfig::PrintThrownException();
                    }
                }

                if (tempListeners.empty())
                {
                    ctsConfig::PrintErrorInfo(L"ctsAcceptEx invoked with no listening sockets successfully created");
                    return (NO_ERROR != lastError) ? lastError : WSAEINVAL;
                }

                const uint64_t initialFill =
                    static_cast<uint64_t>(tempListeners.size()) * c_pendedAcceptRequests + c_maxPostsPerPumpRun;
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    m_listeners = std::move(tempListeners);
                }

                // The initial fill runs on the calling (off-pool) thread so the server is ready on return;
                // any remainder (inline completions, transient errors) continues on m_pumpWork.
                Pump(
                    shared_from_this(),
                    static_cast<uint32_t>((std::min)(initialFill, uint64_t{(std::numeric_limits<uint32_t>::max)()})));
                return NO_ERROR;
            }

            // Preconditions: must NOT run on pTpEnvironment (drains pump/timer callbacks and listener IOCPs).
            // Postconditions: idempotent, allocation-free teardown, all strictly outside m_lock:
            // (1) drain the retry timer, then the pump work (neither can schedule the other once
            //     m_shuttingDown is set), (2) shut down each listener, draining its IOCP callbacks,
            // (3) close queued unconsumed accepted sockets, (4) fail pended accept callers with WSAECONNABORTED.
            void Shutdown() noexcept
            {
                wil::unique_threadpool_timer localRetryTimer;
                wil::unique_threadpool_work localPumpWork;
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    if (m_shuttingDown)
                    {
                        return;
                    }
                    m_shuttingDown = true;
                    localRetryTimer = std::move(m_retryTimer);
                    localPumpWork = std::move(m_pumpWork);
                }

                // 1. cancel + wait for timer callbacks, then cancel + wait for pump callbacks
                localRetryTimer.reset();
                localPumpWork.reset();

                // 2. Close and drain each listener one at a time (pop under m_lock; no local containers so
                //    Shutdown() performs zero heap allocations, even in MSVC Debug).
                for (;;)
                {
                    std::shared_ptr<ctsListenSocketInfo> listener;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                        if (m_listeners.empty())
                        {
                            break;
                        }
                        listener = std::move(m_listeners.back());
                        m_listeners.pop_back();
                    }
                    if (listener)
                    {
                        listener->Shutdown();
                    }
                }

                // 3. Close any unconsumed queued accepted sockets outside m_lock, one at a time. (Swapping the
                //    whole queue into a local would allocate: even an empty std::queue allocates its deque map.)
                for (;;)
                {
                    ctsAcceptedConnection connection;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                        if (m_acceptedConnections.empty())
                        {
                            break;
                        }
                        std::swap(connection, m_acceptedConnections.front());
                        m_acceptedConnections.pop();
                    }
                } // connection (and its socket) is destroyed here, outside m_lock

                // 4. Fail all waiting accept callers outside m_lock.
                for (;;)
                {
                    std::weak_ptr<ctsSocket> weakSocket;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                        if (m_pendedAcceptRequests.empty())
                        {
                            break;
                        }
                        weakSocket = std::move(m_pendedAcceptRequests.front());
                        m_pendedAcceptRequests.pop();
                    }
                    if (const auto sharedSocket = weakSocket.lock())
                    {
                        sharedSocket->CompleteState(WSAECONNABORTED);
                    }
                }
            }

            // Posts up to maxPosts AcceptEx calls round-robin across listeners with a postable deficit.
            // If maxPosts is exhausted, requests another m_pumpWork run so the remaining deficit is filled
            // without monopolizing the current thread. Safe to run concurrently (reservations are atomic
            // under m_lock).
            static void Pump(const std::shared_ptr<ctsAcceptExImpl>& impl, uint32_t maxPosts) noexcept
            {
                for (uint32_t posted = 0; posted < maxPosts; ++posted)
                {
                    std::shared_ptr<ctsListenSocketInfo> listener;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&impl->m_lock);
                        listener = impl->TryReserveNextLocked();
                    }
                    if (!listener)
                    {
                        return;
                    }
                    (void)PostReserved(impl, listener);
                }
                impl->RequestPump();
            }

            // Reserves one post on the given listener (completion fast path).
            _Requires_exclusive_lock_held_(m_lock)
            [[nodiscard]] bool TryReserveLocked(ctsListenSocketInfo& listener) const noexcept
            {
                if (!HasHeadroomLocked() || !CanPostLocked(listener))
                {
                    return false;
                }
                ++listener.m_outstanding;
                return true;
            }

            // Reserves one post on the next listener (round-robin from m_nextListener) with a postable deficit.
            _Requires_exclusive_lock_held_(m_lock)
            [[nodiscard]] std::shared_ptr<ctsListenSocketInfo> TryReserveNextLocked() noexcept
            {
                if (!HasHeadroomLocked() || m_listeners.empty())
                {
                    return {};
                }
                const size_t count = m_listeners.size();
                for (size_t i = 0; i < count; ++i)
                {
                    const size_t index = (m_nextListener + i) % count;
                    if (CanPostLocked(*m_listeners[index]))
                    {
                        ++m_listeners[index]->m_outstanding;
                        m_nextListener = (index + 1) % count;
                        return m_listeners[index];
                    }
                }
                return {};
            }

            // Releases one reservation taken by TryReserveLocked / TryReserveNextLocked.
            // Precondition: the caller holds ctsAcceptExImpl::m_lock exclusive (static: no SAL annotation).
            static void ReleaseReservationLocked(ctsListenSocketInfo& listener) noexcept
            {
                CTS_FAIL_FAST_IF_MSG(
                    listener.m_outstanding == 0,
                    "ctsAcceptExImpl: AcceptEx outstanding count underflow (reservation released twice)");
                --listener.m_outstanding;
            }

            // A usable accepted connection (SO_UPDATE_ACCEPT_CONTEXT succeeded) resets failure pacing.
            static void RecordAcceptSuccessLocked(ctsListenSocketInfo& listener) noexcept
            {
                listener.m_consecutiveFailures = 0;
                listener.m_retryDelayMs = c_retryInitialDelayMs;
            }

            // Paces every failure path so no persistent error can spin: the listener backs off immediately
            // when backoffNow (non-transient sync failure / exception), otherwise once
            // c_maxConsecutiveFailuresBeforeBackoff failures accumulate without an intervening success.
            _Requires_exclusive_lock_held_(m_lock)
            void RecordAcceptFailureLocked(ctsListenSocketInfo& listener, bool backoffNow) noexcept
            {
                if (listener.m_consecutiveFailures < (std::numeric_limits<uint32_t>::max)())
                {
                    ++listener.m_consecutiveFailures;
                }
                if (backoffNow || listener.m_consecutiveFailures >= c_maxConsecutiveFailuresBeforeBackoff)
                {
                    BlockListenerForRetryLocked(listener);
                }
            }

            // Blocks posting on this listener for its current backoff and arms m_retryTimer.
            // No-op if the listener is already blocked (failures of AcceptEx calls that were already
            // pending when it blocked must not extend or double the current backoff).
            _Requires_exclusive_lock_held_(m_lock)
            void BlockListenerForRetryLocked(ctsListenSocketInfo& listener) noexcept
            {
                if (m_shuttingDown || !m_retryTimer || listener.m_retryDueTick != 0)
                {
                    return;
                }
                const ULONGLONG due = GetTickCount64() + listener.m_retryDelayMs;
                listener.m_retryDueTick = due;
                listener.m_retryDelayMs = (std::min)(listener.m_retryDelayMs * 2, c_retryMaxDelayMs);
                ArmRetryTimerLocked(due);
            }

            _Requires_exclusive_lock_held_(m_lock)
            void RequestPumpLocked() noexcept
            {
                if (m_shuttingDown || !m_pumpWork || m_pumpScheduled || !HasPostableDeficitLocked())
                {
                    return;
                }
                m_pumpScheduled = true;
                SubmitThreadpoolWork(m_pumpWork.get());
            }

            void RequestPump() noexcept
            {
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                RequestPumpLocked();
            }

        private:
            _Requires_exclusive_lock_held_(m_lock)
            [[nodiscard]] bool HasHeadroomLocked() const noexcept
            {
                // only accepted sockets consume headroom: queued errors must never stop posting
                return !m_shuttingDown &&
                       m_acceptedConnections.size() - m_queuedErrors < c_maxQueuedAcceptedConnections;
            }

            [[nodiscard]] static bool CanPostLocked(const ctsListenSocketInfo& listener) noexcept
            {
                return listener.m_outstanding < c_pendedAcceptRequests && listener.m_retryDueTick == 0;
            }

            _Requires_exclusive_lock_held_(m_lock)
            [[nodiscard]] bool HasPostableDeficitLocked() const noexcept
            {
                if (!HasHeadroomLocked())
                {
                    return false;
                }
                return std::ranges::any_of(m_listeners, [](const auto& listener) noexcept {
                    return CanPostLocked(*listener);
                });
            }

            // Arms m_retryTimer for `due` unless it is already armed for an earlier (or equal) tick.
            _Requires_exclusive_lock_held_(m_lock)
            void ArmRetryTimerLocked(ULONGLONG due) noexcept
            {
                if (m_retryTimerArmed && m_retryTimerDueTick <= due)
                {
                    return;
                }
                const ULONGLONG now = GetTickCount64();
                const ULONGLONG delayMs = (std::max)(due > now ? due - now : 0, ULONGLONG{1});
                // negative FILETIME == relative due time in 100ns units
                ULARGE_INTEGER relative{};
                relative.QuadPart = static_cast<ULONGLONG>(-static_cast<LONGLONG>(delayMs * 10000));
                FILETIME dueTime{};
                dueTime.dwLowDateTime = relative.LowPart;
                dueTime.dwHighDateTime = relative.HighPart;
                SetThreadpoolTimer(m_retryTimer.get(), &dueTime, 0, 0);
                m_retryTimerArmed = true;
                m_retryTimerDueTick = due;
            }

            static VOID CALLBACK PumpWorkCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept
            {
                auto* const rawImpl = static_cast<ctsAcceptExImpl*>(context);
                std::shared_ptr<ctsAcceptExImpl> impl;
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&rawImpl->m_lock);
                    // cleared before pumping so requests made during this run schedule another run
                    rawImpl->m_pumpScheduled = false;
                    if (rawImpl->m_shuttingDown)
                    {
                        return;
                    }
                    impl = rawImpl->weak_from_this().lock();
                }
                if (impl)
                {
                    Pump(impl, c_maxPostsPerPumpRun);
                }
            }

            // Unblocks every listener whose backoff has expired, re-arms for the next earliest one, and pumps.
            static VOID CALLBACK RetryTimerCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER) noexcept
            {
                auto* const rawImpl = static_cast<ctsAcceptExImpl*>(context);
                const auto lock = wil::AcquireSRWLockExclusive(&rawImpl->m_lock);
                if (rawImpl->m_shuttingDown)
                {
                    return;
                }
                rawImpl->m_retryTimerArmed = false;

                const ULONGLONG now = GetTickCount64();
                ULONGLONG nextDue = 0;
                for (const auto& listener : rawImpl->m_listeners)
                {
                    if (listener->m_retryDueTick == 0)
                    {
                        continue;
                    }
                    if (listener->m_retryDueTick <= now + c_retryTimerSlackMs)
                    {
                        listener->m_retryDueTick = 0;
                    }
                    else if (nextDue == 0 || listener->m_retryDueTick < nextDue)
                    {
                        nextDue = listener->m_retryDueTick;
                    }
                }
                if (nextDue != 0)
                {
                    rawImpl->ArmRetryTimerLocked(nextDue);
                }
                rawImpl->RequestPumpLocked();
            }
        };

        PostOutcome ctsAcceptContext::Initiate(
            const std::shared_ptr<ctsAcceptContext>& self,
            const std::weak_ptr<ctsAcceptExImpl>& weakImpl)
        {
            const auto listener = self->m_listener.lock();
            if (!listener)
            {
                return {.m_result = PostResult::ListenerClosed, .m_error = NO_ERROR};
            }

            wil::unique_socket newAcceptSocket(
                ctsConfig::CreateSocket(
                    listener->m_sockaddr.family(),
                    SOCK_STREAM,
                    IPPROTO_TCP,
                    g_configSettings->SocketFlags));

            // since not inheriting from the listening socket, must explicitly set options on the accept socket
            // - passing the listening address since that will be the local address of this accepted socket
            const auto preBindError = ctsConfig::SetPreBindOptions(newAcceptSocket.get(), listener->m_sockaddr);
            if (preBindError != 0)
            {
                THROW_WIN32_MSG(preBindError, "SetPreBindOptions (ctsAcceptEx)");
            }

            const auto lock = wil::AcquireSRWLockExclusive(&self->m_lock);
            const auto ioLock = wil::AcquireSRWLockShared(&listener->m_ioLock);
            if (listener->m_shuttingDown || !listener->m_listenSocket || !listener->m_iocp)
            {
                return {.m_result = PostResult::ListenerClosed, .m_error = NO_ERROR};
            }

            OVERLAPPED* const pOverlapped = listener->m_iocp->new_request(
                [weakImpl, self](OVERLAPPED*) noexcept {
                    AcceptCompletionCallback(weakImpl, self);
                });

            self->m_acceptSocket = std::move(newAcceptSocket);
            self->m_pOverlapped = pOverlapped;
            ::ZeroMemory(self->m_outputBuffer, sizeof self->m_outputBuffer);
            DWORD bytesReceived{};
            if (!g_configSettings->winsockFunctions->AcceptEx(
                listener->m_listenSocket.get(),
                self->m_acceptSocket.get(),
                self->m_outputBuffer,
                0, c_singleOutputBufferSize, c_singleOutputBufferSize,
                &bytesReceived,
                pOverlapped))
            {
                const auto wsaError = static_cast<DWORD>(WSAGetLastError());
                if (ERROR_IO_PENDING == wsaError)
                {
                    return {.m_result = PostResult::Pending, .m_error = NO_ERROR};
                }

                listener->m_iocp->cancel_request(pOverlapped);
                self->m_pOverlapped = nullptr;
                self->m_acceptSocket.reset();
                return {.m_result = IsTransientAcceptExError(wsaError) ? PostResult::TransientError : PostResult::Failed, .m_error = wsaError};
            }

            if (g_configSettings->Options & ctsConfig::OptionType::HandleInlineIocp)
            {
                // completed inline and no IOCP completion will be queued: the caller handles it
                listener->m_iocp->cancel_request(pOverlapped);
                self->m_pOverlapped = nullptr;
                return {.m_result = PostResult::InlineCompleted, .m_error = NO_ERROR};
            }

            // completed inline, but the IOCP completion will still be queued
            return {.m_result = PostResult::Pending, .m_error = NO_ERROR};
        }

        std::optional<ctsAcceptedConnection> ctsAcceptContext::GetAcceptedSocket() noexcept
        {
            const auto listener = m_listener.lock();
            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
            if (!listener)
            {
                m_acceptSocket.reset();
                m_pOverlapped = nullptr;
                return std::nullopt;
            }

            const auto ioLock = wil::AcquireSRWLockShared(&listener->m_ioLock);
            if (listener->m_shuttingDown || !listener->m_listenSocket)
            {
                m_acceptSocket.reset();
                m_pOverlapped = nullptr;
                return std::nullopt;
            }

            ctsAcceptedConnection returnDetails;
            const auto listeningSocket = listener->m_listenSocket.get();

            // if the OVERLAPPED* is null, it completed inline (no OVERLAPPED async completion)
            // - thus we know it already succeeded
            if (m_pOverlapped)
            {
                OVERLAPPED* const completedOverlapped = m_pOverlapped;
                m_pOverlapped = nullptr;
                DWORD transferred{};
                DWORD flags{};
                if (!WSAGetOverlappedResult(
                    listeningSocket,
                    completedOverlapped,
                    &transferred,
                    FALSE,
                    &flags))
                {
                    returnDetails.m_lastError = WSAGetLastError();
                    m_acceptSocket.reset();
                    return returnDetails;
                }
            }

            // if successful, update the socket context
            const auto err = setsockopt(
                m_acceptSocket.get(),
                SOL_SOCKET,
                SO_UPDATE_ACCEPT_CONTEXT,
                reinterpret_cast<const char*>(&listeningSocket),
                sizeof listeningSocket);
            if (err != 0)
            {
                returnDetails.m_lastError = WSAGetLastError();
                returnDetails.m_errorFunction = "setsockopt(SO_UPDATE_ACCEPT_CONTEXT)";
                m_acceptSocket.reset();
                return returnDetails;
            }

            SOCKADDR_INET* localAddr{};
            auto localAddrLen = static_cast<int>(sizeof SOCKADDR_INET);
            SOCKADDR_INET* remoteAddr{};
            auto remoteAddrLen = static_cast<int>(sizeof SOCKADDR_INET);

            g_configSettings->winsockFunctions->GetAcceptExSockaddrs(
                m_outputBuffer,
                0,
                c_singleOutputBufferSize,
                c_singleOutputBufferSize,
                reinterpret_cast<sockaddr**>(&localAddr),
                &localAddrLen,
                reinterpret_cast<sockaddr**>(&remoteAddr),
                &remoteAddrLen);

            // transfer ownership of the SOCKET to the caller
            returnDetails.m_acceptSocket = std::move(m_acceptSocket);
            returnDetails.m_lastError = 0;
            returnDetails.m_requireAck = listener->m_requireAck;
            returnDetails.m_localAddr.reset(localAddr);
            returnDetails.m_remoteAddr.reset(remoteAddr);
            return returnDetails;
        }

        // Preconditions: must be called with no ctsAcceptContext / listener / impl lock held.
        // Postconditions:
        // - If shutting down, the connection is dropped (its socket closes).
        // - Otherwise completes the first live pended ctsSocket waiter strictly outside impl->m_lock, or
        //   queues the connection. Accept errors with no waiter are queued only up to
        //   c_maxQueuedAcceptErrors (beyond that they are printed and dropped); queued errors never consume
        //   accepted-connection headroom. If queuing fails (bad_alloc) the connection is dropped and the
        //   error printed; accept capacity is unaffected either way.
        static void DeliverAcceptedConnection(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            ctsAcceptedConnection&& acceptedConnection) noexcept
        {
            std::shared_ptr<ctsSocket> sharedSocket;
            bool queueFailed = false;
            bool errorDropped = false;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&impl->m_lock);
                if (impl->m_shuttingDown)
                {
                    return;
                }

                // Skip expired weak_ptr<ctsSocket> waiters so a live accepted connection is never
                // dropped due to a canceled/destroyed waiter; fall back to queuing if none remain.
                while (!impl->m_pendedAcceptRequests.empty())
                {
                    auto weakSocket = std::move(impl->m_pendedAcceptRequests.front());
                    impl->m_pendedAcceptRequests.pop();
                    sharedSocket = weakSocket.lock();
                    if (sharedSocket)
                    {
                        break;
                    }
                    ctsConfig::PrintErrorIfFailed("AcceptEx", WSAECONNABORTED);
                }

                if (!sharedSocket)
                {
                    const bool isError = acceptedConnection.m_lastError != 0;
                    if (isError && impl->m_queuedErrors >= c_maxQueuedAcceptErrors)
                    {
                        errorDropped = true;
                    }
                    else
                    {
                        try
                        {
                            impl->m_acceptedConnections.push(std::move(acceptedConnection));
                            if (isError)
                            {
                                ++impl->m_queuedErrors;
                            }
                        }
                        catch (...)
                        {
                            queueFailed = true;
                        }
                    }
                }
            }

            if (sharedSocket)
            {
                CompleteAcceptedSocket(sharedSocket, std::move(acceptedConnection));
            }
            else if (errorDropped)
            {
                ctsConfig::PrintErrorIfFailed(acceptedConnection.m_errorFunction, acceptedConnection.m_lastError);
            }
            else if (queueFailed)
            {
                ctsConfig::PrintErrorInfo(L"ctsAcceptEx: dropped an accepted connection - failed to queue it (out of memory)");
            }
        }

        // Preconditions: the caller holds one reservation on listener (TryReserve*Locked) and no locks.
        // Postconditions: the reservation is either handed to a pending AcceptEx (released by its
        // completion callback) or released here. Non-pending results are fully handled here:
        // - InlineCompleted: the connection (or its SO_UPDATE_ACCEPT_CONTEXT error) is delivered.
        // - TransientError / Failed with an error: a failed connection is delivered (reported once).
        // - Failure pacing: Failed backs the listener off immediately; other failures count toward
        //   c_maxConsecutiveFailuresBeforeBackoff. Only a usable connection resets pacing.
        // Returns the post result so callers can decide whether more posting is needed.
        static PostResult PostReserved(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            const std::shared_ptr<ctsListenSocketInfo>& listener) noexcept
        {
            PostOutcome outcome;
            std::shared_ptr<ctsAcceptContext> context;
            try
            {
                context = std::make_shared<ctsAcceptContext>(listener);
                outcome = ctsAcceptContext::Initiate(context, impl);
            }
            catch (...)
            {
                // exceptions (CreateSocket, SetPreBindOptions, allocation) are logged here and treated
                // as a failed post: retried after backoff rather than reported to a waiting ctsSocket
                std::ignore = ctsConfig::PrintThrownException();
                outcome = {.m_result = PostResult::Failed, .m_error = NO_ERROR};
            }

            if (outcome.m_result == PostResult::Pending)
            {
                return outcome.m_result;
            }

            std::optional<ctsAcceptedConnection> connection;
            if (outcome.m_result == PostResult::InlineCompleted)
            {
                connection = context->GetAcceptedSocket();
            }
            else if (outcome.m_error != NO_ERROR)
            {
                // report synchronous AcceptEx errors through the same path as asynchronous failures
                connection.emplace();
                connection->m_lastError = outcome.m_error;
            }

            {
                const auto lock = wil::AcquireSRWLockExclusive(&impl->m_lock);
                ctsAcceptExImpl::ReleaseReservationLocked(*listener);
                if (outcome.m_result == PostResult::Failed)
                {
                    impl->RecordAcceptFailureLocked(*listener, true);
                }
                else if (connection)
                {
                    if (connection->m_lastError == 0)
                    {
                        ctsAcceptExImpl::RecordAcceptSuccessLocked(*listener);
                    }
                    else
                    {
                        impl->RecordAcceptFailureLocked(*listener, false);
                    }
                }
            }

            if (connection)
            {
                DeliverAcceptedConnection(impl, std::move(*connection));
            }

            return outcome.m_result;
        }

        // Runs on the listener's IOCP thread (pTpEnvironment) once per pending AcceptEx.
        // Releases that AcceptEx's reservation, delivers the result, then reposts one AcceptEx on the
        // same listener if headroom allows (fast path); any further deficit is left to the pump.
        static void AcceptCompletionCallback(
            const std::weak_ptr<ctsAcceptExImpl>& weakImpl,
            const std::shared_ptr<ctsAcceptContext>& context) noexcept
        {
            auto connection = context->GetAcceptedSocket();
            const auto impl = weakImpl.lock();
            const auto listener = context->GetListener();
            if (!impl || !listener)
            {
                return;
            }

            {
                const auto lock = wil::AcquireSRWLockExclusive(&impl->m_lock);
                ctsAcceptExImpl::ReleaseReservationLocked(*listener);
                if (connection)
                {
                    if (connection->m_lastError == 0)
                    {
                        ctsAcceptExImpl::RecordAcceptSuccessLocked(*listener);
                    }
                    else
                    {
                        // async failures (transient or not) are paced too: a pending AcceptEx that keeps
                        // completing with an error would otherwise be reposted here without limit
                        impl->RecordAcceptFailureLocked(*listener, false);
                    }
                }
            }

            if (connection)
            {
                DeliverAcceptedConnection(impl, std::move(*connection));
            }

            bool reserved = false;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&impl->m_lock);
                reserved = impl->TryReserveLocked(*listener);
            }
            if (reserved && PostReserved(impl, listener) != PostResult::Pending)
            {
                impl->RequestPump();
            }
        }
    } // namespace details

    // Preconditions:
    // - Must be called off g_configSettings->pTpEnvironment (e.g., from wmain via InitializeFunctors()),
    //   because failure rollback synchronously drains listener IOCPs.
    // - Must not be called concurrently with itself or ShutdownAcceptEx() (fails fast if detected).
    // Postconditions:
    // - Idempotent no-op (returns NO_ERROR) if already Running.
    // - Inactive -> Running on success. On failure, any partially started impl is shut down outside
    //   g_acceptExLock, state returns to Inactive, and the Win32 error is returned.
    [[nodiscard]] DWORD InitializeAcceptEx() noexcept
    {
        {
            const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
            CTS_FAIL_FAST_IF_MSG(
                details::g_acceptExState == details::LifecycleState::Initializing ||
                details::g_acceptExState == details::LifecycleState::ShuttingDown,
                "InitializeAcceptEx: concurrent lifecycle call - Initialize/ShutdownAcceptEx must be called serially");
            if (details::g_acceptExState == details::LifecycleState::Running)
            {
                return NO_ERROR;
            }
            details::g_acceptExState = details::LifecycleState::Initializing;
        }

        std::shared_ptr<details::ctsAcceptExImpl> newImpl;
        DWORD error = NO_ERROR;
        try
        {
            newImpl = std::make_shared<details::ctsAcceptExImpl>();
            error = newImpl->Start();
        }
        catch (...)
        {
            error = ctsConfig::PrintThrownException();
            if (NO_ERROR == error)
            {
                error = ERROR_GEN_FAILURE;
            }
        }

        if (NO_ERROR != error)
        {
            if (newImpl)
            {
                newImpl->Shutdown();
                newImpl.reset();
            }
            const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
            details::g_acceptExState = details::LifecycleState::Inactive;
            return error;
        }

        const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
        details::g_pimpl = std::move(newImpl);
        details::g_acceptExState = details::LifecycleState::Running;
        return NO_ERROR;
    }

    // Preconditions:
    // - Must NOT run on g_configSettings->pTpEnvironment (synchronously drains listener IOCPs).
    // - Must not be called concurrently with itself or InitializeAcceptEx() (fails fast if detected).
    // Postconditions:
    // - Idempotent no-op if Inactive (never initialized, or already shut down).
    // - Running -> Inactive: g_pimpl is moved out under g_acceptExLock (new ctsAcceptEx() calls fail
    //   with WSAECONNABORTED) and fully drained strictly outside g_acceptExLock before returning.
    void ShutdownAcceptEx() noexcept
    {
        std::shared_ptr<details::ctsAcceptExImpl> localImpl;
        {
            const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
            CTS_FAIL_FAST_IF_MSG(
                details::g_acceptExState == details::LifecycleState::Initializing ||
                details::g_acceptExState == details::LifecycleState::ShuttingDown,
                "ShutdownAcceptEx: concurrent lifecycle call - Initialize/ShutdownAcceptEx must be called serially");
            if (details::g_acceptExState == details::LifecycleState::Inactive)
            {
                return;
            }
            localImpl = std::move(details::g_pimpl);
            details::g_acceptExState = details::LifecycleState::ShuttingDown;
        }

        if (localImpl)
        {
            localImpl->Shutdown();
            localImpl.reset();
        }

        const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
        details::g_acceptExState = details::LifecycleState::Inactive;
    }

    // Locking / Threading:
    // - Acquires shared g_acceptExLock to snapshot g_pimpl only when Running; otherwise fails
    //   sharedSocket with WSAECONNABORTED strictly outside all locks.
    // - Under impl->m_lock, either dequeues a ready accepted connection or records weakSocket in
    //   m_pendedAcceptRequests, then requests a pump if queue headroom reopened a deficit.
    //   CompleteState runs outside impl->m_lock.
    // ReSharper disable once CppUseInternalLinkage
    void ctsAcceptEx(const std::weak_ptr<ctsSocket>& weakSocket) noexcept
    {
        auto sharedSocket(weakSocket.lock());
        if (!sharedSocket)
        {
            return;
        }

        std::shared_ptr<details::ctsAcceptExImpl> impl;
        {
            const auto lock = wil::AcquireSRWLockShared(&details::g_acceptExLock);
            if (details::g_acceptExState == details::LifecycleState::Running && details::g_pimpl)
            {
                impl = details::g_pimpl;
            }
        }

        if (!impl)
        {
            sharedSocket->CompleteState(WSAECONNABORTED);
            return;
        }

        details::ctsAcceptedConnection acceptedConnection{};
        DWORD error = 0;
        {
            const auto lock = wil::AcquireSRWLockExclusive(&impl->m_lock);
            if (impl->m_shuttingDown)
            {
                error = WSAECONNABORTED;
            }
            else if (impl->m_acceptedConnections.empty())
            {
                // no accepted connections yet -- save the weak_ptr, *not* the shared_ptr
                try { impl->m_pendedAcceptRequests.push(weakSocket); }
                catch (...)
                {
                    // fail the caller if we can't save this request
                    error = WSAENOBUFS;
                }
                impl->RequestPumpLocked();
            }
            else
            {
                // pull the next connection off the queue
                acceptedConnection = std::move(impl->m_acceptedConnections.front());
                impl->m_acceptedConnections.pop();
                error = acceptedConnection.m_lastError;
                if (error != 0)
                {
                    CTS_FAIL_FAST_IF_MSG(impl->m_queuedErrors == 0, "ctsAcceptEx: queued error count underflow");
                    --impl->m_queuedErrors;
                }
                impl->RequestPumpLocked();
            }
        }

        //
        // complete this socket state if something failed
        //
        ctsConfig::PrintErrorIfFailed(acceptedConnection.m_errorFunction, error);
        if (error != 0)
        {
            sharedSocket->CompleteState(error);
            return;
        }

        //
        // if did not defer the accept request, and we have a new accepted socket,
        // complete this socket state
        //
        if (acceptedConnection.m_acceptSocket.get() != INVALID_SOCKET)
        {
            details::CompleteAcceptedSocket(sharedSocket, std::move(acceptedConnection));
        }
    }
} // namespace
