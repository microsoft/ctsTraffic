/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <queue>
#include <stdexcept>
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
    // - must return one accepted socket only after operator() is invoked
    //
    // General Algorithm
    // - initiate an AcceptEx on every address at startup (after posting a listen)
    // - a common "accept handler" routine is invoked directly from both:
    // --- operator()
    // --- the IOCP callback function
    //
    // The 'accept handler' manages the interaction between returning connections and posting more AcceptEx calls:
    //
    // - if operator() is called and a connection is ready,
    // --- set_socket() and complete() are invoked
    // --- a new AcceptEx call is posted on that listening socket
    //
    // - if operator() is called and no connection is ready,
    // --- a counter is incremented to reflect a request arrived
    //
    // - if the callback is called and the counter reflects a request for a new socket is pending,
    // --- set_socket() and complete() are invoked
    // --- decrement the counter tracking requests
    // --- a new AcceptEx call is posted on that listening socket
    // - if the callback is called and the counter reflects no request arrived yet,
    // --- the new connection is added to a queue and AcceptEx is not reposted
    //
    namespace details
    {
        // constant defining how many AcceptEx requests we want maintained per listener
        constexpr uint32_t c_pendedAcceptRequests = 100;
        // upper bound on unconsumed queued accepted connections before accept slots pause reposting
        constexpr uint32_t c_maxQueuedAcceptedConnections = c_pendedAcceptRequests * 2;
        // maximum consecutive inline completions / transient sync errors before deferring to m_refillWork
        constexpr uint32_t c_maxConsecutiveInlineAccepts = 32;

        namespace
        {
            enum class AcceptExResult : uint8_t
            {
                Pending,
                InlineCompleted,
                TransientError,
                Failed
            };

            struct AcceptExOutcome
            {
                AcceptExResult m_result = AcceptExResult::Failed;
                DWORD m_error = NO_ERROR;
            };

            // Functor lifecycle state machine (guarded by g_acceptExLock; waiters sleep on g_acceptExCv):
            //   Inactive -> Initializing -> Running (InitializeAcceptEx; rolls back Initializing -> Inactive on error)
            //   Running  -> ShuttingDown -> Inactive (ShutdownAcceptEx; full rundown completes before re-init)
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

        // necessary forward declarations of internal classes
        struct ctsAcceptExImpl;
        class ctsAcceptSocketInfo;

        static SRWLOCK g_acceptExLock = SRWLOCK_INIT;
        static CONDITION_VARIABLE g_acceptExCv = CONDITION_VARIABLE_INIT;
        static LifecycleState g_acceptExState = LifecycleState::Inactive;
        static std::shared_ptr<ctsAcceptExImpl> g_pimpl;

        static void ctsAcceptExIoCompletionCallback(
            OVERLAPPED*,
            const std::weak_ptr<ctsAcceptExImpl>& weakImpl,
            const std::weak_ptr<ctsAcceptSocketInfo>& weakAccept) noexcept;
        static bool HandleCompletedAcceptEx(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            const std::shared_ptr<ctsAcceptSocketInfo>& acceptInfo) noexcept;
        static void PostAcceptExLoop(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            const std::shared_ptr<ctsAcceptSocketInfo>& acceptInfo);

        namespace
        {
            // struct to capture relevant details of an accepted connection
            struct ctsAcceptedConnection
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
            struct ctsListenSocketInfo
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

                void Shutdown() noexcept
                {
                    // localIocp is the sole owner (std::unique_ptr); letting it destroy outside
                    // m_ioLock invokes ~ctThreadIocp() -> drain() once without holding the lock.
                    std::unique_ptr<ctl::ctThreadIocp> localIocp;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&m_ioLock);
                        m_shuttingDown = true;
                        m_listenSocket.reset();
                        localIocp = std::move(m_iocp);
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

                SRWLOCK m_ioLock = SRWLOCK_INIT;
                bool m_shuttingDown = false;
                wil::unique_socket m_listenSocket;
                std::unique_ptr<ctl::ctThreadIocp> m_iocp;
                std::vector<std::shared_ptr<ctsAcceptSocketInfo>> m_acceptSocketInfo;
                wil::network::socket_address m_sockaddr;
                const bool m_requireAck;
            };
        }

        // struct to track accepted sockets
        // - tracks the 'parent' listen socket structure
        // - pre-allocates the buffer to use for AcceptEx calls
        class ctsAcceptSocketInfo : public std::enable_shared_from_this<ctsAcceptSocketInfo>
        {
        public:
            // constructor throws wil::ResultException on failure
            explicit ctsAcceptSocketInfo(const std::shared_ptr<ctsListenSocketInfo>& listenSocket) noexcept :
                m_listeningSocketInfo(listenSocket)
            {}

            ~ctsAcceptSocketInfo() noexcept = default;

            // attempts to post a new AcceptEx - returns slot disposition and any synchronous
            // AcceptEx error to report (NO_ERROR on shutdown or non-error paths); releases m_lock
            // and m_ioLock before returning
            [[nodiscard]] AcceptExOutcome InitiateAcceptEx(const std::shared_ptr<ctsAcceptExImpl>& impl);

            // returns a ctsAcceptedConnection struct describing the result of an AcceptEx call
            // - must be called only after the previous AcceptEx call has completed its OVERLAPPED call
            // - returns std::nullopt if the listening socket is shutting down or already torn down
            std::optional<ctsAcceptedConnection> GetAcceptedSocket() noexcept;

            [[nodiscard]] std::shared_ptr<ctsListenSocketInfo> GetListener() const noexcept
            {
                return m_listeningSocketInfo.lock();
            }

            // non-copyable
            ctsAcceptSocketInfo(const ctsAcceptSocketInfo&) = delete;
            ctsAcceptSocketInfo& operator=(const ctsAcceptSocketInfo&) = delete;
            ctsAcceptSocketInfo(ctsAcceptSocketInfo&&) = delete;
            ctsAcceptSocketInfo& operator=(ctsAcceptSocketInfo&&) = delete;

        private:
            static constexpr size_t c_singleOutputBufferSize = sizeof(SOCKADDR_INET) + 16;

            // the lock to guard access to the SOCKET
            SRWLOCK m_lock = SRWLOCK_INIT;
            wil::unique_socket m_acceptSocket;
            // the raw (non-owning) OVERLAPPED* for the AcceptEx request
            OVERLAPPED* m_pOverlapped = nullptr;
            // a weak reference back to the parent listening object
            const std::weak_ptr<ctsListenSocketInfo> m_listeningSocketInfo;
            // the buffer to supply to AcceptEx to capture the address information
            char m_outputBuffer[c_singleOutputBufferSize * 2]{};
        };

        namespace
        {
            struct AcceptSlotRef
            {
                std::shared_ptr<ctsListenSocketInfo> m_listener;
                std::shared_ptr<ctsAcceptSocketInfo> m_socketInfo;
            };

            // Fixed-capacity FIFO ring buffer for AcceptSlotRef.
            // Storage is allocated once during Start() Phase 1 so runtime push/pop
            // operations are O(1), strictly FIFO, and allocation-free.
            class AcceptSlotRing
            {
            public:
                AcceptSlotRing() = default;
                ~AcceptSlotRing() noexcept = default;

                AcceptSlotRing(const AcceptSlotRing&) = delete;
                AcceptSlotRing& operator=(const AcceptSlotRing&) = delete;
                AcceptSlotRing(AcceptSlotRing&&) = delete;
                AcceptSlotRing& operator=(AcceptSlotRing&&) = delete;

                void initialize(size_t capacity)
                {
                    m_storage.clear();
                    m_storage.resize(capacity);
                    m_head = 0;
                    m_count = 0;
                }

                [[nodiscard]] bool empty() const noexcept
                {
                    return m_count == 0;
                }

                [[nodiscard]] size_t size() const noexcept
                {
                    return m_count;
                }

                [[nodiscard]] size_t capacity() const noexcept
                {
                    return m_storage.size();
                }

                void push(AcceptSlotRef slot) noexcept
                {
                    CTS_FAIL_FAST_IF_MSG(
                        m_count >= m_storage.size(),
                        "AcceptSlotRing::push exceeded pre-allocated capacity");
                    m_storage[(m_head + m_count) % m_storage.size()] = std::move(slot);
                    ++m_count;
                }

                [[nodiscard]] AcceptSlotRef pop() noexcept
                {
                    CTS_FAIL_FAST_IF_MSG(
                        m_count == 0 || m_storage.empty(),
                        "AcceptSlotRing::pop called on empty ring");
                    AcceptSlotRef slot = std::move(m_storage[m_head]);
                    m_storage[m_head] = {};
                    m_head = (m_head + 1) % m_storage.size();
                    --m_count;
                    return slot;
                }

                void reset() noexcept
                {
                    CTS_FAIL_FAST_IF_MSG(
                        m_count != 0,
                        "AcceptSlotRing::reset called while non-empty");
                    m_storage.clear();
                    m_head = 0;
                    m_count = 0;
                }

            private:
                std::vector<AcceptSlotRef> m_storage;
                size_t m_head{0};
                size_t m_count{0};
            };
        }

        //
        // Impl object to carry around the real member data of ctsAcceptEx
        // - explicitly initialized and shut down through InitializeAcceptEx / ShutdownAcceptEx
        //
        struct ctsAcceptExImpl : std::enable_shared_from_this<ctsAcceptExImpl>
        {
            // must guard access to internal containers
            SRWLOCK m_lock = SRWLOCK_INIT;
            _Guarded_by_(m_lock) std::vector<std::shared_ptr<ctsListenSocketInfo>> m_listeners;
            _Guarded_by_(m_lock) std::queue<std::weak_ptr<ctsSocket>> m_pendedAcceptRequests;
            _Guarded_by_(m_lock) std::queue<ctsAcceptedConnection> m_acceptedConnections;
            _Guarded_by_(m_lock) AcceptSlotRing m_pausedAcceptSlots;
            _Guarded_by_(m_lock) AcceptSlotRing m_deferredAcceptSlots;
            _Guarded_by_(m_lock) wil::unique_threadpool_work m_refillWork;
            _Guarded_by_(m_lock) bool m_shuttingDown = false;

            ctsAcceptExImpl() :
                m_refillWork(CreateThreadpoolWork(
                    &RefillWorkCallback,
                    this,
                    g_configSettings ? g_configSettings->pTpEnvironment : nullptr))
            {
                THROW_LAST_ERROR_IF_NULL(m_refillWork.get());
            }

            // Returns true if this slot should proceed to post AcceptEx; returns false if
            // shutting down or if the slot was paused in m_pausedAcceptSlots under m_lock.
            [[nodiscard]] bool TryPauseOrCheckShutdown(
                const std::shared_ptr<ctsAcceptSocketInfo>& acceptInfo) noexcept
            {
                const auto listener = acceptInfo->GetListener();
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                if (m_shuttingDown || !listener)
                {
                    return false;
                }
                if (m_acceptedConnections.size() >= c_maxQueuedAcceptedConnections)
                {
                    m_pausedAcceptSlots.push(AcceptSlotRef{.m_listener = listener, .m_socketInfo = acceptInfo});
                    return false;
                }
                return true;
            }

            // Defers an accept slot to m_refillWork after hitting c_maxConsecutiveInlineAccepts
            // so the current threadpool worker yields fairly to other work on pTpEnvironment.
            void DeferAcceptSlot(const std::shared_ptr<ctsAcceptSocketInfo>& acceptInfo) noexcept
            {
                const auto listener = acceptInfo->GetListener();
                if (!listener)
                {
                    return;
                }

                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                if (m_shuttingDown || !m_refillWork)
                {
                    return;
                }
                if (m_acceptedConnections.size() >= c_maxQueuedAcceptedConnections)
                {
                    m_pausedAcceptSlots.push(AcceptSlotRef{.m_listener = listener, .m_socketInfo = acceptInfo});
                    return;
                }

                m_deferredAcceptSlots.push(AcceptSlotRef{.m_listener = listener, .m_socketInfo = acceptInfo});
                // Serialize SubmitThreadpoolWork under m_lock 1:1 per pushed slot so Shutdown()
                // cannot race m_refillWork teardown.
                SubmitThreadpoolWork(m_refillWork.get());
            }

            // Resumes paused accept slots bounded to remaining queue headroom so consuming one
            // queued connection never causes a thundering-herd wakeup of all paused slots.
            // Caller must hold m_lock exclusively.
            _Requires_exclusive_lock_held_(m_lock)
            void ResumePausedAcceptSlotsLocked() noexcept
            {
                if (m_shuttingDown || !m_refillWork || m_pausedAcceptSlots.empty())
                {
                    return;
                }

                const size_t queuedAndPending = m_acceptedConnections.size() + m_deferredAcceptSlots.size();
                if (queuedAndPending >= c_maxQueuedAcceptedConnections)
                {
                    return;
                }

                const size_t headroom = c_maxQueuedAcceptedConnections - queuedAndPending;
                // Resume at most 1 slot per consumed connection while connections remain queued;
                // when the queue is empty, resume up to remaining headroom so refill is fast.
                const size_t maxToResume = m_acceptedConnections.empty() ? headroom : size_t{1};
                const size_t toResume = (maxToResume < m_pausedAcceptSlots.size())
                    ? maxToResume
                    : m_pausedAcceptSlots.size();

                for (size_t i = 0; i < toResume; ++i)
                {
                    m_deferredAcceptSlots.push(m_pausedAcceptSlots.pop());
                    // Serialize SubmitThreadpoolWork under m_lock 1:1 per pushed slot so Shutdown()
                    // cannot race m_refillWork teardown.
                    SubmitThreadpoolWork(m_refillWork.get());
                }
            }

            static VOID CALLBACK RefillWorkCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept try
            {
                auto* const rawImpl = static_cast<ctsAcceptExImpl*>(context);
                if (!rawImpl)
                {
                    return;
                }

                std::shared_ptr<ctsAcceptExImpl> impl;
                AcceptSlotRef slot;
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&rawImpl->m_lock);
                    if (rawImpl->m_shuttingDown || rawImpl->m_deferredAcceptSlots.empty())
                    {
                        return;
                    }
                    impl = rawImpl->shared_from_this();
                    slot = rawImpl->m_deferredAcceptSlots.pop();

                    // If the accepted queue is still empty and paused slots remain beyond the
                    // c_maxQueuedAcceptedConnections defer cap, promote one paused slot so
                    // multi-listener slots can never be stranded.
                    if (rawImpl->m_acceptedConnections.empty() &&
                        rawImpl->m_refillWork &&
                        !rawImpl->m_pausedAcceptSlots.empty())
                    {
                        rawImpl->m_deferredAcceptSlots.push(rawImpl->m_pausedAcceptSlots.pop());
                        SubmitThreadpoolWork(rawImpl->m_refillWork.get());
                    }
                }

                // Process at most ONE accept slot per callback invocation and return so bounded
                // pools (including 1-thread pools) yield fairly between slots and socket work.
                if (slot.m_socketInfo)
                {
                    PostAcceptExLoop(impl, slot.m_socketInfo);
                }
            }
            catch (...)
            {
                ctsConfig::PrintThrownException();
            }

            // Preconditions: called once on a newly constructed ctsAcceptExImpl off pTpEnvironment.
            // Postconditions:
            // - Phase 1 binds/listens on all configured endpoints and pre-allocates fixed-capacity FIFO
            //   rings (m_pausedAcceptSlots, m_deferredAcceptSlots) before posting any AcceptEx I/O.
            // - Phase 2 publishes m_listeners under m_lock and posts c_pendedAcceptRequests AcceptEx
            //   slots per listener. On error, caller must invoke Shutdown() to drain any posted slots.
            [[nodiscard]] DWORD Start()
            {
                // Phase 1: Bind and listen on all endpoints BEFORE posting any AcceptEx requests.
                // Zero AcceptEx IOCP requests are outstanding if Phase 1 fails, so rollback never
                // needs to drain IOCP callbacks on pTpEnvironment.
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

                if (tempListeners.size() > (std::numeric_limits<size_t>::max)() / c_pendedAcceptRequests)
                {
                    CTS_FAIL_FAST_MSG(
                        "ctsAcceptExImpl::Start: listener count (%zu) * c_pendedAcceptRequests (%u) overflows size_t",
                        tempListeners.size(),
                        c_pendedAcceptRequests);
                }

                // Pre-allocate fixed-capacity FIFO ring storage in Phase 1 (before publishing
                // m_listeners or posting any AcceptEx calls) so runtime pause/defer/resume
                // push/pop operations are O(1), strictly FIFO, allocation-free, and cannot drop
                // slots under OOM.
                // Phase 2: Publish bound listeners into m_listeners first so if posting AcceptEx
                // fails mid-way, InitializeAcceptEx() can synchronously tear down all listeners.
                {
                    const size_t totalSlots = tempListeners.size() * static_cast<size_t>(c_pendedAcceptRequests);
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    m_pausedAcceptSlots.initialize(totalSlots);
                    m_deferredAcceptSlots.initialize(totalSlots);
                    m_listeners = tempListeners;
                }

                const auto self = shared_from_this();
                for (const auto& listenSocketInfo : tempListeners)
                {
                    try
                    {
                        listenSocketInfo->m_acceptSocketInfo.reserve(c_pendedAcceptRequests);
                        for (auto acceptCounter = 0ul; acceptCounter < c_pendedAcceptRequests; ++acceptCounter)
                        {
                            auto acceptSocketInfo = std::make_shared<ctsAcceptSocketInfo>(listenSocketInfo);
                            listenSocketInfo->m_acceptSocketInfo.push_back(acceptSocketInfo);
                            PostAcceptExLoop(self, acceptSocketInfo);
                        }
                    }
                    catch (...)
                    {
                        lastError = ctsConfig::PrintThrownException();
                        return (NO_ERROR != lastError) ? lastError : WSAEINVAL;
                    }
                }

                return NO_ERROR;
            }

            // Preconditions: must NOT run on the bounded pTpEnvironment whose IOCP/refill callbacks it drains.
            // Postconditions: idempotent, allocation-free 5-step teardown strictly outside m_lock:
            // (1) drain m_refillWork, (2) shut down each listener/IOCP, (3) clear paused/deferred rings,
            // (4) close queued unconsumed accepted sockets, (5) fail pended accept callers with WSAECONNABORTED.
            void Shutdown() noexcept
            {
                wil::unique_threadpool_work localRefillWork;
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    if (m_shuttingDown)
                    {
                        return;
                    }
                    m_shuttingDown = true;
                    localRefillWork = std::move(m_refillWork);
                }

                // 1. Drain any in-flight refill callbacks before closing listener IOCPs.
                localRefillWork.reset();

                // 2. Drain and close all listening sockets and their IOCPs strictly outside m_lock.
                // Pop elements one at a time under m_lock instead of constructing local STL
                // containers so Shutdown() performs zero heap allocations (even in MSVC Debug).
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

                // 3. Release paused/deferred slot references now that listener IOCPs are drained.
                for (;;)
                {
                    AcceptSlotRef slot;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                        if (m_pausedAcceptSlots.empty())
                        {
                            m_pausedAcceptSlots.reset();
                            break;
                        }
                        slot = m_pausedAcceptSlots.pop();
                    }
                }
                for (;;)
                {
                    AcceptSlotRef slot;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                        if (m_deferredAcceptSlots.empty())
                        {
                            m_deferredAcceptSlots.reset();
                            break;
                        }
                        slot = m_deferredAcceptSlots.pop();
                    }
                }

                // 4. Close any unconsumed queued accepted sockets outside m_lock.
                for (;;)
                {
                    ctsAcceptedConnection connection;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                        if (m_acceptedConnections.empty())
                        {
                            break;
                        }
                        connection = std::move(m_acceptedConnections.front());
                        m_acceptedConnections.pop();
                    }
                }

                // 5. Fail all waiting accept callers outside m_lock.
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

            ~ctsAcceptExImpl() noexcept
            {
                Shutdown();
            }

            // non-copyable
            ctsAcceptExImpl(const ctsAcceptExImpl&) = delete;
            ctsAcceptExImpl& operator=(const ctsAcceptExImpl&) = delete;
            ctsAcceptExImpl(ctsAcceptExImpl&&) = delete;
            ctsAcceptExImpl& operator=(ctsAcceptExImpl&&) = delete;
        };

        AcceptExOutcome ctsAcceptSocketInfo::InitiateAcceptEx(const std::shared_ptr<ctsAcceptExImpl>& impl)
        {
            const auto listeningSocketObject = m_listeningSocketInfo.lock();
            if (!listeningSocketObject)
            {
                return { AcceptExResult::Failed, NO_ERROR };
            }

            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);

            if (m_acceptSocket.get() != INVALID_SOCKET)
            {
                return { AcceptExResult::Pending, NO_ERROR };
            }

            wil::unique_socket newAcceptedSocket(
                ctsConfig::CreateSocket(
                    listeningSocketObject->m_sockaddr.family(),
                    SOCK_STREAM,
                    IPPROTO_TCP,
                    g_configSettings->SocketFlags));

            // since not inheriting from the listening socket, must explicitly set options on the accept socket
            // - passing the listening address since that will be the local address of this accepted socket
            const auto preBindError = ctsConfig::SetPreBindOptions(newAcceptedSocket.get(), listeningSocketObject->m_sockaddr);
            if (preBindError != 0)
            {
                THROW_WIN32_MSG(preBindError, "SetPreBindOptions (ctsAcceptEx)");
            }

            const auto ioLock = wil::AcquireSRWLockShared(&listeningSocketObject->m_ioLock);
            if (listeningSocketObject->m_shuttingDown ||
                !listeningSocketObject->m_listenSocket ||
                !listeningSocketObject->m_iocp)
            {
                return { AcceptExResult::Failed, NO_ERROR };
            }

            m_pOverlapped = listeningSocketObject->m_iocp->new_request(
                [weakImpl = std::weak_ptr<ctsAcceptExImpl>(impl), weakAccept = weak_from_this()](OVERLAPPED* pCallbackOverlapped) noexcept
                {
                    ctsAcceptExIoCompletionCallback(pCallbackOverlapped, weakImpl, weakAccept);
                });

            ::ZeroMemory(m_outputBuffer, c_singleOutputBufferSize * 2);
            DWORD bytesReceived{};
            if (!g_configSettings->winsockFunctions->AcceptEx(
                listeningSocketObject->m_listenSocket.get(),
                newAcceptedSocket.get(),
                m_outputBuffer,
                0, c_singleOutputBufferSize, c_singleOutputBufferSize,
                &bytesReceived,
                m_pOverlapped))
            {
                const auto wsaError = static_cast<DWORD>(WSAGetLastError());
                if (ERROR_IO_PENDING != wsaError)
                {
                    // abort the tracked TP request for this failed AcceptEx
                    listeningSocketObject->m_iocp->cancel_request(m_pOverlapped);
                    m_pOverlapped = nullptr;
                    if (IsTransientAcceptExError(wsaError))
                    {
                        // Peer reset/aborted before accept completed: report the error and preserve the
                        // accept slot so PostAcceptExLoop can repost (subject to c_maxConsecutiveInlineAccepts).
                        return { AcceptExResult::TransientError, wsaError };
                    }
                    return { AcceptExResult::Failed, wsaError };
                }
            }
            else if (g_configSettings->Options & ctsConfig::OptionType::HandleInlineIocp)
            {
                // AcceptEx completed inline - cancel the TP request and store the socket BEFORE returning
                // so the caller handles the completion iteratively after releasing m_ioLock and m_lock.
                listeningSocketObject->m_iocp->cancel_request(m_pOverlapped);
                m_pOverlapped = nullptr;
                m_acceptSocket = std::move(newAcceptedSocket);
                return { AcceptExResult::InlineCompleted, NO_ERROR };
            }

            // no failures - store the socket
            m_acceptSocket = std::move(newAcceptedSocket);
            return { AcceptExResult::Pending, NO_ERROR };
        }

        std::optional<ctsAcceptedConnection> ctsAcceptSocketInfo::GetAcceptedSocket() noexcept
        {
            const auto listeningSocketObject = m_listeningSocketInfo.lock();
            if (!listeningSocketObject)
            {
                const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                m_acceptSocket.reset();
                m_pOverlapped = nullptr;
                return std::nullopt;
            }

            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
            const auto ioLock = wil::AcquireSRWLockShared(&listeningSocketObject->m_ioLock);

            if (listeningSocketObject->m_shuttingDown || !listeningSocketObject->m_listenSocket)
            {
                m_acceptSocket.reset();
                m_pOverlapped = nullptr;
                return std::nullopt;
            }

            ctsAcceptedConnection returnDetails;
            const auto listeningSocket = listeningSocketObject->m_listenSocket.get();

            // if the OVERLAPPED* is null, it means it completed inline (no OVERLAPPED async completion)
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
                    // return empty/failed details object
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
            returnDetails.m_requireAck = listeningSocketObject->m_requireAck;
            returnDetails.m_localAddr.reset(localAddr);
            returnDetails.m_remoteAddr.reset(remoteAddr);

            return returnDetails;
        }

        // Preconditions:
        // - Must ONLY be called when neither acceptInfo->m_lock nor listeningSocketObject->m_ioLock
        //   is held (acquires impl->m_lock and may call CompleteAcceptedSocket -> CompleteState outside locks).
        // Postconditions:
        // - Returns false if impl->m_shuttingDown is set or an exception occurs while queuing.
        // - Otherwise either completes the first live pended ctsSocket waiter outside impl->m_lock or
        //   enqueues acceptedSocket into impl->m_acceptedConnections under impl->m_lock, and returns true.
        [[nodiscard]] static bool DeliverAcceptedConnection(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            ctsAcceptedConnection&& acceptedSocket) noexcept try
        {
            std::shared_ptr<ctsSocket> sharedSocket;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&impl->m_lock);
                if (impl->m_shuttingDown)
                {
                    return false;
                }

                // Loop past any expired weak_ptr<ctsSocket> waiters so a live accepted connection
                // is never dropped due to a canceled/destroyed waiter; fall back to queuing if
                // no live waiters remain.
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
                    // no live waiting requests - queue this connection for when a request arrives
                    impl->m_acceptedConnections.push(std::move(acceptedSocket));
                }
            }

            if (sharedSocket)
            {
                CompleteAcceptedSocket(sharedSocket, std::move(acceptedSocket));
            }

            return true;
        }
        catch (...)
        {
            ctsConfig::PrintThrownException();
            return false;
        }

        static bool HandleCompletedAcceptEx(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            const std::shared_ptr<ctsAcceptSocketInfo>& acceptInfo) noexcept
        {
            auto acceptedSocket = acceptInfo->GetAcceptedSocket();
            if (!acceptedSocket.has_value())
            {
                return false;
            }

            return DeliverAcceptedConnection(impl, std::move(*acceptedSocket));
        }

        // Preconditions:
        // - Must ONLY be called when neither acceptInfo->m_lock, listeningSocketObject->m_ioLock,
        //   nor impl->m_lock is held.
        // Postconditions:
        // - Iteratively posts AcceptEx up to c_maxConsecutiveInlineAccepts times, delivering any
        //   synchronous AcceptEx errors (outcome.m_error != NO_ERROR) via DeliverAcceptedConnection
        //   strictly outside acceptInfo->m_lock and listeningSocketObject->m_ioLock.
        // - Returns immediately on shutdown, pause, Pending, or Failed (retiring the slot on Failed);
        //   continues on InlineCompleted and TransientError, deferring to m_refillWork if the
        //   consecutive limit is reached.
        // Exception safety:
        // - May propagate exceptions thrown by InitiateAcceptEx (e.g., CreateSocket, SetPreBindOptions,
        //   or ctThreadIocp::new_request allocation failures); all other calls in this loop are noexcept.
        //   Callers on threadpool boundaries must catch.
        static void PostAcceptExLoop(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            const std::shared_ptr<ctsAcceptSocketInfo>& acceptInfo)
        {
            for (uint32_t consecutive = 0; consecutive < c_maxConsecutiveInlineAccepts; ++consecutive)
            {
                if (!impl->TryPauseOrCheckShutdown(acceptInfo))
                {
                    return;
                }

                // InitiateAcceptEx releases acceptInfo->m_lock and listeningSocketObject->m_ioLock
                // before returning, so DeliverAcceptedConnection below is lock-safe.
                const auto outcome = acceptInfo->InitiateAcceptEx(impl);
                if (outcome.m_error != NO_ERROR)
                {
                    ctsAcceptedConnection failedConnection;
                    failedConnection.m_lastError = outcome.m_error;
                    if (!DeliverAcceptedConnection(impl, std::move(failedConnection)))
                    {
                        return;
                    }
                }

                if (outcome.m_result == AcceptExResult::Pending || outcome.m_result == AcceptExResult::Failed)
                {
                    return;
                }

                if (outcome.m_result == AcceptExResult::InlineCompleted)
                {
                    if (!HandleCompletedAcceptEx(impl, acceptInfo))
                    {
                        return;
                    }
                }
                // TransientError: continue up to c_maxConsecutiveInlineAccepts to preserve slot.
            }

            // Reached consecutive inline/transient limit: defer this slot to m_refillWork so
            // this threadpool worker yields fairly to other work items on pTpEnvironment.
            impl->DeferAcceptSlot(acceptInfo);
        }

        static void ctsAcceptExIoCompletionCallback(
            OVERLAPPED*,
            const std::weak_ptr<ctsAcceptExImpl>& weakImpl,
            const std::weak_ptr<ctsAcceptSocketInfo>& weakAccept) noexcept try
        {
            const auto impl = weakImpl.lock();
            const auto acceptInfo = weakAccept.lock();
            if (!impl || !acceptInfo)
            {
                return;
            }

            if (HandleCompletedAcceptEx(impl, acceptInfo))
            {
                // always attempt another AcceptEx while still active
                PostAcceptExLoop(impl, acceptInfo);
            }
        }
        catch (...)
        {
            ctsConfig::PrintThrownException();
        }
    } // namespace details

    // Preconditions:
    // - Callers MUST invoke InitializeAcceptEx() off g_configSettings->pTpEnvironment
    //   (e.g., from wmain via InitializeFunctors()), because Phase-2 initialization rollback
    //   synchronously drains ctThreadIocp on failure.
    // State transitions:
    // - Waits on g_acceptExCv while Initializing or ShuttingDown (enforcing full rundown before re-init).
    // - Idempotent no-op (returns NO_ERROR) if already Running.
    // - Inactive -> Initializing -> Running on success; on failure drains newImpl->Shutdown() outside
    //   g_acceptExLock, transitions Initializing -> Inactive, wakes g_acceptExCv, and returns Win32 error.
    [[nodiscard]] DWORD InitializeAcceptEx() noexcept
    {
        {
            const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
            while (details::g_acceptExState == details::LifecycleState::Initializing ||
                details::g_acceptExState == details::LifecycleState::ShuttingDown)
            {
                SleepConditionVariableSRW(&details::g_acceptExCv, &details::g_acceptExLock, INFINITE, 0);
            }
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
            WakeAllConditionVariable(&details::g_acceptExCv);
            return error;
        }

        const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
        details::g_pimpl = std::move(newImpl);
        details::g_acceptExState = details::LifecycleState::Running;
        WakeAllConditionVariable(&details::g_acceptExCv);
        return NO_ERROR;
    }

    // Preconditions: must NOT run on g_configSettings->pTpEnvironment (synchronously drains listener IOCPs).
    // State transitions:
    // - Waits on g_acceptExCv while Initializing or ShuttingDown; returns immediately if Inactive.
    // - Running -> ShuttingDown -> Inactive: moves g_pimpl out under g_acceptExLock, drains
    //   localImpl->Shutdown() strictly outside g_acceptExLock, then restores Inactive and wakes g_acceptExCv.
    void ShutdownAcceptEx() noexcept
    {
        std::shared_ptr<details::ctsAcceptExImpl> localImpl;
        {
            const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
            while (details::g_acceptExState == details::LifecycleState::Initializing ||
                details::g_acceptExState == details::LifecycleState::ShuttingDown)
            {
                SleepConditionVariableSRW(&details::g_acceptExCv, &details::g_acceptExLock, INFINITE, 0);
            }
            if (details::g_acceptExState == details::LifecycleState::Inactive)
            {
                return;
            }
            localImpl = std::move(details::g_pimpl);
            details::g_acceptExState = details::LifecycleState::ShuttingDown;
            WakeAllConditionVariable(&details::g_acceptExCv);
        }

        if (localImpl)
        {
            localImpl->Shutdown();
            localImpl.reset();
        }

        {
            const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
            details::g_acceptExState = details::LifecycleState::Inactive;
            WakeAllConditionVariable(&details::g_acceptExCv);
        }
    }

    // Locking / Threading:
    // - Acquires shared g_acceptExLock to snapshot g_pimpl only when LifecycleState::Running;
    //   otherwise fails sharedSocket with WSAECONNABORTED strictly outside all locks.
    // - Under impl->m_lock, either dequeues a ready accepted connection or records weakSocket in
    //   m_pendedAcceptRequests and resumes paused accept slots; CompleteState runs outside impl->m_lock.
    // ReSharper disable once CppUseInternalLinkage
    void ctsAcceptEx(const std::weak_ptr<ctsSocket>& weakSocket) noexcept
    {
        auto sharedSocket(weakSocket.lock());
        if (!sharedSocket)
        {
            return;
        }

        std::shared_ptr<details::ctsAcceptExImpl> impl;
        DWORD error = 0;
        {
            const auto lock = wil::AcquireSRWLockShared(&details::g_acceptExLock);
            if (details::g_acceptExState == details::LifecycleState::Running && details::g_pimpl)
            {
                impl = details::g_pimpl;
            }
            else
            {
                error = WSAECONNABORTED;
            }
        }

        if (!impl)
        {
            sharedSocket->CompleteState(error);
            return;
        }

        details::ctsAcceptedConnection acceptedConnection;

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

                // Never leave paused accept slots stranded when the accepted queue is empty.
                impl->ResumePausedAcceptSlotsLocked();
            }
            else
            {
                // pull the next connection off the queue
                acceptedConnection = std::move(impl->m_acceptedConnections.front());
                impl->m_acceptedConnections.pop();
                error = acceptedConnection.m_lastError;

                // Resume paused accept slots bounded to remaining headroom.
                impl->ResumePausedAcceptSlotsLocked();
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
