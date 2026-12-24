/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <cstdint>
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

        enum class AcceptExResult : uint8_t
        {
            Pending,
            InlineCompleted,
            Failed
        };

        enum class LifecycleState : uint8_t
        {
            Uninitialized,
            Initializing,
            Running,
            ShuttingDown,
            Stopped
        };

        // necessary forward declarations of internal classes
        struct ctsAcceptExImpl;
        class ctsAcceptSocketInfo;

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
                DWORD m_lastError = 0;
                bool m_requireAck = true;
            };

            void CompleteAcceptedSocket(
                const std::shared_ptr<ctsSocket>& sharedSocket,
                ctsAcceptedConnection acceptedConnection) noexcept
            {
                ctsConfig::PrintErrorIfFailed("AcceptEx", acceptedConnection.m_lastError);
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

            // attempts to post a new AcceptEx - internally tracks if succeeds or fails
            AcceptExResult InitiateAcceptEx(const std::shared_ptr<ctsAcceptExImpl>& impl);

            // returns a ctsAcceptedConnection struct describing the result of an AcceptEx call
            // - must be called only after the previous AcceptEx call has completed its OVERLAPPED call
            // - returns std::nullopt if the listening socket is shutting down or already torn down
            std::optional<ctsAcceptedConnection> GetAcceptedSocket() noexcept;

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

        //
        // Impl object to carry around the real member data of ctsAcceptEx
        // - explicitly initialized and shut down through InitializeAcceptEx / ShutdownAcceptEx
        //
        struct ctsAcceptExImpl : std::enable_shared_from_this<ctsAcceptExImpl>
        {
            // must guard access to internal containers
            SRWLOCK m_lock = SRWLOCK_INIT;
            std::vector<std::shared_ptr<ctsListenSocketInfo>> m_listeners;
            std::queue<std::weak_ptr<ctsSocket>> m_pendedAcceptRequests;
            std::queue<ctsAcceptedConnection> m_acceptedConnections;
            bool m_shuttingDown = false;

            ctsAcceptExImpl() = default;

            [[nodiscard]] DWORD Start()
            {
                // swap in the listen vector only if fully created
                // - if anything fails, unwind and drain every listener before returning
                std::vector<std::shared_ptr<ctsListenSocketInfo>> tempListeners;
                auto rollbackAllListeners = wil::scope_exit([&tempListeners]() noexcept {
                    for (const auto& listener : tempListeners)
                    {
                        listener->Shutdown();
                    }
                    tempListeners.clear();
                    });

                const auto self = shared_from_this();
                DWORD lastError = NO_ERROR;
                tempListeners.reserve(g_configSettings->ListenAddresses.size());

                // listen to each address
                for (const auto& endpoint : g_configSettings->ListenAddresses)
                {
                    std::shared_ptr<ctsListenSocketInfo> listenSocketInfo;
                    auto rollbackEndpoint = wil::scope_exit([&listenSocketInfo]() noexcept {
                        if (listenSocketInfo)
                        {
                            listenSocketInfo->Shutdown();
                            listenSocketInfo.reset();
                        }
                        });

                    try
                    {
                        // Make the structures for the listener and its accept sockets
                        listenSocketInfo = std::make_shared<ctsListenSocketInfo>(endpoint);
                        PRINT_DEBUG_INFO(L"\t\tListening to %ws\n", endpoint.Address.format_complete_address().c_str());
                        //
                        // Add PendedAcceptRequests pended AcceptEx objects per listener
                        //
                        for (auto acceptCounter = 0ul; acceptCounter < c_pendedAcceptRequests; ++acceptCounter)
                        {
                            auto acceptSocketInfo = std::make_shared<ctsAcceptSocketInfo>(listenSocketInfo);
                            listenSocketInfo->m_acceptSocketInfo.push_back(acceptSocketInfo);
                            // post AcceptEx on this socket once we have successfully added it to the listener's vector
                            PostAcceptExLoop(self, acceptSocketInfo);
                        }

                        // all successful - save this listen socket
                        tempListeners.push_back(std::move(listenSocketInfo));
                        rollbackEndpoint.release();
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

                // everything succeeded - safely save the listen queue
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    m_listeners.swap(tempListeners);
                }
                rollbackAllListeners.release();
                return NO_ERROR;
            }

            void Shutdown() noexcept
            {
                std::vector<std::shared_ptr<ctsListenSocketInfo>> localListeners;
                std::queue<std::weak_ptr<ctsSocket>> localPendedRequests;
                std::queue<ctsAcceptedConnection> localAcceptedConnections;
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
                    m_shuttingDown = true;
                    localListeners.swap(m_listeners);
                    localPendedRequests.swap(m_pendedAcceptRequests);
                    localAcceptedConnections.swap(m_acceptedConnections);
                }

                // Drain and close all listening sockets and their IOCPs strictly outside m_lock
                for (const auto& listener : localListeners)
                {
                    listener->Shutdown();
                }
                localListeners.clear();

                // Close any queued accepted sockets
                while (!localAcceptedConnections.empty())
                {
                    localAcceptedConnections.pop();
                }

                // Fail all waiting accept callers outside m_lock
                while (!localPendedRequests.empty())
                {
                    auto weakSocket = std::move(localPendedRequests.front());
                    localPendedRequests.pop();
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

        AcceptExResult ctsAcceptSocketInfo::InitiateAcceptEx(const std::shared_ptr<ctsAcceptExImpl>& impl)
        {
            const auto listeningSocketObject = m_listeningSocketInfo.lock();
            if (!listeningSocketObject)
            {
                return AcceptExResult::Failed;
            }

            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);

            if (m_acceptSocket.get() != INVALID_SOCKET)
            {
                return AcceptExResult::Pending;
            }

            wil::unique_socket newAcceptedSocket(
                ctsConfig::CreateSocket(
                    listeningSocketObject->m_sockaddr.family(),
                    SOCK_STREAM,
                    IPPROTO_TCP,
                    g_configSettings->SocketFlags));

            // since not inheriting from the listening socket, must explicitly set options on the accept socket
            // - passing the listening address since that will be the local address of this accepted socket
            auto error = ctsConfig::SetPreBindOptions(newAcceptedSocket.get(), listeningSocketObject->m_sockaddr);
            if (error != 0)
            {
                THROW_WIN32_MSG(error, "SetPreBindOptions (ctsAcceptEx)");
            }

            const auto ioLock = wil::AcquireSRWLockShared(&listeningSocketObject->m_ioLock);
            if (listeningSocketObject->m_shuttingDown ||
                !listeningSocketObject->m_listenSocket ||
                !listeningSocketObject->m_iocp)
            {
                return AcceptExResult::Failed;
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
                error = WSAGetLastError();
                if (ERROR_IO_PENDING != error)
                {
                    // a real failure - must abort the IO
                    listeningSocketObject->m_iocp->cancel_request(m_pOverlapped);
                    m_pOverlapped = nullptr;
                    ctsConfig::PrintErrorIfFailed("AcceptEx", error);
                    return AcceptExResult::Failed;
                }
            }
            else if (g_configSettings->Options & ctsConfig::OptionType::HandleInlineIocp)
            {
                // AcceptEx completed inline - cancel the TP request and store the socket BEFORE returning
                // so the caller handles the completion iteratively after releasing m_ioLock and m_lock.
                listeningSocketObject->m_iocp->cancel_request(m_pOverlapped);
                m_pOverlapped = nullptr;
                m_acceptSocket = std::move(newAcceptedSocket);
                return AcceptExResult::InlineCompleted;
            }

            // no failures - store the socket
            m_acceptSocket = std::move(newAcceptedSocket);
            return AcceptExResult::Pending;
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
                    ctsConfig::PrintErrorIfFailed("AcceptEx", returnDetails.m_lastError);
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
                ctsConfig::PrintErrorIfFailed("setsockopt(SO_UPDATE_ACCEPT_CONTEXT)", returnDetails.m_lastError);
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

        static SRWLOCK g_acceptExLock = SRWLOCK_INIT;
        static CONDITION_VARIABLE g_acceptExCv = CONDITION_VARIABLE_INIT;
        static LifecycleState g_acceptExState = LifecycleState::Uninitialized;
        static std::shared_ptr<ctsAcceptExImpl> g_pimpl;

        static bool HandleCompletedAcceptEx(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            const std::shared_ptr<ctsAcceptSocketInfo>& acceptInfo) noexcept try
        {
            auto acceptedSocket = acceptInfo->GetAcceptedSocket();
            if (!acceptedSocket.has_value())
            {
                return false;
            }

            std::weak_ptr<ctsSocket> weakSocket;
            bool hasWaitingRequest = false;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&impl->m_lock);
                if (impl->m_shuttingDown)
                {
                    return false;
                }

                if (!impl->m_pendedAcceptRequests.empty())
                {
                    // we have unfulfilled requests for more connections
                    weakSocket = std::move(impl->m_pendedAcceptRequests.front());
                    impl->m_pendedAcceptRequests.pop();
                    hasWaitingRequest = true;
                }
                else
                {
                    // no requests for another connection yet - queue this one for when a request comes in
                    impl->m_acceptedConnections.push(std::move(*acceptedSocket));
                }
            }

            if (hasWaitingRequest)
            {
                if (const auto sharedSocket = weakSocket.lock())
                {
                    CompleteAcceptedSocket(sharedSocket, std::move(*acceptedSocket));
                }
                else
                {
                    // socket was closed from beneath us
                    ctsConfig::PrintErrorIfFailed("AcceptEx", WSAECONNABORTED);
                }
            }

            return true;
        }
        catch (...)
        {
            ctsConfig::PrintThrownException();
            return false;
        }

        static void PostAcceptExLoop(
            const std::shared_ptr<ctsAcceptExImpl>& impl,
            const std::shared_ptr<ctsAcceptSocketInfo>& acceptInfo)
        {
            while (acceptInfo->InitiateAcceptEx(impl) == AcceptExResult::InlineCompleted)
            {
                if (!HandleCompletedAcceptEx(impl, acceptInfo))
                {
                    break;
                }
            }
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

    [[nodiscard]] DWORD InitializeAcceptEx() noexcept
    {
        details::LifecycleState previousState = details::LifecycleState::Uninitialized;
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
            previousState = details::g_acceptExState;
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
            details::g_acceptExState = previousState;
            WakeAllConditionVariable(&details::g_acceptExCv);
            return error;
        }

        const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
        details::g_pimpl = std::move(newImpl);
        details::g_acceptExState = details::LifecycleState::Running;
        WakeAllConditionVariable(&details::g_acceptExCv);
        return NO_ERROR;
    }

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
            if (details::g_acceptExState != details::LifecycleState::Running)
            {
                return;
            }
            details::g_acceptExState = details::LifecycleState::ShuttingDown;
            localImpl = std::move(details::g_pimpl);
        }

        if (localImpl)
        {
            localImpl->Shutdown();
            localImpl.reset();
        }

        const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
        details::g_acceptExState = details::LifecycleState::Stopped;
        WakeAllConditionVariable(&details::g_acceptExCv);
    }

    //
    //
    // An accepted socket is being requested
    // - if there is one queued, return that
    // - else store the weak_ptr<ctsSocket> to be fulfilled later
    //
    //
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
            const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
            while (details::g_acceptExState == details::LifecycleState::Initializing)
            {
                SleepConditionVariableSRW(&details::g_acceptExCv, &details::g_acceptExLock, INFINITE, 0);
            }

            if (details::g_acceptExState == details::LifecycleState::Running)
            {
                impl = details::g_pimpl;
            }
            else if (details::g_acceptExState == details::LifecycleState::ShuttingDown ||
                details::g_acceptExState == details::LifecycleState::Stopped)
            {
                error = WSAECONNABORTED;
            }
            else
            {
                // Legacy lazy-init only from Uninitialized; never resurrect from ShuttingDown or Stopped.
                details::g_acceptExState = details::LifecycleState::Initializing;
            }
        }

        if (error != 0)
        {
            sharedSocket->CompleteState(error);
            return;
        }

        if (!impl)
        {
            std::shared_ptr<details::ctsAcceptExImpl> newImpl;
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
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
                    details::g_acceptExState = details::LifecycleState::Uninitialized;
                    WakeAllConditionVariable(&details::g_acceptExCv);
                }
                sharedSocket->CompleteState(error);
                return;
            }

            const auto lock = wil::AcquireSRWLockExclusive(&details::g_acceptExLock);
            details::g_pimpl = newImpl;
            details::g_acceptExState = details::LifecycleState::Running;
            WakeAllConditionVariable(&details::g_acceptExCv);
            impl = std::move(newImpl);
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
            }
            else
            {
                // pull the next connection off the queue
                acceptedConnection = std::move(impl->m_acceptedConnections.front());
                impl->m_acceptedConnections.pop();
                error = acceptedConnection.m_lastError;
            }
        }

        //
        // complete this socket state if something failed
        //
        ctsConfig::PrintErrorIfFailed("AcceptEx", error);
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
