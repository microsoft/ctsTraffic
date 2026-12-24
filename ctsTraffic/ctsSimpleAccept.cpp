/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <atomic>
#include <exception>
#include <memory>
#include <utility>
#include <vector>
// os headers
#include <Windows.h>
// project headers
#include "ctsSocket.h"
#include "ctsConfig.h"
#include "ctsTCPFunctions.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>
#include <wil/resource.h>

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic
{
//
// Listening/accepting implementation using Winsock accept() paired with
// WSAEventSelect + WaitForMultipleObjects for deterministic shutdown cancellation.
//
namespace details
{
    namespace
    {
        enum class LifecycleState : uint8_t
        {
            Uninitialized,
            Running,
            ShuttingDown,
            Stopped
        };

        struct ThreadpoolEnvironmentGuard
        {
            TP_CALLBACK_ENVIRON m_env{};

            ThreadpoolEnvironmentGuard() noexcept
            {
                InitializeThreadpoolEnvironment(&m_env);
                SetThreadpoolCallbackRunsLong(&m_env);
            }

            ~ThreadpoolEnvironmentGuard() noexcept
            {
                DestroyThreadpoolEnvironment(&m_env);
            }

            ThreadpoolEnvironmentGuard(const ThreadpoolEnvironmentGuard&) = delete;
            ThreadpoolEnvironmentGuard& operator=(const ThreadpoolEnvironmentGuard&) = delete;
            ThreadpoolEnvironmentGuard(ThreadpoolEnvironmentGuard&&) = delete;
            ThreadpoolEnvironmentGuard& operator=(ThreadpoolEnvironmentGuard&&) = delete;
        };

        struct ListenerInfo
        {
            // Serializes non-blocking WSAEnumNetworkEvents + accept() on this listener (leaf lock).
            wil::critical_section m_acceptLock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
            wil::unique_socket m_socket;
            wil::unique_event m_acceptEvent{wil::EventOptions::ManualReset};
            wil::network::socket_address m_localAddr;
            std::atomic<int32_t> m_activeAccepts{0};
            bool m_requireAck = true;

            ListenerInfo() = default;
            ListenerInfo(const ListenerInfo&) = delete;
            ListenerInfo& operator=(const ListenerInfo&) = delete;
            ListenerInfo(ListenerInfo&&) = delete;
            ListenerInfo& operator=(ListenerInfo&&) = delete;
        };

        class ctsSimpleAcceptImpl
        {
        private:
            // Member order matters: m_tpEnvGuard is constructed first and destroyed last,
            // strictly after m_threadPoolWorker has drained and closed.
            ThreadpoolEnvironmentGuard m_tpEnvGuard;
            wil::critical_section m_acceptingCs{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
            wil::unique_event m_shutdownEvent{wil::EventOptions::ManualReset};
            std::vector<std::unique_ptr<ListenerInfo>> m_listeners{};
            _Guarded_by_(m_acceptingCs) std::vector<std::weak_ptr<ctsSocket>> m_acceptingSockets{};
            _Guarded_by_(m_acceptingCs) bool m_shuttingDown = false;
            wil::unique_threadpool_work m_threadPoolWorker;

        public:
            ctsSimpleAcceptImpl()
            {
                m_threadPoolWorker.reset(CreateThreadpoolWork(ThreadPoolWorker, this, &m_tpEnvGuard.m_env));
                if (!m_threadPoolWorker)
                {
                    THROW_WIN32_MSG(GetLastError(), "CreateThreadpoolWork (ctsSimpleAccept)");
                }

                // listen to each address
                for (const auto& endpoint : g_configSettings->ListenAddresses)
                {
                    const auto& addr = endpoint.Address;
                    auto listener = std::make_unique<ListenerInfo>();
                    listener->m_requireAck = endpoint.RequireAck;

                    wil::unique_socket listening{ctsConfig::CreateSocket(addr.family(), SOCK_STREAM, IPPROTO_TCP, g_configSettings->SocketFlags)};

                    const auto error = ctsConfig::SetPreBindOptions(listening.get(), addr);
                    if (error != NO_ERROR)
                    {
                        THROW_WIN32_MSG(error, "SetPreBindOptions (ctsSimpleAccept)");
                    }

                    if (SOCKET_ERROR == bind(listening.get(), addr.sockaddr(), addr.size()))
                    {
                        THROW_WIN32_MSG(WSAGetLastError(), "bind (ctsSimpleAccept)");
                    }

                    if (SOCKET_ERROR == listen(listening.get(), ctsConfig::GetListenBacklog()))
                    {
                        THROW_WIN32_MSG(WSAGetLastError(), "listen (ctsSimpleAccept)");
                    }

                    if (SOCKET_ERROR == WSAEventSelect(listening.get(), listener->m_acceptEvent.get(), FD_ACCEPT))
                    {
                        THROW_WIN32_MSG(WSAGetLastError(), "WSAEventSelect (ctsSimpleAccept)");
                    }

                    wil::network::socket_address boundAddr;
                    auto boundAddrLen = boundAddr.size();
                    if (0 == getsockname(listening.get(), boundAddr.sockaddr(), &boundAddrLen))
                    {
                        listener->m_localAddr = boundAddr;
                    }
                    else
                    {
                        listener->m_localAddr = addr;
                    }

                    listener->m_socket = std::move(listening);
                    m_listeners.push_back(std::move(listener));

                    PRINT_DEBUG_INFO(L"\t\tListening to %ws\n", addr.format_complete_address().c_str());
                }

                if (m_listeners.empty())
                {
                    throw std::exception("ctsSimpleAccept invoked with no listening addresses specified");
                }
            }

            ~ctsSimpleAcceptImpl() noexcept
            {
                const auto pending = Shutdown();
                for (const auto& weakSocket : pending)
                {
                    if (const auto sharedSocket = weakSocket.lock())
                    {
                        sharedSocket->CompleteState(WSAECONNABORTED);
                    }
                }
            }

            // Cancels all waiting/queued workers, drains TP callbacks, then closes listeners.
            // Returns any un-started queued sockets for the caller to complete outside all locks.
            [[nodiscard]] std::vector<std::weak_ptr<ctsSocket>> Shutdown() noexcept
            {
                std::vector<std::weak_ptr<ctsSocket>> pendingSockets;
                {
                    const auto lock = m_acceptingCs.lock();
                    m_shuttingDown = true;
                    std::swap(pendingSockets, m_acceptingSockets);
                }

                m_shutdownEvent.SetEvent();

                if (m_threadPoolWorker)
                {
                    WaitForThreadpoolWorkCallbacks(m_threadPoolWorker.get(), TRUE);
                    m_threadPoolWorker.reset();
                }

                // Close listening sockets and events only after all workers have exited.
                m_listeners.clear();
                return pendingSockets;
            }

            //
            // Needs to not block ctsSocketState - will just schedule work on its own TP
            //
            [[nodiscard]] DWORD AcceptSocket(const std::weak_ptr<ctsSocket>& weakSocket) noexcept
            {
                try
                {
                    const auto lock = m_acceptingCs.lock();
                    if (m_shuttingDown)
                    {
                        return WSAECONNABORTED;
                    }
                    m_acceptingSockets.push_back(weakSocket);
                    SubmitThreadpoolWork(m_threadPoolWorker.get());
                    return NO_ERROR;
                }
                catch (const std::bad_alloc&)
                {
                    return ERROR_OUTOFMEMORY;
                }
                catch (...)
                {
                    return ctsConfig::PrintThrownException();
                }
            }

            // non-copyable
            ctsSimpleAcceptImpl(const ctsSimpleAcceptImpl&) = delete;
            ctsSimpleAcceptImpl& operator=(const ctsSimpleAcceptImpl&) = delete;
            ctsSimpleAcceptImpl(ctsSimpleAcceptImpl&&) = delete;
            ctsSimpleAcceptImpl& operator=(ctsSimpleAcceptImpl&&) = delete;

        private:
            static VOID NTAPI ThreadPoolWorker(PTP_CALLBACK_INSTANCE, PVOID pContext, PTP_WORK) noexcept
            {
                auto* const pimpl = static_cast<ctsSimpleAcceptImpl*>(pContext);

                std::shared_ptr<ctsSocket> acceptSocket;
                ListenerInfo* listener = nullptr;
                {
                    const auto lock = pimpl->m_acceptingCs.lock();
                    if (pimpl->m_acceptingSockets.empty())
                    {
                        return;
                    }

                    const std::weak_ptr<ctsSocket> weakSocket = std::move(pimpl->m_acceptingSockets.back());
                    pimpl->m_acceptingSockets.pop_back();

                    acceptSocket = weakSocket.lock();
                    if (!acceptSocket)
                    {
                        return;
                    }

                    if (pimpl->m_shuttingDown)
                    {
                        // complete outside m_acceptingCs
                        listener = nullptr;
                    }
                    else
                    {
                        listener = pimpl->m_listeners[0].get();
                        auto lowestRefCount = listener->m_activeAccepts.load(std::memory_order_relaxed);
                        for (size_t i = 1; i < pimpl->m_listeners.size(); ++i)
                        {
                            const auto refCount = pimpl->m_listeners[i]->m_activeAccepts.load(std::memory_order_relaxed);
                            if (refCount < lowestRefCount)
                            {
                                lowestRefCount = refCount;
                                listener = pimpl->m_listeners[i].get();
                            }
                        }
                        listener->m_activeAccepts.fetch_add(1, std::memory_order_relaxed);
                    }
                }

                if (nullptr == listener)
                {
                    acceptSocket->CompleteState(WSAECONNABORTED);
                    return;
                }

                const auto releaseActiveAccept = wil::scope_exit([listener]() noexcept {
                    listener->m_activeAccepts.fetch_sub(1, std::memory_order_relaxed);
                });

                wil::network::socket_address remoteAddr;
                SOCKET newSocket = INVALID_SOCKET;
                for (;;)
                {
                    HANDLE waitHandles[2]{pimpl->m_shutdownEvent.get(), listener->m_acceptEvent.get()};
                    const DWORD waitResult = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
                    if (WAIT_OBJECT_0 == waitResult)
                    {
                        acceptSocket->CompleteState(WSAECONNABORTED);
                        return;
                    }
                    if (WAIT_OBJECT_0 + 1 != waitResult)
                    {
                        const auto waitError = GetLastError();
                        ctsConfig::PrintErrorIfFailed("WaitForMultipleObjects", waitError);
                        acceptSocket->CompleteState(waitError);
                        return;
                    }

                    DWORD gle = NO_ERROR;
                    const char* failedFunction = "accept";
                    {
                        const auto acceptLock = listener->m_acceptLock.lock();
                        if (pimpl->m_shutdownEvent.is_signaled())
                        {
                            gle = WSAECONNABORTED;
                        }
                        else
                        {
                            WSANETWORKEVENTS netEvents{};
                            if (SOCKET_ERROR == WSAEnumNetworkEvents(listener->m_socket.get(), listener->m_acceptEvent.get(), &netEvents))
                            {
                                failedFunction = "WSAEnumNetworkEvents";
                                gle = static_cast<DWORD>(WSAGetLastError());
                                newSocket = INVALID_SOCKET;
                            }
                            else if ((netEvents.lNetworkEvents & FD_ACCEPT) != 0 && netEvents.iErrorCode[FD_ACCEPT_BIT] != 0)
                            {
                                gle = static_cast<DWORD>(netEvents.iErrorCode[FD_ACCEPT_BIT]);
                                newSocket = INVALID_SOCKET;
                            }
                            else
                            {
                                auto remoteAddrLen = remoteAddr.size();
                                newSocket = accept(listener->m_socket.get(), remoteAddr.sockaddr(), &remoteAddrLen);
                                if (INVALID_SOCKET == newSocket)
                                {
                                    gle = static_cast<DWORD>(WSAGetLastError());
                                }
                            }
                        }
                    }

                    if (WSAECONNABORTED == gle && pimpl->m_shutdownEvent.is_signaled())
                    {
                        acceptSocket->CompleteState(WSAECONNABORTED);
                        return;
                    }

                    if (INVALID_SOCKET == newSocket)
                    {
                        if (WSAEWOULDBLOCK == gle)
                        {
                            continue;
                        }
                        ctsConfig::PrintErrorIfFailed(failedFunction, gle);
                        acceptSocket->CompleteState(gle);
                        return;
                    }

                    break;
                }

                // successfully accepted a connection
                wil::unique_socket ownedSocket{newSocket};

                // Detach inherited WSAEventSelect association and restore blocking mode before SetPreBindOptions
                // (SetPreBindOptions re-enables FIONBIO if OptionType::NonBlockingIo is configured).
                if (SOCKET_ERROR == WSAEventSelect(ownedSocket.get(), nullptr, 0))
                {
                    const auto detachError = static_cast<DWORD>(WSAGetLastError());
                    ctsConfig::PrintErrorIfFailed("WSAEventSelect", detachError);
                    ownedSocket.reset();
                    acceptSocket->CompleteState(detachError);
                    return;
                }

                u_long blockingMode = 0;
                if (SOCKET_ERROR == ioctlsocket(ownedSocket.get(), FIONBIO, &blockingMode))
                {
                    const auto ioctlError = static_cast<DWORD>(WSAGetLastError());
                    ctsConfig::PrintErrorIfFailed("ioctlsocket(FIONBIO)", ioctlError);
                    ownedSocket.reset();
                    acceptSocket->CompleteState(ioctlError);
                    return;
                }

                acceptSocket->SetRemoteSockaddr(remoteAddr);

                wil::network::socket_address localAddr;
                auto localAddrLen = localAddr.size();
                if (0 == getsockname(ownedSocket.get(), localAddr.sockaddr(), &localAddrLen))
                {
                    acceptSocket->SetLocalSockaddr(localAddr);
                }
                else
                {
                    localAddr = listener->m_localAddr;
                    acceptSocket->SetLocalSockaddr(localAddr);
                }

                const auto preBindError = static_cast<DWORD>(ctsConfig::SetPreBindOptions(ownedSocket.get(), localAddr));
                if (preBindError != NO_ERROR)
                {
                    ctsConfig::PrintErrorIfFailed("SetPreBindOptions", preBindError);
                    ownedSocket.reset();
                    acceptSocket->CompleteState(preBindError);
                    return;
                }

                ctsConfig::SetPostConnectOptions(ownedSocket.get(), remoteAddr);

                acceptSocket->SetSocket(ownedSocket.release(), listener->m_requireAck);

                const bool isShutdown = acceptSocket->IsShutdown();
                acceptSocket->CompleteState(0);
                if (!isShutdown)
                {
                    ctsConfig::PrintNewConnection(localAddr, remoteAddr);
                }
            }
        };
    }

    // Lock hierarchy (strict DAG): g_simpleAcceptLock -> m_acceptingCs.
    // ListenerInfo::m_acceptLock is a standalone leaf lock (never nested with g_simpleAcceptLock or m_acceptingCs).
    static SRWLOCK g_simpleAcceptLock = SRWLOCK_INIT;
    static CONDITION_VARIABLE g_simpleAcceptCv = CONDITION_VARIABLE_INIT;
    static LifecycleState g_lifecycleState = LifecycleState::Uninitialized;
    static bool g_explicitLifecycle = false;
    static std::unique_ptr<ctsSimpleAcceptImpl> g_pimpl; // NOLINT(clang-diagnostic-exit-time-destructors)
}

[[nodiscard]] DWORD InitializeSimpleAccept() noexcept
{
    const auto lock = wil::AcquireSRWLockExclusive(&details::g_simpleAcceptLock);
    while (details::LifecycleState::ShuttingDown == details::g_lifecycleState)
    {
        SleepConditionVariableSRW(&details::g_simpleAcceptCv, &details::g_simpleAcceptLock, INFINITE, 0);
    }
    if (details::LifecycleState::Running == details::g_lifecycleState)
    {
        details::g_explicitLifecycle = true;
        return NO_ERROR;
    }

    try
    {
        details::g_pimpl = std::make_unique<details::ctsSimpleAcceptImpl>();
        details::g_explicitLifecycle = true;
        details::g_lifecycleState = details::LifecycleState::Running;
        return NO_ERROR;
    }
    catch (...)
    {
        const DWORD error = ctsConfig::PrintThrownException();
        return (NO_ERROR != error) ? error : ERROR_GEN_FAILURE;
    }
}

void ctsSimpleAccept(const std::weak_ptr<ctsSocket>& weakSocket) noexcept
{
    const auto sharedSocket = weakSocket.lock();
    if (!sharedSocket)
    {
        return;
    }

    DWORD error = NO_ERROR;
    {
        auto sharedLock = wil::AcquireSRWLockShared(&details::g_simpleAcceptLock);
        if (details::LifecycleState::Running == details::g_lifecycleState)
        {
            error = details::g_pimpl->AcceptSocket(weakSocket);
        }
        else if (details::LifecycleState::ShuttingDown == details::g_lifecycleState ||
                 details::LifecycleState::Stopped == details::g_lifecycleState)
        {
            error = WSAECONNABORTED;
        }
        else
        {
            sharedLock.reset();
            const auto exclusiveLock = wil::AcquireSRWLockExclusive(&details::g_simpleAcceptLock);
            if (details::LifecycleState::ShuttingDown == details::g_lifecycleState ||
                details::LifecycleState::Stopped == details::g_lifecycleState)
            {
                error = WSAECONNABORTED;
            }
            else
            {
                if (details::LifecycleState::Uninitialized == details::g_lifecycleState)
                {
                    try
                    {
                        details::g_pimpl = std::make_unique<details::ctsSimpleAcceptImpl>();
                        details::g_explicitLifecycle = false;
                        details::g_lifecycleState = details::LifecycleState::Running;
                    }
                    catch (...)
                    {
                        error = ctsConfig::PrintThrownException();
                    }
                }

                if (NO_ERROR == error)
                {
                    // Enqueue under the same exclusive lock to eliminate any unlock/relock race.
                    error = details::g_pimpl->AcceptSocket(weakSocket);
                }
            }
        }
    }

    if (NO_ERROR != error)
    {
        sharedSocket->CompleteState(error);
    }
}

void ShutdownSimpleAccept() noexcept
{
    std::unique_ptr<details::ctsSimpleAcceptImpl> impl;
    bool explicitLifecycle = false;
    {
        const auto lock = wil::AcquireSRWLockExclusive(&details::g_simpleAcceptLock);
        if (details::LifecycleState::Uninitialized == details::g_lifecycleState ||
            details::LifecycleState::Stopped == details::g_lifecycleState)
        {
            return;
        }
        if (details::LifecycleState::ShuttingDown == details::g_lifecycleState)
        {
            while (details::LifecycleState::ShuttingDown == details::g_lifecycleState)
            {
                SleepConditionVariableSRW(&details::g_simpleAcceptCv, &details::g_simpleAcceptLock, INFINITE, 0);
            }
            return;
        }
        explicitLifecycle = details::g_explicitLifecycle;
        details::g_explicitLifecycle = false;
        details::g_lifecycleState = details::LifecycleState::ShuttingDown;
        impl = std::move(details::g_pimpl);
    }

    // Drain workers, close listeners, destroy impl, and complete queued sockets strictly outside g_simpleAcceptLock.
    std::vector<std::weak_ptr<ctsSocket>> pendingSockets;
    if (impl)
    {
        pendingSockets = impl->Shutdown();
        impl.reset();
    }

    for (const auto& weakSocket : pendingSockets)
    {
        if (const auto sharedSocket = weakSocket.lock())
        {
            sharedSocket->CompleteState(WSAECONNABORTED);
        }
    }

    {
        const auto lock = wil::AcquireSRWLockExclusive(&details::g_simpleAcceptLock);
        details::g_lifecycleState = explicitLifecycle
            ? details::LifecycleState::Stopped
            : details::LifecycleState::Uninitialized;
    }
    WakeAllConditionVariable(&details::g_simpleAcceptCv);
}
} // namespace
