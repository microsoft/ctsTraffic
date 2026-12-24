/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <memory>
#include <vector>
#include <algorithm>
// os headers
#include <Windows.h>
#include <intrin.h>
// ctl headers
#include <ctFailfast.hpp>
#include <ctRundownCounter.hpp>
#include <ctThreadIocp.hpp>
#include <ctThreadIocp_shard.hpp>
#include <ctCpuAffinity.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsSocket.h"
#include "ctsIOTask.hpp"
#include "ctsWinsockLayer.h"
#include "ctsMediaStreamServer.h"
#include "ctsMediaStreamServerConnectedSocket.h"
#include "ctsMediaStreamServerListeningSocket.h"
#include "ctsMediaStreamProtocol.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>
#include <wil/resource.h>

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic
{
    // Called to 'accept' incoming connections
    void ctsMediaStreamServerListener(const std::weak_ptr<ctsSocket>& weakSocket) noexcept try
    {
        ctsMediaStreamServerImpl::InitOnce();
        // ctsMediaStreamServerImpl will complete the ctsSocket object
        // when a client request comes in to be 'accepted'
        ctsMediaStreamServerImpl::AcceptSocket(weakSocket);
    }
    catch (...)
    {
        const auto error = ctsConfig::PrintThrownException();
        if (const auto sharedSocket = weakSocket.lock())
        {
            sharedSocket->CompleteState(error);
        }
    }

    // Called initiate IO on a datagram socket
    void ctsMediaStreamServerIo(const std::weak_ptr<ctsSocket>& weakSocket) noexcept
    {
        const auto sharedSocket(weakSocket.lock());
        if (!sharedSocket)
        {
            return;
        }

        // hold a reference on the socket
        const auto lockedSocket = sharedSocket->AcquireSocketLock();
        const auto lockedPattern = lockedSocket.GetPattern();
        if (!lockedPattern)
        {
            return;
        }

        ctsTask nextTask;
        try
        {
            ctsMediaStreamServerImpl::InitOnce();

            do
            {
                nextTask = lockedPattern->InitiateIo();
                if (nextTask.m_ioAction != ctsTaskAction::None)
                {
                    ctsMediaStreamServerImpl::ScheduleIo(weakSocket, nextTask);
                }
            } while (nextTask.m_ioAction != ctsTaskAction::None);
        }
        catch (...)
        {
            const auto error = ctsConfig::PrintThrownException();
            if (nextTask.m_ioAction != ctsTaskAction::None)
            {
                // must complete any IO that was requested but not scheduled
                lockedPattern->CompleteIo(nextTask, 0, error);
                if (0 == sharedSocket->GetPendedIoCount())
                {
                    sharedSocket->CompleteState(error);
                }
            }
            else if (0 == sharedSocket->GetPendedIoCount())
            {
                sharedSocket->CompleteState(error);
            }
        }
    }

    // Called to remove that socket from the tracked vector of connected sockets
    void ctsMediaStreamServerClose(const std::weak_ptr<ctsSocket>& weakSocket) noexcept try
    {
        if (const auto sharedSocket = weakSocket.lock())
        {
            ctsMediaStreamServerImpl::RemoveSocket(sharedSocket->GetRemoteSockaddr());
        }
    }
    CATCH_LOG()


    namespace ctsMediaStreamServerImpl
    {
        // function for doing the actual IO for a UDP media stream datagram connection
        static wsIOResult ConnectedSocketIo(_In_ ctsMediaStreamServerConnectedSocket* connectedSocket) noexcept;

        enum class LifecycleState : uint8_t
        {
            Uninitialized,
            Initializing,
            Running,
            ShuttingDown,
            Stopped
        };

        // Lock hierarchy (strict DAG):
        //   g_lifecycleLock -> g_socketVectorGuard -> listener->m_listeningSocketLock
        //   g_activeCallers is never nested with g_lifecycleLock or g_socketVectorGuard;
        //   callers admit via TryAcquireScoped() before g_socketVectorGuard and release after it.
        // Never call CompleteState, ScheduleTask, listener->Shutdown(), or destroy ctsMediaStreamServerConnectedSocket
        // while holding g_lifecycleLock or g_socketVectorGuard.
        static SRWLOCK g_lifecycleLock = SRWLOCK_INIT;
        static CONDITION_VARIABLE g_lifecycleCv = CONDITION_VARIABLE_INIT;
        static LifecycleState g_lifecycleState = LifecycleState::Uninitialized;

        static SRWLOCK g_socketVectorGuard = SRWLOCK_INIT;
        static ctl::ctRundownCounter g_activeCallers{ ctl::ctRundownCounter::InitiallyClosed{} };

        _Guarded_by_(g_socketVectorGuard) static std::vector<std::unique_ptr<ctsMediaStreamServerListeningSocket>> g_listeningSockets; // NOLINT(clang-diagnostic-exit-time-destructors)

        _Guarded_by_(g_socketVectorGuard) static std::vector<ListenerInfo> g_finalListenerInfos; // NOLINT(clang-diagnostic-exit-time-destructors)

        _Guarded_by_(g_socketVectorGuard) static std::vector<std::shared_ptr<ctsMediaStreamServerConnectedSocket>> g_connectedSockets; // NOLINT(clang-diagnostic-exit-time-destructors)

        // weak_ptr<> to ctsSocket objects ready to accept a connection
        _Guarded_by_(g_socketVectorGuard) static std::vector<std::weak_ptr<ctsSocket>> g_acceptingSockets; // NOLINT(clang-diagnostic-exit-time-destructors)

        // endpoints that have been received from clients not yet matched to ctsSockets
        _Guarded_by_(g_socketVectorGuard) static std::vector<std::pair<SOCKET, wil::network::socket_address>> g_awaitingEndpoints; // NOLINT(clang-diagnostic-exit-time-destructors)

        // Drains all active callers, connected sockets, listening sockets, and pending acceptors.
        // Caller must own the lifecycle transition (Initializing rollback or ShuttingDown).
        static void DrainAndTeardownLocked(bool captureFinalListenerInfos) noexcept
        {
            // Step 1: reject new callers and wait for every admitted caller to finish
            // (including destruction of any local connected-socket references) before draining collections.
            g_activeCallers.ShutdownAndWait();

            // Step 2: move connected/accepting/awaiting collections out now that no callers are active.
            std::vector<std::shared_ptr<ctsMediaStreamServerConnectedSocket>> localConnectedSockets;
            std::vector<std::weak_ptr<ctsSocket>> localAcceptingSockets;
            std::vector<std::pair<SOCKET, wil::network::socket_address>> localAwaitingEndpoints;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_socketVectorGuard);
                localConnectedSockets = std::move(g_connectedSockets);
                localAcceptingSockets = std::move(g_acceptingSockets);
                localAwaitingEndpoints = std::move(g_awaitingEndpoints);
            }

            // Step 3: destroy connected sockets FIRST while listening sockets are still open
            // (drains every m_taskTimer callback before closing the underlying UDP handles).
            localConnectedSockets.clear();
            localAwaitingEndpoints.clear();

            // Step 4: move listening sockets out and shut down each listener to drain RecvCompletion callbacks.
            std::vector<std::unique_ptr<ctsMediaStreamServerListeningSocket>> localListeners;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_socketVectorGuard);
                localListeners = std::move(g_listeningSockets);
            }
            for (const auto& listener : localListeners)
            {
                listener->Shutdown();
            }

            // Step 5: snapshot final per-listener stats after all receive callbacks have quiesced, then destroy listeners.
            if (captureFinalListenerInfos)
            {
                try
                {
                    std::vector<ListenerInfo> finalInfos;
                    finalInfos.reserve(localListeners.size());
                    size_t shardIndex = 0;
                    for (const auto& listener : localListeners)
                    {
                        finalInfos.push_back(ListenerInfo{
                            .ListeningAddress = listener->GetListeningAddress(),
                            .ConnectionCount = listener->GetConnectionCount(),
                            .ShardIndex = shardIndex++
                        });
                    }
                    const auto lock = wil::AcquireSRWLockExclusive(&g_socketVectorGuard);
                    g_finalListenerInfos = std::move(finalInfos);
                }
                catch (...)
                {
                    ctsConfig::PrintThrownException();
                }
            }
            localListeners.clear();

            // Step 6: complete any drained accepting sockets outside all locks.
            for (const auto& weakSocket : localAcceptingSockets)
            {
                if (const auto sharedSocket = weakSocket.lock())
                {
                    sharedSocket->CompleteState(WSAECONNABORTED);
                }
            }
        }

        static bool InitializeImpl(bool allowFromStopped)
        {
            LifecycleState previousState = LifecycleState::Uninitialized;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                while (LifecycleState::Initializing == g_lifecycleState ||
                       LifecycleState::ShuttingDown == g_lifecycleState)
                {
                    SleepConditionVariableSRW(&g_lifecycleCv, &g_lifecycleLock, INFINITE, 0);
                }
                if (LifecycleState::Running == g_lifecycleState)
                {
                    return true;
                }
                if (LifecycleState::Stopped == g_lifecycleState && !allowFromStopped)
                {
                    return false;
                }
                previousState = g_lifecycleState;
                g_lifecycleState = LifecycleState::Initializing;
            }

            bool published = false;
            std::vector<std::unique_ptr<ctsMediaStreamServerListeningSocket>> tempListeners;
            auto rollbackInit = wil::scope_exit([&tempListeners, &published, previousState]() noexcept {
                if (published)
                {
                    DrainAndTeardownLocked(false);
                }
                else
                {
                    for (const auto& listener : tempListeners)
                    {
                        listener->Shutdown();
                    }
                    tempListeners.clear();
                }
                {
                    const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                    g_lifecycleState = previousState;
                }
                WakeAllConditionVariable(&g_lifecycleCv);
            });

            // Build all listening sockets into local tempListeners BEFORE publishing or initiating receives.
            for (const auto& endpoint : g_configSettings->ListenAddresses)
            {
                const auto& addr = endpoint.Address;
                if (g_configSettings->EnableRecvSharding)
                {
                    const auto shardCount = ctsConfig::GetShardCount();
                    const auto affinityPolicy = ctsConfig::GetCpuAffinityPolicy();

                    // compute per-shard affinities (round-robin per-cpu)
                    std::optional<std::vector<ctl::GroupAffinity>> maybeAffinities = ctl::ComputeShardAffinities(shardCount, affinityPolicy);

                    for (uint32_t shard = 0; shard < shardCount; ++shard)
                    {
                        wil::unique_socket listening(ctsConfig::CreateSocket(addr.family(), SOCK_DGRAM, IPPROTO_UDP, g_configSettings->SocketFlags));

                        auto error = ctsConfig::SetPreBindOptions(listening.get(), addr);
                        if (error != NO_ERROR)
                        {
                            THROW_WIN32_MSG(error, "SetPreBindOptions (ctsMediaStreamServer)");
                        }

                        // capture the socket value before moved into the vector
                        const SOCKET listeningSocketToPrint(listening.get());

                        // If we have affinity mapping, attempt to apply SIO_CPU_AFFINITY for this socket
                        if (maybeAffinities && shard < static_cast<uint32_t>(maybeAffinities->size()))
                        {
                            const ctl::GroupAffinity& ga = (*maybeAffinities)[shard];
                            // Per MSDN, SIO_CPU_AFFINITY expects a USHORT processor index (0-based)
                            // as its input buffer. Compute the local processor index from the
                            // GroupAffinity mask (single-bit expected) using a CPU-friendly
                            // bit-scan instruction and pass that as a USHORT.
                            unsigned int localIndex = 0;
                            const KAFFINITY mask = ga.Mask;
                            unsigned long idx = 0;
#if defined(__MACHINEX86)
							if (_BitScanForward(&idx, static_cast<unsigned long>(mask)))
							{
								localIndex = static_cast<unsigned int>(idx);
							}
#else
                            if (_BitScanForward64(&idx, static_cast<unsigned long long>(mask)))
                            {
                                localIndex = static_cast<unsigned int>(idx);
                            }
#endif
                            USHORT processorIndex = static_cast<USHORT>(localIndex);
                            DWORD bytes = 0;
                            const int rc = WSAIoctl(listening.get(), SIO_CPU_AFFINITY, &processorIndex, sizeof(processorIndex), nullptr, 0, &bytes, nullptr, nullptr);
                            if (rc != 0)
                            {
                                const auto erl = WSAGetLastError();
                                ctsConfig::PrintErrorInfo(L"WSAIoctl(SIO_CPU_AFFINITY) failed for shard %d with error %d", shard, erl);
                            }
                            else
                            {
                                PRINT_DEBUG_INFO(L"ctsMediaStreamServer - applied SIO_CPU_AFFINITY (group %u, cpu %u) to socket %Iu\n", ga.Group, processorIndex, listeningSocketToPrint);
                            }
                        }

                        if (SOCKET_ERROR == bind(listening.get(), addr.sockaddr(), addr.size()))
                        {
                            error = WSAGetLastError();
                            wil::network::socket_address_string addrBuffer{};
                            addr.format_address_nothrow(addrBuffer);
                            THROW_WIN32_MSG(error, "bind %hs (ctsMediaStreamServer)", addrBuffer);
                        }

                        // create a shard implementation for this socket with configured worker count
                        // pass the IOCP batch size from config; only applicable when sharding is enabled
                        // If we computed per-shard affinities, pass the shard's affinity so worker threads
                        // are affinitized consistently with the socket's SIO_CPU_AFFINITY above.
                        std::vector<ctl::GroupAffinity> workerAffinities;
                        if (maybeAffinities && shard < static_cast<uint32_t>(maybeAffinities->size()))
                        {
                            workerAffinities.push_back((*maybeAffinities)[shard]);
                        }

                        const auto threadIocp = std::make_shared<ctl::ctThreadIocp_shard>(
                            listening.get(),
                            static_cast<size_t>(g_configSettings->ShardWorkerCount),
                            std::move(workerAffinities),
                            static_cast<size_t>(g_configSettings->IocpBatchSize));

                        tempListeners.emplace_back(
                            std::make_unique<ctsMediaStreamServerListeningSocket>(std::move(listening), addr, threadIocp));

                        PRINT_DEBUG_INFO(
                            L"\t\tctsMediaStreamServer - Receiving datagrams on %ws (shard %d, %Iu)\n",
                            addr.format_complete_address().c_str(),
                            shard,
                            listeningSocketToPrint);
                    }
                }
                else
                {
                    wil::unique_socket listening(ctsConfig::CreateSocket(addr.family(), SOCK_DGRAM, IPPROTO_UDP, g_configSettings->SocketFlags));

                    auto error = ctsConfig::SetPreBindOptions(listening.get(), addr);
                    if (error != NO_ERROR)
                    {
                        THROW_WIN32_MSG(error, "SetPreBindOptions (ctsMediaStreamServer)");
                    }

                    if (SOCKET_ERROR == bind(listening.get(), addr.sockaddr(), addr.size()))
                    {
                        error = WSAGetLastError();
                        wil::network::socket_address_string addrBuffer{};
                        addr.format_address_nothrow(addrBuffer);
                        THROW_WIN32_MSG(error, "bind %hs (ctsMediaStreamServer)", addrBuffer);
                    }

                    // capture the socket value before moved into the vector
                    const SOCKET listeningSocketToPrint(listening.get());

                    // non-sharded: original behavior (threadpool IO manager)
                    const auto threadIocp = std::make_shared<ctl::ctThreadIocp>(listening.get(), g_configSettings->pTpEnvironment);

                    tempListeners.emplace_back(
                        std::make_unique<ctsMediaStreamServerListeningSocket>(std::move(listening), addr, threadIocp));

                    PRINT_DEBUG_INFO(
                        L"\t\tctsMediaStreamServer - Receiving datagrams on %ws (%Iu)\n",
                        addr.format_complete_address().c_str(),
                        listeningSocketToPrint);
                }
            }

            if (tempListeners.empty())
            {
                throw std::runtime_error("ctsMediaStreamServer invoked with no listening addresses specified");
            }

            // Publish listeners while still in LifecycleState::Initializing (blocks concurrent Initialize/Shutdown).
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_socketVectorGuard);
                g_finalListenerInfos.clear();
                g_listeningSockets = std::move(tempListeners);
                published = true;
            }

            // Reopen caller admission outside g_socketVectorGuard before initiating receives.
            g_activeCallers.Reset();

            // Initiate receives on all published listeners (safe: Initializing prevents concurrent mutation of g_listeningSockets).
            for (const auto& listener : g_listeningSockets)
            {
                listener->InitiateRecv();
            }

            rollbackInit.release();
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                g_lifecycleState = LifecycleState::Running;
            }
            WakeAllConditionVariable(&g_lifecycleCv);
            return true;
        }

        [[nodiscard]] DWORD Initialize() noexcept
        {
            try
            {
                if (!InitializeImpl(true))
                {
                    return WSAECONNABORTED;
                }
                return NO_ERROR;
            }
            catch (...)
            {
                const DWORD error = ctsConfig::PrintThrownException();
                return (NO_ERROR != error) ? error : ERROR_GEN_FAILURE;
            }
        }

        void Shutdown() noexcept
        {
            bool wasRunning = false;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                while (LifecycleState::Initializing == g_lifecycleState)
                {
                    SleepConditionVariableSRW(&g_lifecycleCv, &g_lifecycleLock, INFINITE, 0);
                }
                if (LifecycleState::ShuttingDown == g_lifecycleState)
                {
                    while (LifecycleState::ShuttingDown == g_lifecycleState)
                    {
                        SleepConditionVariableSRW(&g_lifecycleCv, &g_lifecycleLock, INFINITE, 0);
                    }
                    return;
                }
                if (LifecycleState::Stopped == g_lifecycleState)
                {
                    return;
                }
                wasRunning = (LifecycleState::Running == g_lifecycleState);
                g_lifecycleState = LifecycleState::ShuttingDown;
            }

            DrainAndTeardownLocked(wasRunning);

            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                g_lifecycleState = LifecycleState::Stopped;
            }
            WakeAllConditionVariable(&g_lifecycleCv);
        }

        void InitOnce()
        {
            {
                const auto lock = wil::AcquireSRWLockShared(&g_lifecycleLock);
                if (LifecycleState::Running == g_lifecycleState)
                {
                    return;
                }
                if (LifecycleState::ShuttingDown == g_lifecycleState ||
                    LifecycleState::Stopped == g_lifecycleState)
                {
                    THROW_WIN32_MSG(WSAECONNABORTED, "ctsMediaStreamServer is shut down");
                }
            }

            if (!InitializeImpl(false))
            {
                THROW_WIN32_MSG(WSAECONNABORTED, "ctsMediaStreamServer is shut down");
            }
        }

        std::vector<ListenerInfo> GetListenerInfos() noexcept
        {
            try
            {
                const auto lock = wil::AcquireSRWLockShared(&g_socketVectorGuard);
                if (!g_listeningSockets.empty())
                {
                    std::vector<ListenerInfo> infos;
                    infos.reserve(g_listeningSockets.size());
                    for (size_t i = 0; i < g_listeningSockets.size(); ++i)
                    {
                        infos.push_back(ListenerInfo{
                            .ListeningAddress = g_listeningSockets[i]->GetListeningAddress(),
                            .ConnectionCount = g_listeningSockets[i]->GetConnectionCount(),
                            .ShardIndex = i
                        });
                    }
                    return infos;
                }
                return g_finalListenerInfos;
            }
            catch (...)
            {
                return {};
            }
        }

        // Schedule the first IO on the specified ctsSocket
        void ScheduleIo(const std::weak_ptr<ctsSocket>& weakSocket, const ctsTask& task)
        {
            const auto sharedSocket = weakSocket.lock();
            if (!sharedSocket)
            {
                THROW_WIN32_MSG(WSAECONNABORTED, "ctsSocket already freed");
            }

            const auto callerGuard = g_activeCallers.TryAcquireScoped();
            if (!callerGuard)
            {
                THROW_WIN32_MSG(WSAECONNABORTED, "ctsMediaStreamServer is shutting down");
            }

            // Declared after callerGuard so sharedConnectedSocket destroys first (draining m_taskTimer
            // while callerGuard holds off listener teardown).
            std::shared_ptr<ctsMediaStreamServerConnectedSocket> sharedConnectedSocket;
            {
                const auto lockConnectedObject = wil::AcquireSRWLockExclusive(&g_socketVectorGuard);

                // find the matching connected_socket
                const auto foundSocket = std::ranges::find_if(
                    g_connectedSockets,
                    [&sharedSocket](const std::shared_ptr<ctsMediaStreamServerConnectedSocket>& connectedSocket) noexcept {
                        return sharedSocket->GetRemoteSockaddr() == connectedSocket->GetRemoteAddress();
                    }
                );

                if (foundSocket == std::end(g_connectedSockets))
                {
                    ctsConfig::PrintErrorInfo(
                        L"ctsMediaStreamServer - failed to find the socket with remote address %ws in our connected socket list to continue sending datagrams",
                        sharedSocket->GetRemoteSockaddr().format_complete_address().c_str());
                    THROW_WIN32_MSG(ERROR_INVALID_DATA, "ctsSocket was not found in the connected sockets to continue sending datagrams");
                }

                sharedConnectedSocket = *foundSocket;
            }

            // must call into connected socket without holding a lock
            // and without maintaining an iterator into the list
            // since the call to schedule_io could end up asking to remove this object from the list
            sharedConnectedSocket->ScheduleTask(task);
        }

        // Process a new ctsSocket from the ctsSocketBroker
        // - accept_socket takes the ctsSocket to create a new entry
        //   which will create a corresponding ctsMediaStreamServerConnectedSocket in the process
        void AcceptSocket(const std::weak_ptr<ctsSocket>& weakSocket)
        {
            const auto sharedSocket = weakSocket.lock();
            if (!sharedSocket)
            {
                return;
            }

            const auto callerGuard = g_activeCallers.TryAcquireScoped();
            if (!callerGuard)
            {
                sharedSocket->CompleteState(WSAECONNABORTED);
                return;
            }

            bool accepted = false;
            wil::network::socket_address localAddr;
            wil::network::socket_address remoteAddr;
            {
                const auto lockAwaitingObject = wil::AcquireSRWLockExclusive(&g_socketVectorGuard);
                if (g_awaitingEndpoints.empty())
                {
                    // just add it to our accepting sockets vector under the writer lock
                    g_acceptingSockets.push_back(weakSocket);
                }
                else
                {
                    auto waitingEndpoint = g_awaitingEndpoints.rbegin();

                    const auto existingSocket = std::ranges::find_if(
                        g_connectedSockets,
                        [&waitingEndpoint](const std::shared_ptr<ctsMediaStreamServerConnectedSocket>& connectedSocket) noexcept {
                            return waitingEndpoint->second == connectedSocket->GetRemoteAddress();
                        });

                    if (existingSocket != std::end(g_connectedSockets))
                    {
                        g_configSettings->UdpStatusDetails.m_duplicateFrames.Increment();
                        PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::accept_socket - socket with remote address %ws asked to be Started but was already established",
                            waitingEndpoint->second.format_complete_address().c_str());
                        // return early if this was a duplicate request: this can happen if there is latency or drops
                        // between the client and server as they attempt to negotiating starting a new stream
                        return;
                    }

                    const auto foundSocket = std::ranges::find_if(
                        g_listeningSockets,
                        [&waitingEndpoint](const std::unique_ptr<ctsMediaStreamServerListeningSocket>& listener) noexcept {
                            return listener->GetSocket() == waitingEndpoint->first;
                        });
                    CTS_FAIL_FAST_IF_MSG(
                        foundSocket == g_listeningSockets.end(),
                        "Could not find the socket (%Iu) in the waiting_endpoint from our listening sockets (%p)\n",
                        waitingEndpoint->first, &g_listeningSockets);

                    g_connectedSockets.emplace_back(
                        std::make_shared<ctsMediaStreamServerConnectedSocket>(
                            weakSocket,
                            waitingEndpoint->first,
                            waitingEndpoint->second,
                            ConnectedSocketIo));

                    PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::accept_socket - socket with remote address %ws added to connected_sockets",
                        waitingEndpoint->second.format_complete_address().c_str());

                    localAddr = (*foundSocket)->GetListeningAddress();
                    remoteAddr = waitingEndpoint->second;
                    // if added to connected_sockets, can then safely remove it from the waiting endpoint
                    g_awaitingEndpoints.pop_back();
                    accepted = true;
                }
            }

            if (accepted)
            {
                ctsConfig::SetPostConnectOptions(sharedSocket->AcquireSocketLock().GetSocket(), remoteAddr);

                sharedSocket->SetLocalSockaddr(localAddr);
                sharedSocket->SetRemoteSockaddr(remoteAddr);
                sharedSocket->CompleteState(NO_ERROR);

                ctsConfig::PrintNewConnection(localAddr, remoteAddr);
            }
        }

        // Process the removal of a connected socket once it is completed
        // - remove_socket takes the remote address to find the socket
        void RemoveSocket(const wil::network::socket_address& targetAddr)
        {
            const auto callerGuard = g_activeCallers.TryAcquireScoped();
            if (!callerGuard)
            {
                return;
            }

            // Declared after callerGuard so removedSocket destroys outside g_socketVectorGuard
            // while callerGuard holds off listener teardown.
            std::shared_ptr<ctsMediaStreamServerConnectedSocket> removedSocket;
            {
                const auto lockConnectedObject = wil::AcquireSRWLockExclusive(&g_socketVectorGuard);

                const auto foundSocket = std::ranges::find_if(
                    g_connectedSockets,
                    [&targetAddr](const std::shared_ptr<ctsMediaStreamServerConnectedSocket>& connectedSocket) noexcept {
                        return targetAddr == connectedSocket->GetRemoteAddress();
                    });

                if (foundSocket == std::end(g_connectedSockets))
                {
                    return;
                }

                removedSocket = std::move(*foundSocket);
                g_connectedSockets.erase(foundSocket);
            }
        }

        // Processes the incoming START request from the client
        // - if we have a waiting ctsSocket to accept it, will add it to connected_sockets
        // - else we'll queue it to awaiting_endpoints
        void Start(SOCKET socket, const wil::network::socket_address& localAddr, const wil::network::socket_address& targetAddr)
        {
            const auto callerGuard = g_activeCallers.TryAcquireScoped();
            if (!callerGuard)
            {
                return;
            }

            // Declared after callerGuard so acceptedSocket destroys before callerGuard releases.
            std::shared_ptr<ctsSocket> acceptedSocket;
            {
                const auto lockAwaitingObject = wil::AcquireSRWLockExclusive(&g_socketVectorGuard);

                const auto existingSocket = std::ranges::find_if(
                    g_connectedSockets,
                    [&targetAddr](const std::shared_ptr<ctsMediaStreamServerConnectedSocket>& connectedSocket) noexcept {
                        return targetAddr == connectedSocket->GetRemoteAddress();
                    });
                if (existingSocket != std::end(g_connectedSockets))
                {
                    g_configSettings->UdpStatusDetails.m_duplicateFrames.Increment();
                    PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::start - socket with remote address %ws asked to be Started but was already in connected_sockets",
                        targetAddr.format_complete_address().c_str());
                    // return early if this was a duplicate request: this can happen if there is latency or drops
                    // between the client and server as they attempt to negotiating starting a new stream
                    return;
                }

                const auto awaitingEndpoint = std::ranges::find_if(
                    g_awaitingEndpoints,
                    [&targetAddr](const std::pair<SOCKET, wil::network::socket_address>& endpoint) noexcept {
                        return targetAddr == endpoint.second;
                    });
                if (awaitingEndpoint != std::end(g_awaitingEndpoints))
                {
                    g_configSettings->UdpStatusDetails.m_duplicateFrames.Increment();
                    PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::start - socket with remote address %ws asked to be Started but was already in awaiting endpoints",
                        targetAddr.format_complete_address().c_str());
                    // return early if this was a duplicate request: this can happen if there is latency or drops
                    // between the client and server as they attempt to negotiating starting a new stream
                    return;
                }

                // find a ctsSocket waiting to 'accept' a connection and complete it
                auto addToAwaiting = true;
                while (!g_acceptingSockets.empty())
                {
                    auto weakInstance = *g_acceptingSockets.rbegin();
                    if (const auto sharedInstance = weakInstance.lock())
                    {
                        // 'move' the accepting socket to connected
                        g_connectedSockets.emplace_back(
                            std::make_shared<ctsMediaStreamServerConnectedSocket>(weakInstance, socket, targetAddr, ConnectedSocketIo));

                        PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::start - socket with remote address %ws added to connected_sockets",
                            targetAddr.format_complete_address().c_str());

                        // verify is successfully added to connected_sockets before popping off accepting_sockets
                        addToAwaiting = false;
                        g_acceptingSockets.pop_back();
                        acceptedSocket = sharedInstance;
                        break;
                    }
                    // discard expired weak_ptr entries
                    g_acceptingSockets.pop_back();
                }

                // if we didn't find a waiting connection to accept it, queue it for when one arrives later
                if (addToAwaiting)
                {
                    PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::start - socket with remote address %ws added to awaiting_endpoints",
                        targetAddr.format_complete_address().c_str());

                    // only queue it if we aren't already waiting on this address
                    g_awaitingEndpoints.emplace_back(socket, targetAddr);
                }
            }

            if (acceptedSocket)
            {
                ctsConfig::SetPostConnectOptions(socket, targetAddr);

                // now complete the accepted ctsSocket back to the ctsSocketState outside g_socketVectorGuard
                acceptedSocket->SetLocalSockaddr(localAddr);
                acceptedSocket->SetRemoteSockaddr(targetAddr);
                acceptedSocket->CompleteState(NO_ERROR);

                ctsConfig::PrintNewConnection(localAddr, targetAddr);
            }
        }

        wsIOResult ConnectedSocketIo(_In_ ctsMediaStreamServerConnectedSocket* connectedSocket) noexcept
        {
            const SOCKET socket = connectedSocket->GetSendingSocket();
            if (INVALID_SOCKET == socket)
            {
                return wsIOResult(WSA_OPERATION_ABORTED);
            }

            const wil::network::socket_address& remoteAddr(connectedSocket->GetRemoteAddress());
            const ctsTask nextTask = connectedSocket->GetNextTask();

            wsIOResult returnResults{ERROR_SUCCESS};
            if (ctsTask::BufferType::UdpConnectionId == nextTask.m_bufferType)
            {
                // making a synchronous call
                WSABUF wsaBuffer;
                wsaBuffer.buf = nextTask.m_buffer;
                wsaBuffer.len = nextTask.m_bufferLength;

                const auto sendResult = WSASendTo(
                    socket,
                    &wsaBuffer,
                    1,
                    &returnResults.m_bytesTransferred,
                    0,
                    remoteAddr.sockaddr(),
                    remoteAddr.size(),
                    nullptr,
                    nullptr);

                if (SOCKET_ERROR == sendResult)
                {
                    returnResults.m_errorCode = WSAGetLastError();
                    ctsConfig::PrintErrorInfo(
                        L"WSASendTo(%Iu, %ws) for the Connection-ID failed [%d]",
                        socket,
                        remoteAddr.format_complete_address().c_str(),
                        returnResults.m_errorCode);
                }
            }
            else
            {
                const auto sequenceNumber = connectedSocket->IncrementSequence();
                ctsMediaStreamSendRequests sendingRequests(
                    nextTask.m_bufferLength, // total bytes to send
                    sequenceNumber,
                    nextTask.m_buffer);
                for (auto& sendRequest : sendingRequests)
                {
                    // making a synchronous call
                    DWORD bytesSent{};
                    const auto sendResult = WSASendTo(
                        socket,
                        sendRequest.data(),
                        static_cast<DWORD>(sendRequest.size()),
                        &bytesSent,
                        0,
                        remoteAddr.sockaddr(),
                        remoteAddr.size(),
                        nullptr,
                        nullptr);
                    if (SOCKET_ERROR == sendResult)
                    {
                        returnResults.m_errorCode = WSAGetLastError();
                        if (WSAEMSGSIZE == returnResults.m_errorCode)
                        {
                            uint32_t bytesRequested = 0;
                            // iterate across each WSABUF* in the array
                            for (const auto& wsaBuffer : sendRequest)
                            {
                                bytesRequested += wsaBuffer.len;
                            }
                            ctsConfig::PrintErrorInfo(
                                L"WSASendTo(%Iu, seq %lld, %ws) failed with WSAEMSGSIZE : attempted to send datagram of size %u bytes",
                                socket,
                                sequenceNumber,
                                remoteAddr.format_complete_address().c_str(),
                                bytesRequested);
                        }
                        else
                        {
                            ctsConfig::PrintErrorInfo(
                                L"WSASendTo(%Iu, seq %lld, %ws) failed [%d]",
                                socket,
                                sequenceNumber,
                                remoteAddr.format_complete_address().c_str(),
                                returnResults.m_errorCode);
                        }
                    }
                    else
                    {
                        // successfully completed synchronously
                        returnResults.m_bytesTransferred += bytesSent;
                        PRINT_DEBUG_INFO(
                            L"\t\tctsMediaStreamServer sending seq number %lld (%u sent-bytes, %u frame-bytes)\n",
                            sequenceNumber, bytesSent, returnResults.m_bytesTransferred);
                    }
                }
            }

            return returnResults;
        }
    }
}
