/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <atomic>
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
    namespace ctsMediaStreamServerImpl
    {
        [[nodiscard]] static bool IsRunning() noexcept;
    }

    // Called to 'accept' incoming connections
    void ctsMediaStreamServerListener(const std::weak_ptr<ctsSocket>& weakSocket) noexcept try
    {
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

        if (!ctsMediaStreamServerImpl::IsRunning())
        {
            if (0 == sharedSocket->GetPendedIoCount())
            {
                sharedSocket->CompleteState(WSAECONNABORTED);
            }
            return;
        }

        ctsTask nextTask;
        try
        {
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

        // Upper bound on unmatched client START endpoints queued in ServerState::m_awaitingEndpoints
        // before an accepting ctsSocket arrives; once reached, Start() drops additional unmatched
        // START packets (tracked via m_droppedAwaitingEndpoints with power-of-two rate-limited logging)
        // to bound memory under spoofed or flooded UDP START traffic.
        constexpr size_t c_maxAwaitingEndpoints = 4096;

        namespace
        {
            // Functor lifecycle state machine (guarded by g_lifecycleLock; waiters sleep on g_lifecycleCv):
            //   Inactive -> Initializing -> Running (InitializeImpl; rolls back Initializing -> Inactive on error)
            //   Running  -> ShuttingDown -> Inactive (Shutdown; full caller/socket/listener rundown before re-init)
            enum class LifecycleState : uint8_t
            {
                Inactive,
                Initializing,
                Running,
                ShuttingDown
            };

            struct ServerState
            {
                SRWLOCK m_socketVectorGuard = SRWLOCK_INIT;
                ctl::ctRundownCounter m_activeCallers;
                std::atomic<uint64_t> m_droppedAwaitingEndpoints{0};

                _Guarded_by_(m_socketVectorGuard) std::vector<std::unique_ptr<ctsMediaStreamServerListeningSocket>> m_listeningSockets;
                _Guarded_by_(m_socketVectorGuard) std::vector<std::shared_ptr<ctsMediaStreamServerConnectedSocket>> m_connectedSockets;
                // weak_ptr<> to ctsSocket objects ready to accept a connection
                _Guarded_by_(m_socketVectorGuard) std::vector<std::weak_ptr<ctsSocket>> m_acceptingSockets;
                // endpoints that have been received from clients not yet matched to ctsSockets
                _Guarded_by_(m_socketVectorGuard) std::vector<std::pair<SOCKET, wil::network::socket_address>> m_awaitingEndpoints;
            };
        }

        // Lock hierarchy (strict DAG):
        //   g_lifecycleLock is a leaf lock protecting g_lifecycleState, g_state, and g_finalListenerInfos
        //   (never nested with ServerState::m_activeCallers or ServerState::m_socketVectorGuard).
        //   Callers snapshot g_state under shared g_lifecycleLock, release g_lifecycleLock, then admit
        //   via m_activeCallers.TryIncrementScoped() before acquiring m_socketVectorGuard -> listener->m_listeningSocketLock.
        // Never call CompleteState, ScheduleTask, listener->Shutdown(), or destroy ctsMediaStreamServerConnectedSocket
        // while holding g_lifecycleLock or ServerState::m_socketVectorGuard.
        static SRWLOCK g_lifecycleLock = SRWLOCK_INIT;
        static CONDITION_VARIABLE g_lifecycleCv = CONDITION_VARIABLE_INIT;
        _Guarded_by_(g_lifecycleLock) static LifecycleState g_lifecycleState = LifecycleState::Inactive;
        _Guarded_by_(g_lifecycleLock) static std::shared_ptr<ServerState> g_state; // NOLINT(clang-diagnostic-exit-time-destructors)
        _Guarded_by_(g_lifecycleLock) static std::vector<ListenerInfo> g_finalListenerInfos; // NOLINT(clang-diagnostic-exit-time-destructors)

        namespace
        {
            struct AdmittedCaller
            {
                // Declaration order matters: m_state destroys LAST so m_callerGuard
                // always decrements a live ServerState::m_activeCallers.
                std::shared_ptr<ServerState> m_state;
                ctl::ctRundownCounter::ScopedRef m_callerGuard;

                [[nodiscard]] explicit operator bool() const noexcept
                {
                    return m_state && static_cast<bool>(m_callerGuard);
                }
            };
        }

        [[nodiscard]] static bool IsRunning() noexcept
        {
            const auto lock = wil::AcquireSRWLockShared(&g_lifecycleLock);
            return LifecycleState::Running == g_lifecycleState && nullptr != g_state;
        }

        [[nodiscard]] static AdmittedCaller TryAdmitCaller(bool allowInitializing) noexcept
        {
            std::shared_ptr<ServerState> state;
            {
                const auto lock = wil::AcquireSRWLockShared(&g_lifecycleLock);
                if (LifecycleState::Running == g_lifecycleState ||
                    (allowInitializing && LifecycleState::Initializing == g_lifecycleState))
                {
                    state = g_state;
                }
            }
            if (!state)
            {
                return {};
            }

            auto callerGuard = state->m_activeCallers.TryIncrementScoped();
            if (!callerGuard)
            {
                return {};
            }

            return AdmittedCaller{ .m_state = std::move(state), .m_callerGuard = std::move(callerGuard) };
        }

        // Preconditions: caller owns the lifecycle transition (Initializing rollback or ShuttingDown)
        // and does NOT hold g_lifecycleLock or state.m_socketVectorGuard; must NOT run on the threadpool
        // or shard worker threads whose callbacks it drains.
        // Postconditions: runs strict 6-step teardown: (1) m_activeCallers.ShutdownAndWait(),
        // (2) extract collections, (3) destroy connected sockets FIRST while listening UDP sockets stay open,
        // (4) shut down listeners to drain RecvCompletion callbacks, (5) snapshot final ListenerInfos if requested
        // and destroy listeners, (6) complete drained accepting sockets with WSAECONNABORTED outside all locks.
        static void DrainAndTeardown(ServerState& state, bool captureFinalListenerInfos) noexcept
        {
            // Step 1: reject new callers and wait for every admitted caller to finish
            // (including destruction of any local connected-socket references) before draining collections.
            state.m_activeCallers.ShutdownAndWait();

            // Step 2: move connected/accepting/awaiting collections out now that no callers are active.
            std::vector<std::shared_ptr<ctsMediaStreamServerConnectedSocket>> localConnectedSockets;
            std::vector<std::weak_ptr<ctsSocket>> localAcceptingSockets;
            std::vector<std::pair<SOCKET, wil::network::socket_address>> localAwaitingEndpoints;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&state.m_socketVectorGuard);
                localConnectedSockets = std::move(state.m_connectedSockets);
                localAcceptingSockets = std::move(state.m_acceptingSockets);
                localAwaitingEndpoints = std::move(state.m_awaitingEndpoints);
            }

            // Step 3: destroy connected sockets FIRST while listening sockets are still open
            // (drains every m_taskTimer callback before closing the underlying UDP handles).
            localConnectedSockets.clear();
            localAwaitingEndpoints.clear();

            // Step 4: move listening sockets out and shut down each listener to drain RecvCompletion callbacks.
            std::vector<std::unique_ptr<ctsMediaStreamServerListeningSocket>> localListeners;
            {
                const auto lock = wil::AcquireSRWLockExclusive(&state.m_socketVectorGuard);
                localListeners = std::move(state.m_listeningSockets);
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
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                        finalInfos.swap(g_finalListenerInfos);
                    }
                    // finalInfos now holds the superseded infos and is freed at the end of this scope, outside g_lifecycleLock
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

        // Preconditions: must NOT run on bounded pTpEnvironment (rollback may call DrainAndTeardown()).
        // State transitions:
        // - Waits on g_lifecycleCv while Initializing or ShuttingDown (enforcing full rundown before re-init);
        //   no-op if already Running.
        // - Inactive -> Initializing -> Running: creates all listeners locally first, publishes fresh g_state
        //   while still Initializing (so early START packets from InitiateRecv() are admitted via
        //   TryAdmitCaller(true)), then transitions to Running and wakes g_lifecycleCv.
        // - On exception, rollbackInit tears down published state or tempListeners, restores Inactive, and
        //   wakes g_lifecycleCv before propagating.
        static void InitializeImpl()
        {
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                while (LifecycleState::Initializing == g_lifecycleState ||
                       LifecycleState::ShuttingDown == g_lifecycleState)
                {
                    SleepConditionVariableSRW(&g_lifecycleCv, &g_lifecycleLock, INFINITE, 0);
                }
                if (LifecycleState::Running == g_lifecycleState)
                {
                    return;
                }
                g_lifecycleState = LifecycleState::Initializing;
            }

            bool published = false;
            std::vector<std::unique_ptr<ctsMediaStreamServerListeningSocket>> tempListeners;
            auto rollbackInit = wil::scope_exit([&tempListeners, &published]() noexcept {
                if (published)
                {
                    std::shared_ptr<ServerState> failedState;
                    {
                        const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                        failedState = std::move(g_state);
                    }
                    if (failedState)
                    {
                        DrainAndTeardown(*failedState, false);
                        failedState.reset();
                    }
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
                    g_lifecycleState = LifecycleState::Inactive;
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
#if defined(_WIN64)
                            if (_BitScanForward64(&idx, static_cast<unsigned long long>(mask)))
                            {
                                localIndex = static_cast<unsigned int>(idx);
                            }
#else
                            if (_BitScanForward(&idx, static_cast<unsigned long>(mask)))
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

                        auto threadIocp = std::make_unique<ctl::ctThreadIocp_shard>(
                            listening.get(),
                            static_cast<size_t>(g_configSettings->ShardWorkerCount),
                            std::move(workerAffinities),
                            static_cast<size_t>(g_configSettings->IocpBatchSize));

                        tempListeners.emplace_back(
                            std::make_unique<ctsMediaStreamServerListeningSocket>(std::move(listening), addr, std::move(threadIocp)));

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
                    auto threadIocp = std::make_unique<ctl::ctThreadIocp>(listening.get(), g_configSettings->pTpEnvironment);

                    tempListeners.emplace_back(
                        std::make_unique<ctsMediaStreamServerListeningSocket>(std::move(listening), addr, std::move(threadIocp)));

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

            auto newState = std::make_shared<ServerState>();
            {
                const auto lock = wil::AcquireSRWLockExclusive(&newState->m_socketVectorGuard);
                newState->m_listeningSockets = std::move(tempListeners);
            }

            // Publish fresh ServerState while still in LifecycleState::Initializing so early START
            // packets arriving on RecvCompletion are admitted by Start() while Initialize/Shutdown remain serialized.
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                g_finalListenerInfos.clear(); // trivially destructible entries; the previous epoch's stats are discarded
                g_state = newState;
                published = true;
            }

            // Initiate receives on all published listeners (safe: Initializing prevents concurrent mutation of m_listeningSockets).
            for (const auto& listener : newState->m_listeningSockets)
            {
                listener->InitiateRecv();
            }

            rollbackInit.release();
            newState.reset();
            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                g_lifecycleState = LifecycleState::Running;
            }
            WakeAllConditionVariable(&g_lifecycleCv);
        }

        [[nodiscard]] DWORD Initialize() noexcept
        {
            try
            {
                InitializeImpl();
                return NO_ERROR;
            }
            catch (...)
            {
                const DWORD error = ctsConfig::PrintThrownException();
                return (NO_ERROR != error) ? error : ERROR_GEN_FAILURE;
            }
        }

        // Preconditions: must NOT run on bounded pTpEnvironment or shard worker threads.
        // State transitions:
        // - Waits on g_lifecycleCv if Initializing; concurrent Shutdown() callers wait while ShuttingDown
        //   until Inactive; no-op if Inactive.
        // - Running -> ShuttingDown -> Inactive: moves g_state out under g_lifecycleLock, executes
        //   DrainAndTeardown(*localState, true) strictly outside g_lifecycleLock, then sets Inactive and
        //   wakes g_lifecycleCv.
        void Shutdown() noexcept
        {
            std::shared_ptr<ServerState> localState;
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
                if (LifecycleState::Inactive == g_lifecycleState)
                {
                    return;
                }
                localState = std::move(g_state);
                g_lifecycleState = LifecycleState::ShuttingDown;
            }

            if (localState)
            {
                DrainAndTeardown(*localState, true);
                localState.reset();
            }

            {
                const auto lock = wil::AcquireSRWLockExclusive(&g_lifecycleLock);
                g_lifecycleState = LifecycleState::Inactive;
            }
            WakeAllConditionVariable(&g_lifecycleCv);
        }

        std::vector<ListenerInfo> GetListenerInfos() noexcept
        {
            try
            {
                if (const auto admitted = TryAdmitCaller(false))
                {
                    const auto lock = wil::AcquireSRWLockShared(&admitted.m_state->m_socketVectorGuard);
                    std::vector<ListenerInfo> infos;
                    infos.reserve(admitted.m_state->m_listeningSockets.size());
                    size_t shardIndex = 0;
                    for (const auto& listener : admitted.m_state->m_listeningSockets)
                    {
                        infos.push_back(ListenerInfo{
                            .ListeningAddress = listener->GetListeningAddress(),
                            .ConnectionCount = listener->GetConnectionCount(),
                            .ShardIndex = shardIndex++
                        });
                    }
                    return infos;
                }

                const auto lock = wil::AcquireSRWLockShared(&g_lifecycleLock);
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

            const auto admitted = TryAdmitCaller(false);
            if (!admitted)
            {
                THROW_WIN32_MSG(WSAECONNABORTED, "ctsMediaStreamServer is not running");
            }
            auto& state = *admitted.m_state;

            // Declared after admitted so sharedConnectedSocket destroys first (draining m_taskTimer
            // while m_callerGuard holds off listener teardown).
            std::shared_ptr<ctsMediaStreamServerConnectedSocket> sharedConnectedSocket;
            {
                const auto lockConnectedObject = wil::AcquireSRWLockExclusive(&state.m_socketVectorGuard);

                // find the matching connected_socket
                const auto foundSocket = std::ranges::find_if(
                    state.m_connectedSockets,
                    [&sharedSocket](const std::shared_ptr<ctsMediaStreamServerConnectedSocket>& connectedSocket) noexcept {
                        return sharedSocket->GetRemoteSockaddr() == connectedSocket->GetRemoteAddress();
                    }
                );

                if (foundSocket == std::end(state.m_connectedSockets))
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

            const auto admitted = TryAdmitCaller(false);
            if (!admitted)
            {
                sharedSocket->CompleteState(WSAECONNABORTED);
                return;
            }
            auto& state = *admitted.m_state;

            bool accepted = false;
            wil::network::socket_address localAddr;
            wil::network::socket_address remoteAddr;
            {
                const auto lockAwaitingObject = wil::AcquireSRWLockExclusive(&state.m_socketVectorGuard);
                if (state.m_awaitingEndpoints.empty())
                {
                    // just add it to our accepting sockets vector under the writer lock
                    state.m_acceptingSockets.push_back(weakSocket);
                }
                else
                {
                    auto waitingEndpoint = state.m_awaitingEndpoints.rbegin();

                    const auto existingSocket = std::ranges::find_if(
                        state.m_connectedSockets,
                        [&waitingEndpoint](const std::shared_ptr<ctsMediaStreamServerConnectedSocket>& connectedSocket) noexcept {
                            return waitingEndpoint->second == connectedSocket->GetRemoteAddress();
                        });

                    if (existingSocket != std::end(state.m_connectedSockets))
                    {
                        g_configSettings->UdpStatusDetails.m_duplicateFrames.Increment();
                        PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::accept_socket - socket with remote address %ws asked to be Started but was already established",
                            waitingEndpoint->second.format_complete_address().c_str());
                        // return early if this was a duplicate request: this can happen if there is latency or drops
                        // between the client and server as they attempt to negotiating starting a new stream
                        return;
                    }

                    const auto foundSocket = std::ranges::find_if(
                        state.m_listeningSockets,
                        [&waitingEndpoint](const std::unique_ptr<ctsMediaStreamServerListeningSocket>& listener) noexcept {
                            return listener->GetSocket() == waitingEndpoint->first;
                        });
                    CTS_FAIL_FAST_IF_MSG(
                        foundSocket == state.m_listeningSockets.end(),
                        "Could not find the socket (%Iu) in the waiting_endpoint from our listening sockets (%p)\n",
                        waitingEndpoint->first, &state.m_listeningSockets);

                    state.m_connectedSockets.emplace_back(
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
                    state.m_awaitingEndpoints.pop_back();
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
            const auto admitted = TryAdmitCaller(false);
            if (!admitted)
            {
                return;
            }
            auto& state = *admitted.m_state;

            // Declared after admitted so removedSocket destroys outside m_socketVectorGuard
            // while m_callerGuard holds off listener teardown.
            std::shared_ptr<ctsMediaStreamServerConnectedSocket> removedSocket;
            {
                const auto lockConnectedObject = wil::AcquireSRWLockExclusive(&state.m_socketVectorGuard);

                const auto foundSocket = std::ranges::find_if(
                    state.m_connectedSockets,
                    [&targetAddr](const std::shared_ptr<ctsMediaStreamServerConnectedSocket>& connectedSocket) noexcept {
                        return targetAddr == connectedSocket->GetRemoteAddress();
                    });

                if (foundSocket == std::end(state.m_connectedSockets))
                {
                    return;
                }

                removedSocket.swap(*foundSocket);
                state.m_connectedSockets.erase(foundSocket);
            }
        }

        // Processes an incoming client START datagram:
        // - Locking / Threading: admits during both Initializing and Running via TryAdmitCaller(true);
        //   deduplicates against m_connectedSockets and m_awaitingEndpoints under m_socketVectorGuard;
        //   completes any matched ctsSocket strictly outside m_socketVectorGuard.
        // - Bounded-queue invariant: if no accepting ctsSocket is waiting and m_awaitingEndpoints has
        //   reached c_maxAwaitingEndpoints (4096), drops the START packet and increments
        //   m_droppedAwaitingEndpoints (power-of-two rate-limited debug logging).
        void Start(SOCKET socket, const wil::network::socket_address& localAddr, const wil::network::socket_address& targetAddr)
        {
            // Admit during both Initializing (early START packets after InitiateRecv) and Running.
            const auto admitted = TryAdmitCaller(true);
            if (!admitted)
            {
                return;
            }
            auto& state = *admitted.m_state;

            // Declared after admitted so acceptedSocket destroys before m_callerGuard releases.
            std::shared_ptr<ctsSocket> acceptedSocket;
            {
                const auto lockAwaitingObject = wil::AcquireSRWLockExclusive(&state.m_socketVectorGuard);

                const auto existingSocket = std::ranges::find_if(
                    state.m_connectedSockets,
                    [&targetAddr](const std::shared_ptr<ctsMediaStreamServerConnectedSocket>& connectedSocket) noexcept {
                        return targetAddr == connectedSocket->GetRemoteAddress();
                    });
                if (existingSocket != std::end(state.m_connectedSockets))
                {
                    g_configSettings->UdpStatusDetails.m_duplicateFrames.Increment();
                    PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::start - socket with remote address %ws asked to be Started but was already in connected_sockets",
                        targetAddr.format_complete_address().c_str());
                    // return early if this was a duplicate request: this can happen if there is latency or drops
                    // between the client and server as they attempt to negotiating starting a new stream
                    return;
                }

                const auto awaitingEndpoint = std::ranges::find_if(
                    state.m_awaitingEndpoints,
                    [&targetAddr](const std::pair<SOCKET, wil::network::socket_address>& endpoint) noexcept {
                        return targetAddr == endpoint.second;
                    });
                if (awaitingEndpoint != std::end(state.m_awaitingEndpoints))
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
                while (!state.m_acceptingSockets.empty())
                {
                    auto weakInstance = *state.m_acceptingSockets.rbegin();
                    if (const auto sharedInstance = weakInstance.lock())
                    {
                        // 'move' the accepting socket to connected
                        state.m_connectedSockets.emplace_back(
                            std::make_shared<ctsMediaStreamServerConnectedSocket>(weakInstance, socket, targetAddr, ConnectedSocketIo));

                        PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::start - socket with remote address %ws added to connected_sockets",
                            targetAddr.format_complete_address().c_str());

                        // verify is successfully added to connected_sockets before popping off accepting_sockets
                        addToAwaiting = false;
                        state.m_acceptingSockets.pop_back();
                        acceptedSocket = sharedInstance;
                        break;
                    }
                    // discard expired weak_ptr entries
                    state.m_acceptingSockets.pop_back();
                }

                // if we didn't find a waiting connection to accept it, queue it for when one arrives later
                if (addToAwaiting)
                {
                    if (state.m_awaitingEndpoints.size() >= c_maxAwaitingEndpoints)
                    {
                        const uint64_t droppedCount =
                            state.m_droppedAwaitingEndpoints.fetch_add(1, std::memory_order_relaxed) + 1;
                        // Rate-limit diagnostics: log on the 1st drop and powers of two (1, 2, 4, 8, ...).
                        if ((droppedCount & (droppedCount - 1)) == 0)
                        {
                            PRINT_DEBUG_INFO(
                                L"\t\tctsMediaStreamServer::start - awaiting_endpoints at capacity (%zu); dropping START from %ws (total dropped: %llu)",
                                c_maxAwaitingEndpoints,
                                targetAddr.format_complete_address().c_str(),
                                droppedCount);
                        }
                        return;
                    }

                    PRINT_DEBUG_INFO(L"\t\tctsMediaStreamServer::start - socket with remote address %ws added to awaiting_endpoints",
                        targetAddr.format_complete_address().c_str());

                    // only queue it if we aren't already waiting on this address
                    state.m_awaitingEndpoints.emplace_back(socket, targetAddr);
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
