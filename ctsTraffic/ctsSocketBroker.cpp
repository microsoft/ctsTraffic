/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// parent header
#include "ctsSocketBroker.h"
// cpp headers
#include <memory>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
// wil headers
#include <wil/stl.h>
#include <wil/resource.h>
// project headers
#include "ctsConfig.h"
#include "ctsSocketState.h"

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic
{
ctsSocketBroker::ctsSocketBroker()
{
    if (g_configSettings->AcceptFunction)
    {
        // server 'accept' settings
        m_totalConnectionsRemaining = g_configSettings->ServerExitLimit;
        m_pendingLimit = g_configSettings->AcceptLimit;
    }
    else
    {
        // client 'connect' settings
        if (g_configSettings->Iterations == MAXULONGLONG)
        {
            m_totalConnectionsRemaining = MAXULONGLONG;
        }
        else
        {
            m_totalConnectionsRemaining = g_configSettings->Iterations * static_cast<ULONGLONG>(g_configSettings->ConnectionLimit);
        }
        m_pendingLimit = g_configSettings->ConnectionLimit;
    }

    // make sure pending_limit cannot be larger than total_connections_remaining
    if (m_pendingLimit > m_totalConnectionsRemaining)
    {
        m_pendingLimit = static_cast<uint32_t>(m_totalConnectionsRemaining);
    }

    // create our manual-reset notification event
    m_doneEvent.create(wil::EventOptions::ManualReset, nullptr);
}

ctsSocketBroker::~ctsSocketBroker() noexcept
{
    Shutdown();
}

void ctsSocketBroker::Shutdown() noexcept
{
    // first signal the done event to stop work
    m_doneEvent.SetEvent();

    auto alreadyShutdown = false;
    {
        const auto lock = m_lock.lock();
        if (m_shutdown)
        {
            alreadyShutdown = true;
        }
        else
        {
            m_shutdown = true;
        }
    }

    if (alreadyShutdown)
    {
        m_shutdownComplete.wait();
        return;
    }

    const auto signalComplete = wil::scope_exit([this]() noexcept { m_shutdownComplete.SetEvent(); });

    // next stop the TP if anything is running or queued
    m_tpFlatQueue.cancel();

    // move the socket pool out under m_lock, then explicitly shut down every child
    // outside m_lock while socketPool still owns it so no callback thread can drop
    // the last reference to ctsSocketState or ctsSocket
    std::vector<std::shared_ptr<ctsSocketState>> socketPool;
    {
        const auto lock = m_lock.lock();
        socketPool = std::move(m_socketPool);
    }

    for (const auto& socketState : socketPool)
    {
        if (socketState)
        {
            socketState->Shutdown();
        }
    }

    // now delete all children outside m_lock, guaranteeing they stop processing
    socketPool.clear();
}

void ctsSocketBroker::Start()
{
    PRINT_DEBUG_INFO(
        L"\t\tStarting broker: total connections remaining (0x%llx), pending limit (0x%x)\n",
        m_totalConnectionsRemaining, m_pendingLimit);

    // must always guard access to the vector
    const auto lock = m_lock.lock();
    if (m_shutdown)
    {
        return;
    }

    // only loop to pending_limit
    while (m_totalConnectionsRemaining > 0 && m_pendingSockets < m_pendingLimit)
    {
        // for outgoing connections, limit to ConnectionThrottleLimit
        // - to prevent killing the box with DPCs with too many concurrent connect attempts
        // checking first since TimerCallback might have already established connections
        if (!g_configSettings->AcceptFunction &&
            m_pendingSockets >= g_configSettings->ConnectionThrottleLimit)
        {
            break;
        }

        m_socketPool.push_back(make_shared<ctsSocketState>(shared_from_this()));
        (*m_socketPool.rbegin())->Start();
        ++m_pendingSockets;
        --m_totalConnectionsRemaining;
    }
}

//
// SocketState is indicating the socket is now 'connected'
// - and will be pumping IO
// Update pending and active counts under guard
//
void ctsSocketBroker::InitiatingIo() noexcept
{
    const auto lock = m_lock.lock();
    if (m_shutdown)
    {
        return;
    }

    CTS_FAIL_FAST_IF_MSG(
        m_pendingSockets == 0,
        "ctsSocketBroker::initiating_io - About to decrement pending_sockets, but pending_sockets == 0 (active_sockets == %u)",
        m_activeSockets);

    --m_pendingSockets;
    ++m_activeSockets;

    m_tpFlatQueue.submit([this] { RefreshSockets(); });
}

//
// SocketState is indicating the socket is now 'closed'
// Update pending or active counts (depending on prior state) under guard
//
void ctsSocketBroker::Closing(bool wasActive) noexcept
{
    const auto lock = m_lock.lock();
    if (m_shutdown)
    {
        return;
    }

    if (wasActive)
    {
        CTS_FAIL_FAST_IF_MSG(
            m_activeSockets == 0,
            "ctsSocketBroker::closing - About to decrement active_sockets, but active_sockets == 0 (pending_sockets == %u)",
            m_pendingSockets);
        --m_activeSockets;
    }
    else
    {
        CTS_FAIL_FAST_IF_MSG(
            m_pendingSockets == 0,
            "ctsSocketBroker::closing - About to decrement pending_sockets, but pending_sockets == 0 (active_sockets == %u)",
            m_activeSockets);
        --m_pendingSockets;
    }

    m_tpFlatQueue.submit([this] { RefreshSockets(); });
}

bool ctsSocketBroker::Wait(DWORD milliseconds) const noexcept
{
    HANDLE arWait[2]{m_doneEvent.get(), g_configSettings->CtrlCHandle};

    auto fReturn = false;
    switch (WaitForMultipleObjects(2, arWait, FALSE, milliseconds))
    {
        // we are done with our sockets, or user hit ctrl-c
        // - in either case we need to tell the caller to exit
        case WAIT_OBJECT_0:
        case WAIT_OBJECT_0 + 1:
            fReturn = true;
            break;

        case WAIT_TIMEOUT:
            fReturn = false;
            break;

        default:
            FAIL_FAST_MSG(
                "ctsSocketBroker - WaitForMultipleObjects(%p) failed [%lu]",
                arWait, GetLastError());
    }
    return fReturn;
}

//
// Timer callback to scavenge any closed sockets
// Then refresh sockets that should be created anew
//
void ctsSocketBroker::RefreshSockets() noexcept try
{
    // removedObjects will delete the closed objects outside the broker lock
    std::vector<std::shared_ptr<ctsSocketState>> removedObjects;

    auto exiting = false;
    try
    {
        const auto lock = m_lock.lock();
        if (m_shutdown)
        {
            return;
        }

        exiting = 0 == m_totalConnectionsRemaining &&
                  0 == m_pendingSockets &&
                  0 == m_activeSockets;

        if (exiting)
        {
            removedObjects = std::move(m_socketPool);
        }
        else
        {
            std::erase_if(m_socketPool, [&](const auto& socketPoolEntry) {
                if (ctsSocketState::InternalState::Closed == socketPoolEntry->GetCurrentState())
                {
                    removedObjects.emplace_back(std::move(socketPoolEntry));
                    return true;
                }
                return false;
            });

            if (!m_doneEvent.is_signaled())
            {
                // don't spin up more if the user asked to shut down
                // catch up to the expected # of pended connections
                while (m_pendingSockets < m_pendingLimit && m_totalConnectionsRemaining > 0)
                {
                    // not throttling the server accepting sockets based off total # of connections (pending + active)
                    // - only throttling total connections for outgoing connections
                    if (!g_configSettings->AcceptFunction)
                    {
                        // ReSharper disable once CppRedundantParentheses
                        if ((m_pendingSockets + m_activeSockets) >= g_configSettings->ConnectionLimit)
                        {
                            break;
                        }
                        // throttle pending connection attempts as specified
                        if (m_pendingSockets >= g_configSettings->ConnectionThrottleLimit)
                        {
                            break;
                        }
                    }

                    m_socketPool.push_back(make_shared<ctsSocketState>(shared_from_this()));
                    (*m_socketPool.rbegin())->Start();
                    ++m_pendingSockets;
                    --m_totalConnectionsRemaining;
                }
            }
        }
    }
    catch (...)
    {
        ctsConfig::PrintThrownException();
    }

    for (const auto& socketState : removedObjects)
    {
        if (socketState)
        {
            socketState->Shutdown();
        }
    }

    removedObjects.clear();

    if (exiting)
    {
        SetEvent(m_doneEvent.get());
    }
}
catch (...)
{
    ctsConfig::PrintThrownException();
}
} // namespace
