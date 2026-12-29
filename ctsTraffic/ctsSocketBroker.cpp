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
#include <algorithm>
#include <memory>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsSocketState.h"
// wil headers
#include <wil/stl.h>
#include <wil/resource.h>

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic
{
ctsSocketBrokerCounts ctsSocketBrokerCounts::FromConfig() noexcept
{
    if (g_configSettings->AcceptFunction)
    {
        // server 'accept' settings: only the total and pending accepts are throttled
        return {g_configSettings->ServerExitLimit, g_configSettings->AcceptLimit, MAXULONGLONG, MAXUINT32};
    }

    // client 'connect' settings
    const ULONGLONG totalConnections = g_configSettings->Iterations == MAXULONGLONG
                                           ? MAXULONGLONG
                                           : g_configSettings->Iterations * static_cast<ULONGLONG>(g_configSettings->ConnectionLimit);
    return {totalConnections, g_configSettings->ConnectionLimit, g_configSettings->ConnectionLimit, g_configSettings->ConnectionThrottleLimit};
}

void ctsSocketBrokerCounts::OnCreated() noexcept
{
    CTS_FAIL_FAST_IF_MSG(
        !CanCreate(),
        "ctsSocketBrokerCounts::OnCreated - created a socket beyond the configured limits (remaining %llu, pending %u, active %u)",
        m_remaining, m_pending, m_active);
    --m_remaining;
    ++m_pending;
}

void ctsSocketBrokerCounts::OnConnected() noexcept
{
    CTS_FAIL_FAST_IF_MSG(
        m_pending == 0,
        "ctsSocketBrokerCounts::OnConnected - pending == 0 (active == %u)", m_active);
    --m_pending;
    ++m_active;
}

void ctsSocketBrokerCounts::OnClosed(bool wasActive) noexcept
{
    if (wasActive)
    {
        CTS_FAIL_FAST_IF_MSG(
            m_active == 0,
            "ctsSocketBrokerCounts::OnClosed - active == 0 (pending == %u)", m_pending);
        --m_active;
    }
    else
    {
        CTS_FAIL_FAST_IF_MSG(
            m_pending == 0,
            "ctsSocketBrokerCounts::OnClosed - pending == 0 (active == %u)", m_active);
        --m_pending;
    }
}

ctsSocketBroker::ctsSocketBroker()
{
    // create our manual-reset notification event
    m_doneEvent.create(wil::EventOptions::ManualReset, nullptr);
}

ctsSocketBroker::~ctsSocketBroker() noexcept
{
    {
        // Enforce the owner contract (see ctsSocketBroker.h): once started, the owner must call Shutdown()
        // before releasing the last reference. Otherwise the last reference can be dropped on a child
        // callback (FinishClosing / RefreshSockets) and the Shutdown() below would wait on itself.
        const auto lock = m_lock.lock();
        CTS_FAIL_FAST_IF_MSG(
            m_started && !m_shutdown,
            "ctsSocketBroker destroyed after Start() without an explicit Shutdown() (this == %p)", this);
    }

    // never-started brokers still release the refresh queue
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

    // move the entire socket pool (both live [0, m_socketCounts.Live()) and closed-pending-reap
    // [m_socketCounts.Live(), size())) out under m_lock, then explicitly shut down every child
    // outside m_lock while socketPool still owns it so no callback thread can drop
    // the last reference to ctsSocketState or ctsSocket
    std::vector<std::shared_ptr<ctsSocketState>> socketPool;
    {
        const auto lock = m_lock.lock();
        CTS_FAIL_FAST_IF_MSG(
            !m_tempRemovedObjects.empty(),
            "ctsSocketBroker::Shutdown - m_tempRemovedObjects must be empty after queue cancel (size == %zu)",
            m_tempRemovedObjects.size());
        socketPool = std::move(m_socketPool);
        m_socketPool.clear();
        // m_socketCounts is left as-is: every broker entry point is a no-op once m_shutdown is set
        for (const auto& socketState : socketPool)
        {
            if (socketState)
            {
                socketState->m_brokerPoolIndex = ctsSocketState::c_invalidBrokerPoolIndex;
            }
        }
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

// Precondition: m_socketCounts.CanCreate(). Strong guarantee: if this throws, no broker state has changed.
_Requires_lock_held_(m_lock)
void ctsSocketBroker::AddSocketLocked()
{
    CTS_FAIL_FAST_IF_MSG(
        !m_tempRemovedObjects.empty() && !m_tpFlatQueue.IsRunningInQueue(),
        "ctsSocketBroker::AddSocketLocked - m_tempRemovedObjects must be empty outside RefreshSockets (size == %zu)",
        m_tempRemovedObjects.size());

    // Reserve m_tempRemovedObjects before mutating broker state so RefreshSockets() reaping is noexcept and allocation-free.
    const size_t requiredCapacity = m_socketPool.size() + 1;
    if (m_tempRemovedObjects.capacity() < requiredCapacity)
    {
        m_tempRemovedObjects.reserve((std::max)(m_socketPool.capacity(), requiredCapacity));
    }

    auto newSocket = std::make_shared<ctsSocketState>(shared_from_this());
    m_socketPool.push_back(std::move(newSocket));

    // Remaining steps are strictly noexcept; maintain [0, m_socketCounts.Live()) live | [m_socketCounts.Live(), size()) closed.
    const size_t newIndex = m_socketCounts.Live();
    if (newIndex < m_socketPool.size() - 1)
    {
        m_socketPool[newIndex].swap(m_socketPool.back());
    }
    m_socketPool[newIndex]->m_brokerPoolIndex = newIndex;
    m_socketCounts.OnCreated();
    m_socketPool[newIndex]->Start();
}

_Requires_lock_held_(m_lock)
void ctsSocketBroker::ScheduleRefreshLocked() noexcept
{
    // A refresh is needed to signal completion, to reap closed sockets, or to create more sockets.
    const bool needsRefresh =
        m_socketCounts.IsComplete() ||
        m_socketPool.size() > m_socketCounts.Live() ||
        (m_socketCounts.CanCreate() && !m_doneEvent.is_signaled());
    if (needsRefresh && !SubmitRefreshWork())
    {
        EndRunIfStalledLocked();
    }
}

// Called after a refresh could not be submitted or failed to create sockets. With live sockets,
// their next InitiatingIo()/Closing() schedules a retry. With none, nothing ever will, so end the
// run (signal m_doneEvent) rather than leave the owner waiting in Wait() forever.
_Requires_lock_held_(m_lock)
void ctsSocketBroker::EndRunIfStalledLocked() const noexcept
{
    if (!m_shutdown && m_socketCounts.Live() == 0 && !m_doneEvent.is_signaled())
    {
        if (!m_socketCounts.IsComplete())
        {
            ctsConfig::PrintErrorInfo(
                L"ctsSocketBroker could not create more sockets and none remain open - ending with %llu connections not attempted",
                m_socketCounts.Remaining());
        }
        m_doneEvent.SetEvent();
    }
}

// Separated from ScheduleRefreshLocked() because MSVC PREfast emits false-positive C28251
// when a lambda expression appears directly inside a _Requires_lock_held_-annotated member function.
// No "already queued" flag is needed: the Flat queue coalesces submissions, replacing a queued
// (not yet started) refresh in place. A submit while RefreshSockets() is running queues exactly one
// follow-up run, so state changes made after the running refresh released m_lock are never lost.
// Returns false only after Shutdown() has canceled the queue, or if allocation failed.
bool ctsSocketBroker::SubmitRefreshWork() noexcept
{
    return m_tpFlatQueue.submit([this]() noexcept { RefreshSockets(); });
}

void ctsSocketBroker::Start()
{
    // must always guard access to the vector
    const auto lock = m_lock.lock();
    if (m_shutdown)
    {
        return;
    }
    CTS_FAIL_FAST_IF_MSG(
        m_started,
        "ctsSocketBroker::Start must only be called once (this == %p)", this);
    CTS_FAIL_FAST_IF_MSG(
        !m_tempRemovedObjects.empty(),
        "ctsSocketBroker::Start - m_tempRemovedObjects must be empty on entry (size == %zu)",
        m_tempRemovedObjects.size());
    m_started = true;

    PRINT_DEBUG_INFO(
        L"\t\tStarting broker: total connections remaining (0x%llx), pending limit (0x%x)\n",
        m_socketCounts.Remaining(), m_socketCounts.PendingLimit());

    // only loop to pending_limit (respecting ConnectionThrottleLimit for outbound connections)
    while (m_socketCounts.CanCreate())
    {
        AddSocketLocked();
    }

    // normally a no-op; signals completion when no connections were configured at all
    ScheduleRefreshLocked();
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

    m_socketCounts.OnConnected();
    ScheduleRefreshLocked();
}

//
// SocketState is indicating the socket is now 'closed'
// Update pending or active counts (depending on prior state) under guard
// and partition the closing socket into the closed-pending-reap tail in O(1)
//
void ctsSocketBroker::Closing(bool wasActive, _In_opt_ ctsSocketState* closingSocket) noexcept
{
    const auto lock = m_lock.lock();
    if (m_shutdown)
    {
        return;
    }

    CTS_FAIL_FAST_IF_MSG(
        nullptr == closingSocket,
        "ctsSocketBroker::Closing - closingSocket must not be null (this == %p)", this);

    const size_t liveSocketCount = m_socketCounts.Live();
    const size_t closingIndex = closingSocket->m_brokerPoolIndex;
    CTS_FAIL_FAST_IF_MSG(
        closingIndex >= liveSocketCount || m_socketPool[closingIndex].get() != closingSocket,
        "ctsSocketBroker::Closing - invalid closingSocket %p (index %zu, live count %zu, pool size %zu)",
        closingSocket, closingIndex, liveSocketCount, m_socketPool.size());

    m_socketCounts.OnClosed(wasActive);

    const size_t lastLiveIndex = m_socketCounts.Live();
    if (closingIndex != lastLiveIndex)
    {
        m_socketPool[closingIndex].swap(m_socketPool[lastLiveIndex]);
        m_socketPool[closingIndex]->m_brokerPoolIndex = closingIndex;
    }
    closingSocket->m_brokerPoolIndex = ctsSocketState::c_invalidBrokerPoolIndex;

    ScheduleRefreshLocked();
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
// Queue callback to scavenge closed sockets in O(closed) time (noexcept, zero allocation)
// Then refresh sockets that should be created anew
//
void ctsSocketBroker::RefreshSockets() noexcept try
{
    auto exiting = false;
    try
    {
        const auto lock = m_lock.lock();
        if (m_shutdown)
        {
            return;
        }

        CTS_FAIL_FAST_IF_MSG(
            !m_tempRemovedObjects.empty(),
            "ctsSocketBroker::RefreshSockets - m_tempRemovedObjects must be empty on entry (size == %zu)",
            m_tempRemovedObjects.size());

        exiting = m_socketCounts.IsComplete();
        if (exiting)
        {
            // IsComplete() guarantees m_socketCounts.Live() == 0, so the entire pool is closed-pending-reap.
            m_tempRemovedObjects.swap(m_socketPool);
        }
        else
        {
            const size_t liveSocketCount = m_socketCounts.Live();
            if (m_socketPool.size() > liveSocketCount)
            {
                const size_t closedCount = m_socketPool.size() - liveSocketCount;
                CTS_FAIL_FAST_IF_MSG(
                    m_tempRemovedObjects.capacity() < closedCount,
                    "ctsSocketBroker::RefreshSockets - m_tempRemovedObjects capacity (%zu) < closedCount (%zu)",
                    m_tempRemovedObjects.capacity(), closedCount);

                for (size_t i = liveSocketCount; i < m_socketPool.size(); ++i)
                {
                    m_tempRemovedObjects.push_back(std::move(m_socketPool[i]));
                }
                m_socketPool.resize(liveSocketCount);
            }

            if (!m_doneEvent.is_signaled())
            {
                // don't spin up more if the user asked to shut down
                // catch up to the expected # of pended connections
                while (m_socketCounts.CanCreate())
                {
                    AddSocketLocked();
                }
            }
        }
    }
    catch (...)
    {
        // AddSocketLocked() threw (it leaves broker state unchanged): end the run if nothing can retry
        ctsConfig::PrintThrownException();
        const auto lock = m_lock.lock();
        EndRunIfStalledLocked();
    }

    for (const auto& socketState : m_tempRemovedObjects)
    {
        if (socketState)
        {
            socketState->Shutdown();
        }
    }

    m_tempRemovedObjects.clear();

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
