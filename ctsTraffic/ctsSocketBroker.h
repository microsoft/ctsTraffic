/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstddef>
#include <cstdint>
#include <vector>
#include <memory>
// os headers
#include <Windows.h>
// project headers
#include "ctsConfig.h"
#include "ctsSocketState.h"
#include "ctThreadpoolQueue.hpp"
// wil headers
#include <wil/resource.h>

namespace ctsTraffic
{
//
// Connection-count bookkeeping for ctsSocketBroker. Every socket the broker creates moves through:
//   OnCreated()   : remaining--, pending++   (precondition: CanCreate())
//   OnConnected() : pending--,   active++    (fails fast if pending == 0)
//   OnClosed(wasActive) : pending-- or active-- (fails fast on underflow)
// Limits are snapshotted at construction (FromConfig() reads ctsConfig::g_configSettings), so the
// object is a plain value type. Not thread-safe: the owning broker calls it only under its m_lock.
// Invariant: Live() == pending + active, and Live() <= every configured limit.
//
class ctsSocketBrokerCounts
{
public:
    // Server: total = ServerExitLimit, pending limit = AcceptLimit, no connection/throttle limits.
    // Client: total = Iterations * ConnectionLimit (or unlimited), pending limit = ConnectionLimit,
    //         live sockets capped at ConnectionLimit and pending sockets at ConnectionThrottleLimit.
    static ctsSocketBrokerCounts FromConfig() noexcept;

    ctsSocketBrokerCounts(ULONGLONG totalConnections, uint32_t pendingLimit, ULONGLONG liveLimit, uint32_t throttleLimit) noexcept :
     m_remaining{ totalConnections },
        m_liveLimit{ liveLimit },
        // the pending limit can never usefully exceed the total number of connections
        m_pendingLimit{ totalConnections < pendingLimit ? static_cast<uint32_t>(totalConnections) : pendingLimit },
        m_throttleLimit{ throttleLimit }
    {
    }

    [[nodiscard]] size_t Live() const noexcept
    {
        return static_cast<size_t>(m_pending) + m_active;
    }

    [[nodiscard]] ULONGLONG Remaining() const noexcept
    {
        return m_remaining;
    }

    [[nodiscard]] uint32_t PendingLimit() const noexcept
    {
        return m_pendingLimit;
    }

    // true if another socket may be created now
    [[nodiscard]] bool CanCreate() const noexcept
    {
        return m_remaining > 0 &&
            m_pending < m_pendingLimit &&
            m_pending < m_throttleLimit &&
            Live() < m_liveLimit;
    }

    // true once every connection has been created and has closed
    [[nodiscard]] bool IsComplete() const noexcept
    {
        return 0 == m_remaining && 0 == Live();
    }

    void OnCreated() noexcept;
    void OnConnected() noexcept;
    void OnClosed(bool wasActive) noexcept;

private:
    ULONGLONG m_remaining = 0ULL;
    ULONGLONG m_liveLimit = 0ULL;
    uint32_t m_pendingLimit = 0UL;
    uint32_t m_throttleLimit = 0UL;
    uint32_t m_pending = 0UL;
    uint32_t m_active = 0UL;
};

//
// Lifecycle contract (owner = the code that created the shared_ptr, e.g. wmain):
// 1. make_shared<ctsSocketBroker>() -> Start() exactly once (Start uses shared_from_this()).
// 2. Wait() any number of times, from the owner thread.
// 3. Shutdown() explicitly from the owner thread (never from a threadpool callback), BEFORE
//    releasing the owner's reference.
// 4. Release the reference.
// Why step 3 is mandatory: child continuations (ctsSocketState::FinishClosing, RefreshSockets)
// briefly hold strong references. If the owner's reference is dropped first, the last reference
// can be released on one of those callbacks, and ~ctsSocketBroker -> Shutdown() would then wait on
// the very callback it is running on (self-deadlock). The destructor therefore FAILS FAST if Start()
// ran without a prior Shutdown(); its own Shutdown() call only covers the never-started case.
//
class ctsSocketBroker : public std::enable_shared_from_this<ctsSocketBroker>
{
public:
    // only the constructor can throw
    ctsSocketBroker();
    ~ctsSocketBroker() noexcept;

    // Preconditions: owned by std::shared_ptr; called once.
    void Start();
    // Idempotent and safe for concurrent callers (late callers block until the first completes).
    // Postconditions: m_doneEvent signaled; refresh queue cancelled and drained; every child
    // ctsSocketState::Shutdown() has returned and the pool is released. Must not be called from a
    // broker/socket threadpool callback (see lifecycle contract above).
    void Shutdown() noexcept;

    // methods that the child ctsSocketState objects will invoke when they change state
    // - InitiatingIo: a pending socket became active (pending--, active++).
    // - Closing: socket finished; wasActive selects which counter is decremented and closingSocket
    //   is partitioned into the closed-pending-reap tail in O(1). Conditionally schedules a refresh.
    // Both are no-ops once Shutdown() has started. Otherwise closingSocket must be non-null and
    // a live socket owned by this broker (fails fast if not); it may be null only after Shutdown().
    void InitiatingIo() noexcept;
    void Closing(bool wasActive, _In_opt_ ctsSocketState* closingSocket) noexcept;

    // Returns true once all connections completed, Shutdown() was called (both signal m_doneEvent),
    // or the user hit Ctrl-C (ctsConfig CtrlCHandle); false on timeout. Does NOT imply children have
    // drained - call Shutdown() for that.
    bool Wait(DWORD milliseconds) const noexcept;

    // not copyable
    ctsSocketBroker(const ctsSocketBroker&) = delete;
    ctsSocketBroker& operator=(const ctsSocketBroker&) = delete;
    ctsSocketBroker(ctsSocketBroker&&) = delete;
    ctsSocketBroker& operator=(ctsSocketBroker&&) = delete;

private:
    _Requires_lock_held_(m_lock) void AddSocketLocked();
    _Requires_lock_held_(m_lock) void ScheduleRefreshLocked() noexcept;
    _Requires_lock_held_(m_lock) void EndRunIfStalledLocked() const noexcept;
    bool SubmitRefreshWork() noexcept;
    void RefreshSockets() noexcept;

    // CS to guard access to the vector socket_pool
    wil::critical_section m_lock{ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock};
    // notification event when we're done
    wil::unique_event_nothrow m_doneEvent;
    // notification event signaled when Shutdown() has finished draining
    wil::unique_event m_shutdownComplete{wil::EventOptions::ManualReset};
    // Partitioned pool of owned ctsSocketState instances (guarded by m_lock):
    // - [0, m_socketCounts.Live()): live sockets with socket->m_brokerPoolIndex == index
    // - [m_socketCounts.Live(), m_socketPool.size()): closed sockets pending reap with c_invalidBrokerPoolIndex
    // m_brokerPoolIndex is a position, not a pointer, so vector reallocation never invalidates it.
    // Only these sites move or remove elements, and each one keeps the index invariant:
    // - AddSocketLocked(): push_back, then swap the new socket into slot Live() (the displaced
    //   element is closed, so its invalid index stays correct); sets the new socket's index.
    // - Closing(): swaps the closing socket with the last live slot; updates the moved live socket's
    //   index and invalidates the closing socket's index.
    // - RefreshSockets(): only truncates the closed tail (resize(Live()) or swap when Live() == 0).
    // - Shutdown(): moves the whole pool out and invalidates every index.
    // Must be shared_ptr since ctsSocketState derives from enable_shared_from_this.
    _Guarded_by_(m_lock) std::vector<std::shared_ptr<ctsSocketState>> m_socketPool{};
    // Pre-reserved reusable buffer for closed sockets removed from m_socketPool.
    // Invariant: capacity() >= m_socketPool.size(), maintained by AddSocketLocked() (under m_lock)
    // reserving before each pool growth, so RefreshSockets() reaping never allocates.
    // Synchronization contract: only the single-threaded m_tpFlatQueue RefreshSockets() worker
    // touches its contents (populated under m_lock, drained and cleared strictly outside m_lock
    // before returning); guaranteed empty after m_tpFlatQueue.cancel() in Shutdown().
    std::vector<std::shared_ptr<ctsSocketState>> m_tempRemovedObjects{};
    // pending / active / remaining connection counts and their configured limits
    _Guarded_by_(m_lock) ctsSocketBrokerCounts m_socketCounts{ctsSocketBrokerCounts::FromConfig()};
    _Guarded_by_(m_lock) bool m_started = false;
    _Guarded_by_(m_lock) bool m_shutdown = false;

    ctl::ctThreadpoolQueue<ctl::ctThreadpoolGrowthPolicy::Flat> m_tpFlatQueue; // NOLINT(clang-diagnostic-padded): padding is the minimum for this member order
};
} // namespace
