/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstdint>
#include <functional>
#include <memory>
// os headers
#include <Windows.h>
// project headers
#include "ctsIOPatternUdp.h"
// wil headers always included last
#include <wil/resource.h>
#include <wil/network.h>

namespace ctsTraffic::details::pattern
{
// A one-shot threadpool timer. The callback-only form runs on the process threadpool environment from ctsConfig; the
// two-argument form names the environment explicitly (nullptr is the default process threadpool).
class ctsIoPatternUdpThreadpoolTimer final
{
public:
    explicit ctsIoPatternUdpThreadpoolTimer(ctsIoPatternUdpTimerCallback_t timerCallback);
    ctsIoPatternUdpThreadpoolTimer(ctsIoPatternUdpTimerCallback_t timerCallback, _In_opt_ PTP_CALLBACK_ENVIRON tpEnvironment);
    ~ctsIoPatternUdpThreadpoolTimer() noexcept;

    ctsIoPatternUdpThreadpoolTimer(const ctsIoPatternUdpThreadpoolTimer&) = delete;
    ctsIoPatternUdpThreadpoolTimer& operator=(const ctsIoPatternUdpThreadpoolTimer&) = delete;
    ctsIoPatternUdpThreadpoolTimer(ctsIoPatternUdpThreadpoolTimer&&) = delete;
    ctsIoPatternUdpThreadpoolTimer& operator=(ctsIoPatternUdpThreadpoolTimer&&) = delete;

    void Arm(int64_t delayMs) noexcept;
    void DisarmPermanently() noexcept;
    void CancelAndWait() noexcept;

private:
    static void NTAPI TimerCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER) noexcept;

    wil::critical_section m_lock;
    ctsIoPatternUdpTimerCallback_t m_timerCallback;
    // Immutable handle value after construction; destroyed after CancelAndWait drains callbacks.
    wil::unique_threadpool_timer m_timer;
    _Guarded_by_(m_lock) bool m_canceled{ false };
};

// The production Services for the UDP engines: a stateless set of static members over ctsConfig, the process
// threadpool and ctsSocket. It is never instantiated.
class ctsIoPatternUdpProductionServices final
{
public:
    ctsIoPatternUdpProductionServices() = delete;

    using Timer = ctsIoPatternUdpThreadpoolTimer;

    static void AddBitsReceived(int64_t bits) noexcept;
    static void IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept;
    static void AddDroppedFrames(int64_t frames) noexcept;
    static void PrintJitter(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry& previous) noexcept;
    static void PrintError(_In_opt_z_ const wchar_t* text) noexcept;

    [[nodiscard]] static ctsIoPatternUdpSocketLock AcquireSocketLock(const std::weak_ptr<ctsSocket>& parent) noexcept;
    static void PrintConnectionResults(
        const wil::network::socket_address& localAddr,
        const wil::network::socket_address& remoteAddr,
        uint32_t error,
        const ctsUdpStatistics& stats) noexcept;
};

static_assert(ctsIoPatternUdpServicesType<ctsIoPatternUdpProductionServices>);
} // namespace ctsTraffic::details::pattern
