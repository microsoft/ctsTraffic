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
class ctsIoPatternUdpThreadpoolTimer final : public ctsIoPatternUdpTimer
{
public:
    explicit ctsIoPatternUdpThreadpoolTimer(ctsIoPatternUdpTimerCallback_t timerCallback, _In_opt_ PTP_CALLBACK_ENVIRON tpEnvironment = nullptr);
    ~ctsIoPatternUdpThreadpoolTimer() noexcept override;

    ctsIoPatternUdpThreadpoolTimer(const ctsIoPatternUdpThreadpoolTimer&) = delete;
    ctsIoPatternUdpThreadpoolTimer& operator=(const ctsIoPatternUdpThreadpoolTimer&) = delete;
    ctsIoPatternUdpThreadpoolTimer(ctsIoPatternUdpThreadpoolTimer&&) = delete;
    ctsIoPatternUdpThreadpoolTimer& operator=(ctsIoPatternUdpThreadpoolTimer&&) = delete;

    void Arm(int64_t delayMs) noexcept override;
    void Disarm() noexcept override;
    void CancelAndWait() noexcept override;

private:
    static void NTAPI TimerCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER) noexcept;

    wil::critical_section m_lock;
    ctsIoPatternUdpTimerCallback_t m_timerCallback;
    // Immutable handle value after construction; destroyed after CancelAndWait drains callbacks.
    wil::unique_threadpool_timer m_timer;
    _Guarded_by_(m_lock) bool m_canceled{ false };
};

class ctsIoPatternUdpProductionServices final : public ctsIoPatternUdpServices
{
public:
    void AddBitsReceived(int64_t bits) noexcept override;
    void IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept override;
    void AddDroppedFrames(int64_t frames) noexcept override;
    void PrintJitter(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry& previous) noexcept override;
    void PrintError(_In_opt_z_ const wchar_t* text) noexcept override;

    [[nodiscard]] std::unique_ptr<ctsIoPatternUdpTimer> CreateTimer(ctsIoPatternUdpTimerCallback_t timerCallback) override;
    [[nodiscard]] ctsIoPatternUdpSocketLock AcquireSocketLock(const std::weak_ptr<ctsSocket>& parent) noexcept override;
    void PrintConnectionResults(
        const wil::network::socket_address& localAddr,
        const wil::network::socket_address& remoteAddr,
        uint32_t error,
        const ctsUdpStatistics& stats) noexcept override;
};

[[nodiscard]] ctsIoPatternUdpServices& ctsIoPatternUdpDefaultServices() noexcept;
} // namespace ctsTraffic::details::pattern
