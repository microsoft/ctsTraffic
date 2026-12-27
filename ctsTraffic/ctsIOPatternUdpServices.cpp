/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <algorithm>
#include <cstdint>
#include <exception>
#include <limits>
#include <memory>
#include <utility>
// os headers
#include <Windows.h>
// ctl headers
#ifdef _DEBUG
#include <ctFailfast.hpp>
#endif
// project headers
#include "ctsConfig.h"
#include "ctsIOPatternUdpServices.h"
#include "ctsSocket.h"
// wil headers always included last
#include <wil/result.h>
#include <wil/win32_helpers.h>
#include <wil/network.h>

namespace ctsTraffic::details::pattern
{
namespace
{
#ifdef _DEBUG
    thread_local uint32_t t_udpTimerCallbackDepth = 0;

    class CallbackDepthGuard final
    {
    public:
        CallbackDepthGuard() noexcept
        {
            ++t_udpTimerCallbackDepth;
        }

        ~CallbackDepthGuard() noexcept
        {
            --t_udpTimerCallbackDepth;
        }

        CallbackDepthGuard(const CallbackDepthGuard&) = delete;
        CallbackDepthGuard& operator=(const CallbackDepthGuard&) = delete;
        CallbackDepthGuard(CallbackDepthGuard&&) = delete;
        CallbackDepthGuard& operator=(CallbackDepthGuard&&) = delete;
    };
#endif

    [[nodiscard]] ctsConfig::JitterFrameEntry ToConfigJitterEntry(const ctsIoPatternUdpFrameEntry& entry) noexcept
    {
        ctsConfig::JitterFrameEntry result{};
        result.m_bytesReceived = entry.m_bytesReceived;
        result.m_sequenceNumber = entry.m_sequenceNumber;
        result.m_senderQpc = entry.m_senderQpc;
        result.m_senderQpf = entry.m_senderQpf;
        result.m_receiverQpc = entry.m_receiverQpc;
        result.m_receiverQpf = entry.m_receiverQpf;
        result.m_estimatedTimeInFlightMs = entry.m_estimatedTimeInFlightMs;
        return result;
    }
} // namespace

ctsIoPatternUdpThreadpoolTimer::ctsIoPatternUdpThreadpoolTimer(ctsIoPatternUdpTimerCallback_t timerCallback, _In_opt_ PTP_CALLBACK_ENVIRON tpEnvironment) :
    m_lock(ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock),
    m_timerCallback(std::move(timerCallback))
{
    THROW_WIN32_IF(ERROR_INVALID_PARAMETER, !m_timerCallback);
    m_timer.reset(CreateThreadpoolTimer(TimerCallback, this, tpEnvironment));
    THROW_LAST_ERROR_IF(!m_timer);
}

ctsIoPatternUdpThreadpoolTimer::~ctsIoPatternUdpThreadpoolTimer() noexcept
{
    CancelAndWait();
}

void ctsIoPatternUdpThreadpoolTimer::Arm(int64_t delayMs) noexcept
{
    const auto lock = m_lock.lock();
    if (m_canceled || !m_timer)
    {
        return;
    }

    constexpr int64_t c_oneMillisecond{wil::filetime_duration::one_millisecond};
    constexpr int64_t c_maxDelayMs = (std::numeric_limits<int64_t>::max)() / c_oneMillisecond;
    const int64_t clampedDelayMs = std::clamp<int64_t>(delayMs, 0LL, c_maxDelayMs);

    FILETIME dueTime{};
    if (clampedDelayMs > 0)
    {
        dueTime = wil::filetime::from_int64(-clampedDelayMs * c_oneMillisecond);
    }

    SetThreadpoolTimer(m_timer.get(), &dueTime, 0, 0);
}

void ctsIoPatternUdpThreadpoolTimer::Disarm() noexcept
{
    const auto lock = m_lock.lock();
    m_canceled = true;
    if (m_timer)
    {
        SetThreadpoolTimer(m_timer.get(), nullptr, 0, 0);
    }
}

void ctsIoPatternUdpThreadpoolTimer::CancelAndWait() noexcept
{
#ifdef _DEBUG
    CTS_FAIL_FAST_IF_MSG(
        t_udpTimerCallbackDepth != 0,
        "ctsIoPatternUdpThreadpoolTimer::CancelAndWait called from inside a UDP timer callback");
#endif

    Disarm();
    if (m_timer)
    {
        WaitForThreadpoolTimerCallbacks(m_timer.get(), TRUE);
    }
}

void NTAPI ctsIoPatternUdpThreadpoolTimer::TimerCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER) noexcept
{
    auto* const self = static_cast<ctsIoPatternUdpThreadpoolTimer*>(context);
    if (!self)
    {
        return;
    }

    {
        const auto lock = self->m_lock.lock();
        if (self->m_canceled)
        {
            return;
        }
    }

    if (self->m_timerCallback)
    {
#ifdef _DEBUG
        const CallbackDepthGuard guard;
#endif
        self->m_timerCallback();
    }
}

void ctsIoPatternUdpProductionServices::AddBitsReceived(int64_t bits) noexcept
{
    if (ctsConfig::g_configSettings)
    {
        ctsConfig::g_configSettings->UdpStatusDetails.m_bitsReceived.Add(bits);
    }
}

void ctsIoPatternUdpProductionServices::IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept
{
    if (!ctsConfig::g_configSettings)
    {
        return;
    }

    auto& details = ctsConfig::g_configSettings->UdpStatusDetails;
    switch (counter)
    {
        case ctsIoPatternUdpFrameCounter::Successful:
            details.m_successfulFrames.Increment();
            break;

        case ctsIoPatternUdpFrameCounter::Dropped:
            details.m_droppedFrames.Increment();
            break;

        case ctsIoPatternUdpFrameCounter::Duplicate:
            details.m_duplicateFrames.Increment();
            break;

        case ctsIoPatternUdpFrameCounter::Error:
            details.m_errorFrames.Increment();
            break;
    }
}

void ctsIoPatternUdpProductionServices::AddDroppedFrames(int64_t frames) noexcept
{
    if (ctsConfig::g_configSettings)
    {
        ctsConfig::g_configSettings->UdpStatusDetails.m_droppedFrames.Add(frames);
    }
}

void ctsIoPatternUdpProductionServices::PrintJitter(
    const ctsIoPatternUdpFrameEntry& current,
    const ctsIoPatternUdpFrameEntry& previous) noexcept
{
    const auto currentEntry = ToConfigJitterEntry(current);
    const auto previousEntry = ToConfigJitterEntry(previous);
    ctsConfig::PrintJitterUpdate(currentEntry, previousEntry);
}

void ctsIoPatternUdpProductionServices::PrintError(_In_opt_z_ const wchar_t* text) noexcept
{
    ctsConfig::PrintErrorInfo(L"%ws", text ? text : L"");
}

std::unique_ptr<ctsIoPatternUdpTimer> ctsIoPatternUdpProductionServices::CreateTimer(ctsIoPatternUdpTimerCallback_t timerCallback)
{
    THROW_WIN32_IF(ERROR_INVALID_PARAMETER, !timerCallback);
    const auto tpEnvironment = ctsConfig::g_configSettings ? ctsConfig::g_configSettings->pTpEnvironment : nullptr;
    return std::make_unique<ctsIoPatternUdpThreadpoolTimer>(std::move(timerCallback), tpEnvironment);
}

ctsIoPatternUdpSocketLock ctsIoPatternUdpProductionServices::AcquireSocketLock(const std::weak_ptr<ctsSocket>& parent) noexcept
{
    if (auto shared = parent.lock())
    {
        auto lock = shared->AcquireLock();
        return ctsIoPatternUdpSocketLock{std::move(shared), std::move(lock)};
    }
    return {};
}

void ctsIoPatternUdpProductionServices::PrintConnectionResults(
    const wil::network::socket_address& localAddr,
    const wil::network::socket_address& remoteAddr,
    uint32_t error,
    const ctsUdpStatistics& stats) noexcept
{
    ctsConfig::PrintConnectionResults(localAddr, remoteAddr, error, stats);
}

ctsIoPatternUdpServices& ctsIoPatternUdpDefaultServices() noexcept
{
    static ctsIoPatternUdpProductionServices s_services;
    return s_services;
}
} // namespace ctsTraffic::details::pattern
