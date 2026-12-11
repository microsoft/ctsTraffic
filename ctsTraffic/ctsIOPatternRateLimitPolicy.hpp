/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// ctl headers
#include <ctTimer.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsIOTask.hpp"

namespace ctsTraffic
{
using ctsIOPatternRateLimitThrottle = struct ctsIOPatternRateLimitThrottle_t;
using ctsIOPatternRateLimitDontThrottle = struct ctsIOPatternRateLimitDontThrottle_t;
using ctsIOPatternRateLimitBurst = struct ctsIOPatternRateLimitBurst_t;

template <typename Protocol>
struct ctsIOPatternRateLimitPolicy
{
    void update_time_offset(ctsTask&, uint32_t bufferSize) noexcept = delete;
};


///
/// ctsIOPatternRateLimitDontThrottle
///
template <>
struct ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitDontThrottle>
{
    // ReSharper disable once CppMemberFunctionMayBeStatic
    void update_time_offset(ctsTask&, uint32_t) const noexcept
    {
        // no-op
    }
};

///
/// ctsIOPatternRateLimitThrottle
///
/// Reproduces the legacy ctsIoPattern rate limiting (ctsIOPattern.cpp ctor and the
/// RateLimit branch of CreateNewTask) exactly, including its quirks.
/// post-parity PP14: the exact legacy algorithm was chosen for parity (Q1)
///
template <>
struct ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>
{
private:
    // Declaration order is load-bearing (matches legacy ctsIOPattern.h): the budget is
    // computed (GetTcpBytesPerSecond() may sample a random value) before the clock is sampled.
    // (bytes/sec) * (1 sec/1000 ms) * (x ms/Quantum) == (bytes/quantum)
    const int64_t m_bytesSendingPerQuantum{
        ctsConfig::GetTcpBytesPerSecond() * ctsConfig::g_configSettings->TcpBytesPerSecondPeriod / 1000LL};
    int64_t m_bytesSendingThisQuantum{0};
    int64_t m_quantumStartTimeMs{ctl::ctTimer::snap_qpc_as_msec()};

public:
    void update_time_offset(ctsTask& task, uint32_t bufferSize) noexcept
    {
        if (task.m_ioAction != ctsTaskAction::Send)
        {
            return;
        }

        task.m_timeOffsetMilliseconds = 0LL;
        // a zero or negative budget means the send is not paced
        if (m_bytesSendingPerQuantum > 0)
        {
            const auto currentTimeMs(ctl::ctTimer::snap_qpc_as_msec());
            // the period is read on every call, as legacy does
            const int64_t quantumPeriodMs{ctsConfig::g_configSettings->TcpBytesPerSecondPeriod};
            if (m_bytesSendingThisQuantum < m_bytesSendingPerQuantum)
            {
                m_bytesSendingThisQuantum += bufferSize;

                // only adjust the quantum start time if we skipped into a new quantum
                // (meaning the previous quantum had not filled the max bytes for that quantum)
                if (currentTimeMs > m_quantumStartTimeMs + quantumPeriodMs)
                {
                    // move the quantum start time to the quantum we are actually in,
                    // then reduce the bytes counted this quantum by the quantums skipped (not below zero)
                    const auto quantumsSkippedSinceLastSend = (currentTimeMs - m_quantumStartTimeMs) / quantumPeriodMs;
                    m_quantumStartTimeMs += quantumsSkippedSinceLastSend * quantumPeriodMs;

                    const auto bytesToAdjust = m_bytesSendingPerQuantum * quantumsSkippedSinceLastSend;
                    if (bytesToAdjust > m_bytesSendingThisQuantum)
                    {
                        m_bytesSendingThisQuantum = 0;
                    }
                    else
                    {
                        m_bytesSendingThisQuantum -= bytesToAdjust;
                    }
                }
            }
            else
            {
                // have sent at least a full quantum: see how many future quantums are already filled
                const auto quantumAheadToSchedule = m_bytesSendingThisQuantum / m_bytesSendingPerQuantum;
                const auto msForQuantumsToSkip = (quantumAheadToSchedule - 1) * quantumPeriodMs;

                // carry forward the bytes beyond the filled quantums, then add the bytes about to be sent
                m_bytesSendingThisQuantum -= m_bytesSendingPerQuantum * quantumAheadToSchedule;
                m_bytesSendingThisQuantum += bufferSize;

                // delay to the end of this quantum (only if still inside it), plus any quantums to skip
                if (currentTimeMs < m_quantumStartTimeMs + quantumPeriodMs)
                {
                    task.m_timeOffsetMilliseconds = m_quantumStartTimeMs + quantumPeriodMs - currentTimeMs;
                }
                task.m_timeOffsetMilliseconds += msForQuantumsToSkip;
                PRINT_DEBUG_INFO(L"\t\tctsIOPattern : delaying the next send due to RateLimit (%llu ms)\n", task.m_timeOffsetMilliseconds);

                // move the quantum start time to the next quantum in which the IO will complete
                m_quantumStartTimeMs += msForQuantumsToSkip + quantumPeriodMs;
            }
        }
    }
};

///
/// ctsIOPatternRateLimitBurst
///
/// Reproduces the legacy ctsIoPattern BurstCount/BurstDelay pacing (ctsIOPattern.cpp ctor and the
/// BurstCount branch of CreateNewTask) exactly: the send that brings the counter to 0 is itself
/// delayed. Legacy takes this branch only when the rate budget is not positive; choosing this
/// policy over Throttle is the caller's job. Callers must also not pass a send that legacy does not
/// pace (control sends, or a send while the RIO send-ID pool is exhausted).
///
template <>
struct ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitBurst>
{
private:
    // legacy samples the rate budget for every pattern, which can consume a random value for a
    // rate range, so the sample is drawn here too and discarded
    [[maybe_unused]] const int64_t m_unusedBytesPerSecond{ctsConfig::GetTcpBytesPerSecond()};
    // the count is re-armed from the live config; the delay is the copy taken at construction
    std::optional<uint32_t> m_burstCount{ctsConfig::g_configSettings->BurstCount};
    const std::optional<uint32_t> m_burstDelay{ctsConfig::g_configSettings->BurstDelay};

public:
    void update_time_offset(ctsTask& task, uint32_t) noexcept
    {
        if (task.m_ioAction != ctsTaskAction::Send)
        {
            return;
        }

        task.m_timeOffsetMilliseconds = 0LL;
        if (m_burstCount.has_value())
        {
            if (m_burstCount.value() == 0)
            {
                m_burstCount = ctsConfig::g_configSettings->BurstCount;
            }

            m_burstCount = m_burstCount.value() - 1;
            if (m_burstCount.value() == 0)
            {
                task.m_timeOffsetMilliseconds = m_burstDelay.value();
                PRINT_DEBUG_INFO(L"\t\tctsIOPattern : delaying the next send due to BurstDelay (%llu ms)\n", task.m_timeOffsetMilliseconds);
            }
        }
    }
};
}
