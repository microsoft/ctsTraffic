/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <concepts>
#include <cstdint>
#include <optional>
#include <utility>
// ctl headers
#include <ctFailfast.hpp>
#include <ctTimer.hpp>

namespace ctsTraffic::details::pattern
{
//
// UDP timing decisions behind an injectable clock (behavior contract section 8). Pure logic: the schedule decides when
// the next timer is due and what the renderer does at that time; arming a threadpool timer is a separate seam
// (ctsIOPatternUdp.h).
//
template <typename Clock>
concept ctsIoPatternUdpClock = requires(Clock& clock) {
    { clock.NowMs() } -> std::convertible_to<int64_t>;
};

// a clock that can also stamp received datagrams with the raw performance counter and its frequency (the jitter inputs)
template <typename Clock>
concept ctsIoPatternUdpTimestampClock = ctsIoPatternUdpClock<Clock> && requires(Clock& clock) {
    { clock.Qpc() } -> std::convertible_to<int64_t>;
    { clock.Qpf() } -> std::convertible_to<int64_t>;
};

// the production clock: milliseconds from the performance counter, as legacy's ctTimer::snap_qpc_as_msec.
// The members are intentionally non-static, even though this clock is stateless: the policies hold the clock by value
// and call it through an instance (m_clock.NowMs()), so this production clock mirrors the stateful test clocks that
// satisfy the same concepts. Making them static gains nothing (the empty object and calls inline away).
// ReSharper disable CppMemberFunctionMayBeStatic
struct ctsIoPatternUdpQpcClock
{
    [[nodiscard]] int64_t NowMs() const noexcept
    {
        return ctl::ctTimer::snap_qpc_as_msec();
    }

    [[nodiscard]] int64_t Qpc() const noexcept
    {
        LARGE_INTEGER qpc{};
        QueryPerformanceCounter(&qpc);
        return qpc.QuadPart;
    }

    [[nodiscard]] int64_t Qpf() const noexcept
    {
        return ctl::ctTimer::snap_qpf();
    }
};
// ReSharper restore CppMemberFunctionMayBeStatic

// Legacy only re-arms the renderer timer when the next frame is due more than this many milliseconds away; otherwise
// the timer callback loops and renders the next frame at once.
inline constexpr int64_t c_udpMinimumTimerDelayMs = 2;
// the START resend period is one frame period plus this many milliseconds
inline constexpr int64_t c_udpStartResendExtraMs = 500;

// What the renderer timer callback does for one tick (legacy TimerCallback, before it touches the frame queue)
struct ctsIoPatternUdpRendererTick
{
    // true when the head frame must be rendered now (the buffer has filled and frames remain)
    bool m_renderHead{false};
};

// The client's renderer and START-resend timing (legacy ctsIoPatternMediaStreamClient).
template <ctsIoPatternUdpClock Clock>
class ctsIoPatternUdpClientSchedule // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    ctsIoPatternUdpClientSchedule(Clock clock, uint32_t framesPerSecond, int64_t initialBufferFrames) :
        m_clock(std::move(clock)),
        m_frameRateMsPerFrame(1000.0 / static_cast<double>(framesPerSecond)),
        m_initialBufferFrames(initialBufferFrames),
        m_timerWheelOffsetFrames(initialBufferFrames)
    {
        CTS_FAIL_FAST_IF_MSG(0 == framesPerSecond, "ctsIoPatternUdpClientSchedule requires a nonzero frame rate");
    }

    // the first InitiateIo of the pattern records the base time (legacy GetNextTaskFromPattern)
    void Start() noexcept
    {
        m_baseTimeMs = m_clock.NowMs();
        m_started = true;
    }

    [[nodiscard]] bool Started() const noexcept
    {
        return m_started;
    }

    [[nodiscard]] int64_t BaseTimeMs() const noexcept
    {
        return m_baseTimeMs;
    }

    [[nodiscard]] int64_t WheelOffsetFrames() const noexcept
    {
        return m_timerWheelOffsetFrames;
    }

    // delay before the START resend timer fires: one frame period plus 500 ms
    [[nodiscard]] int64_t StartResendDelayMs() const noexcept
    {
        return static_cast<int64_t>(m_frameRateMsPerFrame) + c_udpStartResendExtraMs;
    }

    // Delay in milliseconds until the renderer timer should fire, or nullopt when it must not be armed because the next
    // frame is due within 2 ms (the caller then runs the next tick at once). The first call passes initial = true and always
    // arms; its delay may be negative if the base time is already past.
    [[nodiscard]] std::optional<int64_t> NextRendererDelayMs(bool initial) const noexcept
    {
        const auto delayMs =
            m_baseTimeMs +
            static_cast<int64_t>(static_cast<double>(m_timerWheelOffsetFrames) * m_frameRateMsPerFrame) -
            m_clock.NowMs();
        if (initial || delayMs > c_udpMinimumTimerDelayMs)
        {
            return delayMs;
        }
        return std::nullopt;
    }

    // One renderer tick: advances the wheel; the head frame is rendered once the initial buffer has filled and the head
    // sequence number is still within the stream.
    ctsIoPatternUdpRendererTick Tick(int64_t headSequenceNumber, int64_t finalFrame) noexcept
    {
        ++m_timerWheelOffsetFrames;
        return {m_timerWheelOffsetFrames >= m_initialBufferFrames && headSequenceNumber <= finalFrame};
    }

private:
    // empty for the production clock, so it takes no space; a test clock may carry state
    [[msvc::no_unique_address]] Clock m_clock;
    double m_frameRateMsPerFrame;
    int64_t m_initialBufferFrames;
    int64_t m_timerWheelOffsetFrames;
    int64_t m_baseTimeMs{0};
    bool m_started{false};
};

// The server's frame pacing (legacy ctsIoPatternMediaStreamServer::GetNextTaskFromPattern).
template <ctsIoPatternUdpClock Clock>
class ctsIoPatternUdpServerSchedule
{
public:
    ctsIoPatternUdpServerSchedule(Clock clock, uint32_t framesPerSecond) :
        m_clock(std::move(clock)),
        m_framesPerSecond(framesPerSecond)
    {
        CTS_FAIL_FAST_IF_MSG(0 == framesPerSecond, "ctsIoPatternUdpServerSchedule requires a nonzero frame rate");
    }

    // records the base time (legacy IdSent state)
    void Start() noexcept
    {
        m_baseTimeMs = m_clock.NowMs();
    }

    [[nodiscard]] int64_t BaseTimeMs() const noexcept
    {
        return m_baseTimeMs;
    }

    // Offset to put in the Send task of the frame: base + frame * 1000 / fps - now. Legacy numbers frames from 1, so
    // the first frame waits one frame period (Q23).
    [[nodiscard]] int64_t FrameOffsetMs(uint32_t frameNumber) const noexcept
    {
        return m_baseTimeMs + static_cast<int64_t>(frameNumber) * 1000LL / static_cast<int64_t>(m_framesPerSecond) - m_clock.NowMs();
    }

private:
    Clock m_clock;
    uint32_t m_framesPerSecond; // NOLINT(clang-diagnostic-padded): padding is the minimum for this member order
    int64_t m_baseTimeMs{0};
};
} // namespace ctsTraffic::details::pattern
