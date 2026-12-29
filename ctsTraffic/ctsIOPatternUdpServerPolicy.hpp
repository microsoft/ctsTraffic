#pragma once

// cpp headers
#include <cstdint>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsIOPatternUdp.h"

namespace ctsTraffic::details::pattern
{
//
// The UDP server media policy (behavior contract section 8): the connection-ID-then-frames state machine of the legacy
// ctsIoPatternMediaStreamServer. It holds no lock (the caller holds the socket lock) and reaches the clock and the
// byte counter only through the Clock template parameter and the frame observer, so a fake clock drives it.
//
enum class ctsIoPatternUdpServerStep : uint8_t
{
    // nothing to send now
    None,
    // send the connection-ID datagram (an untracked task built on a receive slot's buffer)
    SendConnectionId,
    // send one frame (a tracked task) after m_timeOffsetMs
    SendFrame
};

struct ctsIoPatternUdpServerNext
{
    ctsIoPatternUdpServerStep m_step{ctsIoPatternUdpServerStep::None};
    // meaningful for SendFrame: base + frame * 1000 / fps - now (Q23: frames are numbered from 1)
    int64_t m_timeOffsetMs{0}; // NOLINT(clang-diagnostic-padded): padding is the minimum for this member order
};

template <ctsIoPatternUdpClock Clock, ctsIoPatternUdpFrameObserverType Observer>
class ctsIoPatternUdpServerMedia // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    ctsIoPatternUdpServerMedia(Clock clock, uint32_t framesPerSecond, uint32_t frameSizeBytes, Observer& observer) :
        m_schedule(clock, framesPerSecond),
        m_observer(observer),
        m_frameSizeBytes(frameSizeBytes)
    {
        CTS_FAIL_FAST_IF_MSG(0 == frameSizeBytes, "ctsIoPatternUdpServerMedia requires a nonzero frame size");
    }

    ctsIoPatternUdpServerMedia(const ctsIoPatternUdpServerMedia&) = delete;
    ctsIoPatternUdpServerMedia& operator=(const ctsIoPatternUdpServerMedia&) = delete;
    ctsIoPatternUdpServerMedia(ctsIoPatternUdpServerMedia&&) = delete;
    ctsIoPatternUdpServerMedia& operator=(ctsIoPatternUdpServerMedia&&) = delete;

    [[nodiscard]] uint32_t CurrentFrame() const noexcept
    {
        return m_currentFrame;
    }

    [[nodiscard]] int64_t BaseTimeMs() const noexcept
    {
        return m_schedule.BaseTimeMs();
    }

    // legacy GetNextTaskFromPattern
    [[nodiscard]] ctsIoPatternUdpServerNext Next() noexcept
    {
        ctsIoPatternUdpServerNext next;
        switch (m_state)
        {
            case State::NotStarted:
                m_state = State::IdSent;
                next.m_step = ctsIoPatternUdpServerStep::SendConnectionId;
                return next;

            case State::IdSent:
                m_schedule.Start();
                m_state = State::IoStarted;
                [[fallthrough]];

            case State::IoStarted:
                if (m_currentFrameRequested < m_frameSizeBytes)
                {
                    next.m_step = ctsIoPatternUdpServerStep::SendFrame;
                    next.m_timeOffsetMs = m_schedule.FrameOffsetMs(m_currentFrame);
                    m_currentFrameRequested += m_frameSizeBytes;
                }
                return next;
        }
        return next;
    }

    // legacy CompleteTaskBackToPattern: the connection-ID send is not frame data
    void Completed(bool connectionIdTask, uint32_t transferredBytes) noexcept
    {
        if (connectionIdTask)
        {
            return;
        }

        m_observer.AddBitsReceived(static_cast<int64_t>(transferredBytes) * 8LL);

        m_currentFrameCompleted += transferredBytes;
        if (m_currentFrameCompleted == m_frameSizeBytes)
        {
            ++m_currentFrame;
            m_currentFrameRequested = 0;
            m_currentFrameCompleted = 0;
        }
    }

private:
    enum class State : uint8_t
    {
        NotStarted,
        IdSent,
        IoStarted
    };

    ctsIoPatternUdpServerSchedule<Clock> m_schedule;
    Observer& m_observer;
    uint32_t m_frameSizeBytes;
    uint32_t m_currentFrameRequested{0};
    uint32_t m_currentFrameCompleted{0};
    uint32_t m_currentFrame{1};
    State m_state{State::NotStarted};
};
} // namespace ctsTraffic::details::pattern
