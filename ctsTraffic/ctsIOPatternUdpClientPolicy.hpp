#pragma once

// cpp headers
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <optional>
#include <span>
#include <tuple>
#include <utility>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsIOPatternUdp.h"

namespace ctsTraffic::details::pattern
{
//
// The UDP client media policy (behavior contract section 8): the START resend, the renderer timer loop, the
// receive classification and the frame accounting of the legacy ctsIoPatternMediaStreamClient. It holds no lock: the
// caller holds the socket lock around every entry point except Stop. Timers, callbacks and counters are reached only
// through the seams in ctsIOPatternUdp.h, so a fake clock and fake timers drive the whole policy.
//
// Q20: Stop closes legacy's teardown race. After Stop returns, no entry point arms a timer or sends a callback task.
//
struct ctsIoPatternUdpClientSettings
{
    // the 8-byte members precede the 4-byte members so none pads ahead of another
    int64_t m_finalFrame{0};
    int64_t m_bufferedFrames{0};
    uint32_t m_framesPerSecond{0};
    uint32_t m_frameSizeBytes{0};
    uint32_t m_maxDatagramBytes{0};
    // the number of receives the client keeps posted (legacy PrePostRecvs)
    uint32_t m_receivesToPost{0};
};

enum class ctsIoPatternUdpReceiveKind : uint8_t
{
    // a zero-byte receive after the stream finished (loopback artifact): ignored, not an error
    ZeroByteAfterFinish,
    // a zero-byte receive before the stream finished: ctsIoPatternUdpResult::TooFewBytes
    ZeroByte,
    // the datagram failed the framing validation: ctsIoPatternUdpResult::TooFewBytes
    Invalid,
    // the connection-ID datagram: the engine copies the ID out of the datagram
    ConnectionId,
    // a data datagram: the engine verifies the payload, then calls RecordData
    Data
};

template <ctsIoPatternUdpTimestampClock Clock>
class ctsIoPatternUdpClientMedia
{
public:
    ctsIoPatternUdpClientMedia(
        Clock clock,
        const ctsIoPatternUdpClientSettings& settings,
        ctsIoPatternUdpTimer& rendererTimer,
        ctsIoPatternUdpTimer& startTimer,
        ctsIoPatternUdpCallbackSink& sink,
        ctsIoPatternUdpFrameObserver& observer) :
        m_clock(clock),
        m_queue(settings.m_finalFrame, settings.m_bufferedFrames, settings.m_frameSizeBytes),
        m_schedule(clock, settings.m_framesPerSecond, m_queue.InitialBufferFrames()),
        m_rendererTimer(rendererTimer),
        m_startTimer(startTimer),
        m_sink(sink),
        m_observer(observer),
        m_recvLength(std::min(settings.m_frameSizeBytes, settings.m_maxDatagramBytes)),
        m_recvNeeded(settings.m_receivesToPost)
    {
    }

    ctsIoPatternUdpClientMedia(const ctsIoPatternUdpClientMedia&) = delete;
    ctsIoPatternUdpClientMedia& operator=(const ctsIoPatternUdpClientMedia&) = delete;
    ctsIoPatternUdpClientMedia(ctsIoPatternUdpClientMedia&&) = delete;
    ctsIoPatternUdpClientMedia& operator=(ctsIoPatternUdpClientMedia&&) = delete;

    // After Stop returns, the policy arms nothing and sends nothing. Safe to call without the lock. The caller then
    // cancels both timers and waits for their callbacks.
    void Stop() noexcept
    {
        m_stopped.store(true);
    }

    [[nodiscard]] bool Stopped() const noexcept
    {
        return m_stopped.load();
    }

    [[nodiscard]] bool Finished() const noexcept
    {
        return m_finished;
    }

    [[nodiscard]] const ctsIoPatternUdpFrameQueue& Queue() const noexcept
    {
        return m_queue;
    }

    [[nodiscard]] const ctsIoPatternUdpClientSchedule<Clock>& Schedule() const noexcept
    {
        return m_schedule;
    }

    [[nodiscard]] uint32_t ReceivesNeeded() const noexcept
    {
        return m_recvNeeded;
    }

    // Legacy GetNextTaskFromPattern. The first call records the base time and arms the START resend and renderer
    // timers. Returns the length of the receive to post, or nullopt when no receive is needed.
    [[nodiscard]] std::optional<uint32_t> NextReceiveLength() noexcept
    {
        if (!m_schedule.Started())
        {
            m_schedule.Start();
            ArmStartTimer();
            std::ignore = ArmRendererTimer(true);
        }

        if (m_recvNeeded > 0)
        {
            --m_recvNeeded;
            return m_recvLength;
        }
        return std::nullopt;
    }

    // Legacy Abort completion: the stream must have finished before the Abort task is returned.
    [[nodiscard]] bool AbortCompletedAfterFinish() const noexcept
    {
        return m_finished;
    }

    // Legacy CompleteTaskBackToPattern for a Recv, up to (not including) payload verification. A connection-ID
    // datagram also asks for the next receive.
    [[nodiscard]] ctsIoPatternUdpReceiveKind ClassifyReceive(std::span<const char> datagram) noexcept
    {
        if (datagram.empty())
        {
            if (m_finished)
            {
                return ctsIoPatternUdpReceiveKind::ZeroByteAfterFinish;
            }
            m_observer.PrintError(L"ctsIOPatternMediaStreamClient received a zero-byte datagram");
            return ctsIoPatternUdpReceiveKind::ZeroByte;
        }

        switch (ctsIoPatternUdpFraming::Classify(datagram))
        {
            case ctsIoPatternUdpDatagramKind::Invalid:
                m_observer.PrintError(L"ctsIoPatternMediaStreamClient received an invalid datagram trying to parse the protocol header");
                return ctsIoPatternUdpReceiveKind::Invalid;

            case ctsIoPatternUdpDatagramKind::ConnectionId:
                ++m_recvNeeded;
                return ctsIoPatternUdpReceiveKind::ConnectionId;

            case ctsIoPatternUdpDatagramKind::Data:
                return ctsIoPatternUdpReceiveKind::Data;
        }
        return ctsIoPatternUdpReceiveKind::Invalid;
    }

    // The payload failed verification: legacy returns without asking for another receive.
    // Otherwise a verified data datagram is recorded here (legacy CompleteTaskBackToPattern after verification).
    // Returns true when the datagram was the final frame (the caller ends the statistics).
    [[nodiscard]] bool RecordData(std::span<const char> datagram) noexcept
    {
        ctsIoPatternUdpDataHeader header;
        CTS_FAIL_FAST_IF_MSG(
            !ctsIoPatternUdpFraming::TryDecodeDataHeader(datagram, header),
            "ctsIoPatternUdpClientMedia::RecordData requires a validated data datagram (%zu bytes)", datagram.size());

        const auto completedBytes = static_cast<uint32_t>(datagram.size());
        m_observer.AddBitsReceived(static_cast<int64_t>(completedBytes) * 8LL);

        auto finalFrame = false;
        switch (m_queue.RecordDatagram(
            header.m_sequenceNumber, completedBytes, header.m_qpc, header.m_qpf, m_clock.Qpc(), m_clock.Qpf()))
        {
            case ctsIoPatternUdpRecordResult::BeyondFinalFrame:
            case ctsIoPatternUdpRecordResult::OutsideWindow:
                m_observer.IncrementFrames(ctsIoPatternUdpFrameCounter::Error);
                break;

            case ctsIoPatternUdpRecordResult::RecordedFinalFrame:
                finalFrame = true;
                break;

            case ctsIoPatternUdpRecordResult::Recorded:
                break;
        }

        ++m_recvNeeded;
        return finalFrame;
    }

    // The START resend timer fired (legacy StartCallback).
    void OnStartTimer() noexcept
    {
        if (m_finished || m_stopped.load())
        {
            return;
        }

        if (!m_queue.ReceivedBufferedFrames())
        {
            ArmStartTimer();
            m_sink.SendStart();
        }
    }

    // One iteration of the legacy renderer timer loop (TimerCallback). The engine takes the lock for each iteration.
    // Returns true when the loop is over: the next timer is armed, or the stream finished, or the policy stopped.
    [[nodiscard]] bool RendererStep() noexcept
    {
        if (m_finished || m_stopped.load())
        {
            return true;
        }

        const auto tick = m_schedule.Tick(m_queue.Head().m_sequenceNumber, m_queue.FinalFrame());
        if (tick.m_renderHead)
        {
            if (!m_queue.ReceivedBufferedFrames())
            {
                m_observer.PrintError(
                    L"ctsIOPatternMediaStreamClient - issuing a FATALABORT to close the connection - have received nothing from the server");
                m_observer.AddDroppedFrames(m_queue.FinalFrame());
                m_finished = true;
                m_sink.SendFatalAbort();
                return false;
            }

            RenderHead();
        }

        if (m_queue.Head().m_sequenceNumber <= m_queue.FinalFrame())
        {
            return ArmRendererTimer(false);
        }

        m_finished = true;
        m_sink.SendAbort();
        return false;
    }

    // The whole renderer timer callback without the lock handoff between iterations.
    void OnRendererTimer() noexcept
    {
        auto done = false;
        while (!done)
        {
            done = RendererStep();
        }
    }

private:
    void ArmStartTimer() noexcept
    {
        if (!m_stopped.load())
        {
            m_startTimer.Arm(m_schedule.StartResendDelayMs());
        }
    }

    // true when the timer was armed
    [[nodiscard]] bool ArmRendererTimer(bool initial) noexcept
    {
        if (m_stopped.load())
        {
            return false;
        }

        const auto delayMs = m_schedule.NextRendererDelayMs(initial);
        if (!delayMs.has_value())
        {
            return false;
        }
        m_rendererTimer.Arm(*delayMs);
        return true;
    }

    void RenderHead() noexcept
    {
        const auto result = m_queue.RenderHead();
        switch (result.m_outcome)
        {
            case ctsIoPatternUdpRenderOutcome::Successful:
                m_observer.IncrementFrames(ctsIoPatternUdpFrameCounter::Successful);
                break;

            case ctsIoPatternUdpRenderOutcome::Dropped:
                m_observer.IncrementFrames(ctsIoPatternUdpFrameCounter::Dropped);
                break;

            case ctsIoPatternUdpRenderOutcome::Duplicate:
                m_observer.IncrementFrames(ctsIoPatternUdpFrameCounter::Duplicate);
                break;
        }

        if (result.m_printJitter)
        {
            m_observer.PrintJitter(result.m_current, result.m_previous);
        }
    }

    // empty for the production clock, so it takes no space; a test clock may carry state
    [[msvc::no_unique_address]] Clock m_clock;
    ctsIoPatternUdpFrameQueue m_queue;
    ctsIoPatternUdpClientSchedule<Clock> m_schedule;
    ctsIoPatternUdpTimer& m_rendererTimer;
    ctsIoPatternUdpTimer& m_startTimer;
    ctsIoPatternUdpCallbackSink& m_sink;
    ctsIoPatternUdpFrameObserver& m_observer;
    uint32_t m_recvLength;
    uint32_t m_recvNeeded;
    bool m_finished{false};
    std::atomic<bool> m_stopped{false};
};
} // namespace ctsTraffic::details::pattern
