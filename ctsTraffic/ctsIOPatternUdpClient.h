#pragma once

// cpp headers
#include <algorithm>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <tuple>
#include <utility>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsIOPatternUdp.h"
#include "ctsIOPatternUdpBase.h"
#include "ctsIOPatternUdpClientPolicy.hpp"

namespace ctsTraffic
{
//
// The UDP client engine (refactor plan, "UDP engine plan"): the policy-composed replacement for the legacy
// ctsIoPatternMediaStreamClient.
//
// It receives the server's frames, accounts for them in the frame queue and renders them on the renderer timer. Its timers
// reach the socket lock through Services::AcquireSocketLock, one lock per timer iteration, and invoke the
// registered out-of-band callback strictly outside ctsSocket::m_lock.
//
// Services supplies the Timer type, the observer methods and the socket lock; Clock supplies the timestamps. Both are
// template parameters, so no per-frame or per-timer call is virtual.
//
template <
    details::pattern::ctsIoPatternUdpServicesType Services,
    details::pattern::ctsIoPatternUdpTimestampClock Clock = details::pattern::ctsIoPatternUdpQpcClock>
class ctsIoPatternUdpClient final : public details::pattern::ctsIoPatternUdpBase<Services>
{
    using Base = details::pattern::ctsIoPatternUdpBase<Services>;
    using Timer = typename Services::Timer;

    // the out-of-band actions the media policy requests; each queues a task that the timer callback delivers outside the lock
    class Sink final
    {
    public:
        explicit Sink(ctsIoPatternUdpClient& engine) noexcept :
            m_engine(engine)
        {
        }

        void SendStart() const noexcept
        {
            ctsTask task;
            task.m_ioAction = ctsTaskAction::Send;
            task.m_bufferType = ctsTask::BufferType::Static;
            task.SetSendBuffer("START");
            task.m_bufferLength = details::pattern::c_udpFramingStartBytes;
            task.m_trackIo = false;
            m_engine.QueueCallbackTask(task);
        }

        void SendAbort() const noexcept
        {
            ctsTask task;
            task.m_ioAction = ctsTaskAction::Abort;
            m_engine.QueueCallbackTask(task);
        }

        void SendFatalAbort() const noexcept
        {
            ctsTask task;
            task.m_ioAction = ctsTaskAction::FatalAbort;
            m_engine.QueueCallbackTask(task);
        }

    private:
        ctsIoPatternUdpClient& m_engine;
    };

    using MediaPolicy = details::pattern::ctsIoPatternUdpClientMedia<Clock, Timer, Sink, typename Base::StatsObserver>;

    using Base::m_buffer;
    using Base::m_callback;
    using Base::m_observer;
    using Base::m_services;
    using Base::m_statistics;
    using Base::m_status;
    using Base::AcquireIoPatternLock;
    using Base::AnyBytesTransferred;
    using Base::BeginCompletion;
    using Base::EndCompletion;
    using Base::EndStatistics;
    using Base::StartStatistics;

public:
    // verifyPayload: legacy ShouldVerifyBuffers: compare every received payload with the send pattern at offset 0
    // Throws ERROR_INVALID_DATA when the frame queue cannot hold the buffered frames.
    ctsIoPatternUdpClient(
        Services& services,
        const ctsIoPatternSharedBuffers& shared,
        const details::pattern::ctsIoPatternUdpClientSettings& settings,
        bool verifyPayload,
        Clock clock = Clock{}) :
        Base(services, shared, settings.m_receivesToPost, static_cast<uint64_t>(settings.m_finalFrame) * settings.m_frameSizeBytes),
        m_sink(*this),
        m_rendererTimer(services, [this]() noexcept { RendererTimerCallback(); }),
        m_startTimer(services, [this]() noexcept { StartTimerCallback(); }),
        m_media(clock, settings, m_rendererTimer, m_startTimer, m_sink, m_observer),
        m_sendPattern(shared.m_sendBuffer),
        m_sendPatternBytes(shared.m_sharedBufferSize),
        m_verifyPayload(verifyPayload)
    {
    }

    void StopUnderLock() noexcept override
    {
        m_media.Stop();
        m_rendererTimer.DisarmPermanently();
        m_startTimer.DisarmPermanently();
    }

    void DrainShutdown() noexcept override
    {
        m_media.Stop();
        m_rendererTimer.CancelAndWait();
        m_startTimer.CancelAndWait();
    }

    // legacy: the timers are cancelled and drained, so no callback can reach this engine afterwards (Q20)
    ~ctsIoPatternUdpClient() noexcept override
    {
        DrainShutdown();
        EndStatistics();
    }

    ctsIoPatternUdpClient(const ctsIoPatternUdpClient&) = delete;
    ctsIoPatternUdpClient& operator=(const ctsIoPatternUdpClient&) = delete;
    ctsIoPatternUdpClient(ctsIoPatternUdpClient&&) = delete;
    ctsIoPatternUdpClient& operator=(ctsIoPatternUdpClient&&) = delete;

    [[nodiscard]] const MediaPolicy& Media() const noexcept
    {
        return m_media;
    }

    [[nodiscard]] ctsTask InitiateIo() noexcept override
    {
        StartStatistics();

        if (ctsIoStatus::ContinueIo != m_status.Current())
        {
            return {};
        }

        const auto length = m_media.NextReceiveLength();
        if (!length.has_value())
        {
            return {};
        }

        auto task = m_buffer.AcquireDataBuffer(ctsTaskAction::Recv, *length);
        CTS_FAIL_FAST_IF_MSG(
            !task.has_value(), "ctsIoPatternUdpClient::InitiateIo: no receive slot is free for a needed receive (%u)", *length);

        // the legacy client zeroes the head of every posted receive
        memset(task->m_buffer, 0, std::min<uint32_t>(task->m_bufferLength, 8));
        task->m_trackIo = false;
        return *task;
    }

    ctsIoStatus CompleteIo(const ctsTask& originalTask, uint32_t currentTransfer, uint32_t statusCode) noexcept override
    {
        if (BeginCompletion(originalTask, currentTransfer, statusCode))
        {
            m_status.UpdateResult(CompleteTask(originalTask, currentTransfer), AnyBytesTransferred());
        }
        return EndCompletion();
    }

private:
    using Result = details::pattern::ctsIoPatternUdpResult;

    void QueueCallbackTask(const ctsTask& task) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            m_pendingCallbackTask.has_value(),
            "ctsIoPatternUdpClient: multiple out-of-band callback tasks queued in a single timer step");
        m_pendingCallbackTask = task;
    }

    // legacy StartCallback
    void StartTimerCallback() noexcept
    {
        if (m_media.Stopped())
        {
            return;
        }

        std::optional<ctsTask> pendingTask;
        std::shared_ptr<const ctsIoPatternCallback_t> callback;
        {
            const auto lock = AcquireIoPatternLock();
            if (!lock || m_media.Stopped())
            {
                return;
            }
            m_media.OnStartTimer();
            pendingTask = std::exchange(m_pendingCallbackTask, std::nullopt);
            if (pendingTask)
            {
                callback = m_callback;
            }
        }

        if (callback && *callback && pendingTask)
        {
            (*callback)(*pendingTask);
        }
    }

    // legacy TimerCallback: the lock is taken for each iteration, not held across them
    void RendererTimerCallback() noexcept
    {
        for (;;)
        {
            if (m_media.Stopped())
            {
                return;
            }

            bool done = false;
            std::optional<ctsTask> pendingTask;
            std::shared_ptr<const ctsIoPatternCallback_t> callback;
            {
                const auto lock = AcquireIoPatternLock();
                if (!lock || m_media.Stopped())
                {
                    return;
                }
                done = m_media.RendererStep();
                pendingTask = std::exchange(m_pendingCallbackTask, std::nullopt);
                if (pendingTask)
                {
                    callback = m_callback;
                }
            }

            if (callback && *callback && pendingTask)
            {
                (*callback)(*pendingTask);
            }
            if (done)
            {
                return;
            }
        }
    }

    // legacy CompleteTaskBackToPattern
    Result CompleteTask(const ctsTask& task, uint32_t completedBytes) noexcept
    {
        switch (task.m_ioAction)
        {
            case ctsTaskAction::Abort:
                CTS_FAIL_FAST_IF_MSG(
                    !m_media.AbortCompletedAfterFinish(), "ctsIoPatternUdpClient: an Abort task completed before the stream finished");
                return Result::SuccessfullyCompleted;

            case ctsTaskAction::Recv:
                return CompleteReceive(task, completedBytes);

            default:
                return Result::NoError;
        }
    }

    Result CompleteReceive(const ctsTask& task, uint32_t completedBytes) noexcept
    {
        using Kind = details::pattern::ctsIoPatternUdpReceiveKind;

        const std::span<const char> datagram{task.m_buffer, completedBytes};
        switch (m_media.ClassifyReceive(datagram))
        {
            case Kind::ZeroByteAfterFinish:
                return Result::NoError;

            case Kind::ZeroByte:
            case Kind::Invalid:
                return Result::TooFewBytes;

            case Kind::ConnectionId:
                std::ignore = details::pattern::ctsIoPatternUdpFraming::TryDecodeConnectionId(
                    datagram, std::span<char, details::pattern::c_udpFramingConnectionIdBytes>{m_statistics.m_connectionIdentifier});
                return Result::NoError;

            case Kind::Data:
                if (m_verifyPayload && !VerifyPayload(datagram))
                {
                    return Result::CorruptedBytes;
                }
                if (m_media.RecordData(datagram))
                {
                    EndStatistics();
                }
                return Result::NoError;
        }
        return Result::NoError;
    }

    // the payload after the header must equal the send pattern from offset 0 (Q22 aside, legacy compared the same bytes)
    bool VerifyPayload(std::span<const char> datagram) const noexcept
    {
        const auto payloadBytes = datagram.size() - details::pattern::c_udpFramingDataHeaderBytes;
        if (payloadBytes <= m_sendPatternBytes &&
            RtlCompareMemory(m_sendPattern, datagram.data() + details::pattern::c_udpFramingDataHeaderBytes, payloadBytes) == payloadBytes)
        {
            return true;
        }

        m_services.PrintError(L"ctsIoPatternUdpClient: the received payload did not match the expected bit pattern");
        return false;
    }

    Sink m_sink;
    // the timers are engine members (no allocation); each is non-movable and is cancelled by DrainShutdown before destruction
    Timer m_rendererTimer;
    Timer m_startTimer;
    MediaPolicy m_media;
    std::optional<ctsTask> m_pendingCallbackTask;
    const char* m_sendPattern;
    size_t m_sendPatternBytes;
    bool m_verifyPayload;
};
} // namespace ctsTraffic
