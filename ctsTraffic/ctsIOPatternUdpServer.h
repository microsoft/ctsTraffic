#pragma once

// cpp headers
#include <cstdint>
#include <span>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsIOPatternUdp.h"
#include "ctsIOPatternUdpBase.h"
#include "ctsIOPatternUdpServerPolicy.hpp"

namespace ctsTraffic
{
//
// The UDP server engine (refactor plan, "UDP engine plan"): the policy-composed replacement for the legacy
// ctsIoPatternMediaStreamServer. Selected via -Protocol:udp -PatternEngine:template in the pattern factory.
//
// It sends the connection ID, then one tracked frame task at a time, each delayed to its place on the frame schedule.
// The server posts no receives; its one receive slot carries the connection-ID datagram and is never returned (legacy).
// It applies no rate limit or burst: the configuration rejects both for UDP (behavior contract Q13).
//
template <
    details::pattern::ctsIoPatternUdpServicesType Services,
    details::pattern::ctsIoPatternUdpClock Clock = details::pattern::ctsIoPatternUdpQpcClock>
class ctsIoPatternUdpServer final : public details::pattern::ctsIoPatternUdpBase<Services> // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
    using Base = details::pattern::ctsIoPatternUdpBase<Services>;
    using MediaPolicy = details::pattern::ctsIoPatternUdpServerMedia<Clock, typename Base::StatsObserver>;

    using Base::m_buffer;
    using Base::m_observer;
    using Base::m_statistics;
    using Base::m_totals;
    using Base::BeginCompletion;
    using Base::EndCompletion;
    using Base::MoreIo;
    using Base::StartStatistics;

public:
    ctsIoPatternUdpServer(
        Services& services,
        const ctsIoPatternSharedBuffers& shared,
        uint32_t framesPerSecond,
        uint32_t frameSizeBytes,
        uint64_t totalTransferBytes,
        Clock clock = Clock{}) :
        Base(services, shared, 1, totalTransferBytes),
        m_media(clock, framesPerSecond, frameSizeBytes, m_observer),
        m_frameSizeBytes(frameSizeBytes)
    {
        ctsStatistics::GenerateConnectionId(m_statistics);
    }

    ~ctsIoPatternUdpServer() noexcept override = default;

    ctsIoPatternUdpServer(const ctsIoPatternUdpServer&) = delete;
    ctsIoPatternUdpServer& operator=(const ctsIoPatternUdpServer&) = delete;
    ctsIoPatternUdpServer(ctsIoPatternUdpServer&&) = delete;
    ctsIoPatternUdpServer& operator=(ctsIoPatternUdpServer&&) = delete;

    [[nodiscard]] const MediaPolicy& Media() const noexcept
    {
        return m_media;
    }

    // the server owns no timers: each frame's delay is carried by its task (ctsTask::m_timeOffsetMilliseconds)
    void StopUnderLock() noexcept override
    {
    }

    void DrainShutdown() noexcept override
    {
    }

    [[nodiscard]] ctsTask InitiateIo() noexcept override
    {
        StartStatistics();

        if (!MoreIo())
        {
            return {};
        }

        const auto next = m_media.Next();
        switch (next.m_step)
        {
            case details::pattern::ctsIoPatternUdpServerStep::SendConnectionId:
                return MakeConnectionIdTask();

            case details::pattern::ctsIoPatternUdpServerStep::SendFrame:
                return MakeFrameTask(next.m_timeOffsetMs);

            case details::pattern::ctsIoPatternUdpServerStep::None:
                break;
        }
        return {};
    }

    ctsIoStatus CompleteIo(const ctsTask& originalTask, uint32_t currentTransfer, uint32_t statusCode) noexcept override
    {
        if (BeginCompletion(originalTask, currentTransfer, statusCode))
        {
            m_media.Completed(ctsTask::BufferType::UdpConnectionId == originalTask.m_bufferType, currentTransfer);
        }
        return EndCompletion();
    }

private:
    // the datagram is built in the receive slot, which stays leased for the connection's life (legacy)
    ctsTask MakeConnectionIdTask() noexcept
    {
        auto task = m_buffer.AcquireDataBuffer(ctsTaskAction::Recv, details::pattern::c_udpFramingConnectionIdDatagramBytes);
        CTS_FAIL_FAST_IF_MSG(!task.has_value(), "ctsIoPatternUdpServer::InitiateIo: the connection-ID receive slot is not free");

        details::pattern::ctsIoPatternUdpFraming::EncodeConnectionId(
            std::span<char>{task->m_buffer, task->m_bufferLength},
            std::span<const char, details::pattern::c_udpFramingConnectionIdBytes>{m_statistics.m_connectionIdentifier});
        task->m_ioAction = ctsTaskAction::Send;
        task->m_bufferType = ctsTask::BufferType::UdpConnectionId;
        task->m_trackIo = false;
        return *task;
    }

    ctsTask MakeFrameTask(int64_t timeOffsetMs) noexcept
    {
        auto task = m_buffer.AcquireDataBuffer(ctsTaskAction::Send, m_frameSizeBytes);
        CTS_FAIL_FAST_IF_MSG(!task.has_value(), "ctsIoPatternUdpServer::InitiateIo: no send buffer is free");

        task->m_trackIo = true;
        task->m_timeOffsetMilliseconds = timeOffsetMs;
        task->m_expectedPatternOffset = 0;
        m_totals.TaskIssued(*task);
        return *task;
    }

    MediaPolicy m_media;
    uint32_t m_frameSizeBytes;
};
} // namespace ctsTraffic
