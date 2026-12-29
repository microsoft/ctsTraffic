/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>
// ctl headers
#include <ctFailfast.hpp>

namespace ctsTraffic::details::pattern
{
//
// UDP client frame accounting: the circular frame queue and the render decision of the legacy
// ctsIoPatternMediaStreamClient (ctsIOPatternMediaStream.cpp, behavior contract section 8). Pure logic: the caller
// supplies the receive timestamps, holds the pattern lock, and updates the global and instance counters from the
// returned results. The fields match ctsConfig::JitterFrameEntry so the hookup can convert one to the other.
//
struct ctsIoPatternUdpFrameEntry
{
    int64_t m_bytesReceived{0};
    int64_t m_sequenceNumber{0};
    int64_t m_senderQpc{0};
    int64_t m_senderQpf{0};
    int64_t m_receiverQpc{0};
    int64_t m_receiverQpf{0};
    double m_estimatedTimeInFlightMs{0};

    bool operator==(const ctsIoPatternUdpFrameEntry&) const noexcept = default;
};

enum class ctsIoPatternUdpRecordResult : uint8_t
{
    // the datagram's sequence number is above the final frame (counts as an error frame)
    BeyondFinalFrame,
    // the sequence number is outside the queue window, stale or future (counts as an error frame)
    OutsideWindow,
    // the datagram was added to its frame
    Recorded,
    // the datagram was added and its sequence number is the final frame (the caller ends the statistics)
    RecordedFinalFrame
};

enum class ctsIoPatternUdpRenderOutcome : uint8_t
{
    // the head frame received exactly the frame size
    Successful,
    // fewer bytes than the frame size
    Dropped,
    // more bytes than the frame size
    Duplicate
};

struct ctsIoPatternUdpRenderResult
{
    ctsIoPatternUdpRenderOutcome m_outcome{ctsIoPatternUdpRenderOutcome::Dropped};
    // true when the caller prints a jitter update for (m_current, m_previous); false for a duplicate
    bool m_printJitter{false};
    ctsIoPatternUdpFrameEntry m_current{}; // NOLINT(clang-diagnostic-padded): padding is the minimum for this member order
    ctsIoPatternUdpFrameEntry m_previous{};
};

class ctsIoPatternUdpFrameQueue // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    // Legacy constructor: the queue holds 2 x min(finalFrame, bufferedFrames) entries, with sequence numbers 1..N.
    // Throws ERROR_INVALID_DATA (as a wil::ResultException) when that would be fewer than 2 entries.
    ctsIoPatternUdpFrameQueue(int64_t finalFrame, int64_t bufferedFrames, uint32_t frameSizeBytes) :
        m_finalFrame(finalFrame),
        m_initialBufferFrames(std::min(finalFrame, bufferedFrames)),
        m_frameSizeBytes(frameSizeBytes)
    {
        const auto queueSize = m_initialBufferFrames * 2;
        if (queueSize < 2)
        {
            THROW_HR_MSG(
                HRESULT_FROM_WIN32(ERROR_INVALID_DATA),
                "The BufferDepth and FrameSize don't allow for enough frames (final frame %lld, buffered frames %lld)",
                finalFrame, bufferedFrames);
        }

        m_entries.resize(static_cast<size_t>(queueSize));
        for (size_t index = 0; index < m_entries.size(); ++index)
        {
            m_entries[index].m_sequenceNumber = static_cast<int64_t>(index) + 1;
        }
    }

    [[nodiscard]] int64_t FinalFrame() const noexcept
    {
        return m_finalFrame;
    }

    [[nodiscard]] int64_t InitialBufferFrames() const noexcept
    {
        return m_initialBufferFrames;
    }

    [[nodiscard]] size_t QueueSize() const noexcept
    {
        return m_entries.size();
    }

    [[nodiscard]] const ctsIoPatternUdpFrameEntry& Head() const noexcept
    {
        return m_entries[m_headIndex];
    }

    [[nodiscard]] const std::vector<ctsIoPatternUdpFrameEntry>& Entries() const noexcept
    {
        return m_entries;
    }

    // true once any frame data has arrived or the head has moved (legacy ReceivedBufferedFrames)
    [[nodiscard]] bool ReceivedBufferedFrames() const noexcept
    {
        if (m_entries[0].m_sequenceNumber > 1)
        {
            return true;
        }
        if (m_headIndex != 0)
        {
            return true;
        }
        return std::ranges::any_of(m_entries, [](const auto& entry) { return entry.m_bytesReceived > 0; });
    }

    // Index of the entry for the sequence number inside the head..tail window, or nullopt (legacy FindSequenceNumber).
    [[nodiscard]] std::optional<size_t> FindSequenceNumber(int64_t sequenceNumber) const noexcept
    {
        const auto headSequenceNumber = m_entries[m_headIndex].m_sequenceNumber;
        const auto tailSequenceNumber = headSequenceNumber + static_cast<int64_t>(m_entries.size()) - 1;
        const auto vectorEndSequenceNumber = m_entries.back().m_sequenceNumber;

        if (sequenceNumber > tailSequenceNumber || sequenceNumber < headSequenceNumber)
        {
            return std::nullopt;
        }
        if (sequenceNumber <= vectorEndSequenceNumber)
        {
            // the window has not wrapped past the end of the vector
            return m_headIndex + static_cast<size_t>(sequenceNumber - headSequenceNumber);
        }
        return static_cast<size_t>(sequenceNumber - vectorEndSequenceNumber - 1);
    }

    // Applies one received data datagram (legacy CompleteTaskBackToPattern, after validation and verification).
    // The sender timestamps and the receiver timestamps always overwrite the frame's previous values.
    ctsIoPatternUdpRecordResult RecordDatagram(
        int64_t sequenceNumber,
        uint32_t datagramBytes,
        int64_t senderQpc,
        int64_t senderQpf,
        int64_t receiverQpc,
        int64_t receiverQpf) noexcept
    {
        if (sequenceNumber > m_finalFrame)
        {
            return ctsIoPatternUdpRecordResult::BeyondFinalFrame;
        }

        const auto found = FindSequenceNumber(sequenceNumber);
        if (!found.has_value())
        {
            return ctsIoPatternUdpRecordResult::OutsideWindow;
        }

        auto& entry = m_entries[*found];
        entry.m_senderQpc = senderQpc;
        entry.m_senderQpf = senderQpf;
        entry.m_receiverQpc = receiverQpc;
        entry.m_receiverQpf = receiverQpf;
        entry.m_bytesReceived += datagramBytes;

        return sequenceNumber == m_finalFrame
                   ? ctsIoPatternUdpRecordResult::RecordedFinalFrame
                   : ctsIoPatternUdpRecordResult::Recorded;
    }

    // Time in flight of a frame relative to the first rendered frame (legacy RenderFrame): the milliseconds since the
    // first receive minus the milliseconds since the first send. The multiply-then-divide order is legacy's (Q16).
    [[nodiscard]] static double ComputeTimeInFlightMs(
        const ctsIoPatternUdpFrameEntry& frame,
        const ctsIoPatternUdpFrameEntry& firstFrame) noexcept
    {
        if (frame.m_senderQpf <= 0 || firstFrame.m_senderQpf <= 0 ||
            frame.m_receiverQpf <= 0 || firstFrame.m_receiverQpf <= 0)
        {
            return 0.0;
        }

        const double msSinceFirstReceive =
            static_cast<double>(frame.m_receiverQpc) * 1000.0f / static_cast<double>(frame.m_receiverQpf) -
            static_cast<double>(firstFrame.m_receiverQpc) * 1000.0f / static_cast<double>(firstFrame.m_receiverQpf);
        const double msSinceFirstSend =
            static_cast<double>(frame.m_senderQpc) * 1000.0f / static_cast<double>(frame.m_senderQpf) -
            static_cast<double>(firstFrame.m_senderQpc) * 1000.0f / static_cast<double>(firstFrame.m_senderQpf);
        const double result = msSinceFirstReceive - msSinceFirstSend;
        return std::isfinite(result) ? result : 0.0;
    }

    // Renders the head frame and advances the head (legacy RenderFrame). The caller increments the global and
    // instance counter that matches the outcome and prints the jitter update when m_printJitter is set.
    ctsIoPatternUdpRenderResult RenderHead() noexcept
    {
        auto& head = m_entries[m_headIndex];

        if (head.m_receiverQpf != 0 && m_firstFrame.m_receiverQpf != 0)
        {
            head.m_estimatedTimeInFlightMs = ComputeTimeInFlightMs(head, m_firstFrame);
        }

        ctsIoPatternUdpRenderResult result;
        if (head.m_bytesReceived == static_cast<int64_t>(m_frameSizeBytes))
        {
            result.m_outcome = ctsIoPatternUdpRenderOutcome::Successful;
            result.m_printJitter = true;
            result.m_current = head;
            result.m_previous = m_previousFrame;

            // the first frame is captured once, the previous frame is always the latest rendered
            if (m_firstFrame.m_receiverQpc == 0)
            {
                m_firstFrame = head;
            }
            m_previousFrame = head;
        }
        else if (head.m_bytesReceived < static_cast<int64_t>(m_frameSizeBytes))
        {
            // a dropped frame reports only its sequence number, so no jitter is computed for it
            result.m_outcome = ctsIoPatternUdpRenderOutcome::Dropped;
            result.m_printJitter = true;
            result.m_current.m_sequenceNumber = head.m_sequenceNumber;
        }
        else
        {
            result.m_outcome = ctsIoPatternUdpRenderOutcome::Duplicate;
        }

        // the head becomes the newest sequence number in the queue
        head.m_sequenceNumber += static_cast<int64_t>(m_entries.size());
        head.m_bytesReceived = 0;

        ++m_headIndex;
        if (m_headIndex == m_entries.size())
        {
            m_headIndex = 0;
        }
        return result;
    }

private:
    std::vector<ctsIoPatternUdpFrameEntry> m_entries;
    ctsIoPatternUdpFrameEntry m_firstFrame{};
    ctsIoPatternUdpFrameEntry m_previousFrame{};
    int64_t m_finalFrame;
    int64_t m_initialBufferFrames;
    size_t m_headIndex{0};
    uint32_t m_frameSizeBytes;
};
} // namespace ctsTraffic::details::pattern
