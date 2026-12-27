/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <tuple>
#include <vector>
#include "ctsMediaStreamProtocol.hpp"
#include "ctsIOPatternUdp.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace ctsTraffic;
using namespace ctsTraffic::details::pattern;

namespace
{
constexpr uint32_t c_maxDatagram = 1400;

struct FakeClock
{
    const int64_t* m_nowMs;

    [[nodiscard]] int64_t NowMs() const noexcept
    {
        return *m_nowMs;
    }
};

static_assert(ctsIoPatternUdpClock<FakeClock>);
static_assert(ctsIoPatternUdpClock<ctsIoPatternUdpQpcClock>);

// the new framing constants must equal the legacy ones
static_assert(c_udpFramingDataHeaderBytes == c_udpDatagramDataHeaderLength);
static_assert(c_udpFramingConnectionIdDatagramBytes == c_udpDatagramConnectionIdHeaderLength);
static_assert(c_udpFramingConnectionIdBytes == ctsStatistics::ConnectionIdLength);
static_assert(c_udpFramingStartBytes == c_udpDatagramStartStringLength);
static_assert(c_udpFramingFlagData == c_udpDatagramProtocolHeaderFlagData);
static_assert(c_udpFramingFlagId == c_udpDatagramProtocolHeaderFlagId);

std::vector<char> MakeDataDatagram(size_t bytes, int64_t sequenceNumber = 1)
{
    std::vector<char> datagram(bytes, static_cast<char>(0xAB));
    if (bytes >= c_udpFramingDataHeaderBytes)
    {
        ctsIoPatternUdpFraming::EncodeDataHeader(datagram, {.m_sequenceNumber = sequenceNumber, .m_qpc = 100, .m_qpf = 200});
    }
    return datagram;
}

std::vector<uint32_t> LegacySplit(uint32_t frameBytes, std::vector<char>& payload, std::vector<char>* firstHeader = nullptr)
{
    ctsMediaStreamSendRequests requests(frameBytes, 7, payload.data());
    std::vector<uint32_t> sizes;
    for (auto& buffers : requests)
    {
        uint32_t datagramBytes = 0;
        for (const auto& buffer : buffers)
        {
            datagramBytes += buffer.len;
        }
        if (firstHeader != nullptr && sizes.empty())
        {
            for (size_t index = 0; index < 4; ++index)
            {
                firstHeader->insert(firstHeader->end(), buffers[index].buf, buffers[index].buf + buffers[index].len);
            }
        }
        sizes.push_back(datagramBytes);
    }
    return sizes;
}

// two frames' worth of entries with sequence numbers 1..4: final frame 10, buffered frames 2, 100-byte frames
ctsIoPatternUdpFrameQueue MakeQueue()
{
    return {10, 2, 100};
}
} // namespace

namespace ctsUnitTest
{
TEST_CLASS(ctsIOPatternUdpFramingUnitTest)
{
public:
    TEST_METHOD(ClassifyRejectsShortAndUnknown)
    {
        Assert::IsTrue(ctsIoPatternUdpDatagramKind::Invalid == ctsIoPatternUdpFraming::Classify({}));
        const std::vector<char> oneByte(1, 0);
        Assert::IsTrue(ctsIoPatternUdpDatagramKind::Invalid == ctsIoPatternUdpFraming::Classify(oneByte));

        auto data = MakeDataDatagram(c_udpFramingDataHeaderBytes);
        Assert::IsTrue(ctsIoPatternUdpDatagramKind::Data == ctsIoPatternUdpFraming::Classify(data));
        data.pop_back();
        Assert::IsTrue(ctsIoPatternUdpDatagramKind::Invalid == ctsIoPatternUdpFraming::Classify(data));

        std::vector<char> unknown(64, 0);
        unknown[1] = 0x20;
        Assert::IsTrue(ctsIoPatternUdpDatagramKind::Invalid == ctsIoPatternUdpFraming::Classify(unknown));
    }

    TEST_METHOD(DataHeaderLayoutAndRoundTrip)
    {
        std::vector<char> datagram(c_udpFramingDataHeaderBytes + 3, 0x55);
        const ctsIoPatternUdpDataHeader header{.m_sequenceNumber = 0x0102030405060708LL, .m_qpc = 0x1112131415161718LL, .m_qpf = 0x2122232425262728LL};
        ctsIoPatternUdpFraming::EncodeDataHeader(datagram, header);

        // flag 0x0000 | sequence number at 2 | QPC at 10 | QPF at 18, payload untouched
        Assert::AreEqual(static_cast<char>(0), datagram[0]);
        Assert::AreEqual(static_cast<char>(0), datagram[1]);
        int64_t value{};
        memcpy(&value, datagram.data() + 2, sizeof value);
        Assert::AreEqual(header.m_sequenceNumber, value);
        memcpy(&value, datagram.data() + 10, sizeof value);
        Assert::AreEqual(header.m_qpc, value);
        memcpy(&value, datagram.data() + 18, sizeof value);
        Assert::AreEqual(header.m_qpf, value);
        Assert::AreEqual(static_cast<char>(0x55), datagram[26]);

        ctsIoPatternUdpDataHeader decoded;
        Assert::IsTrue(ctsIoPatternUdpFraming::TryDecodeDataHeader(datagram, decoded));
        Assert::IsTrue(header == decoded);
    }

    TEST_METHOD(DecodeRejectsWrongKind)
    {
        std::array<char, c_udpFramingConnectionIdBytes> id{};
        std::vector<char> datagram(c_udpFramingConnectionIdDatagramBytes);
        ctsIoPatternUdpFraming::EncodeConnectionId(datagram, id);

        ctsIoPatternUdpDataHeader header;
        Assert::IsFalse(ctsIoPatternUdpFraming::TryDecodeDataHeader(datagram, header));
        Assert::IsFalse(ctsIoPatternUdpFraming::TryDecodeConnectionId(MakeDataDatagram(100), id));
    }

    TEST_METHOD(ConnectionIdRoundTrip)
    {
        std::array<char, c_udpFramingConnectionIdBytes> id{};
        memcpy(id.data(), "01234567-89ab-cdef-0123-456789abcdef", 37);

        std::vector<char> datagram(c_udpFramingConnectionIdDatagramBytes);
        ctsIoPatternUdpFraming::EncodeConnectionId(datagram, id);
        Assert::AreEqual(static_cast<char>(0x00), datagram[0]);
        Assert::AreEqual(static_cast<char>(0x10), datagram[1]);
        Assert::IsTrue(ctsIoPatternUdpDatagramKind::ConnectionId == ctsIoPatternUdpFraming::Classify(datagram));

        std::array<char, c_udpFramingConnectionIdBytes> decoded{};
        Assert::IsTrue(ctsIoPatternUdpFraming::TryDecodeConnectionId(datagram, decoded));
        Assert::IsTrue(id == decoded);

        // one byte short of an ID datagram is invalid
        datagram.pop_back();
        Assert::IsFalse(ctsIoPatternUdpFraming::TryDecodeConnectionId(datagram, decoded));
    }

    TEST_METHOD(TryDecodeConnectionIdForcesNulTermination)
    {
        std::vector<char> datagram(c_udpFramingConnectionIdDatagramBytes, 'A');
        memcpy(datagram.data(), &c_udpFramingFlagId, c_udpFramingFlagBytes);

        std::array<char, c_udpFramingConnectionIdBytes> decoded{};
        decoded.fill('Z');

        Assert::IsTrue(ctsIoPatternUdpFraming::TryDecodeConnectionId(datagram, decoded));

        std::array<char, c_udpFramingConnectionIdBytes - 1> expectedPrefix{};
        expectedPrefix.fill('A');
        Assert::AreEqual(0, memcmp(decoded.data(), expectedPrefix.data(), expectedPrefix.size()));
        Assert::AreEqual(static_cast<char>(0), decoded[c_udpFramingConnectionIdBytes - 1]);
        Assert::AreEqual(
            static_cast<size_t>(c_udpFramingConnectionIdBytes - 1),
            strnlen(decoded.data(), decoded.size()));
    }

    TEST_METHOD(StartMessageMatchesLegacy)
    {
        Assert::IsTrue(ctsIoPatternUdpFraming::IsStartMessage(std::span<const char>("START", 5)));
        Assert::IsFalse(ctsIoPatternUdpFraming::IsStartMessage(std::span<const char>("START", 4)));
        Assert::IsFalse(ctsIoPatternUdpFraming::IsStartMessage(std::span<const char>("start", 5)));
        Assert::IsFalse(ctsIoPatternUdpFraming::IsStartMessage(std::span<const char>("STARTS", 6)));

        const ctsMediaStreamMessage legacy(ctsMediaStreamMessage::Extract("START", 5));
        Assert::IsTrue(MediaStreamAction::START == legacy.m_action);
    }

    TEST_METHOD(SplitFrameBoundaries)
    {
        // a frame of header + 1 byte is one datagram
        auto sizes = ctsIoPatternUdpFraming::SplitFrame(27, c_maxDatagram);
        Assert::AreEqual(static_cast<size_t>(1), sizes.size());
        Assert::AreEqual(27u, sizes[0]);

        sizes = ctsIoPatternUdpFraming::SplitFrame(c_maxDatagram, c_maxDatagram);
        Assert::AreEqual(static_cast<size_t>(1), sizes.size());

        // one byte over: the first datagram shrinks so the last one holds the header plus one payload byte
        sizes = ctsIoPatternUdpFraming::SplitFrame(c_maxDatagram + 1, c_maxDatagram);
        Assert::AreEqual(static_cast<size_t>(2), sizes.size());
        Assert::AreEqual(1400u - 26u, sizes[0]);
        Assert::AreEqual(27u, sizes[1]);

        // exactly two datagrams
        sizes = ctsIoPatternUdpFraming::SplitFrame(2 * c_maxDatagram, c_maxDatagram);
        Assert::AreEqual(static_cast<size_t>(2), sizes.size());
        Assert::AreEqual(c_maxDatagram, sizes[0]);
        Assert::AreEqual(c_maxDatagram, sizes[1]);
    }

    TEST_METHOD(SplitFrameMatchesLegacySendRequests)
    {
        std::vector<char> payload(c_maxDatagram, static_cast<char>(0xCD));
        for (uint32_t frameBytes = 27; frameBytes <= 4 * c_maxDatagram + 60; ++frameBytes)
        {
            const auto expected = LegacySplit(frameBytes, payload);
            const auto actual = ctsIoPatternUdpFraming::SplitFrame(frameBytes, c_maxDatagram);
            Assert::IsTrue(expected == actual, L"datagram sizes differ from ctsMediaStreamSendRequests");

            uint32_t total = 0;
            for (const auto size : actual)
            {
                Assert::IsTrue(size > c_udpFramingDataHeaderBytes);
                total += size;
            }
            Assert::AreEqual(frameBytes, total);
        }
    }

    TEST_METHOD(LegacySenderHeaderDecodesWithTheNewFraming)
    {
        std::vector<char> payload(c_maxDatagram, static_cast<char>(0xCD));
        std::vector<char> header;
        LegacySplit(c_maxDatagram, payload, &header);
        Assert::AreEqual(static_cast<size_t>(c_udpFramingDataHeaderBytes), header.size());
        header.resize(c_maxDatagram, 0);

        ctsIoPatternUdpDataHeader decoded;
        Assert::IsTrue(ctsIoPatternUdpFraming::TryDecodeDataHeader(header, decoded));
        Assert::AreEqual(static_cast<int64_t>(7), decoded.m_sequenceNumber);
        Assert::IsTrue(decoded.m_qpc > 0);
        Assert::IsTrue(decoded.m_qpf > 0);
    }
};

TEST_CLASS(ctsIOPatternUdpFrameQueueUnitTest)
{
public:
    TEST_METHOD(ConstructionRejectsTooFewFrames)
    {
        Assert::ExpectException<wil::ResultException>([] { ctsIoPatternUdpFrameQueue(0, 5, 100); });
        Assert::ExpectException<wil::ResultException>([] { ctsIoPatternUdpFrameQueue(5, 0, 100); });
    }

    TEST_METHOD(ConstructionPopulatesSequenceNumbers)
    {
        const auto queue = MakeQueue();
        Assert::AreEqual(static_cast<size_t>(4), queue.QueueSize());
        Assert::AreEqual(static_cast<int64_t>(2), queue.InitialBufferFrames());
        Assert::AreEqual(static_cast<int64_t>(10), queue.FinalFrame());
        for (size_t index = 0; index < queue.Entries().size(); ++index)
        {
            Assert::AreEqual(static_cast<int64_t>(index + 1), queue.Entries()[index].m_sequenceNumber);
        }

        // the buffer is capped at the stream length
        const ctsIoPatternUdpFrameQueue shortStream(3, 100, 100);
        Assert::AreEqual(static_cast<size_t>(6), shortStream.QueueSize());
    }

    TEST_METHOD(FindSequenceNumberInsideTheWindowAndAcrossTheWrap)
    {
        auto queue = MakeQueue();
        Assert::AreEqual(static_cast<size_t>(0), *queue.FindSequenceNumber(1));
        Assert::AreEqual(static_cast<size_t>(3), *queue.FindSequenceNumber(4));
        Assert::IsFalse(queue.FindSequenceNumber(5).has_value());
        Assert::IsFalse(queue.FindSequenceNumber(0).has_value());

        // move the head to index 3: the window is sequence numbers 4..7 and wraps to indexes 0..2
        queue.RenderHead();
        queue.RenderHead();
        queue.RenderHead();
        Assert::AreEqual(static_cast<int64_t>(4), queue.Head().m_sequenceNumber);
        Assert::AreEqual(static_cast<size_t>(3), *queue.FindSequenceNumber(4));
        Assert::AreEqual(static_cast<size_t>(0), *queue.FindSequenceNumber(5));
        Assert::AreEqual(static_cast<size_t>(2), *queue.FindSequenceNumber(7));
        Assert::IsFalse(queue.FindSequenceNumber(8).has_value());
        Assert::IsFalse(queue.FindSequenceNumber(3).has_value());
    }

    TEST_METHOD(RecordDatagramResults)
    {
        auto queue = MakeQueue();
        Assert::IsTrue(ctsIoPatternUdpRecordResult::BeyondFinalFrame == queue.RecordDatagram(11, 50, 1, 1, 1, 1));
        Assert::IsTrue(ctsIoPatternUdpRecordResult::OutsideWindow == queue.RecordDatagram(5, 50, 1, 1, 1, 1));
        Assert::IsTrue(ctsIoPatternUdpRecordResult::OutsideWindow == queue.RecordDatagram(0, 50, 1, 1, 1, 1));
        Assert::IsFalse(queue.ReceivedBufferedFrames());

        Assert::IsTrue(ctsIoPatternUdpRecordResult::Recorded == queue.RecordDatagram(2, 60, 11, 12, 13, 14));
        Assert::IsTrue(ctsIoPatternUdpRecordResult::Recorded == queue.RecordDatagram(2, 40, 21, 22, 23, 24));
        const auto& entry = queue.Entries()[1];
        Assert::AreEqual(static_cast<int64_t>(100), entry.m_bytesReceived);
        // the latest datagram's timestamps win
        Assert::AreEqual(static_cast<int64_t>(21), entry.m_senderQpc);
        Assert::AreEqual(static_cast<int64_t>(22), entry.m_senderQpf);
        Assert::AreEqual(static_cast<int64_t>(23), entry.m_receiverQpc);
        Assert::AreEqual(static_cast<int64_t>(24), entry.m_receiverQpf);
        Assert::IsTrue(queue.ReceivedBufferedFrames());
    }

    TEST_METHOD(FinalFrameIsReported)
    {
        // final frame 2 with 2 buffered frames: the queue holds sequence numbers 1..4
        ctsIoPatternUdpFrameQueue queue(2, 2, 100);
        Assert::IsTrue(ctsIoPatternUdpRecordResult::Recorded == queue.RecordDatagram(1, 100, 1, 1, 1, 1));
        Assert::IsTrue(ctsIoPatternUdpRecordResult::RecordedFinalFrame == queue.RecordDatagram(2, 100, 1, 1, 1, 1));
        Assert::IsTrue(ctsIoPatternUdpRecordResult::BeyondFinalFrame == queue.RecordDatagram(3, 100, 1, 1, 1, 1));
    }

    TEST_METHOD(ReceivedBufferedFramesTracksTheHead)
    {
        auto queue = MakeQueue();
        Assert::IsFalse(queue.ReceivedBufferedFrames());
        queue.RenderHead();
        Assert::IsTrue(queue.ReceivedBufferedFrames());
    }

    TEST_METHOD(RenderClassifiesFramesAndAdvancesTheHead)
    {
        auto queue = MakeQueue();
        queue.RecordDatagram(1, 100, 1000, 1000, 5000, 1000);
        queue.RecordDatagram(2, 60, 1000, 1000, 5000, 1000);
        queue.RecordDatagram(3, 100, 1000, 1000, 5000, 1000);
        queue.RecordDatagram(3, 100, 1000, 1000, 5000, 1000);

        auto result = queue.RenderHead();
        Assert::IsTrue(ctsIoPatternUdpRenderOutcome::Successful == result.m_outcome);
        Assert::IsTrue(result.m_printJitter);
        Assert::AreEqual(static_cast<int64_t>(1), result.m_current.m_sequenceNumber);
        Assert::AreEqual(static_cast<int64_t>(0), result.m_previous.m_sequenceNumber);
        // the rendered head became the newest sequence number with no bytes
        Assert::AreEqual(static_cast<int64_t>(5), queue.Entries()[0].m_sequenceNumber);
        Assert::AreEqual(static_cast<int64_t>(0), queue.Entries()[0].m_bytesReceived);

        result = queue.RenderHead();
        Assert::IsTrue(ctsIoPatternUdpRenderOutcome::Dropped == result.m_outcome);
        Assert::IsTrue(result.m_printJitter);
        Assert::AreEqual(static_cast<int64_t>(2), result.m_current.m_sequenceNumber);
        Assert::AreEqual(static_cast<int64_t>(0), result.m_current.m_bytesReceived);
        Assert::AreEqual(static_cast<int64_t>(0), result.m_previous.m_sequenceNumber);

        result = queue.RenderHead();
        Assert::IsTrue(ctsIoPatternUdpRenderOutcome::Duplicate == result.m_outcome);
        Assert::IsFalse(result.m_printJitter);

        // an empty frame is dropped
        result = queue.RenderHead();
        Assert::IsTrue(ctsIoPatternUdpRenderOutcome::Dropped == result.m_outcome);

        // the head wrapped back to index 0
        Assert::AreEqual(static_cast<int64_t>(5), queue.Head().m_sequenceNumber);
    }

    TEST_METHOD(PreviousFrameFollowsTheLastSuccessfulFrame)
    {
        auto queue = MakeQueue();
        queue.RecordDatagram(1, 100, 1000, 1000, 5000, 1000);
        queue.RecordDatagram(2, 60, 1000, 1000, 6000, 1000);
        queue.RecordDatagram(3, 100, 1000, 1000, 7000, 1000);

        queue.RenderHead();
        queue.RenderHead();
        const auto result = queue.RenderHead();
        Assert::IsTrue(ctsIoPatternUdpRenderOutcome::Successful == result.m_outcome);
        Assert::AreEqual(static_cast<int64_t>(3), result.m_current.m_sequenceNumber);
        // the dropped frame 2 does not replace the previous frame
        Assert::AreEqual(static_cast<int64_t>(1), result.m_previous.m_sequenceNumber);
    }

    TEST_METHOD(TimeInFlightIsRelativeToTheFirstFrame)
    {
        auto queue = MakeQueue();
        // QPF 1000: one tick per millisecond. Frame 1 is the first frame: no time in flight is computed for it.
        queue.RecordDatagram(1, 100, 1000, 1000, 5000, 1000);
        // frame 2 arrives 1000 ms after frame 1 but was sent 500 ms after it
        queue.RecordDatagram(2, 100, 1500, 1000, 6000, 1000);

        auto result = queue.RenderHead();
        Assert::AreEqual(0.0, result.m_current.m_estimatedTimeInFlightMs);
        result = queue.RenderHead();
        Assert::AreEqual(500.0, result.m_current.m_estimatedTimeInFlightMs);

        // without a receiver QPF the value stays zero
        result = queue.RenderHead();
        Assert::AreEqual(0.0, result.m_current.m_estimatedTimeInFlightMs);
    }

    TEST_METHOD(NonPositiveSenderQpfProducesZeroFiniteTimeInFlight)
    {
        constexpr int64_t c_minInt64 = (std::numeric_limits<int64_t>::min)();

        // Direct ComputeTimeInFlightMs checks for zero and negative sender QPF on current and first frames
        const ctsIoPatternUdpFrameEntry validFirst{
            .m_bytesReceived = 100,
            .m_sequenceNumber = 1,
            .m_senderQpc = 1000,
            .m_senderQpf = 1000,
            .m_receiverQpc = 5000,
            .m_receiverQpf = 1000
        };
        const ctsIoPatternUdpFrameEntry validSecond{
            .m_bytesReceived = 100,
            .m_sequenceNumber = 2,
            .m_senderQpc = 1500,
            .m_senderQpf = 1000,
            .m_receiverQpc = 6000,
            .m_receiverQpf = 1000
        };

        for (const int64_t badQpf : {int64_t{0}, int64_t{-1}, c_minInt64})
        {
            auto badCurrent = validSecond;
            badCurrent.m_senderQpf = badQpf;
            const double fromBadCurrent = ctsIoPatternUdpFrameQueue::ComputeTimeInFlightMs(badCurrent, validFirst);
            Assert::IsTrue(std::isfinite(fromBadCurrent), L"current frame with non-positive sender QPF must stay finite");
            Assert::AreEqual(0.0, fromBadCurrent);

            auto badFirst = validFirst;
            badFirst.m_senderQpf = badQpf;
            const double fromBadFirst = ctsIoPatternUdpFrameQueue::ComputeTimeInFlightMs(validSecond, badFirst);
            Assert::IsTrue(std::isfinite(fromBadFirst), L"first frame with non-positive sender QPF must stay finite");
            Assert::AreEqual(0.0, fromBadFirst);
        }

        // 0 / 0 NaN case when both sender QPC and sender QPF are zero
        auto zeroBoth = validSecond;
        zeroBoth.m_senderQpc = 0;
        zeroBoth.m_senderQpf = 0;
        const double fromZeroBoth = ctsIoPatternUdpFrameQueue::ComputeTimeInFlightMs(zeroBoth, validFirst);
        Assert::IsTrue(std::isfinite(fromZeroBoth), L"zero sender QPC and QPF must not produce NaN");
        Assert::AreEqual(0.0, fromZeroBoth);

        // End-to-end RenderHead checks with untrusted sender QPF values
        {
            auto queue = MakeQueue();
            queue.RecordDatagram(1, 100, 1000, 1000, 5000, 1000);
            queue.RecordDatagram(2, 100, 1500, 0, 6000, 1000);
            queue.RecordDatagram(3, 100, 2000, -1, 7000, 1000);
            queue.RecordDatagram(4, 100, 2500, c_minInt64, 8000, 1000);

            auto result = queue.RenderHead();
            Assert::IsTrue(ctsIoPatternUdpRenderOutcome::Successful == result.m_outcome);
            Assert::AreEqual(0.0, result.m_current.m_estimatedTimeInFlightMs);

            for (int64_t expectedSequence = 2; expectedSequence <= 4; ++expectedSequence)
            {
                result = queue.RenderHead();
                Assert::IsTrue(ctsIoPatternUdpRenderOutcome::Successful == result.m_outcome);
                Assert::AreEqual(expectedSequence, result.m_current.m_sequenceNumber);
                Assert::IsTrue(std::isfinite(result.m_current.m_estimatedTimeInFlightMs));
                Assert::AreEqual(0.0, result.m_current.m_estimatedTimeInFlightMs);
            }
        }

        // End-to-end RenderHead when the first frame itself carries a non-positive sender QPF
        for (const int64_t badFirstQpf : {int64_t{0}, int64_t{-1}, c_minInt64})
        {
            auto queue = MakeQueue();
            queue.RecordDatagram(1, 100, 1000, badFirstQpf, 5000, 1000);
            queue.RecordDatagram(2, 100, 1500, 1000, 6000, 1000);

            std::ignore = queue.RenderHead();
            const auto result = queue.RenderHead();
            Assert::IsTrue(ctsIoPatternUdpRenderOutcome::Successful == result.m_outcome);
            Assert::IsTrue(std::isfinite(result.m_current.m_estimatedTimeInFlightMs));
            Assert::AreEqual(0.0, result.m_current.m_estimatedTimeInFlightMs);
        }
    }
};

TEST_CLASS(ctsIOPatternUdpScheduleUnitTest)
{
public:
    TEST_METHOD(ClientScheduleArmsTheRendererOnlyWhenTheFrameIsMoreThanTwoMsAway)
    {
        int64_t now = 1000;
        ctsIoPatternUdpClientSchedule<FakeClock> schedule(FakeClock{&now}, 10, 3);
        Assert::IsFalse(schedule.Started());
        schedule.Start();
        Assert::IsTrue(schedule.Started());
        Assert::AreEqual(static_cast<int64_t>(1000), schedule.BaseTimeMs());

        // the first timer always arms: base + 3 frames x 100 ms - now
        Assert::AreEqual(static_cast<int64_t>(300), *schedule.NextRendererDelayMs(true));

        const auto tick = schedule.Tick(1, 10);
        Assert::IsTrue(tick.m_renderHead);
        Assert::AreEqual(static_cast<int64_t>(4), schedule.WheelOffsetFrames());

        // next frame due at 1400
        Assert::AreEqual(static_cast<int64_t>(400), *schedule.NextRendererDelayMs(false));
        now = 1397;
        Assert::AreEqual(static_cast<int64_t>(3), *schedule.NextRendererDelayMs(false));
        now = 1398;
        Assert::IsFalse(schedule.NextRendererDelayMs(false).has_value());
        now = 1500;
        Assert::IsFalse(schedule.NextRendererDelayMs(false).has_value());
        // the initial call still arms, with the (negative) delay
        Assert::AreEqual(static_cast<int64_t>(-100), *schedule.NextRendererDelayMs(true));
    }

    TEST_METHOD(ClientTickRendersOnlyWhileFramesRemain)
    {
        int64_t now = 0;
        ctsIoPatternUdpClientSchedule<FakeClock> schedule(FakeClock{&now}, 30, 5);
        Assert::IsTrue(schedule.Tick(1, 10).m_renderHead);
        Assert::IsTrue(schedule.Tick(10, 10).m_renderHead);
        Assert::IsFalse(schedule.Tick(11, 10).m_renderHead);
    }

    TEST_METHOD(StartResendDelayIsOneFramePeriodPlus500Ms)
    {
        int64_t now = 0;
        Assert::AreEqual(static_cast<int64_t>(600), ctsIoPatternUdpClientSchedule<FakeClock>(FakeClock{&now}, 10, 1).StartResendDelayMs());
        // the frame period is truncated: 1000 / 30 = 33.3
        Assert::AreEqual(static_cast<int64_t>(533), ctsIoPatternUdpClientSchedule<FakeClock>(FakeClock{&now}, 30, 1).StartResendDelayMs());
    }

    TEST_METHOD(ServerFrameOffsetsStartAtOneFramePeriod)
    {
        int64_t now = 1000;
        ctsIoPatternUdpServerSchedule<FakeClock> schedule(FakeClock{&now}, 30);
        schedule.Start();
        Assert::AreEqual(static_cast<int64_t>(1000), schedule.BaseTimeMs());

        // legacy numbers frames from 1 and truncates: 1 * 1000 / 30 = 33
        Assert::AreEqual(static_cast<int64_t>(33), schedule.FrameOffsetMs(1));
        Assert::AreEqual(static_cast<int64_t>(100), schedule.FrameOffsetMs(3));
        now = 1050;
        Assert::AreEqual(static_cast<int64_t>(50), schedule.FrameOffsetMs(3));
        // a late frame has a negative offset
        Assert::AreEqual(static_cast<int64_t>(-17), schedule.FrameOffsetMs(1));
    }
};
} // namespace ctsUnitTest
