/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <tuple>
#include <vector>
#include "ctsIOPatternUdpClient.h"
#include "ctsIOPatternUdpServer.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace ctsTraffic;
using namespace ctsTraffic::details::pattern;

namespace
{
struct TestTime
{
    int64_t m_nowMs{0};
    int64_t m_qpc{0};
    int64_t m_qpf{1000};
};

struct FakeTimestampClock
{
    const TestTime* m_time;

    [[nodiscard]] int64_t NowMs() const noexcept
    {
        return m_time->m_nowMs;
    }

    [[nodiscard]] int64_t Qpc() const noexcept
    {
        return m_time->m_qpc;
    }

    [[nodiscard]] int64_t Qpf() const noexcept
    {
        return m_time->m_qpf;
    }
};

static_assert(ctsIoPatternUdpTimestampClock<FakeTimestampClock>);
static_assert(ctsIoPatternUdpTimestampClock<ctsIoPatternUdpQpcClock>);

class FakeTimer final : public ctsIoPatternUdpTimer
{
public:
    void Arm(int64_t delayMs) noexcept override
    {
        m_armed.push_back(delayMs);
    }

    void CancelAndWait() noexcept override
    {
        if (m_cancelCounter != nullptr)
        {
            ++*m_cancelCounter;
        }
    }

    std::vector<int64_t> m_armed;
    std::function<void()> m_onFire;
    int* m_cancelCounter{nullptr};
};

class FakeSink final : public ctsIoPatternUdpCallbackSink
{
public:
    void SendStart() noexcept override
    {
        ++m_starts;
    }

    void SendAbort() noexcept override
    {
        ++m_aborts;
    }

    void SendFatalAbort() noexcept override
    {
        ++m_fatalAborts;
    }

    int m_starts{0};
    int m_aborts{0};
    int m_fatalAborts{0};
};

class FakeObserver : public ctsIoPatternUdpFrameObserver
{
public:
    void AddBitsReceived(int64_t bits) noexcept override
    {
        m_bits += bits;
    }

    void IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept override
    {
        switch (counter)
        {
            case ctsIoPatternUdpFrameCounter::Successful:
                ++m_successful;
                break;
            case ctsIoPatternUdpFrameCounter::Dropped:
                ++m_dropped;
                break;
            case ctsIoPatternUdpFrameCounter::Duplicate:
                ++m_duplicate;
                break;
            case ctsIoPatternUdpFrameCounter::Error:
                ++m_error;
                break;
        }
    }

    void AddDroppedFrames(int64_t frames) noexcept override
    {
        m_droppedBulk += frames;
    }

    void PrintJitter(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry&) noexcept override
    {
        m_jitter.push_back(current);
    }

    void PrintError(const wchar_t*) noexcept override
    {
        ++m_errors;
    }

    int64_t m_bits{0};
    int m_successful{0};
    int m_dropped{0};
    int m_duplicate{0};
    int m_error{0};
    int64_t m_droppedBulk{0};
    int m_errors{0};
    std::vector<ctsIoPatternUdpFrameEntry> m_jitter;
};

class FakeServices final : public ctsIoPatternUdpServices
{
public:
    void AddBitsReceived(int64_t bits) noexcept override
    {
        m_observer.AddBitsReceived(bits);
    }

    void IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept override
    {
        m_observer.IncrementFrames(counter);
    }

    void AddDroppedFrames(int64_t frames) noexcept override
    {
        m_observer.AddDroppedFrames(frames);
    }

    void PrintJitter(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry& previous) noexcept override
    {
        m_observer.PrintJitter(current, previous);
    }

    void PrintError(const wchar_t* text) noexcept override
    {
        m_observer.PrintError(text);
    }

    std::unique_ptr<ctsIoPatternUdpTimer> CreateTimer(std::function<void()> onFire) override
    {
        auto timer = std::make_unique<FakeTimer>();
        timer->m_onFire = std::move(onFire);
        timer->m_cancelCounter = &m_cancelCount;
        m_timers.push_back(timer.get());
        return timer;
    }

    wil::cs_leave_scope_exit AcquireSocketLock(const std::weak_ptr<ctsSocket>&) noexcept override
    {
        ++m_lockCount;
        return {};
    }

    void PrintConnectionResults(
        const wil::network::socket_address&, const wil::network::socket_address&, uint32_t error, const ctsUdpStatistics&) noexcept override
    {
        m_printedError = error;
        ++m_printCount;
    }

    FakeObserver m_observer;
    // the engine owns the timers: valid until the engine is destroyed
    std::vector<FakeTimer*> m_timers;
    int m_lockCount{0};
    int m_cancelCount{0};
    int m_printCount{0};
    uint32_t m_printedError{0};
};

constexpr uint32_t c_maxBuffer = 1400;
constexpr uint32_t c_frameBytes = 100;

struct SharedBuffers
{
    SharedBuffers() :
        m_send(ctsIoPatternSharedBufferSize(c_maxBuffer))
    {
        for (size_t index = 0; index < m_send.size(); ++index)
        {
            m_send[index] = static_cast<char>(index % 251);
        }
    }

    [[nodiscard]] ctsIoPatternSharedBuffers Get() noexcept
    {
        ctsIoPatternSharedBuffers shared;
        shared.m_sendBuffer = m_send.data();
        shared.m_receiveBuffer = nullptr;
        shared.m_sharedBufferSize = ctsIoPatternSharedBufferSize(c_maxBuffer);
        shared.m_maxBufferSize = c_maxBuffer;
        shared.m_rioSendIdCount = 1;
        return shared;
    }

    std::vector<char> m_send;
};

// final frame 4, two buffered frames, 10 frames per second, 100-byte frames, three receives posted
ctsIoPatternUdpClientSettings MakeSettings()
{
    ctsIoPatternUdpClientSettings settings;
    settings.m_framesPerSecond = 10;
    settings.m_finalFrame = 4;
    settings.m_bufferedFrames = 2;
    settings.m_frameSizeBytes = c_frameBytes;
    settings.m_maxDatagramBytes = c_maxBuffer;
    settings.m_receivesToPost = 3;
    return settings;
}

// a data datagram as the legacy sender writes it: payload bytes are the send pattern from offset 0
std::vector<char> MakeFrameDatagram(const std::vector<char>& pattern, size_t bytes, int64_t sequence, int64_t senderQpc, int64_t senderQpf)
{
    std::vector<char> datagram(bytes);
    ctsIoPatternUdpFraming::EncodeDataHeader(datagram, {sequence, senderQpc, senderQpf});
    memcpy(datagram.data() + c_udpFramingDataHeaderBytes, pattern.data(), bytes - c_udpFramingDataHeaderBytes);
    return datagram;
}

void Deliver(const ctsTask& task, const std::vector<char>& datagram)
{
    Assert::IsTrue(datagram.size() <= task.m_bufferLength);
    memcpy(task.m_buffer, datagram.data(), datagram.size());
}

bool IsEmpty(const ctsTask& task) noexcept
{
    return ctsTaskAction::None == task.m_ioAction;
}

constexpr uint32_t c_notAllData = static_cast<uint32_t>(ctsTraffic::c_statusErrorNotAllDataTransferred);
constexpr uint32_t c_badPattern = static_cast<uint32_t>(ctsTraffic::c_statusErrorDataDidNotMatchBitPattern);

struct MediaHarness
{
    MediaHarness() :
        m_media(FakeTimestampClock{&m_time}, MakeSettings(), m_renderer, m_start, m_sink, m_observer)
    {
    }

    TestTime m_time;
    FakeTimer m_renderer;
    FakeTimer m_start;
    FakeSink m_sink;
    FakeObserver m_observer;
    ctsIoPatternUdpClientMedia<FakeTimestampClock> m_media;
    SharedBuffers m_shared;

    // records one data datagram the way the engine does after classification
    bool Record(int64_t sequence, int64_t senderQpc = 0)
    {
        const auto datagram = MakeFrameDatagram(m_shared.m_send, c_frameBytes, sequence, senderQpc, 1000);
        Assert::IsTrue(ctsIoPatternUdpReceiveKind::Data == m_media.ClassifyReceive(datagram));
        return m_media.RecordData(datagram);
    }
};
} // namespace

namespace ctsUnitTest
{
TEST_CLASS(ctsIOPatternUdpStatusUnitTest)
{
public:
    TEST_METHOD(FirstStatusWins)
    {
        ctsIoPatternUdpStatus status;
        Assert::IsTrue(ctsIoStatus::ContinueIo == status.Current());

        status.UpdateResult(ctsIoPatternUdpResult::TooFewBytes, true);
        status.UpdateResult(ctsIoPatternUdpResult::SuccessfullyCompleted, true);
        status.UpdateResult(ctsIoPatternUdpResult::CorruptedBytes, true);
        Assert::IsTrue(c_notAllData == status.LastError());
        Assert::IsTrue(status.Failed());
        Assert::IsTrue(ctsIoStatus::FailedIo == status.Current());
    }

    // Q24: a success with no bytes transferred is a failure; an earlier error is kept
    TEST_METHOD(ZeroByteSuccessIsReportedAsNotAllDataTransferred)
    {
        ctsIoPatternUdpStatus status;
        status.UpdateResult(ctsIoPatternUdpResult::SuccessfullyCompleted, false);
        Assert::IsTrue(c_notAllData == status.LastError());
        Assert::IsTrue(status.Failed());

        ctsIoPatternUdpStatus withError;
        withError.UpdateResult(ctsIoPatternUdpResult::CorruptedBytes, true);
        withError.UpdateResult(ctsIoPatternUdpResult::SuccessfullyCompleted, false);
        Assert::IsTrue(c_badPattern == withError.LastError());

        ctsIoPatternUdpStatus withBytes;
        withBytes.UpdateResult(ctsIoPatternUdpResult::SuccessfullyCompleted, true);
        Assert::IsTrue(NO_ERROR == withBytes.LastError());
        Assert::IsFalse(withBytes.Failed());
    }

    TEST_METHOD(SuccessIsAlsoFinal)
    {
        ctsIoPatternUdpStatus status;
        status.UpdateResult(ctsIoPatternUdpResult::NoError, true);
        Assert::IsTrue(ctsIoStatus::ContinueIo == status.Current());

        status.UpdateResult(ctsIoPatternUdpResult::SuccessfullyCompleted, true);
        status.UpdateResult(ctsIoPatternUdpResult::CorruptedBytes, true);
        Assert::IsTrue(ctsIoStatus::CompletedIo == status.Current());
        Assert::IsFalse(status.Failed());
    }

    TEST_METHOD(ActionStatusTable)
    {
        {
            ctsIoPatternUdpStatus status;
            Assert::IsFalse(status.ApplyActionStatus(ctsTaskAction::Abort, 5));
            Assert::IsFalse(status.ApplyActionStatus(ctsTaskAction::None, 5));
            Assert::IsTrue(ctsIoStatus::ContinueIo == status.Current());
        }
        {
            ctsIoPatternUdpStatus status;
            Assert::IsFalse(status.ApplyActionStatus(ctsTaskAction::FatalAbort, 0));
            Assert::IsTrue(c_notAllData == status.LastError());
        }
        {
            ctsIoPatternUdpStatus status;
            Assert::IsTrue(status.ApplyActionStatus(ctsTaskAction::Send, 0));
            Assert::IsFalse(status.ApplyActionStatus(ctsTaskAction::Send, 10054));
            Assert::IsTrue(10054UL == status.LastError());
            // a Recv failing after the pattern failed is passed on, not recorded
            Assert::IsTrue(status.ApplyActionStatus(ctsTaskAction::Recv, 10040));
            Assert::IsTrue(10054UL == status.LastError());
        }
    }

    TEST_METHOD(TotalsCompleteWhenConfirmedPlusInFlightReachTheMaximum)
    {
        ctsIoPatternUdpTransferTotals totals(200);
        ctsTask frame;
        frame.m_trackIo = true;
        frame.m_bufferLength = 100;

        Assert::IsTrue(totals.MoreIo());
        totals.TaskIssued(frame);
        Assert::IsTrue(totals.MoreIo());
        totals.TaskIssued(frame);
        // all bytes are issued: no more IO, and the first completion already reports success (legacy)
        Assert::IsFalse(totals.MoreIo());
        Assert::IsTrue(ctsIoPatternUdpResult::SuccessfullyCompleted == totals.TaskCompleted(frame, 100));
        Assert::IsTrue(100ULL == totals.ConfirmedBytes());
        Assert::IsTrue(100ULL == totals.InFlightBytes());
    }

    TEST_METHOD(UntrackedTasksAreNotCounted)
    {
        ctsIoPatternUdpTransferTotals totals(200);
        ctsTask untracked;
        untracked.m_bufferLength = 39;
        totals.TaskIssued(untracked);
        Assert::IsTrue(0ULL == totals.InFlightBytes());
        Assert::IsTrue(ctsIoPatternUdpResult::NoError == totals.TaskCompleted(untracked, 39));
        Assert::IsTrue(0ULL == totals.ConfirmedBytes());
    }
};

TEST_CLASS(ctsIOPatternUdpServerMediaUnitTest)
{
public:
    TEST_METHOD(ConnectionIdThenFramesWithTheLegacyOffsets)
    {
        TestTime time;
        time.m_nowMs = 1000;
        FakeObserver observer;
        ctsIoPatternUdpServerMedia<FakeTimestampClock> media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);

        Assert::IsTrue(ctsIoPatternUdpServerStep::SendConnectionId == media.Next().m_step);

        // the base time is taken when the ID has been issued and the next request arrives; frames are numbered from 1 (Q23)
        time.m_nowMs = 1010;
        auto next = media.Next();
        Assert::IsTrue(ctsIoPatternUdpServerStep::SendFrame == next.m_step);
        Assert::IsTrue(1010 + 100 - 1010 == next.m_timeOffsetMs);
        Assert::IsTrue(1010 == media.BaseTimeMs());

        // the frame is requested once; nothing more until it completes
        Assert::IsTrue(ctsIoPatternUdpServerStep::None == media.Next().m_step);

        media.Completed(false, c_frameBytes);
        Assert::IsTrue(2UL == media.CurrentFrame());
        time.m_nowMs = 1100;
        next = media.Next();
        Assert::IsTrue(ctsIoPatternUdpServerStep::SendFrame == next.m_step);
        Assert::IsTrue(1010 + 200 - 1100 == next.m_timeOffsetMs);
        Assert::IsTrue(static_cast<int64_t>(c_frameBytes) * 8 == observer.m_bits);
    }

    TEST_METHOD(ConnectionIdCompletionIsNotFrameData)
    {
        TestTime time;
        FakeObserver observer;
        ctsIoPatternUdpServerMedia<FakeTimestampClock> media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);
        std::ignore = media.Next();
        media.Completed(true, 39);
        Assert::IsTrue(0LL == observer.m_bits);
        Assert::IsTrue(1UL == media.CurrentFrame());
    }

    TEST_METHOD(PartialFrameCompletionDoesNotAdvance)
    {
        TestTime time;
        FakeObserver observer;
        ctsIoPatternUdpServerMedia<FakeTimestampClock> media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);
        std::ignore = media.Next();
        std::ignore = media.Next();
        media.Completed(false, 40);
        Assert::IsTrue(1UL == media.CurrentFrame());
        media.Completed(false, 60);
        Assert::IsTrue(2UL == media.CurrentFrame());
    }
};

TEST_CLASS(ctsIOPatternUdpClientMediaUnitTest)
{
public:
    TEST_METHOD(FirstReceiveStartsTheScheduleAndArmsBothTimers)
    {
        MediaHarness harness;
        harness.m_time.m_nowMs = 50;

        const auto length = harness.m_media.NextReceiveLength();
        Assert::IsTrue(length.has_value() && c_frameBytes == *length);
        Assert::IsTrue(50 == harness.m_media.Schedule().BaseTimeMs());
        // the START resend: one frame period plus 500 ms; the renderer: the initial buffer's two frame periods
        Assert::IsTrue(harness.m_start.m_armed == std::vector<int64_t>{600});
        Assert::IsTrue(harness.m_renderer.m_armed == std::vector<int64_t>{200});

        // the next two calls hand out the remaining posted receives, then none are needed
        Assert::IsTrue(harness.m_media.NextReceiveLength().has_value());
        Assert::IsTrue(harness.m_media.NextReceiveLength().has_value());
        Assert::IsFalse(harness.m_media.NextReceiveLength().has_value());
        Assert::IsTrue(0UL == harness.m_media.ReceivesNeeded());
        Assert::IsTrue(1 == harness.m_start.m_armed.size());
    }

    TEST_METHOD(StartIsResentUntilFramesArrive)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();

        harness.m_media.OnStartTimer();
        harness.m_media.OnStartTimer();
        Assert::IsTrue(2 == harness.m_sink.m_starts);
        Assert::IsTrue(3 == harness.m_start.m_armed.size());

        Assert::IsFalse(harness.Record(1));
        harness.m_media.OnStartTimer();
        Assert::IsTrue(2 == harness.m_sink.m_starts);
        Assert::IsTrue(3 == harness.m_start.m_armed.size());
    }

    TEST_METHOD(NothingReceivedEndsInFatalAbortWithAllFramesDropped)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();

        harness.m_time.m_nowMs = 300;
        harness.m_media.OnRendererTimer();

        Assert::IsTrue(1 == harness.m_sink.m_fatalAborts);
        Assert::IsTrue(0 == harness.m_sink.m_aborts);
        Assert::IsTrue(4LL == harness.m_observer.m_droppedBulk);
        Assert::IsTrue(1 == harness.m_observer.m_errors);
        Assert::IsTrue(harness.m_media.Finished());

        // a late timer does nothing more
        harness.m_media.OnRendererTimer();
        harness.m_media.OnStartTimer();
        Assert::IsTrue(1 == harness.m_sink.m_fatalAborts);
        Assert::IsTrue(0 == harness.m_sink.m_starts);
    }

    TEST_METHOD(AllFramesRenderedThenAbort)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();

        Assert::IsFalse(harness.Record(1));
        Assert::IsFalse(harness.Record(2));
        Assert::IsFalse(harness.Record(3));
        Assert::IsTrue(harness.Record(4));

        // every frame is already due: one timer callback renders the stream and ends it
        harness.m_time.m_nowMs = 100000;
        harness.m_media.OnRendererTimer();

        Assert::IsTrue(4 == harness.m_observer.m_successful);
        Assert::IsTrue(0 == harness.m_observer.m_dropped);
        Assert::IsTrue(1 == harness.m_sink.m_aborts);
        Assert::IsTrue(0 == harness.m_sink.m_fatalAborts);
        Assert::IsTrue(harness.m_media.Finished());
        Assert::IsTrue(4 * c_frameBytes * 8LL == harness.m_observer.m_bits);
    }

    TEST_METHOD(MissingDuplicateAndOutOfRangeFrames)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();

        // frame 1 arrives twice, frame 2 never, frame 3 once, frame 4 half
        std::ignore = harness.Record(1);
        std::ignore = harness.Record(1);
        std::ignore = harness.Record(3);
        std::ignore = harness.m_media.ClassifyReceive(MakeFrameDatagram(harness.m_shared.m_send, 60, 4, 0, 1000));
        std::ignore = harness.m_media.RecordData(MakeFrameDatagram(harness.m_shared.m_send, 60, 4, 0, 1000));
        // beyond the final frame is an error frame
        std::ignore = harness.Record(9);
        Assert::IsTrue(1 == harness.m_observer.m_error);

        harness.m_time.m_nowMs = 100000;
        harness.m_media.OnRendererTimer();

        Assert::IsTrue(1 == harness.m_observer.m_successful);
        Assert::IsTrue(1 == harness.m_observer.m_duplicate);
        Assert::IsTrue(2 == harness.m_observer.m_dropped);
        Assert::IsTrue(1 == harness.m_sink.m_aborts);
    }

    TEST_METHOD(ClassificationOfEachReceiveKind)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();
        std::ignore = harness.m_media.NextReceiveLength();
        std::ignore = harness.m_media.NextReceiveLength();
        Assert::IsTrue(0UL == harness.m_media.ReceivesNeeded());

        const std::vector<char> empty;
        Assert::IsTrue(ctsIoPatternUdpReceiveKind::ZeroByte == harness.m_media.ClassifyReceive(empty));
        Assert::IsTrue(ctsIoPatternUdpReceiveKind::Invalid == harness.m_media.ClassifyReceive(std::vector<char>(10, 0x7f)));

        std::vector<char> idDatagram(c_udpFramingConnectionIdDatagramBytes, 'a');
        const std::vector<char> id(c_udpFramingConnectionIdBytes, 'b');
        ctsIoPatternUdpFraming::EncodeConnectionId(idDatagram, std::span<const char, c_udpFramingConnectionIdBytes>{id});
        Assert::IsTrue(ctsIoPatternUdpReceiveKind::ConnectionId == harness.m_media.ClassifyReceive(idDatagram));
        // the ID datagram asks for the next receive
        Assert::IsTrue(1UL == harness.m_media.ReceivesNeeded());
        Assert::IsTrue(2 == harness.m_observer.m_errors);
    }

    TEST_METHOD(ZeroByteReceiveAfterFinishIsIgnored)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();
        harness.m_time.m_nowMs = 300;
        harness.m_media.OnRendererTimer();
        Assert::IsTrue(harness.m_media.Finished());

        Assert::IsTrue(ctsIoPatternUdpReceiveKind::ZeroByteAfterFinish == harness.m_media.ClassifyReceive(std::vector<char>{}));
        Assert::IsTrue(1 == harness.m_observer.m_errors);
        Assert::IsTrue(harness.m_media.AbortCompletedAfterFinish());
    }

    TEST_METHOD(DataReceiveAsksForTheNextReceive)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();
        Assert::IsTrue(2UL == harness.m_media.ReceivesNeeded());
        std::ignore = harness.Record(1);
        Assert::IsTrue(3UL == harness.m_media.ReceivesNeeded());
    }

    TEST_METHOD(StopClosesTheTeardownRace)
    {
        MediaHarness harness;
        harness.m_media.Stop();

        std::ignore = harness.m_media.NextReceiveLength();
        harness.m_media.OnStartTimer();
        harness.m_time.m_nowMs = 100000;
        harness.m_media.OnRendererTimer();

        Assert::IsTrue(harness.m_start.m_armed.empty());
        Assert::IsTrue(harness.m_renderer.m_armed.empty());
        Assert::IsTrue(0 == harness.m_sink.m_starts);
        Assert::IsTrue(0 == harness.m_sink.m_aborts);
        Assert::IsTrue(0 == harness.m_sink.m_fatalAborts);
    }

    TEST_METHOD(JitterUsesTheSenderTimestampsTheLegacySenderWrites)
    {
        // Q22: the sender writes QPC at offset 10 and QPF at offset 18. Frames are sent 100 ms apart (qpf 1000) and
        // received 120 ms apart, so the second frame is 20 ms late relative to the first.
        MediaHarness harness;
        harness.m_time.m_qpf = 1000;
        std::ignore = harness.m_media.NextReceiveLength();

        harness.m_time.m_qpc = 105;
        std::ignore = harness.Record(1, 100);
        harness.m_time.m_qpc = 225;
        std::ignore = harness.Record(2, 200);

        harness.m_time.m_nowMs = 100000;
        harness.m_media.OnRendererTimer();

        Assert::IsTrue(harness.m_observer.m_jitter.size() >= 2);
        Assert::IsTrue(1 == harness.m_observer.m_jitter[0].m_sequenceNumber);
        Assert::IsTrue(100 == harness.m_observer.m_jitter[0].m_senderQpc);
        Assert::IsTrue(1000 == harness.m_observer.m_jitter[0].m_senderQpf);
        Assert::AreEqual(0.0, harness.m_observer.m_jitter[0].m_estimatedTimeInFlightMs, 0.001);
        Assert::AreEqual(20.0, harness.m_observer.m_jitter[1].m_estimatedTimeInFlightMs, 0.001);
    }
};

TEST_CLASS(ctsIOPatternUdpClientEngineUnitTest)
{
public:
    TEST_METHOD(PostsTheConfiguredReceivesThenNone)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        {
            ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            Assert::IsTrue(2 == services.m_timers.size());

            for (auto count = 0; count < 3; ++count)
            {
                const auto task = client.InitiateIo();
                Assert::IsTrue(ctsTaskAction::Recv == task.m_ioAction);
                Assert::IsTrue(ctsTask::BufferType::Dynamic == task.m_bufferType);
                Assert::IsTrue(c_frameBytes == task.m_bufferLength);
                Assert::IsFalse(task.m_trackIo);
            }
            Assert::IsTrue(IsEmpty(client.InitiateIo()));
            Assert::IsFalse(services.m_timers[0]->m_armed.empty());
            Assert::IsFalse(services.m_timers[1]->m_armed.empty());
            Assert::IsTrue(0 == client.GetRioBufferIdCount());
        }
    }

    TEST_METHOD(ConnectionIdDatagramIsCopiedAndAsksForAnotherReceive)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

        const auto first = client.InitiateIo();
        std::ignore = client.InitiateIo();
        std::ignore = client.InitiateIo();
        Assert::IsTrue(IsEmpty(client.InitiateIo()));

        std::vector<char> datagram(c_udpFramingConnectionIdDatagramBytes);
        const std::vector<char> id(c_udpFramingConnectionIdBytes, 'k');
        ctsIoPatternUdpFraming::EncodeConnectionId(datagram, std::span<const char, c_udpFramingConnectionIdBytes>{id});
        Deliver(first, datagram);

        Assert::IsTrue(ctsIoStatus::ContinueIo == client.CompleteIo(first, static_cast<uint32_t>(datagram.size()), NO_ERROR));
        Assert::IsTrue(0 == memcmp(client.Statistics().m_connectionIdentifier, id.data(), id.size()));
        Assert::IsFalse(IsEmpty(client.InitiateIo()));
    }

    TEST_METHOD(FullStreamEndsWithAnAbortCompletion)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        std::vector<ctsTask> callbackTasks;
        client.RegisterCallback([&callbackTasks](const ctsTask& task) { callbackTasks.push_back(task); });

        for (int64_t sequence = 1; sequence <= 4; ++sequence)
        {
            const auto task = client.InitiateIo();
            const auto datagram = MakeFrameDatagram(buffers.m_send, c_frameBytes, sequence, sequence * 100, 1000);
            Deliver(task, datagram);
            Assert::IsTrue(ctsIoStatus::ContinueIo == client.CompleteIo(task, c_frameBytes, NO_ERROR));
        }
        Assert::IsTrue(4 == client.Statistics().m_bitsReceived.GetValue() / (c_frameBytes * 8));

        time.m_nowMs = 100000;
        services.m_timers[0]->m_onFire();
        Assert::IsTrue(4 == services.m_observer.m_successful);
        Assert::IsTrue(4 == client.Statistics().m_successfulFrames.GetValue());
        Assert::IsTrue(callbackTasks.size() == 1 && ctsTaskAction::Abort == callbackTasks[0].m_ioAction);
        Assert::IsTrue(0 < services.m_lockCount);

        Assert::IsTrue(ctsIoStatus::CompletedIo == client.CompleteIo(callbackTasks[0], 0, NO_ERROR));
        Assert::IsTrue(NO_ERROR == client.GetLastPatternError());
        Assert::IsTrue(IsEmpty(client.InitiateIo()));
    }

    // Q25: every timer callback takes the socket lock through the services seam before touching the engine
    TEST_METHOD(EachTimerCallbackAcquiresTheSocketLock)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        client.SetParent(std::shared_ptr<ctsSocket>{});
        client.RegisterCallback([](const ctsTask&) {});
        std::ignore = client.InitiateIo();

        const auto before = services.m_lockCount;
        services.m_timers[1]->m_onFire();
        Assert::IsTrue(before < services.m_lockCount, L"the START timer takes the lock");
        const auto afterStart = services.m_lockCount;
        time.m_nowMs = 100;
        services.m_timers[0]->m_onFire();
        Assert::IsTrue(afterStart < services.m_lockCount, L"the renderer timer takes the lock");
    }

    TEST_METHOD(StartTimerSendsAStaticStartTask)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        std::vector<ctsTask> callbackTasks;
        client.RegisterCallback([&callbackTasks](const ctsTask& task) { callbackTasks.push_back(task); });

        std::ignore = client.InitiateIo();
        services.m_timers[1]->m_onFire();

        Assert::IsTrue(1 == callbackTasks.size());
        const auto& start = callbackTasks[0];
        Assert::IsTrue(ctsTaskAction::Send == start.m_ioAction);
        Assert::IsTrue(ctsTask::BufferType::Static == start.m_bufferType);
        Assert::IsTrue(5UL == start.m_bufferLength);
        Assert::IsFalse(start.m_trackIo);
        Assert::IsTrue(0 == memcmp(start.m_buffer, "START", 5));
        // the START send's completion changes nothing
        Assert::IsTrue(ctsIoStatus::ContinueIo == client.CompleteIo(start, 5, NO_ERROR));
    }

    TEST_METHOD(NothingReceivedFailsWithNotAllDataTransferred)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        std::vector<ctsTask> callbackTasks;
        client.RegisterCallback([&callbackTasks](const ctsTask& task) { callbackTasks.push_back(task); });

        std::ignore = client.InitiateIo();
        time.m_nowMs = 300;
        services.m_timers[0]->m_onFire();

        Assert::IsTrue(callbackTasks.size() == 1 && ctsTaskAction::FatalAbort == callbackTasks[0].m_ioAction);
        Assert::IsTrue(4LL == services.m_observer.m_droppedBulk);
        Assert::IsTrue(ctsIoStatus::FailedIo == client.CompleteIo(callbackTasks[0], 0, NO_ERROR));
        Assert::IsTrue(c_notAllData == client.GetLastPatternError());
        Assert::IsTrue(IsEmpty(client.InitiateIo()));
    }

    TEST_METHOD(PayloadMismatchFailsWithTheBitPatternError)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

        const auto task = client.InitiateIo();
        auto datagram = MakeFrameDatagram(buffers.m_send, c_frameBytes, 1, 100, 1000);
        datagram.back() = static_cast<char>(~datagram.back());
        Deliver(task, datagram);

        Assert::IsTrue(ctsIoStatus::FailedIo == client.CompleteIo(task, c_frameBytes, NO_ERROR));
        Assert::IsTrue(c_badPattern == client.GetLastPatternError());
        Assert::IsTrue(1 == services.m_observer.m_errors);
    }

    TEST_METHOD(PayloadIsNotVerifiedWhenNotRequested)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), false, FakeTimestampClock{&time});

        const auto task = client.InitiateIo();
        auto datagram = MakeFrameDatagram(buffers.m_send, c_frameBytes, 1, 100, 1000);
        datagram.back() = static_cast<char>(~datagram.back());
        Deliver(task, datagram);
        Assert::IsTrue(ctsIoStatus::ContinueIo == client.CompleteIo(task, c_frameBytes, NO_ERROR));
    }

    TEST_METHOD(ZeroByteAndInvalidReceivesFailWithNotAllDataTransferred)
    {
        {
            FakeServices services;
            SharedBuffers buffers;
            TestTime time;
            ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            const auto task = client.InitiateIo();
            Assert::IsTrue(ctsIoStatus::FailedIo == client.CompleteIo(task, 0, NO_ERROR));
            Assert::IsTrue(c_notAllData == client.GetLastPatternError());
        }
        {
            FakeServices services;
            SharedBuffers buffers;
            TestTime time;
            ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            const auto task = client.InitiateIo();
            memset(task.m_buffer, 0x7f, 10);
            Assert::IsTrue(ctsIoStatus::FailedIo == client.CompleteIo(task, 10, NO_ERROR));
            Assert::IsTrue(c_notAllData == client.GetLastPatternError());
        }
    }

    TEST_METHOD(ReceiveErrorFailsAndALaterReceiveErrorKeepsTheFirst)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

        const auto first = client.InitiateIo();
        const auto second = client.InitiateIo();
        Assert::IsTrue(ctsIoStatus::FailedIo == client.CompleteIo(first, 0, WSAECONNRESET));
        Assert::IsTrue(ctsIoStatus::FailedIo == client.CompleteIo(second, 0, WSAEMSGSIZE));
        Assert::IsTrue(static_cast<uint32_t>(WSAECONNRESET) == client.GetLastPatternError());
        Assert::IsTrue(IsEmpty(client.InitiateIo()));
    }

    TEST_METHOD(DestructionStopsAndCancelsBothTimers)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        {
            ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            Assert::IsTrue(0 == services.m_cancelCount);
        }
        Assert::IsTrue(2 == services.m_cancelCount);
    }

    TEST_METHOD(ConstructionRejectsTooFewFrames)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        auto settings = MakeSettings();
        settings.m_bufferedFrames = 0;
        auto construct = [&]() { ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), settings, true, FakeTimestampClock{&time}); };
        Assert::ExpectException<wil::ResultException>(construct);
    }

    TEST_METHOD(PrintStatisticsReportsTheStatusAsItIs)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeTimestampClock> client(services, buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        const auto task = client.InitiateIo();
        std::ignore = client.CompleteIo(task, 0, WSAECONNRESET);

        wil::network::socket_address local;
        wil::network::socket_address remote;
        client.PrintStatistics(local, remote);
        Assert::IsTrue(1 == services.m_printCount);
        Assert::IsTrue(static_cast<uint32_t>(WSAECONNRESET) == services.m_printedError);
    }
};

TEST_CLASS(ctsIOPatternUdpServerEngineUnitTest)
{
public:
    TEST_METHOD(SendsTheConnectionIdThenPacedFrames)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        time.m_nowMs = 1000;
        ctsIoPatternUdpServer<FakeTimestampClock> server(services, buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});

        const auto idTask = server.InitiateIo();
        Assert::IsTrue(ctsTaskAction::Send == idTask.m_ioAction);
        Assert::IsTrue(ctsTask::BufferType::UdpConnectionId == idTask.m_bufferType);
        Assert::IsTrue(c_udpFramingConnectionIdDatagramBytes == idTask.m_bufferLength);
        Assert::IsFalse(idTask.m_trackIo);
        std::vector<char> decoded(c_udpFramingConnectionIdBytes);
        Assert::IsTrue(ctsIoPatternUdpFraming::TryDecodeConnectionId(
            std::span<const char>{idTask.m_buffer, idTask.m_bufferLength}, std::span<char, c_udpFramingConnectionIdBytes>{decoded}));
        Assert::IsTrue(0 == memcmp(decoded.data(), server.Statistics().m_connectionIdentifier, decoded.size()));
        Assert::IsTrue(ctsIoStatus::ContinueIo == server.CompleteIo(idTask, idTask.m_bufferLength, NO_ERROR));

        for (uint32_t frame = 1; frame <= 3; ++frame)
        {
            time.m_nowMs = 1000 + static_cast<int64_t>(frame - 1) * 100;
            const auto task = server.InitiateIo();
            Assert::IsTrue(ctsTaskAction::Send == task.m_ioAction);
            Assert::IsTrue(ctsTask::BufferType::Static == task.m_bufferType);
            Assert::IsTrue(c_frameBytes == task.m_bufferLength);
            Assert::IsTrue(task.m_trackIo);
            Assert::IsTrue(buffers.m_send.data() == task.m_buffer);
            Assert::IsTrue((frame - 1) * c_frameBytes == task.m_bufferOffset);
            // the first frame waits one frame period (Q23); later frames are due on the schedule
            Assert::IsTrue(static_cast<int64_t>(100) == task.m_timeOffsetMilliseconds);

            // one frame is outstanding at a time
            Assert::IsTrue(IsEmpty(server.InitiateIo()));

            const auto status = server.CompleteIo(task, c_frameBytes, NO_ERROR);
            Assert::IsTrue((3 == frame ? ctsIoStatus::CompletedIo : ctsIoStatus::ContinueIo) == status);
        }

        Assert::IsTrue(IsEmpty(server.InitiateIo()));
        Assert::IsTrue(NO_ERROR == server.GetLastPatternError());
        Assert::IsTrue(3 * c_frameBytes * 8LL == server.Statistics().m_bitsReceived.GetValue());
        Assert::IsTrue(3 * c_frameBytes * 8LL == services.m_observer.m_bits);
    }

    TEST_METHOD(SendErrorFailsTheConnection)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpServer<FakeTimestampClock> server(services, buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});

        const auto idTask = server.InitiateIo();
        Assert::IsTrue(ctsIoStatus::FailedIo == server.CompleteIo(idTask, 0, WSAECONNRESET));
        Assert::IsTrue(static_cast<uint32_t>(WSAECONNRESET) == server.GetLastPatternError());
        Assert::IsTrue(IsEmpty(server.InitiateIo()));
    }

    TEST_METHOD(UsesNoReceiveSlotsBeyondTheConnectionIdAndNoRio)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpServer<FakeTimestampClock> server(services, buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});
        Assert::IsTrue(0 == server.GetRioBufferIdCount());
        Assert::IsTrue(services.m_timers.empty());
    }
};
} // namespace ctsUnitTest
