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
#include <atomic>
#include <bit>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>
#include "ctsIOPatternBufferPolicy.hpp"
#include "ctsIOPatternUdpClient.h"
#include "ctsIOPatternUdpServer.h"
#include "ctsIOPatternUdpServices.h"
#include "ctsSocket.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>

#include "..\ctsStressSupport.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace ctsTraffic;
using namespace ctsTraffic::pattern;

namespace
{
struct UdpCapture
{
    bool m_listening;
    ctsConfig::MediaStreamSettings m_media;
    uint64_t m_transferSize{0};
    wil::network::socket_address m_printedLocalAddr{};
    wil::network::socket_address m_printedRemoteAddr{};
    std::optional<ctsUdpStatistics> m_printedStats;
    uint32_t m_printedError{0};
    int m_errorPrints{0};
    std::vector<std::wstring> m_errorMessages;
    std::vector<std::pair<ctsIoPatternUdpFrameEntry, ctsIoPatternUdpFrameEntry>> m_jitter;
};

thread_local UdpCapture* g_udpCapture = nullptr;
std::mutex g_udpCaptureMutex;

constexpr uint32_t c_maxBuffer = 1400;
constexpr uint32_t c_frameBytes = 100;
constexpr uint32_t c_clientTestFrames = 4;
}

namespace ctsTraffic::ctsConfig
{
ctsConfigSettings* g_configSettings = nullptr;

bool IsListening() noexcept { return g_udpCapture->m_listening; }
const MediaStreamSettings& GetMediaStream() noexcept
{
    static constexpr MediaStreamSettings framingDefaults{
        .BitsPerSecond = static_cast<int64_t>(c_frameBytes) * 8,
        .FramesPerSecond = 1,
        .BufferDepthSeconds = 1,
        .StreamLengthSeconds = 1,
        .DatagramMaxSize = c_maxBuffer,
        .FrameSizeBytes = c_frameBytes,
        .StreamLengthFrames = 1,
        .BufferedFrames = 1
    };
    return g_udpCapture != nullptr ? g_udpCapture->m_media : framingDefaults;
}
uint64_t GetTransferSize() noexcept { return g_udpCapture->m_transferSize; }
uint32_t GetBufferSize() noexcept { return c_frameBytes; }
uint32_t GetMaxBufferSize() noexcept { return c_maxBuffer; }
uint32_t GetMinBufferSize() noexcept { return c_frameBytes; }
int64_t GetTcpBytesPerSecond() noexcept { return 0; }
TcpShutdownType GetShutdownType() noexcept { return g_configSettings->TcpShutdown; }
bool ShutdownCalled() noexcept { return false; }
uint32_t ConsoleVerbosity() noexcept { return 0; }
float GetStatusTimeStamp() noexcept { return 0.0f; }

void PrintConnectionResults(
    const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr, uint32_t error, const ctsUdpStatistics& stats) noexcept
{
    if (g_udpCapture != nullptr)
    {
        g_udpCapture->m_printedLocalAddr = localAddr;
        g_udpCapture->m_printedRemoteAddr = remoteAddr;
        g_udpCapture->m_printedStats.emplace(stats);
        g_udpCapture->m_printedError = error;
    }
}

void PrintConnectionResults(
    const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsTcpStatistics&) noexcept {}
void PrintTcpDetails(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET, const ctsTcpStatistics&) noexcept {}
void PrintDebug(_In_ _Printf_format_string_ PCWSTR, ...) noexcept {}
void PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR format, ...) noexcept
{
    if (g_udpCapture == nullptr)
    {
        return;
    }
    ++g_udpCapture->m_errorPrints;
    va_list args;
    va_start(args, format);
    std::wstring formatted;
    if (SUCCEEDED(wil::details::str_vprintf_nothrow<std::wstring>(formatted, format, args)))
    {
        g_udpCapture->m_errorMessages.push_back(std::move(formatted));
    }
    va_end(args);
}
void PrintException(const std::exception&) noexcept {}
void PrintJitterUpdate(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry& previous) noexcept
{
    if (g_udpCapture != nullptr)
    {
        g_udpCapture->m_jitter.emplace_back(current, previous);
    }
}
}

namespace ctsTraffic
{
ctsSocket::ctsSocket(std::weak_ptr<ctsSocketState> parent) noexcept :
    m_lock(ctsConfig::ctsConfigSettings::c_CriticalSectionSpinlock),
    m_parent(std::move(parent))
{
}

_No_competing_thread_ ctsSocket::~ctsSocket() noexcept = default;
}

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

struct NoexceptTaskLog
{
    static constexpr size_t c_capacity = 16;
    std::array<ctsTask, c_capacity> m_tasks{};
    size_t m_count{0};
    bool m_overflow{false};

    void Push(const ctsTask& task) noexcept
    {
        if (m_count < c_capacity)
        {
            m_tasks[m_count++] = task;
        }
        else
        {
            m_overflow = true;
        }
    }

    [[nodiscard]] size_t size() const noexcept
    {
        return m_count;
    }

    [[nodiscard]] bool empty() const noexcept
    {
        return m_count == 0;
    }

    [[nodiscard]] const ctsTask& operator[](size_t index) const noexcept
    {
        return m_tasks[index];
    }
};

class FakeServices;

class FakeTimer final
{
public:
    FakeTimer() = default;
    // the engine-facing form: registers with FakeServices so a test can drive the timer
    explicit FakeTimer(ctsIoPatternUdpTimerCallback_t timerCallback);

    void Arm(int64_t delayMs) noexcept
    {
        if (m_canceled)
        {
            return;
        }
        m_armed.push_back(delayMs);
        m_pendingDelay = delayMs;
    }

    void DisarmPermanently() noexcept
    {
        m_canceled = true;
        m_pendingDelay.reset();
    }

    void CancelAndWait() noexcept
    {
        if (m_callbackInFlight)
        {
            SimulateInFlightCallback();
        }
        DisarmPermanently();
        if (m_cancelCounter != nullptr)
        {
            ++*m_cancelCounter;
        }
    }

    void Fire() noexcept
    {
        if (m_canceled || !m_pendingDelay.has_value())
        {
            return;
        }
        m_pendingDelay.reset();
        if (m_timerCallback)
        {
            m_timerCallback();
        }
    }

    void SimulateInFlightCallback() const noexcept
    {
        if (m_timerCallback)
        {
            m_timerCallback();
        }
    }

    std::vector<int64_t> m_armed;
    std::optional<int64_t> m_pendingDelay;
    ctsIoPatternUdpTimerCallback_t m_timerCallback;
    int* m_cancelCounter{nullptr};
    // a callback is running while CancelAndWait waits
    bool m_callbackInFlight{false};
    bool m_canceled{false};
};

class FakeSink final
{
public:
    void SendStart() noexcept
    {
        ++m_starts;
    }

    void SendAbort() noexcept
    {
        ++m_aborts;
    }

    void SendFatalAbort() noexcept
    {
        ++m_fatalAborts;
    }

    int m_starts{0};
    int m_aborts{0};
    int m_fatalAborts{0};
};

class FakeObserver
{
public:
    void ReserveJitter(size_t frameCount)
    {
        m_jitter.reserve(frameCount);
        m_previousJitter.reserve(frameCount);
    }

    void AddBitsReceived(int64_t bits) noexcept
    {
        m_bits += bits;
    }

    void IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept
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

    void AddDroppedFrames(int64_t frames) noexcept
    {
        m_droppedBulk += frames;
    }

    void PrintJitter(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry& previous) noexcept
    {
        m_jitter.push_back(current);
        m_previousJitter.push_back(previous);
    }

    void PrintError(const wchar_t*) noexcept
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
    std::vector<ctsIoPatternUdpFrameEntry> m_previousJitter;
};

// The fake Services: like the production one it is a set of static members that the engines call without an instance, so
// everything it records is process-wide static state. Each test constructs one FakeServices on its first line (before
// any engine): the constructor and destructor reset the recorded state. The members are then read through that
// local, e.g. services.m_timers; that is the static state, not per-instance state.
class FakeServices final
{
public:
    using Timer = FakeTimer;

    FakeServices() noexcept
    {
        Reset();
    }

    ~FakeServices() noexcept
    {
        Reset();
    }

    FakeServices(const FakeServices&) = delete;
    FakeServices& operator=(const FakeServices&) = delete;
    FakeServices(FakeServices&&) = delete;
    FakeServices& operator=(FakeServices&&) = delete;

    static void Reset() noexcept
    {
        m_observer = FakeObserver{};
        m_timers.clear();
        m_lockCount = 0;
        m_cancelCount = 0;
        m_printCount = 0;
        m_printedError = 0;
        m_requireParent = false;
    }

    static void AddBitsReceived(int64_t bits) noexcept
    {
        m_observer.AddBitsReceived(bits);
    }

    static void IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept
    {
        m_observer.IncrementFrames(counter);
    }

    static void AddDroppedFrames(int64_t frames) noexcept
    {
        m_observer.AddDroppedFrames(frames);
    }

    static void PrintJitter(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry& previous) noexcept
    {
        m_observer.PrintJitter(current, previous);
    }

    static void PrintError(const wchar_t* text) noexcept
    {
        m_observer.PrintError(text);
    }

    static ctsIoPatternUdpSocketLock AcquireSocketLock(const std::weak_ptr<ctsSocket>& parent) noexcept
    {
        ++m_lockCount;
        return ctsIoPatternUdpSocketLock{!m_requireParent || !parent.expired()};
    }

    static void PrintConnectionResults(
        const wil::network::socket_address&, const wil::network::socket_address&, uint32_t error, const ctsUdpStatistics&) noexcept
    {
        m_printedError = error;
        ++m_printCount;
    }

    static inline FakeObserver m_observer;
    // the engine owns the timers (as members): valid until the engine is destroyed
    static inline std::vector<FakeTimer*> m_timers;
    static inline int m_lockCount{0};
    static inline int m_cancelCount{0};
    static inline int m_printCount{0};
    static inline uint32_t m_printedError{0};
    // when set, the lock is falsy once the parent socket has expired (as with the production services)
    static inline bool m_requireParent{false};
};

static_assert(ctsIoPatternUdpServicesType<FakeServices>);

FakeTimer::FakeTimer(ctsIoPatternUdpTimerCallback_t timerCallback) :
    m_timerCallback(std::move(timerCallback)),
    m_cancelCounter(&FakeServices::m_cancelCount)
{
    FakeServices::m_timers.push_back(this);
}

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

    [[nodiscard]] ctsIoPatternSharedBuffers Get() const noexcept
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
    settings.m_finalFrame = c_clientTestFrames;
    settings.m_bufferedFrames = 2;
    settings.m_frameSizeBytes = c_frameBytes;
    settings.m_maxDatagramBytes = c_maxBuffer;
    settings.m_receivesToPost = 3;
    return settings;
}

// a data datagram as it arrives on the wire: header, then the send pattern from offset 0
std::vector<char> MakeFrameDatagram(const std::vector<char>& pattern, size_t bytes, int64_t sequence, int64_t senderQpc, int64_t senderQpf)
{
    std::vector<char> datagram(bytes);
    memcpy(datagram.data(), &c_udpFramingFlagData, c_udpFramingFlagBytes);
    memcpy(datagram.data() + c_udpFramingSequenceOffset, &sequence, sizeof(sequence));
    memcpy(datagram.data() + c_udpFramingQpcOffset, &senderQpc, sizeof(senderQpc));
    memcpy(datagram.data() + c_udpFramingQpfOffset, &senderQpf, sizeof(senderQpf));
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
constexpr uint32_t c_running = static_cast<uint32_t>(ctsTraffic::c_statusIoRunning);

// installs a capture and a config for the production services, and restores the previous ones
struct CapturedConfig
{
    CapturedConfig() noexcept
    {
        g_udpCapture = &m_capture;
        ctsConfig::g_configSettings = m_config.get();
    }

    ~CapturedConfig() noexcept
    {
        g_udpCapture = m_previousCapture;
        ctsConfig::g_configSettings = m_previousConfig;
    }

    CapturedConfig(const CapturedConfig&) = delete;
    CapturedConfig& operator=(const CapturedConfig&) = delete;
    CapturedConfig(CapturedConfig&&) = delete;
    CapturedConfig& operator=(CapturedConfig&&) = delete;

    std::lock_guard<std::mutex> m_lock{g_udpCaptureMutex};
    UdpCapture* m_previousCapture{g_udpCapture};
    ctsConfig::ctsConfigSettings* m_previousConfig{ctsConfig::g_configSettings};
    std::unique_ptr<ctsConfig::ctsConfigSettings> m_config{std::make_unique<ctsConfig::ctsConfigSettings>()};
    UdpCapture m_capture{};
};

// client scenarios at one frame per second: final frame 4, two buffered frames, two receives posted
struct ClientScenario
{
    static constexpr size_t c_renderer = 0;
    static constexpr size_t c_start = 1;

    ClientScenario()
    {
        SetTime(10000);
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            m_client.RegisterCallback([tasks = &m_callbacks](const ctsTask& task) noexcept { tasks->Push(task); }));
    }

    static ctsIoPatternUdpClientSettings Settings() noexcept
    {
        auto settings = MakeSettings();
        settings.m_framesPerSecond = 1;
        settings.m_receivesToPost = 2;
        return settings;
    }

    void SetTime(int64_t ms) noexcept
    {
        m_time.m_nowMs = ms;
        m_time.m_qpc = ms; // qpf is 1000
    }

    ctsTask Receive()
    {
        const auto task = m_client.InitiateIo();
        Assert::IsTrue(task.m_ioAction == ctsTaskAction::Recv);
        return task;
    }

    void Complete(const ctsTask& task, const std::vector<char>& datagram)
    {
        Deliver(task, datagram);
        Assert::IsTrue(m_client.CompleteIo(task, static_cast<uint32_t>(datagram.size()), NO_ERROR) == ctsIoStatus::ContinueIo);
    }

    [[nodiscard]] std::vector<char> Frame(int64_t sequence, int64_t senderQpc) const
    {
        return MakeFrameDatagram(m_buffers.m_send, c_frameBytes, sequence, senderQpc, 1000);
    }

    // the START timer fires after one frame period plus 500 ms
    void SendStart()
    {
        auto& timer = *m_services.m_timers[c_start];
        Assert::IsTrue(timer.m_pendingDelay == int64_t{1500});
        SetTime(11500);
        timer.Fire();
        Assert::IsTrue(m_callbacks.size() == 1);
        const auto& start = m_callbacks[0];
        Assert::IsTrue(start.m_ioAction == ctsTaskAction::Send);
        Assert::AreEqual(5U, start.m_bufferLength);
        Assert::IsTrue(memcmp(start.m_buffer, "START", 5) == 0);
        Assert::IsTrue(m_client.CompleteIo(start, 5, NO_ERROR) == ctsIoStatus::ContinueIo);
    }

    FakeServices m_services;
    SharedBuffers m_buffers;
    TestTime m_time;
    NoexceptTaskLog m_callbacks;
    ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> m_client{m_buffers.Get(), Settings(), true, FakeTimestampClock{&m_time}};
};

// one frame per second, two frames; the second send is issued 250 ms after it was due
void RunServerPacedFrames(bool failSecondFrame)
{
    FakeServices services;
    SharedBuffers buffers;
    TestTime time;
    time.m_nowMs = 10000;
    ctsIoPatternUdpServer<FakeServices, FakeTimestampClock> server(buffers.Get(), 1, c_frameBytes, 2 * c_frameBytes, FakeTimestampClock{&time});

    const auto id = server.InitiateIo();
    Assert::IsTrue(id.m_ioAction == ctsTaskAction::Send);
    Assert::IsTrue(id.m_bufferType == ctsTask::BufferType::UdpConnectionId);
    Assert::AreEqual(c_udpFramingConnectionIdDatagramBytes, id.m_bufferLength);
    Assert::IsFalse(id.m_trackIo);
    uint16_t flag{};
    memcpy(&flag, id.m_buffer, sizeof(flag));
    Assert::IsTrue(flag == c_udpFramingFlagId);
    const char* connectionId = id.m_buffer + c_udpFramingFlagBytes;
    for (size_t index = 0; index < c_udpFramingConnectionIdBytes - 1; ++index)
    {
        const char ch = connectionId[index];
        const bool dash = index == 8 || index == 13 || index == 18 || index == 23;
        Assert::IsTrue(dash ? ch == '-' : isxdigit(static_cast<unsigned char>(ch)) != 0, L"connection ID format");
    }
    Assert::IsTrue(connectionId[c_udpFramingConnectionIdBytes - 1] == '\0');
    Assert::IsTrue(memcmp(connectionId, server.Statistics().m_connectionIdentifier, c_udpFramingConnectionIdBytes) == 0);
    Assert::IsTrue(server.CompleteIo(id, id.m_bufferLength, NO_ERROR) == ctsIoStatus::ContinueIo);

    const auto checkFrame = [&buffers](const ctsTask& task, uint32_t offset, int64_t delayMs) {
        Assert::IsTrue(task.m_ioAction == ctsTaskAction::Send);
        Assert::IsTrue(task.m_bufferType == ctsTask::BufferType::Static);
        Assert::IsTrue(task.m_trackIo && !task.m_waitAll);
        Assert::AreEqual(c_frameBytes, task.m_bufferLength);
        Assert::AreEqual(offset, task.m_bufferOffset);
        Assert::AreEqual(0U, task.m_expectedPatternOffset);
        Assert::AreEqual(delayMs, task.m_timeOffsetMilliseconds);
        Assert::IsTrue(buffers.m_send.data() == task.m_buffer);
    };

    const auto first = server.InitiateIo();
    checkFrame(first, 0, 1000);
    Assert::IsTrue(IsEmpty(server.InitiateIo()), L"one frame is outstanding at a time");
    time.m_nowMs = 12250;
    Assert::IsTrue(server.CompleteIo(first, c_frameBytes, NO_ERROR) == ctsIoStatus::ContinueIo);

    const auto second = server.InitiateIo();
    checkFrame(second, c_frameBytes, -250);
    Assert::IsTrue(IsEmpty(server.InitiateIo()));

    const uint32_t secondBytes = failSecondFrame ? 0 : c_frameBytes;
    const auto error = static_cast<uint32_t>(failSecondFrame ? WSAECONNRESET : NO_ERROR);
    Assert::IsTrue((failSecondFrame ? ctsIoStatus::FailedIo : ctsIoStatus::CompletedIo) == server.CompleteIo(second, secondBytes, error));
    Assert::AreEqual(error, server.GetLastPatternError());
    Assert::IsTrue(IsEmpty(server.InitiateIo()), L"no task after the terminal status");

    const auto bits = static_cast<int64_t>(c_frameBytes + secondBytes) * 8;
    Assert::AreEqual(bits, server.Statistics().m_bitsReceived.GetValue());
    Assert::AreEqual(bits, services.m_observer.m_bits);
    server.PrintStatistics({}, {});
    Assert::AreEqual(1, services.m_printCount);
    Assert::AreEqual(error, services.m_printedError);
}

struct MediaHarness
{
    MediaHarness() :
        m_media(FakeTimestampClock{&m_time}, MakeSettings(), m_renderer, m_start, m_sink, m_observer)
    {
        m_observer.ReserveJitter(c_clientTestFrames);
    }

    TestTime m_time;
    FakeTimer m_renderer;
    FakeTimer m_start;
    FakeSink m_sink;
    FakeObserver m_observer;
    ctsIoPatternUdpClientMedia<FakeTimestampClock, FakeTimer, FakeSink, FakeObserver> m_media;
    SharedBuffers m_shared;

    // records one data datagram the way the engine does after classification
    bool Record(int64_t sequence, int64_t senderQpc = 0)
    {
        const auto datagram = MakeFrameDatagram(m_shared.m_send, c_frameBytes, sequence, senderQpc, 1000);
        Assert::IsTrue(ctsIoPatternUdpReceiveKind::Data == m_media.ClassifyReceive(datagram));
        return m_media.RecordData(datagram);
    }

    // one renderer timer callback: steps until the policy re-arms or has nothing more to do
    void RunRendererTimer() noexcept
    {
        while (!m_media.RendererStep())
        {
        }
    }

    // hands out every receive the policy currently needs and returns how many there were
    uint32_t PostNeededReceives() noexcept
    {
        uint32_t count = 0;
        while (m_media.NextReceiveLength().has_value())
        {
            ++count;
        }
        return count;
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

        status.UpdateResult(ctsIoPatternError::TooFewBytes, true);
        status.UpdateResult(ctsIoPatternError::SuccessfullyCompleted, true);
        status.UpdateResult(ctsIoPatternError::CorruptedBytes, true);
        Assert::IsTrue(c_notAllData == status.LastError());
        Assert::IsTrue(status.Failed());
        Assert::IsTrue(ctsIoStatus::FailedIo == status.Current());
    }

    // Q24: a success with no bytes transferred is a failure; an earlier error is kept
    TEST_METHOD(ZeroByteSuccessIsReportedAsNotAllDataTransferred)
    {
        ctsIoPatternUdpStatus status;
        status.UpdateResult(ctsIoPatternError::SuccessfullyCompleted, false);
        Assert::IsTrue(c_notAllData == status.LastError());
        Assert::IsTrue(status.Failed());

        ctsIoPatternUdpStatus withError;
        withError.UpdateResult(ctsIoPatternError::CorruptedBytes, true);
        withError.UpdateResult(ctsIoPatternError::SuccessfullyCompleted, false);
        Assert::IsTrue(c_badPattern == withError.LastError());

        ctsIoPatternUdpStatus withBytes;
        withBytes.UpdateResult(ctsIoPatternError::SuccessfullyCompleted, true);
        Assert::IsTrue(NO_ERROR == withBytes.LastError());
        Assert::IsFalse(withBytes.Failed());
    }

    TEST_METHOD(SuccessIsAlsoFinal)
    {
        ctsIoPatternUdpStatus status;
        status.UpdateResult(ctsIoPatternError::NoError, true);
        Assert::IsTrue(ctsIoStatus::ContinueIo == status.Current());

        status.UpdateResult(ctsIoPatternError::SuccessfullyCompleted, true);
        status.UpdateResult(ctsIoPatternError::CorruptedBytes, true);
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
        // all bytes are issued: no more IO, and the first completion already reports success
        Assert::IsFalse(totals.MoreIo());
        Assert::IsTrue(totals.TaskCompleted(frame, 100) == ctsIoPatternError::SuccessfullyCompleted);
        Assert::IsTrue(100ULL == totals.ConfirmedBytes());
        Assert::IsFalse(totals.MoreIo(), L"the other frame is still in flight");
    }

    TEST_METHOD(UntrackedTasksAreNotCounted)
    {
        ctsIoPatternUdpTransferTotals totals(39);
        ctsTask untracked;
        untracked.m_bufferLength = 39;
        totals.TaskIssued(untracked);
        Assert::IsTrue(totals.MoreIo());
        Assert::IsTrue(totals.TaskCompleted(untracked, 39) == ctsIoPatternError::NoError);
        Assert::IsTrue(0ULL == totals.ConfirmedBytes());
    }
};

TEST_CLASS(ctsIOPatternUdpServerMediaUnitTest)
{
public:
    TEST_METHOD(ConnectionIdThenFramesWithScheduleOffsets)
    {
        TestTime time;
        time.m_nowMs = 1000;
        FakeObserver observer;
        ctsIoPatternUdpServerMedia media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);

        Assert::IsTrue(ctsIoPatternUdpServerStep::SendConnectionId == media.Next().m_step);

        // the base time is taken when the ID has been issued and the next request arrives; frames are numbered from 1 (Q23)
        time.m_nowMs = 1010;
        auto next = media.Next();
        Assert::IsTrue(next.m_step == ctsIoPatternUdpServerStep::SendFrame);
        Assert::IsTrue(next.m_timeOffsetMs == 1010 + 100 - 1010);
        Assert::IsTrue(media.BaseTimeMs() == 1010);

        // the frame is requested once; nothing more until it completes
        Assert::IsTrue(media.Next().m_step == ctsIoPatternUdpServerStep::None);

        media.Completed(false, c_frameBytes);
        time.m_nowMs = 1100;
        next = media.Next();
        Assert::IsTrue(next.m_step == ctsIoPatternUdpServerStep::SendFrame);
        Assert::IsTrue(next.m_timeOffsetMs == 1010 + 200 - 1100);
        Assert::IsTrue(observer.m_bits == static_cast<int64_t>(c_frameBytes) * 8);
    }

    TEST_METHOD(ConnectionIdCompletionIsNotFrameData)
    {
        TestTime time;
        FakeObserver observer;
        ctsIoPatternUdpServerMedia media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);
        std::ignore = media.Next();
        media.Completed(true, 39);
        Assert::IsTrue(observer.m_bits == 0LL);
        const auto next = media.Next();
        Assert::IsTrue(next.m_step == ctsIoPatternUdpServerStep::SendFrame);
        Assert::IsTrue(next.m_timeOffsetMs == int64_t{100}, L"still the first frame");
    }

    TEST_METHOD(PartialFrameCompletionDoesNotAdvance)
    {
        TestTime time;
        FakeObserver observer;
        ctsIoPatternUdpServerMedia media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);
        std::ignore = media.Next();
        std::ignore = media.Next();
        media.Completed(false, 40);
        Assert::IsTrue(media.Next().m_step == ctsIoPatternUdpServerStep::None);
        media.Completed(false, 60);
        const auto next = media.Next();
        Assert::IsTrue(next.m_step == ctsIoPatternUdpServerStep::SendFrame);
        Assert::IsTrue(next.m_timeOffsetMs == int64_t{200}, L"the second frame");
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
        harness.RunRendererTimer();

        Assert::IsTrue(1 == harness.m_sink.m_fatalAborts);
        Assert::IsTrue(0 == harness.m_sink.m_aborts);
        Assert::IsTrue(4LL == harness.m_observer.m_droppedBulk);
        Assert::IsTrue(1 == harness.m_observer.m_errors);
        Assert::IsTrue(harness.m_media.AbortCompletedAfterFinish());

        // a late timer does nothing more
        harness.RunRendererTimer();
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
        harness.RunRendererTimer();

        Assert::IsTrue(4 == harness.m_observer.m_successful);
        Assert::IsTrue(0 == harness.m_observer.m_dropped);
        Assert::IsTrue(1 == harness.m_sink.m_aborts);
        Assert::IsTrue(0 == harness.m_sink.m_fatalAborts);
        Assert::IsTrue(harness.m_media.AbortCompletedAfterFinish());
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
        harness.RunRendererTimer();

        Assert::IsTrue(1 == harness.m_observer.m_successful);
        Assert::IsTrue(1 == harness.m_observer.m_duplicate);
        Assert::IsTrue(2 == harness.m_observer.m_dropped);
        Assert::IsTrue(1 == harness.m_sink.m_aborts);
    }

    TEST_METHOD(LateFrameForAnAlreadyRenderedSequenceIsAnErrorFrame)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();
        std::ignore = harness.Record(1);

        // only frame 1 is due: the next one is 100 ms away
        harness.m_time.m_nowMs = 200;
        harness.RunRendererTimer();
        Assert::IsTrue(harness.m_observer.m_successful == 1);
        Assert::IsTrue(harness.m_observer.m_error == 0);

        Assert::IsFalse(harness.Record(1));
        Assert::IsTrue(harness.m_observer.m_error == 1);
        Assert::IsTrue(harness.m_observer.m_successful == 1);
        Assert::IsTrue(harness.m_observer.m_bits == 2 * c_frameBytes * 8LL, L"late bytes still count as received");
    }

    TEST_METHOD(ClassificationOfEachReceiveKind)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();
        std::ignore = harness.m_media.NextReceiveLength();
        std::ignore = harness.m_media.NextReceiveLength();
        Assert::IsFalse(harness.m_media.NextReceiveLength().has_value());

        const std::vector<char> empty;
        Assert::IsTrue(ctsIoPatternUdpReceiveKind::ZeroByte == harness.m_media.ClassifyReceive(empty));
        Assert::IsTrue(ctsIoPatternUdpReceiveKind::Invalid == harness.m_media.ClassifyReceive(std::vector<char>(10, 0x7f)));

        std::vector<char> idDatagram(c_udpFramingConnectionIdDatagramBytes, 'a');
        const std::vector<char> id(c_udpFramingConnectionIdBytes, 'b');
        ctsIoPatternUdpFraming::EncodeConnectionId(idDatagram, std::span<const char, c_udpFramingConnectionIdBytes>{id});
        Assert::IsTrue(ctsIoPatternUdpReceiveKind::ConnectionId == harness.m_media.ClassifyReceive(idDatagram));
        // the ID datagram asks for the next receive
        Assert::IsTrue(harness.PostNeededReceives() == 1U);
        Assert::IsTrue(harness.m_observer.m_errors == 2);
    }

    TEST_METHOD(ZeroByteReceiveAfterFinishIsIgnored)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();
        harness.m_time.m_nowMs = 300;
        harness.RunRendererTimer();

        Assert::IsTrue(ctsIoPatternUdpReceiveKind::ZeroByteAfterFinish == harness.m_media.ClassifyReceive(std::vector<char>{}));
        Assert::IsTrue(1 == harness.m_observer.m_errors);
        Assert::IsTrue(harness.m_media.AbortCompletedAfterFinish());
    }

    TEST_METHOD(DataReceiveAsksForTheNextReceive)
    {
        MediaHarness harness;
        std::ignore = harness.m_media.NextReceiveLength();
        Assert::IsTrue(harness.PostNeededReceives() == 2U);
        std::ignore = harness.Record(1);
        Assert::IsTrue(harness.PostNeededReceives() == 1U);
    }

    CTS_STRESS_TEST_METHOD(StopClosesTheTeardownRace)
    {
        MediaHarness harness;
        harness.m_media.Stop();

        std::ignore = harness.m_media.NextReceiveLength();
        harness.m_media.OnStartTimer();
        harness.m_time.m_nowMs = 100000;
        harness.RunRendererTimer();

        Assert::IsTrue(harness.m_start.m_armed.empty());
        Assert::IsTrue(harness.m_renderer.m_armed.empty());
        Assert::IsTrue(0 == harness.m_sink.m_starts);
        Assert::IsTrue(0 == harness.m_sink.m_aborts);
        Assert::IsTrue(0 == harness.m_sink.m_fatalAborts);
    }

    TEST_METHOD(JitterUsesTheSenderTimestampsFromTheDataHeader)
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
        harness.RunRendererTimer();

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
    TEST_METHOD(ClientMixedFrames)
    {
        constexpr char c_peerId[c_udpFramingConnectionIdBytes] = "12345678-9abc-4def-8123-456789abcdef";
        ClientScenario scenario;
        auto& client = scenario.m_client;
        auto& services = scenario.m_services;

        const auto idReceive = scenario.Receive();
        const auto retained = scenario.Receive();
        Assert::IsTrue(idReceive.m_buffer != retained.m_buffer);
        Assert::IsTrue(IsEmpty(client.InitiateIo()), L"two receives outstanding");

        std::vector<char> idDatagram(c_udpFramingConnectionIdDatagramBytes);
        ctsIoPatternUdpFraming::EncodeConnectionId(idDatagram, std::span<const char, c_udpFramingConnectionIdBytes>{c_peerId});
        scenario.Complete(idReceive, idDatagram);
        scenario.SendStart();

        scenario.SetTime(12000);
        scenario.Complete(scenario.Receive(), scenario.Frame(1, 100));

        // the re-armed START timer does not resend once data has arrived, and does not arm again
        scenario.SetTime(13000);
        services.m_timers[ClientScenario::c_start]->Fire();
        Assert::IsTrue(scenario.m_callbacks.size() == 1);
        Assert::IsFalse(services.m_timers[ClientScenario::c_start]->m_pendingDelay.has_value());

        scenario.Complete(scenario.Receive(), scenario.Frame(3, 100));
        scenario.Complete(scenario.Receive(), scenario.Frame(3, 100)); // duplicate
        scenario.Complete(scenario.Receive(), scenario.Frame(5, 100)); // beyond the final frame
        scenario.SetTime(14000);
        scenario.Complete(scenario.Receive(), scenario.Frame(4, 3100));

        auto& renderer = *services.m_timers[ClientScenario::c_renderer];
        Assert::IsTrue(renderer.m_pendingDelay == int64_t{2000});
        scenario.SetTime(15000);
        renderer.Fire();
        Assert::IsFalse(renderer.m_pendingDelay.has_value());
        Assert::IsTrue(scenario.m_callbacks.size() == 2);
        const auto& abort = scenario.m_callbacks[1];
        Assert::IsTrue(abort.m_ioAction == ctsTaskAction::Abort);

        Assert::IsTrue(client.CompleteIo(retained, 0, NO_ERROR) == ctsIoStatus::ContinueIo, L"zero-byte receive after finish");
        Assert::IsTrue(client.CompleteIo(abort, 0, NO_ERROR) == ctsIoStatus::CompletedIo);

        const auto& stats = client.Statistics();
        Assert::AreEqual(int64_t{5} * c_frameBytes * 8, stats.m_bitsReceived.GetValue());
        Assert::AreEqual(int64_t{2}, stats.m_successfulFrames.GetValue());
        Assert::AreEqual(int64_t{1}, stats.m_droppedFrames.GetValue());
        Assert::AreEqual(int64_t{1}, stats.m_duplicateFrames.GetValue());
        Assert::AreEqual(int64_t{1}, stats.m_errorFrames.GetValue());
        Assert::IsTrue(memcmp(stats.m_connectionIdentifier, c_peerId, sizeof(c_peerId)) == 0);

        // rows: frame 1, dropped frame 2, frame 4; the duplicate frame 3 prints none
        const auto& jitter = services.m_observer.m_jitter;
        const auto& previous = services.m_observer.m_previousJitter;
        Assert::AreEqual(size_t{3}, jitter.size());
        Assert::AreEqual(size_t{3}, previous.size());
        Assert::AreEqual(int64_t{1}, jitter[0].m_sequenceNumber);
        Assert::AreEqual(int64_t{100}, jitter[0].m_senderQpc);
        Assert::IsTrue(ctsIoPatternUdpFrameEntry{} == previous[0]);
        Assert::IsTrue(ctsIoPatternUdpFrameEntry{.m_sequenceNumber = 2} == jitter[1]);
        Assert::IsTrue(ctsIoPatternUdpFrameEntry{} == previous[1]);
        Assert::AreEqual(int64_t{4}, jitter[2].m_sequenceNumber);
        Assert::IsTrue(previous[2] == jitter[0], L"the previous successful frame is frame 1");
        // received 2000 ms apart, sent 3000 ms apart
        Assert::AreEqual(-1000.0, jitter[2].m_estimatedTimeInFlightMs, 0.001);
        Assert::AreEqual(uint32_t{NO_ERROR}, client.GetLastPatternError());
        Assert::IsTrue(IsEmpty(client.InitiateIo()), L"no task after the terminal status");
    }

    TEST_METHOD(ClientAllLost)
    {
        ClientScenario scenario;
        auto& client = scenario.m_client;
        auto& services = scenario.m_services;

        const auto first = scenario.Receive();
        const auto second = scenario.Receive();
        scenario.SendStart();

        scenario.SetTime(12000);
        services.m_timers[ClientScenario::c_renderer]->Fire();
        Assert::IsFalse(services.m_timers[ClientScenario::c_renderer]->m_pendingDelay.has_value());
        Assert::IsTrue(scenario.m_callbacks.size() == 2);
        const auto& fatal = scenario.m_callbacks[1];
        Assert::IsTrue(fatal.m_ioAction == ctsTaskAction::FatalAbort);

        Assert::IsTrue(client.CompleteIo(fatal, 0, NO_ERROR) == ctsIoStatus::FailedIo);
        Assert::IsTrue(client.CompleteIo(first, 0, WSA_OPERATION_ABORTED) == ctsIoStatus::FailedIo);
        Assert::IsTrue(client.CompleteIo(second, 0, WSA_OPERATION_ABORTED) == ctsIoStatus::FailedIo);
        Assert::IsTrue(client.GetLastPatternError() == c_notAllData);
        Assert::IsTrue(IsEmpty(client.InitiateIo()));

        Assert::AreEqual(int64_t{4}, client.Statistics().m_droppedFrames.GetValue());
        Assert::AreEqual(int64_t{0}, client.Statistics().m_bitsReceived.GetValue());
        Assert::AreEqual(int64_t{4}, services.m_observer.m_droppedBulk);
        Assert::AreEqual(1, services.m_observer.m_errors);
        Assert::IsTrue(services.m_observer.m_jitter.empty());
    }

    TEST_METHOD(StopUnderLockDisarmsTimersAndBlocksRearmAndCallbacks)
    {
        {
            ClientScenario scenario;
            auto& services = scenario.m_services;
            std::ignore = scenario.Receive();

            scenario.m_client.StopUnderLock();
            Assert::AreEqual(size_t{2}, services.m_timers.size());
            for (const auto* timer : services.m_timers)
            {
                Assert::IsTrue(timer->m_canceled);
                Assert::IsFalse(timer->m_pendingDelay.has_value());
            }
            Assert::AreEqual(0, services.m_cancelCount, L"StopUnderLock must not wait for callbacks");
            Assert::IsTrue(scenario.m_client.Media().Stopped());

            // callbacks already in flight do nothing
            scenario.SetTime(100000);
            services.m_timers[ClientScenario::c_start]->SimulateInFlightCallback();
            services.m_timers[ClientScenario::c_renderer]->SimulateInFlightCallback();
            Assert::IsTrue(scenario.m_callbacks.empty());
            Assert::AreEqual(int64_t{0}, services.m_observer.m_droppedBulk);
        }
        {
            // stopping before the first IO means nothing is ever armed
            ClientScenario scenario;
            scenario.m_client.StopUnderLock();
            std::ignore = scenario.m_client.InitiateIo();
            for (const auto* timer : scenario.m_services.m_timers)
            {
                Assert::IsTrue(timer->m_armed.empty());
            }
        }
    }

    TEST_METHOD(TimerCallbacksDoNothingOnceTheParentSocketExpired)
    {
        ClientScenario scenario;
        auto& services = scenario.m_services;
        services.m_requireParent = true;
        auto parent = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
        scenario.m_client.SetParent(parent);
        std::ignore = scenario.Receive();

        // with a live parent the callback acts
        services.m_timers[ClientScenario::c_start]->SimulateInFlightCallback();
        Assert::IsTrue(scenario.m_callbacks.size() == 1);

        parent.reset();
        const auto startArms = services.m_timers[ClientScenario::c_start]->m_armed.size();
        const auto rendererArms = services.m_timers[ClientScenario::c_renderer]->m_armed.size();
        scenario.SetTime(100000);
        services.m_timers[ClientScenario::c_start]->SimulateInFlightCallback();
        services.m_timers[ClientScenario::c_renderer]->SimulateInFlightCallback();

        Assert::IsTrue(scenario.m_callbacks.size() == 1);
        Assert::AreEqual(startArms, services.m_timers[ClientScenario::c_start]->m_armed.size());
        Assert::AreEqual(rendererArms, services.m_timers[ClientScenario::c_renderer]->m_armed.size());
        Assert::AreEqual(int64_t{0}, services.m_observer.m_droppedBulk);
        Assert::AreEqual(0, services.m_observer.m_errors);
    }

    TEST_METHOD(DrainShutdownStopsTheMediaBeforeWaitingForCallbacks)
    {
        ClientScenario scenario;
        auto& services = scenario.m_services;
        std::ignore = scenario.Receive();
        scenario.SetTime(100000);
        Assert::AreEqual(size_t{2}, services.m_timers.size());
        for (auto* timer : services.m_timers)
        {
            timer->m_callbackInFlight = true;
        }

        scenario.m_client.DrainShutdown();

        // a callback that was still running during the wait found the media stopped
        Assert::IsTrue(scenario.m_callbacks.empty());
        Assert::AreEqual(int64_t{0}, services.m_observer.m_droppedBulk);
        Assert::AreEqual(0, services.m_observer.m_dropped);
        Assert::AreEqual(0, services.m_observer.m_errors);
    }

    TEST_METHOD(DrainShutdownAndDestructorAreIdempotent)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        {
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            std::ignore = client.InitiateIo();

            // without a prior StopUnderLock, DrainShutdown stops the media itself
            client.DrainShutdown();
            Assert::IsTrue(client.Media().Stopped());
            Assert::AreEqual(2, services.m_cancelCount);
            client.StopUnderLock();
            client.DrainShutdown();
            Assert::AreEqual(4, services.m_cancelCount);
        }
        Assert::AreEqual(6, services.m_cancelCount);
    }

    TEST_METHOD(PostsTheConfiguredReceivesThenNone)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        {
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            Assert::IsTrue(services.m_timers.size() == 2);

            for (auto count = 0; count < 3; ++count)
            {
                const auto task = client.InitiateIo();
                Assert::IsTrue(task.m_ioAction == ctsTaskAction::Recv);
                Assert::IsTrue(task.m_bufferType == ctsTask::BufferType::Dynamic);
                Assert::IsTrue(task.m_bufferLength == c_frameBytes);
                Assert::IsFalse(task.m_trackIo);
            }
            Assert::IsTrue(IsEmpty(client.InitiateIo()));
            Assert::IsFalse(services.m_timers[0]->m_armed.empty());
            Assert::IsFalse(services.m_timers[1]->m_armed.empty());
            Assert::IsTrue(client.GetRioBufferIdCount() == 0);
        }
    }

    TEST_METHOD(ConnectionIdDatagramIsCopiedAndAsksForAnotherReceive)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

        const auto first = client.InitiateIo();
        std::ignore = client.InitiateIo();
        std::ignore = client.InitiateIo();
        Assert::IsTrue(IsEmpty(client.InitiateIo()));

        std::vector<char> datagram(c_udpFramingConnectionIdDatagramBytes);
        std::vector<char> id(c_udpFramingConnectionIdBytes, 'k');
        id.back() = '\0';
        ctsIoPatternUdpFraming::EncodeConnectionId(datagram, std::span<const char, c_udpFramingConnectionIdBytes>{id});
        Deliver(first, datagram);

        Assert::IsTrue(client.CompleteIo(first, static_cast<uint32_t>(datagram.size()), NO_ERROR) == ctsIoStatus::ContinueIo);
        Assert::IsTrue(memcmp(client.Statistics().m_connectionIdentifier, id.data(), id.size()) == 0);
        Assert::IsFalse(IsEmpty(client.InitiateIo()));
    }

    TEST_METHOD(ConnectionIdDatagramWithoutNulTerminatorIsForcedNulTerminated)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

        const auto first = client.InitiateIo();

        std::vector<char> datagram(c_udpFramingConnectionIdDatagramBytes, 'A');
        memcpy(datagram.data(), &c_udpFramingFlagId, c_udpFramingFlagBytes);
        Deliver(first, datagram);

        Assert::IsTrue(client.CompleteIo(first, static_cast<uint32_t>(datagram.size()), NO_ERROR) == ctsIoStatus::ContinueIo);

        std::array<char, c_udpFramingConnectionIdBytes - 1> expectedPrefix{};
        expectedPrefix.fill('A');
        const auto& connectionId = client.Statistics().m_connectionIdentifier;
        Assert::AreEqual(0, memcmp(connectionId, expectedPrefix.data(), expectedPrefix.size()));
        Assert::AreEqual(static_cast<char>(0), connectionId[c_udpFramingConnectionIdBytes - 1]);
        Assert::AreEqual(
            static_cast<size_t>(c_udpFramingConnectionIdBytes - 1),
            strnlen(connectionId, c_udpFramingConnectionIdBytes));
    }

    TEST_METHOD(NonPositiveSenderQpfDatagramsProduceZeroFiniteJitter)
    {
        constexpr int64_t c_minInt64 = (std::numeric_limits<int64_t>::min)();

        FakeServices services;
        services.m_observer.ReserveJitter(c_clientTestFrames);
        SharedBuffers buffers;
        TestTime time;
        time.m_qpf = 1000;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        NoexceptTaskLog callbackTasks;
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            client.RegisterCallback([&callbackTasks](const ctsTask& task) noexcept { callbackTasks.Push(task); }));

        constexpr std::array<int64_t, c_clientTestFrames> senderQpfs{1000, 0, -1, c_minInt64};
        for (uint32_t index = 0; index < c_clientTestFrames; ++index)
        {
            const auto sequence = static_cast<int64_t>(index + 1);
            time.m_qpc = 5000 + sequence * 1000;
            const auto task = client.InitiateIo();
            const auto datagram = MakeFrameDatagram(buffers.m_send, c_frameBytes, sequence, sequence * 500, senderQpfs[index]);
            Deliver(task, datagram);
            Assert::IsTrue(client.CompleteIo(task, c_frameBytes, NO_ERROR) == ctsIoStatus::ContinueIo);
        }

        time.m_nowMs = 100000;
        services.m_timers[0]->m_timerCallback();

        Assert::IsFalse(callbackTasks.m_overflow);
        Assert::AreEqual(static_cast<size_t>(c_clientTestFrames), services.m_observer.m_jitter.size());
        for (const auto& entry : services.m_observer.m_jitter)
        {
            Assert::IsTrue(std::isfinite(entry.m_estimatedTimeInFlightMs));
            Assert::AreEqual(0.0, entry.m_estimatedTimeInFlightMs);
        }
    }

    TEST_METHOD(FullStreamEndsWithAnAbortCompletion)
    {
        FakeServices services;
        services.m_observer.ReserveJitter(c_clientTestFrames);
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        NoexceptTaskLog callbackTasks;
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            client.RegisterCallback([&callbackTasks](const ctsTask& task) noexcept { callbackTasks.Push(task); }));

        for (int64_t sequence = 1; sequence <= 4; ++sequence)
        {
            const auto task = client.InitiateIo();
            const auto datagram = MakeFrameDatagram(buffers.m_send, c_frameBytes, sequence, sequence * 100, 1000);
            Deliver(task, datagram);
            Assert::IsTrue(client.CompleteIo(task, c_frameBytes, NO_ERROR) == ctsIoStatus::ContinueIo);
        }
        Assert::IsTrue(client.Statistics().m_bitsReceived.GetValue() / (c_frameBytes * 8) == 4);

        time.m_nowMs = 100000;
        services.m_timers[0]->m_timerCallback();
        Assert::IsFalse(callbackTasks.m_overflow);
        Assert::IsTrue(services.m_observer.m_successful == 4);
        Assert::IsTrue(client.Statistics().m_successfulFrames.GetValue() == 4);
        Assert::IsTrue(callbackTasks.size() == 1 && callbackTasks[0].m_ioAction == ctsTaskAction::Abort);
        Assert::IsTrue(services.m_lockCount > 0);

        Assert::IsTrue(client.CompleteIo(callbackTasks[0], 0, NO_ERROR) == ctsIoStatus::CompletedIo);
        Assert::IsTrue(client.GetLastPatternError() == NO_ERROR);
        Assert::IsTrue(IsEmpty(client.InitiateIo()));
    }

    // Q25: every timer callback takes the socket lock through the services seam before touching the engine
    TEST_METHOD(EachTimerCallbackAcquiresTheSocketLock)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        client.SetParent(std::shared_ptr<ctsSocket>{});
        Assert::AreEqual(static_cast<DWORD>(ERROR_SUCCESS), client.RegisterCallback([](const ctsTask&) noexcept {}));
        std::ignore = client.InitiateIo();

        const auto before = services.m_lockCount;
        services.m_timers[1]->m_timerCallback();
        Assert::IsTrue(before < services.m_lockCount, L"the START timer takes the lock");
        const auto afterStart = services.m_lockCount;
        time.m_nowMs = 100;
        services.m_timers[0]->m_timerCallback();
        Assert::IsTrue(afterStart < services.m_lockCount, L"the renderer timer takes the lock");
    }

    TEST_METHOD(StartTimerSendsAStaticStartTask)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        NoexceptTaskLog callbackTasks;
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            client.RegisterCallback([&callbackTasks](const ctsTask& task) noexcept { callbackTasks.Push(task); }));

        std::ignore = client.InitiateIo();
        services.m_timers[1]->m_timerCallback();

        Assert::IsFalse(callbackTasks.m_overflow);
        Assert::IsTrue(callbackTasks.size() == 1);
        const auto& start = callbackTasks[0];
        Assert::IsTrue(start.m_ioAction == ctsTaskAction::Send);
        Assert::IsTrue(start.m_bufferType == ctsTask::BufferType::Static);
        Assert::IsTrue(start.m_bufferLength == 5UL);
        Assert::IsFalse(start.m_trackIo);
        Assert::IsTrue(memcmp(start.m_buffer, "START", 5) == 0);
        // the START send's completion changes nothing
        Assert::IsTrue(client.CompleteIo(start, 5, NO_ERROR) == ctsIoStatus::ContinueIo);
    }

    TEST_METHOD(NothingReceivedFailsWithNotAllDataTransferred)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        NoexceptTaskLog callbackTasks;
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            client.RegisterCallback([&callbackTasks](const ctsTask& task) noexcept { callbackTasks.Push(task); }));

        std::ignore = client.InitiateIo();
        time.m_nowMs = 300;
        services.m_timers[0]->m_timerCallback();

        Assert::IsFalse(callbackTasks.m_overflow);
        Assert::IsTrue(callbackTasks.size() == 1 && callbackTasks[0].m_ioAction == ctsTaskAction::FatalAbort);
        Assert::IsTrue(services.m_observer.m_droppedBulk == 4LL);
        Assert::IsTrue(client.CompleteIo(callbackTasks[0], 0, NO_ERROR) == ctsIoStatus::FailedIo);
        Assert::IsTrue(client.GetLastPatternError() == c_notAllData);
        Assert::IsTrue(IsEmpty(client.InitiateIo()));
    }

    TEST_METHOD(PayloadMismatchFailsWithTheBitPatternError)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

        const auto task = client.InitiateIo();
        auto datagram = MakeFrameDatagram(buffers.m_send, c_frameBytes, 1, 100, 1000);
        datagram.back() = static_cast<char>(~datagram.back());
        Deliver(task, datagram);

        Assert::IsTrue(client.CompleteIo(task, c_frameBytes, NO_ERROR) == ctsIoStatus::FailedIo);
        Assert::IsTrue(client.GetLastPatternError() == c_badPattern);
        Assert::IsTrue(services.m_observer.m_errors == 1);
    }

    TEST_METHOD(PayloadIsNotVerifiedWhenNotRequested)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), false, FakeTimestampClock{&time});

        const auto task = client.InitiateIo();
        auto datagram = MakeFrameDatagram(buffers.m_send, c_frameBytes, 1, 100, 1000);
        datagram.back() = static_cast<char>(~datagram.back());
        Deliver(task, datagram);
        Assert::IsTrue(client.CompleteIo(task, c_frameBytes, NO_ERROR) == ctsIoStatus::ContinueIo);
    }

    TEST_METHOD(ZeroByteAndInvalidReceivesFailWithNotAllDataTransferred)
    {
        {
            FakeServices services;
            SharedBuffers buffers;
            TestTime time;
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            const auto task = client.InitiateIo();
            Assert::IsTrue(client.CompleteIo(task, 0, NO_ERROR) == ctsIoStatus::FailedIo);
            Assert::IsTrue(client.GetLastPatternError() == c_notAllData);
        }
        {
            FakeServices services;
            SharedBuffers buffers;
            TestTime time;
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            const auto task = client.InitiateIo();
            memset(task.m_buffer, 0x7f, 10);
            Assert::IsTrue(client.CompleteIo(task, 10, NO_ERROR) == ctsIoStatus::FailedIo);
            Assert::IsTrue(client.GetLastPatternError() == c_notAllData);
        }
    }

    TEST_METHOD(ReceiveErrorFailsAndALaterReceiveErrorKeepsTheFirst)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

        const auto first = client.InitiateIo();
        const auto second = client.InitiateIo();
        Assert::IsTrue(client.CompleteIo(first, 0, WSAECONNRESET) == ctsIoStatus::FailedIo);
        Assert::IsTrue(client.CompleteIo(second, 0, WSAEMSGSIZE) == ctsIoStatus::FailedIo);
        Assert::IsTrue(client.GetLastPatternError() == static_cast<uint32_t>(WSAECONNRESET));
        Assert::IsTrue(IsEmpty(client.InitiateIo()));
    }

    TEST_METHOD(DestructionStopsAndCancelsBothTimers)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        {
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            Assert::IsTrue(services.m_cancelCount == 0);
        }
        Assert::IsTrue(services.m_cancelCount == 2);
    }

    TEST_METHOD(ConstructionRejectsTooFewFrames)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        auto settings = MakeSettings();
        settings.m_bufferedFrames = 0;
        auto construct = [&buffers, &settings, &time]() { ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), settings, true, FakeTimestampClock{&time}); };
        Assert::ExpectException<wil::ResultException>(construct);
    }

    TEST_METHOD(PrintStatisticsReportsTheStatusAsItIs)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        const auto task = client.InitiateIo();
        std::ignore = client.CompleteIo(task, 0, WSAECONNRESET);

        wil::network::socket_address local;
        wil::network::socket_address remote;
        client.PrintStatistics(local, remote);
        Assert::IsTrue(services.m_printCount == 1);
        Assert::IsTrue(services.m_printedError == static_cast<uint32_t>(WSAECONNRESET));
    }
};

TEST_CLASS(ctsIOPatternUdpServerEngineUnitTest)
{
public:
    TEST_METHOD(ServerPacedFramesWithALateClockSendANegativeOffset)
    {
        RunServerPacedFrames(false);
    }

    TEST_METHOD(ServerIssuedFrameError)
    {
        RunServerPacedFrames(true);
    }

    TEST_METHOD(SendsTheConnectionIdThenPacedFrames)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        time.m_nowMs = 1000;
        ctsIoPatternUdpServer<FakeServices, FakeTimestampClock> server(buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});

        const auto idTask = server.InitiateIo();
        Assert::IsTrue(idTask.m_ioAction == ctsTaskAction::Send);
        Assert::IsTrue(idTask.m_bufferType == ctsTask::BufferType::UdpConnectionId);
        Assert::IsTrue(idTask.m_bufferLength == c_udpFramingConnectionIdDatagramBytes);
        Assert::IsFalse(idTask.m_trackIo);
        std::vector<char> decoded(c_udpFramingConnectionIdBytes);
        Assert::IsTrue(ctsIoPatternUdpFraming::TryDecodeConnectionId(
            std::span<const char>{idTask.m_buffer, idTask.m_bufferLength}, std::span<char, c_udpFramingConnectionIdBytes>{decoded}));
        Assert::IsTrue(memcmp(decoded.data(), server.Statistics().m_connectionIdentifier, decoded.size()) == 0);
        Assert::IsTrue(server.CompleteIo(idTask, idTask.m_bufferLength, NO_ERROR) == ctsIoStatus::ContinueIo);

        for (uint32_t frame = 1; frame <= 3; ++frame)
        {
            time.m_nowMs = 1000 + static_cast<int64_t>(frame - 1) * 100;
            const auto task = server.InitiateIo();
            Assert::IsTrue(task.m_ioAction == ctsTaskAction::Send);
            Assert::IsTrue(task.m_bufferType == ctsTask::BufferType::Static);
            Assert::IsTrue(task.m_bufferLength == c_frameBytes);
            Assert::IsTrue(task.m_trackIo);
            Assert::IsTrue(buffers.m_send.data() == task.m_buffer);
            Assert::IsTrue(task.m_bufferOffset == (frame - 1) * c_frameBytes);
            // the first frame waits one frame period (Q23); later frames are due on the schedule
            Assert::IsTrue(task.m_timeOffsetMilliseconds == static_cast<int64_t>(100));

            // one frame is outstanding at a time
            Assert::IsTrue(IsEmpty(server.InitiateIo()));

            const auto status = server.CompleteIo(task, c_frameBytes, NO_ERROR);
            Assert::IsTrue(status == (frame == 3 ? ctsIoStatus::CompletedIo : ctsIoStatus::ContinueIo));
        }

        Assert::IsTrue(IsEmpty(server.InitiateIo()));
        Assert::IsTrue(server.GetLastPatternError() == NO_ERROR);
        Assert::IsTrue(server.Statistics().m_bitsReceived.GetValue() == 3 * c_frameBytes * 8LL);
        Assert::IsTrue(services.m_observer.m_bits == 3 * c_frameBytes * 8LL);
    }

    TEST_METHOD(SendErrorFailsTheConnection)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpServer<FakeServices, FakeTimestampClock> server(buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});

        const auto idTask = server.InitiateIo();
        Assert::IsTrue(server.CompleteIo(idTask, 0, WSAECONNRESET) == ctsIoStatus::FailedIo);
        Assert::IsTrue(server.GetLastPatternError() == static_cast<uint32_t>(WSAECONNRESET));
        Assert::IsTrue(IsEmpty(server.InitiateIo()));
    }

    TEST_METHOD(UsesNoReceiveSlotsBeyondTheConnectionIdAndNoRio)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpServer<FakeServices, FakeTimestampClock> server(buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});
        Assert::IsTrue(server.GetRioBufferIdCount() == 0);
        Assert::IsTrue(services.m_timers.empty());
    }
};

TEST_CLASS(ctsIOPatternUdpThreadpoolTimerUnitTest)
{
public:
    TEST_METHOD(ArmPositiveZeroAndNegativeDelaysFirePromptly)
    {
        struct FireState
        {
            std::atomic<int> m_fires{0};
            wil::unique_event m_firstFire{wil::EventOptions::ManualReset};
            wil::unique_event m_extraFire{wil::EventOptions::ManualReset};
        };

        for (const int64_t delayMs : {int64_t{15}, int64_t{0}, int64_t{-50}})
        {
            auto state = std::make_shared<FireState>();
            ctsIoPatternUdpThreadpoolTimer timer([state]() noexcept {
                const int count = state->m_fires.fetch_add(1, std::memory_order_acq_rel) + 1;
                if (count == 1)
                {
                    state->m_firstFire.SetEvent();
                }
                else
                {
                    state->m_extraFire.SetEvent();
                }
            });

            const auto start = std::chrono::steady_clock::now();
            timer.Arm(delayMs);
            Assert::IsTrue(state->m_firstFire.wait(5000),
                wil::str_printf<std::wstring>(L"Arm(%lld) did not fire within timeout", delayMs).c_str());

            const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (delayMs <= 0)
            {
                Assert::IsTrue(elapsedMs < 2000,
                    wil::str_printf<std::wstring>(L"Arm(%lld) took %lld ms instead of firing promptly", delayMs, elapsedMs).c_str());
            }

            // Confirm one-shot semantics: no spurious second fire.
            Assert::IsFalse(state->m_extraFire.wait(60), L"one-shot timer fired more than once");
            timer.CancelAndWait();
            Assert::AreEqual(1, state->m_fires.load(std::memory_order_acquire));
        }
    }

    TEST_METHOD(DisarmPreventsPendingAndSubsequentArmWithoutBlocking)
    {
        // Part 1: Disarm cancels a pending timer and makes subsequent Arm a no-op.
        {
            struct PendingState
            {
                std::atomic<int> m_fires{0};
                wil::unique_event m_fired{wil::EventOptions::ManualReset};
            };
            auto state = std::make_shared<PendingState>();
            ctsIoPatternUdpThreadpoolTimer timer([state]() noexcept {
                state->m_fires.fetch_add(1, std::memory_order_acq_rel);
                state->m_fired.SetEvent();
            });

            timer.Arm(60'000);
            timer.DisarmPermanently();
            timer.Arm(1);

            Assert::IsFalse(state->m_fired.wait(80), L"timer fired after Disarm");
            timer.CancelAndWait();
            Assert::AreEqual(0, state->m_fires.load(std::memory_order_acquire));
        }

        // Part 2: Disarm returns immediately without waiting even while a callback is actively running.
        {
            struct ActiveState
            {
                std::atomic<int> m_fires{0};
                wil::unique_event m_entered{wil::EventOptions::ManualReset};
                wil::unique_event m_allowExit{wil::EventOptions::ManualReset};
            };
            auto state = std::make_shared<ActiveState>();
            ctsIoPatternUdpThreadpoolTimer timer([state]() noexcept {
                state->m_fires.fetch_add(1, std::memory_order_acq_rel);
                state->m_entered.SetEvent();
                (void)state->m_allowExit.wait(5000);
            });
            auto releaseOnExit = wil::scope_exit([state]() noexcept {
                state->m_allowExit.SetEvent();
            });

            timer.Arm(1);
            Assert::IsTrue(state->m_entered.wait(5000), L"active callback did not start");

            const auto start = std::chrono::steady_clock::now();
            timer.DisarmPermanently();
            const auto disarmMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            Assert::IsTrue(disarmMs < 500, L"Disarm blocked while callback was active");

            // Attempt re-arm after Disarm while callback still running.
            timer.Arm(1);
            state->m_allowExit.SetEvent();
            timer.CancelAndWait();
            Assert::AreEqual(1, state->m_fires.load(std::memory_order_acquire));
        }
    }

    TEST_METHOD(CancelAndWaitDrainsActiveSelfRearmingCallbackAndBlocksPostCancelArm)
    {
        struct DrainState
        {
            std::atomic<int> m_fires{0};
            std::atomic<bool> m_cancelReturned{false};
            wil::unique_event m_entered{wil::EventOptions::ManualReset};
            wil::unique_event m_allowExit{wil::EventOptions::ManualReset};
            wil::unique_event m_cancelFinished{wil::EventOptions::ManualReset};
            wil::unique_event m_extraFire{wil::EventOptions::ManualReset};
            std::atomic<ctsIoPatternUdpThreadpoolTimer*> m_timerPtr{nullptr};
        };

        auto state = std::make_shared<DrainState>();
        ctsIoPatternUdpThreadpoolTimer timer([state]() noexcept {
            const int count = state->m_fires.fetch_add(1, std::memory_order_acq_rel) + 1;
            if (count == 1)
            {
                state->m_entered.SetEvent();
                (void)state->m_allowExit.wait(5000);
                if (auto* self = state->m_timerPtr.load(std::memory_order_acquire))
                {
                    // Attempt to re-arm while CancelAndWait is draining.
                    self->Arm(1);
                }
            }
            else
            {
                state->m_extraFire.SetEvent();
            }
        });
        state->m_timerPtr.store(&timer, std::memory_order_release);
        auto releaseOnExit = wil::scope_exit([state]() noexcept {
            state->m_allowExit.SetEvent();
        });

        timer.Arm(1);
        Assert::IsTrue(state->m_entered.wait(5000), L"callback did not enter");

        std::thread cancelThread([&timer, state]() noexcept {
            timer.CancelAndWait();
            state->m_cancelReturned.store(true, std::memory_order_release);
            state->m_cancelFinished.SetEvent();
        });
        auto joinOnExit = wil::scope_exit([&cancelThread, state]() noexcept {
            state->m_allowExit.SetEvent();
            if (cancelThread.joinable())
            {
                cancelThread.join();
            }
        });

        // CancelAndWait must remain blocked while the callback is still executing.
        Assert::IsFalse(state->m_cancelFinished.wait(50), L"CancelAndWait returned while callback was still active");
        Assert::IsFalse(state->m_cancelReturned.load(std::memory_order_acquire));

        state->m_allowExit.SetEvent();
        Assert::IsTrue(state->m_cancelFinished.wait(5000), L"CancelAndWait hung after callback exited");
        cancelThread.join();

        Assert::AreEqual(1, state->m_fires.load(std::memory_order_acquire),
            L"self-rearming callback fired again during CancelAndWait");

        // Post-cancel Arm must be a no-op.
        timer.Arm(1);
        Assert::IsFalse(state->m_extraFire.wait(80), L"post-cancel Arm fired a callback");
        Assert::AreEqual(1, state->m_fires.load(std::memory_order_acquire));
    }

    TEST_METHOD(RepeatedCancelAndWaitAndDestructionAreIdempotent)
    {
        struct IdempotentState
        {
            std::atomic<int> m_fires{0};
            wil::unique_event m_fired{wil::EventOptions::ManualReset};
        };

        // Pending timer canceled repeatedly before destruction.
        {
            auto state = std::make_shared<IdempotentState>();
            ctsIoPatternUdpThreadpoolTimer timer([state]() noexcept {
                state->m_fires.fetch_add(1, std::memory_order_acq_rel);
                state->m_fired.SetEvent();
            });
            timer.Arm(60'000);
            timer.CancelAndWait();
            timer.CancelAndWait();
            timer.CancelAndWait();
            Assert::AreEqual(0, state->m_fires.load(std::memory_order_acquire));
        }

        // Fired timer disarmed and canceled repeatedly before destruction.
        {
            auto state = std::make_shared<IdempotentState>();
            ctsIoPatternUdpThreadpoolTimer timer([state]() noexcept {
                state->m_fires.fetch_add(1, std::memory_order_acq_rel);
                state->m_fired.SetEvent();
            });
            timer.Arm(1);
            Assert::IsTrue(state->m_fired.wait(5000), L"timer did not fire");
            timer.DisarmPermanently();
            timer.CancelAndWait();
            timer.CancelAndWait();
            Assert::AreEqual(1, state->m_fires.load(std::memory_order_acquire));
        }
    }
};

TEST_CLASS(ctsIOPatternUdpProductionServicesUnitTest)
{
public:
    TEST_METHOD(StatsUpdatesWriteUdpStatusDetailsAndLeaveTcpStatusDetailsUntouched)
    {
        CapturedConfig state;
        using Services = ctsIoPatternUdpProductionServices;

        Services::AddBitsReceived(12'800);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Successful);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Successful);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Dropped);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Duplicate);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Duplicate);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Duplicate);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Error);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Error);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Error);
        Services::IncrementFrames(ctsIoPatternUdpFrameCounter::Error);
        Services::AddDroppedFrames(7);

        const auto& udp = ctsConfig::g_configSettings->UdpStatusDetails;
        Assert::AreEqual(int64_t{12'800}, udp.m_bitsReceived.GetValue());
        Assert::AreEqual(int64_t{2}, udp.m_successfulFrames.GetValue());
        Assert::AreEqual(int64_t{8}, udp.m_droppedFrames.GetValue());
        Assert::AreEqual(int64_t{3}, udp.m_duplicateFrames.GetValue());
        Assert::AreEqual(int64_t{4}, udp.m_errorFrames.GetValue());

        const auto& tcp = ctsConfig::g_configSettings->TcpStatusDetails;
        Assert::AreEqual(int64_t{0}, tcp.m_bytesSent.GetValue());
        Assert::AreEqual(int64_t{0}, tcp.m_bytesRecv.GetValue());
        Assert::AreEqual(int64_t{0}, tcp.m_startTime.GetValue());
        Assert::AreEqual(int64_t{0}, tcp.m_endTime.GetValue());
    }

    TEST_METHOD(PrintJitterPrintErrorAndPrintConnectionResultsForwardAccuratelyAndSafely)
    {
        CapturedConfig state;
        using Services = ctsIoPatternUdpProductionServices;

        constexpr ctsIoPatternUdpFrameEntry current{
            .m_bytesReceived = 1400,
            .m_sequenceNumber = 42,
            .m_senderQpc = 100'100,
            .m_senderQpf = 10'000'000,
            .m_receiverQpc = 200'200,
            .m_receiverQpf = 20'000'000,
            .m_estimatedTimeInFlightMs = 3.25
        };
        constexpr ctsIoPatternUdpFrameEntry previous{
            .m_bytesReceived = 1200,
            .m_sequenceNumber = 41,
            .m_senderQpc = 90'050,
            .m_senderQpf = 10'000'000,
            .m_receiverQpc = 190'150,
            .m_receiverQpf = 20'000'000,
            .m_estimatedTimeInFlightMs = 2.75
        };
        Services::PrintJitter(current, previous);

        Assert::AreEqual(size_t{1}, state.m_capture.m_jitter.size());
        const auto& [forwardedCurrent, forwardedPrevious] = state.m_capture.m_jitter[0];
        Assert::AreEqual(current.m_bytesReceived, forwardedCurrent.m_bytesReceived);
        Assert::AreEqual(current.m_sequenceNumber, forwardedCurrent.m_sequenceNumber);
        Assert::AreEqual(current.m_senderQpc, forwardedCurrent.m_senderQpc);
        Assert::AreEqual(current.m_senderQpf, forwardedCurrent.m_senderQpf);
        Assert::AreEqual(current.m_receiverQpc, forwardedCurrent.m_receiverQpc);
        Assert::AreEqual(current.m_receiverQpf, forwardedCurrent.m_receiverQpf);
        Assert::AreEqual(current.m_estimatedTimeInFlightMs, forwardedCurrent.m_estimatedTimeInFlightMs);

        Assert::AreEqual(previous.m_bytesReceived, forwardedPrevious.m_bytesReceived);
        Assert::AreEqual(previous.m_sequenceNumber, forwardedPrevious.m_sequenceNumber);
        Assert::AreEqual(previous.m_senderQpc, forwardedPrevious.m_senderQpc);
        Assert::AreEqual(previous.m_senderQpf, forwardedPrevious.m_senderQpf);
        Assert::AreEqual(previous.m_receiverQpc, forwardedPrevious.m_receiverQpc);
        Assert::AreEqual(previous.m_receiverQpf, forwardedPrevious.m_receiverQpf);
        Assert::AreEqual(previous.m_estimatedTimeInFlightMs, forwardedPrevious.m_estimatedTimeInFlightMs);

        // Format-specifier payload must pass through verbatim without being interpreted as printf directives.
        constexpr const wchar_t* c_formatSpecifierPayload = L"udp error literal %s%n%ws end";
        Services::PrintError(c_formatSpecifierPayload);
        Assert::AreEqual(1, state.m_capture.m_errorPrints);
        Assert::AreEqual(size_t{1}, state.m_capture.m_errorMessages.size());
        Assert::AreEqual(std::wstring(c_formatSpecifierPayload), state.m_capture.m_errorMessages[0]);

        wil::network::socket_address localAddr(AF_INET);
        localAddr.set_address_loopback();
        localAddr.set_port(4444);
        wil::network::socket_address remoteAddr(AF_INET6);
        remoteAddr.set_address_loopback();
        remoteAddr.set_port(5555);

        ctsUdpStatistics stats(1234);
        stats.m_endTime.SetValue(5678);
        stats.m_bitsReceived.SetValue(64'000);
        stats.m_successfulFrames.SetValue(10);
        stats.m_droppedFrames.SetValue(2);
        stats.m_duplicateFrames.SetValue(1);
        stats.m_errorFrames.SetValue(3);

        Services::PrintConnectionResults(localAddr, remoteAddr, WSAETIMEDOUT, stats);

        Assert::IsTrue(state.m_capture.m_printedStats.has_value());
        Assert::IsTrue(localAddr == state.m_capture.m_printedLocalAddr);
        Assert::IsTrue(remoteAddr == state.m_capture.m_printedRemoteAddr);
        Assert::AreEqual(static_cast<uint32_t>(WSAETIMEDOUT), state.m_capture.m_printedError);
        Assert::AreEqual(int64_t{64'000}, state.m_capture.m_printedStats->m_bitsReceived.GetValue());
        Assert::AreEqual(int64_t{10}, state.m_capture.m_printedStats->m_successfulFrames.GetValue());
        Assert::AreEqual(int64_t{2}, state.m_capture.m_printedStats->m_droppedFrames.GetValue());
        Assert::AreEqual(int64_t{1}, state.m_capture.m_printedStats->m_duplicateFrames.GetValue());
        Assert::AreEqual(int64_t{3}, state.m_capture.m_printedStats->m_errorFrames.GetValue());
    }

    TEST_METHOD(AcquireSocketLockReturnsFalsyGuardOnExpiredWeakPtr)
    {
        const std::weak_ptr<ctsSocket> expired;
        const auto guard = ctsIoPatternUdpProductionServices::AcquireSocketLock(expired);
        Assert::IsFalse(static_cast<bool>(guard), L"AcquireSocketLock must return a falsy guard for an expired weak_ptr");
    }







    TEST_METHOD(NoexceptCallbackContracts_RejectThrowingCallables)
    {
        auto throwingPatternCb = [](const ctsTask&) {};
        auto noexceptPatternCb = [](const ctsTask&) noexcept {};
        static_assert(!std::is_constructible_v<ctsIoPatternCallback_t, decltype(throwingPatternCb)>);
        static_assert(std::is_constructible_v<ctsIoPatternCallback_t, decltype(noexceptPatternCb)>);

        auto throwingTimerCb = []() {};
        auto noexceptTimerCb = []() noexcept {};
        static_assert(!std::is_constructible_v<ctsIoPatternUdpTimerCallback_t, decltype(throwingTimerCb)>);
        static_assert(std::is_constructible_v<ctsIoPatternUdpTimerCallback_t, decltype(noexceptTimerCb)>);

        static_assert(noexcept(std::declval<ctsIoPatternInterface&>().ClearCallback()));
        static_assert(noexcept(std::declval<ctsIoPatternUdpClient<FakeServices, FakeTimestampClock>&>().ClearCallback()));
    }

    TEST_METHOD(ProductionServices_TimerRejectsEmptyCallback)
    {
        for (const bool passNullptr : {true, false})
        {
            bool threwInvalidParam = false;
            try
            {
                ctsIoPatternUdpThreadpoolTimer timer(
                    passNullptr ? ctsIoPatternUdpTimerCallback_t{nullptr} : ctsIoPatternUdpTimerCallback_t{});
            }
            catch (const wil::ResultException& ex)
            {
                threwInvalidParam = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
            }
            Assert::IsTrue(threwInvalidParam, L"timer construction with an empty callback must throw ERROR_INVALID_PARAMETER");
        }
    }

    TEST_METHOD(ClearCallback_DropsCallbackWithoutAllocatingAndSuppressesSubsequentEvents)
    {
        // RegisterCallback -> fire -> ClearCallback -> subsequent timer events do not invoke the callback.
        {
            FakeServices services;
            SharedBuffers buffers;
            TestTime time;
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

            // Idempotent no-op before any callback is registered.
            client.ClearCallback();

            uint32_t callCount = 0;
            Assert::AreEqual(
                static_cast<DWORD>(ERROR_SUCCESS),
                client.RegisterCallback([&callCount](const ctsTask&) noexcept { ++callCount; }));
            std::ignore = client.InitiateIo();

            services.m_timers[1]->m_timerCallback();
            Assert::AreEqual(1u, callCount, L"registered callback must run before ClearCallback");

            static_assert(noexcept(client.ClearCallback()));
            client.ClearCallback();
            // Second ClearCallback is an idempotent no-op.
            client.ClearCallback();

            services.m_timers[1]->m_timerCallback();
            time.m_nowMs = 300;
            services.m_timers[0]->m_timerCallback();
            Assert::AreEqual(1u, callCount, L"cleared UDP callback must not run on subsequent timer events");
        }
    }

    TEST_METHOD(RegisterCallback_NoexceptContractAndNullReset)
    {
        static_assert(noexcept(std::declval<ctsIoPatternInterface&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(std::is_same_v<DWORD, decltype(std::declval<ctsIoPatternInterface&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>()))>);
        static_assert(noexcept(std::declval<ctsIoPatternUdpClient<FakeServices, FakeTimestampClock>&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(std::is_same_v<DWORD, decltype(std::declval<ctsIoPatternUdpClient<FakeServices, FakeTimestampClock>&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>()))>);

        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

        uint32_t firstCalls = 0;
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            client.RegisterCallback([&firstCalls](const ctsTask&) noexcept { ++firstCalls; }),
            L"RegisterCallback with a valid callback must return ERROR_SUCCESS");

        std::ignore = client.InitiateIo();
        services.m_timers[1]->m_timerCallback();
        Assert::AreEqual(1u, firstCalls, L"valid callback must be invoked on timer event");

        // Resetting with nullptr must return ERROR_SUCCESS and suppress subsequent dispatches without allocating.
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            client.RegisterCallback(nullptr),
            L"RegisterCallback(nullptr) must return ERROR_SUCCESS");
        services.m_timers[1]->m_timerCallback();
        Assert::AreEqual(1u, firstCalls, L"nullptr reset must suppress subsequent timer callbacks");

        // Re-registering a valid callback after nullptr reset must succeed and receive subsequent events.
        uint32_t secondCalls = 0;
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            client.RegisterCallback([&secondCalls](const ctsTask&) noexcept { ++secondCalls; }),
            L"RegisterCallback after nullptr reset must return ERROR_SUCCESS");
        services.m_timers[1]->m_timerCallback();
        Assert::AreEqual(1u, firstCalls, L"replaced callback must not run again");
        Assert::AreEqual(1u, secondCalls, L"re-registered callback must run on subsequent timer events");
    }
};
} // namespace ctsUnitTest
