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
#include "ctsIOPattern.h"
#include "ctsIOPatternUdpClient.h"
#include "ctsIOPatternUdpLegacyTestShims.h"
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
using namespace ctsTraffic::details::pattern;

namespace
{
struct LegacyTimer
{
    PTP_TIMER_CALLBACK m_callback{nullptr};
    void* m_context{nullptr};
    std::optional<int64_t> m_deadline;
    bool m_disarmed{false};
    bool m_drained{false};
    bool m_closed{false};
};

struct LegacyUdpCapture
{
    bool m_listening;
    ctsConfig::MediaStreamSettings m_media;
    uint64_t m_transferSize{0};
    wil::network::socket_address m_printedLocalAddr{};
    wil::network::socket_address m_printedRemoteAddr{};
    std::optional<ctsUdpStatistics> m_printedStats;
    uint32_t m_printedError{0};
    std::array<LegacyTimer, 2> m_timers;
    size_t m_timerCount{0};
    int64_t m_receiveQpc{0};
    int m_errorPrints{0};
    std::vector<std::wstring> m_errorMessages;
    std::vector<std::pair<ctsConfig::JitterFrameEntry, ctsConfig::JitterFrameEntry>> m_jitter;
};

thread_local LegacyUdpCapture* g_legacyUdp = nullptr;
std::mutex g_legacyUdpMutex;

constexpr uint32_t c_maxBuffer = 1400;
constexpr uint32_t c_frameBytes = 100;
constexpr uint32_t c_clientTestFrames = 4;
}

namespace ctsTraffic::ctsConfig
{
ctsConfigSettings* g_configSettings = nullptr;

bool IsListening() noexcept { return g_legacyUdp->m_listening; }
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
    return g_legacyUdp != nullptr ? g_legacyUdp->m_media : framingDefaults;
}
uint64_t GetTransferSize() noexcept { return g_legacyUdp->m_transferSize; }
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
    if (g_legacyUdp != nullptr)
    {
        g_legacyUdp->m_printedLocalAddr = localAddr;
        g_legacyUdp->m_printedRemoteAddr = remoteAddr;
        g_legacyUdp->m_printedStats.emplace(stats);
        g_legacyUdp->m_printedError = error;
    }
}

void PrintConnectionResults(
    const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsTcpStatistics&) noexcept {}
void PrintTcpDetails(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET, const ctsTcpStatistics&) noexcept {}
void PrintDebug(_In_ _Printf_format_string_ PCWSTR, ...) noexcept {}
void PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR format, ...) noexcept
{
    if (g_legacyUdp == nullptr)
    {
        return;
    }
    ++g_legacyUdp->m_errorPrints;
    va_list args;
    va_start(args, format);
    std::wstring formatted;
    if (SUCCEEDED(wil::details::str_vprintf_nothrow<std::wstring>(formatted, format, args)))
    {
        g_legacyUdp->m_errorMessages.push_back(std::move(formatted));
    }
    va_end(args);
}
void PrintException(const std::exception&) noexcept {}
void PrintJitterUpdate(const JitterFrameEntry& current, const JitterFrameEntry& previous) noexcept
{
    if (g_legacyUdp != nullptr)
    {
        g_legacyUdp->m_jitter.emplace_back(current, previous);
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

namespace ctsTraffic::udpLegacyTest
{
PTP_TIMER WINAPI CreateTimer(PTP_TIMER_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment) noexcept
{
    CTS_FAIL_FAST_IF_MSG(environment || !callback || !context || g_legacyUdp->m_timerCount == g_legacyUdp->m_timers.size(),
        "Unexpected legacy UDP timer registration");
    auto& timer = g_legacyUdp->m_timers[g_legacyUdp->m_timerCount++];
    timer.m_callback = callback;
    timer.m_context = context;
    return reinterpret_cast<PTP_TIMER>(&timer);
}

void WINAPI SetTimer(_Inout_ PTP_TIMER handle, _In_opt_ const FILETIME* dueTime, DWORD period, DWORD window) noexcept
{
    auto& timer = *reinterpret_cast<LegacyTimer*>(handle);
    CTS_FAIL_FAST_IF_MSG(timer.m_closed || period != 0 || window != 0, "Expected a legacy UDP one-shot timer");
    if (dueTime == nullptr)
    {
        timer.m_deadline.reset();
        timer.m_disarmed = true;
        return;
    }

    const uint64_t bits = (static_cast<uint64_t>(dueTime->dwHighDateTime) << 32) | dueTime->dwLowDateTime;
    const auto ticks = std::bit_cast<int64_t>(bits);
    CTS_FAIL_FAST_IF_MSG(ticks >= 0 || ticks % 10000 != 0, "Expected a relative whole-millisecond UDP timer");
    timer.m_deadline = ctl::ctTimer::snap_qpc_as_msec() - ticks / 10000;
    timer.m_disarmed = false;
    timer.m_drained = false;
}

void WINAPI DrainTimer(_Inout_ PTP_TIMER handle, BOOL cancelPendingCallbacks) noexcept
{
    auto& timer = *reinterpret_cast<LegacyTimer*>(handle);
    CTS_FAIL_FAST_IF_MSG(timer.m_closed || !timer.m_disarmed || !cancelPendingCallbacks, "Expected a disarmed legacy UDP timer drained with cancelPendingCallbacks=TRUE");
    timer.m_drained = true;
}

void WINAPI CloseTimer(_Inout_ PTP_TIMER handle) noexcept
{
    auto& timer = *reinterpret_cast<LegacyTimer*>(handle);
    CTS_FAIL_FAST_IF_MSG(timer.m_closed || !timer.m_drained, "Expected a drained legacy UDP timer");
    timer.m_closed = true;
}

BOOL WINAPI ReadCounter(_Out_ LARGE_INTEGER* counter) noexcept
{
    counter->QuadPart = g_legacyUdp->m_receiveQpc;
    return TRUE;
}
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
        if (m_disarmCounter != nullptr)
        {
            ++*m_disarmCounter;
        }
    }

    void CancelAndWait() noexcept
    {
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
    int* m_disarmCounter{nullptr};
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

    static ctsIoPatternUdpSocketLock AcquireSocketLock(const std::weak_ptr<ctsSocket>&) noexcept
    {
        ++m_lockCount;
        return ctsIoPatternUdpSocketLock{true};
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

// a data datagram as the legacy sender writes it: payload bytes are the send pattern from offset 0
std::vector<char> MakeFrameDatagram(const std::vector<char>& pattern, size_t bytes, int64_t sequence, int64_t senderQpc, int64_t senderQpf)
{
    std::vector<char> datagram(bytes);
    ctsIoPatternUdpFraming::EncodeDataHeader(datagram, {.m_sequenceNumber = sequence, .m_qpc = senderQpc, .m_qpf = senderQpf});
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

struct LockstepState
{
    LockstepState(bool listening, uint32_t seconds) :
        m_legacy{.m_listening = listening}
    {
        SetTime(10000);
        g_legacyUdp = &m_legacy;
        ctsConfig::g_configSettings = m_config.get();
        auto restoreOnError = wil::scope_exit([this]() noexcept { Restore(); });
        m_config->Protocol = ctsConfig::ProtocolType::UDP;
        m_config->IoPattern = ctsConfig::IoPatternType::MediaStream;
        m_config->PrePostRecvs = 2;
        m_config->ShouldVerifyBuffers = true;
        m_config->UseSharedBuffer = false;
        m_config->SocketFlags = 0;
        m_legacy.m_media.BitsPerSecond = c_frameBytes * 8;
        m_legacy.m_media.FramesPerSecond = 1;
        m_legacy.m_media.BufferDepthSeconds = 2;
        m_legacy.m_media.StreamLengthSeconds = seconds;
        m_legacy.m_media.DatagramMaxSize = c_maxBuffer;
        m_legacy.m_transferSize = m_legacy.m_media.CalculateTransferSize();
        InitializeIoPatternSharedBuffers();
        restoreOnError.release();
    }

    ~LockstepState() noexcept { Restore(); }

    void SetTime(int64_t ms) noexcept
    {
        m_time.m_nowMs = ms;
        m_time.m_qpc = ms / 1000 * m_time.m_qpf;
        m_legacy.m_receiveQpc = m_time.m_qpc;
        ctl::ctTimer::g_unitTestQpcTimeMs = ms;
    }

    void Restore() const noexcept
    {
        ShutdownIoPatternSharedBuffers();
        g_legacyUdp = m_previousCapture;
        ctsConfig::g_configSettings = m_previousConfig;
        ctl::ctTimer::g_unitTestQpcTimeMs = m_previousTime;
    }

    std::lock_guard<std::mutex> m_lock{g_legacyUdpMutex};
    LegacyUdpCapture* m_previousCapture{g_legacyUdp};
    ctsConfig::ctsConfigSettings* m_previousConfig{ctsConfig::g_configSettings};
    decltype(ctl::ctTimer::g_unitTestQpcTimeMs) m_previousTime{ctl::ctTimer::g_unitTestQpcTimeMs};
    std::unique_ptr<ctsConfig::ctsConfigSettings> m_config{std::make_unique<ctsConfig::ctsConfigSettings>()};
    LegacyUdpCapture m_legacy;
    TestTime m_time;
};

struct LockstepTasks
{
    ctsTask m_legacy;
    ctsTask m_template;
};

const wchar_t* TaskDifference(const LockstepTasks& pair) noexcept
{
    const auto& a = pair.m_legacy;
    const auto& b = pair.m_template;
    if (a.m_ioAction != b.m_ioAction) return L"action";
    if (a.m_bufferType != b.m_bufferType) return L"buffer type";
    if (a.m_bufferLength != b.m_bufferLength) return L"length";
    if (a.m_trackIo != b.m_trackIo) return L"tracking";
    if (a.m_waitAll != b.m_waitAll) return L"wait-all";
    if (a.m_bufferOffset != b.m_bufferOffset) return L"buffer offset";
    if (a.m_expectedPatternOffset != b.m_expectedPatternOffset) return L"pattern offset";
    if (a.m_timeOffsetMilliseconds != b.m_timeOffsetMilliseconds) return L"schedule offset";
    if (a.m_rioBufferid != b.m_rioBufferid) return L"RIO buffer ID";
    if ((a.m_buffer == nullptr) != (b.m_buffer == nullptr)) return L"buffer presence";
    return nullptr;
}

void CheckTasks(const LockstepTasks& pair, ctsTaskAction action, const wchar_t* step)
{
    if (const auto* difference = TaskDifference(pair))
    {
        Assert::Fail((std::wstring(step) + L": " + difference).c_str());
    }
    Assert::IsTrue(action == pair.m_template.m_ioAction, step);
}

LockstepTasks PostBoth(ctsIoPatternInterface& legacy, ctsIoPatternInterface& engine, ctsTaskAction action, const wchar_t* step)
{
    const LockstepTasks pair{.m_legacy = legacy.InitiateIo(), .m_template = engine.InitiateIo()};
    CheckTasks(pair, action, step);
    return pair;
}

void CompleteBoth(
    ctsIoPatternInterface& legacy, ctsIoPatternInterface& engine, const LockstepTasks& pair,
    uint32_t bytes, uint32_t status, ctsIoStatus expectedStatus, uint32_t expectedError, const wchar_t* step)
{
    const auto legacyStatus = legacy.CompleteIo(pair.m_legacy, bytes, status);
    const auto& tcp = ctsConfig::g_configSettings->TcpStatusDetails;
    const auto tcpSent = tcp.m_bytesSent.GetValue();
    const auto tcpRecv = tcp.m_bytesRecv.GetValue();
    const auto templateStatus = engine.CompleteIo(pair.m_template, bytes, status);
    Assert::AreEqual(tcpSent, tcp.m_bytesSent.GetValue(), L"Q14: template must not add TCP send bytes");
    Assert::AreEqual(tcpRecv, tcp.m_bytesRecv.GetValue(), L"Q14: template must not add TCP receive bytes");
    Assert::AreEqual(static_cast<int>(legacyStatus), static_cast<int>(templateStatus),
        (std::wstring(step) + L": completion status parity").c_str());
    Assert::AreEqual(static_cast<int>(expectedStatus), static_cast<int>(templateStatus),
        (std::wstring(step) + L": completion status").c_str());
    Assert::AreEqual(legacy.GetLastPatternError(), engine.GetLastPatternError(),
        (std::wstring(step) + L": raw error parity").c_str());
    Assert::AreEqual(expectedError, engine.GetLastPatternError(), (std::wstring(step) + L": raw error").c_str());
}

auto UdpCounts(const ctsUdpStatistics& stats) noexcept
{
    return std::tuple{stats.m_bitsReceived.GetValue(), stats.m_successfulFrames.GetValue(), stats.m_droppedFrames.GetValue(),
        stats.m_duplicateFrames.GetValue(), stats.m_errorFrames.GetValue()};
}

template <typename Engine>
void CheckStats(
    LockstepState& state, ctsIoPattern& legacy, Engine& engine,
    const decltype(UdpCounts(std::declval<ctsUdpStatistics>()))& expected)
{
    const wil::network::socket_address address;
    legacy.PrintStatistics(address, address);
    Assert::IsTrue(state.m_legacy.m_printedStats.has_value());
    Assert::AreEqual(engine.GetLastPatternError(), state.m_legacy.m_printedError, L"printed error");
    const auto& legacyStats = *state.m_legacy.m_printedStats;
    const auto& engineStats = engine.Statistics();
    Assert::IsTrue(expected == UdpCounts(legacyStats), L"legacy per-connection counters");
    Assert::IsTrue(expected == UdpCounts(engineStats), L"template per-connection counters");
    Assert::AreEqual(legacyStats.m_startTime.GetValue(), engineStats.m_startTime.GetValue(), L"start time");
    Assert::AreEqual(legacyStats.m_endTime.GetValue(), engineStats.m_endTime.GetValue(), L"end time");
    Assert::IsTrue(expected == UdpCounts(state.m_config->UdpStatusDetails), L"legacy global UDP counters");
    const auto& observed = FakeServices::m_observer;
    Assert::IsTrue(expected == std::tuple{observed.m_bits, static_cast<int64_t>(observed.m_successful),
        observed.m_dropped + observed.m_droppedBulk, static_cast<int64_t>(observed.m_duplicate),
        static_cast<int64_t>(observed.m_error)}, L"template global UDP deltas");
}

void CheckConnectionId(const ctsTask& task, const char* connectionId)
{
    Assert::IsTrue(ctsTask::BufferType::UdpConnectionId == task.m_bufferType);
    Assert::AreEqual(39U, task.m_bufferLength);
    Assert::AreEqual(0U, task.m_bufferOffset);
    Assert::IsFalse(task.m_trackIo);
    Assert::IsTrue(task.m_buffer != nullptr);
    const char* bytes = task.SendBuffer() + task.m_bufferOffset;
    uint16_t flag;
    memcpy(&flag, bytes, sizeof(flag));
    Assert::AreEqual(uint16_t{0x1000}, flag);
    const auto* id = bytes + sizeof(flag);
    for (size_t i = 0; i < 36; ++i)
    {
        const char ch = id[i];
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        const bool hex = ('0' <= ch && ch <= '9') || ('a' <= ch && ch <= 'f') || ('A' <= ch && ch <= 'F');
        Assert::IsTrue(dash ? ch == '-' : hex, L"connection ID format");
    }
    Assert::IsTrue(id[36] == 0);
    Assert::IsTrue(memcmp(id, connectionId, 37) == 0, L"connection ID matches its own statistics");
}

void RunServerLockstep(bool failSecondFrame)
{
    LockstepState state(true, 2);
    FakeServices services;
    auto legacy = ctsIoPattern::MakeIoPattern();
    ctsIoPatternUdpServer<FakeServices, FakeTimestampClock> engine(
        ctsIoPatternAccessSharedBuffers(), 1, c_frameBytes, state.m_legacy.m_transferSize, FakeTimestampClock{&state.m_time});

    const auto id = PostBoth(*legacy, engine, ctsTaskAction::Send, L"server ID");
    CheckConnectionId(id.m_template, engine.Statistics().m_connectionIdentifier);
    CompleteBoth(*legacy, engine, id, 39, NO_ERROR, ctsIoStatus::ContinueIo, c_running, L"server ID");

    const auto first = PostBoth(*legacy, engine, ctsTaskAction::Send, L"first frame");
    auto perturbed = first;
    ++perturbed.m_template.m_timeOffsetMilliseconds;
    Assert::IsTrue(TaskDifference(perturbed) != nullptr, L"comparator rejects a changed schedule");
    std::ignore = PostBoth(*legacy, engine, ctsTaskAction::None, L"first frame outstanding");
    const auto checkFrame = [](const LockstepTasks& pair, uint32_t offset, int64_t delay)
    {
        const auto& task = pair.m_template;
        Assert::IsTrue(task.m_bufferType == ctsTask::BufferType::Static && task.m_trackIo && !task.m_waitAll);
        Assert::AreEqual(c_frameBytes, task.m_bufferLength);
        Assert::AreEqual(offset, task.m_bufferOffset);
        Assert::AreEqual(0U, task.m_expectedPatternOffset);
        Assert::AreEqual(delay, task.m_timeOffsetMilliseconds);
        const auto* pattern = ctsIoPattern::AccessSharedBuffer();
        Assert::IsTrue(pair.m_legacy.SendBuffer() == pattern, L"legacy uses the live send pattern");
        Assert::IsTrue(task.SendBuffer() == pattern, L"template uses the same read-only send pattern");
    };
    checkFrame(first, 0, 1000);
    state.SetTime(12250);
    CompleteBoth(*legacy, engine, first, c_frameBytes, NO_ERROR, ctsIoStatus::ContinueIo, c_running, L"first frame");

    const auto second = PostBoth(*legacy, engine, ctsTaskAction::Send, L"second frame");
    checkFrame(second, c_frameBytes, -250);
    std::ignore = PostBoth(*legacy, engine, ctsTaskAction::None, L"second frame outstanding");
    const uint32_t bytes = failSecondFrame ? 0 : c_frameBytes;
    const uint32_t error = failSecondFrame ? WSAECONNRESET : NO_ERROR;
    const auto result = failSecondFrame ? ctsIoStatus::FailedIo : ctsIoStatus::CompletedIo;
    const auto& tcp = state.m_config->TcpStatusDetails;
    const auto tcpBefore = tcp.m_bytesSent.GetValue();
    CompleteBoth(*legacy, engine, second, bytes, error, result, error, L"second frame");
    Assert::AreEqual(static_cast<int64_t>(bytes), tcp.m_bytesSent.GetValue() - tcpBefore, L"second frame TCP delta");
    Assert::AreEqual(39 + static_cast<int64_t>(c_frameBytes) + bytes, tcp.m_bytesSent.GetValue(), L"Q14 TCP send");
    Assert::AreEqual(int64_t{0}, tcp.m_bytesRecv.GetValue(), L"Q14 TCP receive");
    std::ignore = PostBoth(*legacy, engine, ctsTaskAction::None, L"no task after terminal status");
    CheckStats(state, *legacy, engine, {8LL * (c_frameBytes + bytes), 0, 0, 0, 0});
    CheckConnectionId(id.m_legacy, state.m_legacy.m_printedStats->m_connectionIdentifier);
    Assert::IsTrue(services.m_observer.m_jitter.empty() && state.m_legacy.m_jitter.empty());
}

constexpr size_t c_rendererTimerIndex = 0;
constexpr size_t c_startTimerIndex = 1;
constexpr int64_t c_senderQpf = 10000000;
constexpr int64_t c_senderQpc1 = (int64_t{1} << 47) - c_senderQpf;
constexpr int64_t c_senderQpc4 = (int64_t{1} << 47) + 2 * c_senderQpf;
constexpr char c_peerId[] = "12345678-9abc-4def-8123-456789abcdef";
static_assert(sizeof(c_peerId) == 37);
using WireFrame = std::array<char, c_frameBytes>;

WireFrame PeerFrame(int64_t sequence, int64_t senderQpc)
{
    // Independent wire layout: two-byte data flag, three little-endian int64 fields, then pattern bytes.
    WireFrame frame{};
    memcpy(frame.data() + 2, &sequence, sizeof(sequence));
    memcpy(frame.data() + 10, &senderQpc, sizeof(senderQpc));
    memcpy(frame.data() + 18, &c_senderQpf, sizeof(c_senderQpf));
    memcpy(frame.data() + 26, ctsIoPattern::AccessSharedBuffer(), frame.size() - 26);
    return frame;
}

int64_t ReadWireTicks(const WireFrame& frame, size_t offset)
{
    int64_t value;
    memcpy(&value, frame.data() + offset, sizeof(value));
    return value;
}

struct ClientLockstep
{
    explicit ClientLockstep(LockstepState& state) :
        m_state(state),
        m_parentSocket(std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{})),
        m_legacy(ctsIoPattern::MakeIoPattern()),
        m_engine(ctsIoPatternAccessSharedBuffers(), {.m_finalFrame = c_clientTestFrames, .m_bufferedFrames = 2, .m_framesPerSecond = 1, .m_frameSizeBytes = c_frameBytes, .m_maxDatagramBytes = c_maxBuffer, .m_receivesToPost = 2},
            true, FakeTimestampClock{&state.m_time})
    {
        m_legacy->SetParent(m_parentSocket);
        state.m_time.m_qpf = ctl::ctTimer::snap_qpf();
        Assert::IsTrue(state.m_time.m_qpf > 0, L"receiver QPF");
        Assert::AreEqual(size_t{2}, state.m_legacy.m_timerCount);
        Assert::AreEqual(size_t{2}, m_services.m_timers.size());
        // Each rendered frame contributes at most one jitter pair to each collector.
        m_services.m_observer.ReserveJitter(c_clientTestFrames);
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            m_legacy->RegisterCallback([tasks = &m_legacyCallbacks](const ctsTask& task) noexcept { tasks->Push(task); }));
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            m_engine.RegisterCallback([tasks = &m_templateCallbacks](const ctsTask& task) noexcept { tasks->Push(task); }));
    }

    LockstepTasks Receive(const wchar_t* step)
    {
        const auto tasks = PostBoth(*m_legacy, m_engine, ctsTaskAction::Recv, step);
        Assert::IsTrue(tasks.m_legacy.m_buffer != nullptr && tasks.m_template.m_buffer != nullptr, step);
        Assert::IsTrue(tasks.m_legacy.m_buffer != tasks.m_template.m_buffer, L"legacy and template receive storage must be disjoint");
        Assert::IsTrue(tasks.m_template.m_bufferType == ctsTask::BufferType::Dynamic && !tasks.m_template.m_trackIo);
        Assert::AreEqual(c_frameBytes, tasks.m_template.m_bufferLength);
        const uint64_t clearedHeader = 0;
        Assert::IsTrue(memcmp(tasks.m_legacy.m_buffer, &clearedHeader, sizeof(clearedHeader)) == 0, L"legacy initializes receive header");
        Assert::IsTrue(memcmp(tasks.m_template.m_buffer, &clearedHeader, sizeof(clearedHeader)) == 0, L"template initializes receive header");
        return tasks;
    }

    void DeliverDatagram(const LockstepTasks& tasks, std::span<const char> datagram, const wchar_t* step)
    {
        for (const auto& task : {tasks.m_legacy, tasks.m_template})
        {
            Assert::IsTrue(datagram.size() <= task.m_bufferLength, step);
            memcpy(task.m_buffer + task.m_bufferOffset, datagram.data(), datagram.size());
        }
        CompleteBoth(*m_legacy, m_engine, tasks, static_cast<uint32_t>(datagram.size()), NO_ERROR, ctsIoStatus::ContinueIo, c_running, step);
    }

    void Fire(size_t index, int64_t armedAt, int64_t deadline, int64_t now) const
    {
        auto& legacy = m_state.m_legacy.m_timers[index];
        auto& engine = *m_services.m_timers[index];
        Assert::IsTrue(legacy.m_deadline == deadline, L"legacy timer deadline");
        Assert::IsTrue(engine.m_pendingDelay == deadline - armedAt, L"template timer deadline");
        Assert::IsTrue(now >= deadline);
        m_state.SetTime(now);
        legacy.m_deadline.reset();
        engine.m_pendingDelay.reset();
        legacy.m_callback(nullptr, legacy.m_context, reinterpret_cast<PTP_TIMER>(&legacy));
        engine.m_timerCallback();
    }

    LockstepTasks Callback(size_t index, ctsTaskAction action, const wchar_t* step) const
    {
        Assert::IsFalse(m_legacyCallbacks.m_overflow, L"legacy callback log overflowed");
        Assert::IsFalse(m_templateCallbacks.m_overflow, L"template callback log overflowed");
        Assert::AreEqual(index + 1, m_legacyCallbacks.size(), L"legacy callback count");
        Assert::AreEqual(index + 1, m_templateCallbacks.size(), L"template callback count");
        const LockstepTasks tasks{.m_legacy = m_legacyCallbacks[index], .m_template = m_templateCallbacks[index]};
        CheckTasks(tasks, action, step);
        return tasks;
    }

    void Start()
    {
        Fire(c_startTimerIndex, 10000, 11500, 11500);
        const auto start = Callback(0, ctsTaskAction::Send, L"START callback");
        Assert::IsTrue(start.m_template.m_bufferType == ctsTask::BufferType::Static && !start.m_template.m_trackIo);
        Assert::AreEqual(5U, start.m_template.m_bufferLength);
        Assert::IsTrue(memcmp(start.m_legacy.SendBuffer(), "START", 5) == 0, L"legacy START bytes");
        Assert::IsTrue(memcmp(start.m_template.SendBuffer(), "START", 5) == 0, L"template START bytes");
        CompleteBoth(*m_legacy, m_engine, start, 5, NO_ERROR, ctsIoStatus::ContinueIo, c_running, L"START completion");
        Assert::AreEqual(int64_t{5}, m_state.m_config->TcpStatusDetails.m_bytesSent.GetValue(), L"Q14 TCP START bytes");
    }

    LockstepState& m_state;
    FakeServices m_services;
    NoexceptTaskLog m_legacyCallbacks;
    NoexceptTaskLog m_templateCallbacks;
    std::shared_ptr<ctsSocket> m_parentSocket;
    std::shared_ptr<ctsIoPattern> m_legacy;
    ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> m_engine;
};

template <typename Entry>
void CheckJitterRows(
    const Entry& first, const Entry& firstPrevious, const Entry& dropped, const Entry& droppedPrevious,
    const Entry& final, const Entry& finalPrevious, size_t qpcOffset, size_t qpfOffset, int64_t receiverQpf)
{
    const auto fields = [](const Entry& entry)
    {
        return std::tuple{entry.m_bytesReceived, entry.m_sequenceNumber, entry.m_senderQpc, entry.m_senderQpf,
            entry.m_receiverQpc, entry.m_receiverQpf, entry.m_estimatedTimeInFlightMs};
    };
    Assert::IsTrue(fields(firstPrevious) == fields(Entry{}), L"first has no previous frame");
    Assert::IsTrue(fields(droppedPrevious) == fields(Entry{}), L"drop has no previous frame");
    Entry expectedDrop{};
    expectedDrop.m_sequenceNumber = 2;
    Assert::IsTrue(fields(dropped) == fields(expectedDrop), L"row 2: dropped, no timestamp or payload");
    Assert::IsTrue(fields(finalPrevious) == fields(first), L"row 4: previous successful frame is 1");

    const auto checkFrame = [qpcOffset, qpfOffset, receiverQpf](
        const Entry& entry, int64_t sequence, int64_t sendQpc, int64_t receiveSeconds)
    {
        const auto wire = PeerFrame(sequence, sendQpc);
        Assert::AreEqual(sequence, entry.m_sequenceNumber);
        Assert::AreEqual(static_cast<int64_t>(c_frameBytes), entry.m_bytesReceived);
        Assert::AreEqual(receiveSeconds * receiverQpf, entry.m_receiverQpc);
        Assert::AreEqual(receiverQpf, entry.m_receiverQpf);
        Assert::AreEqual(ReadWireTicks(wire, qpcOffset), entry.m_senderQpc, L"Q22 sender QPC");
        Assert::AreEqual(ReadWireTicks(wire, qpfOffset), entry.m_senderQpf, L"Q22 sender QPF");
        Assert::IsTrue(entry.m_senderQpf != 0);
    };
    checkFrame(first, 1, c_senderQpc1, 12);
    checkFrame(final, 4, c_senderQpc4, 14);
    const auto ms = [](int64_t ticks, int64_t frequency)
    {
        return static_cast<double>(ticks) * 1000.0 / static_cast<double>(frequency);
    };
    const auto senderElapsed = ms(final.m_senderQpc, final.m_senderQpf) - ms(first.m_senderQpc, first.m_senderQpf);
    const auto flight = 2000.0 - senderElapsed;
    Assert::AreEqual(0.0, first.m_estimatedTimeInFlightMs);
    Assert::AreEqual(flight, final.m_estimatedTimeInFlightMs, 0.0001, L"Q16 time in flight");
    Assert::AreEqual(-flight, finalPrevious.m_estimatedTimeInFlightMs - final.m_estimatedTimeInFlightMs, 0.0001, L"printed jitter");
}

void RunClientMixed(ClientLockstep& client)
{
    auto& state = client.m_state;
    const auto id = client.Receive(L"connection ID receive");
    const auto retained = client.Receive(L"retain receive until after render");
    Assert::IsTrue(id.m_legacy.m_buffer != retained.m_legacy.m_buffer && id.m_template.m_buffer != retained.m_template.m_buffer);
    std::ignore = PostBoth(*client.m_legacy, client.m_engine, ctsTaskAction::None, L"two receives outstanding");
    std::array<char, 39> idDatagram{};
    const uint16_t idFlag = 0x1000;
    memcpy(idDatagram.data(), &idFlag, sizeof(idFlag));
    memcpy(idDatagram.data() + sizeof(idFlag), c_peerId, sizeof(c_peerId));
    client.DeliverDatagram(id, idDatagram, L"connection ID datagram");
    client.Start();

    state.SetTime(12000);
    client.DeliverDatagram(client.Receive(L"frame 1 receive"), PeerFrame(1, c_senderQpc1), L"frame 1");
    client.Fire(c_startTimerIndex, 11500, 13000, 13000);
    Assert::AreEqual(size_t{1}, client.m_legacyCallbacks.size(), L"legacy does not resend after receiving data");
    Assert::AreEqual(size_t{1}, client.m_templateCallbacks.size(), L"template does not resend after receiving data");
    Assert::IsFalse(state.m_legacy.m_timers[c_startTimerIndex].m_deadline.has_value());
    Assert::IsFalse(client.m_services.m_timers[c_startTimerIndex]->m_pendingDelay.has_value());
    client.DeliverDatagram(client.Receive(L"frame 3 receive"), PeerFrame(3, c_senderQpc1), L"frame 3");
    client.DeliverDatagram(client.Receive(L"duplicate receive"), PeerFrame(3, c_senderQpc1), L"duplicate frame 3");
    client.DeliverDatagram(client.Receive(L"out-of-range receive"), PeerFrame(5, c_senderQpc1), L"out-of-range frame 5");
    state.SetTime(14000);
    client.DeliverDatagram(client.Receive(L"final frame receive"), PeerFrame(4, c_senderQpc4), L"frame 4");

    client.Fire(c_rendererTimerIndex, 10000, 12000, 15000);
    const auto abort = client.Callback(1, ctsTaskAction::Abort, L"renderer Abort");
    Assert::IsFalse(state.m_legacy.m_timers[c_rendererTimerIndex].m_deadline.has_value());
    Assert::IsFalse(client.m_services.m_timers[c_rendererTimerIndex]->m_pendingDelay.has_value());
    CompleteBoth(*client.m_legacy, client.m_engine, retained, 0, NO_ERROR, ctsIoStatus::ContinueIo, c_running, L"Q17 zero-byte receive");
    CompleteBoth(*client.m_legacy, client.m_engine, abort, 0, NO_ERROR, ctsIoStatus::CompletedIo, NO_ERROR, L"Abort completion");
    CheckStats(state, *client.m_legacy, client.m_engine, {4000, 2, 1, 1, 1});
    Assert::IsTrue(memcmp(state.m_legacy.m_printedStats->m_connectionIdentifier, c_peerId, sizeof(c_peerId)) == 0);
    Assert::IsTrue(memcmp(client.m_engine.Statistics().m_connectionIdentifier, c_peerId, sizeof(c_peerId)) == 0);
    Assert::AreEqual(int64_t{539}, state.m_config->TcpStatusDetails.m_bytesRecv.GetValue(), L"Q14 TCP receive");
    Assert::AreEqual(int64_t{5}, state.m_config->TcpStatusDetails.m_bytesSent.GetValue(), L"Q14 TCP send");

    const auto& legacy = state.m_legacy.m_jitter;
    const auto& engine = client.m_services.m_observer;
    Assert::AreEqual(size_t{3}, legacy.size());
    Assert::AreEqual(size_t{3}, engine.m_jitter.size());
    Assert::AreEqual(size_t{3}, engine.m_previousJitter.size());
    CheckJitterRows(legacy[0].first, legacy[0].second, legacy[1].first, legacy[1].second,
        legacy[2].first, legacy[2].second, 8, 16, state.m_time.m_qpf);
    CheckJitterRows(engine.m_jitter[0], engine.m_previousJitter[0], engine.m_jitter[1], engine.m_previousJitter[1],
        engine.m_jitter[2], engine.m_previousJitter[2], 10, 18, state.m_time.m_qpf);
    Assert::AreEqual(-1000.0, engine.m_jitter[2].m_estimatedTimeInFlightMs, 0.0001);
    Assert::IsTrue(
        std::abs(legacy[2].first.m_estimatedTimeInFlightMs - engine.m_jitter[2].m_estimatedTimeInFlightMs) > 1.0,
        L"Q22 timestamp offsets must be distinguishable");
}

void RunClientAllLost(ClientLockstep& client)
{
    auto& state = client.m_state;
    const auto first = client.Receive(L"first outstanding receive");
    const auto second = client.Receive(L"second outstanding receive");
    client.Start();
    client.Fire(c_rendererTimerIndex, 10000, 12000, 12000);
    const auto fatal = client.Callback(1, ctsTaskAction::FatalAbort, L"renderer FatalAbort");
    Assert::IsFalse(state.m_legacy.m_timers[c_rendererTimerIndex].m_deadline.has_value());
    Assert::IsFalse(client.m_services.m_timers[c_rendererTimerIndex]->m_pendingDelay.has_value());
    CompleteBoth(*client.m_legacy, client.m_engine, fatal, 0, NO_ERROR, ctsIoStatus::FailedIo, c_notAllData, L"FatalAbort completion");
    CompleteBoth(*client.m_legacy, client.m_engine, first, 0, WSA_OPERATION_ABORTED, ctsIoStatus::FailedIo, c_notAllData, L"late canceled receive");
    CompleteBoth(*client.m_legacy, client.m_engine, second, 0, WSA_OPERATION_ABORTED, ctsIoStatus::FailedIo, c_notAllData, L"second canceled receive");
    std::ignore = PostBoth(*client.m_legacy, client.m_engine, ctsTaskAction::None, L"no task after failure");
    CheckStats(state, *client.m_legacy, client.m_engine, {0, 0, 4, 0, 0});
    Assert::AreEqual(int64_t{4}, client.m_services.m_observer.m_droppedBulk);
    Assert::AreEqual(1, state.m_legacy.m_errorPrints);
    Assert::AreEqual(1, client.m_services.m_observer.m_errors);
    Assert::IsTrue(state.m_legacy.m_jitter.empty() && client.m_services.m_observer.m_jitter.empty());
    Assert::AreEqual(int64_t{0}, state.m_config->TcpStatusDetails.m_bytesRecv.GetValue(), L"Q14 TCP receive");
    Assert::AreEqual(int64_t{5}, state.m_config->TcpStatusDetails.m_bytesSent.GetValue(), L"Q14 TCP START bytes");
}

void RunClientLockstep(bool allLost)
{
    LockstepState state(false, c_clientTestFrames);
    state.m_legacy.m_jitter.reserve(c_clientTestFrames);
    {
        ClientLockstep client(state);
        if (allLost)
        {
            RunClientAllLost(client);
        }
        else
        {
            RunClientMixed(client);
        }
    }
    for (const auto& timer : state.m_legacy.m_timers)
    {
        Assert::IsTrue(timer.m_disarmed && timer.m_drained && timer.m_closed && !timer.m_deadline.has_value(), L"legacy timer teardown");
    }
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
        ctsIoPatternUdpServerMedia media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);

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
        ctsIoPatternUdpServerMedia media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);
        std::ignore = media.Next();
        media.Completed(true, 39);
        Assert::IsTrue(0LL == observer.m_bits);
        Assert::IsTrue(1UL == media.CurrentFrame());
    }

    TEST_METHOD(PartialFrameCompletionDoesNotAdvance)
    {
        TestTime time;
        FakeObserver observer;
        ctsIoPatternUdpServerMedia media(FakeTimestampClock{&time}, 10, c_frameBytes, observer);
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

    CTS_STRESS_TEST_METHOD(StopClosesTheTeardownRace)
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
    TEST_METHOD(UdpLockstep_ClientMixedFrames)
    {
        RunClientLockstep(false);
    }

    TEST_METHOD(UdpLockstep_ClientAllLost)
    {
        RunClientLockstep(true);
    }

    TEST_METHOD(PostsTheConfiguredReceivesThenNone)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        {
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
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

        Assert::IsTrue(ctsIoStatus::ContinueIo == client.CompleteIo(first, static_cast<uint32_t>(datagram.size()), NO_ERROR));
        Assert::IsTrue(0 == memcmp(client.Statistics().m_connectionIdentifier, id.data(), id.size()));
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

        Assert::IsTrue(ctsIoStatus::ContinueIo == client.CompleteIo(first, static_cast<uint32_t>(datagram.size()), NO_ERROR));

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

        const std::array<int64_t, c_clientTestFrames> senderQpfs{1000, 0, -1, c_minInt64};
        for (uint32_t index = 0; index < c_clientTestFrames; ++index)
        {
            const auto sequence = static_cast<int64_t>(index + 1);
            time.m_qpc = 5000 + sequence * 1000;
            const auto task = client.InitiateIo();
            const auto datagram = MakeFrameDatagram(buffers.m_send, c_frameBytes, sequence, sequence * 500, senderQpfs[index]);
            Deliver(task, datagram);
            Assert::IsTrue(ctsIoStatus::ContinueIo == client.CompleteIo(task, c_frameBytes, NO_ERROR));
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
            Assert::IsTrue(ctsIoStatus::ContinueIo == client.CompleteIo(task, c_frameBytes, NO_ERROR));
        }
        Assert::IsTrue(4 == client.Statistics().m_bitsReceived.GetValue() / (c_frameBytes * 8));

        time.m_nowMs = 100000;
        services.m_timers[0]->m_timerCallback();
        Assert::IsFalse(callbackTasks.m_overflow);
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
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
        NoexceptTaskLog callbackTasks;
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            client.RegisterCallback([&callbackTasks](const ctsTask& task) noexcept { callbackTasks.Push(task); }));

        std::ignore = client.InitiateIo();
        time.m_nowMs = 300;
        services.m_timers[0]->m_timerCallback();

        Assert::IsFalse(callbackTasks.m_overflow);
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
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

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
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), false, FakeTimestampClock{&time});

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
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
            const auto task = client.InitiateIo();
            Assert::IsTrue(ctsIoStatus::FailedIo == client.CompleteIo(task, 0, NO_ERROR));
            Assert::IsTrue(c_notAllData == client.GetLastPatternError());
        }
        {
            FakeServices services;
            SharedBuffers buffers;
            TestTime time;
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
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
        ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});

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
            ctsIoPatternUdpClient<FakeServices, FakeTimestampClock> client(buffers.Get(), MakeSettings(), true, FakeTimestampClock{&time});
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
        Assert::IsTrue(1 == services.m_printCount);
        Assert::IsTrue(static_cast<uint32_t>(WSAECONNRESET) == services.m_printedError);
    }
};

TEST_CLASS(ctsIOPatternUdpServerEngineUnitTest)
{
public:
    TEST_METHOD(UdpLockstep_ServerPacedFrames)
    {
        RunServerLockstep(false);
    }

    TEST_METHOD(UdpLockstep_ServerIssuedFrameError)
    {
        RunServerLockstep(true);
    }

    TEST_METHOD(SendsTheConnectionIdThenPacedFrames)
    {
        FakeServices services;
        SharedBuffers buffers;
        TestTime time;
        time.m_nowMs = 1000;
        ctsIoPatternUdpServer<FakeServices, FakeTimestampClock> server(buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});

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
        ctsIoPatternUdpServer<FakeServices, FakeTimestampClock> server(buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});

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
        ctsIoPatternUdpServer<FakeServices, FakeTimestampClock> server(buffers.Get(), 10, c_frameBytes, 3 * c_frameBytes, FakeTimestampClock{&time});
        Assert::IsTrue(0 == server.GetRioBufferIdCount());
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
        LockstepState state(false, 2);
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
        LockstepState state(false, 2);
        using Services = ctsIoPatternUdpProductionServices;

        const ctsIoPatternUdpFrameEntry current{
            .m_bytesReceived = 1400,
            .m_sequenceNumber = 42,
            .m_senderQpc = 100'100,
            .m_senderQpf = 10'000'000,
            .m_receiverQpc = 200'200,
            .m_receiverQpf = 20'000'000,
            .m_estimatedTimeInFlightMs = 3.25
        };
        const ctsIoPatternUdpFrameEntry previous{
            .m_bytesReceived = 1200,
            .m_sequenceNumber = 41,
            .m_senderQpc = 90'050,
            .m_senderQpf = 10'000'000,
            .m_receiverQpc = 190'150,
            .m_receiverQpf = 20'000'000,
            .m_estimatedTimeInFlightMs = 2.75
        };
        Services::PrintJitter(current, previous);

        Assert::AreEqual(size_t{1}, state.m_legacy.m_jitter.size());
        const auto& [forwardedCurrent, forwardedPrevious] = state.m_legacy.m_jitter[0];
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
        Assert::AreEqual(1, state.m_legacy.m_errorPrints);
        Assert::AreEqual(size_t{1}, state.m_legacy.m_errorMessages.size());
        Assert::AreEqual(std::wstring(c_formatSpecifierPayload), state.m_legacy.m_errorMessages[0]);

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

        Assert::IsTrue(state.m_legacy.m_printedStats.has_value());
        Assert::IsTrue(localAddr == state.m_legacy.m_printedLocalAddr);
        Assert::IsTrue(remoteAddr == state.m_legacy.m_printedRemoteAddr);
        Assert::AreEqual(static_cast<uint32_t>(WSAETIMEDOUT), state.m_legacy.m_printedError);
        Assert::AreEqual(int64_t{64'000}, state.m_legacy.m_printedStats->m_bitsReceived.GetValue());
        Assert::AreEqual(int64_t{10}, state.m_legacy.m_printedStats->m_successfulFrames.GetValue());
        Assert::AreEqual(int64_t{2}, state.m_legacy.m_printedStats->m_droppedFrames.GetValue());
        Assert::AreEqual(int64_t{1}, state.m_legacy.m_printedStats->m_duplicateFrames.GetValue());
        Assert::AreEqual(int64_t{3}, state.m_legacy.m_printedStats->m_errorFrames.GetValue());
    }

    TEST_METHOD(AcquireSocketLockReturnsFalsyGuardOnExpiredWeakPtr)
    {
        const std::weak_ptr<ctsSocket> expired;
        const auto guard = ctsIoPatternUdpProductionServices::AcquireSocketLock(expired);
        Assert::IsFalse(static_cast<bool>(guard), L"AcquireSocketLock must return a falsy guard for an expired weak_ptr");
    }

    TEST_METHOD(LegacyUdpClient_StopUnderLockDisarmsTimersAndBlocksRearmAndCallbacks)
    {
        LockstepState state(false, c_clientTestFrames);
        auto parentSocket = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
        auto legacy = ctsIoPattern::MakeIoPattern();
        legacy->SetParent(parentSocket);
        Assert::AreEqual(size_t{2}, state.m_legacy.m_timerCount);

        NoexceptTaskLog callbackTasks;
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            legacy->RegisterCallback([&callbackTasks](const ctsTask& task) noexcept {
                callbackTasks.Push(task);
            }));

        // First InitiateIo arms both the renderer timer and the START retry timer.
        const auto firstRecv = legacy->InitiateIo();
        Assert::IsTrue(ctsTaskAction::Recv == firstRecv.m_ioAction);
        Assert::IsTrue(state.m_legacy.m_timers[0].m_deadline.has_value(), L"timer 0 must be armed after first Recv");
        Assert::IsTrue(state.m_legacy.m_timers[1].m_deadline.has_value(), L"timer 1 must be armed after first Recv");
        Assert::IsFalse(state.m_legacy.m_timers[0].m_disarmed);
        Assert::IsFalse(state.m_legacy.m_timers[1].m_disarmed);

        // StopUnderLock disarms both timers immediately without closing them yet.
        legacy->StopUnderLock();
        for (size_t i = 0; i < 2; ++i)
        {
            Assert::IsTrue(state.m_legacy.m_timers[i].m_disarmed, L"StopUnderLock must disarm both timers");
            Assert::IsFalse(state.m_legacy.m_timers[i].m_deadline.has_value(), L"disarmed timer must have no deadline");
            Assert::IsFalse(state.m_legacy.m_timers[i].m_closed, L"StopUnderLock must not close timers before DrainShutdown");
        }

        // Simulated in-flight timer callbacks racing StopUnderLock must be no-ops and must NOT rearm either timer.
        state.SetTime(100'000);
        for (size_t i = 0; i < 2; ++i)
        {
            auto& t = state.m_legacy.m_timers[i];
            t.m_callback(nullptr, t.m_context, reinterpret_cast<PTP_TIMER>(&t));
        }
        Assert::IsTrue(callbackTasks.empty(), L"stopped legacy UDP client must not emit START or Abort callbacks");
        for (size_t i = 0; i < 2; ++i)
        {
            Assert::IsTrue(state.m_legacy.m_timers[i].m_disarmed, L"timer must stay disarmed after callback race");
            Assert::IsFalse(state.m_legacy.m_timers[i].m_deadline.has_value(), L"timer must not rearm after StopUnderLock");
        }

        // Subsequent InitiateIo must also not rearm either timer.
        (void)legacy->InitiateIo();
        for (size_t i = 0; i < 2; ++i)
        {
            Assert::IsTrue(state.m_legacy.m_timers[i].m_disarmed, L"InitiateIo must not rearm timers after StopUnderLock");
            Assert::IsFalse(state.m_legacy.m_timers[i].m_deadline.has_value());
        }
    }

    TEST_METHOD(LegacyUdpClient_TimerCallbacksNoOpWhenParentSocketExpired)
    {
        LockstepState state(false, c_clientTestFrames);
        auto callbackTasks = std::make_shared<NoexceptTaskLog>();
        auto parentSocket = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
        auto legacy = ctsIoPattern::MakeIoPattern();
        legacy->SetParent(parentSocket);
        Assert::AreEqual(size_t{2}, state.m_legacy.m_timerCount);

        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            legacy->RegisterCallback([callbackTasks](const ctsTask& task) noexcept {
                callbackTasks->Push(task);
            }));

        // First InitiateIo arms both the renderer timer and the START retry timer.
        const auto firstRecv = legacy->InitiateIo();
        Assert::IsTrue(ctsTaskAction::Recv == firstRecv.m_ioAction);
        Assert::IsTrue(state.m_legacy.m_timers[c_rendererTimerIndex].m_deadline.has_value(),
            L"renderer timer must be armed after first Recv");
        Assert::IsTrue(state.m_legacy.m_timers[c_startTimerIndex].m_deadline.has_value(),
            L"START timer must be armed after first Recv");

        // Drop the parent socket so m_parentSocket expires while the legacy UDP client is still active.
        const std::weak_ptr<ctsSocket> weakParent = parentSocket;
        parentSocket.reset();
        Assert::IsTrue(weakParent.expired(), L"parent ctsSocket must be expired before invoking timer callbacks");

        // Clear simulated pending deadlines as the threadpool does upon dispatch, then invoke both callbacks.
        state.SetTime(100'000);
        auto& startTimer = state.m_legacy.m_timers[c_startTimerIndex];
        auto& rendererTimer = state.m_legacy.m_timers[c_rendererTimerIndex];
        startTimer.m_deadline.reset();
        rendererTimer.m_deadline.reset();

        startTimer.m_callback(nullptr, startTimer.m_context, reinterpret_cast<PTP_TIMER>(&startTimer));
        rendererTimer.m_callback(nullptr, rendererTimer.m_context, reinterpret_cast<PTP_TIMER>(&rendererTimer));

        Assert::IsTrue(callbackTasks->empty(),
            L"expired parent socket must suppress START and renderer timer callbacks");
        Assert::IsFalse(startTimer.m_deadline.has_value(),
            L"START timer must not rearm when parent socket is expired");
        Assert::IsFalse(rendererTimer.m_deadline.has_value(),
            L"renderer timer must not rearm when parent socket is expired");
        Assert::AreEqual(0, state.m_legacy.m_errorPrints,
            L"expired parent socket must not emit FatalAbort error output");
    }

    TEST_METHOD(LegacyUdpClient_DrainShutdownAndDestructorAreIdempotent)
    {
        // Case A: StopUnderLock -> DrainShutdown -> repeated DrainShutdown -> destructor.
        {
            LockstepState state(false, c_clientTestFrames);
            auto parentSocket = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
            auto legacy = ctsIoPattern::MakeIoPattern();
            legacy->SetParent(parentSocket);
            (void)legacy->InitiateIo();

            legacy->StopUnderLock();
            legacy->DrainShutdown();
            for (size_t i = 0; i < 2; ++i)
            {
                Assert::IsTrue(state.m_legacy.m_timers[i].m_disarmed);
                Assert::IsTrue(state.m_legacy.m_timers[i].m_drained);
                Assert::IsTrue(state.m_legacy.m_timers[i].m_closed);
            }

            // Second DrainShutdown and destructor must both be clean no-ops (CloseTimer fail-fasts on double-close).
            legacy->DrainShutdown();
            legacy.reset();
        }

        // Case B: Direct DrainShutdown without prior StopUnderLock -> disarms, drains, closes; destructor is a no-op.
        {
            LockstepState state(false, c_clientTestFrames);
            auto parentSocket = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
            auto legacy = ctsIoPattern::MakeIoPattern();
            legacy->SetParent(parentSocket);
            (void)legacy->InitiateIo();

            legacy->DrainShutdown();
            for (size_t i = 0; i < 2; ++i)
            {
                Assert::IsTrue(state.m_legacy.m_timers[i].m_disarmed);
                Assert::IsTrue(state.m_legacy.m_timers[i].m_drained);
                Assert::IsTrue(state.m_legacy.m_timers[i].m_closed);
            }

            legacy.reset();
        }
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
        static_assert(noexcept(std::declval<ctsIoPattern&>().ClearCallback()));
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
        // Template UDP client engine: RegisterCallback -> fire -> ClearCallback -> subsequent timer events do not invoke callback.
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
            Assert::AreEqual(1u, callCount, L"cleared template UDP callback must not run on subsequent timer events");
        }

        // Legacy UDP client engine: RegisterCallback -> fire -> ClearCallback -> subsequent timer events do not invoke callback.
        {
            LockstepState state(false, c_clientTestFrames);
            auto parentSocket = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
            auto legacy = ctsIoPattern::MakeIoPattern();
            legacy->SetParent(parentSocket);
            Assert::AreEqual(size_t{2}, state.m_legacy.m_timerCount);

            uint32_t callCount = 0;
            Assert::AreEqual(
                static_cast<DWORD>(ERROR_SUCCESS),
                legacy->RegisterCallback([&callCount](const ctsTask&) noexcept { ++callCount; }));
            (void)legacy->InitiateIo();

            state.SetTime(11500);
            auto& startTimer = state.m_legacy.m_timers[c_startTimerIndex];
            startTimer.m_callback(nullptr, startTimer.m_context, reinterpret_cast<PTP_TIMER>(&startTimer));
            Assert::AreEqual(1u, callCount, L"registered legacy callback must run before ClearCallback");

            static_assert(noexcept(legacy->ClearCallback()));
            legacy->ClearCallback();
            legacy->ClearCallback();

            state.SetTime(100'000);
            startTimer.m_callback(nullptr, startTimer.m_context, reinterpret_cast<PTP_TIMER>(&startTimer));
            auto& rendererTimer = state.m_legacy.m_timers[0];
            rendererTimer.m_callback(nullptr, rendererTimer.m_context, reinterpret_cast<PTP_TIMER>(&rendererTimer));
            Assert::AreEqual(1u, callCount, L"cleared legacy UDP callback must not run on subsequent timer events");
        }
    }

    TEST_METHOD(RegisterCallback_NoexceptContractAndNullReset)
    {
        static_assert(noexcept(std::declval<ctsIoPatternInterface&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(std::is_same_v<DWORD, decltype(std::declval<ctsIoPatternInterface&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>()))>);
        static_assert(noexcept(std::declval<ctsIoPatternUdpClient<FakeServices, FakeTimestampClock>&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(std::is_same_v<DWORD, decltype(std::declval<ctsIoPatternUdpClient<FakeServices, FakeTimestampClock>&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>()))>);
        static_assert(noexcept(std::declval<ctsIoPattern&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(std::is_same_v<DWORD, decltype(std::declval<ctsIoPattern&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>()))>);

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
