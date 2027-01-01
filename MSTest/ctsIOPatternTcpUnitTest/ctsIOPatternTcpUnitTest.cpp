/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// ReSharper disable CppInconsistentNaming
// CTSTRAFFIC_UNIT_TESTS is defined project-wide (vcxproj PreprocessorDefinitions) so every TU in this
// DLL agrees on the ctTimer clock.
#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <algorithm>
#include <cstring>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include <ctTimer.hpp>
#include "ctsStatistics.hpp"
#include "ctsIOPatternTcp.h"
#include "ctsIOPatternBufferPolicy.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
template <>
inline std::wstring ToString<ctsTraffic::ctsTaskAction>(const ctsTraffic::ctsTaskAction& action)
{
    switch (action)
    {
        case ctsTraffic::ctsTaskAction::None: return L"None";
        case ctsTraffic::ctsTaskAction::Send: return L"Send";
        case ctsTraffic::ctsTaskAction::Recv: return L"Recv";
        case ctsTraffic::ctsTaskAction::GracefulShutdown: return L"GracefulShutdown";
        case ctsTraffic::ctsTaskAction::HardShutdown: return L"HardShutdown";
        case ctsTraffic::ctsTaskAction::Abort: return L"Abort";
        case ctsTraffic::ctsTaskAction::FatalAbort: return L"FatalAbort";
    }
    return L"Unknown";
}

template <>
inline std::wstring ToString<ctsTraffic::ctsIoStatus>(const ctsTraffic::ctsIoStatus& status)
{
    switch (status)
    {
        case ctsTraffic::ctsIoStatus::ContinueIo:
            return L"ContinueIo";
        case ctsTraffic::ctsIoStatus::CompletedIo:
            return L"CompletedIo";
        case ctsTraffic::ctsIoStatus::FailedIo:
            return L"FailedIo";
    }
    return L"(unknown ctsIoStatus)";
}

template <>
inline std::wstring ToString<ctsTraffic::ctsTask::BufferType>(const ctsTraffic::ctsTask::BufferType& type)
{
    switch (type)
    {
        case ctsTraffic::ctsTask::BufferType::Null:
            return L"Null";
        case ctsTraffic::ctsTask::BufferType::TcpConnectionId:
            return L"TcpConnectionId";
        case ctsTraffic::ctsTask::BufferType::UdpConnectionId:
            return L"UdpConnectionId";
        case ctsTraffic::ctsTask::BufferType::CompletionMessage:
            return L"CompletionMessage";
        case ctsTraffic::ctsTask::BufferType::Static:
            return L"Static";
        case ctsTraffic::ctsTask::BufferType::Dynamic:
            return L"Dynamic";
    }
    return L"(unknown BufferType)";
}

template <>
inline std::wstring ToString<ctsTraffic::ctsIoPatternError>(const ctsTraffic::ctsIoPatternError& error)
{
    switch (error)
    {
        case ctsTraffic::ctsIoPatternError::NoError:
            return L"NoError";
        case ctsTraffic::ctsIoPatternError::TooManyBytes:
            return L"TooManyBytes";
        case ctsTraffic::ctsIoPatternError::TooFewBytes:
            return L"TooFewBytes";
        case ctsTraffic::ctsIoPatternError::CorruptedBytes:
            return L"CorruptedBytes";
        case ctsTraffic::ctsIoPatternError::ErrorIoFailed:
            return L"ErrorIoFailed";
        case ctsTraffic::ctsIoPatternError::SuccessfullyCompleted:
            return L"SuccessfullyCompleted";
    }
    return L"(unknown ctsIoPatternError)";
}
}

uint64_t g_transferSize = 0ULL;
uint32_t g_bufferSize = 0UL;
bool g_isListening = false;
int64_t g_tcpBytesPerSecond = 0LL;
// nonzero base clock: a 0 clock degenerates the statistics' SetConditionally(now, 0)
constexpr int64_t c_testBaseTimeMs = 1000LL;
// one buffer capacity for the whole DLL: the shared buffers are sized once, at module initialization,
// so these must never vary per test. Per-IO lengths come from g_bufferSize.
constexpr uint32_t c_maxTestBufferSize = 64UL * 1024UL;
constexpr uint32_t c_minTestBufferSize = 64UL * 1024UL;
constexpr uint32_t c_testRioSendIdCount = 8;
static ctsTraffic::ctsConfig::MediaStreamSettings g_mediaStreamSettings;

// what the last PrintConnectionResults(TCP) / PrintTcpDetails call reported
struct PrintCapture
{
    uint32_t m_count = 0;
    uint32_t m_lastError = 0;
    int64_t m_bytesSent = 0;
    int64_t m_bytesRecv = 0;
    int64_t m_startTime = 0;
    int64_t m_endTime = 0;
};

PrintCapture g_connectionResults;
PrintCapture g_tcpDetails;

///
/// Fakes
///
namespace ctsTraffic::ctsConfig
{
ctsConfigSettings* g_configSettings;

void PrintConnectionResults(uint32_t) noexcept
{
}

static void Capture(PrintCapture& capture, uint32_t lastError, const ctsTcpStatistics& stats) noexcept
{
    ++capture.m_count;
    capture.m_lastError = lastError;
    capture.m_bytesSent = stats.m_bytesSent.GetValue();
    capture.m_bytesRecv = stats.m_bytesRecv.GetValue();
    capture.m_startTime = stats.m_startTime.GetValue();
    capture.m_endTime = stats.m_endTime.GetValue();
}

void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t error, const ctsTcpStatistics& stats) noexcept
{
    Capture(g_connectionResults, error, stats);
}

void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsUdpStatistics&) noexcept
{
}

void PrintDebug(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
{
}

void PrintException(const std::exception&) noexcept
{
}

void PrintJitterUpdate(const ctsTraffic::pattern::ctsIoPatternUdpFrameEntry&, const ctsTraffic::pattern::ctsIoPatternUdpFrameEntry&) noexcept
{
}

void PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
{
}

void PrintTcpDetails(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET, const ctsTcpStatistics& stats) noexcept
{
    Capture(g_tcpDetails, 0, stats);
}

bool IsListening() noexcept
{
    return g_isListening;
}

const MediaStreamSettings& GetMediaStream() noexcept
{
    return g_mediaStreamSettings;
}

int64_t GetTcpBytesPerSecond() noexcept
{
    return g_tcpBytesPerSecond;
}

uint64_t GetTransferSize() noexcept
{
    return g_transferSize;
}

uint32_t GetMaxBufferSize() noexcept
{
    return c_maxTestBufferSize;
}

uint32_t GetMinBufferSize() noexcept
{
    return c_minTestBufferSize;
}

uint32_t GetBufferSize() noexcept
{
    return g_bufferSize;
}

float GetStatusTimeStamp() noexcept
{
    return static_cast<float>((ctl::ctTimer::snap_qpc_as_msec() - g_configSettings->StartTimeMilliseconds) / 1000.0);
}

bool ShutdownCalled() noexcept
{
    return false;
}

uint32_t ConsoleVerbosity() noexcept
{
    return 0;
}

TcpShutdownType GetShutdownType() noexcept
{
    return g_configSettings->TcpShutdown;
}
}

///
/// RIO fakes, installed into g_configSettings->rioFunctions after every config reset.
/// IDs are unique and never reused (the Buffer policy sorts its send pool and fails fast on duplicates).
///
namespace rio
{
size_t g_registerCount = 0;
size_t g_deregisterCount = 0;
uintptr_t g_nextId = 0x1000;

void Reset() noexcept
{
    g_registerCount = 0;
    g_deregisterCount = 0;
}

RIO_BUFFERID PASCAL FakeRegister(PCHAR, DWORD) noexcept
{
    ++g_registerCount;
    g_nextId += 0x10;
    return reinterpret_cast<RIO_BUFFERID>(g_nextId);
}

VOID PASCAL FakeDeregister(RIO_BUFFERID) noexcept
{
    ++g_deregisterCount;
}

void Install() noexcept
{
    auto* const table = const_cast<RIO_EXTENSION_FUNCTION_TABLE*>(ctsTraffic::ctsConfig::g_configSettings->rioFunctions.operator->());
    table->RIORegisterBuffer = FakeRegister;
    table->RIODeregisterBuffer = FakeDeregister;
}
}

///
/// End of Fakes
///

using namespace ctsTraffic;

namespace ctsUnitTest
{
// the policy protocol step names
using PType = ctsTraffic::pattern::ctsIoPatternType;

using Client = ctsIoPatternProtocolTcpClient;
using Server = ctsIoPatternProtocolTcpServer;
using Push = ctsIoPatternPatternPush;
using Pull = ctsIoPatternPatternPull;
using PushPull = ctsIoPatternPatternPushPull;
using Duplex = ctsIoPatternPatternDuplex;
using Heap = ctsIoPatternBuffersHeap;
using Rio = ctsIoPatternBuffersRio;
using Private = ctsIoPatternReceivePrivate;
using Shared = ctsIoPatternReceiveShared;
using VerifyNone = ctsIoPatternVerifyNone;
using VerifyData = ctsIoPatternVerifyData;
using DontThrottle = ctsIOPatternRateLimitDontThrottle;
using Throttle = ctsIOPatternRateLimitThrottle;
using Burst = ctsIOPatternRateLimitBurst;

template <
    typename Role,
    typename PatternTag,
    typename Verification = VerifyNone,
    typename Receive = Private,
    typename Rate = DontThrottle,
    typename Registration = Heap,
    typename Protocol = ctsIoPatternProtocolPolicy<Role>>
using Engine = ctsIoPatternTcp<ctsTcpStatistics, Role, PatternTag, ctsIoPatternBufferPolicy<Receive, Registration>, Verification, Rate, Protocol>;

// the engine's last-error values
constexpr uint32_t c_lastErrorRunning = static_cast<uint32_t>(c_statusIoRunning);
constexpr uint32_t c_lastErrorNoGuid = c_statusErrorNoConnectionGuid;
constexpr uint32_t c_lastErrorNoData = c_statusErrorNoDataTransferred;
constexpr uint32_t c_lastErrorTooFew = c_statusErrorNotAllDataTransferred;
constexpr uint32_t c_lastErrorTooMany = c_statusErrorTooMuchDataTransferred;
constexpr uint32_t c_lastErrorCorrupted = c_statusErrorDataDidNotMatchBitPattern;
constexpr uint32_t c_success = 0;

static constexpr wil::network::socket_address c_address{};

///
/// Protocol doubles, injected through the engine's last template parameter
///

// ScriptedProtocol: every answer comes from g_script, so probes can reach states the real protocol cannot
// (routing checks that were DispatchCompletion + RecordingPolicy in the protocol test project).
// UpdateLastError latches the first nonzero error and completes; UpdateLastPatternError only records,
// so a corruption report stays visible.
struct ScriptState
{
    PType m_nextType = PType::NoIo;
    bool m_isCompleted = false;
    bool m_moreIo = false;
    uint32_t m_lastError = c_lastErrorRunning;
    ctsIoPatternError m_completedTaskResult = ctsIoPatternError::NoError;
    uint64_t m_remaining = 1'000'000;
    uint64_t m_maxTransfer = 1'000'000;
    uint32_t m_completedTaskCalls = 0;
    uint32_t m_notifyCalls = 0;
    std::vector<uint32_t> m_updateLastErrorArgs;
    std::vector<ctsIoPatternError> m_patternErrors;

    [[nodiscard]] bool ReceivedPatternError(ctsIoPatternError error) const
    {
        return std::find(m_patternErrors.begin(), m_patternErrors.end(), error) != m_patternErrors.end();
    }

    // simulates a protocol that is running again after a scripted failure (lease probes only)
    void Rearm(PType nextType)
    {
        m_nextType = nextType;
        m_isCompleted = false;
        m_lastError = c_lastErrorRunning;
    }
};

ScriptState g_script;

class ScriptedProtocol
{
public:
    explicit ScriptedProtocol(bool) noexcept {}

    [[nodiscard]] uint32_t GetCompletionReceiveOffset() const noexcept { return 0; }

    [[nodiscard]] PType AdvanceToNextPatternType() const noexcept
    {
        return g_script.m_nextType;
    }

    void NotifyNextTask(const ctsTask&) noexcept
    {
        ++g_script.m_notifyCalls;
    }

    ctsIoPatternError CompletedTask(const ctsTask&, uint32_t) noexcept
    {
        ++g_script.m_completedTaskCalls;
        return g_script.m_completedTaskResult;
    }

    uint32_t UpdateLastError(DWORD error) noexcept
    {
        g_script.m_updateLastErrorArgs.push_back(error);
        if (c_lastErrorRunning == g_script.m_lastError)
        {
            g_script.m_lastError = error;
            if (error != NO_ERROR)
            {
                g_script.m_isCompleted = true;
            }
        }
        return g_script.m_lastError;
    }

    void UpdateLastPatternError(ctsIoPatternError error) noexcept
    {
        g_script.m_patternErrors.push_back(error);
    }

    [[nodiscard]] uint32_t GetLastError() const noexcept
    {
        return g_script.m_lastError;
    }

    [[nodiscard]] bool IsCompleted() const noexcept
    {
        return g_script.m_isCompleted;
    }

    [[nodiscard]] bool IsCurrentStateMoreIo() const noexcept
    {
        return g_script.m_moreIo;
    }

    [[nodiscard]] uint64_t GetRemainingTransfer() const noexcept
    {
        return g_script.m_remaining;
    }

    [[nodiscard]] uint64_t GetMaxTransfer() const noexcept
    {
        return g_script.m_maxTransfer;
    }

    void SetMaxTransfer(uint64_t maxTransfer) noexcept
    {
        g_script.m_maxTransfer = maxTransfer;
    }
};

// ExposedProtocol: the real protocol, reachable from the test while the engine owns it
// (the engine only hands out a const reference); used to record success while running (U8)
template <typename Role>
class ExposedProtocol : public ctsIoPatternProtocolPolicy<Role>
{
public:
    explicit ExposedProtocol(bool requireAck) noexcept :
        ctsIoPatternProtocolPolicy<Role>(requireAck)
    {
        s_last = this;
    }

    ~ExposedProtocol() noexcept
    {
        s_last = nullptr;
    }

    ExposedProtocol(const ExposedProtocol&) = delete;
    ExposedProtocol& operator=(const ExposedProtocol&) = delete;
    ExposedProtocol(ExposedProtocol&&) = delete;
    ExposedProtocol& operator=(ExposedProtocol&&) = delete;

    inline static ExposedProtocol* s_last = nullptr;
};

///
/// Test state
///
static void ResetTestState()
{
    delete ctsConfig::g_configSettings;
    ctsConfig::g_configSettings = new ctsConfig::ctsConfigSettings;
    ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::TCP;
    ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::GracefulShutdown;
    ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Push;
    ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
    ctsConfig::g_configSettings->PrePostRecvs = 1;
    ctsConfig::g_configSettings->PrePostSends = 1;
    ctsConfig::g_configSettings->BurstCount = std::nullopt;
    ctsConfig::g_configSettings->BurstDelay = std::nullopt;
    ctsConfig::g_configSettings->UseSharedBuffer = false;
    ctsConfig::g_configSettings->ShouldVerifyBuffers = false;
    ctsConfig::g_configSettings->SocketFlags = 0;
    ctsConfig::g_configSettings->PushBytes = 0;
    ctsConfig::g_configSettings->PullBytes = 0;
    rio::Install();
    rio::Reset();

    g_transferSize = 0ULL;
    g_bufferSize = 0UL;
    g_isListening = false;
    g_tcpBytesPerSecond = 0LL;
    g_connectionResults = {};
    g_tcpDetails = {};
    g_script = {};
    ctl::ctTimer::g_unitTestQpcTimeMs = c_testBaseTimeMs;
}

TEST_MODULE_INITIALIZE(EngineModuleInitialize)
{
    ResetTestState();
    // Initialize the process-wide shared buffers for this module epoch (heap SocketFlags 0:
    // the send buffer is PAGE_READONLY, as in a heap run of ctsTraffic; RIO fakes never touch the memory).
    InitializeIoPatternSharedBuffers();
}

TEST_MODULE_CLEANUP(EngineModuleCleanup)
{
    ShutdownIoPatternSharedBuffers();
    delete ctsConfig::g_configSettings;
    ctsConfig::g_configSettings = nullptr;
}

static void Configure(bool listening, ctsConfig::IoPatternType ioPattern, uint64_t transferSize, uint32_t bufferSize)
{
    g_isListening = listening;
    ctsConfig::g_configSettings->IoPattern = ioPattern;
    g_transferSize = transferSize;
    g_bufferSize = bufferSize;
}

static std::wstring Label(const wchar_t* step, const wchar_t* what)
{
    return std::wstring(step) + L": " + what;
}

// what the peer would have sent into a payload receive: the shared pattern at the task's expected offset
static void FillPeerData(const ctsTask& task, uint32_t bytes, bool matches)
{
    if (ctsTaskAction::Recv == task.m_ioAction && ctsTask::BufferType::Dynamic == task.m_bufferType && bytes > 0)
    {
        const char* const pattern = ctsIoPatternAccessSharedBuffers().m_sendBuffer + task.m_expectedPatternOffset;
        memcpy_s(task.m_buffer + task.m_bufferOffset, task.m_bufferLength, pattern, bytes);
        if (!matches)
        {
            // derived from the source byte, not a flip of the destination: shared receive buffers alias
            task.m_buffer[task.m_bufferOffset] = static_cast<char>(~pattern[0]);
        }
    }
}

// the byte count a well-behaved peer completes a task with
static uint32_t CompletionBytes(const ctsTask& task, bool partialRecvs)
{
    switch (task.m_bufferType)
    {
        case ctsTask::BufferType::TcpConnectionId:
            return ctsStatistics::ConnectionIdLength;
        case ctsTask::BufferType::CompletionMessage:
            return c_completionMessageSize;
        case ctsTask::BufferType::Static:
            // a heap payload Send, or the FIN Recv
            return ctsTaskAction::Send == task.m_ioAction ? task.m_bufferLength : 0;
        case ctsTask::BufferType::Dynamic:
            if (ctsTaskAction::Recv == task.m_ioAction && partialRecvs)
            {
                return (task.m_bufferLength + 1) / 2;
            }
            return task.m_bufferLength;
        default:
            // shutdowns
            return 0;
    }
}

//
// Drives the composed engine through scenarios with explicit task and completion expectations.
//
template <
    typename Role,
    typename PatternTag,
    typename Verification = VerifyNone,
    typename Receive = Private,
    typename Rate = DontThrottle,
    typename Registration = Heap,
    typename Protocol = ctsIoPatternProtocolPolicy<Role>>
class EngineLockstep
{
public:
    using EngineType = Engine<Role, PatternTag, Verification, Receive, Rate, Registration, Protocol>;
    struct Pair
    {
        ctsTask m_engine;
    };

    EngineLockstep() : m_engine(MakeEngine()) {}

    [[nodiscard]] static std::unique_ptr<EngineType> MakeEngine()
    {
        if constexpr (Verification::c_verifiesData) { ctsConfig::g_configSettings->ShouldVerifyBuffers = true; }
        if constexpr (Receive::c_shared) { ctsConfig::g_configSettings->UseSharedBuffer = true; }
        if constexpr (Registration::c_rio) { ctsConfig::g_configSettings->SocketFlags |= WSA_FLAG_REGISTERED_IO; }
        Assert::AreEqual(std::is_same_v<Role, Server>, g_isListening, L"the configured role must match the engine's role");
        return std::make_unique<EngineType>(ctsIoPatternAccessSharedBuffers(), false);
    }

    Pair Post()
    {
        const ctsTask task = m_engine->InitiateIo();
        return Pair{.m_engine = task};
    }

    Pair Post(ctsTaskAction expected, const wchar_t* step)
    {
        const auto pair = Post();
        Assert::AreEqual(expected, pair.m_engine.m_ioAction, Label(step, L"expected action").c_str());
        return pair;
    }

    ctsIoStatus Complete(const Pair& pair, uint32_t status, uint32_t bytes, bool matches, const wchar_t*)
    {
        FillPeerData(pair.m_engine, bytes, matches);
        return m_engine->CompleteIo(pair.m_engine, bytes, status);
    }

    ctsIoStatus Complete(const Pair& pair, uint32_t status, uint32_t bytes, const wchar_t* step)
    {
        return Complete(pair, status, bytes, true, step);
    }

    static void SetMessage(const Pair& pair, const char* message)
    {
        memcpy_s(pair.m_engine.m_buffer, pair.m_engine.m_bufferLength, message, c_completionMessageSize);
    }

    void AssertLastError(uint32_t expected, const wchar_t* step) const
    {
        Assert::AreEqual(expected, m_engine->GetLastPatternError(), Label(step, L"engine last error").c_str());
    }

    void AssertEngineCompleted(bool expected, const wchar_t* step) const
    {
        Assert::AreEqual(expected, m_engine->Protocol().IsCompleted(), Label(step, L"engine protocol completed").c_str());
    }

    // PrintStatistics must report the engine's current last error and statistics, once per call
    void AssertPrintedStatistics(const wchar_t* step) const
    {
        const uint32_t printedBefore = g_connectionResults.m_count;
        m_engine->PrintStatistics(c_address, c_address);

        const auto& stats = m_engine->Statistics();
        Assert::AreEqual(printedBefore + 1, g_connectionResults.m_count, Label(step, L"printed once").c_str());
        Assert::AreEqual(m_engine->GetLastPatternError(), g_connectionResults.m_lastError, Label(step, L"printed last error").c_str());
        Assert::AreEqual(int64_t{stats.m_bytesSent.GetValue()}, g_connectionResults.m_bytesSent, Label(step, L"printed bytes sent").c_str());
        Assert::AreEqual(int64_t{stats.m_bytesRecv.GetValue()}, g_connectionResults.m_bytesRecv, Label(step, L"printed bytes received").c_str());
        Assert::AreEqual(int64_t{stats.m_startTime.GetValue()}, g_connectionResults.m_startTime, Label(step, L"printed start time").c_str());
        Assert::AreEqual(int64_t{stats.m_endTime.GetValue()}, g_connectionResults.m_endTime, Label(step, L"printed end time").c_str());
    }

    [[nodiscard]] EngineType& Composed() const noexcept { return *m_engine; }

private:
    std::unique_ptr<EngineType> m_engine;
};

// observes nothing: for runs that check only their own results
struct NoObserver
{
    void Posted(const ctsTask&, const wchar_t*) const noexcept {}
    void Completed(const ctsTask&, uint32_t) const noexcept {}
};

//
// The tasks a ConfigureTransfer() run must post, computed from that configuration alone (never from engine state):
// every InitiateIo result, including None, is compared field by field with the next expected task.
//
class TransferOracle
{
public:
    TransferOracle(bool server, ctsConfig::IoPatternType ioPattern, bool verify, bool rio) noexcept :
        m_server(server),
        m_ioPattern(ioPattern),
        m_verify(verify),
        m_rio(rio),
        // -PrePostRecvs 2, except 1 with buffer verification; PushPull has one IO in flight
        m_maxRecvs(ctsConfig::IoPatternType::PushPull == ioPattern || verify ? 1 : 2),
        m_sends(ctsConfig::IoPatternType::Duplex == ioPattern ? 501 : ClientSendsFirst(ioPattern) != server ? 1000 : 0),
        m_recvs(ctsConfig::IoPatternType::Duplex == ioPattern ? 501 : ClientSendsFirst(ioPattern) != server ? 0 : 1000),
        // PushPull: the client sends the 300-byte push segment first
        m_segmentSends(!server)
    {
        if (ctsConfig::IoPatternType::PushPull == ioPattern)
        {
            m_sends = server ? 400 : 600;
            m_recvs = server ? 600 : 400;
        }

        using enum ctsTaskAction;
        using enum ctsTask::BufferType;
        const auto connectionId = ctsStatistics::ConnectionIdLength;
        m_prologue = {server ? Send : Recv, TcpConnectionId, connectionId, !server};
        if (server)
        {
            // requireAck is false: status Send, then the FIN Recv
            m_epilogue = {
                {Send, CompletionMessage, c_completionMessageSize, false},
                {Recv, Static, c_completionMessageSize, false}};
        }
        else
        {
            // status Recv, ACK Send, shutdown, ACK confirmation Recv, FIN Recv
            m_epilogue = {
                {Recv, CompletionMessage, c_completionMessageSize, true},
                {Send, CompletionMessage, c_completionMessageSize, false},
                {GracefulShutdown, Null, 0, false},
                {Recv, CompletionMessage, c_completionMessageSize, true},
                {Recv, Static, c_completionMessageSize, false}};
        }
    }

    void Posted(const ctsTask& task, const wchar_t* name)
    {
        const Expected expected = Next();
        const std::wstring step = std::wstring(name) + L": task " + std::to_wstring(m_taskCount);
        Assert::AreEqual(expected.m_action, task.m_ioAction, Label(step.c_str(), L"action").c_str());
        if (ctsTaskAction::None == expected.m_action)
        {
            return;
        }
        ++m_taskCount;
        Assert::IsTrue(expected.m_type == task.m_bufferType, Label(step.c_str(), L"buffer type").c_str());
        Assert::AreEqual(expected.m_length, task.m_bufferLength, Label(step.c_str(), L"length").c_str());
        Assert::AreEqual(expected.m_bufferOffset, task.m_bufferOffset, Label(step.c_str(), L"buffer offset").c_str());
        Assert::AreEqual(expected.m_patternOffset, task.m_expectedPatternOffset, Label(step.c_str(), L"pattern offset").c_str());
        Assert::AreEqual(expected.m_payload, task.m_trackIo, Label(step.c_str(), L"trackIo").c_str());
        Assert::AreEqual(expected.m_waitAll, task.m_waitAll, Label(step.c_str(), L"waitAll").c_str());
        Assert::AreEqual(int64_t{0}, task.m_timeOffsetMilliseconds, Label(step.c_str(), L"time offset").c_str());
        if (expected.m_payload && ctsTaskAction::Send == expected.m_action)
        {
            Assert::IsTrue(task.m_buffer == ctsIoPatternAccessSharedBuffers().m_sendBuffer, Label(step.c_str(), L"send buffer").c_str());
        }

        if (!expected.m_payload)
        {
            m_controlInFlight = true;
        }
        else if (ctsTaskAction::Send == expected.m_action)
        {
            m_sendOffset += expected.m_length;
            m_sendInFlight += expected.m_length;
        }
        else
        {
            m_recvInFlight += expected.m_length;
            ++m_recvCount;
        }
    }

    void Completed(const ctsTask& task, uint32_t bytes) noexcept
    {
        if (!task.m_trackIo)
        {
            m_controlInFlight = false;
            if (m_connectionIdDone)
            {
                m_epilogue.erase(m_epilogue.begin());
            }
            m_connectionIdDone = true;
            return;
        }

        if (ctsTaskAction::Send == task.m_ioAction)
        {
            m_sendInFlight -= task.m_bufferLength;
            m_sends -= bytes;
        }
        else
        {
            m_recvInFlight -= task.m_bufferLength;
            --m_recvCount;
            m_recvs -= bytes;
            m_received += bytes;
        }

        m_segmentDone += bytes;
        if (m_segmentDone == SegmentSize())
        {
            m_segmentSends = !m_segmentSends;
            m_segmentDone = 0;
        }
    }

    void AssertFinished(const wchar_t* name) const
    {
        Assert::AreEqual(uint64_t{0}, m_sends + m_recvs, Label(name, L"oracle: payload left").c_str());
        Assert::IsTrue(m_epilogue.empty(), Label(name, L"oracle: control tasks left").c_str());
    }

private:
    struct Control
    {
        ctsTaskAction m_action;
        ctsTask::BufferType m_type;
        uint32_t m_length;
        bool m_waitAll;
    };

    struct Expected
    {
        ctsTaskAction m_action = ctsTaskAction::None;
        ctsTask::BufferType m_type = ctsTask::BufferType::Null;
        uint32_t m_length = 0;
        uint32_t m_bufferOffset = 0;
        uint32_t m_patternOffset = 0;
        bool m_payload = false;
        bool m_waitAll = false;
    };

    [[nodiscard]] static bool ClientSendsFirst(ctsConfig::IoPatternType ioPattern) noexcept
    {
        return ctsConfig::IoPatternType::Pull != ioPattern;
    }

    [[nodiscard]] uint32_t SegmentSize() const noexcept
    {
        // the push segment is the one the client sends
        return m_segmentSends != m_server ? 300 : 200;
    }

    [[nodiscard]] static Expected FromControl(const Control& control) noexcept
    {
        return {.m_action = control.m_action, .m_type = control.m_type, .m_length = control.m_length, .m_waitAll = control.m_waitAll};
    }

    [[nodiscard]] Expected Next() const noexcept
    {
        if (m_controlInFlight)
        {
            return {};
        }
        if (!m_connectionIdDone)
        {
            return FromControl(m_prologue);
        }
        if (0 == m_sends + m_recvs)
        {
            return m_epilogue.empty() ? Expected{} : FromControl(m_epilogue.front());
        }

        uint64_t sendable = m_sends - m_sendInFlight;
        uint64_t receivable = m_recvCount < m_maxRecvs ? m_recvs - m_recvInFlight : 0;
        if (ctsConfig::IoPatternType::PushPull == m_ioPattern)
        {
            const uint64_t segmentLeft = SegmentSize() - m_segmentDone;
            const bool idle = 0 == m_sendInFlight + m_recvInFlight;
            sendable = idle && m_segmentSends ? segmentLeft : 0;
            receivable = idle && !m_segmentSends ? segmentLeft : 0;
        }

        // -PrePostSends 1 (ResetTestState) leaves RIO one send buffer ID; heap Sends are bounded by bytes only
        if (m_rio && m_sendInFlight > 0)
        {
            sendable = 0;
        }

        // receives are posted before sends
        if (receivable > 0)
        {
            return {
                .m_action = ctsTaskAction::Recv,
                .m_type = ctsTask::BufferType::Dynamic,
                .m_length = static_cast<uint32_t>(std::min<uint64_t>(100, receivable)),
                .m_patternOffset = m_verify ? m_received : 0,
                .m_payload = true};
        }
        if (sendable > 0)
        {
            return {
                .m_action = ctsTaskAction::Send,
                .m_type = m_rio ? ctsTask::BufferType::Dynamic : ctsTask::BufferType::Static,
                .m_length = static_cast<uint32_t>(std::min<uint64_t>(100, sendable)),
                .m_bufferOffset = m_sendOffset,
                .m_payload = true};
        }
        return {};
    }

    const bool m_server;
    const ctsConfig::IoPatternType m_ioPattern;
    const bool m_verify;
    const bool m_rio;
    const uint32_t m_maxRecvs;
    uint64_t m_sends;
    uint64_t m_recvs;
    bool m_segmentSends;
    uint32_t m_segmentDone = 0;
    Control m_prologue{};
    std::vector<Control> m_epilogue;
    bool m_connectionIdDone = false;
    bool m_controlInFlight = false;
    uint32_t m_sendOffset = 0;
    uint32_t m_sendInFlight = 0;
    uint32_t m_recvInFlight = 0;
    uint32_t m_recvCount = 0;
    uint32_t m_received = 0;
    uint32_t m_taskCount = 0;
};

//
// Drives the engine to the end of the transfer: posts until None, then completes the oldest in-flight task as a
// well-behaved peer would. Payload Sends always complete in full (partial sends diverge by design, Q4c).
// Returns the engine's posted tasks.
//
template <typename Lockstep, typename Observer = NoObserver>
std::vector<ctsTask> RunToCompletion(Lockstep& lockstep, bool partialRecvs, const wchar_t* name, Observer&& observer = {})
{
    std::deque<typename Lockstep::Pair> inFlight;
    std::vector<ctsTask> posted;
    ctsIoStatus status = ctsIoStatus::ContinueIo;
    for (uint32_t iteration = 0; iteration < 100'000; ++iteration)
    {
        for (;;)
        {
            const auto pair = lockstep.Post();
            observer.Posted(pair.m_engine, name);
            if (ctsTaskAction::None == pair.m_engine.m_ioAction)
            {
                break;
            }
            posted.push_back(pair.m_engine);
            inFlight.push_back(pair);
        }

        if (inFlight.empty())
        {
            Assert::AreEqual(ctsIoStatus::CompletedIo, status, Label(name, L"no IO in flight only at the end").c_str());
            return posted;
        }

        const auto pair = inFlight.front();
        inFlight.pop_front();
        const uint32_t bytes = CompletionBytes(pair.m_engine, partialRecvs);
        status = lockstep.Complete(pair, NO_ERROR, bytes, name);
        observer.Completed(pair.m_engine, bytes);
    }

    Assert::Fail(Label(name, L"the transfer did not finish").c_str());
    return posted;
}

//
// P1 paced-send gate: while a Send with m_timeOffsetMilliseconds > 0 is in
// flight (not yet returned through CompleteIo), InitiateIo must not return another Send; Recvs may still be returned.
// Completes undelayed tasks before delayed ones (as an executor would: a delayed Send completes only after its
// timer fires), advancing the fake clock to a delayed Send's due time when it completes.
//
struct PacedRunResult
{
    std::vector<ctsTask> m_posted;
    uint32_t m_delayedSends = 0;
    uint32_t m_recvsPostedWhileDelayed = 0;
};

template <typename Lockstep>
PacedRunResult RunPacedToCompletion(Lockstep& lockstep, const wchar_t* name)
{
    struct InFlight
    {
        typename Lockstep::Pair m_pair;
        int64_t m_dueMs;
    };

    PacedRunResult result;
    std::deque<InFlight> inFlight;
    ctsIoStatus status = ctsIoStatus::ContinueIo;
    const auto delayedInFlight = [&]() {
        return std::any_of(inFlight.begin(), inFlight.end(), [](const InFlight& entry) {
            return entry.m_pair.m_engine.m_timeOffsetMilliseconds > 0;
        });
    };

    for (uint32_t iteration = 0; iteration < 100'000; ++iteration)
    {
        for (;;)
        {
            const bool gated = delayedInFlight();
            const typename Lockstep::Pair pair = lockstep.Post();
            if (gated)
            {
                Assert::AreNotEqual(ctsTaskAction::Send, pair.m_engine.m_ioAction,
                    Label(name, L"engine returned a Send while a delayed Send was in flight").c_str());
            }
            if (ctsTaskAction::None == pair.m_engine.m_ioAction)
            {
                break;
            }
            if (gated && ctsTaskAction::Recv == pair.m_engine.m_ioAction)
            {
                ++result.m_recvsPostedWhileDelayed;
            }
            if (pair.m_engine.m_timeOffsetMilliseconds > 0)
            {
                ++result.m_delayedSends;
            }
            result.m_posted.push_back(pair.m_engine);
            inFlight.push_back({pair, ctl::ctTimer::g_unitTestQpcTimeMs + pair.m_engine.m_timeOffsetMilliseconds});
        }

        if (inFlight.empty())
        {
            Assert::AreEqual(ctsIoStatus::CompletedIo, status, Label(name, L"no IO in flight only at the end").c_str());
            return result;
        }

        auto next = std::find_if(inFlight.begin(), inFlight.end(), [](const InFlight& entry) {
            return entry.m_pair.m_engine.m_timeOffsetMilliseconds == 0;
        });
        if (next == inFlight.end())
        {
            next = inFlight.begin();
            ctl::ctTimer::g_unitTestQpcTimeMs = std::max(ctl::ctTimer::g_unitTestQpcTimeMs, next->m_dueMs);
        }
        const auto pair = next->m_pair;
        inFlight.erase(next);
        status = lockstep.Complete(pair, NO_ERROR, CompletionBytes(pair.m_engine, false), name);
    }

    Assert::Fail(Label(name, L"the transfer did not finish").c_str());
    return result;
}

template <typename Lockstep>
void AssertPacedTransferComplete(Lockstep& lockstep, const PacedRunResult& result, const wchar_t* name)
{
    lockstep.AssertLastError(c_success, name);
    lockstep.AssertEngineCompleted(true, name);
    lockstep.AssertPrintedStatistics(name);
    const auto& stats = lockstep.Composed().Statistics();
    Assert::AreEqual(
        lockstep.Composed().Protocol().GetMaxTransfer(),
        static_cast<uint64_t>(stats.m_bytesSent.GetValue() + stats.m_bytesRecv.GetValue()),
        Label(name, L"payload bytes == transfer").c_str());
    Assert::IsTrue(result.m_delayedSends > 0, Label(name, L"fixture: the configuration produced no delayed Send").c_str());
}

// the full-transfer configuration: Pull = server sends; Push = client sends; PushPull 300/200 segments
static void ConfigureTransfer(bool listening, ctsConfig::IoPatternType ioPattern)
{
    const uint64_t transfer = ctsConfig::IoPatternType::Duplex == ioPattern ? 1001 : 1000;
    Configure(listening, ioPattern, transfer, 100);
    ctsConfig::g_configSettings->PrePostRecvs = 2;
    ctsConfig::g_configSettings->PushBytes = 300;
    ctsConfig::g_configSettings->PullBytes = 200;
}

template <typename Role, typename PatternTag, typename Verification, typename Receive, typename Registration = Heap>
void RunTransferCase(ctsConfig::IoPatternType ioPattern, bool partialRecvs, const wchar_t* name)
{
    ResetTestState();
    ConfigureTransfer(std::is_same_v<Role, Server>, ioPattern);
    if constexpr (Verification::c_verifiesData)
    {
        // ctsConfig rejects -PrePostRecvs > 1 with TCP buffer verification (receives must complete in pattern order)
        ctsConfig::g_configSettings->PrePostRecvs = 1;
    }
    EngineLockstep<Role, PatternTag, Verification, Receive, DontThrottle, Registration> lockstep;
    TransferOracle oracle(std::is_same_v<Role, Server>, ioPattern, Verification::c_verifiesData, Registration::c_rio);
    RunToCompletion(lockstep, partialRecvs, name, oracle);
    oracle.AssertFinished(name);
    lockstep.AssertLastError(c_success, name);
    lockstep.AssertEngineCompleted(true, name);
    lockstep.AssertPrintedStatistics(name);
    const auto& stats = lockstep.Composed().Statistics();
    Assert::AreEqual(
        lockstep.Composed().Protocol().GetMaxTransfer(),
        static_cast<uint64_t>(stats.m_bytesSent.GetValue() + stats.m_bytesRecv.GetValue()),
        Label(name, L"payload bytes == transfer").c_str());
}

// {VerifyNone, VerifyData} with private receives, and VerifyNone with the shared receive buffer; full and partial receives
template <typename Role, typename PatternTag>
void RunTransferMatrix(ctsConfig::IoPatternType ioPattern)
{
    for (const bool partial : {false, true})
    {
        RunTransferCase<Role, PatternTag, VerifyNone, Private>(ioPattern, partial, partial ? L"VerifyNone private, partial receives" : L"VerifyNone private");
        RunTransferCase<Role, PatternTag, VerifyData, Private>(ioPattern, partial, partial ? L"VerifyData private, partial receives" : L"VerifyData private");
        RunTransferCase<Role, PatternTag, VerifyNone, Shared>(ioPattern, partial, partial ? L"VerifyNone shared, partial receives" : L"VerifyNone shared");
    }
}

///
/// Protocol scenarios
///

// completes the connection ID exchange (server Send / client Recv); both sides move to MoreIo
template <typename Lockstep>
void CompleteConnectionId(Lockstep& lockstep)
{
    const auto task = lockstep.Post(g_isListening ? ctsTaskAction::Send : ctsTaskAction::Recv, L"connection ID");
    Assert::AreEqual(ctsTask::BufferType::TcpConnectionId, task.m_engine.m_bufferType, L"connection ID buffer");
    Assert::AreEqual(ctsStatistics::ConnectionIdLength, task.m_engine.m_bufferLength, L"connection ID length");
    lockstep.Complete(task, NO_ERROR, ctsStatistics::ConnectionIdLength, L"connection ID");
    lockstep.AssertLastError(c_lastErrorRunning, L"after the connection ID");
}

// Push server with a 100-byte transfer: returns the posted completion message Send
template <typename Lockstep>
typename Lockstep::Pair ServerToSendCompletion(Lockstep& lockstep)
{
    CompleteConnectionId(lockstep);
    const auto payload = lockstep.Post(ctsTaskAction::Recv, L"payload");
    lockstep.Complete(payload, NO_ERROR, 100, L"payload");
    const auto message = lockstep.Post(ctsTaskAction::Send, L"completion message");
    Assert::AreEqual(ctsTask::BufferType::CompletionMessage, message.m_engine.m_bufferType, L"completion message buffer");
    return message;
}

// Push server with a 100-byte transfer: returns the posted FIN Recv
template <typename Lockstep>
typename Lockstep::Pair ServerToRequestFin(Lockstep& lockstep)
{
    const auto message = ServerToSendCompletion(lockstep);
    lockstep.Complete(message, NO_ERROR, c_completionMessageSize, L"completion message");
    lockstep.AssertLastError(c_lastErrorRunning, L"before the FIN Recv");
    const auto fin = lockstep.Post(ctsTaskAction::Recv, L"FIN Recv");
    Assert::AreEqual(ctsTask::BufferType::Static, fin.m_engine.m_bufferType, L"FIN buffer");
    return fin;
}

// graceful client with a 100-byte transfer: returns the posted completion message Recv
template <typename Lockstep>
typename Lockstep::Pair ClientToRecvCompletion(Lockstep& lockstep, ctsTaskAction payloadAction)
{
    CompleteConnectionId(lockstep);
    const auto payload = lockstep.Post(payloadAction, L"payload");
    lockstep.Complete(payload, NO_ERROR, 100, L"payload");
    return lockstep.Post(ctsTaskAction::Recv, L"completion message");
}

// graceful client with a 100-byte transfer: returns the posted FIN Recv
template <typename Lockstep>
typename Lockstep::Pair ClientToRequestFin(Lockstep& lockstep, ctsTaskAction payloadAction)
{
    const auto message = ClientToRecvCompletion(lockstep, payloadAction);
    lockstep.Complete(message, NO_ERROR, c_completionMessageSize, L"completion message");
    const auto ack = lockstep.Post(ctsTaskAction::Send, L"completion ACK");
    lockstep.Complete(ack, NO_ERROR, c_completionMessageSize, L"completion ACK");
    const auto shutdown = lockstep.Post(ctsTaskAction::GracefulShutdown, L"graceful shutdown");
    lockstep.Complete(shutdown, NO_ERROR, 0, L"graceful shutdown");
    const auto confirmation = lockstep.Post(ctsTaskAction::Recv, L"ACK confirmation");
    lockstep.SetMessage(confirmation, "ACK!");
    lockstep.Complete(confirmation, NO_ERROR, c_completionMessageSize, L"ACK confirmation");
    lockstep.AssertLastError(c_lastErrorRunning, L"before the FIN Recv");
    return lockstep.Post(ctsTaskAction::Recv, L"FIN Recv");
}

// D3 scenario: Pull client, 200 bytes in two 100-byte Recvs; the second completes with 0 bytes
template <typename Lockstep>
void RunClientPayloadTooFew(Lockstep& lockstep)
{
    CompleteConnectionId(lockstep);
    auto task = lockstep.Post(ctsTaskAction::Recv, L"first payload");
    lockstep.Complete(task, NO_ERROR, 100, L"first payload");
    lockstep.AssertLastError(c_lastErrorRunning, L"after the first payload Recv");
    task = lockstep.Post(ctsTaskAction::Recv, L"second payload");
    lockstep.Complete(task, NO_ERROR, 0, L"0-byte second payload");
}

// D4 scenario: Pull client, full exchange, then the FIN Recv completes with 1 byte
template <typename Lockstep>
void RunClientFinTooMany(Lockstep& lockstep)
{
    const auto fin = ClientToRequestFin(lockstep, ctsTaskAction::Recv);
    lockstep.Complete(fin, NO_ERROR, 1, L"1 byte on the FIN");
}

// D5 scenario: Push server verifying buffers, the only payload Recv completes in full but corrupted
template <typename Lockstep>
void RunServerPayloadCorrupted(Lockstep& lockstep)
{
    CompleteConnectionId(lockstep);
    const auto task = lockstep.Post(ctsTaskAction::Recv, L"payload");
    lockstep.Complete(task, NO_ERROR, 100, false, L"corrupted payload");
}

// T3/T4: the client's completion message Recv completes with `bytes` bytes holding `message`
static void AssertClientCompletionMessageFails(const char* message, uint32_t bytes)
{
    ResetTestState();
    Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
    EngineLockstep<Client, Pull> lockstep;
    const auto task = ClientToRecvCompletion(lockstep, ctsTaskAction::Recv);
    lockstep.SetMessage(task, message);
    Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(task, NO_ERROR, bytes, L"bad completion message"));
    lockstep.AssertLastError(c_lastErrorTooFew, L"after the bad completion message");
    lockstep.AssertEngineCompleted(true, L"completed after the bad message");
    lockstep.Post(ctsTaskAction::None, L"no IO after the bad message");
}

// T5: a tolerated status on the server's FIN Recv completes the transfer with last error 0
static void AssertServerResetOnTheFinRecvCompletes(DWORD status)
{
    ResetTestState();
    Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
    EngineLockstep<Server, Push> lockstep;
    const auto fin = ServerToRequestFin(lockstep);
    Assert::AreEqual(ctsIoStatus::CompletedIo, lockstep.Complete(fin, status, 0, L"reset FIN Recv"));
    lockstep.AssertLastError(c_success, L"after the reset FIN Recv");
    lockstep.AssertEngineCompleted(true, L"completed after the reset FIN Recv");
    lockstep.Post(ctsTaskAction::None, L"no IO after the reset FIN Recv");
}

// T12: a full-length completion message Send moves the server to RequestFin
static void AssertServerCompletionMessageSendAdvances(uint32_t bytes)
{
    ResetTestState();
    Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
    EngineLockstep<Server, Push> lockstep;
    const auto message = ServerToSendCompletion(lockstep);
    lockstep.Complete(message, NO_ERROR, bytes, L"completion message Send");
    lockstep.AssertLastError(c_lastErrorRunning, L"after the completion message Send");
    const auto fin = lockstep.Post(ctsTaskAction::Recv, L"FIN Recv");
    lockstep.Complete(fin, NO_ERROR, 0, L"FIN");
    lockstep.AssertLastError(c_success, L"after the FIN");
}

// T10: a canceled payload IO fails the transfer with ERROR_OPERATION_ABORTED
template <typename PatternTag>
void AssertCanceledPayloadFails(ctsConfig::IoPatternType ioPattern, ctsTaskAction payloadAction)
{
    ResetTestState();
    Configure(false, ioPattern, 200, 100);
    EngineLockstep<Client, PatternTag> lockstep;
    CompleteConnectionId(lockstep);
    const auto payload = lockstep.Post(payloadAction, L"payload");
    Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(payload, ERROR_OPERATION_ABORTED, 0, L"canceled payload"));
    lockstep.AssertLastError(ERROR_OPERATION_ABORTED, L"after the cancel");
    lockstep.AssertEngineCompleted(true, L"completed after the cancel");
    lockstep.Post(ctsTaskAction::None, L"no IO after the cancel");
}

// Push client: completes the connection ID exchange of an engine driven by the real protocol
template <typename EngineType>
void EngineCompleteConnectionId(EngineType& engine)
{
    const ctsTask id = engine.InitiateIo();
    Assert::AreEqual(ctsTask::BufferType::TcpConnectionId, id.m_bufferType, L"connection ID buffer");
    Assert::AreEqual(id.m_ioAction == ctsTaskAction::Recv, id.m_waitAll, L"only a GUID receive requests wait-all");
    Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(id, ctsStatistics::ConnectionIdLength, NO_ERROR), L"connection ID");
}

template <typename EngineType>
ctsTask PostAckControl(EngineType& engine, ctsTaskAction action, ctsTask::BufferType bufferType)
{
    const auto task = engine.InitiateIo();
    Assert::AreEqual(action, task.m_ioAction);
    Assert::AreEqual(bufferType, task.m_bufferType);
    Assert::IsFalse(task.m_trackIo);
    const bool fixedSizeReceive = action == ctsTaskAction::Recv &&
        (bufferType == ctsTask::BufferType::CompletionMessage || bufferType == ctsTask::BufferType::TcpConnectionId);
    Assert::AreEqual(fixedSizeReceive, task.m_waitAll, L"only fixed-size message receives request wait-all");
    Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"no second control task while one is pending");
    Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError(), L"a pending control task is not a terminal result");
    return task;
}

template <typename EngineType>
ctsTask PostAckReceive(EngineType& engine, uint32_t offset = 0)
{
    const auto task = PostAckControl(engine, ctsTaskAction::Recv, ctsTask::BufferType::CompletionMessage);
    Assert::AreEqual(offset, task.m_bufferOffset);
    Assert::AreEqual(c_completionMessageSize - offset, task.m_bufferLength);
    return task;
}

template <typename EngineType>
ctsTask PostAckSend(EngineType& engine, const char* message)
{
    const auto task = PostAckControl(engine, ctsTaskAction::Send, ctsTask::BufferType::CompletionMessage);
    Assert::AreEqual(c_completionMessageSize, task.m_bufferLength);
    Assert::IsTrue(memcmp(task.m_buffer, message, c_completionMessageSize) == 0, L"unexpected control bytes");
    return task;
}

template <typename EngineType>
void CompleteAckFragment(EngineType& engine, const char* frame, uint32_t offset, uint32_t length)
{
    const auto task = PostAckReceive(engine, offset);
    Assert::IsTrue(length <= task.m_bufferLength);
    memcpy_s(task.m_buffer + task.m_bufferOffset, task.m_bufferLength, frame + offset, length);
    Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(task, length, NO_ERROR));
    Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());
}

template <typename EngineType>
void AssertAckIoFails(EngineType& engine, const ctsTask& task, uint32_t bytes, uint32_t status, uint32_t expectedError)
{
    Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(task, bytes, status));
    Assert::AreEqual(expectedError, engine.GetLastPatternError());
    Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"no successor task after failure");
}

template <typename EngineType>
void CompleteAckTestPayload(EngineType& engine, ctsTaskAction action)
{
    EngineCompleteConnectionId(engine);
    const auto payload = engine.InitiateIo();
    Assert::AreEqual(action, payload.m_ioAction);
    Assert::IsTrue(payload.m_trackIo);
    Assert::IsFalse(payload.m_waitAll, L"the executor applies the global setting to payload receives");
    Assert::AreEqual(100u, payload.m_bufferLength);
    Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(payload, 100, NO_ERROR));
}

static void ConfigureAckClient(bool graceful)
{
    Configure(false, ctsConfig::IoPatternType::Push, 100, 100);
    ctsConfig::g_configSettings->TcpShutdown = graceful ?
        ctsConfig::TcpShutdownType::GracefulShutdown : ctsConfig::TcpShutdownType::HardShutdown;
}

static void AckClientThroughAckSend(Engine<Client, Push>& engine)
{
    CompleteAckTestPayload(engine, ctsTaskAction::Send);
    CompleteAckFragment(engine, "DONE", 0, c_completionMessageSize);
    Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(PostAckSend(engine, "ACK!"), c_completionMessageSize, NO_ERROR));
}

static void AckClientThroughGracefulShutdown(Engine<Client, Push>& engine)
{
    const auto shutdown = PostAckControl(engine, ctsTaskAction::GracefulShutdown, ctsTask::BufferType::Null);
    Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(shutdown, 0, NO_ERROR));
}

static void AckServerThroughConfirmationSend(Engine<Server, Push>& engine)
{
    CompleteAckTestPayload(engine, ctsTaskAction::Recv);
    Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(PostAckSend(engine, "DONE"), c_completionMessageSize, NO_ERROR));
    CompleteAckFragment(engine, "ACK!", 0, c_completionMessageSize);
    Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(PostAckSend(engine, "ACK!"), c_completionMessageSize, NO_ERROR));
}

// PP11: a Pull client with several pended receives that verifies data (buffers of 100 bytes, 1000 byte transfer)
using VerifyEngine = Engine<Client, Pull, VerifyData, Private, DontThrottle, Heap, ExposedProtocol<Client>>;
constexpr uint32_t c_pp11Recvs = 3;
constexpr uint32_t c_pp11BufferSize = 100;

// the peer's bytes for a receive: the send pattern starting at the receive's actual stream offset
static void FillStream(const ctsTask& task, uint32_t streamOffset, uint32_t bytes, bool matches = true)
{
    const char* const pattern = ctsIoPatternAccessSharedBuffers().m_sendBuffer + streamOffset;
    memcpy_s(task.m_buffer + task.m_bufferOffset, task.m_bufferLength, pattern, bytes);
    if (!matches)
    {
        task.m_buffer[task.m_bufferOffset] = static_cast<char>(~pattern[0]);
    }
}

// the connection ID exchange, then c_pp11Recvs payload receives posted at once
static std::vector<ctsTask> PostPp11Receives(VerifyEngine& engine)
{
    EngineCompleteConnectionId(engine);
    std::vector<ctsTask> receives;
    for (uint32_t i = 0; i < c_pp11Recvs; ++i)
    {
        receives.push_back(engine.InitiateIo());
        Assert::AreEqual(ctsTaskAction::Recv, receives.back().m_ioAction, L"posted payload Recv");
        Assert::AreEqual(i * c_pp11BufferSize, receives.back().m_expectedPatternOffset, L"the offset predicted at posting");
        Assert::IsTrue(receives.back().m_trackIo);
    }
    Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"no more than PrePostRecvs receives");
    return receives;
}

static void ConfigurePp11()
{
    Configure(false, ctsConfig::IoPatternType::Pull, 1000, c_pp11BufferSize);
    ctsConfig::g_configSettings->PrePostRecvs = c_pp11Recvs;
    ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
}

// Drives c_pp11Recvs pended receives that complete out of posting order, the engine reposting after every completion.
// Receive i's peer bytes are the pattern at the sum of the actual byte counts of receives 0..i-1 (partial: short counts).
// reverse: complete C,B,A (reposting each time), then every reposted receive in order.
// !reverse: A stays unresolved while the newest receive completes and is reposted `rounds` times; then B, A, and the rest.
// corruptIndex >= 0: that receive's bytes are wrong; the failure must surface when A completes, not before.
class Pp11OutOfOrderRun
{
public:
    Pp11OutOfOrderRun(bool partial, int corruptIndex) :
        m_partial(partial), m_corruptIndex(corruptIndex)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 5000, c_pp11BufferSize);
        ctsConfig::g_configSettings->PrePostRecvs = c_pp11Recvs;
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
        m_engine = std::make_unique<VerifyEngine>(ctsIoPatternAccessSharedBuffers());
        m_posted = PostPp11Receives(*m_engine);
    }

    void Reverse()
    {
        for (const uint32_t index : {2u, 1u, 0u})
        {
            Complete(index, ctsIoStatus::ContinueIo);
            Repost();
            Assert::AreEqual(size_t{3} + (2 - index) + 1, m_posted.size());
        }
        for (uint32_t index = 3; index < m_posted.size(); ++index)
        {
            Complete(index, ctsIoStatus::ContinueIo);
        }
        AssertAllResolved();
    }

    void WorstCase(uint32_t rounds)
    {
        // The newest outstanding receive completes (and is held behind A) and the engine reposts when it can.
        // A design that keeps a held receive's slot leased may run out of slots and post fewer receives for a while,
        // so a missing repost is accepted here; the unresolved count and the final drain must hold either way.
        std::deque<uint32_t> outstanding{1, 2};
        for (uint32_t round = 0; round < rounds && !outstanding.empty(); ++round)
        {
            const uint32_t newest = outstanding.back();
            outstanding.pop_back();
            Complete(newest, ctsIoStatus::ContinueIo);
            if (TryRepost())
            {
                outstanding.push_back(static_cast<uint32_t>(m_posted.size() - 1));
            }
        }
        // nothing is resolved: A is pending, so every other completion is held
        Assert::IsTrue(m_posted.size() > c_pp11Recvs + 1, L"receives were reposted behind the unresolved first receive");
        Assert::AreEqual(c_lastErrorRunning, m_engine->GetLastPatternError());

        if (!outstanding.empty())
        {
            const uint32_t second = outstanding.front();
            outstanding.pop_front();
            Complete(second, ctsIoStatus::ContinueIo);
        }
        const bool corrupt = m_corruptIndex >= 0;
        Complete(0, corrupt ? ctsIoStatus::FailedIo : ctsIoStatus::ContinueIo);
        if (corrupt)
        {
            Assert::AreEqual(c_lastErrorCorrupted, m_engine->GetLastPatternError());
            return;
        }
        // A drained everything up to the receive still pended
        Assert::AreEqual(c_lastErrorRunning, m_engine->GetLastPatternError());
        for (const uint32_t index : outstanding)
        {
            Complete(index, ctsIoStatus::ContinueIo);
        }
        AssertAllResolved();
    }

private:
    [[nodiscard]] uint32_t Length(uint32_t index) const
    {
        return m_partial ? 40 + (index * 7) % 50 : c_pp11BufferSize;
    }

    [[nodiscard]] uint32_t StreamOffset(uint32_t index) const
    {
        uint32_t offset = 0;
        for (uint32_t i = 0; i < index; ++i)
        {
            offset += Length(i);
        }
        return offset;
    }

    void Complete(uint32_t index, ctsIoStatus expected)
    {
        const uint32_t length = Length(index);
        FillStream(m_posted[index], StreamOffset(index), length, static_cast<int>(index) != m_corruptIndex);
        Assert::AreEqual(expected, m_engine->CompleteIo(m_posted[index], length, NO_ERROR), std::to_wstring(index).c_str());
        m_completedBytes += length;
    }

    void Repost()
    {
        const ctsTask next = m_engine->InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, next.m_ioAction, L"reposting is not blocked by unresolved receives");
        Assert::IsTrue(next.m_trackIo);
        m_posted.push_back(next);
    }

    bool TryRepost()
    {
        const ctsTask next = m_engine->InitiateIo();
        if (ctsTaskAction::None == next.m_ioAction)
        {
            return false;
        }
        Assert::AreEqual(ctsTaskAction::Recv, next.m_ioAction);
        Assert::IsTrue(next.m_trackIo);
        m_posted.push_back(next);
        return true;
    }

    void AssertAllResolved() const
    {
        Assert::AreEqual(c_lastErrorRunning, m_engine->GetLastPatternError());
        Assert::AreEqual(m_completedBytes, m_engine->Statistics().m_bytesRecv.GetValue());
        // every posted receive was completed
        int64_t expected = 0;
        for (uint32_t i = 0; i < m_posted.size(); ++i)
        {
            expected += Length(i);
        }
        Assert::AreEqual(expected, m_completedBytes, L"every posted receive completed");
    }

    bool m_partial;
    int m_corruptIndex;
    std::unique_ptr<VerifyEngine> m_engine;
    std::vector<ctsTask> m_posted;
    int64_t m_completedBytes = 0;
};

// PP10: the statistics the engine owned when it was destroyed. The engine's destructor runs before its members
// are destroyed, so this records what the destructor left behind.
struct DestroyedStats
{
    uint32_t m_count = 0;
    int64_t m_startTime = -1;
    int64_t m_endTime = -1;
};
DestroyedStats g_destroyedStats;

struct ObservedStats : ctsTcpStatistics
{
    ObservedStats() = default;

    ~ObservedStats() noexcept
    {
        ++g_destroyedStats.m_count;
        g_destroyedStats.m_startTime = m_startTime.GetValue();
        g_destroyedStats.m_endTime = m_endTime.GetValue();
    }

    ObservedStats(const ObservedStats&) = delete;
    ObservedStats& operator=(const ObservedStats&) = delete;
};

using ObservedEngine = ctsIoPatternTcp<
    ObservedStats, Client, Pull, ctsIoPatternBufferPolicy<Private, Heap>, VerifyNone, DontThrottle, ctsIoPatternProtocolPolicy<Client>>;
using ScriptedEngine = Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol>;

TEST_CLASS(ctsIOPatternTcpUnitTest)
{
public:
    TEST_METHOD_INITIALIZE(MethodInitialize)
    {
        ResetTestState();
    }

    //
    // Row S: the shared-buffer descriptor
    //
    TEST_METHOD(RowS_SharedBufferSizeIsThePatternWindowPlusTheMaxBuffer)
    {
        static_assert(ctsIoPatternSharedBufferSize(65536) == 0x10000 + 65536);
        Assert::AreEqual(131072u, ctsIoPatternSharedBufferSize(65536));
        Assert::AreEqual(0x10000u + 1u, ctsIoPatternSharedBufferSize(1));
        Assert::AreEqual(0x10000u + 0x100000u, ctsIoPatternSharedBufferSize(0x100000));
    }

    TEST_METHOD(RowS_AccessorIsInitializedOnceAndSharesBuffers)
    {
        const ctsIoPatternSharedBuffers first = ctsIoPatternAccessSharedBuffers();
        const ctsIoPatternSharedBuffers second = ctsIoPatternAccessSharedBuffers();
        Assert::IsTrue(first.m_sendBuffer == second.m_sendBuffer, L"same send buffer");
        Assert::IsTrue(first.m_receiveBuffer == second.m_receiveBuffer, L"same receive buffer");
        Assert::AreEqual(first.m_sharedBufferSize, second.m_sharedBufferSize);
        Assert::AreEqual(first.m_maxBufferSize, second.m_maxBufferSize);

        Assert::IsNotNull(first.m_receiveBuffer);
        Assert::IsTrue(first.m_receiveBuffer != first.m_sendBuffer, L"distinct receive buffer");
        Assert::AreEqual(c_maxTestBufferSize, first.m_maxBufferSize);
        Assert::AreEqual(ctsIoPatternSharedBufferSize(c_maxTestBufferSize), first.m_sharedBufferSize);
    }

    //
    // Full transfers: every pattern, both roles,
    // {VerifyNone, VerifyData} with private receives and VerifyNone with the shared receive buffer
    //
    TEST_METHOD(Transfer_PushClient)
    {
        RunTransferMatrix<Client, Push>(ctsConfig::IoPatternType::Push);
    }

    TEST_METHOD(Transfer_PushServer)
    {
        RunTransferMatrix<Server, Push>(ctsConfig::IoPatternType::Push);
    }

    TEST_METHOD(Transfer_PullClient)
    {
        RunTransferMatrix<Client, Pull>(ctsConfig::IoPatternType::Pull);
    }

    TEST_METHOD(Transfer_PullServer)
    {
        RunTransferMatrix<Server, Pull>(ctsConfig::IoPatternType::Pull);
    }

    TEST_METHOD(Transfer_PushPullClient)
    {
        RunTransferMatrix<Client, PushPull>(ctsConfig::IoPatternType::PushPull);
    }

    TEST_METHOD(Transfer_PushPullServer)
    {
        RunTransferMatrix<Server, PushPull>(ctsConfig::IoPatternType::PushPull);
    }

    TEST_METHOD(Transfer_DuplexClient)
    {
        RunTransferMatrix<Client, Duplex>(ctsConfig::IoPatternType::Duplex);
    }

    TEST_METHOD(Transfer_DuplexServer)
    {
        RunTransferMatrix<Server, Duplex>(ctsConfig::IoPatternType::Duplex);
    }

    TEST_METHOD(Transfer_RioBuffers)
    {
        RunTransferCase<Client, Push, VerifyNone, Private, Rio>(ctsConfig::IoPatternType::Push, false, L"RIO Push client");
        RunTransferCase<Server, Push, VerifyNone, Private, Rio>(ctsConfig::IoPatternType::Push, false, L"RIO Push server");
        RunTransferCase<Client, PushPull, VerifyData, Private, Rio>(ctsConfig::IoPatternType::PushPull, true, L"RIO PushPull client");
        RunTransferCase<Server, Duplex, VerifyData, Private, Rio>(ctsConfig::IoPatternType::Duplex, false, L"RIO Duplex server");
        RunTransferCase<Client, Duplex, VerifyNone, Shared, Rio>(ctsConfig::IoPatternType::Duplex, true, L"RIO Duplex client shared");
    }

    TEST_METHOD(Transfer_HardShutdownClient)
    {
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        ConfigureTransfer(false, ctsConfig::IoPatternType::Pull);
        EngineLockstep<Client, Pull> lockstep;
        const auto posted = RunToCompletion(lockstep, false, L"hard shutdown");
        lockstep.AssertLastError(c_success, L"hard shutdown");
        lockstep.AssertPrintedStatistics(L"hard shutdown");
        Assert::AreEqual(ctsTaskAction::HardShutdown, posted.back().m_ioAction, L"the last IO is the hard shutdown");
    }

    //
    // Protocol scenarios
    //
    TEST_METHOD(D2_ClientHappyPathIsRunningUntilTheTailThenZero)
    {
        // buffer verification on: positive control for the D5/D10 corruption checks
        Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
        EngineLockstep<Client, Pull, VerifyData> lockstep;
        CompleteConnectionId(lockstep);

        auto task = lockstep.Post(ctsTaskAction::Recv, L"payload");
        lockstep.Complete(task, NO_ERROR, 100, L"payload");
        lockstep.AssertLastError(c_lastErrorRunning, L"after the payload Recv");
        task = lockstep.Post(ctsTaskAction::Recv, L"completion message");
        Assert::AreEqual(ctsTask::BufferType::CompletionMessage, task.m_engine.m_bufferType);
        lockstep.Complete(task, NO_ERROR, c_completionMessageSize, L"completion message");
        lockstep.AssertLastError(c_lastErrorRunning, L"after the completion message");
        task = lockstep.Post(ctsTaskAction::Send, L"completion ACK");
        Assert::AreEqual(ctsTask::BufferType::CompletionMessage, task.m_engine.m_bufferType);
        lockstep.Complete(task, NO_ERROR, c_completionMessageSize, L"completion ACK");
        lockstep.AssertLastError(c_lastErrorRunning, L"after the completion ACK");
        task = lockstep.Post(ctsTaskAction::GracefulShutdown, L"graceful shutdown");
        lockstep.Complete(task, NO_ERROR, 0, L"graceful shutdown");
        lockstep.AssertLastError(c_lastErrorRunning, L"after the graceful shutdown");
        task = lockstep.Post(ctsTaskAction::Recv, L"ACK confirmation");
        Assert::AreEqual(ctsTask::BufferType::CompletionMessage, task.m_engine.m_bufferType);
        lockstep.SetMessage(task, "ACK!");
        lockstep.Complete(task, NO_ERROR, c_completionMessageSize, L"ACK confirmation");
        lockstep.AssertLastError(c_lastErrorRunning, L"after the ACK confirmation");
        task = lockstep.Post(ctsTaskAction::Recv, L"FIN");
        Assert::AreEqual(ctsIoStatus::CompletedIo, lockstep.Complete(task, NO_ERROR, 0, L"FIN"));
        lockstep.AssertLastError(c_success, L"after the FIN");
        lockstep.AssertEngineCompleted(true, L"completed");
        lockstep.Post(ctsTaskAction::None, L"no IO after completion");
    }

    TEST_METHOD(D2_ServerHappyPathIsRunningUntilTheTailThenZero)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
        EngineLockstep<Server, Push> lockstep;
        const auto fin = ServerToRequestFin(lockstep);
        Assert::AreEqual(ctsIoStatus::CompletedIo, lockstep.Complete(fin, NO_ERROR, 0, L"FIN"));
        lockstep.AssertLastError(c_success, L"after the FIN");
        lockstep.AssertEngineCompleted(true, L"completed");
        lockstep.Post(ctsTaskAction::None, L"no IO after completion");
    }

    TEST_METHOD(D3_ShortPayloadReportsNotAllDataTransferred)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        EngineLockstep<Client, Pull> lockstep;
        RunClientPayloadTooFew(lockstep);
        lockstep.AssertLastError(c_lastErrorTooFew, L"after the 0-byte payload Recv");
        lockstep.AssertEngineCompleted(true, L"completed");
        Assert::AreEqual(std::wstring(L"Protocol Error: Not All Data Transferred"), std::wstring(ctsIoPatternInterface::BuildProtocolErrorString(lockstep.Composed().GetLastPatternError())));
        lockstep.Post(ctsTaskAction::None, L"no IO after the failure");
    }

    TEST_METHOD(D4_BytesOnTheFinRecvReportTooMuchDataTransferred)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
        EngineLockstep<Client, Pull> lockstep;
        RunClientFinTooMany(lockstep);
        lockstep.AssertLastError(c_lastErrorTooMany, L"after the FIN Recv");
        lockstep.AssertEngineCompleted(true, L"completed");
        Assert::AreEqual(std::wstring(L"Protocol Error: Too Much Data Transferred"), std::wstring(ctsIoPatternInterface::BuildProtocolErrorString(lockstep.Composed().GetLastPatternError())));
    }

    TEST_METHOD(D5_CorruptedFinalPayloadReportsDataDidNotMatch)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
        EngineLockstep<Server, Push, VerifyData> lockstep;
        RunServerPayloadCorrupted(lockstep);
        lockstep.AssertLastError(c_lastErrorCorrupted, L"after the corrupted payload Recv");
        lockstep.AssertEngineCompleted(true, L"completed");
        Assert::AreEqual(std::wstring(L"Protocol Error: Data Did Not Match Bit Pattern"), std::wstring(ctsIoPatternInterface::BuildProtocolErrorString(lockstep.Composed().GetLastPatternError())));
        lockstep.Post(ctsTaskAction::None, L"no completion message after corruption");
    }

    TEST_METHOD(D6_FirstIoErrorIsKeptWhenALaterRecvIsShort)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        ctsConfig::g_configSettings->PrePostRecvs = 2;
        EngineLockstep<Client, Pull> lockstep;
        CompleteConnectionId(lockstep);

        const auto firstRecv = lockstep.Post(ctsTaskAction::Recv, L"first Recv");
        const auto secondRecv = lockstep.Post(ctsTaskAction::Recv, L"second Recv");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(firstRecv, WSAECONNRESET, 0, L"reset Recv"));
        lockstep.AssertLastError(WSAECONNRESET, L"after the reset Recv");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(secondRecv, NO_ERROR, 0, L"short Recv"));
        lockstep.AssertLastError(WSAECONNRESET, L"after the short Recv");
    }

    TEST_METHOD(D8_ProtocolErrorsAreRecognizedByIsProtocolError)
    {
        {
            Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
            EngineLockstep<Client, Pull> lockstep;
            RunClientPayloadTooFew(lockstep);
            Assert::IsTrue(ctsIoPatternInterface::IsProtocolError(lockstep.Composed().GetLastPatternError()), L"too few");
        }
        {
            ResetTestState();
            Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
            EngineLockstep<Client, Pull> lockstep;
            RunClientFinTooMany(lockstep);
            Assert::IsTrue(ctsIoPatternInterface::IsProtocolError(lockstep.Composed().GetLastPatternError()), L"too many");
        }
        {
            ResetTestState();
            Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
            EngineLockstep<Server, Push, VerifyData> lockstep;
            RunServerPayloadCorrupted(lockstep);
            Assert::IsTrue(ctsIoPatternInterface::IsProtocolError(lockstep.Composed().GetLastPatternError()), L"corrupted");
        }
    }

    TEST_METHOD(D9_ZeroByteMismatchedRecvReportsTooFewBytes)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        EngineLockstep<Client, Pull, VerifyData> lockstep;
        CompleteConnectionId(lockstep);
        const auto task = lockstep.Post(ctsTaskAction::Recv, L"payload");
        lockstep.Complete(task, NO_ERROR, 0, false, L"0-byte mismatched Recv");
        lockstep.AssertLastError(c_lastErrorNoData, L"after the 0-byte mismatched Recv");
    }

    TEST_METHOD(D9_FailedCompletedTaskSkipsBufferVerification)
    {
        // routing only: the scripted protocol does not latch the pattern error, so a corruption report is visible
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        g_script.m_nextType = PType::MoreIo;
        g_script.m_moreIo = true;
        {
            Engine<Client, Pull, VerifyData, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
            const ctsTask task = engine.InitiateIo();
            Assert::AreEqual(ctsTaskAction::Recv, task.m_ioAction);
            g_script.m_completedTaskResult = ctsIoPatternError::TooFewBytes;
            FillPeerData(task, 100, false);
            engine.CompleteIo(task, 100, NO_ERROR);
            Assert::AreEqual(1u, g_script.m_completedTaskCalls);
            Assert::IsFalse(g_script.ReceivedPatternError(ctsIoPatternError::CorruptedBytes), L"TooFewBytes must skip buffer verification");
        }

        g_script = {};
        g_script.m_nextType = PType::MoreIo;
        g_script.m_moreIo = true;
        Engine<Client, Pull, VerifyData, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask task = engine.InitiateIo();
        FillPeerData(task, 100, false);
        engine.CompleteIo(task, 100, NO_ERROR);
        Assert::AreEqual(1u, g_script.m_completedTaskCalls);
        Assert::IsTrue(g_script.ReceivedPatternError(ctsIoPatternError::CorruptedBytes), L"NoError must verify the buffer");
    }

    TEST_METHOD(D10_CorruptedPayloadBeforeTheEndReportsDataDidNotMatch)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        EngineLockstep<Client, Pull, VerifyData> lockstep;
        CompleteConnectionId(lockstep);
        const auto task = lockstep.Post(ctsTaskAction::Recv, L"payload");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(task, NO_ERROR, 100, false, L"corrupted Recv"));
        lockstep.AssertLastError(c_lastErrorCorrupted, L"after the corrupted Recv");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(D11_FailedRecvAfterCompletionIsRoutedToCompletedTask)
    {
        // routing only (U3)
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        g_script.m_nextType = PType::MoreIo;
        g_script.m_moreIo = true;
        Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask task = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, task.m_ioAction);
        g_script.m_isCompleted = true;

        engine.CompleteIo(task, 0, WSAECONNRESET);
        Assert::AreEqual(1u, g_script.m_completedTaskCalls);
        // no payload bytes were transferred, so the completion tail records NoDataTransferred instead of success (Q24)
        Assert::IsTrue(g_script.m_updateLastErrorArgs.empty(), L"a zero-byte completion never records success");
        Assert::IsTrue(g_script.ReceivedPatternError(ctsIoPatternError::TooFewBytesNoData));
    }

    // Q24: a completed connection that transferred zero bytes is a failure, never a success
    TEST_METHOD(Q24_ZeroByteCompletionRecordsNoDataTransferredNotSuccess)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        g_script.m_isCompleted = true;
        engine.CompleteIo(ctsTask{}, 0, NO_ERROR);
        Assert::IsTrue(g_script.m_updateLastErrorArgs.empty(), L"UpdateLastError(NO_ERROR) is never called");
        Assert::IsTrue(g_script.ReceivedPatternError(ctsIoPatternError::TooFewBytesNoData));
    }

    TEST_METHOD(Q24_CompletionAfterPayloadBytesStillRecordsSuccess)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        g_script.m_nextType = PType::MoreIo;
        g_script.m_moreIo = true;
        Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask task = engine.InitiateIo();
        g_script.m_isCompleted = true;
        engine.CompleteIo(task, 100, NO_ERROR);
        Assert::AreEqual(size_t{1}, g_script.m_updateLastErrorArgs.size());
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), g_script.m_updateLastErrorArgs[0]);
        Assert::IsFalse(g_script.ReceivedPatternError(ctsIoPatternError::TooFewBytesNoData));
    }

    // Q24 with the real protocol: an earlier error is kept (first error wins) and a zero-byte stream reports the protocol's own error
    TEST_METHOD(Q24_RealProtocolKeepsTheFirstErrorOnAZeroByteConnection)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        EngineLockstep<Client, Pull> lockstep;
        CompleteConnectionId(lockstep);
        const auto payload = lockstep.Post(ctsTaskAction::Recv, L"payload");
        lockstep.Complete(payload, WSAECONNRESET, 0, L"reset payload");
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), lockstep.Composed().GetLastPatternError());
    }

    TEST_METHOD(D12_FailedConnectionIdIsRecordedAsTheIoError)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
        {
            g_script.m_nextType = PType::RecvConnectionGuid;
            Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
            const ctsTask task = engine.InitiateIo();
            Assert::AreEqual(ctsTask::BufferType::TcpConnectionId, task.m_bufferType);
            Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(task, 0, WSAECONNRESET));
            Assert::AreEqual(0u, g_script.m_completedTaskCalls, L"no CompletedTask after the protocol stopped running");
            Assert::IsFalse(g_script.m_updateLastErrorArgs.empty());
            Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), g_script.m_updateLastErrorArgs[0]);
        }

        EngineLockstep<Client, Pull> lockstep;
        const auto connectionId = lockstep.Post(ctsTaskAction::Recv, L"connection ID");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(connectionId, WSAECONNRESET, 0, L"failed connection ID"));
        lockstep.AssertLastError(WSAECONNRESET, L"after the failed connection ID");
        lockstep.AssertEngineCompleted(true, L"completed");
        lockstep.Post(ctsTaskAction::None, L"no IO after the failure");
    }

    TEST_METHOD(D13_FailedPayloadSendIsRecordedAsTheIoError)
    {
        Configure(false, ctsConfig::IoPatternType::Push, 200, 100);
        {
            g_script.m_nextType = PType::MoreIo;
            g_script.m_moreIo = true;
            Engine<Client, Push, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
            const ctsTask task = engine.InitiateIo();
            Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
            Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(task, 0, WSAECONNABORTED));
            Assert::AreEqual(0u, g_script.m_completedTaskCalls, L"no CompletedTask after the protocol stopped running");
            Assert::IsFalse(g_script.m_updateLastErrorArgs.empty());
            Assert::AreEqual(static_cast<uint32_t>(WSAECONNABORTED), g_script.m_updateLastErrorArgs[0]);
        }

        EngineLockstep<Client, Push> lockstep;
        CompleteConnectionId(lockstep);
        const auto send = lockstep.Post(ctsTaskAction::Send, L"payload");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(send, WSAECONNABORTED, 0, L"failed Send"));
        lockstep.AssertLastError(WSAECONNABORTED, L"after the failed Send");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(T3_ClientCompletionMessageWithWrongContentFails)
    {
        AssertClientCompletionMessageFails("DONX", c_completionMessageSize);
    }

    TEST_METHOD(T4_ClientCompletionMessageWithWrongLengthFails)
    {
        AssertClientCompletionMessageFails("DONE", 5);

        // 3 of the 4 bytes is only a partial receive; the peer's FIN before the last byte fails
        ResetTestState();
        Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
        EngineLockstep<Client, Pull> lockstep;
        auto task = ClientToRecvCompletion(lockstep, ctsTaskAction::Recv);
        lockstep.SetMessage(task, "DONE");
        Assert::AreEqual(ctsIoStatus::ContinueIo, lockstep.Complete(task, NO_ERROR, 3, L"partial completion message"));
        lockstep.AssertLastError(c_lastErrorRunning, L"after the partial completion message");
        task = lockstep.Post(ctsTaskAction::Recv, L"rest of the completion message");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(task, NO_ERROR, 0, L"FIN before the last byte"));
        lockstep.AssertLastError(c_lastErrorTooFew, L"after the early FIN");
        lockstep.AssertEngineCompleted(true, L"completed after the early FIN");
        lockstep.Post(ctsTaskAction::None, L"no IO after the early FIN");
    }

    TEST_METHOD(T5_ServerConnResetOnTheFinRecvCompletesWithSuccess)
    {
        AssertServerResetOnTheFinRecvCompletes(WSAECONNRESET);
    }

    TEST_METHOD(T5_ServerConnAbortedOnTheFinRecvCompletesWithSuccess)
    {
        AssertServerResetOnTheFinRecvCompletes(WSAECONNABORTED);
    }

    TEST_METHOD(T5_ServerTimedOutOnTheFinRecvCompletesWithSuccess)
    {
        AssertServerResetOnTheFinRecvCompletes(WSAETIMEDOUT);
    }

    TEST_METHOD(T5c_ServerNetResetOnTheFinRecvFails)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
        EngineLockstep<Server, Push> lockstep;
        const auto fin = ServerToRequestFin(lockstep);
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(fin, WSAENETRESET, 0, L"WSAENETRESET on the FIN Recv"));
        lockstep.AssertLastError(WSAENETRESET, L"after WSAENETRESET on the FIN Recv");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(T5c_ClientConnResetOnTheFinRecvFails)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
        EngineLockstep<Client, Pull> lockstep;
        const auto fin = ClientToRequestFin(lockstep, ctsTaskAction::Recv);
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(fin, WSAECONNRESET, 0, L"WSAECONNRESET on the client's FIN Recv"));
        lockstep.AssertLastError(WSAECONNRESET, L"after WSAECONNRESET on the client's FIN Recv");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(T6_ServerConnResetOnAPayloadRecvFails)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 200, 100);
        EngineLockstep<Server, Push> lockstep;
        CompleteConnectionId(lockstep);
        const auto payload = lockstep.Post(ctsTaskAction::Recv, L"payload");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(payload, WSAECONNRESET, 0, L"reset payload Recv"));
        lockstep.AssertLastError(WSAECONNRESET, L"after the reset payload Recv");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(T6_ServerConnResetOnTheCompletionMessageSendCompletesWithSuccess)
    {
        Configure(true, ctsConfig::IoPatternType::Duplex, 200, 100);
        Engine<Server, Duplex, VerifyData> engine(ctsIoPatternAccessSharedBuffers(), false);
        EngineCompleteConnectionId(engine);

        auto task = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, task.m_ioAction);
        FillStream(task, 0, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(task, 100, NO_ERROR));

        task = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
        Assert::IsTrue(task.m_trackIo);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(task, 100, NO_ERROR));

        task = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
        Assert::AreEqual(ctsTask::BufferType::CompletionMessage, task.m_bufferType);
        Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(task, 0, WSAECONNRESET));
        Assert::AreEqual(c_success, engine.GetLastPatternError());
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"no FIN receive after the reset");
    }

    TEST_METHOD(T6_ServerConnAbortedOnTheCompletionMessageSendFails)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
        EngineLockstep<Server, Push> lockstep;
        const auto message = ServerToSendCompletion(lockstep);
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(message, WSAECONNABORTED, 0, L"abort completion message Send"));
        lockstep.AssertLastError(WSAECONNABORTED, L"after the aborted completion message Send");
        lockstep.AssertEngineCompleted(true, L"completed");
        lockstep.Post(ctsTaskAction::None, L"no FIN Recv after the failure");
    }

    TEST_METHOD(Ack_ServerRequiresValidAckEvenWhenDoneSendReportsReset)
    {
        for (const auto* ack : {"ACK!", "BAD!"})
        {
            Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
            Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers());
            EngineCompleteConnectionId(engine);
            const auto payload = engine.InitiateIo();
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(payload, 100, NO_ERROR));
            const auto done = engine.InitiateIo();
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(done, 0, WSAECONNRESET));
            Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());

            auto receive = engine.InitiateIo();
            Assert::AreEqual(ctsTaskAction::Recv, receive.m_ioAction);
            memcpy_s(receive.m_buffer, receive.m_bufferLength, ack, 2);
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(receive, 2, NO_ERROR));
            receive = engine.InitiateIo();
            Assert::AreEqual(2u, receive.m_bufferOffset);
            Assert::AreEqual(2u, receive.m_bufferLength);
            memcpy_s(receive.m_buffer + receive.m_bufferOffset, receive.m_bufferLength, ack + 2, 2);

            if (ack[0] == 'B')
            {
                Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(receive, 2, NO_ERROR));
                Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);
                continue;
            }
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(receive, 2, NO_ERROR));
            const auto confirmation = engine.InitiateIo();
            Assert::AreEqual(ctsTaskAction::Send, confirmation.m_ioAction);
            Assert::IsTrue(memcmp(confirmation.m_buffer, "ACK!", 4) == 0);
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(confirmation, 4, NO_ERROR));
            const auto fin = engine.InitiateIo();
            Assert::AreEqual(ctsTaskAction::Recv, fin.m_ioAction);
            Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);
            Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(fin, 0, NO_ERROR));
            Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"the server closes only after the client FIN");
        }
    }

    TEST_METHOD(Ack_ServerToleratesRudeResetDuringConfirmationOrFinalReceive)
    {
        for (const bool confirmationSent : {false, true})
        {
            Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
            Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers());
            EngineCompleteConnectionId(engine);
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(engine.InitiateIo(), 100, NO_ERROR));
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(engine.InitiateIo(), 4, NO_ERROR));
            const auto ack = engine.InitiateIo();
            memcpy_s(ack.m_buffer, ack.m_bufferLength, "ACK!", 4);
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(ack, 4, NO_ERROR));
            auto task = engine.InitiateIo();
            Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
            if (confirmationSent)
            {
                Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(task, 4, NO_ERROR));
                task = engine.InitiateIo();
                Assert::AreEqual(ctsTaskAction::Recv, task.m_ioAction);
            }
            Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(task, 0, WSAECONNRESET));
            Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);
        }
    }

    TEST_METHOD(Ack_ServerRejectsFinInsteadOfAck)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
        Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers());
        EngineCompleteConnectionId(engine);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(engine.InitiateIo(), 100, NO_ERROR));
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(engine.InitiateIo(), 4, NO_ERROR));
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(engine.InitiateIo(), 0, NO_ERROR));
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);
    }

    TEST_METHOD(Ack_ClientInitiatesGracefulFinOrRudeReset)
    {
        for (const bool graceful : {true, false})
        {
            ConfigureAckClient(graceful);
            Engine<Client, Push> engine(ctsIoPatternAccessSharedBuffers());
            CompleteAckTestPayload(engine, ctsTaskAction::Send);
            CompleteAckFragment(engine, "DONE", 0, 1);
            CompleteAckFragment(engine, "DONE", 1, 2);
            CompleteAckFragment(engine, "DONE", 3, 1);
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(PostAckSend(engine, "ACK!"), c_completionMessageSize, NO_ERROR));
            if (graceful)
            {
                AckClientThroughGracefulShutdown(engine);
            }
            CompleteAckFragment(engine, "ACK!", 0, 2);
            CompleteAckFragment(engine, "ACK!", 2, 2);
            const auto close = PostAckControl(engine, graceful ? ctsTaskAction::Recv : ctsTaskAction::HardShutdown,
                graceful ? ctsTask::BufferType::Static : ctsTask::BufferType::Null);
            Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(close, 0, NO_ERROR));
            Assert::AreEqual(c_success, engine.GetLastPatternError());
            Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"rude never posts a FIN receive");
        }
    }

    TEST_METHOD(Ack_ClientRejectsShortOrZeroConnectionGuid)
    {
        for (const auto bytes : {0u, ctsStatistics::ConnectionIdLength - 1})
        {
            ConfigureAckClient(true);
            Engine<Client, Push> engine(ctsIoPatternAccessSharedBuffers());
            const auto id = PostAckControl(engine, ctsTaskAction::Recv, ctsTask::BufferType::TcpConnectionId);
            AssertAckIoFails(engine, id, bytes, NO_ERROR, c_lastErrorNoGuid);
        }
    }

    TEST_METHOD(ServerPreservesGuidSendErrorInBothModes)
    {
        for (const auto requireAck : {false, true})
        {
            for (const uint32_t status : {WSAECONNRESET, ERROR_OPERATION_ABORTED})
            {
                Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
                Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers(), requireAck);
                const auto id = PostAckControl(engine, ctsTaskAction::Send, ctsTask::BufferType::TcpConnectionId);
                AssertAckIoFails(engine, id, 0, status, status);
            }
        }
    }

    TEST_METHOD(Ack_ServerWaitsForAllOutstandingPayloadBeforeDone)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 200, 100);
        ctsConfig::g_configSettings->PrePostRecvs = 2;
        Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers());
        EngineCompleteConnectionId(engine);
        const auto first = engine.InitiateIo();
        const auto second = engine.InitiateIo();
        for (const auto& task : {first, second})
        {
            Assert::AreEqual(ctsTaskAction::Recv, task.m_ioAction);
            Assert::IsTrue(task.m_trackIo);
        }
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(second, 100, NO_ERROR));
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"DONE waits for the last payload completion");
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(first, 100, NO_ERROR));
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(PostAckSend(engine, "DONE"), c_completionMessageSize, NO_ERROR));
        CompleteAckFragment(engine, "ACK!", 0, c_completionMessageSize);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(PostAckSend(engine, "ACK!"), c_completionMessageSize, NO_ERROR));
        const auto fin = PostAckControl(engine, ctsTaskAction::Recv, ctsTask::BufferType::Static);
        Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(fin, 0, NO_ERROR));
    }

    TEST_METHOD(ServerShortDoneAndSendErrorsFailInBothModes)
    {
        for (const auto requireAck : {false, true})
        {
            for (const uint32_t status : {0u, static_cast<uint32_t>(WSAECONNABORTED), static_cast<uint32_t>(ERROR_OPERATION_ABORTED)})
            {
                Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
                Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers(), requireAck);
                CompleteAckTestPayload(engine, ctsTaskAction::Recv);
                const auto done = PostAckSend(engine, "DONE");
                if (status != NO_ERROR)
                {
                    AssertAckIoFails(engine, done, 0, status, status);
                }
                else
                {
                    // a short final-status send fails like the other control sends instead of advancing
                    AssertAckIoFails(engine, done, 2, NO_ERROR, c_lastErrorTooFew);
                }
            }
        }
    }

    TEST_METHOD(Ack_ClientRejectsMalformedTruncatedOrFailedControlReceives)
    {
        constexpr struct
        {
            uint32_t prefix;
            uint32_t status;
            const char* invalidFrame;
        } cases[] = {
            {.prefix = 0, .status = NO_ERROR, .invalidFrame = nullptr},
            {.prefix = 2, .status = NO_ERROR, .invalidFrame = nullptr},
            {.prefix = 0, .status = WSAECONNRESET, .invalidFrame = nullptr},
            {.prefix = 2, .status = WSAECONNRESET, .invalidFrame = nullptr},
            {.prefix = 0, .status = ERROR_OPERATION_ABORTED, .invalidFrame = nullptr},
            {.prefix = 2, .status = ERROR_OPERATION_ABORTED, .invalidFrame = nullptr},
            {.prefix = 0, .status = NO_ERROR, .invalidFrame = "OKAY"},
        };
        for (const bool graceful : {false, true})
        {
            for (const bool waitingForReturnedAck : {false, true})
            {
                for (const auto& test : cases)
                {
                    ConfigureAckClient(graceful);
                    Engine<Client, Push> engine(ctsIoPatternAccessSharedBuffers());
                    if (waitingForReturnedAck)
                    {
                        AckClientThroughAckSend(engine);
                        if (graceful)
                        {
                            AckClientThroughGracefulShutdown(engine);
                        }
                    }
                    else
                    {
                        CompleteAckTestPayload(engine, ctsTaskAction::Send);
                    }
                    if (test.prefix != 0)
                    {
                        CompleteAckFragment(engine, waitingForReturnedAck ? "ACK!" : "DONE", 0, test.prefix);
                    }
                    const auto task = PostAckReceive(engine, test.prefix);
                    if (test.invalidFrame)
                    {
                        memcpy_s(task.m_buffer, task.m_bufferLength, test.invalidFrame, c_completionMessageSize);
                    }
                    AssertAckIoFails(engine, task, test.invalidFrame ? c_completionMessageSize : 0, test.status,
                        test.status == NO_ERROR ? c_lastErrorTooFew : test.status);
                }
            }
        }
    }

    TEST_METHOD(Ack_SurplusByteAfterDoneCorruptsTheNextClientFrame)
    {
        constexpr char wireBytes[] = "DONE!ACK!";
        for (const bool graceful : {false, true})
        {
            ConfigureAckClient(graceful);
            Engine<Client, Push> engine(ctsIoPatternAccessSharedBuffers());
            CompleteAckTestPayload(engine, ctsTaskAction::Send);
            CompleteAckFragment(engine, wireBytes, 0, c_completionMessageSize);
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(PostAckSend(engine, "ACK!"), c_completionMessageSize, NO_ERROR));
            if (graceful)
            {
                AckClientThroughGracefulShutdown(engine);
            }
            const auto frame = PostAckReceive(engine);
            memcpy_s(frame.m_buffer, frame.m_bufferLength, wireBytes + c_completionMessageSize, c_completionMessageSize);
            AssertAckIoFails(engine, frame, c_completionMessageSize, NO_ERROR, c_lastErrorTooFew);
        }
    }

    TEST_METHOD(Ack_ServerRejectsTruncationOrErrorDuringAckReceive)
    {
        for (const uint32_t doneStatus : {0u, static_cast<uint32_t>(WSAECONNRESET)})
        {
            for (const uint32_t status : {0u, static_cast<uint32_t>(WSAECONNRESET), static_cast<uint32_t>(ERROR_OPERATION_ABORTED)})
            {
                for (const uint32_t prefix : {0u, 2u})
                {
                    Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
                    Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers());
                    CompleteAckTestPayload(engine, ctsTaskAction::Recv);
                    const auto done = PostAckSend(engine, "DONE");
                    Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(done, doneStatus == NO_ERROR ? c_completionMessageSize : 0, doneStatus));
                    if (prefix != 0)
                    {
                        CompleteAckFragment(engine, "ACK!", 0, prefix);
                    }
                    AssertAckIoFails(engine, PostAckReceive(engine, prefix), 0, status, status == NO_ERROR ? c_lastErrorTooFew : status);
                }
            }
        }
    }

    TEST_METHOD(Ack_ShortOrFailedAckSendsDoNotAdvance)
    {
        for (const uint32_t status : {0u, static_cast<uint32_t>(WSAECONNABORTED), static_cast<uint32_t>(ERROR_OPERATION_ABORTED)})
        {
            const uint32_t completedBytes = status == NO_ERROR ? 2 : 0;
            const uint32_t expected = status == NO_ERROR ? c_lastErrorTooFew : status;
            for (const bool graceful : {false, true})
            {
                ConfigureAckClient(graceful);
                Engine<Client, Push> engine(ctsIoPatternAccessSharedBuffers());
                CompleteAckTestPayload(engine, ctsTaskAction::Send);
                CompleteAckFragment(engine, "DONE", 0, c_completionMessageSize);
                AssertAckIoFails(engine, PostAckSend(engine, "ACK!"), completedBytes, status, expected);
            }

            Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
            Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers());
            CompleteAckTestPayload(engine, ctsTaskAction::Recv);
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(PostAckSend(engine, "DONE"), c_completionMessageSize, NO_ERROR));
            CompleteAckFragment(engine, "ACK!", 0, c_completionMessageSize);
            AssertAckIoFails(engine, PostAckSend(engine, "ACK!"), completedBytes, status, expected);
        }
    }

    TEST_METHOD(Ack_ClientShutdownFailuresDoNotAdvance)
    {
        for (const bool graceful : {false, true})
        {
            ConfigureAckClient(graceful);
            Engine<Client, Push> engine(ctsIoPatternAccessSharedBuffers());
            AckClientThroughAckSend(engine);
            if (!graceful)
            {
                CompleteAckFragment(engine, "ACK!", 0, c_completionMessageSize);
            }
            const auto shutdown = PostAckControl(engine, graceful ? ctsTaskAction::GracefulShutdown : ctsTaskAction::HardShutdown,
                ctsTask::BufferType::Null);
            const uint32_t status = graceful ? WSAENOTCONN : WSAEINVAL;
            AssertAckIoFails(engine, shutdown, 0, status, status);
        }
    }

    TEST_METHOD(Ack_ExtraBytesOrUnexpectedErrorsOnFinalReceiveFail)
    {
        for (const uint32_t status : {0u, static_cast<uint32_t>(WSAECONNRESET), static_cast<uint32_t>(ERROR_OPERATION_ABORTED)})
        {
            ConfigureAckClient(true);
            Engine<Client, Push> engine(ctsIoPatternAccessSharedBuffers());
            AckClientThroughAckSend(engine);
            AckClientThroughGracefulShutdown(engine);
            CompleteAckFragment(engine, "ACK!", 0, c_completionMessageSize);
            const auto fin = PostAckControl(engine, ctsTaskAction::Recv, ctsTask::BufferType::Static);
            if (status == NO_ERROR)
            {
                fin.m_buffer[fin.m_bufferOffset] = '!';
            }
            AssertAckIoFails(engine, fin, status == NO_ERROR ? 1 : 0, status, status == NO_ERROR ? c_lastErrorTooMany : status);
        }

        for (const uint32_t status : {0u, static_cast<uint32_t>(WSAECONNABORTED), static_cast<uint32_t>(WSAETIMEDOUT),
                 static_cast<uint32_t>(WSAENETRESET), static_cast<uint32_t>(ERROR_OPERATION_ABORTED)})
        {
            Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
            Engine<Server, Push> engine(ctsIoPatternAccessSharedBuffers());
            AckServerThroughConfirmationSend(engine);
            const auto fin = PostAckControl(engine, ctsTaskAction::Recv, ctsTask::BufferType::Static);
            if (status == NO_ERROR)
            {
                fin.m_buffer[fin.m_bufferOffset] = '!';
            }
            AssertAckIoFails(engine, fin, status == NO_ERROR ? 1 : 0, status, status == NO_ERROR ? c_lastErrorTooMany : status);
        }
    }

    TEST_METHOD(T7_PushClientGracefulCompletion)
    {
        Configure(false, ctsConfig::IoPatternType::Push, 100, 100);
        EngineLockstep<Client, Push> lockstep;
        const auto fin = ClientToRequestFin(lockstep, ctsTaskAction::Send);
        Assert::AreEqual(ctsIoStatus::CompletedIo, lockstep.Complete(fin, NO_ERROR, 0, L"FIN"));
        lockstep.AssertLastError(c_success, L"after the FIN");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(T9_FirstIoErrorIsKeptAcrossTwoFailedSends)
    {
        Configure(false, ctsConfig::IoPatternType::Push, 200, 100);
        ctsConfig::g_configSettings->PrePostSends = 2;
        EngineLockstep<Client, Push> lockstep;
        CompleteConnectionId(lockstep);
        const auto first = lockstep.Post(ctsTaskAction::Send, L"first Send");
        const auto second = lockstep.Post(ctsTaskAction::Send, L"second Send");
        lockstep.Complete(first, WSAECONNRESET, 0, L"first failed Send");
        lockstep.AssertLastError(WSAECONNRESET, L"after the first failed Send");
        lockstep.Complete(second, WSAECONNABORTED, 0, L"second failed Send");
        lockstep.AssertLastError(WSAECONNRESET, L"after the second failed Send");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(T10_CanceledPayloadRecvFails)
    {
        AssertCanceledPayloadFails<Pull>(ctsConfig::IoPatternType::Pull, ctsTaskAction::Recv);
    }

    TEST_METHOD(T10_CanceledPayloadSendFails)
    {
        AssertCanceledPayloadFails<Push>(ctsConfig::IoPatternType::Push, ctsTaskAction::Send);
    }

    TEST_METHOD(T11_ServerShortConnectionIdFails)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
        EngineLockstep<Server, Push> lockstep;
        const auto id = lockstep.Post(ctsTaskAction::Send, L"connection ID");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(id, NO_ERROR, 5, L"short connection ID"));
        lockstep.AssertLastError(c_lastErrorNoGuid, L"after the short connection ID");
        lockstep.AssertEngineCompleted(true, L"completed");
        lockstep.Post(ctsTaskAction::None, L"no IO after the failure");
    }

    TEST_METHOD(T11_ServerZeroBytePayloadFails)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 200, 100);
        EngineLockstep<Server, Push> lockstep;
        CompleteConnectionId(lockstep);
        const auto payload = lockstep.Post(ctsTaskAction::Recv, L"payload");
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(payload, NO_ERROR, 0, L"0-byte payload"));
        lockstep.AssertLastError(c_lastErrorNoData, L"after the 0-byte payload");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(T11_ServerBytesOnTheFinRecvFail)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
        EngineLockstep<Server, Push> lockstep;
        const auto fin = ServerToRequestFin(lockstep);
        Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Complete(fin, NO_ERROR, 1, L"1 byte on the FIN Recv"));
        lockstep.AssertLastError(c_lastErrorTooMany, L"after bytes on the FIN Recv");
        lockstep.AssertEngineCompleted(true, L"completed");
    }

    TEST_METHOD(T12_ServerCompletionMessageSendOfFullLengthAdvances)
    {
        AssertServerCompletionMessageSendAdvances(c_completionMessageSize);
    }

    //
    // Completion message and verification edge cases
    //

    // U9: a short completion message Send fails the server with TooFewBytes, like its other control sends
    TEST_METHOD(U9_ServerShortCompletionMessageSendFails)
    {
        for (const uint32_t bytes : {0u, 1u, c_completionMessageSize - 1})
        {
            ResetTestState();
            Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
            EngineLockstep<Server, Push> lockstep;
            const auto message = ServerToSendCompletion(lockstep);


            Assert::AreEqual(ctsIoStatus::FailedIo, lockstep.Composed().CompleteIo(message.m_engine, bytes, NO_ERROR));
            Assert::AreEqual(c_lastErrorTooFew, lockstep.Composed().GetLastPatternError());
            lockstep.AssertEngineCompleted(true, L"completed after the short completion message Send");
            Assert::AreEqual(ctsTaskAction::None, lockstep.Composed().InitiateIo().m_ioAction, L"no FIN Recv after the failure");
        }
    }

    // U8: corruption reported after a success was recorded still fails the connection
    TEST_METHOD(U8_CorruptionAfterARecordedSuccessReportsDataDidNotMatch)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull, VerifyData, Private, DontThrottle, Heap, ExposedProtocol<Client>> engine(ctsIoPatternAccessSharedBuffers());
        EngineCompleteConnectionId(engine);
        const ctsTask payload = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, payload.m_ioAction);

        // a success is recorded while the payload Recv is in flight
        Assert::IsNotNull(ExposedProtocol<Client>::s_last);
        Assert::AreEqual(c_success, ExposedProtocol<Client>::s_last->UpdateLastError(NO_ERROR));

        FillPeerData(payload, 100, false);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(payload, 100, NO_ERROR));
        Assert::AreEqual(c_lastErrorCorrupted, engine.GetLastPatternError());
        Assert::IsTrue(engine.Protocol().IsCompleted());
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"no IO after corruption");
    }

    // U8 positive control: an intact payload after a recorded success keeps the success
    TEST_METHOD(U8_IntactPayloadAfterARecordedSuccessKeepsTheSuccess)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull, VerifyData, Private, DontThrottle, Heap, ExposedProtocol<Client>> engine(ctsIoPatternAccessSharedBuffers());
        EngineCompleteConnectionId(engine);
        const ctsTask payload = engine.InitiateIo();
        Assert::AreEqual(c_success, ExposedProtocol<Client>::s_last->UpdateLastError(NO_ERROR));

        FillPeerData(payload, 100, true);
        Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(payload, 100, NO_ERROR));
        Assert::AreEqual(c_success, engine.GetLastPatternError());
    }

    // V2E-6: PrintStatistics on a zero-byte success reports success and leaves the protocol untouched
    TEST_METHOD(V2E6_PrintStatisticsOnAZeroByteSuccessDoesNotTouchTheProtocol)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ExposedProtocol<Client>> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask id = engine.InitiateIo();
        Assert::AreEqual(c_success, ExposedProtocol<Client>::s_last->UpdateLastError(NO_ERROR));

        const auto& protocol = engine.Protocol();
        const bool completedBefore = protocol.IsCompleted();
        const bool moreIoBefore = protocol.IsCurrentStateMoreIo();
        const uint64_t remainingBefore = protocol.GetRemainingTransfer();
        engine.PrintStatistics(c_address, c_address);
        Assert::AreEqual(1u, g_connectionResults.m_count);
        Assert::AreEqual(c_success, g_connectionResults.m_lastError, L"a zero-byte success is printed as success");
        Assert::AreEqual(int64_t{0}, g_connectionResults.m_bytesSent + g_connectionResults.m_bytesRecv, L"zero bytes");

        Assert::AreEqual(completedBefore, protocol.IsCompleted(), L"IsCompleted unchanged");
        Assert::AreEqual(moreIoBefore, protocol.IsCurrentStateMoreIo(), L"state unchanged");
        Assert::AreEqual(remainingBefore, protocol.GetRemainingTransfer(), L"remaining unchanged");
        Assert::AreEqual(c_success, engine.GetLastPatternError(), L"last error unchanged");

        // routing is unchanged: the connection ID still completes, and the payload follows
        Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(id, ctsStatistics::ConnectionIdLength, NO_ERROR));
        // the protocol moves to MoreIo on the next GetNextPatternType, not on the completion
        Assert::IsFalse(engine.Protocol().IsCurrentStateMoreIo(), L"still in the connection ID state");
        const ctsTask payload = engine.InitiateIo();
        Assert::IsTrue(engine.Protocol().IsCurrentStateMoreIo(), L"the protocol moved on to the payload");
        Assert::AreEqual(ctsTaskAction::Recv, payload.m_ioAction, L"the payload Recv is still issued");
        Assert::IsTrue(payload.m_trackIo);
        Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(payload, 100, NO_ERROR));
    }

    TEST_METHOD(V2E6_PrintStatisticsMakesNoProtocolUpdates)
    {
        g_script.m_lastError = c_success;
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        engine.PrintStatistics(c_address, c_address);
        Assert::AreEqual(c_success, g_connectionResults.m_lastError);
        Assert::IsTrue(g_script.m_updateLastErrorArgs.empty(), L"no UpdateLastError");
        Assert::IsTrue(g_script.m_patternErrors.empty(), L"no UpdateLastPatternError");
        Assert::AreEqual(0u, g_script.m_completedTaskCalls);
        Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(ctsTask{}, 0, NO_ERROR), L"routing unchanged");
    }

    // P4/Q4c: a completed send reduces the backlog by its issued length: partial sends never stall the engine
    TEST_METHOD(P4_PartialSendsDoNotStallTheEngine)
    {
        Configure(false, ctsConfig::IoPatternType::Push, 1'000'000, 1024);
        EngineLockstep<Client, Push> lockstep;
        lockstep.Composed().SetIdealSendBacklog(1024);
        CompleteConnectionId(lockstep);

        const auto first = lockstep.Post(ctsTaskAction::Send, L"first Send");
        Assert::AreEqual(1024u, first.m_engine.m_bufferLength);
        lockstep.Post(ctsTaskAction::None, L"backlog at the ISB");
        lockstep.Complete(first, NO_ERROR, 1, L"first Send completes 1 byte");

        const auto second = lockstep.Post(ctsTaskAction::Send, L"second Send");
        lockstep.Post(ctsTaskAction::None, L"backlog above the ISB");
        lockstep.Complete(second, NO_ERROR, 1, L"second Send completes 1 byte");

        // nothing is outstanding now
        const ctsTask third = lockstep.Composed().InitiateIo();
        Assert::AreEqual(ctsTaskAction::Send, third.m_ioAction, L"the engine keeps issuing");
        Assert::AreEqual(1024u, third.m_bufferLength);
        Assert::AreEqual(ctsIoStatus::ContinueIo, lockstep.Composed().CompleteIo(third, 1024, NO_ERROR));
    }

    //
    // Lifecycle, statistics, pacing
    //
    TEST_METHOD(Stats_StartAtTheFirstInitiateIoAndEndAtTheCompletionStage)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100, 100);
        EngineLockstep<Server, Push> lockstep;
        Assert::AreEqual(int64_t{0}, lockstep.Composed().Statistics().m_startTime.GetValue(), L"not started at construction");

        ctl::ctTimer::g_unitTestQpcTimeMs = 2000;
        const auto id = lockstep.Post(ctsTaskAction::Send, L"connection ID");
        Assert::AreEqual(int64_t{2000}, lockstep.Composed().Statistics().m_startTime.GetValue(), L"started at the first InitiateIo");
        ctl::ctTimer::g_unitTestQpcTimeMs = 3000;
        lockstep.Complete(id, NO_ERROR, ctsStatistics::ConnectionIdLength, L"connection ID");
        const auto payload = lockstep.Post(ctsTaskAction::Recv, L"payload");
        Assert::AreEqual(int64_t{2000}, lockstep.Composed().Statistics().m_startTime.GetValue(), L"started once");
        lockstep.Complete(payload, NO_ERROR, 100, L"payload");
        Assert::AreEqual(int64_t{0}, lockstep.Composed().Statistics().m_endTime.GetValue(), L"not ended while running");
        Assert::AreEqual(int64_t{100}, lockstep.Composed().Statistics().m_bytesRecv.GetValue(), L"payload bytes counted");

        ctl::ctTimer::g_unitTestQpcTimeMs = 4000;
        const auto message = lockstep.Post(ctsTaskAction::Send, L"completion message");
        Assert::AreEqual(int64_t{4000}, lockstep.Composed().Statistics().m_endTime.GetValue(), L"ended at the completion stage");
        ctl::ctTimer::g_unitTestQpcTimeMs = 5000;
        lockstep.Complete(message, NO_ERROR, c_completionMessageSize, L"completion message");
        const auto fin = lockstep.Post(ctsTaskAction::Recv, L"FIN");
        lockstep.Complete(fin, NO_ERROR, 0, L"FIN");
        Assert::AreEqual(int64_t{4000}, lockstep.Composed().Statistics().m_endTime.GetValue(), L"ended once");
        Assert::AreEqual(int64_t{100}, lockstep.Composed().Statistics().m_bytesRecv.GetValue(), L"control bytes are not payload bytes");
        Assert::AreEqual(int64_t{0}, lockstep.Composed().Statistics().m_bytesSent.GetValue());
        lockstep.AssertPrintedStatistics(L"server");
    }

    TEST_METHOD(Stats_FailureEndsTheStatistics)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        EngineLockstep<Client, Pull> lockstep;
        CompleteConnectionId(lockstep);
        const auto payload = lockstep.Post(ctsTaskAction::Recv, L"payload");
        ctl::ctTimer::g_unitTestQpcTimeMs = 6000;
        lockstep.Complete(payload, WSAECONNRESET, 0, L"reset payload");
        Assert::AreEqual(int64_t{6000}, lockstep.Composed().Statistics().m_endTime.GetValue(), L"ended when the protocol completed");
        lockstep.AssertPrintedStatistics(L"failure");
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), g_connectionResults.m_lastError);
    }

    TEST_METHOD(PrintTcpInfo_EndsTheStatisticsThenPrintsTheDetails)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask id = engine.InitiateIo();
        ctl::ctTimer::g_unitTestQpcTimeMs = 7000;
        engine.PrintTcpInfo(c_address, c_address, INVALID_SOCKET);
        Assert::AreEqual(1u, g_tcpDetails.m_count);
        Assert::AreEqual(int64_t{7000}, g_tcpDetails.m_endTime, L"the details see ended statistics");
        Assert::AreEqual(int64_t{7000}, engine.Statistics().m_endTime.GetValue());
        Assert::AreEqual(0u, g_connectionResults.m_count, L"PrintTcpInfo does not print the connection results");
        engine.CompleteIo(id, ctsStatistics::ConnectionIdLength, NO_ERROR);
    }

    TEST_METHOD(SetIdealSendBacklog_IssuesNoIo)
    {
        Configure(false, ctsConfig::IoPatternType::Push, 1000, 100);
        g_script.m_nextType = PType::MoreIo;
        g_script.m_moreIo = true;
        Engine<Client, Push, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        engine.SetIdealSendBacklog(100);
        engine.SetIdealSendBacklog(0x100000);
        Assert::AreEqual(0u, g_script.m_notifyCalls, L"no task was created");
        Assert::AreEqual(0u, g_script.m_completedTaskCalls);
        Assert::IsTrue(g_script.m_updateLastErrorArgs.empty());
    }

    TEST_METHOD(SetIdealSendBacklog_WhenChangedMidTransfer)
    {
        Configure(false, ctsConfig::IoPatternType::Push, 1000, 100);
        EngineLockstep<Client, Push> lockstep;
        lockstep.Composed().SetIdealSendBacklog(200);
        CompleteConnectionId(lockstep);
        const auto first = lockstep.Post(ctsTaskAction::Send, L"first Send");
        const auto second = lockstep.Post(ctsTaskAction::Send, L"second Send");
        lockstep.Post(ctsTaskAction::None, L"backlog at the ISB");

        lockstep.Composed().SetIdealSendBacklog(400);
        lockstep.Post(ctsTaskAction::Send, L"third Send after raising the ISB");
        lockstep.Post(ctsTaskAction::Send, L"fourth Send after raising the ISB");
        lockstep.Post(ctsTaskAction::None, L"backlog at the raised ISB");
        lockstep.Complete(first, NO_ERROR, 100, L"first Send");
        lockstep.Complete(second, NO_ERROR, 100, L"second Send");
        lockstep.Post(ctsTaskAction::Send, L"fifth Send");
    }

    TEST_METHOD(SetParentAndRegisterCallback_DoNotAffectTheTransfer)
    {
        auto throwingLambda = [](const ctsTask&) {};
        auto noexceptLambda = [](const ctsTask&) noexcept {};
        static_assert(!std::is_constructible_v<ctsIoPatternCallback_t, decltype(throwingLambda)>);
        static_assert(std::is_constructible_v<ctsIoPatternCallback_t, decltype(noexceptLambda)>);

        Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
        EngineLockstep<Client, Pull> lockstep;
        bool called = false;
        lockstep.Composed().SetParent(nullptr);
        static_assert(noexcept(lockstep.Composed().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(std::is_same_v<DWORD, decltype(lockstep.Composed().RegisterCallback(std::declval<ctsIoPatternCallback_t>()))>);
        Assert::AreEqual(
            static_cast<DWORD>(ERROR_SUCCESS),
            lockstep.Composed().RegisterCallback([&called](const ctsTask&) noexcept { called = true; }));
        static_assert(noexcept(lockstep.Composed().ClearCallback()));
        lockstep.Composed().ClearCallback();
        const auto fin = ClientToRequestFin(lockstep, ctsTaskAction::Recv);
        lockstep.Complete(fin, NO_ERROR, 0, L"FIN");
        lockstep.AssertLastError(c_success, L"after the FIN");
        Assert::IsFalse(called, L"no TCP pattern uses the callback");
    }

    TEST_METHOD(Pacing_BurstDelaysOnlyPayloadSends)
    {
        ctsConfig::g_configSettings->BurstCount = 2;
        ctsConfig::g_configSettings->BurstDelay = 7;
        ConfigureTransfer(true, ctsConfig::IoPatternType::Pull);
        EngineLockstep<Server, Pull, VerifyNone, Private, Burst> lockstep;
        const auto posted = RunToCompletion(lockstep, false, L"burst");
        lockstep.AssertLastError(c_success, L"burst");

        uint32_t delayed = 0;
        for (const auto& task : posted)
        {
            if (task.m_bufferType == ctsTask::BufferType::TcpConnectionId || task.m_bufferType == ctsTask::BufferType::CompletionMessage)
            {
                Assert::AreEqual(int64_t{0}, task.m_timeOffsetMilliseconds, L"control sends are not paced");
            }
            else if (task.m_timeOffsetMilliseconds != 0)
            {
                Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
                Assert::AreEqual(int64_t{7}, task.m_timeOffsetMilliseconds);
                ++delayed;
            }
        }
        Assert::AreEqual(4u, delayed, L"with count 2 the 3rd, 5th, 7th and 9th of the 10 payload Sends are delayed (U5-fix)");
    }

    // U5-fix, template only: with count N the delayed payload Sends are N+1, 2N+1, ... (contract §11)
    template <uint32_t N>
    static void ExpectBurstDelaysPayloadSendNumbers(const std::vector<uint32_t>& expectedDelayedSendNumbers)
    {
        ctsConfig::g_configSettings->BurstCount = N;
        ctsConfig::g_configSettings->BurstDelay = 7;
        ConfigureTransfer(true, ctsConfig::IoPatternType::Pull);
        EngineLockstep<Server, Pull, VerifyNone, Private, Burst> lockstep;
        const auto posted = RunToCompletion(lockstep, false, L"burst");
        lockstep.AssertLastError(c_success, L"burst");

        std::vector<uint32_t> delayed;
        uint32_t payloadSend = 0;
        for (const auto& task : posted)
        {
            if (task.m_ioAction != ctsTaskAction::Send ||
                task.m_bufferType == ctsTask::BufferType::TcpConnectionId ||
                task.m_bufferType == ctsTask::BufferType::CompletionMessage)
            {
                continue;
            }
            ++payloadSend;
            if (task.m_timeOffsetMilliseconds != 0)
            {
                Assert::AreEqual(int64_t{7}, task.m_timeOffsetMilliseconds);
                delayed.push_back(payloadSend);
            }
        }
        Assert::IsTrue(expectedDelayedSendNumbers == delayed, L"delayed payload Send numbers");
    }

    TEST_METHOD(Pacing_BurstCountOneDelaysEveryPayloadSendButTheFirst)
    {
        ExpectBurstDelaysPayloadSendNumbers<1>({2, 3, 4, 5, 6, 7, 8, 9, 10});
    }

    TEST_METHOD(Pacing_BurstCountTwoDelaysPayloadSendsNPlusOne)
    {
        ExpectBurstDelaysPayloadSendNumbers<2>({3, 5, 7, 9});
    }

    TEST_METHOD(Pacing_BurstCountThreeDelaysPayloadSendsNPlusOne)
    {
        ExpectBurstDelaysPayloadSendNumbers<3>({4, 7, 10});
    }

    TEST_METHOD(Pacing_ThrottleDelaysOnlyPayloadSends)
    {
        g_tcpBytesPerSecond = 1000; // 100 bytes per 100 ms quantum: one 100-byte Send per quantum
        ConfigureTransfer(false, ctsConfig::IoPatternType::Push);
        EngineLockstep<Client, Push, VerifyNone, Private, Throttle> lockstep;
        const auto posted = RunToCompletion(lockstep, false, L"throttle");
        lockstep.AssertLastError(c_success, L"throttle");

        uint32_t delayed = 0;
        for (const auto& task : posted)
        {
            if (task.m_bufferType == ctsTask::BufferType::TcpConnectionId || task.m_bufferType == ctsTask::BufferType::CompletionMessage)
            {
                Assert::AreEqual(int64_t{0}, task.m_timeOffsetMilliseconds, L"control IO is not paced");
            }
            else if (task.m_timeOffsetMilliseconds != 0)
            {
                Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
                ++delayed;
            }
        }
        Assert::AreEqual(9u, delayed, L"all but the first payload Send wait for a later quantum");
    }

    //
    // P1: no Send is returned while a delayed Send is in flight; Recvs continue; the transfer completes unchanged
    //
    TEST_METHOD(P1_ThrottlePushClientPrePostSends2HoldsSendsBehindADelayedSend)
    {
        g_tcpBytesPerSecond = 1000; // 100 bytes per 100 ms quantum
        Configure(false, ctsConfig::IoPatternType::Push, 1000, 100);
        ctsConfig::g_configSettings->PrePostSends = 2;
        EngineLockstep<Client, Push, VerifyNone, Private, Throttle> lockstep;
        const auto result = RunPacedToCompletion(lockstep, L"throttle push client PrePostSends 2");
        AssertPacedTransferComplete(lockstep, result, L"throttle push client PrePostSends 2");
    }

    TEST_METHOD(P1_ThrottlePushClientIsbHoldsSendsBehindADelayedSend)
    {
        g_tcpBytesPerSecond = 1000;
        Configure(false, ctsConfig::IoPatternType::Push, 1000, 100);
        ctsConfig::g_configSettings->PrePostSends = 0; // ISB: GetMaxBufferSize() bytes in flight
        EngineLockstep<Client, Push, VerifyNone, Private, Throttle> lockstep;
        const auto result = RunPacedToCompletion(lockstep, L"throttle push client ISB");
        AssertPacedTransferComplete(lockstep, result, L"throttle push client ISB");
    }

    TEST_METHOD(P1_ThrottlePullServerPrePostSends2HoldsSendsBehindADelayedSend)
    {
        g_tcpBytesPerSecond = 1000;
        Configure(true, ctsConfig::IoPatternType::Pull, 1000, 100);
        ctsConfig::g_configSettings->PrePostSends = 2;
        EngineLockstep<Server, Pull, VerifyNone, Private, Throttle> lockstep;
        const auto result = RunPacedToCompletion(lockstep, L"throttle pull server PrePostSends 2");
        AssertPacedTransferComplete(lockstep, result, L"throttle pull server PrePostSends 2");
    }

    TEST_METHOD(P1_ThrottleDuplexClientKeepsReceivingBehindADelayedSend)
    {
        g_tcpBytesPerSecond = 1000;
        Configure(false, ctsConfig::IoPatternType::Duplex, 1000, 100);
        ctsConfig::g_configSettings->PrePostSends = 2;
        EngineLockstep<Client, Duplex, VerifyNone, Private, Throttle> lockstep;
        const auto result = RunPacedToCompletion(lockstep, L"throttle duplex client");
        AssertPacedTransferComplete(lockstep, result, L"throttle duplex client");
        Assert::IsTrue(result.m_recvsPostedWhileDelayed > 0, L"Recvs must still be returned while a delayed Send is in flight");
    }

    TEST_METHOD(P1_BurstPushClientPrePostSends2HoldsSendsBehindADelayedSend)
    {
        ctsConfig::g_configSettings->BurstCount = 2;
        ctsConfig::g_configSettings->BurstDelay = 7;
        Configure(false, ctsConfig::IoPatternType::Push, 1000, 100);
        ctsConfig::g_configSettings->PrePostSends = 2;
        EngineLockstep<Client, Push, VerifyNone, Private, Burst> lockstep;
        const auto result = RunPacedToCompletion(lockstep, L"burst push client PrePostSends 2");
        AssertPacedTransferComplete(lockstep, result, L"burst push client PrePostSends 2");
        Assert::AreEqual(4u, result.m_delayedSends, L"with count 2 the 3rd, 5th, 7th and 9th of the 10 payload Sends are delayed (U5-fix)");
    }

    //
    // RIO buffers and exactly-once lease return
    //
    TEST_METHOD(Rio_RegistersOnlyTheConfiguredSendDepth)
    {
        ConfigureTransfer(false, ctsConfig::IoPatternType::Duplex);
        ctsConfig::g_configSettings->PrePostRecvs = 3;
        ctsConfig::g_configSettings->SocketFlags = WSA_FLAG_REGISTERED_IO;
        ctsConfig::g_configSettings->PrePostSends = c_testRioSendIdCount;

        constexpr size_t expected = 3 + c_testRioSendIdCount + 2;
        {
            Engine<Client, Duplex, VerifyNone, Private, DontThrottle, Rio> engine(ctsIoPatternAccessSharedBuffers());
            Assert::AreEqual(expected, rio::g_registerCount, L"engine registrations");
            Assert::AreEqual(expected, engine.GetRioBufferIdCount(), L"engine RIO task capacity");
        }
        Assert::AreEqual(expected, rio::g_deregisterCount, L"engine releases every registration");
    }

    TEST_METHOD(Rio_FullTransferReturnsEveryLease)
    {
        ConfigureTransfer(true, ctsConfig::IoPatternType::Duplex);
        {
            EngineLockstep<Server, Duplex, VerifyNone, Private, DontThrottle, Rio> lockstep;
            RunToCompletion(lockstep, false, L"RIO Duplex server");
            lockstep.AssertLastError(c_success, L"RIO Duplex server");
        }
        Assert::AreEqual(rio::g_registerCount, rio::g_deregisterCount, L"engine releases every registration");
    }

    TEST_METHOD(Heap_BufferIdCountIsZero)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 100, 100);
        Engine<Client, Pull> engine(ctsIoPatternAccessSharedBuffers());
        Assert::AreEqual(size_t{0}, engine.GetRioBufferIdCount());
        Assert::AreEqual(size_t{0}, rio::g_registerCount);
    }

    // with every RIO send ID in flight the engine returns None without changing the pattern or the pacing.
    // D1: no Send is returned while a delayed Send is outstanding, so each delayed (4th, 7th, ...) Send is
    // completed at once, which also returns its send ID; only undelayed Sends are left holding IDs.
    TEST_METHOD(Rio_SendIdExhaustionReturnsNoneWithoutPatternOrPacingChange)
    {
        ctsConfig::g_configSettings->BurstCount = 3;
        ctsConfig::g_configSettings->BurstDelay = 7;
        Configure(false, ctsConfig::IoPatternType::Push, 1000, 1);
        ctsConfig::g_configSettings->PrePostSends = c_testRioSendIdCount;
        EngineLockstep<Client, Push, VerifyNone, Private, Burst, Rio> lockstep;
        CompleteConnectionId(lockstep);

        std::vector<EngineLockstep<Client, Push, VerifyNone, Private, Burst, Rio>::Pair> sends;
        uint32_t posted = 0;
        while (sends.size() < c_testRioSendIdCount)
        {
            const auto send = lockstep.Post(ctsTaskAction::Send, L"Send");
            ++posted;
            if (send.m_engine.m_timeOffsetMilliseconds > 0)
            {
                Assert::IsTrue(posted > 1 && posted % 3 == 1, L"only Sends 4, 7, ... are delayed (U5-fix)");
                lockstep.Complete(send, NO_ERROR, 1, L"delayed Send");
            }
            else
            {
                sends.push_back(send);
            }
        }
        const uint64_t remaining = lockstep.Composed().Protocol().GetRemainingTransfer();
        Assert::AreEqual(uint64_t{1000} - posted, remaining);

        const ctsTask engineNone = lockstep.Composed().InitiateIo();
        Assert::AreEqual(ctsTaskAction::None, engineNone.m_ioAction, L"engine: no send ID");
        Assert::IsFalse(engineNone.m_trackIo, L"the engine returns a default task");
        Assert::AreEqual(int64_t{0}, engineNone.m_timeOffsetMilliseconds);
        Assert::AreEqual(remaining, lockstep.Composed().Protocol().GetRemainingTransfer(), L"the protocol is unchanged");

        lockstep.Complete(sends.front(), NO_ERROR, 1, L"first Send");
        const auto next = lockstep.Post(ctsTaskAction::Send, L"Send after a send ID came back");
        Assert::AreEqual(posted, next.m_engine.m_bufferOffset, L"the pattern offset did not move");
        // the next Send is number posted + 1: delayed only if that is 4, 7, ... (a None that moved the counter would shift this)
        const int64_t expectedOffset = (posted + 1) % 3 == 1 ? 7 : 0;
        Assert::AreEqual(expectedOffset, next.m_engine.m_timeOffsetMilliseconds, L"the burst counter did not move");
    }

    TEST_METHOD(Lease_FailedRecvReturnsItsSlot)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 1000, 100);
        ctsConfig::g_configSettings->PrePostRecvs = 2;
        g_script.m_nextType = PType::MoreIo;
        g_script.m_moreIo = true;
        Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask a = engine.InitiateIo();
        const ctsTask b = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, a.m_ioAction);
        Assert::AreEqual(ctsTaskAction::Recv, b.m_ioAction);
        Assert::IsTrue(a.m_buffer != b.m_buffer);

        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(a, 0, WSAECONNRESET));
        g_script.Rearm(PType::MoreIo);
        engine.CompleteIo(b, 100, NO_ERROR);
        // the lowest free slot is taken: a's slot only if the failed completion returned it
        const ctsTask c = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, c.m_ioAction);
        Assert::IsTrue(a.m_buffer == c.m_buffer, L"the failed Recv returned its slot");
        engine.CompleteIo(c, 100, NO_ERROR);
    }

    TEST_METHOD(Lease_FailedControlIoReturnsItsLease)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 1000, 100);
        Engine<Client, Pull, VerifyNone, Private, DontThrottle, Heap, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        // a second acquire of a lease that was not returned fails fast
        for (const PType type : {PType::RecvConnectionGuid, PType::RecvCompletion, PType::RequestFin})
        {
            g_script.Rearm(type);
            const ctsTask first = engine.InitiateIo();
            Assert::AreEqual(ctsTaskAction::Recv, first.m_ioAction);
            Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(first, 0, WSAECONNRESET));
            g_script.Rearm(type);
            const ctsTask second = engine.InitiateIo();
            Assert::AreEqual(first.m_bufferType, second.m_bufferType, L"re-acquired after the failure");
            engine.CompleteIo(second, 0, NO_ERROR);
        }
        // the completion message and the FIN Recv share storage: success returns it too
        g_script.Rearm(PType::RecvCompletion);
        const ctsTask message = engine.InitiateIo();
        engine.CompleteIo(message, c_completionMessageSize, NO_ERROR);
        g_script.Rearm(PType::RequestFin);
        const ctsTask fin = engine.InitiateIo();
        Assert::AreEqual(ctsTask::BufferType::Static, fin.m_bufferType);
        engine.CompleteIo(fin, 0, NO_ERROR);
    }

    TEST_METHOD(Lease_FailedRioSendReturnsItsSendId)
    {
        Configure(false, ctsConfig::IoPatternType::Push, 1000, 1);
        ctsConfig::g_configSettings->SocketFlags = WSA_FLAG_REGISTERED_IO;
        ctsConfig::g_configSettings->PrePostSends = c_testRioSendIdCount;
        g_script.m_nextType = PType::MoreIo;
        g_script.m_moreIo = true;
        Engine<Client, Push, VerifyNone, Private, DontThrottle, Rio, ScriptedProtocol> engine(ctsIoPatternAccessSharedBuffers());
        std::vector<ctsTask> sends;
        for (uint32_t i = 0; i < c_testRioSendIdCount; ++i)
        {
            sends.push_back(engine.InitiateIo());
            Assert::AreEqual(ctsTaskAction::Send, sends.back().m_ioAction);
        }
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"send IDs exhausted");

        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(sends.front(), 0, WSAECONNRESET));
        g_script.Rearm(PType::MoreIo);
        const ctsTask next = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Send, next.m_ioAction, L"the failed Send returned its send ID");
        Assert::IsTrue(sends.front().m_rioBufferid == next.m_rioBufferid, L"the same send ID");
    }

    //
    // PP11: several pended receives with -Verify:data (template engine only). Each receive is verified against the
    // stream offset it actually has, not the offset predicted when it was posted.
    //
    TEST_METHOD(PP11_ReceivesCompletingOutOfOrderVerify)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        FillStream(recvs[2], 200, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[2], 100, NO_ERROR), L"third completes first");
        FillStream(recvs[1], 100, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[1], 100, NO_ERROR), L"second completes second");
        Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError(), L"held receives are not a failure");
        FillStream(recvs[0], 0, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[0], 100, NO_ERROR), L"first completes last");
        Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());
        Assert::AreEqual(int64_t{300}, engine.Statistics().m_bytesRecv.GetValue());
    }

    // PP11: when every slot is leased by an unresolved receive, fewer than PrePostRecvs receives are posted; the
    // completion that resolves them frees the slots and the next InitiateIo calls post receives up to PrePostRecvs again
    TEST_METHOD(PP11_ExhaustedPoolPostsFewerReceivesAndTheResolvingCompletionCatchesUp)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 5000, c_pp11BufferSize);
        ctsConfig::g_configSettings->PrePostRecvs = c_pp11Recvs;
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        std::vector<ctsTask> posted = PostPp11Receives(engine);

        // the pool is 2 x PrePostRecvs: the first receive stays unresolved while the others complete and are held
        constexpr uint32_t poolSlots = 2 * c_pp11Recvs;
        uint32_t pended = c_pp11Recvs;
        uint32_t next = c_pp11Recvs - 1; // the newest posted receive completes first
        std::vector<uint32_t> held;
        while (pended > 1)
        {
            FillStream(posted[next], next * c_pp11BufferSize, c_pp11BufferSize);
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(posted[next], c_pp11BufferSize, NO_ERROR));
            held.push_back(next);
            --pended;
            const ctsTask repost = engine.InitiateIo();
            if (ctsTaskAction::None != repost.m_ioAction)
            {
                Assert::IsTrue(posted.size() < poolSlots, L"no more receives than slots");
                posted.push_back(repost);
                ++pended;
                next = static_cast<uint32_t>(posted.size() - 1);
            }
            else
            {
                // pool exhausted: complete the newest receive that is still in flight (but not the first)
                Assert::AreEqual(static_cast<size_t>(poolSlots), posted.size());
                next = 1;
                while (std::find(held.begin(), held.end(), next) != held.end())
                {
                    ++next;
                }
            }
            Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError(), L"exhaustion is not a failure");
        }
        Assert::AreEqual(static_cast<size_t>(poolSlots), posted.size(), L"the pool was exhausted");
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);

        // the oldest receive completes: everything resolves and the engine catches up to PrePostRecvs
        FillStream(posted[0], 0, c_pp11BufferSize);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(posted[0], c_pp11BufferSize, NO_ERROR));
        Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());
        for (uint32_t i = 0; i < c_pp11Recvs; ++i)
        {
            const ctsTask repost = engine.InitiateIo();
            Assert::AreEqual(ctsTaskAction::Recv, repost.m_ioAction, L"caught up");
            Assert::AreEqual(poolSlots + i, static_cast<uint32_t>(posted.size()));
            Assert::AreEqual(poolSlots * c_pp11BufferSize + i * c_pp11BufferSize, repost.m_expectedPatternOffset);
            posted.push_back(repost);
        }
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"PrePostRecvs pended again");
        Assert::AreEqual(int64_t{poolSlots * c_pp11BufferSize}, engine.Statistics().m_bytesRecv.GetValue());
    }

    TEST_METHOD(PP11_RepostAfterAHeldCompletionKeepsPrePostRecvsPended)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        FillStream(recvs[1], 100, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[1], 100, NO_ERROR));
        const ctsTask reposted = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, reposted.m_ioAction, L"the held completion does not block a repost");
        Assert::AreEqual(uint32_t{300}, reposted.m_expectedPatternOffset, L"predicted behind the three receives not yet resolved");
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"three receives are pended again");

        FillStream(recvs[0], 0, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[0], 100, NO_ERROR));
        FillStream(recvs[2], 200, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[2], 100, NO_ERROR));
        FillStream(reposted, 300, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(reposted, 100, NO_ERROR));
        Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());
        Assert::AreEqual(int64_t{400}, engine.Statistics().m_bytesRecv.GetValue());
    }

    TEST_METHOD(PP11_PartialReceivesAdvanceTheStreamOffset)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        FillStream(recvs[0], 0, 60);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[0], 60, NO_ERROR));
        // the second receive's data actually starts at stream offset 60
        FillStream(recvs[1], 60, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[1], 100, NO_ERROR));
        FillStream(recvs[2], 160, 40);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[2], 40, NO_ERROR));
        Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());
        Assert::AreEqual(int64_t{200}, engine.Statistics().m_bytesRecv.GetValue());
    }

    TEST_METHOD(PP11_PartialEarlierReceiveShiftsAHeldReceive)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        // the second completes in full first; the first then turns out to be short, so the second's bytes began at 60
        FillStream(recvs[1], 60, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[1], 100, NO_ERROR));
        FillStream(recvs[0], 0, 60);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[0], 60, NO_ERROR));
        Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());
    }

    TEST_METHOD(PP11_HeldReceiveAtThePredictedOffsetIsCorruptWhenAnEarlierReceiveIsShort)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        // the held bytes match the offset predicted at posting (100), but the stream offset is 60
        FillStream(recvs[1], 100, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[1], 100, NO_ERROR));
        FillStream(recvs[0], 0, 60);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[0], 60, NO_ERROR), L"found when the held receive drains");
        Assert::AreEqual(c_lastErrorCorrupted, engine.GetLastPatternError());
    }

    TEST_METHOD(PP11_CorruptHeldReceiveFailsTheConnectionWhenItDrains)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        FillStream(recvs[2], 200, 100, false);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[2], 100, NO_ERROR), L"not verified while held");
        FillStream(recvs[1], 100, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[1], 100, NO_ERROR));
        FillStream(recvs[0], 0, 100);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[0], 100, NO_ERROR), L"drained: the third is corrupt");
        Assert::AreEqual(c_lastErrorCorrupted, engine.GetLastPatternError());
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"no IO after corruption");
    }

    TEST_METHOD(PP11_ReverseCompletionWithImmediateRepostsResolvesInPostingOrder)
    {
        Pp11OutOfOrderRun run(false, -1);
        run.Reverse();
    }

    TEST_METHOD(PP11_ReverseCompletionWithImmediateRepostsAndPartialReceives)
    {
        Pp11OutOfOrderRun run(true, -1);
        run.Reverse();
    }

    TEST_METHOD(PP11_UnresolvedFirstReceiveWithManyHeldReceivesThenDrains)
    {
        Pp11OutOfOrderRun run(false, -1);
        run.WorstCase(8);
    }

    TEST_METHOD(PP11_UnresolvedFirstReceiveWithManyHeldPartialReceivesThenDrains)
    {
        Pp11OutOfOrderRun run(true, -1);
        run.WorstCase(8);
    }

    TEST_METHOD(PP11_CorruptReceiveHeldDeepIsReportedWhenTheFirstReceiveCompletes)
    {
        Pp11OutOfOrderRun run(false, 4);
        run.WorstCase(8);
    }

    TEST_METHOD(PP11_CorruptPartialReceiveHeldDeepIsReportedWhenTheFirstReceiveCompletes)
    {
        Pp11OutOfOrderRun run(true, 3);
        run.WorstCase(8);
    }

    TEST_METHOD(PP11_FailedReceiveIsSkippedAndTheOthersAreNotLeftPending)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        FillStream(recvs[1], 100, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[1], 100, NO_ERROR));
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[0], 0, WSAECONNRESET));
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), engine.GetLastPatternError());
        // the last receive completes (canceled) after the failure: no fail-fast, nothing replaced
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[2], 0, WSAECONNABORTED));
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), engine.GetLastPatternError());
    }

    // B-2: after a failure, receives completing later are accepted without verification; no fail-fast, no new error
    TEST_METHOD(B2_ReceivesCompletingAfterAFailureAreNotVerified)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[0], 0, WSAECONNRESET));
        // garbage that would be corruption in a running connection, and a length no pattern offset explains
        memset(recvs[1].m_buffer + recvs[1].m_bufferOffset, 0x5a, recvs[1].m_bufferLength);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[1], 100, NO_ERROR));
        memset(recvs[2].m_buffer + recvs[2].m_bufferOffset, 0xa5, recvs[2].m_bufferLength);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[2], 37, NO_ERROR));
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), engine.GetLastPatternError());
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction, L"no IO after the failure");
    }

    TEST_METHOD(B2_HeldReceiveIsDiscardedWhenAnEarlierReceiveFails)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        // held with data that is wrong at every possible offset, then the earlier receive fails
        FillStream(recvs[2], 200, 100, false);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(recvs[2], 100, NO_ERROR));
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[0], 0, ERROR_OPERATION_ABORTED));
        Assert::AreEqual(static_cast<uint32_t>(ERROR_OPERATION_ABORTED), engine.GetLastPatternError(), L"the held corruption is never reported");
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[1], 0, ERROR_OPERATION_ABORTED));
        Assert::AreEqual(static_cast<uint32_t>(ERROR_OPERATION_ABORTED), engine.GetLastPatternError());
    }

    // B-3: the first recorded error is kept
    TEST_METHOD(B3_CorruptionAfterAnIoErrorDoesNotReplaceTheFirstError)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[1], 0, WSAENETRESET));
        FillStream(recvs[0], 0, 100, false);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[0], 100, NO_ERROR));
        Assert::AreEqual(static_cast<uint32_t>(WSAENETRESET), engine.GetLastPatternError(), L"not CorruptedBytes");
    }

    TEST_METHOD(B3_CorruptionWhileRunningFailsTheConnection)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);

        FillStream(recvs[0], 0, 100, false);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[0], 100, NO_ERROR));
        Assert::AreEqual(c_lastErrorCorrupted, engine.GetLastPatternError());
        // the connection has failed: the other receives complete unverified and keep the corruption error
        memset(recvs[1].m_buffer + recvs[1].m_bufferOffset, 0x5a, recvs[1].m_bufferLength);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[1], 100, NO_ERROR));
        Assert::AreEqual(c_lastErrorCorrupted, engine.GetLastPatternError());
    }

    TEST_METHOD(B3_CorruptionAfterARecordedSuccessStillFailsTheConnection)
    {
        ConfigurePp11();
        VerifyEngine engine(ctsIoPatternAccessSharedBuffers());
        const std::vector<ctsTask> recvs = PostPp11Receives(engine);
        Assert::AreEqual(c_success, ExposedProtocol<Client>::s_last->UpdateLastError(NO_ERROR));

        FillStream(recvs[1], 100, 100, false);
        Assert::AreEqual(ctsIoStatus::CompletedIo, engine.CompleteIo(recvs[1], 100, NO_ERROR), L"held: the recorded success stands");
        FillStream(recvs[0], 0, 100);
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(recvs[0], 100, NO_ERROR), L"the held corruption drains");
        Assert::AreEqual(c_lastErrorCorrupted, engine.GetLastPatternError());
    }

    //
    // PP10: the template's statistics handling as it is before the refactor. EndStatistics stores the clock only the
    // first time it is called (SetConditionally against 0), so which call ended the statistics is visible only
    // through the clock value at that call.
    //
    TEST_METHOD(PP10_DestructorDoesNotEndStatistics)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        g_destroyedStats = {};
        {
            ObservedEngine engine(ctsIoPatternAccessSharedBuffers());
            ctl::ctTimer::g_unitTestQpcTimeMs = 2000;
            const ctsTask id = engine.InitiateIo();
            Assert::AreEqual(int64_t{0}, engine.Statistics().m_endTime.GetValue(), L"running");
            ctl::ctTimer::g_unitTestQpcTimeMs = 2500;
            engine.CompleteIo(id, ctsStatistics::ConnectionIdLength, NO_ERROR);
            Assert::AreEqual(int64_t{0}, engine.Statistics().m_endTime.GetValue(), L"a running completion does not end them");
            ctl::ctTimer::g_unitTestQpcTimeMs = 3000;
        }
        Assert::AreEqual(1u, g_destroyedStats.m_count);
        Assert::AreEqual(int64_t{2000}, g_destroyedStats.m_startTime);
        // PP10 (changed from "ended by the destructor"): the statistics die with the engine, so ending them was unobservable
        Assert::AreEqual(int64_t{0}, g_destroyedStats.m_endTime, L"the destructor no longer ends the statistics");
    }

    TEST_METHOD(PP10_DestructorOfAnEngineThatNeverStartedChangesNothing)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        g_destroyedStats = {};
        {
            ObservedEngine engine(ctsIoPatternAccessSharedBuffers());
            ctl::ctTimer::g_unitTestQpcTimeMs = 3500;
        }
        Assert::AreEqual(1u, g_destroyedStats.m_count);
        Assert::AreEqual(int64_t{0}, g_destroyedStats.m_startTime, L"never started");
        Assert::AreEqual(int64_t{0}, g_destroyedStats.m_endTime, L"and not ended (changed by PP10)");
    }

    TEST_METHOD(PP10_DestructorKeepsAnEndTimeThatWasAlreadySet)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        g_destroyedStats = {};
        {
            ObservedEngine engine(ctsIoPatternAccessSharedBuffers());
            const ctsTask id = engine.InitiateIo();
            ctl::ctTimer::g_unitTestQpcTimeMs = 4000;
            Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(id, 0, WSAECONNRESET));
            Assert::AreEqual(int64_t{4000}, engine.Statistics().m_endTime.GetValue());
            ctl::ctTimer::g_unitTestQpcTimeMs = 9000;
        }
        Assert::AreEqual(int64_t{4000}, g_destroyedStats.m_endTime, L"the destructor does not move the end time");
    }

    // each protocol step that ends the statistics, and each that does not, at InitiateIo (before any completion)
    TEST_METHOD(PP10_OnlyTheCompletionStagesEndTheStatisticsAtInitiateIo)
    {
        struct Stage
        {
            PType m_type;
            bool m_ends;
        };
        const Stage stages[] = {
            {.m_type = PType::SendConnectionGuid, .m_ends = false},
            {.m_type = PType::RecvConnectionGuid, .m_ends = false},
            {.m_type = PType::MoreIo, .m_ends = false},
            {.m_type = PType::NoIo, .m_ends = false},
            {.m_type = PType::SendCompletion, .m_ends = true},
            {.m_type = PType::RecvCompletion, .m_ends = true},
            {.m_type = PType::GracefulShutdown, .m_ends = true},
            {.m_type = PType::HardShutdown, .m_ends = true},
            {.m_type = PType::RequestFin, .m_ends = true},
        };

        for (const Stage& stage : stages)
        {
            ResetTestState();
            Configure(false, ctsConfig::IoPatternType::Pull, 1000, 100);
            g_script.m_nextType = stage.m_type;
            ScriptedEngine engine(ctsIoPatternAccessSharedBuffers());
            ctl::ctTimer::g_unitTestQpcTimeMs = 5000;
            const ctsTask task = engine.InitiateIo();
            Assert::AreEqual(int64_t{5000}, engine.Statistics().m_startTime.GetValue(), L"every InitiateIo starts the statistics");
            Assert::AreEqual(stage.m_ends ? int64_t{5000} : int64_t{0}, engine.Statistics().m_endTime.GetValue(),
                std::to_wstring(static_cast<int>(stage.m_type)).c_str());

            // a later end is ignored: the first call wins
            ctl::ctTimer::g_unitTestQpcTimeMs = 6000;
            engine.CompleteIo(task, 0, NO_ERROR);
            Assert::AreEqual(stage.m_ends ? int64_t{5000} : int64_t{0}, engine.Statistics().m_endTime.GetValue(), L"after the completion");
            engine.PrintTcpInfo(c_address, c_address, INVALID_SOCKET);
            Assert::AreEqual(stage.m_ends ? int64_t{5000} : int64_t{6000}, engine.Statistics().m_endTime.GetValue(), L"PrintTcpInfo ends only what is not ended");
        }
    }

    TEST_METHOD(PP10_StartIsStoredOnceEvenWhenTheFirstInitiateIoReturnsNoIo)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 1000, 100);
        g_script.m_nextType = PType::NoIo;
        ScriptedEngine engine(ctsIoPatternAccessSharedBuffers());
        ctl::ctTimer::g_unitTestQpcTimeMs = 2100;
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);
        Assert::AreEqual(int64_t{2100}, engine.Statistics().m_startTime.GetValue());
        ctl::ctTimer::g_unitTestQpcTimeMs = 2200;
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);
        Assert::AreEqual(int64_t{2100}, engine.Statistics().m_startTime.GetValue());
    }

    TEST_METHOD(PP10_AbortCompletionChangesNothingWhileTheConnectionIsRunning)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask id = engine.InitiateIo();
        ctsTask abort;
        abort.m_ioAction = ctsTaskAction::Abort;

        // the status code and byte count of an Abort are ignored
        for (const uint32_t status : {static_cast<uint32_t>(NO_ERROR), static_cast<uint32_t>(WSAECONNRESET)})
        {
            ctl::ctTimer::g_unitTestQpcTimeMs = 7000;
            Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(abort, 5, status));
            Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());
            Assert::IsFalse(engine.Protocol().IsCompleted());
            Assert::AreEqual(int64_t{0}, engine.Statistics().m_endTime.GetValue(), L"an Abort does not end the statistics");
            Assert::AreEqual(int64_t{0}, engine.Statistics().m_bytesSent.GetValue() + engine.Statistics().m_bytesRecv.GetValue());
            Assert::AreEqual(int64_t{0}, ctsConfig::g_configSettings->TcpStatusDetails.m_bytesSent.GetValue() +
                                         ctsConfig::g_configSettings->TcpStatusDetails.m_bytesRecv.GetValue());
        }
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(id, ctsStatistics::ConnectionIdLength, NO_ERROR));
    }

    TEST_METHOD(PP10_AbortCompletionDuringPayloadIoChangesNothing)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask id = engine.InitiateIo();
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(id, ctsStatistics::ConnectionIdLength, NO_ERROR));
        const ctsTask payload = engine.InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, payload.m_ioAction);
        Assert::IsTrue(engine.Protocol().IsCurrentStateMoreIo());

        ctsTask abort;
        abort.m_ioAction = ctsTaskAction::Abort;
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(abort, 0, NO_ERROR));
        Assert::AreEqual(c_lastErrorRunning, engine.GetLastPatternError());
        Assert::AreEqual(int64_t{0}, engine.Statistics().m_endTime.GetValue());
        // the receive slot is still held by the payload, so no further receive is issued
        Assert::AreEqual(ctsTaskAction::None, engine.InitiateIo().m_ioAction);
        Assert::AreEqual(ctsIoStatus::ContinueIo, engine.CompleteIo(payload, 100, NO_ERROR));
    }

    TEST_METHOD(PP10_FatalAbortCompletionFailsWithNotAllDataTransferredAndEndsTheStatistics)
    {
        for (const uint32_t status : {static_cast<uint32_t>(NO_ERROR), static_cast<uint32_t>(WSAECONNRESET)})
        {
            ResetTestState();
            Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
            Engine<Client, Pull> engine(ctsIoPatternAccessSharedBuffers());
            const ctsTask id = engine.InitiateIo();
            ctl::ctTimer::g_unitTestQpcTimeMs = 8000;
            ctsTask fatal;
            fatal.m_ioAction = ctsTaskAction::FatalAbort;

            Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(fatal, 0, status));
            Assert::AreEqual(c_lastErrorTooFew, engine.GetLastPatternError(), L"the status code is not the recorded error");
            Assert::IsTrue(engine.Protocol().IsCompleted());
            Assert::AreEqual(int64_t{8000}, engine.Statistics().m_endTime.GetValue(), L"the failure ended the statistics");
            Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(id, 0, WSAECONNRESET));
            Assert::AreEqual(c_lastErrorTooFew, engine.GetLastPatternError(), L"the first error is kept");
            engine.PrintStatistics(c_address, c_address);
            Assert::AreEqual(c_lastErrorTooFew, g_connectionResults.m_lastError);
        }
    }

    TEST_METHOD(PP10_FatalAbortCompletionKeepsAnEarlierError)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull> engine(ctsIoPatternAccessSharedBuffers());
        const ctsTask id = engine.InitiateIo();
        ctl::ctTimer::g_unitTestQpcTimeMs = 8100;
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(id, 0, WSAECONNRESET));
        ctl::ctTimer::g_unitTestQpcTimeMs = 8200;
        ctsTask fatal;
        fatal.m_ioAction = ctsTaskAction::FatalAbort;
        Assert::AreEqual(ctsIoStatus::FailedIo, engine.CompleteIo(fatal, 0, NO_ERROR));
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), engine.GetLastPatternError());
        Assert::AreEqual(int64_t{8100}, engine.Statistics().m_endTime.GetValue());
    }

    TEST_METHOD(PP10_PrintStatisticsBeforeAnyIoReportsTheRunningErrorAndEndsNothing)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        g_destroyedStats = {};
        {
            ObservedEngine engine(ctsIoPatternAccessSharedBuffers());
            ctl::ctTimer::g_unitTestQpcTimeMs = 9100;
            engine.PrintStatistics(c_address, c_address);
            Assert::AreEqual(1u, g_connectionResults.m_count);
            Assert::AreEqual(c_lastErrorRunning, g_connectionResults.m_lastError, L"the running value is printed as is");
            Assert::AreEqual(int64_t{0}, g_connectionResults.m_startTime);
            Assert::AreEqual(int64_t{0}, g_connectionResults.m_endTime, L"PrintStatistics does not end the statistics");
            Assert::AreEqual(int64_t{0}, g_connectionResults.m_bytesSent + g_connectionResults.m_bytesRecv);
            Assert::AreEqual(int64_t{0}, engine.Statistics().m_endTime.GetValue());
            Assert::AreEqual(0u, g_tcpDetails.m_count);
            ctl::ctTimer::g_unitTestQpcTimeMs = 9200;
        }
        Assert::AreEqual(int64_t{0}, g_destroyedStats.m_endTime, L"nothing ended them (changed by PP10: the destructor no longer does)");
    }

    TEST_METHOD(PP10_PrintStatisticsWhileRunningPrintsTheOpenStatistics)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull> engine(ctsIoPatternAccessSharedBuffers());
        ctl::ctTimer::g_unitTestQpcTimeMs = 9300;
        const ctsTask id = engine.InitiateIo();
        engine.CompleteIo(id, ctsStatistics::ConnectionIdLength, NO_ERROR);
        const ctsTask payload = engine.InitiateIo();
        engine.CompleteIo(payload, 100, NO_ERROR);
        ctl::ctTimer::g_unitTestQpcTimeMs = 9400;

        engine.PrintStatistics(c_address, c_address);
        Assert::AreEqual(c_lastErrorRunning, g_connectionResults.m_lastError);
        Assert::AreEqual(int64_t{9300}, g_connectionResults.m_startTime);
        Assert::AreEqual(int64_t{0}, g_connectionResults.m_endTime);
        Assert::AreEqual(int64_t{100}, g_connectionResults.m_bytesRecv);
        // printing again prints again; nothing is consumed
        engine.PrintStatistics(c_address, c_address);
        Assert::AreEqual(2u, g_connectionResults.m_count);
        Assert::AreEqual(int64_t{0}, engine.Statistics().m_endTime.GetValue());
    }

    TEST_METHOD(PP10_PrintTcpInfoOnAnEngineThatNeverStartedEndsWithoutStarting)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 200, 100);
        Engine<Client, Pull> engine(ctsIoPatternAccessSharedBuffers());
        ctl::ctTimer::g_unitTestQpcTimeMs = 9500;
        engine.PrintTcpInfo(c_address, c_address, INVALID_SOCKET);
        Assert::AreEqual(1u, g_tcpDetails.m_count);
        Assert::AreEqual(int64_t{0}, g_tcpDetails.m_startTime);
        Assert::AreEqual(int64_t{9500}, g_tcpDetails.m_endTime);
    }
};
} // namespace ctsUnitTest
