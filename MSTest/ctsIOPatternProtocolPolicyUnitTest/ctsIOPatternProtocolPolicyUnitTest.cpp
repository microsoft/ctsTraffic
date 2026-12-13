/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// ReSharper disable CppInconsistentNaming
// CTSTRAFFIC_UNIT_TESTS is defined project-wide (vcxproj PreprocessorDefinitions) so every TU in this
// DLL, including the legacy ctsIOPattern.cpp compiled into it as the oracle, agrees on the ctTimer clock.
#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

#include <ctTimer.hpp>
#include "ctsStatistics.hpp"
#include "ctsIOPatternProtocolPolicy.hpp"
// legacy headers: the protocol policy must coexist with them in one TU
#include "ctsIOPatternState.hpp"
#include "ctsIOPattern.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
template <>
inline std::wstring ToString<ctsTraffic::details::pattern::ctsIoPatternType>(const ctsTraffic::details::pattern::ctsIoPatternType& q)
{
    switch (q)
    {
        case ctsTraffic::details::pattern::ctsIoPatternType::NoIo:
            return L"NoIo";
        case ctsTraffic::details::pattern::ctsIoPatternType::SendConnectionGuid:
            return L"SendConnectionGuid";
        case ctsTraffic::details::pattern::ctsIoPatternType::RecvConnectionGuid:
            return L"RecvConnectionGuid";
        case ctsTraffic::details::pattern::ctsIoPatternType::MoreIo:
            return L"MoreIo";
        case ctsTraffic::details::pattern::ctsIoPatternType::SendCompletion:
            return L"SendCompletion";
        case ctsTraffic::details::pattern::ctsIoPatternType::RecvCompletion:
            return L"RecvCompletion";
        case ctsTraffic::details::pattern::ctsIoPatternType::GracefulShutdown:
            return L"GracefulShutdown";
        case ctsTraffic::details::pattern::ctsIoPatternType::HardShutdown:
            return L"HardShutdown";
        case ctsTraffic::details::pattern::ctsIoPatternType::RequestFin:
            return L"RequestFIN";
    }

    Assert::Fail(L"Unknown ctsIOPatternProtocolTask");
}

template <>
inline std::wstring ToString<ctsTraffic::ctsIoPatternError>(const ctsTraffic::ctsIoPatternError& q)
{
    switch (q)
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

    Assert::Fail(L"Unknown ctsIoPatternError");
}
}

uint64_t g_transferSize = 0ULL;
uint32_t g_bufferSize = 0UL;
bool g_isListening = false;
constexpr uint32_t g_TestErrorCode = 1;
// nonzero base clock: a 0 clock degenerates the legacy statistics' SetConditionally(now, 0)
constexpr int64_t c_testBaseTimeMs = 1000LL;
// one buffer capacity for the whole DLL: legacy sizes its shared buffers once per process (INIT_ONCE,
// first pattern wins), so this must never vary per test. Per-IO lengths come from g_bufferSize.
constexpr uint32_t c_maxTestBufferSize = 64UL * 1024UL;
constexpr uint32_t c_minTestBufferSize = 1UL;
static ctsTraffic::ctsConfig::MediaStreamSettings g_mediaStreamSettings;

///
/// Fakes
///
namespace ctsTraffic::ctsConfig
{
ctsConfigSettings* g_configSettings;

void PrintConnectionResults(uint32_t) noexcept
{
}

void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t, const ctsTcpStatistics&) noexcept
{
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

void PrintJitterUpdate(const JitterFrameEntry&, const JitterFrameEntry&) noexcept
{
}

void PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR, ...) noexcept
{
}

void PrintTcpDetails(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET, const ctsTcpStatistics&) noexcept
{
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
    return 0;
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
/// End of Fakes
///

using namespace ctsTraffic;

namespace ctsUnitTest
{
// the policy's protocol step names; these hide the legacy names of the same spelling brought in by
// "using namespace ctsTraffic" (legacy ctsIOPatternState.hpp and ctsIOPattern.h).
// ctsIoPatternError and the c_status* codes are the legacy ones: the policy reports them directly (2d, U1).
using ctsTraffic::details::pattern::ctsIoPatternType;

// the template's last-error values (ctsIOPatternInterface.h details::pattern); the running value is shared with legacy
constexpr uint32_t c_lastErrorRunning = static_cast<uint32_t>(c_statusIoRunning);
constexpr uint32_t c_lastErrorNoGuid = details::pattern::c_statusErrorNoConnectionGuid;
constexpr uint32_t c_lastErrorNoData = details::pattern::c_statusErrorNoDataTransferred;
constexpr uint32_t c_lastErrorTooFew = details::pattern::c_statusErrorNotAllDataTransferred;
constexpr uint32_t c_lastErrorTooMany = details::pattern::c_statusErrorTooMuchDataTransferred;
constexpr uint32_t c_lastErrorCorrupted = details::pattern::c_statusErrorDataDidNotMatchBitPattern;
// the legacy equivalents, for the differential comparisons
constexpr uint32_t c_legacyErrorTooFew = static_cast<uint32_t>(c_statusErrorNotAllDataTransferred);
constexpr uint32_t c_legacyErrorTooMany = static_cast<uint32_t>(c_statusErrorTooMuchDataTransferred);
constexpr uint32_t c_legacyErrorCorrupted = static_cast<uint32_t>(c_statusErrorDataDidNotMatchBitPattern);

// Rebuild with CTS_PT_LEGACY_ORACLE_ONLY defined (for example "set CL=/DCTS_PT_LEGACY_ORACLE_ONLY") to run only the
// legacy halves of the StateLockstep tests. Only the 2e T-tests are meant for that mode.
#ifdef CTS_PT_LEGACY_ORACLE_ONLY
constexpr bool c_checkPolicy = false;
#else
constexpr bool c_checkPolicy = true;
#endif

// Fresh config and fake state for every test method, as in the rate test DLL: no test depends on another's leftovers.
static void ResetProtocolTestState()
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

    g_transferSize = 0ULL;
    g_bufferSize = 0UL;
    g_isListening = false;
    ctl::ctTimer::g_unitTestQpcTimeMs = c_testBaseTimeMs;
}

TEST_MODULE_CLEANUP(ProtocolPolicyModuleCleanup)
{
    delete ctsConfig::g_configSettings;
    ctsConfig::g_configSettings = nullptr;
}

// configures a TCP connection for the lockstep tests: Pull = server sends, client receives; Push = the reverse
static void ConfigureLockstep(bool listening, ctsConfig::IoPatternType ioPattern, uint64_t transferSize, uint32_t bufferSize)
{
    g_isListening = listening;
    ctsConfig::g_configSettings->IoPattern = ioPattern;
    g_transferSize = transferSize;
    g_bufferSize = bufferSize;
}

// one CompletedTask call for D7: the task to post and complete, and the result legacy S returns
struct CompletionStep
{
    ctsTaskAction m_action;
    bool m_trackIo;
    uint32_t m_postedLength;
    uint32_t m_completedBytes;
    ctsIoPatternError m_expected;
};

// D7: runs the steps through legacy ctsIoPatternState (oracle a) and the policy; both must return m_expected
template <typename Role>
void AssertCompletedTaskMatchesLegacyState(const std::vector<CompletionStep>& steps)
{
    // the client compares the completion message with "DONE" (S:435)
    char completionMessage[] = "DONE";
    ctsIoPatternState legacyState;
    ctsIoPatternProtocolPolicy<Role> policy;
    for (const auto& step : steps)
    {
        (void)legacyState.GetNextPatternType();
        (void)policy.GetNextPatternType();
        ctsTask task;
        task.m_ioAction = step.m_action;
        task.m_trackIo = step.m_trackIo;
        task.m_bufferLength = step.m_postedLength;
        task.m_buffer = completionMessage;
        legacyState.NotifyNextTask(task);
        policy.NotifyNextTask(task);
        Assert::AreEqual(step.m_expected, legacyState.CompletedTask(task, step.m_completedBytes), L"legacy S");
        Assert::AreEqual(step.m_expected, policy.CompletedTask(task, step.m_completedBytes), L"policy");
    }
}

static ctsTraffic::ctsIoPatternType ToLegacyPatternType(ctsIoPatternType type)
{
    switch (type)
    {
        case ctsIoPatternType::NoIo:
            return ctsTraffic::ctsIoPatternType::NoIo;
        case ctsIoPatternType::SendConnectionGuid:
            return ctsTraffic::ctsIoPatternType::SendConnectionId;
        case ctsIoPatternType::RecvConnectionGuid:
            return ctsTraffic::ctsIoPatternType::RecvConnectionId;
        case ctsIoPatternType::MoreIo:
            return ctsTraffic::ctsIoPatternType::MoreIo;
        case ctsIoPatternType::SendCompletion:
            return ctsTraffic::ctsIoPatternType::SendCompletion;
        case ctsIoPatternType::RecvCompletion:
            return ctsTraffic::ctsIoPatternType::RecvCompletion;
        case ctsIoPatternType::GracefulShutdown:
            return ctsTraffic::ctsIoPatternType::GracefulShutdown;
        case ctsIoPatternType::HardShutdown:
            return ctsTraffic::ctsIoPatternType::HardShutdown;
        case ctsIoPatternType::RequestFin:
            return ctsTraffic::ctsIoPatternType::RequestFin;
    }
    Assert::Fail(L"Unknown ctsIoPatternType");
}

//
// Oracle (a) lockstep (2e): header-only legacy ctsIoPatternState and the policy get the same calls. Each step asserts
// the hard-coded expectation on legacy S first, then on the policy (skipped with CTS_PT_LEGACY_ORACLE_ONLY).
// Construct after the configuration is set: both read it at construction (and S reads IsListening per call).
//
template <typename Role>
class StateLockstep
{
public:
    void Next(ctsIoPatternType expected, const wchar_t* step)
    {
        Assert::IsTrue(ToLegacyPatternType(expected) == m_legacy.GetNextPatternType(), step);
        if constexpr (c_checkPolicy)
        {
            Assert::AreEqual(expected, m_policy.GetNextPatternType(), step);
        }
    }

    // NotifyNextTask on both; the task's buffer is the 4-byte message buffer ("DONE" unless SetMessage changed it)
    ctsTask Post(ctsTaskAction action, bool trackIo, uint32_t length)
    {
        ctsTask task;
        task.m_ioAction = action;
        task.m_trackIo = trackIo;
        task.m_bufferLength = length;
        task.m_buffer = m_message;
        m_legacy.NotifyNextTask(task);
        if constexpr (c_checkPolicy)
        {
            m_policy.NotifyNextTask(task);
        }
        return task;
    }

    void SetMessage(const char* message) noexcept
    {
        memcpy_s(m_message, c_completionMessageSize, message, c_completionMessageSize);
    }

    void Complete(const ctsTask& task, uint32_t bytes, ctsIoPatternError expected, const wchar_t* step)
    {
        Assert::AreEqual(expected, m_legacy.CompletedTask(task, bytes), step);
        if constexpr (c_checkPolicy)
        {
            Assert::AreEqual(expected, m_policy.CompletedTask(task, bytes), step);
        }
    }

    // a failed IO that fails the pattern while the last error is running: legacy UpdateLastError passes it to
    // S.UpdateError (Eh:346-348) and stores it because S reports ErrorIoFailed (Eh:358-361). A tolerated server reset
    // in RequestFin is not covered here (T5 checks it against the legacy engine)
    void Fail(DWORD error, const wchar_t* step)
    {
        Assert::AreEqual(ctsIoPatternError::ErrorIoFailed, m_legacy.UpdateError(error), step);
        if constexpr (c_checkPolicy)
        {
            Assert::AreEqual(static_cast<uint32_t>(error), m_policy.UpdateLastError(error), step);
        }
    }

    // UpdateLastError(0) while running: S.UpdateError(0) changes nothing (S:274-292); the last error becomes 0 (Eh:349-354)
    void RecordSuccessWhileRunning()
    {
        Assert::AreEqual(ctsIoPatternError::NoError, m_legacy.UpdateError(NO_ERROR), L"legacy S UpdateError(0)");
        if constexpr (c_checkPolicy)
        {
            Assert::AreEqual(0u, m_policy.UpdateLastError(NO_ERROR), L"policy UpdateLastError(0)");
        }
    }

    void AssertMoreIo(bool expected, const wchar_t* step) const
    {
        Assert::AreEqual(expected, m_legacy.IsCurrentStateMoreIo(), step);
        if constexpr (c_checkPolicy)
        {
            Assert::AreEqual(expected, m_policy.IsCurrentStateMoreIo(), step);
        }
    }

    void AssertCompleted(bool expected, const wchar_t* step) const
    {
        Assert::AreEqual(expected, m_legacy.IsCompleted(), step);
        if constexpr (c_checkPolicy)
        {
            Assert::AreEqual(expected, m_policy.IsCompleted(), step);
        }
    }

private:
    char m_message[c_completionMessageSize + 1] = "DONE";
    ctsIoPatternState m_legacy;
    ctsIoPatternProtocolPolicy<Role> m_policy;
};

// oracle (a): connection ID (16 bytes) then one 100-byte payload; the next step is the completion message
template <typename Role>
void StateThroughPayload(StateLockstep<Role>& state, bool server)
{
    state.Next(server ? ctsIoPatternType::SendConnectionGuid : ctsIoPatternType::RecvConnectionGuid, L"connection ID");
    auto task = state.Post(server ? ctsTaskAction::Send : ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
    state.Complete(task, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
    state.Next(ctsIoPatternType::MoreIo, L"payload");
    task = state.Post(ctsTaskAction::Recv, true, 100);
    state.Complete(task, 100, ctsIoPatternError::NoError, L"payload");
}

// oracle (a), server with a 100-byte transfer: returns the posted FIN Recv (S:393-397, S:231-234)
static ctsTask StateServerToRequestFin(StateLockstep<ctsIoPatternProtocolTcpServer>& state)
{
    StateThroughPayload(state, true);
    state.Next(ctsIoPatternType::SendCompletion, L"completion message");
    const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
    state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
    state.Next(ctsIoPatternType::RequestFin, L"FIN Recv");
    return state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
}

// oracle (a), graceful client with a 100-byte transfer: returns the posted FIN Recv (S:448-466)
static ctsTask StateClientToRequestFin(StateLockstep<ctsIoPatternProtocolTcpClient>& state)
{
    StateThroughPayload(state, false);
    state.Next(ctsIoPatternType::RecvCompletion, L"completion message");
    const auto message = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
    state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
    state.Next(ctsIoPatternType::GracefulShutdown, L"graceful shutdown");
    const auto shutdown = state.Post(ctsTaskAction::GracefulShutdown, false, 0);
    state.Complete(shutdown, 0, ctsIoPatternError::NoError, L"graceful shutdown");
    state.Next(ctsIoPatternType::RequestFin, L"FIN Recv");
    return state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
}

// T3/T4: the client's completion message Recv completes with `bytes` bytes holding `message`; S:432-446 fail both
static void AssertClientCompletionMessageFails(const char* message, uint32_t bytes)
{
    ResetProtocolTestState();
    ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
    {
        StateLockstep<ctsIoPatternProtocolTcpClient> state;
        StateThroughPayload(state, false);
        state.Next(ctsIoPatternType::RecvCompletion, L"completion message");
        const auto task = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
        state.SetMessage(message);
        state.Complete(task, bytes, ctsIoPatternError::TooFewBytes, L"oracle (a): completion message");
        state.AssertCompleted(true, L"oracle (a): completed after the bad message");
        state.Next(ctsIoPatternType::NoIo, L"oracle (a): no IO after the bad message");
    }
}

// T12/T13: the server's completion message Send completes with `bytes` bytes; S:393-397 does not check the count
static void AssertServerCompletionMessageSendAdvances(uint32_t bytes)
{
    ResetProtocolTestState();
    ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
    {
        StateLockstep<ctsIoPatternProtocolTcpServer> state;
        StateThroughPayload(state, true);
        state.Next(ctsIoPatternType::SendCompletion, L"oracle (a): completion message");
        const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
        state.Complete(message, bytes, ctsIoPatternError::NoError, L"oracle (a): completion message Send");
        state.AssertCompleted(false, L"oracle (a): not completed after the completion message");
        state.Next(ctsIoPatternType::RequestFin, L"oracle (a): FIN Recv follows");
        const auto fin = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
        state.Complete(fin, 0, ctsIoPatternError::SuccessfullyCompleted, L"oracle (a): FIN");
    }
}

// T7: the IO each step asks for (200-byte transfer, two overlapping 100-byte payload IOs), with NoIo whenever a control
// step is in flight (S:173-178) or the whole transfer is posted (S:206-210)
template <typename Role>
void RunIoSequence(bool server, bool hard)
{
    StateLockstep<Role> state;
    state.Next(server ? ctsIoPatternType::SendConnectionGuid : ctsIoPatternType::RecvConnectionGuid, L"connection ID");
    const auto id = state.Post(server ? ctsTaskAction::Send : ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
    state.Next(ctsIoPatternType::NoIo, L"connection ID in flight");
    state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
    state.Next(ctsIoPatternType::MoreIo, L"first payload");
    const auto first = state.Post(ctsTaskAction::Recv, true, 100);
    state.Next(ctsIoPatternType::MoreIo, L"second payload");
    const auto second = state.Post(ctsTaskAction::Recv, true, 100);
    state.Next(ctsIoPatternType::NoIo, L"whole transfer in flight");
    state.Complete(first, 100, ctsIoPatternError::NoError, L"first payload");
    state.Next(ctsIoPatternType::NoIo, L"second payload still in flight");
    state.Complete(second, 100, ctsIoPatternError::NoError, L"second payload");

    if (server)
    {
        state.Next(ctsIoPatternType::SendCompletion, L"completion message");
        const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
        state.Next(ctsIoPatternType::NoIo, L"completion message in flight");
        state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
    }
    else
    {
        state.Next(ctsIoPatternType::RecvCompletion, L"completion message");
        const auto message = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
        state.Next(ctsIoPatternType::NoIo, L"completion message in flight");
        state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
        if (hard)
        {
            state.Next(ctsIoPatternType::HardShutdown, L"hard shutdown");
            const auto shutdown = state.Post(ctsTaskAction::HardShutdown, false, 0);
            state.Next(ctsIoPatternType::NoIo, L"hard shutdown in flight");
            state.Complete(shutdown, 0, ctsIoPatternError::SuccessfullyCompleted, L"hard shutdown");
            state.AssertCompleted(true, L"completed");
            state.Next(ctsIoPatternType::NoIo, L"no IO after completion");
            return;
        }
        state.Next(ctsIoPatternType::GracefulShutdown, L"graceful shutdown");
        const auto shutdown = state.Post(ctsTaskAction::GracefulShutdown, false, 0);
        state.Next(ctsIoPatternType::NoIo, L"graceful shutdown in flight");
        state.Complete(shutdown, 0, ctsIoPatternError::NoError, L"graceful shutdown");
    }

    state.Next(ctsIoPatternType::RequestFin, L"FIN Recv");
    const auto fin = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
    state.Next(ctsIoPatternType::NoIo, L"FIN Recv in flight");
    state.AssertCompleted(false, L"not completed before the FIN");
    state.Complete(fin, 0, ctsIoPatternError::SuccessfullyCompleted, L"FIN");
    state.AssertCompleted(true, L"completed");
    state.Next(ctsIoPatternType::NoIo, L"no IO after completion");
}

// T10: a tracked payload IO is canceled mid-MoreIo; it fails the pattern (S:286-289, E:453-458) without CompletedTask
static void AssertCanceledPayloadFails(ctsConfig::IoPatternType ioPattern, ctsTaskAction payloadAction)
{
    ResetProtocolTestState();
    ConfigureLockstep(false, ioPattern, 200, 100);
    {
        StateLockstep<ctsIoPatternProtocolTcpClient> state;
        state.Next(ctsIoPatternType::RecvConnectionGuid, L"oracle (a): connection ID");
        const auto id = state.Post(ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
        state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"oracle (a): connection ID");
        state.Next(ctsIoPatternType::MoreIo, L"oracle (a): payload");
        [[maybe_unused]] const auto payload = state.Post(payloadAction, true, 100);
        state.Fail(ERROR_OPERATION_ABORTED, L"oracle (a): canceled payload");
        state.AssertCompleted(true, L"oracle (a): completed after the cancel");
        state.Next(ctsIoPatternType::NoIo, L"oracle (a): no IO after the cancel");
    }
}

// T14: after UpdateLastError(0) while running, a failing CompletedTask still fails the state machine itself
// (S:317 for the connection ID, S:369 for a 0-byte payload)
template <typename Role>
void AssertFailedCompletedTaskFailsAfterSuccessWasRecorded(bool server, bool shortConnectionId)
{
    ResetProtocolTestState();
    ConfigureLockstep(server, ctsConfig::IoPatternType::Push, 200, 100);
    StateLockstep<Role> state;
    state.Next(server ? ctsIoPatternType::SendConnectionGuid : ctsIoPatternType::RecvConnectionGuid, L"connection ID");
    auto task = state.Post(server ? ctsTaskAction::Send : ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
    if (shortConnectionId)
    {
        state.RecordSuccessWhileRunning();
        state.Complete(task, 1, ctsIoPatternError::TooFewBytes, L"short connection ID");
    }
    else
    {
        state.Complete(task, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
        state.Next(ctsIoPatternType::MoreIo, L"payload");
        task = state.Post(ctsTaskAction::Recv, true, 100);
        state.RecordSuccessWhileRunning();
        state.Complete(task, 0, ctsIoPatternError::TooFewBytes, L"0-byte payload");
    }
    state.AssertCompleted(true, L"failed by CompletedTask");
    state.Next(ctsIoPatternType::NoIo, L"no IO after the failure");
}

// T14: the same for TooManyBytes: after UpdateLastError(0) while running, 1 byte on the FIN Recv still fails the
// state machine (S:401-405 server, S:470-474 client)
template <typename Role>
void AssertBytesOnTheFinFailAfterSuccessWasRecorded()
{
    constexpr bool server = std::is_same_v<Role, ctsIoPatternProtocolTcpServer>;
    ResetProtocolTestState();
    ConfigureLockstep(server, ctsConfig::IoPatternType::Push, 100, 100);
    StateLockstep<Role> state;
    ctsTask fin;
    if constexpr (server)
    {
        fin = StateServerToRequestFin(state);
    }
    else
    {
        fin = StateClientToRequestFin(state);
    }
    state.RecordSuccessWhileRunning();
    state.Complete(fin, 1, ctsIoPatternError::TooManyBytes, L"1 byte on the FIN Recv");
    state.AssertCompleted(true, L"failed by CompletedTask");
    state.Next(ctsIoPatternType::NoIo, L"no IO after the failure");
}

// U8 tests are POLICY ONLY: an intended difference from legacy, which ignores CorruptedBytes once any result is
// recorded (Eh:346 via Eh:371-372). Drives the policy alone with the legacy protocol sequence.
template <typename Role>
class PolicyOnlySequence
{
public:
    ctsTask Post(ctsIoPatternType expected, ctsTaskAction action, bool trackIo, uint32_t length, const wchar_t* step)
    {
        Assert::AreEqual(expected, m_policy.GetNextPatternType(), step);
        ctsTask task;
        task.m_ioAction = action;
        task.m_trackIo = trackIo;
        task.m_bufferLength = length;
        task.m_buffer = m_message;
        m_policy.NotifyNextTask(task);
        return task;
    }

    void Complete(const ctsTask& task, uint32_t bytes, ctsIoPatternError expected, const wchar_t* step)
    {
        Assert::AreEqual(expected, m_policy.CompletedTask(task, bytes), step);
    }

    [[nodiscard]] ctsIoPatternProtocolPolicy<Role>& Policy() noexcept
    {
        return m_policy;
    }

private:
    char m_message[c_completionMessageSize + 1] = "DONE";
    ctsIoPatternProtocolPolicy<Role> m_policy;
};

// where U8 reports CorruptedBytes: (a) running mid-transfer, (b) after UpdateLastError(0) while running, (c) after an
// earlier error (a reset, or a TooFewBytes CompletedTask), (d) after a graceful CompletedTransfer
enum class CorruptionPoint
{
    Running,
    AfterRecordedSuccess,
    AfterReset,
    AfterTooFewBytes,
    AfterCompletedTransfer
};

// U8 (policy only): CorruptedBytes always fails the connection with c_statusErrorDataDidNotMatchBitPattern
template <typename Role>
void AssertCorruptedBytesAlwaysFails(CorruptionPoint point)
{
    constexpr bool server = std::is_same_v<Role, ctsIoPatternProtocolTcpServer>;
    ResetProtocolTestState();
    ConfigureLockstep(server, ctsConfig::IoPatternType::Push, 200, 100);
    PolicyOnlySequence<Role> sequence;
    auto& policy = sequence.Policy();

    const auto id = sequence.Post(
        server ? ctsIoPatternType::SendConnectionGuid : ctsIoPatternType::RecvConnectionGuid,
        server ? ctsTaskAction::Send : ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength, L"connection ID");
    sequence.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
    const auto first = sequence.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv, true, 100, L"first payload");

    switch (point)
    {
        case CorruptionPoint::Running:
            sequence.Complete(first, 100, ctsIoPatternError::NoError, L"first payload");
            Assert::AreEqual(c_lastErrorRunning, policy.GetLastError(), L"running before the corruption");
            Assert::IsFalse(policy.IsCompleted(), L"not completed before the corruption");
            break;

        case CorruptionPoint::AfterRecordedSuccess:
            sequence.Complete(first, 100, ctsIoPatternError::NoError, L"first payload");
            Assert::AreEqual(0u, policy.UpdateLastError(NO_ERROR), L"success recorded while running");
            break;

        case CorruptionPoint::AfterReset:
            Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), policy.UpdateLastError(WSAECONNRESET), L"reset on the payload");
            Assert::IsTrue(policy.IsCompleted(), L"failed by the reset");
            break;

        case CorruptionPoint::AfterTooFewBytes:
            sequence.Complete(first, 0, ctsIoPatternError::TooFewBytes, L"0-byte payload");
            Assert::AreEqual(c_lastErrorNoData, policy.GetLastError(), L"TooFewBytes recorded");
            break;

        case CorruptionPoint::AfterCompletedTransfer:
        {
            sequence.Complete(first, 100, ctsIoPatternError::NoError, L"first payload");
            const auto second = sequence.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv, true, 100, L"second payload");
            sequence.Complete(second, 100, ctsIoPatternError::NoError, L"second payload");
            if constexpr (server)
            {
                const auto message = sequence.Post(ctsIoPatternType::SendCompletion, ctsTaskAction::Send, false, c_completionMessageSize, L"completion message");
                sequence.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
            }
            else
            {
                const auto message = sequence.Post(ctsIoPatternType::RecvCompletion, ctsTaskAction::Recv, false, c_completionMessageSize, L"completion message");
                sequence.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
                const auto shutdown = sequence.Post(ctsIoPatternType::GracefulShutdown, ctsTaskAction::GracefulShutdown, false, 0, L"graceful shutdown");
                sequence.Complete(shutdown, 0, ctsIoPatternError::NoError, L"graceful shutdown");
            }
            const auto fin = sequence.Post(ctsIoPatternType::RequestFin, ctsTaskAction::Recv, false, c_completionMessageSize, L"FIN Recv");
            sequence.Complete(fin, 0, ctsIoPatternError::SuccessfullyCompleted, L"FIN");
            Assert::IsTrue(policy.IsCompleted(), L"completed before the corruption");
            Assert::AreEqual(0u, policy.GetLastError(), L"success before the corruption");
            break;
        }
    }

    policy.UpdateLastPatternError(ctsIoPatternError::CorruptedBytes);
    Assert::IsTrue(policy.IsCompleted(), L"completed after CorruptedBytes");
    Assert::AreEqual(ctsIoPatternType::NoIo, policy.GetNextPatternType(), L"no IO after CorruptedBytes");
    Assert::AreEqual(c_lastErrorCorrupted, policy.GetLastError(), L"last error after CorruptedBytes");

    // the corruption code is final: later results must not replace it
    Assert::AreEqual(c_lastErrorCorrupted, policy.UpdateLastError(NO_ERROR), L"UpdateLastError(0) after CorruptedBytes");
    Assert::AreEqual(c_lastErrorCorrupted, policy.UpdateLastError(WSAECONNRESET), L"UpdateLastError(reset) after CorruptedBytes");
    policy.UpdateLastPatternError(ctsIoPatternError::TooFewBytes);
    policy.UpdateLastPatternError(ctsIoPatternError::SuccessfullyCompleted);
    Assert::IsTrue(policy.IsCompleted(), L"still completed after later results");
    Assert::AreEqual(ctsIoPatternType::NoIo, policy.GetNextPatternType(), L"still no IO after later results");
    Assert::AreEqual(c_lastErrorCorrupted, policy.GetLastError(), L"corruption code kept after later results");
}

TEST_CLASS(ctsIOPatternProtocolPolicyUnitTest)
{
private:
    uint32_t m_zero = 0UL;
    uint32_t m_testError = 1UL;

    [[nodiscard]] std::unique_ptr<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>> InitClientGracefulShutdownTest(uint64_t testTransferSize) const
    {
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::GracefulShutdown;
        g_isListening = false;
        g_transferSize = testTransferSize;

        auto returnPattern(std::make_unique<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>>());
        Assert::IsFalse(returnPattern->IsCompleted());
        Assert::AreEqual(g_transferSize, returnPattern->GetMaxTransfer());
        Assert::AreEqual(g_transferSize, returnPattern->GetRemainingTransfer());
        return returnPattern;
    }

    [[nodiscard]] std::unique_ptr<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpServer>> InitServerGracefulShutdownTest(uint64_t testTransferSize) const
    {
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::GracefulShutdown;
        g_isListening = true;
        g_transferSize = testTransferSize;

        auto returnPattern(std::make_unique<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpServer>>());
        Assert::IsFalse(returnPattern->IsCompleted());
        Assert::AreEqual(g_transferSize, returnPattern->GetMaxTransfer());
        Assert::AreEqual(g_transferSize, returnPattern->GetRemainingTransfer());
        return returnPattern;
    }

    [[nodiscard]] std::unique_ptr<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>> InitClientHardShutdownTest(uint64_t testTransferSize) const
    {
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        g_isListening = false; // client-only
        g_transferSize = testTransferSize;

        auto returnPattern(std::make_unique<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>>());
        Assert::IsFalse(returnPattern->IsCompleted());
        Assert::AreEqual(g_transferSize, returnPattern->GetMaxTransfer());
        Assert::AreEqual(g_transferSize, returnPattern->GetRemainingTransfer());
        return returnPattern;
    }

    //
    // Private members to implement building out a ctsIOTask for each task
    //
    template <typename IoPattern>
    ctsTask RequestConnectionGuid(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern)
    {
        auto task = ioPattern->GetNextPatternType();
        if (g_isListening)
        {
            Assert::AreEqual(ctsIoPatternType::SendConnectionGuid, task);
        }
        else
        {
            Assert::AreEqual(ctsIoPatternType::RecvConnectionGuid, task);
        }

        ctsTask testTask;
        if (g_isListening)
        {
            testTask.m_ioAction = ctsTaskAction::Send;
        }
        else
        {
            testTask.m_ioAction = ctsTaskAction::Recv;
        }
        testTask.m_trackIo = false;
        testTask.m_bufferLength = ctsStatistics::ConnectionIdLength;

        ioPattern->NotifyNextTask(testTask);
        Assert::IsFalse(ioPattern->IsCompleted());

        return testTask;
    }

    template <typename IoPattern>
    ctsTask RequestMoreIo(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern, uint32_t bufferLength)
    {
        auto task = ioPattern->GetNextPatternType();
        Assert::AreEqual(ctsIoPatternType::MoreIo, task);

        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::Recv;
        testTask.m_trackIo = true;
        testTask.m_bufferLength = bufferLength;

        ioPattern->NotifyNextTask(testTask);
        Assert::IsFalse(ioPattern->IsCompleted());

        return testTask;
    }

    template <typename IoPattern>
    ctsTask RequestSendStatus(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern, _In_ uint32_t* statusBuffer)
    {
        // GetNextPatternType
        auto task = ioPattern->GetNextPatternType();
        Assert::AreEqual(ctsIoPatternType::SendCompletion, task);

        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::Send;
        testTask.m_trackIo = false;
        testTask.m_buffer = reinterpret_cast<char*>(statusBuffer);
        testTask.m_bufferLength = 4;

        // NotifyNextTask
        ioPattern->NotifyNextTask(testTask);
        Assert::IsFalse(ioPattern->IsCompleted());

        // should return NoIO since we are waiting on this task
        VerifyNoMoreIo(ioPattern);

        return testTask;
    }

    template <typename IoPattern>
    ctsTask RequestRecvStatus(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern, _In_ uint32_t* statusBuffer)
    {
        // GetNextPatternType
        auto task = ioPattern->GetNextPatternType();
        Assert::AreEqual(ctsIoPatternType::RecvCompletion, task);

        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::Recv;
        testTask.m_trackIo = false;
        // the server's completion message: legacy checks its content, not just its length (S:440-446)
        memcpy_s(statusBuffer, sizeof(*statusBuffer), c_completionMessage, c_completionMessageSize);
        testTask.m_buffer = reinterpret_cast<char*>(statusBuffer);
        testTask.m_bufferLength = 4;

        // NotifyNextTask
        ioPattern->NotifyNextTask(testTask);
        Assert::IsFalse(ioPattern->IsCompleted());

        // should return NoIO since we are waiting on this task
        VerifyNoMoreIo(ioPattern);

        return testTask;
    }

    template <typename IoPattern>
    ctsTask RequestFin(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern)
    {
        // GetNextPatternType
        auto task = ioPattern->GetNextPatternType();
        Assert::AreEqual(ctsIoPatternType::RequestFin, task);

        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::Recv;
        testTask.m_trackIo = false;
        testTask.m_bufferLength = 16;

        // NotifyNextTask
        ioPattern->NotifyNextTask(testTask);
        Assert::IsFalse(ioPattern->IsCompleted());

        // should return NoIO since we are waiting on this task
        VerifyNoMoreIo(ioPattern);

        return testTask;
    }

    template <typename IoPattern>
    ctsTask RequestGracefulShutdown(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern)
    {
        // GetNextPatternType
        auto task = ioPattern->GetNextPatternType();
        Assert::AreEqual(ctsIoPatternType::GracefulShutdown, task);

        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::GracefulShutdown;
        testTask.m_trackIo = false;
        testTask.m_bufferLength = 0;

        // NotifyNextTask
        ioPattern->NotifyNextTask(testTask);
        Assert::IsFalse(ioPattern->IsCompleted());

        // should return NoIO since we are waiting on this task
        VerifyNoMoreIo(ioPattern);

        return testTask;
    }

    template <typename IoPattern>
    ctsTask RequestHardShutdown(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern)
    {
        // GetNextPatternType
        auto task = ioPattern->GetNextPatternType();
        Assert::AreEqual(ctsIoPatternType::HardShutdown, task);

        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::HardShutdown;
        testTask.m_trackIo = false;
        testTask.m_bufferLength = 0;

        // NotifyNextTask
        ioPattern->NotifyNextTask(testTask);
        Assert::IsFalse(ioPattern->IsCompleted());

        // should return NoIO since we are waiting on this task
        VerifyNoMoreIo(ioPattern);

        return testTask;
    }

    template <typename IoPattern>
    void VerifyNoMoreIo(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern)
    {
        auto noIoTask = ioPattern->GetNextPatternType();
        Assert::AreEqual(ctsIoPatternType::NoIo, noIoTask);
    }

    template <typename IoPattern>
    void FailIoAndVerify(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern)
    {
        Assert::AreEqual(m_testError, ioPattern->UpdateLastError(m_testError));
        Assert::IsTrue(ioPattern->IsCompleted());
        Assert::AreEqual(m_testError, ioPattern->GetLastError());
        Assert::AreEqual(m_testError, ioPattern->UpdateLastError(NO_ERROR));
        Assert::AreEqual(m_testError, ioPattern->GetLastError());
    }

    // RD2D-1: UpdateLastError(0) latches success immediately, so it is only called at the completion tail (E:528-531);
    // while running the last error must read MAXINT
    template <typename IoPattern>
    void CompleteIoAndVerifySuccess(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern, ctsTask task, uint32_t bytes)
    {
        ioPattern->CompletedTask(task, bytes);
        if (ioPattern->IsCompleted())
        {
            ioPattern->UpdateLastError(NO_ERROR);
            Assert::AreEqual(m_zero, ioPattern->GetLastError());
        }
        else
        {
            Assert::AreEqual(c_lastErrorRunning, ioPattern->GetLastError());
        }
    }

    template <typename IoPattern>
    void RequestAndCompleteConnectionGuid(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern)
    {
        ctsTask testTask = RequestConnectionGuid(ioPattern);
        ioPattern->CompletedTask(testTask, ctsStatistics::ConnectionIdLength);
        Assert::AreEqual(c_lastErrorRunning, ioPattern->GetLastError());
        Assert::IsFalse(ioPattern->IsCompleted());
    }

public:
    TEST_METHOD_INITIALIZE(ResetState)
    {
        ResetProtocolTestState();
    }

    // name coexistence: the legacy names and the policy's names can be used together in one TU. Since 2d the policy
    // includes the legacy header itself (U1), so this no longer shows that the headers can be included independently.
    TEST_METHOD(LegacyIoPatternStateCoexistsWithProtocolPolicy)
    {
        static_assert(!std::is_same_v<ctsTraffic::ctsIoPatternType, ctsTraffic::details::pattern::ctsIoPatternType>);
        static_assert(std::is_same_v<decltype(std::declval<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>&>().CompletedTask(std::declval<const ctsTask&>(), 0u)), ctsTraffic::ctsIoPatternError>);
        static_assert(std::is_same_v<decltype(ctsTraffic::c_statusErrorNotAllDataTransferred), const int>);
        static_assert(ctsTraffic::c_statusIoRunning == MAXINT);
        static_assert(ctsTraffic::c_statusErrorNotAllDataTransferred == MAXINT - 1);

        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::GracefulShutdown;
        g_isListening = false;
        g_transferSize = 100;

        ctsIoPatternState legacyState;
        ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient> policy;
        Assert::AreEqual(g_transferSize, legacyState.GetMaxTransfer());
        Assert::AreEqual(g_transferSize, policy.GetMaxTransfer());

        Assert::IsTrue(ctsTraffic::ctsIoPatternType::RecvConnectionId == legacyState.GetNextPatternType());
        Assert::IsTrue(ctsTraffic::details::pattern::ctsIoPatternType::RecvConnectionGuid == policy.GetNextPatternType());
    }

    //
    // 2d tests (plan D1-D13) that need only the policy and legacy ctsIoPatternState (oracle a). The completion
    // routing tests (D2-D6, D8-D13) run against the composed engine in MSTest\ctsIOPatternTcpUnitTest (batch 4).
    //
    TEST_METHOD(D1_LastErrorIsRunningBeforeAnyCompletion)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        Assert::AreEqual(c_lastErrorRunning, ctsIoPattern::MakeIoPattern()->GetLastPatternError(), L"legacy client");
        Assert::AreEqual(c_lastErrorRunning, ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>().GetLastError(), L"policy client");

        ConfigureLockstep(true, ctsConfig::IoPatternType::Pull, 100, 100);
        Assert::AreEqual(c_lastErrorRunning, ctsIoPattern::MakeIoPattern()->GetLastPatternError(), L"legacy server");
        Assert::AreEqual(c_lastErrorRunning, ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpServer>().GetLastError(), L"policy server");
    }

    // policy only: legacy UpdateLastError/UpdateLastPatternError are protected (Eh:344, Eh:367); the engine-level
    // D3 scenario is in the ctsIOPatternTcp tests
    TEST_METHOD(D6_ProtocolErrorIsNotOverwrittenBySuccess)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        PolicyOnlySequence<ctsIoPatternProtocolTcpClient> sequence;
        const auto id = sequence.Post(ctsIoPatternType::RecvConnectionGuid, ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength, L"connection ID");
        sequence.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
        const auto payload = sequence.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv, true, 100, L"payload");
        sequence.Complete(payload, 0, ctsIoPatternError::TooFewBytes, L"0-byte payload Recv");

        auto& policy = sequence.Policy();
        Assert::AreEqual(c_lastErrorNoData, policy.GetLastError(), L"after the 0-byte payload Recv");
        Assert::AreEqual(c_lastErrorNoData, policy.UpdateLastError(NO_ERROR));
        policy.UpdateLastPatternError(ctsIoPatternError::SuccessfullyCompleted);
        Assert::AreEqual(c_lastErrorNoData, policy.GetLastError());
    }

    TEST_METHOD(D7_CompletedTaskMatchesLegacyStateOnTheClientGracefulPath)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 100, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::GracefulShutdown, .m_trackIo = false, .m_postedLength = 0, .m_completedBytes = 0, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = 0, .m_expected = ctsIoPatternError::SuccessfullyCompleted}});
    }

    TEST_METHOD(D7_CompletedTaskMatchesLegacyStateOnTheClientHardPath)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 100, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::HardShutdown, .m_trackIo = false, .m_postedLength = 0, .m_completedBytes = 0, .m_expected = ctsIoPatternError::SuccessfullyCompleted}});
    }

    TEST_METHOD(D7_CompletedTaskMatchesLegacyStateOnTheServerPath)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpServer>({
            {.m_action = ctsTaskAction::Send, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 100, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Send, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = 0, .m_expected = ctsIoPatternError::SuccessfullyCompleted}});
    }

    TEST_METHOD(D7_CompletedTaskMatchesLegacyStateOnProtocolErrors)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        // a short connection ID (S:310-318)
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = 1, .m_expected = ctsIoPatternError::TooFewBytes}});
        // a 0-byte payload before the transfer is complete (S:359-370)
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 0, .m_expected = ctsIoPatternError::TooFewBytes}});
        // bytes on the FIN Recv (S:466-471)
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 100, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::GracefulShutdown, .m_trackIo = false, .m_postedLength = 0, .m_completedBytes = 0, .m_expected = ctsIoPatternError::NoError},
            {.m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = 1, .m_expected = ctsIoPatternError::TooManyBytes}});
    }

    //
    // 2e T-tests (plan section 2e). Expectations are hard-coded from legacy and checked against legacy S (oracle a,
    // StateLockstep) before the policy; the legacy engine comparisons (oracle b) are in MSTest\ctsIOPatternTcpUnitTest.
    // U7: only observable outcomes are asserted (IO types, bytes, last error, IsCompleted, no fail-fast).
    //

    // T3: S:440-446 compares the completion message's content
    TEST_METHOD(T3_ClientCompletionMessageWithWrongContentFails)
    {
        AssertClientCompletionMessageFails("DONX", c_completionMessageSize);
    }

    // T4: S:432-438 checks the completion message's length before its content
    TEST_METHOD(T4_ClientCompletionMessageWithWrongLengthFails)
    {
        AssertClientCompletionMessageFails("DONE", 3);
        AssertClientCompletionMessageFails("DONE", 5);
    }

    // T5c: only those three statuses, and only on the server (S:279-285); anything else fails (S:287-289)
    TEST_METHOD(T5c_ServerNetResetOnTheFinRecvFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state;
            [[maybe_unused]] const auto fin = StateServerToRequestFin(state);
            state.Fail(WSAENETRESET, L"oracle (a): WSAENETRESET on the FIN Recv");
            state.AssertCompleted(true, L"oracle (a): completed");
            state.Next(ctsIoPatternType::NoIo, L"oracle (a): no IO after the failure");
        }

    }

    TEST_METHOD(T5c_ClientConnResetOnTheFinRecvFails)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpClient> state;
            [[maybe_unused]] const auto fin = StateClientToRequestFin(state);
            state.Fail(WSAECONNRESET, L"oracle (a): WSAECONNRESET on the client's FIN Recv");
            state.AssertCompleted(true, L"oracle (a): completed");
            state.Next(ctsIoPatternType::NoIo, L"oracle (a): no IO after the failure");
        }

    }

    // T6: the server tolerates a reset only in RequestFin (S:281): a reset on a payload Recv fails (S:287-289)
    TEST_METHOD(T6_ServerConnResetOnAPayloadRecvFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 200, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state;
            state.Next(ctsIoPatternType::SendConnectionGuid, L"oracle (a): connection ID");
            const auto id = state.Post(ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength);
            state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"oracle (a): connection ID");
            state.Next(ctsIoPatternType::MoreIo, L"oracle (a): payload");
            [[maybe_unused]] const auto payload = state.Post(ctsTaskAction::Recv, true, 100);
            state.Fail(WSAECONNRESET, L"oracle (a): reset on the payload Recv");
            state.AssertCompleted(true, L"oracle (a): completed");
        }

    }

    // T6: ... and a reset on the completion message Send fails (S:287-289; E:431-433 records it)
    TEST_METHOD(T6_ServerConnResetOnTheCompletionMessageSendFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state;
            StateThroughPayload(state, true);
            state.Next(ctsIoPatternType::SendCompletion, L"oracle (a): completion message");
            [[maybe_unused]] const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
            state.Fail(WSAECONNRESET, L"oracle (a): reset on the completion message Send");
            state.AssertCompleted(true, L"oracle (a): completed");
            state.Next(ctsIoPatternType::NoIo, L"oracle (a): no FIN Recv after the failure");
        }

    }

    // T7: the IO each role asks for, step by step, including NoIo while a control step or the full transfer is in
    // flight (S:173-178, S:206-210); the test posts two overlapping 100-byte payload IOs itself (StateLockstep drives S
    // and the policy directly, so PrePostRecvs, reset to 1, does not apply)
    TEST_METHOD(T7_ClientGracefulAsksForTheLegacyIoSequence)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        RunIoSequence<ctsIoPatternProtocolTcpClient>(false, false);
    }

    TEST_METHOD(T7_ClientHardAsksForTheLegacyIoSequence)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        RunIoSequence<ctsIoPatternProtocolTcpClient>(false, true);
    }

    TEST_METHOD(T7_ServerAsksForTheLegacyIoSequence)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 200, 100);
        RunIoSequence<ctsIoPatternProtocolTcpServer>(true, false);
    }

    // T8 (Q6): the role comes from the template tag, not from ctsConfig::IsListening() at run time. Policy only:
    // legacy has no compile-time role, and the expectations are the legacy server/client sequences (S:183-195, S:279-285)
    TEST_METHOD(T8_ServerPolicyIsAServerWhateverIsListeningSays)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Push, 100, 100);
        ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpServer> policy;
        char message[] = "DONE";
        ctsTask task;
        task.m_buffer = message;

        Assert::AreEqual(ctsIoPatternType::SendConnectionGuid, policy.GetNextPatternType());
        task.m_ioAction = ctsTaskAction::Send;
        task.m_trackIo = false;
        task.m_bufferLength = ctsStatistics::ConnectionIdLength;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, ctsStatistics::ConnectionIdLength));

        Assert::AreEqual(ctsIoPatternType::MoreIo, policy.GetNextPatternType());
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_trackIo = true;
        task.m_bufferLength = 100;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, 100));

        Assert::AreEqual(ctsIoPatternType::SendCompletion, policy.GetNextPatternType());
        task.m_ioAction = ctsTaskAction::Send;
        task.m_trackIo = false;
        task.m_bufferLength = c_completionMessageSize;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, c_completionMessageSize));

        Assert::AreEqual(ctsIoPatternType::RequestFin, policy.GetNextPatternType());
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferType = ctsTask::BufferType::Static;
        policy.NotifyNextTask(task);
        // a reset on the FIN Recv is the server's tolerated case: completed with last error 0
        Assert::AreEqual(0u, policy.UpdateLastError(WSAECONNRESET));
        Assert::IsTrue(policy.IsCompleted());
        Assert::AreEqual(0u, policy.GetLastError());
    }

    TEST_METHOD(T8_ClientPolicyIsAClientWhateverIsListeningSays)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Pull, 100, 100);
        ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient> policy;
        char message[] = "DONE";
        ctsTask task;
        task.m_buffer = message;

        Assert::AreEqual(ctsIoPatternType::RecvConnectionGuid, policy.GetNextPatternType());
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_trackIo = false;
        task.m_bufferLength = ctsStatistics::ConnectionIdLength;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, ctsStatistics::ConnectionIdLength));

        Assert::AreEqual(ctsIoPatternType::MoreIo, policy.GetNextPatternType());
        task.m_trackIo = true;
        task.m_bufferLength = 100;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, 100));

        Assert::AreEqual(ctsIoPatternType::RecvCompletion, policy.GetNextPatternType());
        task.m_trackIo = false;
        task.m_bufferLength = c_completionMessageSize;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, c_completionMessageSize));

        Assert::AreEqual(ctsIoPatternType::GracefulShutdown, policy.GetNextPatternType());
        task.m_ioAction = ctsTaskAction::GracefulShutdown;
        task.m_bufferLength = 0;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, 0));

        Assert::AreEqual(ctsIoPatternType::RequestFin, policy.GetNextPatternType());
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferLength = c_completionMessageSize;
        policy.NotifyNextTask(task);
        // a client does not tolerate a reset on its FIN Recv
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), policy.UpdateLastError(WSAECONNRESET));
        Assert::IsTrue(policy.IsCompleted());
    }

    // T9: the first error is kept (Eh:346-363): later errors and a later success do not replace it
    TEST_METHOD(T9_FirstIoErrorIsKept)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Push, 200, 100);
        {
            ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient> policy;
            Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), policy.UpdateLastError(WSAECONNRESET));
            Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), policy.UpdateLastError(WSAECONNABORTED));
            Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), policy.UpdateLastError(NO_ERROR));
            Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), policy.GetLastError());
        }
    }

    // T9b (U3): failed completions that arrive after a successful transfer change nothing (Eh:346: the last error is
    // no longer running) and do not fail fast; the completion message (E:425-433) and a payload Send (E:441-458).
    // Policy only: completing a task twice through the composed engine returns its buffer lease twice, which fails fast.
    // Both late completions reach the policy as UpdateLastError(status) only.
    TEST_METHOD(T9b_LateFailedCompletionsAfterSuccessChangeNothing)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Push, 100, 100);
        PolicyOnlySequence<ctsIoPatternProtocolTcpClient> sequence;
        const auto id = sequence.Post(ctsIoPatternType::RecvConnectionGuid, ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength, L"connection ID");
        sequence.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
        const auto payload = sequence.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Send, true, 100, L"payload Send");
        sequence.Complete(payload, 100, ctsIoPatternError::NoError, L"payload Send");
        const auto message = sequence.Post(ctsIoPatternType::RecvCompletion, ctsTaskAction::Recv, false, c_completionMessageSize, L"completion message");
        sequence.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
        const auto shutdown = sequence.Post(ctsIoPatternType::GracefulShutdown, ctsTaskAction::GracefulShutdown, false, 0, L"graceful shutdown");
        sequence.Complete(shutdown, 0, ctsIoPatternError::NoError, L"graceful shutdown");
        const auto fin = sequence.Post(ctsIoPatternType::RequestFin, ctsTaskAction::Recv, false, c_completionMessageSize, L"FIN Recv");
        sequence.Complete(fin, 0, ctsIoPatternError::SuccessfullyCompleted, L"FIN");

        auto& policy = sequence.Policy();
        Assert::IsTrue(policy.IsCompleted());
        // the engine's completion tail (E:528-531)
        Assert::AreEqual(0u, policy.UpdateLastError(NO_ERROR), L"after the FIN");

        Assert::AreEqual(0u, policy.UpdateLastError(WSAECONNRESET), L"after a late failed completion message Recv");
        Assert::AreEqual(0u, policy.UpdateLastError(WSAECONNABORTED), L"after a late failed payload Send");
        Assert::AreEqual(0u, policy.GetLastError());
        Assert::IsTrue(policy.IsCompleted(), L"still completed");
        Assert::AreEqual(ctsIoPatternType::NoIo, policy.GetNextPatternType(), L"no IO after completion");
    }

    // T10: a canceled payload IO fails the transfer with ERROR_OPERATION_ABORTED (S:287-289, Eh:358-361)
    TEST_METHOD(T10_CanceledPayloadRecvFails)
    {
        AssertCanceledPayloadFails(ctsConfig::IoPatternType::Pull, ctsTaskAction::Recv);
    }

    TEST_METHOD(T10_CanceledPayloadSendFails)
    {
        AssertCanceledPayloadFails(ctsConfig::IoPatternType::Push, ctsTaskAction::Send);
    }

    // T11: server protocol errors (the client ones are D3/D4/D7): a short connection ID (S:310-318)
    TEST_METHOD(T11_ServerShortConnectionIdFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state;
            state.Next(ctsIoPatternType::SendConnectionGuid, L"oracle (a): connection ID");
            const auto id = state.Post(ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength);
            state.Complete(id, 5, ctsIoPatternError::TooFewBytes, L"oracle (a): short connection ID");
            state.AssertCompleted(true, L"oracle (a): completed");
            state.Next(ctsIoPatternType::NoIo, L"oracle (a): no IO after the failure");
        }

    }

    // T11: a 0-byte server payload Recv before the end (S:359-370)
    TEST_METHOD(T11_ServerZeroBytePayloadFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 200, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state;
            state.Next(ctsIoPatternType::SendConnectionGuid, L"oracle (a): connection ID");
            const auto id = state.Post(ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength);
            state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"oracle (a): connection ID");
            state.Next(ctsIoPatternType::MoreIo, L"oracle (a): payload");
            const auto payload = state.Post(ctsTaskAction::Recv, true, 100);
            state.Complete(payload, 0, ctsIoPatternError::TooFewBytes, L"oracle (a): 0-byte payload");
            state.AssertCompleted(true, L"oracle (a): completed");
        }

    }

    // T11: bytes on the server's FIN Recv (S:401-405)
    TEST_METHOD(T11_ServerBytesOnTheFinRecvFail)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state;
            const auto fin = StateServerToRequestFin(state);
            state.Complete(fin, 1, ctsIoPatternError::TooManyBytes, L"oracle (a): 1 byte on the FIN Recv");
            state.AssertCompleted(true, L"oracle (a): completed");
        }

    }

    // T11: more payload than the transfer, both roles (S:492-501); oracle (a) only, the engine never posts past the end
    TEST_METHOD(T11_TooManyPayloadBytesFail)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state;
            state.Next(ctsIoPatternType::SendConnectionGuid, L"server connection ID");
            const auto id = state.Post(ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength);
            state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"server connection ID");
            state.Next(ctsIoPatternType::MoreIo, L"server payload");
            const auto payload = state.Post(ctsTaskAction::Recv, true, 150);
            state.Complete(payload, 150, ctsIoPatternError::TooManyBytes, L"server: 150 of 100 bytes");
            state.AssertCompleted(true, L"server completed");
        }

        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        StateLockstep<ctsIoPatternProtocolTcpClient> state;
        state.Next(ctsIoPatternType::RecvConnectionGuid, L"client connection ID");
        const auto id = state.Post(ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
        state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"client connection ID");
        state.Next(ctsIoPatternType::MoreIo, L"client payload");
        const auto payload = state.Post(ctsTaskAction::Recv, true, 150);
        state.Complete(payload, 150, ctsIoPatternError::TooManyBytes, L"client: 150 of 100 bytes");
        state.AssertCompleted(true, L"client completed");
    }

    // T11: CompletedTask after a protocol failure reports ErrorIoFailed (S:297-301)
    TEST_METHOD(T11_CompletedTaskAfterAFailureReportsErrorIoFailed)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        StateLockstep<ctsIoPatternProtocolTcpClient> state;
        state.Next(ctsIoPatternType::RecvConnectionGuid, L"connection ID");
        const auto id = state.Post(ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
        state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
        state.Next(ctsIoPatternType::MoreIo, L"first payload");
        const auto first = state.Post(ctsTaskAction::Recv, true, 100);
        state.Next(ctsIoPatternType::MoreIo, L"second payload");
        const auto second = state.Post(ctsTaskAction::Recv, true, 100);
        state.Complete(first, 0, ctsIoPatternError::TooFewBytes, L"0-byte first payload");
        state.Complete(second, 100, ctsIoPatternError::ErrorIoFailed, L"second payload after the failure");
        state.AssertCompleted(true, L"completed");
    }

    // T12/T13: the server's completion message Send is not length-checked (S:393-397): any count moves to RequestFin
    TEST_METHOD(T12_ServerCompletionMessageSendOfZeroBytesAdvances)
    {
        AssertServerCompletionMessageSendAdvances(0);
    }

    TEST_METHOD(T13_ServerCompletionMessageSendOfAnyLengthAdvances)
    {
        AssertServerCompletionMessageSendAdvances(1);
        AssertServerCompletionMessageSendAdvances(3);
        AssertServerCompletionMessageSendAdvances(c_completionMessageSize);
    }

    // T14: a failing CompletedTask completes the transfer even after UpdateLastError(0) while running
    TEST_METHOD(T14_ClientFailedCompletedTaskCompletesAfterARecordedSuccess)
    {
        AssertFailedCompletedTaskFailsAfterSuccessWasRecorded<ctsIoPatternProtocolTcpClient>(false, true);
        AssertFailedCompletedTaskFailsAfterSuccessWasRecorded<ctsIoPatternProtocolTcpClient>(false, false);
    }

    TEST_METHOD(T14_ServerFailedCompletedTaskCompletesAfterARecordedSuccess)
    {
        AssertFailedCompletedTaskFailsAfterSuccessWasRecorded<ctsIoPatternProtocolTcpServer>(true, true);
        AssertFailedCompletedTaskFailsAfterSuccessWasRecorded<ctsIoPatternProtocolTcpServer>(true, false);
    }

    // T14: bytes on the FIN Recv (TooManyBytes) complete the transfer even after UpdateLastError(0) while running
    TEST_METHOD(T14_BytesOnTheFinRecvCompleteAfterARecordedSuccess)
    {
        AssertBytesOnTheFinFailAfterSuccessWasRecorded<ctsIoPatternProtocolTcpClient>();
        AssertBytesOnTheFinFailAfterSuccessWasRecorded<ctsIoPatternProtocolTcpServer>();
    }

    //
    // IsCurrentStateMoreIo (batch 3+4): the engine reads it before each completion to decide whether the task goes
    // back to the Pattern policy (ctsIOPattern.cpp:367). Checked step by step against legacy ctsIoPatternState.
    //
    template <typename Role>
    static void AssertMoreIoThroughTheTransfer(bool server, bool hard)
    {
        StateLockstep<Role> state;
        state.AssertMoreIo(false, L"initialized");
        state.Next(server ? ctsIoPatternType::SendConnectionGuid : ctsIoPatternType::RecvConnectionGuid, L"connection ID");
        const auto id = state.Post(server ? ctsTaskAction::Send : ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
        state.AssertMoreIo(false, L"connection ID in flight");
        state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
        state.AssertMoreIo(false, L"connection ID completed: MoreIo starts at the next GetNextPatternType");

        state.Next(ctsIoPatternType::MoreIo, L"first payload");
        state.AssertMoreIo(true, L"first payload requested");
        const auto first = state.Post(ctsTaskAction::Recv, true, 100);
        state.Next(ctsIoPatternType::MoreIo, L"second payload");
        const auto second = state.Post(ctsTaskAction::Recv, true, 100);
        state.Next(ctsIoPatternType::NoIo, L"whole transfer in flight");
        state.AssertMoreIo(true, L"whole transfer in flight");
        state.Complete(first, 100, ctsIoPatternError::NoError, L"first payload");
        state.AssertMoreIo(true, L"second payload still in flight");
        state.Complete(second, 100, ctsIoPatternError::NoError, L"second payload");
        state.AssertMoreIo(false, L"transfer confirmed: the protocol moved past MoreIo");

        if (server)
        {
            state.Next(ctsIoPatternType::SendCompletion, L"completion message");
            const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
            state.AssertMoreIo(false, L"completion message in flight");
            state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
        }
        else
        {
            state.Next(ctsIoPatternType::RecvCompletion, L"completion message");
            const auto message = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
            state.AssertMoreIo(false, L"completion message in flight");
            state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
            if (hard)
            {
                state.Next(ctsIoPatternType::HardShutdown, L"hard shutdown");
                const auto shutdown = state.Post(ctsTaskAction::HardShutdown, false, 0);
                state.AssertMoreIo(false, L"hard shutdown in flight");
                state.Complete(shutdown, 0, ctsIoPatternError::SuccessfullyCompleted, L"hard shutdown");
                state.AssertMoreIo(false, L"completed");
                return;
            }
            state.Next(ctsIoPatternType::GracefulShutdown, L"graceful shutdown");
            const auto shutdown = state.Post(ctsTaskAction::GracefulShutdown, false, 0);
            state.AssertMoreIo(false, L"graceful shutdown in flight");
            state.Complete(shutdown, 0, ctsIoPatternError::NoError, L"graceful shutdown");
        }

        state.Next(ctsIoPatternType::RequestFin, L"FIN Recv");
        const auto fin = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
        state.AssertMoreIo(false, L"FIN Recv in flight");
        state.Complete(fin, 0, ctsIoPatternError::SuccessfullyCompleted, L"FIN");
        state.AssertMoreIo(false, L"completed");
    }

    TEST_METHOD(IsCurrentStateMoreIo_ClientGracefulMatchesLegacyState)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        AssertMoreIoThroughTheTransfer<ctsIoPatternProtocolTcpClient>(false, false);
    }

    TEST_METHOD(IsCurrentStateMoreIo_ClientHardMatchesLegacyState)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        AssertMoreIoThroughTheTransfer<ctsIoPatternProtocolTcpClient>(false, true);
    }

    TEST_METHOD(IsCurrentStateMoreIo_ServerMatchesLegacyState)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 200, 100);
        AssertMoreIoThroughTheTransfer<ctsIoPatternProtocolTcpServer>(true, false);
    }

    // a failure mid-transfer leaves MoreIo: an IO error (S:286-289) and a failing CompletedTask (S:359-370)
    TEST_METHOD(IsCurrentStateMoreIo_IsFalseAfterAFailure)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpClient> state;
            state.Next(ctsIoPatternType::RecvConnectionGuid, L"connection ID");
            const auto id = state.Post(ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
            state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
            state.Next(ctsIoPatternType::MoreIo, L"payload");
            [[maybe_unused]] const auto payload = state.Post(ctsTaskAction::Recv, true, 100);
            state.AssertMoreIo(true, L"payload in flight");
            state.Fail(WSAECONNRESET, L"reset payload");
            state.AssertMoreIo(false, L"after the reset");
        }
        {
            StateLockstep<ctsIoPatternProtocolTcpClient> state;
            state.Next(ctsIoPatternType::RecvConnectionGuid, L"connection ID");
            const auto id = state.Post(ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength);
            state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
            state.Next(ctsIoPatternType::MoreIo, L"payload");
            const auto payload = state.Post(ctsTaskAction::Recv, true, 100);
            state.Complete(payload, 0, ctsIoPatternError::TooFewBytes, L"0-byte payload");
            state.AssertMoreIo(false, L"after TooFewBytes");
        }
    }

    //
    // U8 tests: POLICY ONLY (an intended difference from legacy). CorruptedBytes always fails the connection with
    // c_statusErrorDataDidNotMatchBitPattern, overriding a recorded success or an earlier error, in every state.
    //
    TEST_METHOD(U8_CorruptedBytesWhileRunningFails)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::Running);
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::Running);
    }

    TEST_METHOD(U8_CorruptedBytesOverridesARecordedSuccess)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::AfterRecordedSuccess);
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::AfterRecordedSuccess);
    }

    TEST_METHOD(U8_CorruptedBytesOverridesAnEarlierError)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::AfterReset);
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::AfterReset);
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::AfterTooFewBytes);
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::AfterTooFewBytes);
    }

    TEST_METHOD(U8_CorruptedBytesAfterCompletedTransferFails)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::AfterCompletedTransfer);
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::AfterCompletedTransfer);
    }


    TEST_METHOD(GracefulShutdownSetMaxTransfer)
    {
	    constexpr uint64_t testTransferSize(100);

        const auto testPattern = InitClientGracefulShutdownTest(250);
        Assert::AreEqual(g_transferSize, testPattern->GetMaxTransfer());
        Assert::AreEqual(250ull, testPattern->GetRemainingTransfer());

        testPattern->SetMaxTransfer(testTransferSize);
        Assert::AreEqual(testTransferSize, testPattern->GetMaxTransfer());
        Assert::AreEqual(testTransferSize, testPattern->GetRemainingTransfer());
    }

    TEST_METHOD(HardShutdownSetMaxTransfer)
    {
	    constexpr uint64_t testTransferSize(100);

        const auto testPattern = InitClientHardShutdownTest(250);
        Assert::AreEqual(g_transferSize, testPattern->GetMaxTransfer());
        Assert::AreEqual(250ull, testPattern->GetRemainingTransfer());

        testPattern->SetMaxTransfer(testTransferSize);
        Assert::AreEqual(testTransferSize, testPattern->GetMaxTransfer());
        Assert::AreEqual(testTransferSize, testPattern->GetRemainingTransfer());
    }

    TEST_METHOD(TCPServerShutdownSetMaxTransfer)
    {
	    constexpr uint64_t testTransferSize(100);

        const auto testPattern = InitServerGracefulShutdownTest(250);
        Assert::AreEqual(g_transferSize, testPattern->GetMaxTransfer());
        Assert::AreEqual(250ull, testPattern->GetRemainingTransfer());

        testPattern->SetMaxTransfer(testTransferSize);
        Assert::AreEqual(testTransferSize, testPattern->GetMaxTransfer());
        Assert::AreEqual(testTransferSize, testPattern->GetRemainingTransfer());
    }


    TEST_METHOD(SuccessfullySendConnectionGuid)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, ctsStatistics::ConnectionIdLength);
        Assert::IsFalse(testPattern->IsCompleted());
    }

    TEST_METHOD(FailedSendConnectionGuid)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        [[maybe_unused]] ctsTask testTask = RequestConnectionGuid(testPattern);
        FailIoAndVerify(testPattern);
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownSuccessfullyReceiveConnectionGuid)
    {
        auto testPattern = InitClientGracefulShutdownTest(250);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, ctsStatistics::ConnectionIdLength);
        Assert::IsFalse(testPattern->IsCompleted());
    }

    TEST_METHOD(HardShutdownSuccessfullyReceiveConnectionGuid)
    {
        auto testPattern = InitClientHardShutdownTest(250);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, ctsStatistics::ConnectionIdLength);
        Assert::IsFalse(testPattern->IsCompleted());
    }

    TEST_METHOD(GracefulShutdownFailedReceiveConnectionGuid)
    {
        auto testPattern = InitClientGracefulShutdownTest(250);
        [[maybe_unused]] ctsTask testTask = RequestConnectionGuid(testPattern);
        FailIoAndVerify(testPattern);
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownFailedReceiveConnectionGuid)
    {
        auto testPattern = InitClientHardShutdownTest(250);
        [[maybe_unused]] ctsTask testTask = RequestConnectionGuid(testPattern);
        FailIoAndVerify(testPattern);
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownContinueIoAfterFailure)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);
        FailIoAndVerify(testPattern);
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
    }

    TEST_METHOD(HardShutdownContinueIoAfterFailure)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);
        FailIoAndVerify(testPattern);
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
    }

    TEST_METHOD(GracefulShutdownReceivedTooFewBytesForConnectionGuid)
    {
        auto testPattern = InitClientGracefulShutdownTest(250);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, ctsStatistics::ConnectionIdLength - 1);
        Assert::AreEqual(c_lastErrorNoGuid, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownReceivedTooFewBytesForConnectionGuid)
    {
        auto testPattern = InitClientHardShutdownTest(250);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, ctsStatistics::ConnectionIdLength - 1);
        Assert::AreEqual(c_lastErrorNoGuid, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownReceivedZeroBytes)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorNoGuid, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownReceivedZeroBytes)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorNoGuid, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownReceivedZeroBytesAfterConnectionGuid)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorNoData, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownReceivedZeroBytesAfterConnectionGuid)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorNoData, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerShutdownReceivedZeroBytesAfterConnectionGuid)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorNoData, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownClientFailIo)
    {
        auto testPattern = InitClientGracefulShutdownTest(250);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 50);
        FailIoAndVerify(testPattern);
        testPattern->CompletedTask(testTask, 50);
        Assert::AreEqual(m_testError, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(m_testError, testPattern->UpdateLastError(m_testError));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownClientFailIo)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 50);
        FailIoAndVerify(testPattern);
        testPattern->CompletedTask(testTask, 50);
        Assert::AreEqual(m_testError, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(m_testError, testPattern->UpdateLastError(m_testError));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerFailIo)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 50);
        FailIoAndVerify(testPattern);
        testPattern->CompletedTask(testTask, 50);
        Assert::AreEqual(m_testError, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(m_testError, testPattern->UpdateLastError(m_testError));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownClientFailTooManyBytes)
    {
        auto testPattern = InitClientGracefulShutdownTest(150);
        RequestAndCompleteConnectionGuid(testPattern);

        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());

        testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 100);
        Assert::AreEqual(c_lastErrorTooMany, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooMany, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownClientFailTooManyBytes)
    {
        auto testPattern = InitClientHardShutdownTest(150);
        RequestAndCompleteConnectionGuid(testPattern);

        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());

        testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 100);
        Assert::AreEqual(c_lastErrorTooMany, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooMany, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerFailTooManyBytes)
    {
        auto testPattern = InitServerGracefulShutdownTest(150);
        RequestAndCompleteConnectionGuid(testPattern);

        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());

        testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 100);
        Assert::AreEqual(c_lastErrorTooMany, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooMany, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownClientFailTooFewBytes)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // 2 IO tasks - completing too few bytes
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 50); // only 50 of 100 bytes
        Assert::IsFalse(testPattern->IsCompleted());

        testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0); // complete zero bytes - indicating FIN
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooFew, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownClientFailTooFewBytes)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // 2 IO tasks - completing too few bytes
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 50); // only 50 of 100 bytes
        Assert::IsFalse(testPattern->IsCompleted());

        testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0); // complete zero bytes - indicating FIN
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooFew, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerFailTooFewBytes)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // 2 IO tasks - completing too few bytes
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 50); // only 50 of 100 bytes

        testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0); // complete zero bytes - indicating FIN
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooFew, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }


    TEST_METHOD(GracefulShutdownClientFailFinalStatusTooFewBytes)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Recv server status (should be 4 bytes - only completing 2)
        uint32_t status_code = m_zero;
        testTask = RequestRecvStatus(testPattern, &status_code);
        testPattern->CompletedTask(testTask, 2);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooFew, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownClientFailFinalStatusTooFewBytes)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Recv server status (should be 4 bytes - only completing 2)
        uint32_t status_code = m_zero;
        testTask = RequestRecvStatus(testPattern, &status_code);
        testPattern->CompletedTask(testTask, 2);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooFew, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownClientFailFinalStatusZeroBytes)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Recv server status (should be 4 bytes - completing 0 - as in a FIN)
        uint32_t status_code = m_zero;
        testTask = RequestRecvStatus(testPattern, &status_code);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooFew, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownClientFailFinalStatusZeroBytes)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Recv server status (should be 4 bytes - only completing 0 - as in a FIN)
        uint32_t status_code = m_zero;
        testTask = RequestRecvStatus(testPattern, &status_code);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::AreEqual(c_lastErrorTooFew, testPattern->UpdateLastError(m_zero));
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(Client_GracefulShutdown_FINFailedTooManyBytes)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Recv server status (4 bytes)
        uint32_t status_code = m_zero;
        testTask = RequestRecvStatus(testPattern, &status_code);
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Shutdown (0 byte FIN)
        testTask = RequestGracefulShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN 
        testTask = RequestFin(testPattern);
        testPattern->CompletedTask(testTask, 1);
        Assert::AreEqual(c_lastErrorTooMany, testPattern->GetLastError());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(c_lastErrorTooMany, testPattern->UpdateLastError(m_zero));
        VerifyNoMoreIo(testPattern);

        // No FIN test for HardShutdown - since HardShutdown just sends a RST
    }

    TEST_METHOD(TCPServerFINFailedTooManyBytes)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Send status to client
        uint32_t status = m_zero;
        testTask = RequestSendStatus(testPattern, &status);
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task
        testTask = RequestFin(testPattern);
        testPattern->CompletedTask(testTask, 1);
        Assert::AreEqual(c_lastErrorTooMany, testPattern->GetLastError());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(c_lastErrorTooMany, testPattern->UpdateLastError(m_zero));
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownClientSingleIo)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Receive server status
        uint32_t status = m_zero;
        testTask = RequestRecvStatus(testPattern, &status);
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Shutdown Task
        testTask = RequestGracefulShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task
        testTask = RequestFin(testPattern);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownClientSingleIo)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Receive server status
        uint32_t status = m_zero;
        testTask = RequestRecvStatus(testPattern, &status);
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Shutdown Task
        testTask = RequestHardShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerSingleIo_FIN)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Send status to client
        uint32_t status = m_zero;
        testTask = RequestSendStatus(testPattern, &status);
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task
        testTask = RequestFin(testPattern);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerSingleIo_RST_connreset)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Send status to client
        uint32_t status = m_zero;
        testTask = RequestSendStatus(testPattern, &status);
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task - but that fails with WSAECONNRESET - which is OK if the client wanted to RST instead of FIN
        ctsTask finTask = RequestFin(testPattern);
        finTask.m_bufferType = ctsTask::BufferType::Static; // the engine's FIN Recv (E:331-342)
        // a tolerated reset on the server's FIN Recv completes the transfer with last error 0 (S:279-285); the engine
        // routes a failed FIN Recv to UpdateLastError only (the engine-level check is T5 in the ctsIOPatternTcp tests)
        Assert::AreEqual(m_zero, testPattern->UpdateLastError(WSAECONNRESET));
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(m_zero, testPattern->GetLastError());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerSingleIo_RST_connaborted)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Send status to client
        uint32_t status = m_zero;
        testTask = RequestSendStatus(testPattern, &status);
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task - but that fails with WSAECONNABORTED - which is OK if the client wanted to RST instead of FIN
        ctsTask finTask = RequestFin(testPattern);
        finTask.m_bufferType = ctsTask::BufferType::Static; // the engine's FIN Recv (E:331-342)
        // a tolerated reset on the server's FIN Recv completes the transfer with last error 0 (S:279-285); the engine
        // routes a failed FIN Recv to UpdateLastError only (the engine-level check is T5 in the ctsIOPatternTcp tests)
        Assert::AreEqual(m_zero, testPattern->UpdateLastError(WSAECONNABORTED));
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(m_zero, testPattern->GetLastError());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerSingleIo_RST_timedout)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Send status to client
        uint32_t status = m_zero;
        testTask = RequestSendStatus(testPattern, &status);
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task - but that fails with WSAETIMEDOUT - which is OK if the client wanted to RST instead of FIN
        ctsTask finTask = RequestFin(testPattern);
        finTask.m_bufferType = ctsTask::BufferType::Static; // the engine's FIN Recv (E:331-342)
        // a tolerated reset on the server's FIN Recv completes the transfer with last error 0 (S:279-285); the engine
        // routes a failed FIN Recv to UpdateLastError only (the engine-level check is T5 in the ctsIOPatternTcp tests)
        Assert::AreEqual(m_zero, testPattern->UpdateLastError(WSAETIMEDOUT));
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(m_zero, testPattern->GetLastError());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownClientMultipleIo)
    {
        auto testPattern = InitClientGracefulShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());

        // IO Task #2
        testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());

        // IO Task #3
        testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Recv the server status
        uint32_t status = m_zero;
        testTask = RequestRecvStatus(testPattern, &status);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Graceful shutdown
        testTask = RequestGracefulShutdown(testPattern);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task
        testTask = RequestFin(testPattern);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownClientMultipleIo)
    {
        auto testPattern = InitClientHardShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());

        // IO Task #2
        testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());

        // IO Task #3
        testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Recv the server status
        uint32_t status = m_zero;
        testTask = RequestRecvStatus(testPattern, &status);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // shutdown
        testTask = RequestHardShutdown(testPattern);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerMultipleIo)
    {
        auto testPattern = InitServerGracefulShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        ctsTask testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());

        // IO Task #2
        testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());

        // IO Task #3
        testTask = RequestMoreIo(testPattern, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Send server status
        uint32_t status = m_zero;
        testTask = RequestSendStatus(testPattern, &status);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task
        testTask = RequestFin(testPattern);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(m_zero, testPattern->UpdateLastError(m_zero));
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownClientOverlappingMultipleIo)
    {
        auto testPattern = InitClientGracefulShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        const ctsTask testTask1 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        // IO Task #2
        const ctsTask testTask2 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        // IO Task #3
        const ctsTask testTask3 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // all IO is now posted
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 1
        //
        CompleteIoAndVerifySuccess(testPattern, testTask1, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 2
        //
        CompleteIoAndVerifySuccess(testPattern, testTask2, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 3
        //
        CompleteIoAndVerifySuccess(testPattern, testTask3, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // Recv server status
        //
        uint32_t status_buffer = m_zero;
        const ctsTask server_status_task = RequestRecvStatus(testPattern, &status_buffer);
        CompleteIoAndVerifySuccess(testPattern, server_status_task, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // Shutdown Task
        //
        const ctsTask shutdown_task = RequestGracefulShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, shutdown_task, 0);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // Request FIN task
        //
        const ctsTask final_fin_task = RequestFin(testPattern);
        CompleteIoAndVerifySuccess(testPattern, final_fin_task, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownClientOverlappingMultipleIo)
    {
        auto testPattern = InitClientHardShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        const ctsTask testTask1 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        // IO Task #2
        const ctsTask testTask2 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        // IO Task #3
        const ctsTask testTask3 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // all IO is now posted
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 1
        //
        CompleteIoAndVerifySuccess(testPattern, testTask1, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 2
        //
        CompleteIoAndVerifySuccess(testPattern, testTask2, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 3
        //
        CompleteIoAndVerifySuccess(testPattern, testTask3, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // Recv server status
        //
        uint32_t status_buffer = m_zero;
        const ctsTask server_status_task = RequestRecvStatus(testPattern, &status_buffer);
        CompleteIoAndVerifySuccess(testPattern, server_status_task, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // Shutdown Task
        //
        const ctsTask shutdown_task = RequestHardShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, shutdown_task, 4);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerOverlappingMultipleIo)
    {
        auto testPattern = InitServerGracefulShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        const ctsTask testTask1 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        // IO Task #2
        const ctsTask testTask2 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        // IO Task #3
        const ctsTask testTask3 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // all IO is now posted
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 1
        //
        CompleteIoAndVerifySuccess(testPattern, testTask1, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 2
        //
        CompleteIoAndVerifySuccess(testPattern, testTask2, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 3
        //
        CompleteIoAndVerifySuccess(testPattern, testTask3, 100);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // Send server status
        //
        uint32_t status = m_zero;
        const ctsTask send_status_task = RequestSendStatus(testPattern, &status);
        CompleteIoAndVerifySuccess(testPattern, send_status_task, 4);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // Request FIN task
        //
        const ctsTask fin_task = RequestFin(testPattern);
        CompleteIoAndVerifySuccess(testPattern, fin_task, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownFailingOneIoWithClientOverlappingMultipleIo)
    {
        auto testPattern = InitClientGracefulShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        [[maybe_unused]] ctsTask testTask1 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        // IO Task #2
        const ctsTask testTask2 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        // IO Task #3
        const ctsTask testTask3 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        //
        // all IO is now posted
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 1
        //
        FailIoAndVerify(testPattern);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 2 successfully - after the first failed
        //
        Assert::AreEqual(g_TestErrorCode, testPattern->UpdateLastError(m_zero));
        testPattern->CompletedTask(testTask2, 100);
        Assert::AreEqual(g_TestErrorCode, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 3 successfully - after the first failed
        //
        Assert::AreEqual(g_TestErrorCode, testPattern->UpdateLastError(m_zero));
        testPattern->CompletedTask(testTask3, 100);
        Assert::AreEqual(g_TestErrorCode, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // Since failed should be no more IO
        //
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownFailingOneIoWithClientOverlappingMultipleIo)
    {
        auto testPattern = InitClientHardShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        [[maybe_unused]] ctsTask testTask1 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        // IO Task #2
        const ctsTask testTask2 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        // IO Task #3
        const ctsTask testTask3 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // all IO is now posted
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 1
        //
        FailIoAndVerify(testPattern);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 2 successfully - after the first failed
        //
        Assert::AreEqual(g_TestErrorCode, testPattern->UpdateLastError(m_zero));
        testPattern->CompletedTask(testTask2, 100);
        Assert::AreEqual(g_TestErrorCode, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 3 successfully - after the first failed
        //
        Assert::AreEqual(g_TestErrorCode, testPattern->UpdateLastError(m_zero));
        testPattern->CompletedTask(testTask3, 100);
        Assert::AreEqual(g_TestErrorCode, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // Since failed should be no more IO
        //
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerFailingOneIoWithOverlappingMultipleIo)
    {
        auto testPattern = InitServerGracefulShutdownTest(100 * 3);
        RequestAndCompleteConnectionGuid(testPattern);

        // IO Task #1
        [[maybe_unused]] ctsTask testTask1 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(200), testPattern->GetRemainingTransfer());
        // IO Task #2
        const ctsTask testTask2 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(100), testPattern->GetRemainingTransfer());
        // IO Task #3
        const ctsTask testTask3 = RequestMoreIo(testPattern, 100);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // all IO is now posted
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 1
        //
        FailIoAndVerify(testPattern);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 2 successfully - after the first failed
        //
        Assert::AreEqual(g_TestErrorCode, testPattern->UpdateLastError(m_zero));
        testPattern->CompletedTask(testTask2, 100);
        Assert::AreEqual(g_TestErrorCode, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // should return NoIO while IO is still pended
        //
        VerifyNoMoreIo(testPattern);
        //
        // complete_io 3 successfully - after the first failed
        //
        Assert::AreEqual(g_TestErrorCode, testPattern->UpdateLastError(m_zero));
        testPattern->CompletedTask(testTask3, 100);
        Assert::AreEqual(g_TestErrorCode, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->GetNextPatternType());
        //
        // Since failed should be no more IO
        //
        VerifyNoMoreIo(testPattern);
    }

};
}
