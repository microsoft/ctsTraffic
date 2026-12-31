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
#include <memory>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

#include <ctTimer.hpp>
#include "ctsStatistics.hpp"
#include "ctsIOPatternProtocolPolicy.hpp"
#include "ctsIOPatternBufferPolicy.hpp"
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
        case ctsTraffic::details::pattern::ctsIoPatternType::SendCompletionAck:
            return L"SendCompletionAck";
        case ctsTraffic::details::pattern::ctsIoPatternType::RecvCompletionAck:
            return L"RecvCompletionAck";
        case ctsTraffic::details::pattern::ctsIoPatternType::SendAckConfirmation:
            return L"SendAckConfirmation";
        case ctsTraffic::details::pattern::ctsIoPatternType::RecvAckConfirmation:
            return L"RecvAckConfirmation";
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
        case ctsTraffic::ctsIoPatternError::TooFewBytesNoData:
            return L"TooFewBytesNoData";
        case ctsTraffic::ctsIoPatternError::NoConnectionGuid:
            return L"NoConnectionGuid";
    }

    Assert::Fail(L"Unknown ctsIoPatternError");
}
}

uint64_t g_transferSize = 0ULL;
uint32_t g_bufferSize = 0UL;
bool g_isListening = false;
constexpr uint32_t g_TestErrorCode = 1;
// nonzero base clock: a 0 clock degenerates the statistics' SetConditionally(now, 0)
constexpr int64_t c_testBaseTimeMs = 1000LL;
// one buffer capacity for the whole DLL: the shared buffers are sized once for the module,
// so this must never vary per test. Per-IO lengths come from g_bufferSize.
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

void PrintJitterUpdate(const ctsTraffic::details::pattern::ctsIoPatternUdpFrameEntry&, const ctsTraffic::details::pattern::ctsIoPatternUdpFrameEntry&) noexcept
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
// the policy's protocol step names
using ctsTraffic::details::pattern::ctsIoPatternType;
using ServerPolicy = ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpServer>;

// Register both variants independently so an assertion in one mode cannot skip the other.
#define SERVER_POLICY_TEST_METHOD(name) \
    TEST_METHOD(name##_Compat) { name(false); } \
    TEST_METHOD(name##_RequireAck) { name(true); } \
    void name(bool requireAck)

// the last-error values (ctsIOPatternInterface.h)
constexpr uint32_t c_lastErrorRunning = static_cast<uint32_t>(c_statusIoRunning);
constexpr uint32_t c_lastErrorNoGuid = c_statusErrorNoConnectionGuid;
constexpr uint32_t c_lastErrorNoData = c_statusErrorNoDataTransferred;
constexpr uint32_t c_lastErrorTooFew = c_statusErrorNotAllDataTransferred;
constexpr uint32_t c_lastErrorTooMany = c_statusErrorTooMuchDataTransferred;
constexpr uint32_t c_lastErrorCorrupted = c_statusErrorDataDidNotMatchBitPattern;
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

TEST_MODULE_INITIALIZE(ProtocolPolicyModuleInitialize)
{
    ResetProtocolTestState();
    InitializeIoPatternSharedBuffers();
}

TEST_MODULE_CLEANUP(ProtocolPolicyModuleCleanup)
{
    ShutdownIoPatternSharedBuffers();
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

static ctsTask PostServerControlTask(ServerPolicy& policy, ctsIoPatternType expected, ctsTaskAction action, char* buffer, uint32_t length)
{
    Assert::AreEqual(expected, policy.AdvanceToNextPatternType());
    ctsTask task;
    task.m_ioAction = action;
    task.m_buffer = buffer;
    task.m_bufferLength = length;
    policy.NotifyNextTask(task);
    Assert::AreEqual(ctsIoPatternType::NoIo, policy.AdvanceToNextPatternType(), L"control IO in flight");
    Assert::IsFalse(policy.IsCurrentStateMoreIo(), L"control IO is not payload");
    Assert::IsFalse(policy.IsCompleted(), L"control IO still in flight");
    return task;
}

static void CompleteServerAckExchange(ServerPolicy& policy, bool requireAck)
{
    if (requireAck)
    {
        char ack[] = "ACK!";
        const auto recv = PostServerControlTask(policy, ctsIoPatternType::RecvCompletionAck, ctsTaskAction::Recv, ack, c_completionMessageSize);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(recv, c_completionMessageSize), L"received ACK!");
        char confirmation[] = "ACK!";
        const auto send = PostServerControlTask(policy, ctsIoPatternType::SendAckConfirmation, ctsTaskAction::Send, confirmation, c_completionMessageSize);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(send, c_completionMessageSize), L"sent the returned ACK!");
        Assert::IsFalse(policy.IsCompleted(), L"still waiting for the client's teardown");
    }
}

// One CompletedTask call for D7: the step the protocol must ask for, the task to post and complete, and its expected result.
struct CompletionStep
{
    ctsIoPatternType m_type;
    ctsTaskAction m_action;
    bool m_trackIo;
    uint32_t m_postedLength;
    uint32_t m_completedBytes;
    ctsIoPatternError m_expected;
};

template <typename Role>
void AssertCompletedTaskMatchesExpected(const std::vector<CompletionStep>& steps, bool requireAck = true)
{
    char completionMessage[] = "DONE";
    char ackMessage[] = "ACK!";
    ctsIoPatternProtocolPolicy<Role> policy{requireAck};
    for (const auto& step : steps)
    {
        Assert::AreEqual(step.m_type, policy.AdvanceToNextPatternType(), L"next step");
        ctsTask task;
        task.m_ioAction = step.m_action;
        task.m_trackIo = step.m_trackIo;
        task.m_bufferLength = step.m_postedLength;
        task.m_buffer = (step.m_type == ctsIoPatternType::RecvCompletionAck || step.m_type == ctsIoPatternType::RecvAckConfirmation) ?
            ackMessage : completionMessage;
        policy.NotifyNextTask(task);
        Assert::AreEqual(step.m_expected, policy.CompletedTask(task, step.m_completedBytes), L"policy");
    }
}

//
// Each step asserts the hard-coded expectation on the policy.
//
template <typename Role>
class StateLockstep
{
public:
    StateLockstep() requires std::is_same_v<Role, ctsIoPatternProtocolTcpClient> : StateLockstep(true) {}
    explicit StateLockstep(bool requireAck) : m_policy(requireAck), m_requireAck(requireAck) {}

    void CompleteAckExchange() requires std::is_same_v<Role, ctsIoPatternProtocolTcpServer>
    {
        CompleteServerAckExchange(m_policy, m_requireAck);
    }

    void Next(ctsIoPatternType expected, const wchar_t* step)
    {
        Assert::AreEqual(expected, m_policy.AdvanceToNextPatternType(), step);
    }

    ctsTask Post(ctsTaskAction action, bool trackIo, uint32_t length)
    {
        ctsTask task;
        task.m_ioAction = action;
        task.m_trackIo = trackIo;
        task.m_bufferLength = length;
        task.m_buffer = m_message;
        m_policy.NotifyNextTask(task);
        return task;
    }

    void SetMessage(const char* message) noexcept
    {
        memcpy_s(m_message, c_completionMessageSize, message, c_completionMessageSize);
    }

    void Complete(const ctsTask& task, uint32_t bytes, ctsIoPatternError expected, const wchar_t* step)
    {
        Assert::AreEqual(expected, m_policy.CompletedTask(task, bytes), step);
    }

    void Fail(DWORD error, const wchar_t* step)
    {
        Assert::AreEqual(static_cast<uint32_t>(error), m_policy.UpdateLastError(error), step);
    }

    void RecordSuccessWhileRunning()
    {
        Assert::AreEqual(0u, m_policy.UpdateLastError(NO_ERROR), L"policy UpdateLastError(0)");
    }

    void AssertMoreIo(bool expected, const wchar_t* step) const
    {
        Assert::AreEqual(expected, m_policy.IsCurrentStateMoreIo(), step);
    }

    void AssertCompleted(bool expected, const wchar_t* step) const
    {
        Assert::AreEqual(expected, m_policy.IsCompleted(), step);
    }

private:
    char m_message[c_completionMessageSize + 1] = "DONE";
    ctsIoPatternProtocolPolicy<Role> m_policy;
    bool m_requireAck;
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
    state.CompleteAckExchange();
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
    state.Next(ctsIoPatternType::SendCompletionAck, L"send ACK!");
    const auto ack = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
    state.Complete(ack, c_completionMessageSize, ctsIoPatternError::NoError, L"send ACK!");
    state.Next(ctsIoPatternType::GracefulShutdown, L"graceful shutdown");
    const auto shutdown = state.Post(ctsTaskAction::GracefulShutdown, false, 0);
    state.Complete(shutdown, 0, ctsIoPatternError::NoError, L"graceful shutdown");
    state.Next(ctsIoPatternType::RecvAckConfirmation, L"returned ACK!");
    const auto confirmation = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
    state.SetMessage("ACK!");
    state.Complete(confirmation, c_completionMessageSize, ctsIoPatternError::NoError, L"returned ACK!");
    state.Next(ctsIoPatternType::RequestFin, L"FIN Recv");
    return state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
}

// T3/T4: the client's completion message Recv completes with `bytes` bytes holding `message`; both fail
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
static void AssertServerCompletionMessageSendAdvances(uint32_t bytes, bool requireAck)
{
    ResetProtocolTestState();
    ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
    {
        StateLockstep<ctsIoPatternProtocolTcpServer> state{requireAck};
        StateThroughPayload(state, true);
        state.Next(ctsIoPatternType::SendCompletion, L"oracle (a): completion message");
        const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
        state.Complete(message, bytes, ctsIoPatternError::NoError, L"oracle (a): completion message Send");
        state.AssertCompleted(false, L"oracle (a): not completed after the completion message");
        state.CompleteAckExchange();
        state.Next(ctsIoPatternType::RequestFin, L"oracle (a): FIN Recv follows");
        const auto fin = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
        state.Complete(fin, 0, ctsIoPatternError::SuccessfullyCompleted, L"oracle (a): FIN");
    }
}

// T7: the IO each step asks for (200-byte transfer, two overlapping 100-byte payload IOs), with NoIo whenever a control
// step is in flight (S:173-178) or the whole transfer is posted (S:206-210)
template <typename Role>
void RunIoSequence(bool server, bool hard, bool requireAck = true)
{
    StateLockstep<Role> state{requireAck};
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

    if constexpr (std::is_same_v<Role, ctsIoPatternProtocolTcpServer>)
    {
        state.Next(ctsIoPatternType::SendCompletion, L"completion message");
        const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
        state.Next(ctsIoPatternType::NoIo, L"completion message in flight");
        state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
        state.CompleteAckExchange();
    }
    else
    {
        state.Next(ctsIoPatternType::RecvCompletion, L"completion message");
        const auto message = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
        state.Next(ctsIoPatternType::NoIo, L"completion message in flight");
        state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
        state.Next(ctsIoPatternType::SendCompletionAck, L"send ACK!");
        const auto ack = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
        state.Next(ctsIoPatternType::NoIo, L"ACK! send in flight");
        state.Complete(ack, c_completionMessageSize, ctsIoPatternError::NoError, L"send ACK!");
        if (hard)
        {
            state.Next(ctsIoPatternType::RecvAckConfirmation, L"returned ACK!");
            const auto confirmation = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
            state.Next(ctsIoPatternType::NoIo, L"returned ACK! in flight");
            state.SetMessage("ACK!");
            state.Complete(confirmation, c_completionMessageSize, ctsIoPatternError::NoError, L"returned ACK!");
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
        state.Next(ctsIoPatternType::RecvAckConfirmation, L"returned ACK!");
        const auto confirmation = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
        state.Next(ctsIoPatternType::NoIo, L"returned ACK! in flight");
        state.SetMessage("ACK!");
        state.Complete(confirmation, c_completionMessageSize, ctsIoPatternError::NoError, L"returned ACK!");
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
void AssertFailedCompletedTaskFailsAfterSuccessWasRecorded(bool server, bool shortConnectionId, bool requireAck = true)
{
    ResetProtocolTestState();
    ConfigureLockstep(server, ctsConfig::IoPatternType::Push, 200, 100);
    StateLockstep<Role> state{requireAck};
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
void AssertBytesOnTheFinFailAfterSuccessWasRecorded(bool requireAck = false)
{
    constexpr bool server = std::is_same_v<Role, ctsIoPatternProtocolTcpServer>;
    ResetProtocolTestState();
    ConfigureLockstep(server, ctsConfig::IoPatternType::Push, 100, 100);
    StateLockstep<Role> state{requireAck};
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

// U8: drives the policy with the protocol sequence up to a chosen corruption point.
template <typename Role>
class PolicyOnlySequence
{
public:
    PolicyOnlySequence() requires std::is_same_v<Role, ctsIoPatternProtocolTcpClient> : PolicyOnlySequence(true)
    {
    }

    explicit PolicyOnlySequence(bool requireAck) : m_policy(requireAck)
    {
    }

    ctsTask Post(ctsIoPatternType expected, ctsTaskAction action, bool trackIo, uint32_t length, const wchar_t* step)
    {
        Assert::AreEqual(expected, m_policy.AdvanceToNextPatternType(), step);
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

    // graceful client, after the DONE message: ACK Send, graceful shutdown, then the server's ACK
    void CompleteClientGracefulAckExchange()
    {
        const auto ack = Post(ctsIoPatternType::SendCompletionAck, ctsTaskAction::Send, false, c_completionMessageSize, L"completion ACK");
        Complete(ack, c_completionMessageSize, ctsIoPatternError::NoError, L"completion ACK");
        const auto shutdown = Post(ctsIoPatternType::GracefulShutdown, ctsTaskAction::GracefulShutdown, false, 0, L"graceful shutdown");
        Complete(shutdown, 0, ctsIoPatternError::NoError, L"graceful shutdown");
        const auto confirmation = Post(ctsIoPatternType::RecvAckConfirmation, ctsTaskAction::Recv, false, c_completionMessageSize, L"ACK confirmation");
        memcpy_s(confirmation.m_buffer, confirmation.m_bufferLength, "ACK!", c_completionMessageSize);
        Complete(confirmation, c_completionMessageSize, ctsIoPatternError::NoError, L"ACK confirmation");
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
void AssertCorruptedBytesAlwaysFails(CorruptionPoint point, bool requireAck = true)
{
    constexpr bool server = std::is_same_v<Role, ctsIoPatternProtocolTcpServer>;
    ResetProtocolTestState();
    ConfigureLockstep(server, ctsConfig::IoPatternType::Push, 200, 100);
    PolicyOnlySequence<Role> sequence{requireAck};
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
                CompleteServerAckExchange(policy, requireAck);
            }
            else
            {
                const auto message = sequence.Post(ctsIoPatternType::RecvCompletion, ctsTaskAction::Recv, false, c_completionMessageSize, L"completion message");
                sequence.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
                sequence.CompleteClientGracefulAckExchange();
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
    Assert::AreEqual(ctsIoPatternType::NoIo, policy.AdvanceToNextPatternType(), L"no IO after CorruptedBytes");
    Assert::AreEqual(c_lastErrorCorrupted, policy.GetLastError(), L"last error after CorruptedBytes");

    // the corruption code is final: later results must not replace it
    Assert::AreEqual(c_lastErrorCorrupted, policy.UpdateLastError(NO_ERROR), L"UpdateLastError(0) after CorruptedBytes");
    Assert::AreEqual(c_lastErrorCorrupted, policy.UpdateLastError(WSAECONNRESET), L"UpdateLastError(reset) after CorruptedBytes");
    policy.UpdateLastPatternError(ctsIoPatternError::TooFewBytes);
    policy.UpdateLastPatternError(ctsIoPatternError::SuccessfullyCompleted);
    Assert::IsTrue(policy.IsCompleted(), L"still completed after later results");
    Assert::AreEqual(ctsIoPatternType::NoIo, policy.AdvanceToNextPatternType(), L"still no IO after later results");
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

    [[nodiscard]] std::unique_ptr<ServerPolicy> InitServerGracefulShutdownTest(uint64_t testTransferSize, bool requireAck) const
    {
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::GracefulShutdown;
        g_isListening = true;
        g_transferSize = testTransferSize;

        auto returnPattern(std::make_unique<ServerPolicy>(requireAck));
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
        auto task = ioPattern->AdvanceToNextPatternType();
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
        auto task = ioPattern->AdvanceToNextPatternType();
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
        // AdvanceToNextPatternType
        auto task = ioPattern->AdvanceToNextPatternType();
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
        // AdvanceToNextPatternType
        auto task = ioPattern->AdvanceToNextPatternType();
        Assert::AreEqual(ctsIoPatternType::RecvCompletion, task);

        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::Recv;
        testTask.m_trackIo = false;
        // the server's completion message: its content is checked, not just its length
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
        // AdvanceToNextPatternType
        auto task = ioPattern->AdvanceToNextPatternType();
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

    void CompleteClientAckSend(std::unique_ptr<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>>& ioPattern)
    {
        Assert::AreEqual(ctsIoPatternType::SendCompletionAck, ioPattern->AdvanceToNextPatternType());
        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::Send;
        testTask.m_trackIo = false;
        testTask.m_bufferLength = c_completionMessageSize;
        ioPattern->NotifyNextTask(testTask);
        VerifyNoMoreIo(ioPattern);
        CompleteIoAndVerifySuccess(ioPattern, testTask, c_completionMessageSize);
        Assert::IsFalse(ioPattern->IsCompleted());
    }

    void CompleteClientAckConfirmation(std::unique_ptr<ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>>& ioPattern)
    {
        Assert::AreEqual(ctsIoPatternType::RecvAckConfirmation, ioPattern->AdvanceToNextPatternType());
        char confirmation[] = "ACK!";
        ctsTask testTask;
        testTask.m_ioAction = ctsTaskAction::Recv;
        testTask.m_trackIo = false;
        testTask.m_buffer = confirmation;
        testTask.m_bufferLength = c_completionMessageSize;
        ioPattern->NotifyNextTask(testTask);
        VerifyNoMoreIo(ioPattern);
        CompleteIoAndVerifySuccess(ioPattern, testTask, c_completionMessageSize);
        Assert::IsFalse(ioPattern->IsCompleted());
    }

    ctsTask RequestServerFin(std::unique_ptr<ServerPolicy>& policy, bool requireAck)
    {
        CompleteServerAckExchange(*policy, requireAck);
        return RequestFin(policy);
    }

    template <typename IoPattern>
    ctsTask RequestGracefulShutdown(std::unique_ptr<ctsIoPatternProtocolPolicy<IoPattern>>& ioPattern)
    {
        // AdvanceToNextPatternType
        auto task = ioPattern->AdvanceToNextPatternType();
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
        // AdvanceToNextPatternType
        auto task = ioPattern->AdvanceToNextPatternType();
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
        auto noIoTask = ioPattern->AdvanceToNextPatternType();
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

    [[nodiscard]] std::unique_ptr<ServerPolicy> PrepareServerDone(bool requireAck)
    {
        auto policy = InitServerGracefulShutdownTest(100, requireAck);
        RequestAndCompleteConnectionGuid(policy);
        const auto payload = RequestMoreIo(policy, 100);
        Assert::AreEqual(ctsIoPatternError::NoError, policy->CompletedTask(payload, 100));
        Assert::AreEqual(uint64_t{0}, policy->GetRemainingTransfer());
        return policy; // Do not call GetNextPatternType here: that marks DONE pending.
    }

    static void AssertServerTerminalStatus(ServerPolicy& policy, DWORD status, uint32_t expected, const wchar_t* step)
    {
        Assert::IsFalse(policy.IsCompleted(), step);
        Assert::AreEqual(c_lastErrorRunning, policy.GetLastError(), step);
        Assert::AreEqual(expected, policy.UpdateLastError(status), step);
        Assert::IsTrue(policy.IsCompleted(), step);
        Assert::IsFalse(policy.IsCurrentStateMoreIo(), step);
        // A terminal state itself prevents more IO; its pending flag is not separately observable.
        Assert::AreEqual(ctsIoPatternType::NoIo, policy.AdvanceToNextPatternType(), step);
        Assert::AreEqual(expected, policy.GetLastError(), step);
    }

public:
    TEST_METHOD_INITIALIZE(ResetState)
    {
        ResetProtocolTestState();
    }

    //
    // 2d tests (plan D1-D13) that need only the policy. The completion
    // routing tests (D2-D6, D8-D13) run against the composed engine in MSTest\ctsIOPatternTcpUnitTest (batch 4).
    //
    TEST_METHOD(D1_LastErrorIsRunningBeforeAnyCompletion)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        Assert::AreEqual(c_lastErrorRunning, ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>().GetLastError(), L"policy client");
    }

    SERVER_POLICY_TEST_METHOD(D1_ServerLastErrorIsRunningBeforeAnyCompletion)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Pull, 100, 100);
        Assert::AreEqual(c_lastErrorRunning, ServerPolicy{requireAck}.GetLastError(), L"policy server");
    }

    // the engine-level D3 scenario is in the ctsIOPatternTcp tests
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

    TEST_METHOD(D7_CompletedTaskMatchesExpectedOnTheClientGracefulPath)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        AssertCompletedTaskMatchesExpected<ctsIoPatternProtocolTcpClient>({
            {.m_type = ctsIoPatternType::RecvConnectionGuid, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::MoreIo, .m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 100, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::RecvCompletion, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::SendCompletionAck, .m_action = ctsTaskAction::Send, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::GracefulShutdown, .m_action = ctsTaskAction::GracefulShutdown, .m_trackIo = false, .m_postedLength = 0, .m_completedBytes = 0, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::RecvAckConfirmation, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::RequestFin, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = 0, .m_expected = ctsIoPatternError::SuccessfullyCompleted}});
    }

    TEST_METHOD(D7_CompletedTaskMatchesExpectedOnTheClientHardPath)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        AssertCompletedTaskMatchesExpected<ctsIoPatternProtocolTcpClient>({
            {.m_type = ctsIoPatternType::RecvConnectionGuid, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::MoreIo, .m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 100, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::RecvCompletion, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::SendCompletionAck, .m_action = ctsTaskAction::Send, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::RecvAckConfirmation, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::HardShutdown, .m_action = ctsTaskAction::HardShutdown, .m_trackIo = false, .m_postedLength = 0, .m_completedBytes = 0, .m_expected = ctsIoPatternError::SuccessfullyCompleted}});
    }

    SERVER_POLICY_TEST_METHOD(D7_CompletedTaskMatchesExpectedOnTheServerPath)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        std::vector<CompletionStep> steps{
            {.m_type = ctsIoPatternType::SendConnectionGuid, .m_action = ctsTaskAction::Send, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::MoreIo, .m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 100, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::SendCompletion, .m_action = ctsTaskAction::Send, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError}};
        if (requireAck)
        {
            steps.push_back({.m_type = ctsIoPatternType::RecvCompletionAck, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError});
            steps.push_back({.m_type = ctsIoPatternType::SendAckConfirmation, .m_action = ctsTaskAction::Send, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError});
        }
        steps.push_back({.m_type = ctsIoPatternType::RequestFin, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = 0, .m_expected = ctsIoPatternError::SuccessfullyCompleted});
        AssertCompletedTaskMatchesExpected<ctsIoPatternProtocolTcpServer>(steps, requireAck);
    }

    TEST_METHOD(D7_CompletedTaskMatchesExpectedOnProtocolErrors)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        // a short connection ID (S:310-318)
        AssertCompletedTaskMatchesExpected<ctsIoPatternProtocolTcpClient>({
            {.m_type = ctsIoPatternType::RecvConnectionGuid, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = 1, .m_expected = ctsIoPatternError::TooFewBytes}});
        // a 0-byte payload before the transfer is complete (S:359-370)
        AssertCompletedTaskMatchesExpected<ctsIoPatternProtocolTcpClient>({
            {.m_type = ctsIoPatternType::RecvConnectionGuid, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::MoreIo, .m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 0, .m_expected = ctsIoPatternError::TooFewBytes}});
        // bytes on the FIN Recv (S:466-471)
        AssertCompletedTaskMatchesExpected<ctsIoPatternProtocolTcpClient>({
            {.m_type = ctsIoPatternType::RecvConnectionGuid, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = ctsStatistics::ConnectionIdLength, .m_completedBytes = ctsStatistics::ConnectionIdLength, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::MoreIo, .m_action = ctsTaskAction::Recv, .m_trackIo = true, .m_postedLength = 100, .m_completedBytes = 100, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::RecvCompletion, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::SendCompletionAck, .m_action = ctsTaskAction::Send, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::GracefulShutdown, .m_action = ctsTaskAction::GracefulShutdown, .m_trackIo = false, .m_postedLength = 0, .m_completedBytes = 0, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::RecvAckConfirmation, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = c_completionMessageSize, .m_expected = ctsIoPatternError::NoError},
            {.m_type = ctsIoPatternType::RequestFin, .m_action = ctsTaskAction::Recv, .m_trackIo = false, .m_postedLength = c_completionMessageSize, .m_completedBytes = 1, .m_expected = ctsIoPatternError::TooManyBytes}});
    }

    //
    // 2e T-tests (plan section 2e). Expectations are hard-coded; "oracle (a)" in step messages names the
    // StateLockstep harness. The engine-level cases are in MSTest\ctsIOPatternTcpUnitTest.
    // U7: only observable outcomes are asserted (IO types, bytes, last error, IsCompleted, no fail-fast).
    //

    // T3: S:440-446 compares the completion message's content
    TEST_METHOD(T3_ClientCompletionMessageWithWrongContentFails)
    {
        AssertClientCompletionMessageFails("DONX", c_completionMessageSize);
    }

    // T4: a short completion message is asked for again and fails if the peer closes first; a long one fails at once
    TEST_METHOD(T4_ClientCompletionMessageWithWrongLengthFails)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpClient> state;
            StateThroughPayload(state, false);
            state.Next(ctsIoPatternType::RecvCompletion, L"completion message");
            const auto partial = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
            state.Complete(partial, 3, ctsIoPatternError::NoError, L"3 of 4 bytes");
            state.AssertCompleted(false, L"waiting for the rest");
            state.Next(ctsIoPatternType::RecvCompletion, L"rest of the completion message");
            const auto rest = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
            state.Complete(rest, 0, ctsIoPatternError::TooFewBytes, L"closed after 3 bytes");
            state.AssertCompleted(true, L"failed");
        }
        AssertClientCompletionMessageFails("DONE", 5);
    }

    // T5c: only those three statuses, and only on the server (S:279-285); anything else fails (S:287-289)
    SERVER_POLICY_TEST_METHOD(T5c_ServerNetResetOnTheFinRecvFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state{requireAck};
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

    // T6: a reset on a payload Recv fails (S:287-289).
    SERVER_POLICY_TEST_METHOD(T6_ServerConnResetOnAPayloadRecvFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 200, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state{requireAck};
            state.Next(ctsIoPatternType::SendConnectionGuid, L"oracle (a): connection ID");
            const auto id = state.Post(ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength);
            state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"oracle (a): connection ID");
            state.Next(ctsIoPatternType::MoreIo, L"oracle (a): payload");
            [[maybe_unused]] const auto payload = state.Post(ctsTaskAction::Recv, true, 100);
            state.Fail(WSAECONNRESET, L"oracle (a): reset on the payload Recv");
            state.AssertCompleted(true, L"oracle (a): completed");
        }

    }

    SERVER_POLICY_TEST_METHOD(T6_ServerConnAbortedOnTheCompletionMessageSendFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state{requireAck};
            StateThroughPayload(state, true);
            state.Next(ctsIoPatternType::SendCompletion, L"oracle (a): completion message");
            [[maybe_unused]] const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
            state.Fail(WSAECONNABORTED, L"oracle (a): abort on the completion message Send");
            state.AssertCompleted(true, L"oracle (a): completed");
            state.Next(ctsIoPatternType::NoIo, L"oracle (a): no FIN Recv after the failure");
        }

    }

    // T7: the IO each role asks for, step by step, including NoIo while a control step or the full transfer is in
    // flight (S:173-178, S:206-210); the test posts two overlapping 100-byte payload IOs itself (StateLockstep drives S
    // and the policy directly, so PrePostRecvs, reset to 1, does not apply)
    TEST_METHOD(T7_ClientGracefulAsksForTheExpectedIoSequence)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        RunIoSequence<ctsIoPatternProtocolTcpClient>(false, false);
    }

    TEST_METHOD(T7_ClientHardAsksForTheExpectedIoSequence)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        RunIoSequence<ctsIoPatternProtocolTcpClient>(false, true);
    }

    SERVER_POLICY_TEST_METHOD(T7_ServerAsksForTheExpectedIoSequence)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 200, 100);
        RunIoSequence<ctsIoPatternProtocolTcpServer>(true, false, requireAck);
    }

    // T8 (Q6): the role comes from the template tag, not from ctsConfig::IsListening() at run time.
    SERVER_POLICY_TEST_METHOD(T8_ServerPolicyIsAServerWhateverIsListeningSays)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Push, 100, 100);
        ServerPolicy policy{requireAck};
        char message[] = "DONE";
        ctsTask task;
        task.m_buffer = message;

        Assert::AreEqual(ctsIoPatternType::SendConnectionGuid, policy.AdvanceToNextPatternType());
        task.m_ioAction = ctsTaskAction::Send;
        task.m_trackIo = false;
        task.m_bufferLength = ctsStatistics::ConnectionIdLength;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, ctsStatistics::ConnectionIdLength));

        Assert::AreEqual(ctsIoPatternType::MoreIo, policy.AdvanceToNextPatternType());
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_trackIo = true;
        task.m_bufferLength = 100;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, 100));

        Assert::AreEqual(ctsIoPatternType::SendCompletion, policy.AdvanceToNextPatternType());
        task.m_ioAction = ctsTaskAction::Send;
        task.m_trackIo = false;
        task.m_bufferLength = c_completionMessageSize;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, c_completionMessageSize));

        CompleteServerAckExchange(policy, requireAck);
        Assert::AreEqual(ctsIoPatternType::RequestFin, policy.AdvanceToNextPatternType());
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

        Assert::AreEqual(ctsIoPatternType::RecvConnectionGuid, policy.AdvanceToNextPatternType());
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_trackIo = false;
        task.m_bufferLength = ctsStatistics::ConnectionIdLength;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, ctsStatistics::ConnectionIdLength));

        Assert::AreEqual(ctsIoPatternType::MoreIo, policy.AdvanceToNextPatternType());
        task.m_trackIo = true;
        task.m_bufferLength = 100;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, 100));

        Assert::AreEqual(ctsIoPatternType::RecvCompletion, policy.AdvanceToNextPatternType());
        task.m_trackIo = false;
        task.m_bufferLength = c_completionMessageSize;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, c_completionMessageSize));

        Assert::AreEqual(ctsIoPatternType::SendCompletionAck, policy.AdvanceToNextPatternType());
        task.m_ioAction = ctsTaskAction::Send;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, c_completionMessageSize));

        Assert::AreEqual(ctsIoPatternType::GracefulShutdown, policy.AdvanceToNextPatternType());
        task.m_ioAction = ctsTaskAction::GracefulShutdown;
        task.m_bufferLength = 0;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, 0));

        Assert::AreEqual(ctsIoPatternType::RecvAckConfirmation, policy.AdvanceToNextPatternType());
        memcpy_s(message, c_completionMessageSize, "ACK!", c_completionMessageSize);
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferLength = c_completionMessageSize;
        policy.NotifyNextTask(task);
        Assert::AreEqual(ctsIoPatternError::NoError, policy.CompletedTask(task, c_completionMessageSize));

        Assert::AreEqual(ctsIoPatternType::RequestFin, policy.AdvanceToNextPatternType());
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
        sequence.CompleteClientGracefulAckExchange();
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
        Assert::AreEqual(ctsIoPatternType::NoIo, policy.AdvanceToNextPatternType(), L"no IO after completion");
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
    SERVER_POLICY_TEST_METHOD(T11_ServerShortConnectionIdFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state{requireAck};
            state.Next(ctsIoPatternType::SendConnectionGuid, L"oracle (a): connection ID");
            const auto id = state.Post(ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength);
            state.Complete(id, 5, ctsIoPatternError::TooFewBytes, L"oracle (a): short connection ID");
            state.AssertCompleted(true, L"oracle (a): completed");
            state.Next(ctsIoPatternType::NoIo, L"oracle (a): no IO after the failure");
        }

    }

    // T11: a 0-byte server payload Recv before the end (S:359-370)
    SERVER_POLICY_TEST_METHOD(T11_ServerZeroBytePayloadFails)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 200, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state{requireAck};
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
    SERVER_POLICY_TEST_METHOD(T11_ServerBytesOnTheFinRecvFail)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        {
            StateLockstep<ctsIoPatternProtocolTcpServer> state{requireAck};
            const auto fin = StateServerToRequestFin(state);
            state.Complete(fin, 1, ctsIoPatternError::TooManyBytes, L"oracle (a): 1 byte on the FIN Recv");
            state.AssertCompleted(true, L"oracle (a): completed");
        }

    }

    // T11: more payload than the transfer, both roles (S:492-501); oracle (a) only, the engine never posts past the end
    SERVER_POLICY_TEST_METHOD(T11_ServerTooManyPayloadBytesFail)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        StateLockstep<ctsIoPatternProtocolTcpServer> state{requireAck};
        state.Next(ctsIoPatternType::SendConnectionGuid, L"server connection ID");
        const auto id = state.Post(ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength);
        state.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"server connection ID");
        state.Next(ctsIoPatternType::MoreIo, L"server payload");
        const auto payload = state.Post(ctsTaskAction::Recv, true, 150);
        state.Complete(payload, 150, ctsIoPatternError::TooManyBytes, L"server: 150 of 100 bytes");
        state.AssertCompleted(true, L"server completed");
    }

    TEST_METHOD(T11_ClientTooManyPayloadBytesFail)
    {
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

    // T12: a full-length DONE send advances; the next step waits for ACK! or FIN according to the listener.
    SERVER_POLICY_TEST_METHOD(T12_ServerCompletionMessageSendOfFullLengthAdvances)
    {
        AssertServerCompletionMessageSendAdvances(c_completionMessageSize, requireAck);
    }

    // U9: a short DONE send fails
    // with TooFewBytes, like the other control sends
    SERVER_POLICY_TEST_METHOD(U9_ServerShortCompletionMessageSendFails)
    {
        for (const uint32_t bytes : {0u, 1u, c_completionMessageSize - 1})
        {
            ResetProtocolTestState();
            ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
            PolicyOnlySequence<ctsIoPatternProtocolTcpServer> sequence{requireAck};
            const auto id = sequence.Post(
                ctsIoPatternType::SendConnectionGuid, ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength, L"connection ID");
            sequence.Complete(id, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError, L"connection ID");
            const auto payload = sequence.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv, true, 100, L"payload");
            sequence.Complete(payload, 100, ctsIoPatternError::NoError, L"payload");
            const auto message = sequence.Post(
                ctsIoPatternType::SendCompletion, ctsTaskAction::Send, false, c_completionMessageSize, L"completion message");
            sequence.Complete(message, bytes, ctsIoPatternError::TooFewBytes, L"short completion message Send");
            Assert::AreEqual(c_lastErrorTooFew, sequence.Policy().GetLastError(), L"short completion message last error");
            Assert::IsTrue(sequence.Policy().IsCompleted(), L"completed after the short completion message Send");
        }
    }

    // T14: a failing CompletedTask completes the transfer even after UpdateLastError(0) while running
    TEST_METHOD(T14_ClientFailedCompletedTaskCompletesAfterARecordedSuccess)
    {
        AssertFailedCompletedTaskFailsAfterSuccessWasRecorded<ctsIoPatternProtocolTcpClient>(false, true);
        AssertFailedCompletedTaskFailsAfterSuccessWasRecorded<ctsIoPatternProtocolTcpClient>(false, false);
    }

    SERVER_POLICY_TEST_METHOD(T14_ServerFailedCompletedTaskCompletesAfterARecordedSuccess)
    {
        AssertFailedCompletedTaskFailsAfterSuccessWasRecorded<ctsIoPatternProtocolTcpServer>(true, true, requireAck);
        AssertFailedCompletedTaskFailsAfterSuccessWasRecorded<ctsIoPatternProtocolTcpServer>(true, false, requireAck);
    }

    // T14: bytes on the FIN Recv (TooManyBytes) complete the transfer even after UpdateLastError(0) while running
    TEST_METHOD(T14_BytesOnTheFinRecvCompleteAfterARecordedSuccess)
    {
        AssertBytesOnTheFinFailAfterSuccessWasRecorded<ctsIoPatternProtocolTcpClient>();
    }

    SERVER_POLICY_TEST_METHOD(T14_ServerBytesOnTheFinRecvCompleteAfterARecordedSuccess)
    {
        AssertBytesOnTheFinFailAfterSuccessWasRecorded<ctsIoPatternProtocolTcpServer>(requireAck);
    }

    //
    // IsCurrentStateMoreIo (batch 3+4): the engine reads it before each completion to decide whether the task goes
    // back to the Pattern policy; the policy checks preserve the original lockstep expectations.
    //
    template <typename Role>
    static void AssertMoreIoThroughTheTransfer(bool server, bool hard, bool requireAck = true)
    {
        StateLockstep<Role> state{requireAck};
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

        if constexpr (std::is_same_v<Role, ctsIoPatternProtocolTcpServer>)
        {
            state.Next(ctsIoPatternType::SendCompletion, L"completion message");
            const auto message = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
            state.AssertMoreIo(false, L"completion message in flight");
            state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
            state.CompleteAckExchange();
        }
        else
        {
            state.Next(ctsIoPatternType::RecvCompletion, L"completion message");
            const auto message = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
            state.AssertMoreIo(false, L"completion message in flight");
            state.Complete(message, c_completionMessageSize, ctsIoPatternError::NoError, L"completion message");
            state.Next(ctsIoPatternType::SendCompletionAck, L"send ACK!");
            const auto ack = state.Post(ctsTaskAction::Send, false, c_completionMessageSize);
            state.AssertMoreIo(false, L"ACK! send in flight");
            state.Complete(ack, c_completionMessageSize, ctsIoPatternError::NoError, L"send ACK!");
            if (hard)
            {
                state.Next(ctsIoPatternType::RecvAckConfirmation, L"returned ACK!");
                const auto confirmation = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
                state.AssertMoreIo(false, L"returned ACK! in flight");
                state.SetMessage("ACK!");
                state.Complete(confirmation, c_completionMessageSize, ctsIoPatternError::NoError, L"returned ACK!");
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
            state.Next(ctsIoPatternType::RecvAckConfirmation, L"returned ACK!");
            const auto confirmation = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
            state.AssertMoreIo(false, L"returned ACK! in flight");
            state.SetMessage("ACK!");
            state.Complete(confirmation, c_completionMessageSize, ctsIoPatternError::NoError, L"returned ACK!");
        }

        state.Next(ctsIoPatternType::RequestFin, L"FIN Recv");
        const auto fin = state.Post(ctsTaskAction::Recv, false, c_completionMessageSize);
        state.AssertMoreIo(false, L"FIN Recv in flight");
        state.Complete(fin, 0, ctsIoPatternError::SuccessfullyCompleted, L"FIN");
        state.AssertMoreIo(false, L"completed");
    }

    TEST_METHOD(IsCurrentStateMoreIo_ClientGraceful)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        AssertMoreIoThroughTheTransfer<ctsIoPatternProtocolTcpClient>(false, false);
    }

    TEST_METHOD(IsCurrentStateMoreIo_ClientHard)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        AssertMoreIoThroughTheTransfer<ctsIoPatternProtocolTcpClient>(false, true);
    }

    SERVER_POLICY_TEST_METHOD(IsCurrentStateMoreIo_Server)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 200, 100);
        AssertMoreIoThroughTheTransfer<ctsIoPatternProtocolTcpServer>(true, false, requireAck);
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
    // U8 tests: CorruptedBytes always fails the connection with
    // c_statusErrorDataDidNotMatchBitPattern, overriding a recorded success or an earlier error, in every state.
    //
    TEST_METHOD(U8_CorruptedBytesWhileRunningFails)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::Running);
    }

    SERVER_POLICY_TEST_METHOD(U8_ServerCorruptedBytesWhileRunningFails)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::Running, requireAck);
    }

    TEST_METHOD(U8_CorruptedBytesOverridesARecordedSuccess)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::AfterRecordedSuccess);
    }

    SERVER_POLICY_TEST_METHOD(U8_ServerCorruptedBytesOverridesARecordedSuccess)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::AfterRecordedSuccess, requireAck);
    }

    TEST_METHOD(U8_CorruptedBytesOverridesAnEarlierError)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::AfterReset);
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::AfterTooFewBytes);
    }

    SERVER_POLICY_TEST_METHOD(U8_ServerCorruptedBytesOverridesAnEarlierError)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::AfterReset, requireAck);
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::AfterTooFewBytes, requireAck);
    }

    TEST_METHOD(U8_CorruptedBytesAfterCompletedTransferFails)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpClient>(CorruptionPoint::AfterCompletedTransfer);
    }

    SERVER_POLICY_TEST_METHOD(U8_ServerCorruptedBytesAfterCompletedTransferFails)
    {
        AssertCorruptedBytesAlwaysFails<ctsIoPatternProtocolTcpServer>(CorruptionPoint::AfterCompletedTransfer, requireAck);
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

    SERVER_POLICY_TEST_METHOD(TCPServerShutdownSetMaxTransfer)
    {
	    constexpr uint64_t testTransferSize(100);

        const auto testPattern = InitServerGracefulShutdownTest(250, requireAck);
        Assert::AreEqual(g_transferSize, testPattern->GetMaxTransfer());
        Assert::AreEqual(250ull, testPattern->GetRemainingTransfer());

        testPattern->SetMaxTransfer(testTransferSize);
        Assert::AreEqual(testTransferSize, testPattern->GetMaxTransfer());
        Assert::AreEqual(testTransferSize, testPattern->GetRemainingTransfer());
    }


    SERVER_POLICY_TEST_METHOD(SuccessfullySendConnectionGuid)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, ctsStatistics::ConnectionIdLength);
        Assert::IsFalse(testPattern->IsCompleted());
    }

    SERVER_POLICY_TEST_METHOD(FailedSendConnectionGuid)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
    }

    TEST_METHOD(HardShutdownContinueIoAfterFailure)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);
        FailIoAndVerify(testPattern);
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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

    SERVER_POLICY_TEST_METHOD(TCPServerShutdownReceivedZeroBytesAfterConnectionGuid)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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

    SERVER_POLICY_TEST_METHOD(TCPServerFailIo)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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

    SERVER_POLICY_TEST_METHOD(TCPServerFailTooManyBytes)
    {
        auto testPattern = InitServerGracefulShutdownTest(150, requireAck);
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

    SERVER_POLICY_TEST_METHOD(TCPServerFailTooFewBytes)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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

        // Recv server status (4 bytes): a partial receive is re-requested, then the FIN arrives early
        uint32_t status_code = m_zero;
        testTask = RequestRecvStatus(testPattern, &status_code);
        testPattern->CompletedTask(testTask, 2);
        Assert::IsFalse(testPattern->IsCompleted());

        testTask = RequestRecvStatus(testPattern, &status_code);
        testPattern->CompletedTask(testTask, 0);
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

        // Recv server status (4 bytes): a partial receive is re-requested, then the FIN arrives early
        uint32_t status_code = m_zero;
        testTask = RequestRecvStatus(testPattern, &status_code);
        testPattern->CompletedTask(testTask, 2);
        Assert::IsFalse(testPattern->IsCompleted());

        testTask = RequestRecvStatus(testPattern, &status_code);
        testPattern->CompletedTask(testTask, 0);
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
        CompleteClientAckSend(testPattern);
        testTask = RequestGracefulShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteClientAckConfirmation(testPattern);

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

    SERVER_POLICY_TEST_METHOD(TCPServerFINFailedTooManyBytes)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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
        testTask = RequestServerFin(testPattern, requireAck);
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
        CompleteClientAckSend(testPattern);
        testTask = RequestGracefulShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteClientAckConfirmation(testPattern);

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
        CompleteClientAckSend(testPattern);
        CompleteClientAckConfirmation(testPattern);
        testTask = RequestHardShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerFinImmediatelyAfterDone)
    {
        auto policy = InitServerGracefulShutdownTest(100, requireAck);
        RequestAndCompleteConnectionGuid(policy);
        CompleteIoAndVerifySuccess(policy, RequestMoreIo(policy, 100), 100);
        uint32_t status = m_zero;
        CompleteIoAndVerifySuccess(policy, RequestSendStatus(policy, &status), c_completionMessageSize);

        char buffer[c_completionMessageSize]{};
        const auto recv = PostServerControlTask(*policy,
            requireAck ? ctsIoPatternType::RecvCompletionAck : ctsIoPatternType::RequestFin,
            ctsTaskAction::Recv, buffer, sizeof(buffer));
        Assert::AreEqual(requireAck ? ctsIoPatternError::TooFewBytes : ctsIoPatternError::SuccessfullyCompleted,
            policy->CompletedTask(recv, 0), L"FIN without ACK!");
        // Successful FIN enters CompletedTransfer before recording zero (which short-circuits
        // IsCompleted in the guard). Missing ACK! enters ErrorIoFailed before recording its
        // first nonzero pattern error. Neither exposes a completed transfer with a running
        // last error to later calls: those statuses hit the cache, not the protocol guard.
        const auto expected = requireAck ? c_lastErrorTooFew : m_zero;
        Assert::AreEqual(expected, policy->GetLastError());
        Assert::AreEqual(expected, policy->UpdateLastError(WSAECONNRESET));
        Assert::AreEqual(expected, policy->UpdateLastError(NO_ERROR));
        Assert::AreEqual(expected, policy->GetLastError());
        Assert::IsTrue(policy->IsCompleted());
        VerifyNoMoreIo(policy);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerZeroStatusLeavesPostedDonePending)
    {
        auto policy = PrepareServerDone(requireAck);
        uint32_t buffer{};
        const auto done = RequestSendStatus(policy, &buffer);

        Assert::AreEqual(c_lastErrorRunning, policy->GetLastError());
        Assert::AreEqual(0u, policy->UpdateLastError(NO_ERROR));
        Assert::AreEqual(0u, policy->GetLastError());
        Assert::IsFalse(policy->IsCompleted());
        Assert::AreEqual(ctsIoPatternType::NoIo, policy->AdvanceToNextPatternType(), L"zero status does not clear pending DONE");
        Assert::AreEqual(ctsIoPatternError::NoError, policy->CompletedTask(done, c_completionMessageSize));
        Assert::AreEqual(requireAck ? ctsIoPatternType::RecvCompletionAck : ctsIoPatternType::RequestFin,
            policy->AdvanceToNextPatternType(), L"DONE completion clears pending and advances");
        Assert::IsFalse(policy->IsCompleted());
        Assert::AreEqual(0u, policy->GetLastError());
    }

    SERVER_POLICY_TEST_METHOD(TCPServerResetBeforePayloadIsCompleteFails)
    {
        {
            auto policy = InitServerGracefulShutdownTest(200, requireAck);
            (void)RequestConnectionGuid(policy);
            VerifyNoMoreIo(policy);
            AssertServerTerminalStatus(*policy, WSAECONNRESET, WSAECONNRESET, L"reset with GUID pending, not DONE or the returned ACK!");
        }
        {
            auto policy = InitServerGracefulShutdownTest(200, requireAck);
            RequestAndCompleteConnectionGuid(policy);
            (void)RequestMoreIo(policy, 100);
            const auto second = RequestMoreIo(policy, 100);
            Assert::AreEqual(ctsIoPatternError::NoError, policy->CompletedTask(second, 100));
            Assert::AreEqual(uint64_t{0}, policy->GetRemainingTransfer());
            Assert::IsTrue(policy->IsCurrentStateMoreIo());
            VerifyNoMoreIo(policy);
            AssertServerTerminalStatus(*policy, WSAECONNRESET, WSAECONNRESET, L"reset with the last payload still outstanding");
        }
    }

    SERVER_POLICY_TEST_METHOD(TCPServerDoneAndFinErrorMatrix)
    {
        // Posted DONE reset/abort and posted FIN statuses are covered by
        // TCPServerDoneSendResetWithoutAck, T6, TCPServerSingleIo_RST_* and T5c.
        // Unposted DONE short-circuits its reset check; FIN never checks pending.
        // FIN's reset, timeout and abort checks cannot be true together for one status.
        constexpr struct
        {
            ctsIoPatternType phase;
            bool posted;
            DWORD status;
            uint32_t compatResult;
            uint32_t ackResult;
            const wchar_t* step;
        } cases[] = {
            {.phase = ctsIoPatternType::SendCompletion, .posted = false, .status = WSAECONNRESET, .compatResult = WSAECONNRESET, .ackResult = WSAECONNRESET, .step = L"DONE not posted: reset"},
            {.phase = ctsIoPatternType::SendCompletion, .posted = true, .status = WSAETIMEDOUT, .compatResult = WSAETIMEDOUT, .ackResult = WSAETIMEDOUT, .step = L"DONE posted: timeout"},
            {.phase = ctsIoPatternType::SendCompletion, .posted = true, .status = WSAENETRESET, .compatResult = WSAENETRESET, .ackResult = WSAENETRESET, .step = L"DONE posted: network reset"},
            {.phase = ctsIoPatternType::RequestFin, .posted = false, .status = WSAECONNRESET, .compatResult = NO_ERROR, .ackResult = NO_ERROR, .step = L"FIN not posted: reset"},
            {.phase = ctsIoPatternType::RequestFin, .posted = false, .status = WSAECONNABORTED, .compatResult = NO_ERROR, .ackResult = WSAECONNABORTED, .step = L"FIN not posted: abort"},
            {.phase = ctsIoPatternType::RequestFin, .posted = false, .status = WSAETIMEDOUT, .compatResult = NO_ERROR, .ackResult = WSAETIMEDOUT, .step = L"FIN not posted: timeout"},
            {.phase = ctsIoPatternType::RequestFin, .posted = false, .status = WSAENETRESET, .compatResult = WSAENETRESET, .ackResult = WSAENETRESET, .step = L"FIN not posted: network reset"},
        };
        for (const auto& test : cases)
        {
            auto policy = PrepareServerDone(requireAck);
            uint32_t buffer{};
            if (test.phase == ctsIoPatternType::RequestFin)
            {
                const auto done = RequestSendStatus(policy, &buffer);
                Assert::AreEqual(ctsIoPatternError::NoError, policy->CompletedTask(done, c_completionMessageSize), test.step);
                CompleteServerAckExchange(*policy, requireAck);
            }
            else if (test.posted)
            {
                (void)RequestSendStatus(policy, &buffer);
            }
            AssertServerTerminalStatus(*policy, test.status, requireAck ? test.ackResult : test.compatResult, test.step);
        }
    }

    TEST_METHOD(TCPServerReceiveAndReturnAckErrorMatrix)
    {
        // Compatibility mode has no ACK! exchange. Only one control phase can match at a time.
        // An unposted confirmation skips its reset check; the reset rows isolate the pending flag.
        constexpr struct
        {
            ctsIoPatternType phase;
            bool posted;
            DWORD status;
            uint32_t expected;
            const wchar_t* step;
        } cases[] = {
            {.phase = ctsIoPatternType::RecvCompletionAck, .posted = false, .status = WSAECONNRESET, .expected = WSAECONNRESET, .step = L"ACK! receive not posted: reset"},
            {.phase = ctsIoPatternType::RecvCompletionAck, .posted = true, .status = WSAECONNRESET, .expected = WSAECONNRESET, .step = L"ACK! receive posted: reset"},
            {.phase = ctsIoPatternType::SendAckConfirmation, .posted = false, .status = WSAECONNRESET, .expected = WSAECONNRESET, .step = L"ACK! send not posted: reset"},
            {.phase = ctsIoPatternType::SendAckConfirmation, .posted = true, .status = WSAECONNRESET, .expected = NO_ERROR, .step = L"ACK! send posted: reset"},
            {.phase = ctsIoPatternType::SendAckConfirmation, .posted = true, .status = WSAECONNABORTED, .expected = WSAECONNABORTED, .step = L"ACK! send posted: abort"},
            {.phase = ctsIoPatternType::SendAckConfirmation, .posted = true, .status = WSAETIMEDOUT, .expected = WSAETIMEDOUT, .step = L"ACK! send posted: timeout"},
            {.phase = ctsIoPatternType::SendAckConfirmation, .posted = true, .status = WSAENETRESET, .expected = WSAENETRESET, .step = L"ACK! send posted: network reset"},
        };
        for (const auto& test : cases)
        {
            auto policy = PrepareServerDone(true);
            uint32_t buffer{};
            const auto done = RequestSendStatus(policy, &buffer);
            Assert::AreEqual(ctsIoPatternError::NoError, policy->CompletedTask(done, c_completionMessageSize), test.step);
            char ack[] = "ACK!";
            char confirmation[] = "ACK!";
            if (test.phase == ctsIoPatternType::SendAckConfirmation || test.posted)
            {
                const auto recv = PostServerControlTask(*policy, ctsIoPatternType::RecvCompletionAck, ctsTaskAction::Recv, ack, c_completionMessageSize);
                if (test.phase == ctsIoPatternType::SendAckConfirmation)
                {
                    Assert::AreEqual(ctsIoPatternError::NoError, policy->CompletedTask(recv, c_completionMessageSize), test.step);
                    if (test.posted)
                    {
                        (void)PostServerControlTask(*policy, test.phase, ctsTaskAction::Send, confirmation, c_completionMessageSize);
                    }
                }
            }
            AssertServerTerminalStatus(*policy, test.status, test.expected, test.step);
        }
    }

    SERVER_POLICY_TEST_METHOD(TCPServerDoneSendResetWithoutAck)
    {
        for (const bool postAck : {false, true})
        {
            auto policy = PrepareServerDone(requireAck);
            uint32_t status{};
            (void)RequestSendStatus(policy, &status);
            if (!requireAck)
            {
                AssertServerTerminalStatus(*policy, WSAECONNRESET, NO_ERROR, L"compatibility mode completes on a posted DONE reset");
                return;
            }

            Assert::AreEqual(c_lastErrorRunning, policy->UpdateLastError(WSAECONNRESET), L"DONE reset is not proof of delivery");
            if (postAck)
            {
                char buffer[c_completionMessageSize]{};
                (void)PostServerControlTask(*policy, ctsIoPatternType::RecvCompletionAck, ctsTaskAction::Recv, buffer, sizeof(buffer));
            }
            AssertServerTerminalStatus(*policy, WSAECONNRESET, WSAECONNRESET,
                postAck ? L"ACK! posted after DONE reset: reset" : L"ACK! not posted after DONE reset: reset");
        }
    }

    TEST_METHOD(TCPServerValidAckCanFollowDoneSendReset)
    {
        auto policy = PrepareServerDone(true);
        uint32_t status{};
        (void)RequestSendStatus(policy, &status);
        Assert::AreEqual(c_lastErrorRunning, policy->UpdateLastError(WSAECONNRESET));
        Assert::AreEqual(c_lastErrorRunning, policy->GetLastError());
        Assert::IsFalse(policy->IsCompleted());

        // Posting ACK! proves the failed DONE is no longer pending.
        CompleteServerAckExchange(*policy, true);
        Assert::AreEqual(c_lastErrorRunning, policy->GetLastError());
        const auto fin = RequestFin(policy);
        Assert::AreEqual(ctsIoPatternError::SuccessfullyCompleted, policy->CompletedTask(fin, 0));
        Assert::AreEqual(0u, policy->GetLastError());
        Assert::IsTrue(policy->IsCompleted());
        VerifyNoMoreIo(policy);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerSingleIo_FIN)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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
        testTask = RequestServerFin(testPattern, requireAck);
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerSingleIo_RST_connreset)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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
        (void)RequestServerFin(testPattern, requireAck);
        // The engine routes a failed FIN Recv to UpdateLastError only.
        Assert::AreEqual(m_zero, testPattern->UpdateLastError(WSAECONNRESET));
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(m_zero, testPattern->GetLastError());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerSingleIo_RST_connaborted)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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

        // Only the compatibility listener tolerates an aborted FIN receive.
        (void)RequestServerFin(testPattern, requireAck);
        const auto expected = requireAck ? static_cast<uint32_t>(WSAECONNABORTED) : m_zero;
        Assert::AreEqual(expected, testPattern->UpdateLastError(WSAECONNABORTED));
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(expected, testPattern->GetLastError());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerSingleIo_RST_timedout)
    {
        auto testPattern = InitServerGracefulShutdownTest(100, requireAck);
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

        // Only the compatibility listener tolerates a timed-out FIN receive.
        (void)RequestServerFin(testPattern, requireAck);
        const auto expected = requireAck ? static_cast<uint32_t>(WSAETIMEDOUT) : m_zero;
        Assert::AreEqual(expected, testPattern->UpdateLastError(WSAETIMEDOUT));
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(expected, testPattern->GetLastError());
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
        CompleteClientAckSend(testPattern);
        testTask = RequestGracefulShutdown(testPattern);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        // Request FIN task
        CompleteClientAckConfirmation(testPattern);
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
        CompleteClientAckSend(testPattern);
        CompleteClientAckConfirmation(testPattern);
        testTask = RequestHardShutdown(testPattern);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        CompleteIoAndVerifySuccess(testPattern, testTask, 0);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        VerifyNoMoreIo(testPattern);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerMultipleIo)
    {
        auto testPattern = InitServerGracefulShutdownTest(100 * 3, requireAck);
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
        testTask = RequestServerFin(testPattern, requireAck);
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        CompleteClientAckSend(testPattern);
        const ctsTask shutdown_task = RequestGracefulShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, shutdown_task, 0);
        Assert::IsFalse(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());
        //
        // Request FIN task
        //
        CompleteClientAckConfirmation(testPattern);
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        CompleteClientAckSend(testPattern);
        CompleteClientAckConfirmation(testPattern);
        const ctsTask shutdown_task = RequestHardShutdown(testPattern);
        CompleteIoAndVerifySuccess(testPattern, shutdown_task, 4);
        Assert::IsTrue(testPattern->IsCompleted());
        Assert::AreEqual(static_cast<uint64_t>(m_zero), testPattern->GetRemainingTransfer());

        VerifyNoMoreIo(testPattern);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerOverlappingMultipleIo)
    {
        auto testPattern = InitServerGracefulShutdownTest(100 * 3, requireAck);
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        const ctsTask fin_task = RequestServerFin(testPattern, requireAck);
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
        //
        // Since failed should be no more IO
        //
        VerifyNoMoreIo(testPattern);
    }

    SERVER_POLICY_TEST_METHOD(TCPServerFailingOneIoWithOverlappingMultipleIo)
    {
        auto testPattern = InitServerGracefulShutdownTest(100 * 3, requireAck);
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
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
        Assert::AreEqual(ctsIoPatternType::NoIo, testPattern->AdvanceToNextPatternType());
        //
        // Since failed should be no more IO
        //
        VerifyNoMoreIo(testPattern);
    }

};

#undef SERVER_POLICY_TEST_METHOD
}
