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

// legacy last-error values (Eh:46-49 are int; the last error is a uint32_t)
constexpr uint32_t c_lastErrorRunning = static_cast<uint32_t>(c_statusIoRunning);
constexpr uint32_t c_lastErrorTooFew = static_cast<uint32_t>(c_statusErrorNotAllDataTransferred);
constexpr uint32_t c_lastErrorTooMany = static_cast<uint32_t>(c_statusErrorTooMuchDataTransferred);
constexpr uint32_t c_lastErrorCorrupted = static_cast<uint32_t>(c_statusErrorDataDidNotMatchBitPattern);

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

//
// TEMPORARY policy test driver (2d): mirrors legacy ctsIoPattern::CompleteIo (ctsIOPattern.cpp:365-535) step by step
// for Send/Recv/GracefulShutdown/HardShutdown completions (E:407-422), plus the completion tail (E:528-531), so the
// policy can be compared with the legacy engine. Batch 4's engine-level differential replaces it; delete it then.
// Not mirrored: recv-buffer and RIO bookkeeping (E:368-390), None/Abort/FatalAbort (E:394-405), byte statistics and
// CompleteTaskBackToPattern (E:506-522; Push/Pull always return NoError there).
// bufferMatches stands in for VerifyBuffer (E:487).
//
template <typename Policy>
void DispatchCompletion(Policy& policy, const ctsTask& task, uint32_t status, uint32_t bytes, bool bufferMatches)
{
    auto verifyIo = true; // E:424
    if (ctsTask::BufferType::TcpConnectionId == task.m_bufferType ||
        ctsTask::BufferType::CompletionMessage == task.m_bufferType) // E:425-426
    {
        verifyIo = false; // E:429
        if (status != NO_ERROR)
        {
            policy.UpdateLastError(status); // E:431-433
        }
        else
        {
            policy.UpdateLastPatternError(policy.CompletedTask(task, bytes)); // E:438
        }
    }
    else if (status != NO_ERROR) // E:441
    {
        // E:447-450: a failed Recv after the pattern completed is ignored, and verifyIo stays true
        const bool lateRecv = ctsTaskAction::Recv == task.m_ioAction && policy.IsCompleted();
        if (!lateRecv && policy.UpdateLastError(status) != c_lastErrorRunning) // E:453-454
        {
            verifyIo = false; // E:457
        }
    }

    if (verifyIo) // E:462
    {
        const auto patternStatus = policy.CompletedTask(task, bytes); // E:467
        policy.UpdateLastPatternError(patternStatus); // E:469
        if (ctsConfig::ProtocolType::TCP == ctsConfig::g_configSettings->Protocol &&
            ctsConfig::g_configSettings->ShouldVerifyBuffers &&
            ctsTaskAction::Recv == task.m_ioAction &&
            task.m_trackIo &&
            (ctsIoPatternError::SuccessfullyCompleted == patternStatus || ctsIoPatternError::NoError == patternStatus)) // E:476-480
        {
            if (!bufferMatches) // E:487
            {
                policy.UpdateLastError(c_lastErrorCorrupted); // E:489
            }
        }
    }

    if (policy.IsCompleted()) // E:528
    {
        policy.UpdateLastError(NO_ERROR); // E:530
    }
}

// Records how DispatchCompletion routes a completion (D9, D11-D13); UpdateLastError(nonzero) simulates a failed state.
struct RecordingPolicy
{
    bool m_isCompleted = false;
    uint32_t m_lastError = c_lastErrorRunning;
    uint32_t m_completedTaskCalls = 0;
    ctsIoPatternError m_completedTaskResult = ctsIoPatternError::NoError;
    std::vector<uint32_t> m_updateLastErrorArgs;

    [[nodiscard]] bool IsCompleted() const noexcept
    {
        return m_isCompleted;
    }

    ctsIoPatternError CompletedTask(const ctsTask&, uint32_t) noexcept
    {
        ++m_completedTaskCalls;
        return m_completedTaskResult;
    }

    [[nodiscard]] bool ReceivedLastError(uint32_t error) const
    {
        return std::find(m_updateLastErrorArgs.begin(), m_updateLastErrorArgs.end(), error) != m_updateLastErrorArgs.end();
    }

    uint32_t UpdateLastError(DWORD error)
    {
        m_updateLastErrorArgs.push_back(error);
        if (c_lastErrorRunning == m_lastError && error != NO_ERROR)
        {
            m_lastError = error;
            m_isCompleted = true;
        }
        return m_lastError;
    }

    void UpdateLastPatternError(ctsIoPatternError) noexcept
    {
    }
};

//
// Lockstep differential: the real legacy engine (oracle b: MakeIoPattern/InitiateIo/CompleteIo) and the policy
// driven through DispatchCompletion get the same tasks, statuses and byte counts. The legacy engine builds each
// task; the policy is given a copy. A buffer mismatch is produced on the legacy side by corrupting task.m_buffer.
//
template <typename Role>
class LockstepDifferential
{
public:
    LockstepDifferential() :
        m_legacy(ctsIoPattern::MakeIoPattern()),
        m_policy(std::make_unique<ctsIoPatternProtocolPolicy<Role>>())
    {
    }

    // posts the next task on both sides; the policy must ask for the expected protocol step
    ctsTask Post(ctsIoPatternType expectedPolicyType, ctsTaskAction expectedAction)
    {
        const ctsTask task = m_legacy->InitiateIo();
        Assert::AreEqual(expectedPolicyType, m_policy->GetNextPatternType());
        Assert::IsTrue(expectedAction == task.m_ioAction, L"legacy built an unexpected task action");
        m_policy->NotifyNextTask(task);
        return task;
    }

    void Complete(const ctsTask& task, uint32_t status, uint32_t bytes, bool bufferMatches = true)
    {
        if (ctsTaskAction::Recv == task.m_ioAction && ctsTask::BufferType::Dynamic == task.m_bufferType)
        {
            // what the peer would have sent: the shared pattern at the task's expected offset
            memcpy_s(task.m_buffer, task.m_bufferLength, ctsIoPattern::AccessSharedBuffer() + task.m_expectedPatternOffset, bytes);
            if (!bufferMatches)
            {
                task.m_buffer[0] = static_cast<char>(~task.m_buffer[0]);
            }
        }
        m_legacy->CompleteIo(task, bytes, status);
        DispatchCompletion(*m_policy, task, status, bytes, bufferMatches);
    }

    void AssertLastError(uint32_t expected, const wchar_t* step) const
    {
        Assert::AreEqual(expected, m_legacy->GetLastPatternError(), step);
        Assert::AreEqual(expected, m_policy->GetLastError(), step);
    }

    [[nodiscard]] ctsIoPattern& Legacy() const noexcept
    {
        return *m_legacy;
    }

    [[nodiscard]] ctsIoPatternProtocolPolicy<Role>& Policy() const noexcept
    {
        return *m_policy;
    }

private:
    std::shared_ptr<ctsIoPattern> m_legacy;
    std::unique_ptr<ctsIoPatternProtocolPolicy<Role>> m_policy;
};

// configures a TCP connection for the lockstep tests: Pull = server sends, client receives; Push = the reverse
static void ConfigureLockstep(bool listening, ctsConfig::IoPatternType ioPattern, uint64_t transferSize, uint32_t bufferSize)
{
    g_isListening = listening;
    ctsConfig::g_configSettings->IoPattern = ioPattern;
    g_transferSize = transferSize;
    g_bufferSize = bufferSize;
}

// completes the connection ID exchange (server Send / client Recv, 16 bytes); both sides move to MoreIo
template <typename Role>
void CompleteConnectionId(LockstepDifferential<Role>& lockstep)
{
    const auto expectedType = g_isListening ? ctsIoPatternType::SendConnectionGuid : ctsIoPatternType::RecvConnectionGuid;
    const auto expectedAction = g_isListening ? ctsTaskAction::Send : ctsTaskAction::Recv;
    const auto task = lockstep.Post(expectedType, expectedAction);
    lockstep.Complete(task, NO_ERROR, ctsStatistics::ConnectionIdLength);
    lockstep.AssertLastError(c_lastErrorRunning, L"after the connection ID");
}

// D3 scenario: Pull client, 200 bytes in two 100-byte Recvs; the second completes with 0 bytes (S:359-370)
static LockstepDifferential<ctsIoPatternProtocolTcpClient> RunClientPayloadTooFew()
{
    ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
    LockstepDifferential<ctsIoPatternProtocolTcpClient> lockstep;
    CompleteConnectionId(lockstep);
    auto task = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
    lockstep.Complete(task, NO_ERROR, 100);
    lockstep.AssertLastError(c_lastErrorRunning, L"after the first payload Recv");
    task = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
    lockstep.Complete(task, NO_ERROR, 0);
    return lockstep;
}

// D4 scenario: Pull client, full exchange, then the FIN Recv completes with 1 byte (S:466-471)
static LockstepDifferential<ctsIoPatternProtocolTcpClient> RunClientFinTooMany()
{
    ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
    LockstepDifferential<ctsIoPatternProtocolTcpClient> lockstep;
    CompleteConnectionId(lockstep);
    auto task = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
    lockstep.Complete(task, NO_ERROR, 100);
    task = lockstep.Post(ctsIoPatternType::RecvCompletion, ctsTaskAction::Recv);
    lockstep.Complete(task, NO_ERROR, c_completionMessageSize);
    task = lockstep.Post(ctsIoPatternType::GracefulShutdown, ctsTaskAction::GracefulShutdown);
    lockstep.Complete(task, NO_ERROR, 0);
    lockstep.AssertLastError(c_lastErrorRunning, L"before the FIN Recv");
    task = lockstep.Post(ctsIoPatternType::RequestFin, ctsTaskAction::Recv);
    lockstep.Complete(task, NO_ERROR, 1);
    return lockstep;
}

// D5 scenario: Push server with buffer verification, the only payload Recv completes in full but corrupted
static LockstepDifferential<ctsIoPatternProtocolTcpServer> RunServerPayloadCorrupted()
{
    ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
    ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
    LockstepDifferential<ctsIoPatternProtocolTcpServer> lockstep;
    CompleteConnectionId(lockstep);
    const auto task = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
    lockstep.Complete(task, NO_ERROR, 100, false);
    return lockstep;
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
    // 2d dispatch tests (plan D1-D13). Legacy halves run the real legacy engine (oracle b) or header-only legacy
    // ctsIoPatternState (oracle a, D7); the policy halves go through DispatchCompletion. Both assert the same
    // hard-coded expectations.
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

    TEST_METHOD(D2_ClientHappyPathIsRunningUntilTheTailThenZero)
    {
        // buffer verification on: positive control for the D5/D10 corruption checks
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
        LockstepDifferential<ctsIoPatternProtocolTcpClient> lockstep;
        CompleteConnectionId(lockstep);

        auto task = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
        lockstep.Complete(task, NO_ERROR, 100);
        lockstep.AssertLastError(c_lastErrorRunning, L"after the payload Recv");
        task = lockstep.Post(ctsIoPatternType::RecvCompletion, ctsTaskAction::Recv);
        lockstep.Complete(task, NO_ERROR, c_completionMessageSize);
        lockstep.AssertLastError(c_lastErrorRunning, L"after the completion message");
        task = lockstep.Post(ctsIoPatternType::GracefulShutdown, ctsTaskAction::GracefulShutdown);
        lockstep.Complete(task, NO_ERROR, 0);
        lockstep.AssertLastError(c_lastErrorRunning, L"after the graceful shutdown");
        task = lockstep.Post(ctsIoPatternType::RequestFin, ctsTaskAction::Recv);
        lockstep.Complete(task, NO_ERROR, 0);
        lockstep.AssertLastError(m_zero, L"after the FIN");
        Assert::IsTrue(lockstep.Policy().IsCompleted());
    }

    TEST_METHOD(D2_ServerHappyPathIsRunningUntilTheTailThenZero)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        LockstepDifferential<ctsIoPatternProtocolTcpServer> lockstep;
        CompleteConnectionId(lockstep);

        auto task = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
        lockstep.Complete(task, NO_ERROR, 100);
        lockstep.AssertLastError(c_lastErrorRunning, L"after the payload Recv");
        task = lockstep.Post(ctsIoPatternType::SendCompletion, ctsTaskAction::Send);
        lockstep.Complete(task, NO_ERROR, c_completionMessageSize);
        lockstep.AssertLastError(c_lastErrorRunning, L"after the completion message");
        task = lockstep.Post(ctsIoPatternType::RequestFin, ctsTaskAction::Recv);
        lockstep.Complete(task, NO_ERROR, 0);
        lockstep.AssertLastError(m_zero, L"after the FIN");
        Assert::IsTrue(lockstep.Policy().IsCompleted());
    }

    TEST_METHOD(D3_ShortPayloadReportsNotAllDataTransferred)
    {
        const auto lockstep = RunClientPayloadTooFew();
        lockstep.AssertLastError(c_lastErrorTooFew, L"after the 0-byte payload Recv");
        Assert::IsTrue(lockstep.Policy().IsCompleted());
        Assert::AreEqual(std::wstring(L"ErrorNotAllDataTransferred"), std::wstring(ctsIoPattern::BuildProtocolErrorString(lockstep.Legacy().GetLastPatternError())), L"legacy");
        Assert::AreEqual(std::wstring(L"ErrorNotAllDataTransferred"), std::wstring(ctsIoPattern::BuildProtocolErrorString(lockstep.Policy().GetLastError())), L"policy");
    }

    TEST_METHOD(D4_BytesOnTheFinRecvReportTooMuchDataTransferred)
    {
        const auto lockstep = RunClientFinTooMany();
        lockstep.AssertLastError(c_lastErrorTooMany, L"after the FIN Recv");
        Assert::IsTrue(lockstep.Policy().IsCompleted());
        Assert::AreEqual(std::wstring(L"ErrorTooMuchDataTransferred"), std::wstring(ctsIoPattern::BuildProtocolErrorString(lockstep.Legacy().GetLastPatternError())), L"legacy");
        Assert::AreEqual(std::wstring(L"ErrorTooMuchDataTransferred"), std::wstring(ctsIoPattern::BuildProtocolErrorString(lockstep.Policy().GetLastError())), L"policy");
    }

    TEST_METHOD(D5_CorruptedFinalPayloadReportsDataDidNotMatch)
    {
        const auto lockstep = RunServerPayloadCorrupted();
        lockstep.AssertLastError(c_lastErrorCorrupted, L"after the corrupted payload Recv");
        Assert::IsTrue(lockstep.Policy().IsCompleted());
        Assert::AreEqual(std::wstring(L"ErrorDataDidNotMatchBitPattern"), std::wstring(ctsIoPattern::BuildProtocolErrorString(lockstep.Legacy().GetLastPatternError())), L"legacy");
        Assert::AreEqual(std::wstring(L"ErrorDataDidNotMatchBitPattern"), std::wstring(ctsIoPattern::BuildProtocolErrorString(lockstep.Policy().GetLastError())), L"policy");
    }

    TEST_METHOD(D6_FirstIoErrorIsKeptWhenALaterRecvIsShort)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        ctsConfig::g_configSettings->PrePostRecvs = 2;
        LockstepDifferential<ctsIoPatternProtocolTcpClient> lockstep;
        CompleteConnectionId(lockstep);

        const auto firstRecv = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
        const auto secondRecv = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
        lockstep.Complete(firstRecv, WSAECONNRESET, 0);
        lockstep.AssertLastError(WSAECONNRESET, L"after the reset Recv");
        lockstep.Complete(secondRecv, NO_ERROR, 0);
        lockstep.AssertLastError(WSAECONNRESET, L"after the short Recv");
    }

    TEST_METHOD(D6_ProtocolErrorIsNotOverwrittenBySuccess)
    {
        auto lockstep = RunClientPayloadTooFew();
        lockstep.AssertLastError(c_lastErrorTooFew, L"after the 0-byte payload Recv");

        // policy only: legacy UpdateLastError/UpdateLastPatternError are protected (Eh:344, Eh:367)
        auto& policy = lockstep.Policy();
        Assert::AreEqual(c_lastErrorTooFew, policy.UpdateLastError(NO_ERROR));
        policy.UpdateLastPatternError(ctsIoPatternError::SuccessfullyCompleted);
        Assert::AreEqual(c_lastErrorTooFew, policy.GetLastError());
    }

    TEST_METHOD(D7_CompletedTaskMatchesLegacyStateOnTheClientGracefulPath)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, true, 100, 100, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, false, c_completionMessageSize, c_completionMessageSize, ctsIoPatternError::NoError},
            {ctsTaskAction::GracefulShutdown, false, 0, 0, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, false, c_completionMessageSize, 0, ctsIoPatternError::SuccessfullyCompleted}});
    }

    TEST_METHOD(D7_CompletedTaskMatchesLegacyStateOnTheClientHardPath)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        ctsConfig::g_configSettings->TcpShutdown = ctsConfig::TcpShutdownType::HardShutdown;
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, true, 100, 100, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, false, c_completionMessageSize, c_completionMessageSize, ctsIoPatternError::NoError},
            {ctsTaskAction::HardShutdown, false, 0, 0, ctsIoPatternError::SuccessfullyCompleted}});
    }

    TEST_METHOD(D7_CompletedTaskMatchesLegacyStateOnTheServerPath)
    {
        ConfigureLockstep(true, ctsConfig::IoPatternType::Push, 100, 100);
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpServer>({
            {ctsTaskAction::Send, false, ctsStatistics::ConnectionIdLength, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, true, 100, 100, ctsIoPatternError::NoError},
            {ctsTaskAction::Send, false, c_completionMessageSize, c_completionMessageSize, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, false, c_completionMessageSize, 0, ctsIoPatternError::SuccessfullyCompleted}});
    }

    TEST_METHOD(D7_CompletedTaskMatchesLegacyStateOnProtocolErrors)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        // a short connection ID (S:310-318)
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength, 1, ctsIoPatternError::TooFewBytes}});
        // a 0-byte payload before the transfer is complete (S:359-370)
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, true, 100, 0, ctsIoPatternError::TooFewBytes}});
        // bytes on the FIN Recv (S:466-471)
        AssertCompletedTaskMatchesLegacyState<ctsIoPatternProtocolTcpClient>({
            {ctsTaskAction::Recv, false, ctsStatistics::ConnectionIdLength, ctsStatistics::ConnectionIdLength, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, true, 100, 100, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, false, c_completionMessageSize, c_completionMessageSize, ctsIoPatternError::NoError},
            {ctsTaskAction::GracefulShutdown, false, 0, 0, ctsIoPatternError::NoError},
            {ctsTaskAction::Recv, false, c_completionMessageSize, 1, ctsIoPatternError::TooManyBytes}});
    }

    TEST_METHOD(D8_ProtocolErrorsAreRecognizedByLegacyIsProtocolError)
    {
        {
            const auto lockstep = RunClientPayloadTooFew();
            Assert::IsTrue(ctsIoPattern::IsProtocolError(lockstep.Legacy().GetLastPatternError()), L"legacy too few");
            Assert::IsTrue(ctsIoPattern::IsProtocolError(lockstep.Policy().GetLastError()), L"policy too few");
        }
        {
            ResetProtocolTestState();
            const auto lockstep = RunClientFinTooMany();
            Assert::IsTrue(ctsIoPattern::IsProtocolError(lockstep.Legacy().GetLastPatternError()), L"legacy too many");
            Assert::IsTrue(ctsIoPattern::IsProtocolError(lockstep.Policy().GetLastError()), L"policy too many");
        }
        {
            ResetProtocolTestState();
            const auto lockstep = RunServerPayloadCorrupted();
            Assert::IsTrue(ctsIoPattern::IsProtocolError(lockstep.Legacy().GetLastPatternError()), L"legacy corrupted");
            Assert::IsTrue(ctsIoPattern::IsProtocolError(lockstep.Policy().GetLastError()), L"policy corrupted");
        }
    }

    TEST_METHOD(D9_BufferIsNotVerifiedWhenThePatternReportsTooFew)
    {
        // checks only that a 0-byte mismatched Recv reports TooFewBytes (MAXINT-1); the policy has already recorded
        // TooFewBytes before the E:476-480 gate, so this cannot show the gate (see D9_FailedCompletedTaskSkipsBufferVerification)
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
        LockstepDifferential<ctsIoPatternProtocolTcpClient> lockstep;
        CompleteConnectionId(lockstep);

        const auto task = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
        lockstep.Complete(task, NO_ERROR, 0, false);
        lockstep.AssertLastError(c_lastErrorTooFew, L"after the 0-byte mismatched Recv");
    }

    TEST_METHOD(D9_FailedCompletedTaskSkipsBufferVerification)
    {
        // routing only (E:476-480): RecordingPolicy does not latch the pattern error, so a corruption report is visible
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferType = ctsTask::BufferType::Dynamic;
        task.m_trackIo = true;
        task.m_bufferLength = 100;

        RecordingPolicy failed;
        failed.m_completedTaskResult = ctsIoPatternError::TooFewBytes;
        DispatchCompletion(failed, task, NO_ERROR, 0, false);
        Assert::AreEqual(1u, failed.m_completedTaskCalls);
        Assert::IsFalse(failed.ReceivedLastError(c_lastErrorCorrupted), L"TooFewBytes must skip buffer verification");

        RecordingPolicy succeeded;
        DispatchCompletion(succeeded, task, NO_ERROR, 100, false);
        Assert::AreEqual(1u, succeeded.m_completedTaskCalls);
        Assert::IsTrue(succeeded.ReceivedLastError(c_lastErrorCorrupted), L"NoError must verify the buffer");
    }

    TEST_METHOD(D10_CorruptedPayloadBeforeTheEndReportsDataDidNotMatch)
    {
        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 200, 100);
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
        LockstepDifferential<ctsIoPatternProtocolTcpClient> lockstep;
        CompleteConnectionId(lockstep);

        const auto task = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Recv);
        lockstep.Complete(task, NO_ERROR, 100, false);
        lockstep.AssertLastError(c_lastErrorCorrupted, L"after the corrupted Recv");
        Assert::IsTrue(lockstep.Policy().IsCompleted());
    }

    TEST_METHOD(D11_FailedRecvAfterCompletionIsRoutedToCompletedTask)
    {
        // routing only (U3, E:447-450): the legacy half is not implemented because legacy CompletedTask then
        // FAIL_FASTs on its in-flight accounting, which cannot run in-process (Q5)
        RecordingPolicy policy;
        policy.m_isCompleted = true;
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferType = ctsTask::BufferType::Dynamic;
        task.m_trackIo = true;
        task.m_bufferLength = 100;

        DispatchCompletion(policy, task, WSAECONNRESET, 0, true);
        Assert::AreEqual(1u, policy.m_completedTaskCalls);
        Assert::AreEqual(size_t{1}, policy.m_updateLastErrorArgs.size(), L"only the completion tail calls UpdateLastError");
        Assert::AreEqual(static_cast<uint32_t>(NO_ERROR), policy.m_updateLastErrorArgs[0]);
    }

    TEST_METHOD(D12_FailedConnectionIdIsRecordedAsTheIoError)
    {
        RecordingPolicy policy;
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_bufferType = ctsTask::BufferType::TcpConnectionId;
        task.m_bufferLength = ctsStatistics::ConnectionIdLength;

        DispatchCompletion(policy, task, WSAECONNRESET, 0, true);
        Assert::AreEqual(0u, policy.m_completedTaskCalls);
        Assert::IsFalse(policy.m_updateLastErrorArgs.empty());
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNRESET), policy.m_updateLastErrorArgs[0]);

        ConfigureLockstep(false, ctsConfig::IoPatternType::Pull, 100, 100);
        LockstepDifferential<ctsIoPatternProtocolTcpClient> lockstep;
        const auto connectionId = lockstep.Post(ctsIoPatternType::RecvConnectionGuid, ctsTaskAction::Recv);
        lockstep.Complete(connectionId, WSAECONNRESET, 0);
        lockstep.AssertLastError(WSAECONNRESET, L"after the failed connection ID");
        Assert::IsTrue(lockstep.Policy().IsCompleted());
    }

    TEST_METHOD(D13_FailedPayloadSendIsRecordedAsTheIoError)
    {
        RecordingPolicy policy;
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Send;
        task.m_bufferType = ctsTask::BufferType::Static;
        task.m_trackIo = true;
        task.m_bufferLength = 100;

        DispatchCompletion(policy, task, WSAECONNABORTED, 0, true);
        Assert::AreEqual(0u, policy.m_completedTaskCalls);
        Assert::IsFalse(policy.m_updateLastErrorArgs.empty());
        Assert::AreEqual(static_cast<uint32_t>(WSAECONNABORTED), policy.m_updateLastErrorArgs[0]);

        ConfigureLockstep(false, ctsConfig::IoPatternType::Push, 200, 100);
        LockstepDifferential<ctsIoPatternProtocolTcpClient> lockstep;
        CompleteConnectionId(lockstep);
        const auto send = lockstep.Post(ctsIoPatternType::MoreIo, ctsTaskAction::Send);
        lockstep.Complete(send, WSAECONNABORTED, 0);
        lockstep.AssertLastError(WSAECONNABORTED, L"after the failed Send");
        Assert::IsTrue(lockstep.Policy().IsCompleted());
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
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownReceivedTooFewBytesForConnectionGuid)
    {
        auto testPattern = InitClientHardShutdownTest(250);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, ctsStatistics::ConnectionIdLength - 1);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownReceivedZeroBytes)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownReceivedZeroBytes)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        const ctsTask testTask = RequestConnectionGuid(testPattern);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(GracefulShutdownReceivedZeroBytesAfterConnectionGuid)
    {
        auto testPattern = InitClientGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(HardShutdownReceivedZeroBytesAfterConnectionGuid)
    {
        auto testPattern = InitClientHardShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
        Assert::IsTrue(testPattern->IsCompleted());
        VerifyNoMoreIo(testPattern);
    }

    TEST_METHOD(TCPServerShutdownReceivedZeroBytesAfterConnectionGuid)
    {
        auto testPattern = InitServerGracefulShutdownTest(100);
        RequestAndCompleteConnectionGuid(testPattern);

        const ctsTask testTask = RequestMoreIo(testPattern, 100);
        testPattern->CompletedTask(testTask, 0);
        Assert::AreEqual(c_lastErrorTooFew, testPattern->GetLastError());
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
        [[maybe_unused]] const ctsTask finTask = RequestFin(testPattern);
        // the policy treats the reset as completion (2e aligns this with legacy); not failed, so the last error stays running
        Assert::AreEqual(c_lastErrorRunning, testPattern->UpdateLastError(WSAECONNRESET));
        Assert::IsTrue(testPattern->IsCompleted());
        // completion tail, as the engine does (E:528-531)
        Assert::AreEqual(m_zero, testPattern->UpdateLastError(NO_ERROR));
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
        [[maybe_unused]] const ctsTask finTask = RequestFin(testPattern);
        // the policy treats the reset as completion (2e aligns this with legacy); not failed, so the last error stays running
        Assert::AreEqual(c_lastErrorRunning, testPattern->UpdateLastError(WSAECONNABORTED));
        Assert::IsTrue(testPattern->IsCompleted());
        // completion tail, as the engine does (E:528-531)
        Assert::AreEqual(m_zero, testPattern->UpdateLastError(NO_ERROR));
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
        [[maybe_unused]] const ctsTask finTask = RequestFin(testPattern);
        // the policy treats the reset as completion (2e aligns this with legacy); not failed, so the last error stays running
        Assert::AreEqual(c_lastErrorRunning, testPattern->UpdateLastError(WSAETIMEDOUT));
        Assert::IsTrue(testPattern->IsCompleted());
        // completion tail, as the engine does (E:528-531)
        Assert::AreEqual(m_zero, testPattern->UpdateLastError(NO_ERROR));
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
