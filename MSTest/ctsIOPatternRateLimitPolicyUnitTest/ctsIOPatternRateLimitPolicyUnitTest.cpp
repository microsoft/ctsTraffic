/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// CTSTRAFFIC_UNIT_TESTS is defined project-wide (vcxproj PreprocessorDefinitions) so every TU in this
// DLL, including the legacy ctsIOPattern.cpp compiled into it, agrees on the simulated ctTimer clock.

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <ctString.hpp>
#include <ctTimer.hpp>
#include "ctsConfig.h"
#include "ctsIOTask.hpp"
#include "ctsStatistics.hpp"
#include "ctsIOPattern.h"
#include "ctsIOPatternRateLimitPolicy.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
template <>
std::wstring ToString<ctsTraffic::ctsTaskAction>(const ctsTraffic::ctsTaskAction& action)
{
    return ctsTraffic::ctsTask::PrintTaskAction(action);
}

template <>
std::wstring ToString<ctsTraffic::ctsIoStatus>(const ctsTraffic::ctsIoStatus& status)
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
    return L"Unknown_ctsIOStatus";
}
}

// Bind the test's simulated clock to the unit-test hook read by ctl::ctTimer::snap_qpc_as_msec().
int64_t& g_QpcTime = ctl::ctTimer::g_unitTestQpcTimeMs;

// Nonzero base clock: a 0 clock degenerates the legacy statistics' SetConditionally(now, 0).
constexpr int64_t c_testBaseTimeMs = 1000LL;
// One buffer capacity for the whole DLL: legacy sizes its shared buffers once per process (INIT_ONCE,
// first pattern wins), so this must never vary per test. Per-send lengths come from g_BufferSize.
constexpr uint32_t c_maxTestBufferSize = 64UL * 1024UL;
constexpr uint32_t c_minTestBufferSize = 1UL;

static uint64_t g_TransferSize = 0ULL;
static int64_t g_TcpBytesPerSecond = 0LL;
static uint32_t g_BufferSize = 0UL;
static bool g_IsListening = false;
static ctsTraffic::ctsConfig::MediaStreamSettings g_MediaStreamSettings;
// Fake-only knobs: count GetTcpBytesPerSecond() calls, and advance the simulated clock on each call so a
// test can see whether the rate is sampled before or after the quantum start time.
static uint32_t g_rateSampleCount = 0UL;
static int64_t g_qpcAdvanceOnRateSample = 0LL;

///
/// Fakes
///

namespace ctsTraffic::ctsConfig
{
ctsConfigSettings* g_configSettings;

void PrintConnectionResults(uint32_t) noexcept
{
}

void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t,
    const ctsTcpStatistics&) noexcept
{
}

void PrintConnectionResults(const wil::network::socket_address&, const wil::network::socket_address&, uint32_t,
    const ctsUdpStatistics&) noexcept
{
}

void PrintDebug(_In_ _Printf_format_string_ PCWSTR _text, ...) noexcept
{
    va_list va_args;
    va_start(va_args, _text);
    std::wstring outputString;
    wil::details::str_vprintf_nothrow<std::wstring>(outputString, _text, va_args);
    Logger::WriteMessage(outputString.c_str());
    va_end(va_args);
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
    return g_IsListening;
}

const MediaStreamSettings& GetMediaStream() noexcept
{
    return g_MediaStreamSettings;
}

int64_t GetTcpBytesPerSecond() noexcept
{
    ++g_rateSampleCount;
    g_QpcTime += g_qpcAdvanceOnRateSample;
    return g_TcpBytesPerSecond;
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
    return g_BufferSize;
}

uint64_t GetTransferSize() noexcept
{
    return g_TransferSize;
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
// Fresh settings and fake state for every test method: no test may depend on another's leftovers.
static void ResetRateLimitTestState()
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

    g_TcpBytesPerSecond = 0LL;
    g_TransferSize = 0ULL;
    g_BufferSize = 0UL;
    g_IsListening = false;
    g_rateSampleCount = 0UL;
    g_qpcAdvanceOnRateSample = 0LL;
    g_QpcTime = c_testBaseTimeMs;
}

TEST_MODULE_INITIALIZE(RateLimitModuleSetup)
{
    ResetRateLimitTestState();
}

TEST_MODULE_CLEANUP(RateLimitModuleCleanup)
{
    delete ctsConfig::g_configSettings;
    ctsConfig::g_configSettings = nullptr;
}

// One send in a rate-limit script. Times are relative to the pattern/policy construction time.
struct RateStep
{
    int64_t m_relativeTimeMs;
    uint32_t m_length;
    int64_t m_expectedOffsetMs;
    std::optional<int64_t> m_setPeriodBefore{};
    std::optional<int64_t> m_setRateBefore{};
    std::optional<uint32_t> m_setBurstCountBefore{};
    std::optional<uint32_t> m_setBurstDelayBefore{};
};

struct RateScript
{
    int64_t m_bytesPerSecond;
    int64_t m_periodMs;
    std::vector<RateStep> m_steps;
    int64_t m_qpcAdvanceOnRateSample{0};
    // BurstCount/BurstDelay in the config when the pattern/policy is constructed
    std::optional<uint32_t> m_burstCount{};
    std::optional<uint32_t> m_burstDelay{};
    // template burst policy offsets (U5-fix: delayed sends are N+1, 2N+1, ...); legacy uses the step values
    std::vector<int64_t> m_expectedBurstPolicyOffsets{};
};

static void ApplyStepConfig(const RateStep& step, int64_t ctorTimeMs)
{
    if (step.m_setPeriodBefore)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = *step.m_setPeriodBefore;
    }
    if (step.m_setRateBefore)
    {
        g_TcpBytesPerSecond = *step.m_setRateBefore;
    }
    if (step.m_setBurstCountBefore)
    {
        ctsConfig::g_configSettings->BurstCount = step.m_setBurstCountBefore;
    }
    if (step.m_setBurstDelayBefore)
    {
        ctsConfig::g_configSettings->BurstDelay = step.m_setBurstDelayBefore;
    }
    g_QpcTime = ctorTimeMs + step.m_relativeTimeMs;
}

// Runs the script through the unchanged legacy engine (ctsIoPattern, Push client) and returns the offsets.
static std::vector<int64_t> RunLegacyScript(const RateScript& script)
{
    g_TcpBytesPerSecond = script.m_bytesPerSecond;
    ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = script.m_periodMs;
    ctsConfig::g_configSettings->BurstCount = script.m_burstCount;
    ctsConfig::g_configSettings->BurstDelay = script.m_burstDelay;
    ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Push;
    g_IsListening = false;
    uint64_t totalBytes = 0;
    for (const auto& step : script.m_steps)
    {
        totalBytes += step.m_length;
    }
    // more than the script needs so the last scripted send is never cut short by the remaining transfer
    g_TransferSize = totalBytes + c_maxTestBufferSize;

    g_QpcTime = c_testBaseTimeMs;
    g_qpcAdvanceOnRateSample = script.m_qpcAdvanceOnRateSample;
    const auto ctorTimeMs = g_QpcTime;
    const auto samplesBefore = g_rateSampleCount;
    const std::shared_ptr pattern(ctsIoPattern::MakeIoPattern());
    g_qpcAdvanceOnRateSample = 0;
    Assert::AreEqual(samplesBefore + 1, g_rateSampleCount, L"legacy samples the rate exactly once, in the ctor");

    auto task = pattern->InitiateIo();
    Assert::AreEqual(ctsTaskAction::Recv, task.m_ioAction);
    Assert::AreEqual(ctsStatistics::ConnectionIdLength, task.m_bufferLength);
    Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(task, ctsStatistics::ConnectionIdLength, 0));

    std::vector<int64_t> offsets;
    for (const auto& step : script.m_steps)
    {
        ApplyStepConfig(step, ctorTimeMs);
        g_BufferSize = step.m_length;
        task = pattern->InitiateIo();
        Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction, L"legacy script step must produce a payload Send");
        Assert::AreEqual(step.m_length, task.m_bufferLength, L"legacy script step built an unexpected length");
        offsets.push_back(task.m_timeOffsetMilliseconds);
        // D1: no Send is returned while a delayed Send is outstanding, so complete it before the next step;
        // a completion does not touch the pacing state, so the offsets are unchanged
        if (task.m_timeOffsetMilliseconds > 0)
        {
            Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(task, task.m_bufferLength, 0), L"legacy: completing the delayed Send");
        }
    }
    return offsets;
}

// Runs the script through ctsIOPatternRateLimitPolicy<Throttle> built at the same simulated time and config.
static std::vector<int64_t> RunPolicyScript(const RateScript& script)
{
    g_TcpBytesPerSecond = script.m_bytesPerSecond;
    ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = script.m_periodMs;

    g_QpcTime = c_testBaseTimeMs;
    g_qpcAdvanceOnRateSample = script.m_qpcAdvanceOnRateSample;
    const auto ctorTimeMs = g_QpcTime;
    const auto samplesBefore = g_rateSampleCount;
    const auto policy = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();
    g_qpcAdvanceOnRateSample = 0;
    Assert::AreEqual(samplesBefore + 1, g_rateSampleCount, L"policy samples the rate exactly once, in the ctor");

    std::vector<int64_t> offsets;
    for (const auto& step : script.m_steps)
    {
        ApplyStepConfig(step, ctorTimeMs);
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Send;
        task.m_bufferLength = step.m_length;
        policy->update_time_offset(task, step.m_length);
        offsets.push_back(task.m_timeOffsetMilliseconds);
    }
    return offsets;
}

// Runs the script through ctsIOPatternRateLimitPolicy<Burst> built with the same config. One task object
// is reused for every step, so an offset left over from a delayed send would show up in the next step.
static std::vector<int64_t> RunBurstPolicyScript(const RateScript& script)
{
    g_TcpBytesPerSecond = script.m_bytesPerSecond;
    ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = script.m_periodMs;
    ctsConfig::g_configSettings->BurstCount = script.m_burstCount;
    ctsConfig::g_configSettings->BurstDelay = script.m_burstDelay;

    g_QpcTime = c_testBaseTimeMs;
    const auto ctorTimeMs = g_QpcTime;
    const auto samplesBefore = g_rateSampleCount;
    const auto policy = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitBurst>>();
    Assert::AreEqual(samplesBefore + 1, g_rateSampleCount, L"burst policy samples the rate exactly once, in the ctor");

    std::vector<int64_t> offsets;
    ctsTask task;
    task.m_ioAction = ctsTaskAction::Send;
    for (const auto& step : script.m_steps)
    {
        ApplyStepConfig(step, ctorTimeMs);
        task.m_bufferLength = step.m_length;
        policy->update_time_offset(task, step.m_length);
        offsets.push_back(task.m_timeOffsetMilliseconds);
    }
    return offsets;
}

static void AssertOffsets(const RateScript& script, const std::vector<int64_t>& actual, PCWSTR engine, const std::vector<int64_t>* expectedOverride = nullptr)
{
    Assert::AreEqual(script.m_steps.size(), actual.size());
    for (size_t index = 0; index < actual.size(); ++index)
    {
        const auto expected = expectedOverride ? (*expectedOverride)[index] : script.m_steps[index].m_expectedOffsetMs;
        const auto message = wil::str_printf<std::wstring>(
            L"%ws: step %zu (t=+%lld ms, %u bytes): expected offset %lld, got %lld",
            engine, index, script.m_steps[index].m_relativeTimeMs, script.m_steps[index].m_length,
            expected, actual[index]);
        Logger::WriteMessage((message + L"\n").c_str());
        Assert::AreEqual(expected, actual[index], message.c_str());
    }
}

static void VerifyLegacy(const RateScript& script)
{
    AssertOffsets(script, RunLegacyScript(script), L"legacy");
}

// Differential: legacy and the policy must both equal the hard-coded legacy values (so the test is not
// tautological), which also makes them equal to each other.
static void VerifyDifferential(const RateScript& script)
{
    const auto legacy = RunLegacyScript(script);
    const auto policy = RunPolicyScript(script);
    AssertOffsets(script, legacy, L"legacy");
    AssertOffsets(script, policy, L"policy");
}

static void VerifyPolicy(const RateScript& script)
{
    AssertOffsets(script, RunPolicyScript(script), L"policy");
}

static void VerifyBurstDifferential(const RateScript& script)
{
    const auto legacy = RunLegacyScript(script);
    const auto policy = RunBurstPolicyScript(script);
    AssertOffsets(script, legacy, L"legacy");
    Assert::AreEqual(script.m_steps.size(), script.m_expectedBurstPolicyOffsets.size(), L"script must define the template burst offsets");
    AssertOffsets(script, policy, L"burst policy", &script.m_expectedBurstPolicyOffsets);
}

// Burst scripts (rate 0 unless noted, so legacy takes the BurstCount branch; all sends at the ctor time).
// Legacy (ctsIOPattern.cpp CreateNewTask): the counter starts at BurstCount, is re-armed from the live
// config only when it is 0, then decremented; the send that brings it to 0 is itself delayed by BurstDelay.
// The template policy (U5-fix) delays the send after the burst instead: sends N+1, 2N+1, ...
namespace BurstScripts
{
    static RateScript Sends(int64_t bytesPerSecond, uint32_t burstCount, uint32_t burstDelay, std::vector<int64_t> expectedOffsets, std::vector<int64_t> templateOffsets = {})
    {
        RateScript script{.m_bytesPerSecond = bytesPerSecond, .m_periodMs = 100, .m_steps = {}};
        script.m_burstCount = burstCount;
        script.m_burstDelay = burstDelay;
        script.m_expectedBurstPolicyOffsets = std::move(templateOffsets);
        for (const auto expected : expectedOffsets)
        {
            script.m_steps.push_back({.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = expected});
        }
        return script;
    }

    // B1: count 1 delays every send, including the first
    static RateScript CountOneDelaysEverySend()
    {
        return Sends(0, 1, 50, {50, 50, 50, 50}, {0, 50, 50, 50});
    }

    // B2 (and B8 via the reused task): count 2 -> every 2nd send delayed, and the send after a delayed one is 0
    static RateScript CountTwoDelaysEverySecondSend()
    {
        return Sends(0, 2, 50, {0, 50, 0, 50, 0, 50}, {0, 0, 50, 0, 50, 0});
    }

    // B3: count 3, two full cycles
    static RateScript CountThreeDelaysEveryThirdSend()
    {
        return Sends(0, 3, 7, {0, 0, 7, 0, 0, 7}, {0, 0, 0, 7, 0, 0});
    }

    // B4: the count is re-armed from the live config: 2 -> 3 during the first burst, the next cycle is 3 long
    static RateScript CountReArmedFromLiveConfig()
    {
        auto script = Sends(0, 2, 50, {0, 50, 0, 0, 50, 0}, {0, 0, 50, 0, 0, 50});
        script.m_steps[1].m_setBurstCountBefore = 3;
        return script;
    }

    // B5: the delay is copied at construction; changing it afterwards has no effect
    static RateScript DelayCopiedAtConstruction()
    {
        auto script = Sends(0, 1, 50, {50, 50, 50}, {0, 50, 50});
        script.m_steps[1].m_setBurstDelayBefore = 75;
        return script;
    }

    // B9: BurstDelay 0 delays nothing in either engine, whatever the count
    static RateScript ZeroDelayNeverDelays()
    {
        return Sends(0, 2, 0, {0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0});
    }

    // B10: the template re-arms to the live count minus one (legacy re-arms to the live count and counts the
    // delayed send itself): count 1 raised to 2 before the second send
    static RateScript CountOneRaisedToTwo()
    {
        auto script = Sends(0, 1, 50, {50, 0, 50, 0, 50}, {0, 50, 0, 50, 0});
        script.m_steps[1].m_setBurstCountBefore = 2;
        return script;
    }

    // B11: N = 4 over two cycles: delayed sends 4, 8 (legacy) vs 5, 9 (template)
    static RateScript CountFourTwoCycles()
    {
        return Sends(0, 4, 9, {0, 0, 0, 9, 0, 0, 0, 9, 0}, {0, 0, 0, 0, 9, 0, 0, 0, 9});
    }

    // B7: a negative rate (budget < 0) is not paced by rate, so legacy applies burst: same as B2
    static RateScript NegativeRateUsesBurst()
    {
        return Sends(-100, 2, 50, {0, 50, 0, 50, 0, 50}, {0, 0, 50, 0, 50, 0});
    }

    // Precedence: with a positive budget legacy rate-limits and never applies burst (count 1 would delay every send)
    static RateScript PositiveRateIgnoresBurst()
    {
        RateScript script{.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {}};
        script.m_burstCount = 1;
        script.m_burstDelay = 50;
        for (uint32_t count = 0; count < 11; ++count)
        {
            script.m_steps.push_back({.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = count == 10 ? 100 : 0});
        }
        return script;
    }
}

// Scripts (rate 100 B/s and period 100 ms -> 10 bytes per quantum unless noted; times relative to ctor time).
namespace RateScripts
{
    // 1: sends within the budget at one instant are not delayed
    static RateScript WithinBudgetAtOneInstant()
    {
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 2, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 3, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 4, .m_expectedOffsetMs = 0}}};
    }

    // 2: fill a quantum exactly; the 11th send is delayed, then (Q-a) the next 9 go undelayed, the 21st is delayed again
    static RateScript FillExactlyThenRestOfFutureQuantumReleased()
    {
        RateScript script{.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {}};
        for (uint32_t count = 0; count < 21; ++count)
        {
            const int64_t expected = count == 10 ? 100 : count == 20 ? 200 : 0;
            script.m_steps.push_back({.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = expected});
        }
        return script;
    }

    // 3: strict '>' boundary: at exactly start+P the quantum does not roll over
    static RateScript StrictBoundaryAtExactlyOnePeriod()
    {
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 5, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 100, .m_length = 5, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 100, .m_length = 5, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 100, .m_length = 1, .m_expectedOffsetMs = 0}}};
    }

    // 3 contrast: same lengths with the second send just before the boundary
    static RateScript StrictBoundaryContrastJustBeforePeriod()
    {
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 5, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 99, .m_length = 5, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 100, .m_length = 5, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 100, .m_length = 1, .m_expectedOffsetMs = 0}}};
    }

    // 4: over-budget send at P-1, P, P+1 and 2.5P after a full quantum
    static RateScript OverBudgetAfterFullQuantum(int64_t sendTimeMs, int64_t expectedOffsetMs)
    {
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = sendTimeMs, .m_length = 1, .m_expectedOffsetMs = expectedOffsetMs}}};
    }

    // 5: multi-quantum buffer: the remainder is carried forward
    static RateScript MultiQuantumBufferCarriesRemainder()
    {
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 35, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 300}, {.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 0}}};
    }

    // 6: idle gap: the grid adjust clamps to zero and erases the bytes just sent (Q-c); filling afterwards proves it
    static RateScript IdleGapClampErasesBytes()
    {
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 3, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 1050, .m_length = 4, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 1051, .m_length = 4, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 1052, .m_length = 4, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 1052, .m_length = 1, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 1052, .m_length = 1, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 1052, .m_length = 1, .m_expectedOffsetMs = 48}}};
    }

    // 7: idle gap with a partial adjust (budget left after subtracting the skipped quanta)
    static RateScript IdleGapPartialAdjust()
    {
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 9, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 150, .m_length = 25, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 151, .m_length = 1, .m_expectedOffsetMs = 149}}};
    }

    // 8: first send long after the ctor: quanta stay on the ctor-time grid
    static RateScript FirstSendLongAfterCtorKeepsCtorGrid()
    {
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 250, .m_length = 4, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 260, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 270, .m_length = 1, .m_expectedOffsetMs = 30}}};
    }

    // 9: slow sender of a large buffer (10 B/s -> 1 byte per quantum, 100 B every 10 s): delay ignores elapsed time (Q-b)
    static RateScript SlowSenderLargeBufferIgnoresElapsedTime()
    {
        return {.m_bytesPerSecond = 10, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 100, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 10000, .m_length = 100, .m_expectedOffsetMs = 9900}, {.m_relativeTimeMs = 20000, .m_length = 100, .m_expectedOffsetMs = 9900}, {.m_relativeTimeMs = 30000, .m_length = 100, .m_expectedOffsetMs = 9900}}};
    }

    // 10: low rate, long period (1 B/s, 1000 ms -> 1 byte per quantum)
    static RateScript LowRateLongPeriod()
    {
        return {.m_bytesPerSecond = 1, .m_periodMs = 1000, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 1000}, {.m_relativeTimeMs = 500, .m_length = 1, .m_expectedOffsetMs = 1500}}};
    }

    // 12: the rate is sampled before the clock: sampling advances the clock 50 ms, so the quantum starts at +50
    static RateScript RateSampledBeforeQuantumStart()
    {
        RateScript script{.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 50, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 60, .m_length = 1, .m_expectedOffsetMs = 90}}};
        script.m_qpcAdvanceOnRateSample = 50;
        return script;
    }

    // 13: the rate is sampled once at construction; changing it afterwards has no effect
    static RateScript RateSampledOnceAtConstruction()
    {
        RateStep first{.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0};
        first.m_setRateBefore = 1000;
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {first, {.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 100}}};
    }

    // 14: the period is read live on every send
    static RateScript PeriodReadOnEverySend()
    {
        RateStep second{.m_relativeTimeMs = 50, .m_length = 1, .m_expectedOffsetMs = 150};
        second.m_setPeriodBefore = 200;
        return {.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, second}};
    }

    // 15: negative rate -> negative budget -> not paced
    static RateScript NegativeRateNotPaced()
    {
        return {.m_bytesPerSecond = -100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 50, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 150, .m_length = 100, .m_expectedOffsetMs = 0}}};
    }

    // 16: positive rate truncated to a zero budget (5 B/s * 100 ms / 1000 == 0) -> not paced
    static RateScript TruncatedZeroBudgetNotPaced()
    {
        return {.m_bytesPerSecond = 5, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 50, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 150, .m_length = 100, .m_expectedOffsetMs = 0}}};
    }

    // 17: rate 0 -> not paced
    static RateScript ZeroRateNotPaced()
    {
        return {.m_bytesPerSecond = 0, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 50, .m_length = 10, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 150, .m_length = 100, .m_expectedOffsetMs = 0}}};
    }
}

TEST_CLASS(ctsIOPatternRateLimitPolicyUnitTest)
{
public:
    TEST_METHOD_INITIALIZE(MethodSetup)
    {
        ResetRateLimitTestState();
    }

    TEST_METHOD(SendingDontThrottlePolicy)
    {
        g_TcpBytesPerSecond = 1LL;
        g_QpcTime = 1LL;

        const auto NoTimer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitDontThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        NoTimer->update_time_offset(test_task, 100);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        g_QpcTime = 2LL;
        NoTimer->update_time_offset(test_task, 100);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
    }

    TEST_METHOD(ReceivingDontThrottlePolicy)
    {
        g_TcpBytesPerSecond = 1LL;
        g_QpcTime = 1LL;

        const auto NoTimer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitDontThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Recv;

        NoTimer->update_time_offset(test_task, 100);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        g_QpcTime = 2LL;
        NoTimer->update_time_offset(test_task, 100);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
    }

    TEST_METHOD(ReceivingThrottlingPolicy)
    {
        g_TcpBytesPerSecond = 1LL;
        g_QpcTime = 1LL;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Recv;

        test_timer->update_time_offset(test_task, 100);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        g_QpcTime = 2LL;
        test_timer->update_time_offset(test_task, 100);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
    }


    ///
    /// tests if calling send() always at time zero
    ///
    TEST_METHOD(ExactlyOneBufferPerInterval_RequestBeforeSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 10LL;
        // one byte every 100ms
        constexpr uint32_t TestBytes = 1U;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        auto time_offset = 0LL;
        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            time_offset += 100LL;
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(time_offset, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(MoreThanOneBufferPerInterval_RequestBeforeSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 100LL;
        // ten bytes every 100ms
        constexpr uint32_t TestBytes = 1U;
        // should send 10 every 100ms
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        // legacy (Q-a): only the first send of each future quantum is delayed (by 100ms more each time);
        // the remaining 9 sends of that quantum go out with no delay while the quantum start is in the future
        auto time_offset = 0LL;
        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            auto expected_offset = 0LL;
            if (counter > 0)
            {
                if (0 == counter % 10)
                {
                    time_offset += 100;
                    expected_offset = time_offset;
                }
            }

            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(expected_offset, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(LessThanOneBufferPerInterval_RequestBeforeSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 10LL;
        // 100 bytes every 10 seconds
        constexpr uint32_t TestBytes = 100U;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        auto time_offset = 0LL;
        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            time_offset += 10000LL; // 10 seconds
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(time_offset, test_task.m_timeOffsetMilliseconds);
        }
    }

    ///
    /// tests if calling send() exactly on schedule
    ///
    TEST_METHOD(ExactlyOneBufferPerInterval_RequestOnSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 10LL;
        // one byte every 100ms
        constexpr uint32_t TestBytes = 1U;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            g_QpcTime += 100LL;
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(MoreThanOneBufferPerInterval_RequestOnSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 100LL;
        // ten bytes every 100ms
        constexpr uint32_t TestBytes = 1U;
        // should send 10 every 100ms
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            if (counter > 0)
            {
                if (0 == counter % 10)
                {
                    g_QpcTime += 100LL;
                }
            }
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(LessThanOneBufferPerInterval_RequestOnSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 10LL;
        // 100 bytes every 10 seconds
        constexpr uint32_t TestBytes = 100U;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            if (counter > 0)
            {
                g_QpcTime += 10000LL; // 10 seconds
            }
            test_timer->update_time_offset(test_task, TestBytes);
            // legacy (Q-a): a 100-byte send against a 1-byte budget always adds 99 future quanta (9900ms),
            // regardless of how much wall time has elapsed since the previous send
            Assert::AreEqual(counter == 0 ? 0LL : 9900LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    ///
    /// tests if calling send() one quantum *after* what was previously scheduled
    ///
    TEST_METHOD(ExactlyOneBufferPerInterval_RequestOneQuantumAfterSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 10LL;
        // one byte every 100ms
        constexpr uint32_t TestBytes = 1U;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            g_QpcTime += 200LL;
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(MoreThanOneBufferPerInterval_RequestOneQuantumAfterSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 100LL;
        // ten bytes every 100ms
        constexpr uint32_t TestBytes = 1U;
        // should send 10 every 100ms
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            if (counter > 0)
            {
                if (0 == counter % 10)
                {
                    g_QpcTime += 2000;
                }
            }
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(LessThanOneBufferPerInterval_RequestOneQuantumAfterSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 10LL;
        // 100 bytes every 10 seconds
        constexpr uint32_t TestBytes = 100U;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            if (counter > 0)
            {
                g_QpcTime += 11000; // 1 second after time expected
            }
            test_timer->update_time_offset(test_task, TestBytes);
            // legacy (Q-a): a 100-byte send against a 1-byte budget always adds 99 future quanta (9900ms),
            // regardless of how much wall time has elapsed since the previous send
            Assert::AreEqual(counter == 0 ? 0LL : 9900LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    ///
    /// tests if calling send() one quantum *before* what was previously scheduled
    ///
    TEST_METHOD(ExactlyOneBufferPerInterval_RequestOneQuantumBeforeSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 10LL;
        // one byte every 100ms
        constexpr uint32_t TestBytes = 1U;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(100LL, test_task.m_timeOffsetMilliseconds);

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            g_QpcTime += 100LL;
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(100LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(MoreThanOneBufferPerInterval_RequestOneQuantumBeforeSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 100LL;
        // ten bytes every 100ms
        constexpr uint32_t TestBytes = 1U;
        // should send 10 every 100ms
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        // fill the first 1 second (10 quantums)
        // legacy (Q-a): only the first send of each future quantum is delayed; the rest of that quantum is released
        auto expected_time = 0LL;
        for (uint32_t counter = 0; counter < 100; ++counter)
        {
            auto expected_offset = 0LL;
            if (0 == counter % 10)
            {
                if (counter > 0)
                {
                    expected_time += 100LL;
                    expected_offset = expected_time;
                }
            }
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(expected_offset, test_task.m_timeOffsetMilliseconds);
        }

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            if (0 == counter % 10)
            {
                if (counter > 0)
                {
                    g_QpcTime += 100LL;
                }
            }
            test_timer->update_time_offset(test_task, TestBytes);
            // legacy (Q-a): the quantum start stays 1 second ahead; only its first send is delayed
            Assert::AreEqual(0 == counter % 10 ? 1000LL : 0LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(LessThanOneBufferPerInterval_RequestOneQuantumBeforeSchedule)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;
        g_TcpBytesPerSecond = 10LL;
        // 100 bytes every 10 seconds
        constexpr uint32_t TestBytes = 100U;

        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(10000LL, test_task.m_timeOffsetMilliseconds);

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            g_QpcTime += 10000LL;
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(10000LL, test_task.m_timeOffsetMilliseconds);
        }
    }


    TEST_METHOD(SendingOneEvenlySplitPerQuantum)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;

        g_TcpBytesPerSecond = 10LL;
        constexpr uint32_t TestBytes = 2U;
        // 10 bytes per second, sending 2 bytes at a time, 
        // - should be evenly split 5 times per second (every 200ms)
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        constexpr auto ExpectedTimeOffset = 199LL;

        g_QpcTime = 1LL;
        test_timer->update_time_offset(test_task, TestBytes);
        Assert::AreEqual(ExpectedTimeOffset, test_task.m_timeOffsetMilliseconds);

        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            g_QpcTime += 200LL;
            // since time will be evenly offset by 200ms, 
            //   and we will aways be 1ms passed the 200ms slot,
            //   we should always require to wait 199ms
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(ExpectedTimeOffset, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(SendingManyEvenlySplitPerQuantum)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;

        g_TcpBytesPerSecond = 100LL;
        constexpr uint32_t TestBytes = 2U;
        // 100 bytes per second, sending 2 bytes at a time, 
        // - should send 5 2-byte sends every quantum
        // - followed by a time offset to the next 100ms offset
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        // expect the time offsets to look like:
        // send #1 : qpc_time 0 : time_offset 0 (sent 2 bytes)
        // send #2 : qpc_time 1 : time_offset 0 (sent 4 bytes)
        // send #3 : qpc_time 2 : time_offset 0 (sent 6 bytes)
        // send #4 : qpc_time 3 : time_offset 0 (sent 8 bytes)
        // send #5 : qpc_time 4 : time_offset 0 (sent 10 bytes) ** filled the quantum
        for (uint32_t counter = 0; counter < 5; ++counter)
        {
            Logger::WriteMessage(wil::str_printf<std::wstring>(
                L"QpcTime %lld : sending %u bytes : expect offset %lld\n",
                g_QpcTime, TestBytes, 0LL).c_str());
            test_timer->update_time_offset(test_task, TestBytes);
            Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
            // starting at zero, so increment afterwards in this loop
            ++g_QpcTime;
        }

        g_QpcTime = 4;
        // send #6 : qpc_time 5 : time_offset 95 (sent 12 bytes)
        // send #7 : qpc_time 101 : time_offset 0 (sent 14 byes) <1ms after the time it should be sent>
        // send #8 : qpc_time 102 : time_offset 0 (sent 16 bytes)
        // send #9 : qpc_time 103 : time_offset 0 (sent 18 bytes)
        // send #10 : qpc_time 104 : time_offset 0 (sent 20 bytes) ** filled the quantum

        // send #11 : qpc_time 105 : time_offset 95 (sent 22 bytes)
        // send #12 : qpc_time 201 : time_offset 0 (sent 24 bytes)
        // send #12 : qpc_time 202 : time_offset 0 (sent 26 bytes)
        // send #12 : qpc_time 203 : time_offset 0 (sent 28 bytes)
        // send #12 : qpc_time 204 : time_offset 0 (sent 30 bytes) ** filled the quantum
        for (uint32_t counter = 0; counter < 200; ++counter)
        {
            if (counter % 5 == 0)
            {
                ++g_QpcTime;
                Logger::WriteMessage(wil::str_printf<std::wstring>(
                    L"QpcTime %lld : sending %u bytes : expect offset %lld\n",
                    g_QpcTime, TestBytes, 95LL).c_str());
                test_timer->update_time_offset(test_task, TestBytes);
                Assert::AreEqual(95LL, test_task.m_timeOffsetMilliseconds);
            }
            else if (counter % 5 == 1)
            {
                // the 2nd send should offset by 96ms to start 1m into the next quantum
                g_QpcTime += 96;
                Logger::WriteMessage(wil::str_printf<std::wstring>(
                    L"QpcTime %lld : sending %u bytes : expect offset %lld\n",
                    g_QpcTime, TestBytes, 0LL).c_str());
                test_timer->update_time_offset(test_task, TestBytes);
                Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
            }
            else
            {
                ++g_QpcTime;
                Logger::WriteMessage(wil::str_printf<std::wstring>(
                    L"QpcTime %lld : sending %u bytes : expect offset %lld\n",
                    g_QpcTime, TestBytes, 0LL).c_str());
                test_timer->update_time_offset(test_task, TestBytes);
                Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);
            }
        }
    }

    TEST_METHOD(SendingSingleBufferPerQuantum)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;

        g_TcpBytesPerSecond = 10LL;
        constexpr uint32_t TestBytes = 10U;
        // 10 bytes per second (1 byte per 100ms quantum), sending 10 bytes at a time
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;
        g_QpcTime = 1LL;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        g_QpcTime += 1LL;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(998LL, test_task.m_timeOffsetMilliseconds);

        for (uint32_t counter = 0; counter < 10; ++counter)
        {
            g_QpcTime += 1000LL;
            test_timer->update_time_offset(test_task, TestBytes);
            Logger::WriteMessage(
                wil::str_printf<std::wstring>(
                    L"QPC %lld  -  offset %lld\n",
                    g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
            Assert::AreEqual(998LL, test_task.m_timeOffsetMilliseconds);
        }
    }

    TEST_METHOD(SendingDoubleBufferPerQuantum)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;

        g_TcpBytesPerSecond = 10LL;
        constexpr uint32_t TestBytes = 5U;
        // 10 bytes per second (1 byte per 100ms quantum), sending 5 bytes at a time
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        // first can be sent immediately
        g_QpcTime = 1LL;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        // second can be sent at half second
        g_QpcTime = 2LL;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(498LL, test_task.m_timeOffsetMilliseconds);

        // third must be sent at the next second
        g_QpcTime = 3LL;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(997LL, test_task.m_timeOffsetMilliseconds);

        g_QpcTime = 1000;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(500LL, test_task.m_timeOffsetMilliseconds);
    }

    TEST_METHOD(SendingTripleBufferPerQuantum)
    {
        ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        g_QpcTime = 0LL;

        g_TcpBytesPerSecond = 10LL;
        constexpr uint32_t TestBytes = 3U;
        // 10 bytes per second (1 byte per 100ms quantum), sending 3 bytes at a time
        const auto test_timer = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        ctsTask test_task;
        test_task.m_ioAction = ctsTaskAction::Send;

        // first can be sent immediately
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(0LL, test_task.m_timeOffsetMilliseconds);

        // second can be sent at one-thrid second
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(300LL, test_task.m_timeOffsetMilliseconds);

        // third must be sent at two-thrids second
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(600LL, test_task.m_timeOffsetMilliseconds);

        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(900LL, test_task.m_timeOffsetMilliseconds);

        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(1200LL, test_task.m_timeOffsetMilliseconds);

        g_QpcTime = 1000;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(500LL, test_task.m_timeOffsetMilliseconds);
        // for the time period 1500

        g_QpcTime = 2000;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        // legacy (Q-a): the over-budget path carries the quantum forward (no reset to now), so this is 200
        Assert::AreEqual(200LL, test_task.m_timeOffsetMilliseconds);

        g_QpcTime = 2000;
        test_timer->update_time_offset(test_task, TestBytes);
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(
                L"QPC %lld  -  offset %lld\n",
                g_QpcTime, test_task.m_timeOffsetMilliseconds).c_str());
        Assert::AreEqual(200LL, test_task.m_timeOffsetMilliseconds);
    }

    ///
    /// Differential: legacy engine vs the policy, both against hard-coded legacy values
    ///
    TEST_METHOD(Differential_WithinBudgetAtOneInstant)
    {
        VerifyDifferential(RateScripts::WithinBudgetAtOneInstant());
    }

    TEST_METHOD(Differential_FillExactlyThenRestOfFutureQuantumReleased)
    {
        VerifyDifferential(RateScripts::FillExactlyThenRestOfFutureQuantumReleased());
    }

    TEST_METHOD(Differential_StrictBoundaryAtExactlyOnePeriod)
    {
        VerifyDifferential(RateScripts::StrictBoundaryAtExactlyOnePeriod());
    }

    TEST_METHOD(Differential_StrictBoundaryContrastJustBeforePeriod)
    {
        VerifyDifferential(RateScripts::StrictBoundaryContrastJustBeforePeriod());
    }

    TEST_METHOD(Differential_OverBudgetAfterFullQuantum)
    {
        VerifyDifferential(RateScripts::OverBudgetAfterFullQuantum(99, 1));
        ResetRateLimitTestState();
        VerifyDifferential(RateScripts::OverBudgetAfterFullQuantum(100, 0));
        ResetRateLimitTestState();
        VerifyDifferential(RateScripts::OverBudgetAfterFullQuantum(101, 0));
        ResetRateLimitTestState();
        VerifyDifferential(RateScripts::OverBudgetAfterFullQuantum(250, 0));
    }

    TEST_METHOD(Differential_MultiQuantumBufferCarriesRemainder)
    {
        VerifyDifferential(RateScripts::MultiQuantumBufferCarriesRemainder());
    }

    TEST_METHOD(Differential_IdleGapClampErasesBytes)
    {
        VerifyDifferential(RateScripts::IdleGapClampErasesBytes());
    }

    TEST_METHOD(Differential_IdleGapPartialAdjust)
    {
        VerifyDifferential(RateScripts::IdleGapPartialAdjust());
    }

    TEST_METHOD(Differential_FirstSendLongAfterCtorKeepsCtorGrid)
    {
        VerifyDifferential(RateScripts::FirstSendLongAfterCtorKeepsCtorGrid());
    }

    TEST_METHOD(Differential_SlowSenderLargeBufferIgnoresElapsedTime)
    {
        VerifyDifferential(RateScripts::SlowSenderLargeBufferIgnoresElapsedTime());
    }

    TEST_METHOD(Differential_LowRateLongPeriod)
    {
        VerifyDifferential(RateScripts::LowRateLongPeriod());
    }

    TEST_METHOD(Differential_RateSampledBeforeQuantumStart)
    {
        VerifyDifferential(RateScripts::RateSampledBeforeQuantumStart());
    }

    TEST_METHOD(Differential_RateSampledOnceAtConstruction)
    {
        VerifyDifferential(RateScripts::RateSampledOnceAtConstruction());
    }

    TEST_METHOD(Differential_PeriodReadOnEverySend)
    {
        VerifyDifferential(RateScripts::PeriodReadOnEverySend());
    }

    ///
    /// Policy-only cases
    ///
    // P1: the period is read live on every send (a cached period would give 50)
    TEST_METHOD(Policy_PeriodReadOnEverySend)
    {
        VerifyPolicy(RateScripts::PeriodReadOnEverySend());
    }

    // P2: the rate is sampled before the clock (the clock-first order would give 40); sampled once
    TEST_METHOD(Policy_RateSampledBeforeQuantumStart)
    {
        VerifyPolicy(RateScripts::RateSampledBeforeQuantumStart());
        Assert::AreEqual(1UL, static_cast<unsigned long>(g_rateSampleCount));
    }

    // P5: a UINT32_MAX length (beyond legacy's buffer capacity, so policy-only) uses 64-bit arithmetic
    // and carries the remainder forward like legacy
    TEST_METHOD(Policy_MaxLengthCarriesRemainder)
    {
        RateScript script{.m_bytesPerSecond = 100, .m_periodMs = 100, .m_steps = {{.m_relativeTimeMs = 0, .m_length = UINT32_MAX, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 42949672900LL}, {.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 0}}};
        VerifyPolicy(script);
    }

    // the template's worst accepted configuration (ctsConfig: one send delayed at most 3,600,000 ms): a 3600 byte buffer at
    // 1 byte/second over a 1000 ms period fills 3600 quanta, and the next send is delayed exactly that long
    TEST_METHOD(Policy_WorstCaseAcceptedDelayIsExactlyOneHour)
    {
        RateScript script{.m_bytesPerSecond = 1, .m_periodMs = 1000, .m_steps = {{.m_relativeTimeMs = 0, .m_length = 3600, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = 1, .m_expectedOffsetMs = 3600000LL}}};
        VerifyPolicy(script);
    }

    // 2^40 bytes/second over the 1 hour period (the config's maxima): the budget is computed without overflow
    TEST_METHOD(Policy_MaximumAcceptedRateAndPeriodDoNotOverflowTheBudget)
    {
        RateScript script{.m_bytesPerSecond = 1LL << 40, .m_periodMs = 3600000, .m_steps = {{.m_relativeTimeMs = 0, .m_length = UINT32_MAX, .m_expectedOffsetMs = 0}, {.m_relativeTimeMs = 0, .m_length = UINT32_MAX, .m_expectedOffsetMs = 0}}};
        VerifyPolicy(script);
    }

    // P6: non-Send tasks keep a preset offset and do not consume budget
    TEST_METHOD(Policy_NonSendTaskLeavesOffsetAndStateUntouched)
    {
        g_TcpBytesPerSecond = 100LL;
        const auto policy = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitThrottle>>();

        for (const auto action : {ctsTaskAction::Recv, ctsTaskAction::None})
        {
            ctsTask task;
            task.m_ioAction = action;
            task.m_timeOffsetMilliseconds = 123LL;
            policy->update_time_offset(task, 1000);
            Assert::AreEqual(123LL, task.m_timeOffsetMilliseconds);
        }

        // a full quantum is still available: had the 1000-byte non-sends counted, this send would be delayed
        ctsTask send;
        send.m_ioAction = ctsTaskAction::Send;
        policy->update_time_offset(send, 10);
        Assert::AreEqual(0LL, send.m_timeOffsetMilliseconds);
        policy->update_time_offset(send, 1);
        Assert::AreEqual(100LL, send.m_timeOffsetMilliseconds);
    }

    ///
    /// Burst (batch 2b): differential against legacy CreateNewTask's BurstCount branch
    ///
    TEST_METHOD(Differential_Burst_CountOneDelaysEverySend)
    {
        VerifyBurstDifferential(BurstScripts::CountOneDelaysEverySend());
    }

    TEST_METHOD(Differential_Burst_CountTwoDelaysEverySecondSend)
    {
        VerifyBurstDifferential(BurstScripts::CountTwoDelaysEverySecondSend());
    }

    TEST_METHOD(Differential_Burst_CountThreeDelaysEveryThirdSend)
    {
        VerifyBurstDifferential(BurstScripts::CountThreeDelaysEveryThirdSend());
    }

    TEST_METHOD(Differential_Burst_CountReArmedFromLiveConfig)
    {
        VerifyBurstDifferential(BurstScripts::CountReArmedFromLiveConfig());
    }

    TEST_METHOD(Differential_Burst_DelayCopiedAtConstruction)
    {
        VerifyBurstDifferential(BurstScripts::DelayCopiedAtConstruction());
    }

    TEST_METHOD(Differential_Burst_NegativeRateUsesBurst)
    {
        VerifyBurstDifferential(BurstScripts::NegativeRateUsesBurst());
    }

    TEST_METHOD(Differential_Burst_ZeroDelayNeverDelays)
    {
        VerifyBurstDifferential(BurstScripts::ZeroDelayNeverDelays());
    }

    TEST_METHOD(Differential_Burst_CountOneRaisedToTwoRearmsFromLiveCountMinusOne)
    {
        VerifyBurstDifferential(BurstScripts::CountOneRaisedToTwo());
    }

    TEST_METHOD(Differential_Burst_CountFourDelaysNPlusOneAndTwoNPlusOne)
    {
        VerifyBurstDifferential(BurstScripts::CountFourTwoCycles());
    }

    // with a positive budget the Throttle policy matches legacy, which ignores the burst settings
    TEST_METHOD(Differential_PositiveRateIgnoresBurst)
    {
        VerifyDifferential(BurstScripts::PositiveRateIgnoresBurst());
    }

    // B6 (policy half): non-Send tasks keep a preset offset and do not advance the burst counter
    TEST_METHOD(Policy_Burst_NonSendTaskLeavesOffsetAndCounterUntouched)
    {
        ctsConfig::g_configSettings->BurstCount = 2;
        ctsConfig::g_configSettings->BurstDelay = 50;
        const auto policy = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitBurst>>();

        for (const auto action : {ctsTaskAction::Recv, ctsTaskAction::None, ctsTaskAction::Recv})
        {
            ctsTask task;
            task.m_ioAction = action;
            task.m_timeOffsetMilliseconds = 123LL;
            policy->update_time_offset(task, 10);
            Assert::AreEqual(123LL, task.m_timeOffsetMilliseconds);
        }

        // had any non-send counted, the burst would already be spent and the 3rd send would not be the delayed one
        ctsTask send;
        send.m_ioAction = ctsTaskAction::Send;
        policy->update_time_offset(send, 10);
        Assert::AreEqual(0LL, send.m_timeOffsetMilliseconds);
        policy->update_time_offset(send, 10);
        Assert::AreEqual(0LL, send.m_timeOffsetMilliseconds);
        policy->update_time_offset(send, 10);
        Assert::AreEqual(50LL, send.m_timeOffsetMilliseconds);
    }

    // B8: every send starts from offset 0 (legacy builds each send with m_timeOffsetMilliseconds = 0)
    TEST_METHOD(Policy_Burst_UndelayedSendResetsPresetOffset)
    {
        ctsConfig::g_configSettings->BurstCount = 2;
        ctsConfig::g_configSettings->BurstDelay = 50;
        const auto policy = std::make_unique<ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitBurst>>();

        ctsTask send;
        send.m_ioAction = ctsTaskAction::Send;
        send.m_timeOffsetMilliseconds = 999LL;
        policy->update_time_offset(send, 10);
        Assert::AreEqual(0LL, send.m_timeOffsetMilliseconds);
    }
};

///
/// Legacy characterization: the unchanged legacy ctsIoPattern rate algorithm is the oracle.
/// These must pass against legacy at all times; a failure means the test is wrong, not legacy.
///
TEST_CLASS(ctsIOPatternRateLimitLegacyUnitTest)
{
private:
    // Creates a pattern for the current config and completes the connection-ID exchange.
    static std::shared_ptr<ctsIoPattern> MakeConnectedPattern(ctsTaskAction expectedConnectionIdAction)
    {
        std::shared_ptr pattern(ctsIoPattern::MakeIoPattern());
        const auto task = pattern->InitiateIo();
        Assert::AreEqual(expectedConnectionIdAction, task.m_ioAction);
        Assert::AreEqual(ctsStatistics::ConnectionIdLength, task.m_bufferLength);
        // the connection ID is never paced
        Assert::AreEqual(0LL, task.m_timeOffsetMilliseconds);
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(task, ctsStatistics::ConnectionIdLength, 0));
        return pattern;
    }

    static ctsTask InitiateAndCheck(const std::shared_ptr<ctsIoPattern>& pattern, ctsTaskAction action, uint32_t length, int64_t offset)
    {
        const auto task = pattern->InitiateIo();
        Assert::AreEqual(action, task.m_ioAction);
        Assert::AreEqual(length, task.m_bufferLength);
        Assert::AreEqual(offset, task.m_timeOffsetMilliseconds);
        return task;
    }

public:
    TEST_METHOD_INITIALIZE(MethodSetup)
    {
        ResetRateLimitTestState();
    }

    TEST_METHOD(Legacy_WithinBudgetAtOneInstant)
    {
        VerifyLegacy(RateScripts::WithinBudgetAtOneInstant());
    }

    TEST_METHOD(Legacy_FillExactlyThenRestOfFutureQuantumReleased)
    {
        VerifyLegacy(RateScripts::FillExactlyThenRestOfFutureQuantumReleased());
    }

    TEST_METHOD(Legacy_StrictBoundaryAtExactlyOnePeriod)
    {
        VerifyLegacy(RateScripts::StrictBoundaryAtExactlyOnePeriod());
    }

    TEST_METHOD(Legacy_StrictBoundaryContrastJustBeforePeriod)
    {
        VerifyLegacy(RateScripts::StrictBoundaryContrastJustBeforePeriod());
    }

    TEST_METHOD(Legacy_OverBudgetAfterFullQuantum)
    {
        VerifyLegacy(RateScripts::OverBudgetAfterFullQuantum(99, 1));
        ResetRateLimitTestState();
        VerifyLegacy(RateScripts::OverBudgetAfterFullQuantum(100, 0));
        ResetRateLimitTestState();
        VerifyLegacy(RateScripts::OverBudgetAfterFullQuantum(101, 0));
        ResetRateLimitTestState();
        VerifyLegacy(RateScripts::OverBudgetAfterFullQuantum(250, 0));
    }

    TEST_METHOD(Legacy_MultiQuantumBufferCarriesRemainder)
    {
        VerifyLegacy(RateScripts::MultiQuantumBufferCarriesRemainder());
    }

    TEST_METHOD(Legacy_IdleGapClampErasesBytes)
    {
        VerifyLegacy(RateScripts::IdleGapClampErasesBytes());
    }

    TEST_METHOD(Legacy_IdleGapPartialAdjust)
    {
        VerifyLegacy(RateScripts::IdleGapPartialAdjust());
    }

    TEST_METHOD(Legacy_FirstSendLongAfterCtorKeepsCtorGrid)
    {
        VerifyLegacy(RateScripts::FirstSendLongAfterCtorKeepsCtorGrid());
    }

    TEST_METHOD(Legacy_SlowSenderLargeBufferIgnoresElapsedTime)
    {
        VerifyLegacy(RateScripts::SlowSenderLargeBufferIgnoresElapsedTime());
    }

    TEST_METHOD(Legacy_LowRateLongPeriod)
    {
        VerifyLegacy(RateScripts::LowRateLongPeriod());
    }

    // 11a: the server's connection-ID Send is not paced and consumes no budget
    TEST_METHOD(Legacy_ConnectionIdSendNotPaced)
    {
        ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Pull;
        g_IsListening = true;
        g_TcpBytesPerSecond = 100LL;
        g_TransferSize = 30ULL;
        g_BufferSize = 10UL;

        const auto pattern = MakeConnectedPattern(ctsTaskAction::Send);
        // same offsets as with no connection-ID send at all
        InitiateAndCheck(pattern, ctsTaskAction::Send, 10, 0);
        const auto delayed = InitiateAndCheck(pattern, ctsTaskAction::Send, 10, 100);
        // D1: the delayed Send completes before the next Send is returned; completion does not change the pacing
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(delayed, 10, 0));
        InitiateAndCheck(pattern, ctsTaskAction::Send, 10, 200);
    }

    // 11b: receives interleaved with sends (Duplex client) are not paced and consume no budget
    TEST_METHOD(Legacy_DuplexInterleavedRecvNotPaced)
    {
        ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Duplex;
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        ctsConfig::g_configSettings->PrePostSends = 1; // ideal send backlog == c_maxTestBufferSize (>= 15 bytes)
        g_IsListening = false;
        g_TcpBytesPerSecond = 100LL;
        g_TransferSize = 30ULL; // even: 15 bytes each way
        g_BufferSize = 5UL;

        const auto pattern = MakeConnectedPattern(ctsTaskAction::Recv);
        const auto heldRecv = InitiateAndCheck(pattern, ctsTaskAction::Recv, 5, 0);
        InitiateAndCheck(pattern, ctsTaskAction::Send, 5, 0);
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(heldRecv, 5, 0));
        InitiateAndCheck(pattern, ctsTaskAction::Recv, 5, 0);
        // still under budget (10 bytes counted): had a recv consumed budget, this send would already be delayed
        InitiateAndCheck(pattern, ctsTaskAction::Send, 5, 0);
        InitiateAndCheck(pattern, ctsTaskAction::Send, 5, 100);
    }

    // 11c: the server's "DONE" completion Send is not paced, even with the budget exhausted
    TEST_METHOD(Legacy_CompletionMessageSendNotPaced)
    {
        ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Pull;
        g_IsListening = true;
        g_TcpBytesPerSecond = 100LL;
        g_TransferSize = 20ULL;
        g_BufferSize = 10UL;

        const auto pattern = MakeConnectedPattern(ctsTaskAction::Send);
        const auto first = InitiateAndCheck(pattern, ctsTaskAction::Send, 10, 0);
        const auto second = InitiateAndCheck(pattern, ctsTaskAction::Send, 10, 100);
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(first, 10, 0));
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(second, 10, 0));

        const auto done = InitiateAndCheck(pattern, ctsTaskAction::Send, c_completionMessageSize, 0);
        // pended on the DONE send: no further task
        Assert::AreEqual(ctsTaskAction::None, pattern->InitiateIo().m_ioAction);
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(done, c_completionMessageSize, 0));
        // then the FIN recv, not a payload Send
        const auto fin = pattern->InitiateIo();
        Assert::AreEqual(ctsTaskAction::Recv, fin.m_ioAction);
        Assert::AreEqual(0LL, fin.m_timeOffsetMilliseconds);
    }

    TEST_METHOD(Legacy_RateSampledBeforeQuantumStart)
    {
        VerifyLegacy(RateScripts::RateSampledBeforeQuantumStart());
        Assert::AreEqual(1UL, static_cast<unsigned long>(g_rateSampleCount));
    }

    TEST_METHOD(Legacy_RateSampledOnceAtConstruction)
    {
        VerifyLegacy(RateScripts::RateSampledOnceAtConstruction());
    }

    TEST_METHOD(Legacy_PeriodReadOnEverySend)
    {
        VerifyLegacy(RateScripts::PeriodReadOnEverySend());
    }

    TEST_METHOD(Legacy_NegativeRateNotPaced)
    {
        VerifyLegacy(RateScripts::NegativeRateNotPaced());
    }

    TEST_METHOD(Legacy_TruncatedZeroBudgetNotPaced)
    {
        VerifyLegacy(RateScripts::TruncatedZeroBudgetNotPaced());
    }

    TEST_METHOD(Legacy_ZeroRateNotPaced)
    {
        VerifyLegacy(RateScripts::ZeroRateNotPaced());
    }

    ///
    /// Burst (batch 2b): legacy halves of the burst differential cases
    ///
    TEST_METHOD(Legacy_Burst_CountOneDelaysEverySend)
    {
        VerifyLegacy(BurstScripts::CountOneDelaysEverySend());
    }

    TEST_METHOD(Legacy_Burst_CountTwoDelaysEverySecondSend)
    {
        VerifyLegacy(BurstScripts::CountTwoDelaysEverySecondSend());
    }

    TEST_METHOD(Legacy_Burst_CountThreeDelaysEveryThirdSend)
    {
        VerifyLegacy(BurstScripts::CountThreeDelaysEveryThirdSend());
    }

    TEST_METHOD(Legacy_Burst_CountReArmedFromLiveConfig)
    {
        VerifyLegacy(BurstScripts::CountReArmedFromLiveConfig());
    }

    TEST_METHOD(Legacy_Burst_DelayCopiedAtConstruction)
    {
        VerifyLegacy(BurstScripts::DelayCopiedAtConstruction());
    }

    TEST_METHOD(Legacy_Burst_NegativeRateUsesBurst)
    {
        VerifyLegacy(BurstScripts::NegativeRateUsesBurst());
    }

    TEST_METHOD(Legacy_Burst_ZeroDelayNeverDelays)
    {
        VerifyLegacy(BurstScripts::ZeroDelayNeverDelays());
    }

    TEST_METHOD(Legacy_Burst_CountOneRaisedToTwo)
    {
        VerifyLegacy(BurstScripts::CountOneRaisedToTwo());
    }

    TEST_METHOD(Legacy_Burst_CountFourDelaysEveryFourthSend)
    {
        VerifyLegacy(BurstScripts::CountFourTwoCycles());
    }

    TEST_METHOD(Legacy_PositiveRateIgnoresBurst)
    {
        VerifyLegacy(BurstScripts::PositiveRateIgnoresBurst());
    }

    // B6: the connection-ID Recv and interleaved payload Recvs (Duplex client) are not delayed and do not
    // advance the burst counter (engine-side rule; the policy half is Policy_Burst_NonSendTask...)
    TEST_METHOD(Legacy_Burst_RecvNotCounted)
    {
        ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Duplex;
        ctsConfig::g_configSettings->BurstCount = 2;
        ctsConfig::g_configSettings->BurstDelay = 50;
        g_IsListening = false;
        g_TransferSize = 30ULL; // 15 bytes each way
        g_BufferSize = 5UL;

        const auto pattern = MakeConnectedPattern(ctsTaskAction::Recv);
        const auto heldRecv = InitiateAndCheck(pattern, ctsTaskAction::Recv, 5, 0);
        InitiateAndCheck(pattern, ctsTaskAction::Send, 5, 0);
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(heldRecv, 5, 0));
        InitiateAndCheck(pattern, ctsTaskAction::Recv, 5, 0);
        const auto delayed = InitiateAndCheck(pattern, ctsTaskAction::Send, 5, 50);
        // D1: the delayed Send completes before the next Send is returned
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(delayed, 5, 0));
        InitiateAndCheck(pattern, ctsTaskAction::Send, 5, 0);
    }

    // B6: the server's connection-ID Send and "DONE" Send are not delayed and do not advance the burst counter
    TEST_METHOD(Legacy_Burst_ControlSendsNotCounted)
    {
        ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Pull;
        ctsConfig::g_configSettings->BurstCount = 2;
        ctsConfig::g_configSettings->BurstDelay = 50;
        g_IsListening = true;
        g_TransferSize = 30ULL;
        g_BufferSize = 10UL;

        // the connection-ID Send is checked for offset 0 in MakeConnectedPattern; had it counted, the first payload send would be delayed
        const auto pattern = MakeConnectedPattern(ctsTaskAction::Send);
        const auto first = InitiateAndCheck(pattern, ctsTaskAction::Send, 10, 0);
        const auto second = InitiateAndCheck(pattern, ctsTaskAction::Send, 10, 50);
        // D1: the delayed Send completes before the next Send is returned
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(first, 10, 0));
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(second, 10, 0));
        const auto third = InitiateAndCheck(pattern, ctsTaskAction::Send, 10, 0);
        Assert::AreEqual(ctsIoStatus::ContinueIo, pattern->CompleteIo(third, 10, 0));

        // the counter is at 1: had the DONE send counted, it would be delayed by 50
        InitiateAndCheck(pattern, ctsTaskAction::Send, c_completionMessageSize, 0);
    }
};

///
/// Policy cases with a budget <= 0. Kept in their own class and category: the pre-parity draft policy
/// divides by zero for a zero budget, so these are run separately: vstest.console /TestCaseFilter:"FullyQualifiedName~ZeroBudgetUnitTest"
/// (the native adapter does not expose the TestCategory attribute to /TestCaseFilter; it still shows in Test Explorer).
///
TEST_CLASS(ctsIOPatternRateLimitZeroBudgetUnitTest)
{
public:
    TEST_METHOD_INITIALIZE(MethodSetup)
    {
        ResetRateLimitTestState();
    }

    BEGIN_TEST_METHOD_ATTRIBUTE(Differential_NegativeRateNotPaced)
        TEST_METHOD_ATTRIBUTE(L"TestCategory", L"RateLimitZeroBudget")
    END_TEST_METHOD_ATTRIBUTE()
    TEST_METHOD(Differential_NegativeRateNotPaced)
    {
        VerifyDifferential(RateScripts::NegativeRateNotPaced());
    }

    BEGIN_TEST_METHOD_ATTRIBUTE(Differential_TruncatedZeroBudgetNotPaced)
        TEST_METHOD_ATTRIBUTE(L"TestCategory", L"RateLimitZeroBudget")
    END_TEST_METHOD_ATTRIBUTE()
    TEST_METHOD(Differential_TruncatedZeroBudgetNotPaced)
    {
        VerifyDifferential(RateScripts::TruncatedZeroBudgetNotPaced());
    }

    BEGIN_TEST_METHOD_ATTRIBUTE(Differential_ZeroRateNotPaced)
        TEST_METHOD_ATTRIBUTE(L"TestCategory", L"RateLimitZeroBudget")
    END_TEST_METHOD_ATTRIBUTE()
    TEST_METHOD(Differential_ZeroRateNotPaced)
    {
        VerifyDifferential(RateScripts::ZeroRateNotPaced());
    }

    // P3: negative rate -> negative budget -> not paced
    BEGIN_TEST_METHOD_ATTRIBUTE(Policy_NegativeRateNotPaced)
        TEST_METHOD_ATTRIBUTE(L"TestCategory", L"RateLimitZeroBudget")
    END_TEST_METHOD_ATTRIBUTE()
    TEST_METHOD(Policy_NegativeRateNotPaced)
    {
        VerifyPolicy(RateScripts::NegativeRateNotPaced());
    }

    // P4: rate 5 B/s with P 100 (budget truncates to 0) -> not paced
    BEGIN_TEST_METHOD_ATTRIBUTE(Policy_TruncatedZeroBudgetNotPaced)
        TEST_METHOD_ATTRIBUTE(L"TestCategory", L"RateLimitZeroBudget")
    END_TEST_METHOD_ATTRIBUTE()
    TEST_METHOD(Policy_TruncatedZeroBudgetNotPaced)
    {
        VerifyPolicy(RateScripts::TruncatedZeroBudgetNotPaced());
    }

    // P4: rate 0 with the Throttle policy -> not paced
    BEGIN_TEST_METHOD_ATTRIBUTE(Policy_ZeroRateNotPaced)
        TEST_METHOD_ATTRIBUTE(L"TestCategory", L"RateLimitZeroBudget")
    END_TEST_METHOD_ATTRIBUTE()
    TEST_METHOD(Policy_ZeroRateNotPaced)
    {
        VerifyPolicy(RateScripts::ZeroRateNotPaced());
    }
};
}
