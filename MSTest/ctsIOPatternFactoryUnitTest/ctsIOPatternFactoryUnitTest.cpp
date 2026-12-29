/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// ReSharper disable CppInconsistentNaming
// Batch 5+6 independent tests: the common interface (ctsIoPatternInterface), the engine factory
// (ctsIoPatternInterface::MakeIoPattern) and the ctsTask typed buffer accessors.
// Written from the refactor plan and the behavior contract (sections 9-12), not from the implementation.
// The factory is observed only through the dynamic type of what it returns.
#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <cstdint>
#include <algorithm>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <type_traits>

#include <ctTimer.hpp>
#include "ctsStatistics.hpp"
#include "ctsIOPatternInterface.h"
#include "ctsIOPatternTcp.h"
#include "ctsIOPatternUdpClient.h"
#include "ctsIOPatternUdpServer.h"
#include "ctsIOPatternUdpServices.h"
#include "ctsIOPattern.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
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
inline std::wstring ToString<ctsTraffic::ctsTaskAction>(const ctsTraffic::ctsTaskAction& action)
{
    return ctsTraffic::ctsTask::PrintTaskAction(action);
}
}

constexpr int64_t c_testBaseTimeMs = 1000LL;
// one buffer capacity for the whole DLL: the shared buffers are sized once per process
constexpr uint32_t c_maxTestBufferSize = 64UL * 1024UL;
constexpr uint32_t c_minTestBufferSize = 64UL * 1024UL;
static ctsTraffic::ctsConfig::MediaStreamSettings g_mediaStreamSettings;

bool g_isListening = false;
int64_t g_rateLow = 0LL;
int64_t g_rateHigh = 0LL;
uint32_t g_tcpDetailsCount = 0;
uint32_t g_connectionResultsCount = 0;

// order of the config samples a pattern draws at construction: 'T' transfer size, 'R' bytes per second
char g_callLog[64]{};
size_t g_callLogSize = 0;
void RecordCall(char c) noexcept
{
    if (g_callLogSize < sizeof g_callLog)
    {
        g_callLog[g_callLogSize++] = c;
    }
}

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
    ++g_connectionResultsCount;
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
    ++g_tcpDetailsCount;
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
    RecordCall('R');
    return g_rateLow;
}

// the contract: true when any rate the configuration can produce is positive
bool IsTcpRateLimited() noexcept
{
    return g_rateLow > 0 || g_rateHigh > 0;
}

uint64_t GetTransferSize() noexcept
{
    RecordCall('T');
    return 1024ULL * 1024ULL;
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
    return 4096UL;
}

float GetStatusTimeStamp() noexcept
{
    return 0.0f;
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

namespace rio
{
uintptr_t g_nextId = 0x1000;

RIO_BUFFERID PASCAL FakeRegister(PCHAR, DWORD) noexcept
{
    g_nextId += 0x10;
    return reinterpret_cast<RIO_BUFFERID>(g_nextId);
}

VOID PASCAL FakeDeregister(RIO_BUFFERID) noexcept
{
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
using UdpClient = ctsIoPatternUdpClient<details::pattern::ctsIoPatternUdpProductionServices>;
using UdpServer = ctsIoPatternUdpServer<details::pattern::ctsIoPatternUdpProductionServices>;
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
    typename Rate = DontThrottle,
    typename Verification = VerifyNone,
    typename Receive = Private,
    typename Registration = Heap>
using Engine = ctsIoPatternTcp<ctsTcpStatistics, Role, PatternTag, ctsIoPatternBufferPolicy<Receive, Registration>, Verification, Rate>;

static const wil::network::socket_address c_address{};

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

    g_isListening = false;
    g_rateLow = 0LL;
    g_rateHigh = 0LL;
    g_tcpDetailsCount = 0;
    g_connectionResultsCount = 0;
    g_callLogSize = 0;
    ctl::ctTimer::g_unitTestQpcTimeMs = c_testBaseTimeMs;
}

TEST_MODULE_INITIALIZE(FactoryModuleInitialize)
{
    ResetTestState();
    InitializeIoPatternSharedBuffers();
}

TEST_MODULE_CLEANUP(FactoryModuleCleanup)
{
    ShutdownIoPatternSharedBuffers();
    delete ctsConfig::g_configSettings;
    ctsConfig::g_configSettings = nullptr;
}

template <typename T>
static bool Is(const std::shared_ptr<ctsIoPatternInterface>& p) noexcept
{
    return dynamic_cast<T*>(p.get()) != nullptr;
}

static void UseTemplate(bool listening, ctsConfig::IoPatternType pattern)
{
    ctsConfig::g_configSettings->PatternEngine = ctsConfig::PatternEngineType::Template;
    ctsConfig::g_configSettings->IoPattern = pattern;
    g_isListening = listening;
}

TEST_CLASS(ctsIoPatternInterfaceUnitTest)
{
public:
    TEST_METHOD_INITIALIZE(MethodInitialize)
    {
        ResetTestState();
    }

    ///
    /// shared status values (contract: IsProtocolError is true for MAXINT-3 <= status < MAXINT)
    ///
    TEST_METHOD(IsProtocolError_Boundaries)
    {
        Assert::IsFalse(ctsIoPatternInterface::IsProtocolError(0));
        Assert::IsFalse(ctsIoPatternInterface::IsProtocolError(static_cast<uint32_t>(MAXINT - 4)));
        Assert::IsTrue(ctsIoPatternInterface::IsProtocolError(static_cast<uint32_t>(MAXINT - 3)));
        Assert::IsTrue(ctsIoPatternInterface::IsProtocolError(static_cast<uint32_t>(MAXINT - 2)));
        Assert::IsTrue(ctsIoPatternInterface::IsProtocolError(static_cast<uint32_t>(MAXINT - 1)));
        // MAXINT is the "still running" status, not an error
        Assert::IsFalse(ctsIoPatternInterface::IsProtocolError(static_cast<uint32_t>(MAXINT)));
        Assert::IsFalse(ctsIoPatternInterface::IsProtocolError(static_cast<uint32_t>(MAXINT) + 1));
        Assert::IsFalse(ctsIoPatternInterface::IsProtocolError(WSAECONNRESET));
    }

    TEST_METHOD(ProtocolStatusValues_AreUnchanged)
    {
        static_assert(c_statusIoRunning == MAXINT);
        static_assert(c_statusErrorNotAllDataTransferred == MAXINT - 1);
        static_assert(c_statusErrorTooMuchDataTransferred == MAXINT - 2);
        static_assert(c_statusErrorDataDidNotMatchBitPattern == MAXINT - 3);
        static_assert(c_statusMinimumValue == MAXINT - 3);
        Assert::AreEqual(0, static_cast<int>(ctsIoStatus::ContinueIo));
        Assert::AreEqual(1, static_cast<int>(ctsIoStatus::CompletedIo));
        Assert::AreEqual(2, static_cast<int>(ctsIoStatus::FailedIo));
    }

    TEST_METHOD(BuildProtocolErrorString_NamesEachError)
    {
        Assert::AreEqual(L"ErrorNotAllDataTransferred", ctsIoPatternInterface::BuildProtocolErrorString(c_statusErrorNotAllDataTransferred));
        Assert::AreEqual(L"ErrorTooMuchDataTransferred", ctsIoPatternInterface::BuildProtocolErrorString(c_statusErrorTooMuchDataTransferred));
        Assert::AreEqual(L"ErrorDataDidNotMatchBitPattern", ctsIoPatternInterface::BuildProtocolErrorString(c_statusErrorDataDidNotMatchBitPattern));
    }

    TEST_METHOD(BothEngines_ShareOneStatusType)
    {
        // legacy and the template engine report through the single ctsIoStatus of the interface
        static_assert(std::is_base_of_v<ctsIoPatternInterface, ctsIoPattern>);
        static_assert(std::is_base_of_v<ctsIoPatternInterface, Engine<Client, Push>>);
        static_assert(std::is_same_v<ctsIoStatus, decltype(std::declval<ctsIoPatternInterface&>().CompleteIo(ctsTask{}, 0, 0))>);
        static_assert(noexcept(std::declval<ctsIoPatternInterface&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(std::is_same_v<DWORD, decltype(std::declval<ctsIoPatternInterface&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>()))>);
        static_assert(noexcept(std::declval<ctsIoPattern&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(noexcept(std::declval<Engine<Client, Push>&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
        static_assert(noexcept(std::declval<UdpClient&>().RegisterCallback(std::declval<ctsIoPatternCallback_t>())));
    }

    ///
    /// interface contract, exercised through the interface pointer on both engines
    ///
    void ExerciseInterface(const std::shared_ptr<ctsIoPatternInterface>& pattern, const wchar_t* label) const
    {
        Assert::IsNotNull(pattern.get(), label);
        Assert::AreEqual(static_cast<uint32_t>(c_statusIoRunning), pattern->GetLastPatternError(), label);

        pattern->SetParent(nullptr);
        pattern->SetIdealSendBacklog(1024);
        Assert::AreEqual(static_cast<DWORD>(ERROR_SUCCESS), pattern->RegisterCallback([](const ctsTask&) noexcept {}), label);

        // PrintTcpInfo reports the TCP details exactly once and does not print the connection results
        g_tcpDetailsCount = 0;
        g_connectionResultsCount = 0;
        pattern->PrintTcpInfo(c_address, c_address, INVALID_SOCKET);
        Assert::AreEqual(1u, g_tcpDetailsCount, label);
        Assert::AreEqual(0u, g_connectionResultsCount, label);

        // PrintStatistics reports the connection results
        pattern->PrintStatistics(c_address, c_address);
        Assert::AreEqual(1u, g_connectionResultsCount, label);
    }

    TEST_METHOD(Interface_LegacyEngine)
    {
        ctsConfig::g_configSettings->PatternEngine = ctsConfig::PatternEngineType::Legacy;
        ExerciseInterface(ctsIoPatternInterface::MakeIoPattern(), L"legacy");
    }

    TEST_METHOD(Interface_TemplateEngine)
    {
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        ExerciseInterface(ctsIoPatternInterface::MakeIoPattern(), L"template");
    }

    TEST_METHOD(Factory_ServerCompletionModeIsPerConnection)
    {
        UseTemplate(true, ctsConfig::IoPatternType::Push);
        const auto ack = ctsIoPatternInterface::MakeIoPattern(true);
        const auto compat = ctsIoPatternInterface::MakeIoPattern(false);
        const auto postDone = [](const auto& pattern) {
            const auto id = pattern->InitiateIo();
            Assert::IsTrue(pattern->CompleteIo(id, id.m_bufferLength, NO_ERROR) == ctsIoStatus::ContinueIo);
            uint64_t remaining = ctsConfig::GetTransferSize();
            while (remaining > 0)
            {
                const auto payload = pattern->InitiateIo();
                Assert::IsTrue(payload.m_trackIo && payload.m_bufferLength > 0 && payload.m_bufferLength <= remaining);
                Assert::IsTrue(pattern->CompleteIo(payload, payload.m_bufferLength, NO_ERROR) == ctsIoStatus::ContinueIo);
                remaining -= payload.m_bufferLength;
            }
            const auto done = pattern->InitiateIo();
            Assert::IsTrue(done.m_ioAction == ctsTaskAction::Send && done.m_bufferType == ctsTask::BufferType::CompletionMessage);
            return done;
        };
        const auto ackDone = postDone(ack);
        const auto compatDone = postDone(compat);
        Assert::IsTrue(compat->CompleteIo(compatDone, 0, WSAECONNRESET) == ctsIoStatus::CompletedIo);
        Assert::IsTrue(ack->CompleteIo(ackDone, 0, WSAECONNRESET) == ctsIoStatus::ContinueIo);
        const auto acknowledgment = ack->InitiateIo();
        Assert::IsTrue(acknowledgment.m_ioAction == ctsTaskAction::Recv &&
            acknowledgment.m_bufferType == ctsTask::BufferType::CompletionMessage);
    }

    TEST_METHOD(GetRioBufferIdCount_HeapIsZeroOnBothEngines)
    {
        ctsConfig::g_configSettings->PatternEngine = ctsConfig::PatternEngineType::Legacy;
        const auto legacy = ctsIoPatternInterface::MakeIoPattern();
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        const auto engine = ctsIoPatternInterface::MakeIoPattern();
        Assert::AreEqual(size_t{0}, legacy->GetRioBufferIdCount());
        Assert::AreEqual(size_t{0}, engine->GetRioBufferIdCount());
    }

    TEST_METHOD(GetRioBufferIdCount_RioMatchesLegacy)
    {
        ctsConfig::g_configSettings->SocketFlags |= WSA_FLAG_REGISTERED_IO;
        rio::Install();
        ctsConfig::g_configSettings->PatternEngine = ctsConfig::PatternEngineType::Legacy;
        const auto legacy = ctsIoPatternInterface::MakeIoPattern();
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        const auto engine = ctsIoPatternInterface::MakeIoPattern();
        Assert::AreNotEqual(size_t{0}, legacy->GetRioBufferIdCount());
        Assert::AreEqual(legacy->GetRioBufferIdCount(), engine->GetRioBufferIdCount());
    }

    ///
    /// the factory: legacy is the default engine
    ///
    TEST_METHOD(Factory_DefaultEngineIsLegacy)
    {
        Assert::AreEqual(
            static_cast<int>(ctsConfig::PatternEngineType::Legacy),
            static_cast<int>(ctsConfig::g_configSettings->PatternEngine));
        const auto pattern = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(Is<ctsIoPatternPush>(pattern));
        Assert::IsTrue(Is<ctsIoPattern>(pattern));
    }

    TEST_METHOD(Factory_LegacyBuildsEachTcpPatternRegardlessOfRole)
    {
        for (const bool listening : {false, true})
        {
            g_isListening = listening;
            ctsConfig::g_configSettings->PatternEngine = ctsConfig::PatternEngineType::Legacy;

            ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Push;
            Assert::IsTrue(Is<ctsIoPatternPush>(ctsIoPatternInterface::MakeIoPattern()));
            ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Pull;
            Assert::IsTrue(Is<ctsIoPatternPull>(ctsIoPatternInterface::MakeIoPattern()));
            ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::PushPull;
            Assert::IsTrue(Is<ctsIoPatternPushPull>(ctsIoPatternInterface::MakeIoPattern()));
            ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Duplex;
            Assert::IsTrue(Is<ctsIoPatternDuplex>(ctsIoPatternInterface::MakeIoPattern()));
        }
    }

    TEST_METHOD(Factory_LegacyIgnoresRateAndBurstSettings)
    {
        // pacing is the legacy engine's own business; the factory must still hand back the legacy type
        ctsConfig::g_configSettings->PatternEngine = ctsConfig::PatternEngineType::Legacy;
        g_rateLow = 1000;
        ctsConfig::g_configSettings->BurstCount = 2;
        ctsConfig::g_configSettings->BurstDelay = 5;
        Assert::IsTrue(Is<ctsIoPattern>(ctsIoPatternInterface::MakeIoPattern()));
    }

    ///
    /// U4 sample order: with no pacing the pattern still draws one GetTcpBytesPerSecond() sample after GetTransferSize()
    ///
    static std::string BuildAndLogSamples(ctsConfig::PatternEngineType engine, bool listening)
    {
        ResetTestState();
        ctsConfig::g_configSettings->PatternEngine = engine;
        ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::Push;
        g_isListening = listening;
        g_callLogSize = 0;
        const auto pattern = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsNotNull(pattern.get());
        return std::string(g_callLog, g_callLogSize);
    }

    TEST_METHOD(SampleOrder_TemplateNoPacingDrawsOneRateSampleAfterTransferSize)
    {
        for (const bool listening : {false, true})
        {
            const auto log = BuildAndLogSamples(ctsConfig::PatternEngineType::Template, listening);
            const auto transfer = log.find('T');
            Assert::AreNotEqual(std::string::npos, transfer, L"GetTransferSize must be sampled");
            Assert::AreEqual<size_t>(1, std::count(log.begin(), log.end(), 'R'), L"exactly one discarded rate sample");
            Assert::IsTrue(transfer < log.find('R'), L"the rate sample comes after GetTransferSize");
        }
    }

    TEST_METHOD(SampleOrder_TemplateMatchesLegacy)
    {
        for (const bool listening : {false, true})
        {
            const auto legacyLog = BuildAndLogSamples(ctsConfig::PatternEngineType::Legacy, listening);
            const auto templateLog = BuildAndLogSamples(ctsConfig::PatternEngineType::Template, listening);
            Assert::AreEqual(legacyLog, templateLog);
        }
    }

    ///
    /// the factory: template engine, role from IsListening()
    ///
    TEST_METHOD(Factory_TemplateRoleComesFromIsListening)
    {
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        auto pattern = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(Is<Engine<Client, Push>>(pattern));
        Assert::IsFalse(Is<Engine<Server, Push>>(pattern));
        Assert::IsFalse(Is<ctsIoPattern>(pattern));

        UseTemplate(true, ctsConfig::IoPatternType::Push);
        pattern = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(Is<Engine<Server, Push>>(pattern));
        Assert::IsFalse(Is<Engine<Client, Push>>(pattern));
    }

    TEST_METHOD(Factory_TemplatePatternSelection)
    {
        for (const bool listening : {false, true})
        {
            UseTemplate(listening, ctsConfig::IoPatternType::Pull);
            auto pattern = ctsIoPatternInterface::MakeIoPattern();
            Assert::IsTrue(listening ? Is<Engine<Server, Pull>>(pattern) : Is<Engine<Client, Pull>>(pattern), L"pull");

            UseTemplate(listening, ctsConfig::IoPatternType::PushPull);
            pattern = ctsIoPatternInterface::MakeIoPattern();
            Assert::IsTrue(listening ? Is<Engine<Server, PushPull>>(pattern) : Is<Engine<Client, PushPull>>(pattern), L"pushpull");

            UseTemplate(listening, ctsConfig::IoPatternType::Duplex);
            pattern = ctsIoPatternInterface::MakeIoPattern();
            Assert::IsTrue(listening ? Is<Engine<Server, Duplex>>(pattern) : Is<Engine<Client, Duplex>>(pattern), L"duplex");
        }
    }

    ///
    /// the factory: pacing - Throttle if a rate is set, else Burst if a burst count is set, else none
    ///
    TEST_METHOD(Factory_PacingNoneByDefault)
    {
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        Assert::IsTrue(Is<Engine<Client, Push, DontThrottle>>(ctsIoPatternInterface::MakeIoPattern()));
    }

    TEST_METHOD(Factory_PacingThrottleWhenRateIsPositive)
    {
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        g_rateLow = 1000;
        Assert::IsTrue(Is<Engine<Client, Push, Throttle>>(ctsIoPatternInterface::MakeIoPattern()));
    }

    TEST_METHOD(Factory_PacingThrottleWhenOnlyTheRangeHighIsPositive)
    {
        // a [low, high] range whose upper bound is positive is rate limited (IsTcpRateLimited)
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        g_rateLow = 0;
        g_rateHigh = 5000;
        Assert::IsTrue(Is<Engine<Client, Push, Throttle>>(ctsIoPatternInterface::MakeIoPattern()));
    }

    TEST_METHOD(Factory_PacingBurstWhenBurstCountSetAndNoRate)
    {
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        ctsConfig::g_configSettings->BurstCount = 3;
        ctsConfig::g_configSettings->BurstDelay = 10;
        Assert::IsTrue(Is<Engine<Client, Push, Burst>>(ctsIoPatternInterface::MakeIoPattern()));
    }

    TEST_METHOD(Factory_PacingThrottleWinsOverBurst)
    {
        UseTemplate(true, ctsConfig::IoPatternType::Duplex);
        g_rateLow = 1000;
        ctsConfig::g_configSettings->BurstCount = 3;
        ctsConfig::g_configSettings->BurstDelay = 10;
        Assert::IsTrue(Is<Engine<Server, Duplex, Throttle>>(ctsIoPatternInterface::MakeIoPattern()));
    }

    TEST_METHOD(Factory_PacingNegativeRateIsNotThrottle)
    {
        // a negative rate means "burst" in the contract (RateLimit policy: negative rate uses burst), never Throttle
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        g_rateLow = -1;
        ctsConfig::g_configSettings->BurstCount = 2;
        ctsConfig::g_configSettings->BurstDelay = 4;
        Assert::IsTrue(Is<Engine<Client, Push, Burst>>(ctsIoPatternInterface::MakeIoPattern()));
    }

    ///
    /// the factory: buffer composition
    ///
    TEST_METHOD(Factory_VerifyAndRioAndSharedSelectTheMatchingPolicies)
    {
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
        Assert::IsTrue(Is<Engine<Client, Push, DontThrottle, VerifyData, Private, Heap>>(ctsIoPatternInterface::MakeIoPattern()), L"verify");

        ctsConfig::g_configSettings->ShouldVerifyBuffers = false;
        ctsConfig::g_configSettings->UseSharedBuffer = true;
        Assert::IsTrue(Is<Engine<Client, Push, DontThrottle, VerifyNone, Shared, Heap>>(ctsIoPatternInterface::MakeIoPattern()), L"shared");

        ctsConfig::g_configSettings->UseSharedBuffer = false;
        ctsConfig::g_configSettings->SocketFlags |= WSA_FLAG_REGISTERED_IO;
        rio::Install();
        Assert::IsTrue(Is<Engine<Client, Push, DontThrottle, VerifyNone, Private, Rio>>(ctsIoPatternInterface::MakeIoPattern()), L"rio");
    }

    TEST_METHOD(Factory_MsgWaitAllWithVerifyDataSelectsTheWaitAllPolicy)
    {
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;
        ctsConfig::g_configSettings->Options |= ctsConfig::MsgWaitAll;
        Assert::IsTrue(Is<Engine<Client, Push, DontThrottle, ctsIoPatternVerifyDataWaitAll, Private, Heap>>(ctsIoPatternInterface::MakeIoPattern()), L"waitall");

        ctsConfig::g_configSettings->Options &= ~ctsConfig::MsgWaitAll;
        Assert::IsTrue(Is<Engine<Client, Push, DontThrottle, VerifyData, Private, Heap>>(ctsIoPatternInterface::MakeIoPattern()), L"queued");

        ctsConfig::g_configSettings->Options |= ctsConfig::MsgWaitAll;
        ctsConfig::g_configSettings->ShouldVerifyBuffers = false;
        Assert::IsTrue(Is<Engine<Client, Push, DontThrottle, VerifyNone, Private, Heap>>(ctsIoPatternInterface::MakeIoPattern()), L"no verification");
        ctsConfig::g_configSettings->Options &= ~ctsConfig::MsgWaitAll;
    }

    TEST_METHOD(Factory_EachCallBuildsAnIndependentPattern)
    {
        UseTemplate(false, ctsConfig::IoPatternType::Push);
        const auto a = ctsIoPatternInterface::MakeIoPattern();
        const auto b = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(a != b);
    }

    static void ConfigureMediaStream(
        uint32_t frameBytes, uint32_t framesPerSecond, uint32_t bufferDepthSeconds, uint32_t streamLengthSeconds, uint32_t datagramMaxSize)
    {
        g_mediaStreamSettings = {};
        g_mediaStreamSettings.BitsPerSecond = static_cast<int64_t>(frameBytes) * 8LL * framesPerSecond;
        g_mediaStreamSettings.FramesPerSecond = framesPerSecond;
        g_mediaStreamSettings.BufferDepthSeconds = bufferDepthSeconds;
        g_mediaStreamSettings.StreamLengthSeconds = streamLengthSeconds;
        g_mediaStreamSettings.DatagramMaxSize = datagramMaxSize;
        g_mediaStreamSettings.BufferedFrames = bufferDepthSeconds * framesPerSecond;
        (void)g_mediaStreamSettings.CalculateTransferSize();
        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::UDP;
        ctsConfig::g_configSettings->IoPattern = ctsConfig::IoPatternType::MediaStream;
    }

    TEST_METHOD(MediaStreamSettings_FrameCountProductsAreWidenedBeforeTheOverflowChecks)
    {
        // 2^16 * 2^16 wraps to 0 in uint32 arithmetic: it used to bypass the check and divide by zero
        g_isListening = false;
        g_mediaStreamSettings = {};
        g_mediaStreamSettings.BitsPerSecond = 8000;
        g_mediaStreamSettings.FramesPerSecond = 0x10000;
        g_mediaStreamSettings.BufferDepthSeconds = 1;
        g_mediaStreamSettings.StreamLengthSeconds = 0x10000;
        Assert::ExpectException<std::invalid_argument>([]() { (void)g_mediaStreamSettings.CalculateTransferSize(); }, L"stream length frames");

        // the buffered-frame product wraps the same way: 65537 * 65537 mod 2^32 == 131073 passed the old comparisons
        g_mediaStreamSettings = {};
        g_mediaStreamSettings.BitsPerSecond = 8LL * 65537 * 40;
        g_mediaStreamSettings.FramesPerSecond = 65537;
        g_mediaStreamSettings.BufferDepthSeconds = 65537;
        g_mediaStreamSettings.StreamLengthSeconds = 1;
        Assert::ExpectException<std::invalid_argument>([]() { (void)g_mediaStreamSettings.CalculateTransferSize(); }, L"buffered frames");

        // in-range values still succeed and report the exact buffered-frame count
        ConfigureMediaStream(120, 10, 2, 5, 1400);
        Assert::AreEqual(20u, g_mediaStreamSettings.BufferedFrames);
        Assert::AreEqual(50u, g_mediaStreamSettings.StreamLengthFrames);
    }

    TEST_METHOD(Factory_TemplateMediaStreamServerReturnsUdpServerEngine)
    {
        ConfigureMediaStream(120, 10, 2, 5, 1400);
        UseTemplate(true, ctsConfig::IoPatternType::MediaStream);
        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::UDP;

        const auto pattern = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(Is<UdpServer>(pattern), L"Template + MediaStream + listening must return UdpServer");
        Assert::IsFalse(Is<ctsIoPattern>(pattern), L"Template + MediaStream server must not be legacy ctsIoPattern");

        // Confirm MediaStreamSettings FrameSizeBytes is wired into server framing.
        const auto idTask = pattern->InitiateIo();
        Assert::IsTrue(idTask.m_ioAction == ctsTaskAction::Send);
        Assert::IsTrue(pattern->CompleteIo(idTask, idTask.m_bufferLength, NO_ERROR) == ctsIoStatus::ContinueIo);
        const auto frameTask = pattern->InitiateIo();
        Assert::IsTrue(frameTask.m_ioAction == ctsTaskAction::Send);
        Assert::AreEqual(120u, frameTask.m_bufferLength);
    }

    TEST_METHOD(Factory_TemplateMediaStreamClientReturnsUdpClientEngineWithSettingsWired)
    {
        // Verify PrePostRecvs, MediaStreamSettings (FrameSizeBytes/DatagramMaxSize), and ShouldVerifyBuffers = true.
        ConfigureMediaStream(200, 10, 2, 5, 1400);
        UseTemplate(false, ctsConfig::IoPatternType::MediaStream);
        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::UDP;
        ctsConfig::g_configSettings->PrePostRecvs = 3;
        ctsConfig::g_configSettings->ShouldVerifyBuffers = true;

        const auto verifyingClient = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(Is<UdpClient>(verifyingClient), L"Template + MediaStream + client must return UdpClient");
        Assert::IsFalse(Is<ctsIoPattern>(verifyingClient), L"Template + MediaStream client must not be legacy ctsIoPattern");

        auto firstRecv = verifyingClient->InitiateIo();
        Assert::IsTrue(firstRecv.m_ioAction == ctsTaskAction::Recv);
        Assert::AreEqual(200u, firstRecv.m_bufferLength);
        const auto secondRecv = verifyingClient->InitiateIo();
        Assert::IsTrue(secondRecv.m_ioAction == ctsTaskAction::Recv);
        Assert::AreEqual(200u, secondRecv.m_bufferLength);
        const auto thirdRecv = verifyingClient->InitiateIo();
        Assert::IsTrue(thirdRecv.m_ioAction == ctsTaskAction::Recv);
        Assert::AreEqual(200u, thirdRecv.m_bufferLength);
        Assert::IsTrue(verifyingClient->InitiateIo().m_ioAction == ctsTaskAction::None,
            L"client must stop posting after PrePostRecvs receives");

        // Feed a valid UDP data header with intentionally corrupted payload bytes.
        const auto fillCorruptFrame = [](ctsTask& recvTask) noexcept {
            const std::span<char> buffer(recvTask.RecvBuffer(), recvTask.m_bufferLength);
            details::pattern::ctsIoPatternUdpFraming::EncodeDataHeader(
                buffer, details::pattern::ctsIoPatternUdpDataHeader{.m_sequenceNumber = 1, .m_qpc = 100, .m_qpf = 1000});
            memset(
                buffer.data() + details::pattern::c_udpFramingDataHeaderBytes,
                0xFF,
                buffer.size() - details::pattern::c_udpFramingDataHeaderBytes);
        };
        fillCorruptFrame(firstRecv);
        Assert::IsTrue(verifyingClient->CompleteIo(firstRecv, firstRecv.m_bufferLength, NO_ERROR) == ctsIoStatus::FailedIo,
            L"ShouldVerifyBuffers=true must fail on corrupted payload");
        Assert::AreEqual(
            static_cast<uint32_t>(c_statusErrorDataDidNotMatchBitPattern),
            verifyingClient->GetLastPatternError());

        // Same corrupted payload with ShouldVerifyBuffers = false must continue cleanly.
        ctsConfig::g_configSettings->ShouldVerifyBuffers = false;
        const auto nonVerifyingClient = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(Is<UdpClient>(nonVerifyingClient));
        auto unverifiedRecv = nonVerifyingClient->InitiateIo();
        Assert::IsTrue(unverifiedRecv.m_ioAction == ctsTaskAction::Recv);
        fillCorruptFrame(unverifiedRecv);
        Assert::IsTrue(nonVerifyingClient->CompleteIo(unverifiedRecv, unverifiedRecv.m_bufferLength, NO_ERROR) == ctsIoStatus::ContinueIo,
            L"ShouldVerifyBuffers=false must accept payload without bit-pattern verification");
    }

    TEST_METHOD(Factory_LegacyMediaStreamStillReturnsLegacyServerAndClient)
    {
        ConfigureMediaStream(120, 10, 2, 5, 1400);
        ctsConfig::g_configSettings->PatternEngine = ctsConfig::PatternEngineType::Legacy;

        g_isListening = true;
        const auto legacyServer = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(Is<ctsIoPatternMediaStreamServer>(legacyServer), L"Legacy + MediaStream + listening must return legacy server");
        Assert::IsTrue(Is<ctsIoPattern>(legacyServer));
        Assert::IsFalse(Is<UdpServer>(legacyServer));

        g_isListening = false;
        ctsConfig::g_configSettings->PrePostRecvs = 2;
        const auto legacyClient = ctsIoPatternInterface::MakeIoPattern();
        Assert::IsTrue(Is<ctsIoPatternMediaStreamClient>(legacyClient), L"Legacy + MediaStream + client must return legacy client");
        Assert::IsTrue(Is<ctsIoPattern>(legacyClient));
        Assert::IsFalse(Is<UdpClient>(legacyClient));
    }
};

///
/// ctsTask typed accessors (plan batch 5: SendBuffer() const char* and RecvBuffer() char*, each FAIL_FAST on a
/// mismatched m_ioAction; the mismatch itself kills the process and cannot be exercised in-process)
///
TEST_CLASS(ctsTaskBufferAccessorUnitTest)
{
public:
    TEST_METHOD(SendBuffer_ReturnsTheTaskBufferForASend)
    {
        char data[16]{};
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Send;
        task.m_buffer = data;
        task.m_bufferLength = sizeof(data);
        Assert::IsTrue(static_cast<const char*>(data) == task.SendBuffer());
        static_assert(std::is_same_v<const char*, decltype(task.SendBuffer())>);
    }

    TEST_METHOD(SendBuffer_IsCallableOnAConstTask)
    {
        static const char c_data[4]{};
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Send;
        task.SetSendBuffer(c_data);
        const ctsTask& constTask = task;
        Assert::IsTrue(static_cast<const char*>(c_data) == constTask.SendBuffer());
        Assert::IsTrue(static_cast<const char*>(c_data) == task.m_buffer);
    }

    TEST_METHOD(RecvBuffer_ReturnsTheWritableTaskBufferForARecv)
    {
        char data[16]{};
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_buffer = data;
        task.m_bufferLength = sizeof(data);
        static_assert(std::is_same_v<char*, decltype(task.RecvBuffer())>);
        char* const buffer = task.RecvBuffer();
        Assert::IsTrue(data == buffer);
        buffer[3] = 'x';
        Assert::AreEqual('x', data[3]);
    }

    TEST_METHOD(Accessors_IgnoreOffsetAndLength)
    {
        char data[16]{};
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Recv;
        task.m_buffer = data;
        task.m_bufferOffset = 4;
        task.m_bufferLength = 8;
        // the accessors expose the base pointer; the offset stays a separate field
        Assert::IsTrue(data == task.RecvBuffer());
    }

    TEST_METHOD(Accessors_AreNoexcept)
    {
        static_assert(noexcept(std::declval<const ctsTask&>().SendBuffer()));
        static_assert(noexcept(std::declval<ctsTask&>().RecvBuffer()));
    }
};
}
