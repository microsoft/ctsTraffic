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
#include "ctsIOPatternPatternPolicy.hpp"
// legacy header: the oracle for the pattern comparisons
#include "ctsIOPattern.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace Microsoft::VisualStudio::CppUnitTestFramework
{
template <>
inline std::wstring ToString<ctsTraffic::ctsTaskAction>(const ctsTraffic::ctsTaskAction& action)
{
    return ctsTraffic::ctsTask::PrintTaskAction(action);
}
}

uint64_t g_transferSize = 0ULL;
uint32_t g_bufferSize = 0UL;
bool g_isListening = false;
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
using Client = ctsIoPatternProtocolTcpClient;
using Server = ctsIoPatternProtocolTcpServer;
using Push = ctsIoPatternPatternPush;
using Pull = ctsIoPatternPatternPull;
using PushPull = ctsIoPatternPatternPushPull;
using Duplex = ctsIoPatternPatternDuplex;

template <typename PatternTag, typename Role>
using Pattern = ctsIoPatternPatternPolicy<PatternTag, Role>;

static void ResetPatternTestState()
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

    g_transferSize = 0ULL;
    g_bufferSize = 0UL;
    g_isListening = false;
    ctl::ctTimer::g_unitTestQpcTimeMs = c_testBaseTimeMs;
}

TEST_MODULE_INITIALIZE(PatternPolicyModuleInitialize)
{
    ResetPatternTestState();
    InitializeIoPatternSharedBuffers();
}

TEST_MODULE_CLEANUP(PatternPolicyModuleCleanup)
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

// the task the engine would build for a request (only action and length matter to the Pattern policy)
static ctsTask MakeTask(ctsTaskAction action, uint32_t length)
{
    ctsTask task;
    task.m_ioAction = action;
    task.m_bufferLength = length;
    task.m_trackIo = true;
    return task;
}

static void AssertRequest(const std::optional<ctsIoPatternRequest>& request, ctsTaskAction action, uint32_t maxTransfer, const wchar_t* step)
{
    Assert::IsTrue(request.has_value(), step);
    Assert::AreEqual(action, request->m_action, step);
    Assert::AreEqual(maxTransfer, request->m_maxTransfer, step);
}

static void AssertNoRequest(const std::optional<ctsIoPatternRequest>& request, const wchar_t* step)
{
    Assert::IsFalse(request.has_value(), step);
}

// issues the next request as the engine would: length = min(remaining, buffer size, maxTransfer when nonzero)
template <typename PatternTag, typename Role>
ctsTask Issue(Pattern<PatternTag, Role>& pattern, uint64_t remaining, const wchar_t* step)
{
    const auto request = pattern.NextRequest();
    Assert::IsTrue(request.has_value(), step);
    uint64_t length = (std::min)(remaining, static_cast<uint64_t>(g_bufferSize));
    if (request->m_maxTransfer > 0 && request->m_maxTransfer < length)
    {
        length = request->m_maxTransfer;
    }
    const auto task = MakeTask(request->m_action, static_cast<uint32_t>(length));
    pattern.NotifyIssued(task);
    return task;
}

//
// The legacy engine (MakeIoPattern) past its connection ID exchange: the oracle for the pattern comparisons
// (only payload tasks reach the derived pattern classes)
//
class LegacyPattern
{
public:
    LegacyPattern() :
        m_legacy(ctsIoPattern::MakeIoPattern())
    {
        const auto id = m_legacy->InitiateIo();
        Assert::AreEqual(g_isListening ? ctsTaskAction::Send : ctsTaskAction::Recv, id.m_ioAction, L"legacy connection ID");
        Assert::IsTrue(ctsIoStatus::ContinueIo == m_legacy->CompleteIo(id, ctsStatistics::ConnectionIdLength, NO_ERROR), L"legacy connection ID completes");
    }

    ctsTask Next() const
    {
        return m_legacy->InitiateIo();
    }

    ctsIoStatus Complete(const ctsTask& task, uint32_t bytes) const
    {
        return m_legacy->CompleteIo(task, bytes, NO_ERROR);
    }

    ctsIoPattern& operator*() const noexcept
    {
        return *m_legacy;
    }

private:
    std::shared_ptr<ctsIoPattern> m_legacy;
};

TEST_CLASS(ctsIOPatternPatternPolicyUnitTest)
{
public:
    TEST_METHOD_INITIALIZE(ResetState)
    {
        ResetPatternTestState();
    }

    //
    // role reversal: the direction comes from the pattern tag and the protocol (role) tag
    //
    TEST_METHOD(Push_ClientSendsAndServerReceives)
    {
        g_transferSize = 1000;
        AssertRequest(Pattern<Push, Client>(g_transferSize).NextRequest(), ctsTaskAction::Send, 0, L"Push client");
        AssertRequest(Pattern<Push, Server>(g_transferSize).NextRequest(), ctsTaskAction::Recv, 0, L"Push server");
    }

    TEST_METHOD(Pull_ClientReceivesAndServerSends)
    {
        g_transferSize = 1000;
        AssertRequest(Pattern<Pull, Client>(g_transferSize).NextRequest(), ctsTaskAction::Recv, 0, L"Pull client");
        AssertRequest(Pattern<Pull, Server>(g_transferSize).NextRequest(), ctsTaskAction::Send, 0, L"Pull server");
    }

    TEST_METHOD(PushPull_ClientStartsSendingAndServerStartsReceiving)
    {
        ctsConfig::g_configSettings->PushBytes = 300;
        ctsConfig::g_configSettings->PullBytes = 200;
        // both start on the push segment: the client pushes it, the server pulls it
        AssertRequest(Pattern<PushPull, Client>(1000).NextRequest(), ctsTaskAction::Send, 300, L"PushPull client");
        AssertRequest(Pattern<PushPull, Server>(1000).NextRequest(), ctsTaskAction::Recv, 300, L"PushPull server");
    }

    TEST_METHOD(Duplex_BothRolesPreferReceivesThenSend)
    {
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        AssertRequest(Pattern<Duplex, Client>(1000).NextRequest(), ctsTaskAction::Recv, 500, L"Duplex client");
        AssertRequest(Pattern<Duplex, Server>(1000).NextRequest(), ctsTaskAction::Recv, 500, L"Duplex server");

        // no receive slots: both roles send
        ctsConfig::g_configSettings->PrePostRecvs = 0;
        AssertRequest(Pattern<Duplex, Client>(1000).NextRequest(), ctsTaskAction::Send, 500, L"Duplex client, no receive slots");
        AssertRequest(Pattern<Duplex, Server>(1000).NextRequest(), ctsTaskAction::Send, 500, L"Duplex server, no receive slots");
    }

    TEST_METHOD(RoleComesFromTheTagNotFromIsListening)
    {
        g_isListening = true;
        AssertRequest(Pattern<Push, Client>(1000).NextRequest(), ctsTaskAction::Send, 0, L"Push client while IsListening");
        g_isListening = false;
        AssertRequest(Pattern<Push, Server>(1000).NextRequest(), ctsTaskAction::Recv, 0, L"Push server while not IsListening");
    }

    //
    // receive slots (contract section 9.3)
    //
    TEST_METHOD(ReceiveSlotCountPerTagAndRole)
    {
        ctsConfig::g_configSettings->PrePostRecvs = 3;
        ctsConfig::g_configSettings->PushBytes = 100;
        ctsConfig::g_configSettings->PullBytes = 100;
        Assert::AreEqual(0u, Pattern<Push, Client>(1000).ReceiveSlotCount(), L"Push client");
        Assert::AreEqual(3u, Pattern<Push, Server>(1000).ReceiveSlotCount(), L"Push server");
        Assert::AreEqual(3u, Pattern<Pull, Client>(1000).ReceiveSlotCount(), L"Pull client");
        Assert::AreEqual(0u, Pattern<Pull, Server>(1000).ReceiveSlotCount(), L"Pull server");
        Assert::AreEqual(1u, Pattern<PushPull, Client>(1000).ReceiveSlotCount(), L"PushPull client");
        Assert::AreEqual(1u, Pattern<PushPull, Server>(1000).ReceiveSlotCount(), L"PushPull server");
        Assert::AreEqual(3u, Pattern<Duplex, Client>(1000).ReceiveSlotCount(), L"Duplex client");
        Assert::AreEqual(3u, Pattern<Duplex, Server>(1000).ReceiveSlotCount(), L"Duplex server");
    }

    TEST_METHOD(ReceiverPostsOneRecvPerSlotThenNothing_MatchesLegacyPush)
    {
        Configure(true, ctsConfig::IoPatternType::Push, 100000, 100);
        ctsConfig::g_configSettings->PrePostRecvs = 3;
        Pattern<Push, Server> pattern(g_transferSize);
        LegacyPattern legacy;
        for (uint32_t slot = 0; slot < pattern.ReceiveSlotCount(); ++slot)
        {
            Assert::AreEqual(ctsTaskAction::Recv, legacy.Next().m_ioAction, L"legacy Recv");
            (void)Issue(pattern, 100000, L"policy Recv");
        }
        Assert::AreEqual(ctsTaskAction::None, legacy.Next().m_ioAction, L"legacy: every slot in use");
        AssertNoRequest(pattern.NextRequest(), L"policy: every slot in use");
    }

    TEST_METHOD(ReceiverPostsOneRecvPerSlotThenNothing_MatchesLegacyPull)
    {
        Configure(false, ctsConfig::IoPatternType::Pull, 100000, 100);
        ctsConfig::g_configSettings->PrePostRecvs = 2;
        Pattern<Pull, Client> pattern(g_transferSize);
        LegacyPattern legacy;
        for (uint32_t slot = 0; slot < pattern.ReceiveSlotCount(); ++slot)
        {
            Assert::AreEqual(ctsTaskAction::Recv, legacy.Next().m_ioAction, L"legacy Recv");
            (void)Issue(pattern, 100000, L"policy Recv");
        }
        Assert::AreEqual(ctsTaskAction::None, legacy.Next().m_ioAction, L"legacy: every slot in use");
        AssertNoRequest(pattern.NextRequest(), L"policy: every slot in use");
    }

    TEST_METHOD(DuplexPostsOneRecvPerSlotThenSends_MatchesLegacy)
    {
        Configure(false, ctsConfig::IoPatternType::Duplex, 100000, 100);
        ctsConfig::g_configSettings->PrePostRecvs = 3;
        Pattern<Duplex, Client> pattern(g_transferSize);
        LegacyPattern legacy;
        for (uint32_t slot = 0; slot < pattern.ReceiveSlotCount(); ++slot)
        {
            Assert::AreEqual(ctsTaskAction::Recv, legacy.Next().m_ioAction, L"legacy Recv");
            Assert::AreEqual(ctsTaskAction::Recv, Issue(pattern, 100000, L"policy Recv").m_ioAction, L"policy Recv");
        }
        Assert::AreEqual(ctsTaskAction::Send, legacy.Next().m_ioAction, L"legacy: slots full, so Send");
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 50000, L"policy: slots full, so Send");
    }

    //
    // ideal send backlog
    //
    TEST_METHOD(InitialIdealSendBacklogIsMaxBufferTimesPrePostSends)
    {
        ctsConfig::g_configSettings->PrePostSends = 3;
        Assert::AreEqual(3u * c_maxTestBufferSize, Pattern<Push, Client>(1000).GetIdealSendBacklog());
        Assert::AreEqual(3u * c_maxTestBufferSize, Pattern<Duplex, Server>(1000).GetIdealSendBacklog());
    }

    TEST_METHOD(InitialIdealSendBacklogIsMaxBufferWhenPrePostSendsIsZero)
    {
        ctsConfig::g_configSettings->PrePostSends = 0;
        Assert::AreEqual(c_maxTestBufferSize, Pattern<Push, Client>(1000).GetIdealSendBacklog());
        Assert::AreEqual(c_maxTestBufferSize, Pattern<Pull, Server>(1000).GetIdealSendBacklog());
    }

    TEST_METHOD(InitialIdealSendBacklogDoesNotWrapForLargePrePostSends)
    {
        // 64 KiB * 65536 == 2^32 wrapped to a zero backlog (no sends ever allowed) before the product was widened
        ctsConfig::g_configSettings->PrePostSends = 65536;
        Assert::AreEqual(static_cast<uint32_t>(MAXLONG), Pattern<Push, Client>(1000).GetIdealSendBacklog());
    }

    TEST_METHOD(InitialIdealSendBacklogAllowsTheSameSendsAsLegacy)
    {
        for (const uint32_t prePostSends : {0u, 1u, 2u})
        {
            ResetPatternTestState();
            Configure(false, ctsConfig::IoPatternType::Push, 100ULL * c_maxTestBufferSize, c_maxTestBufferSize);
            ctsConfig::g_configSettings->PrePostSends = prePostSends;
            Pattern<Push, Client> pattern(g_transferSize);
            LegacyPattern legacy;
            const uint32_t expectedSends = prePostSends == 0 ? 1 : prePostSends;
            for (uint32_t send = 0; send < expectedSends; ++send)
            {
                Assert::AreEqual(ctsTaskAction::Send, legacy.Next().m_ioAction, L"legacy Send");
                (void)Issue(pattern, g_transferSize, L"policy Send");
            }
            Assert::AreEqual(ctsTaskAction::None, legacy.Next().m_ioAction, L"legacy: backlog reached the ISB");
            AssertNoRequest(pattern.NextRequest(), L"policy: backlog reached the ISB");
        }
    }

    TEST_METHOD(SendBacklogMustBeStrictlyBelowTheIdealSendBacklog)
    {
        g_bufferSize = 100;
        Pattern<Push, Client> pattern(100000);
        pattern.SetIdealSendBacklog(200);
        const auto first = Issue(pattern, 100000, L"first Send (backlog 0 < 200)");
        const auto second = Issue(pattern, 100000, L"second Send (backlog 100 < 200)");
        AssertNoRequest(pattern.NextRequest(), L"backlog 200 is not below an ISB of 200");
        pattern.SetIdealSendBacklog(201);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"backlog 200 is below an ISB of 201");
        pattern.SetIdealSendBacklog(200);
        pattern.Completed(first, 100);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"backlog 100 after a completion");
        pattern.Completed(second, 100);
    }

    TEST_METHOD(SetIdealSendBacklogStoresTheValueOnly)
    {
        Pattern<Pull, Server> pattern(1000);
        pattern.SetIdealSendBacklog(0);
        Assert::AreEqual(0u, pattern.GetIdealSendBacklog());
        AssertNoRequest(pattern.NextRequest(), L"an ISB of 0 allows no Send");
        AssertNoRequest(pattern.NextRequest(), L"still no Send");
        pattern.SetIdealSendBacklog(1);
        Assert::AreEqual(1u, pattern.GetIdealSendBacklog());
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"the larger ISB applies at the next request");
    }

    TEST_METHOD(SetIdealSendBacklogAfterIssueAppliesToTheNextRequest)
    {
        // as legacy: a smaller ISB stops further sends, but sends already issued are kept
        Configure(false, ctsConfig::IoPatternType::Push, 100000, 100);
        Pattern<Push, Client> pattern(g_transferSize);
        LegacyPattern legacy;
        const auto legacySend = legacy.Next();
        const auto policySend = Issue(pattern, g_transferSize, L"policy Send");
        (*legacy).SetIdealSendBacklog(100);
        pattern.SetIdealSendBacklog(100);
        Assert::AreEqual(ctsTaskAction::None, legacy.Next().m_ioAction, L"legacy: backlog 100 is not below 100");
        AssertNoRequest(pattern.NextRequest(), L"policy: backlog 100 is not below 100");
        Assert::IsTrue(ctsIoStatus::ContinueIo == legacy.Complete(legacySend, 100));
        pattern.Completed(policySend, 100);
        Assert::AreEqual(ctsTaskAction::Send, legacy.Next().m_ioAction, L"legacy: resumes after the completion");
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"policy: resumes after the completion");
    }

    //
    // NextRequest is non-mutating
    //
    TEST_METHOD(NextRequestIsNonMutating)
    {
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        ctsConfig::g_configSettings->PushBytes = 300;
        ctsConfig::g_configSettings->PullBytes = 200;
        {
            Pattern<Push, Server> pattern(1000);
            for (int call = 0; call < 5; ++call)
            {
                AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, 0, L"Push server: the only slot stays free");
            }
        }
        {
            Pattern<Push, Client> pattern(1000);
            pattern.SetIdealSendBacklog(1);
            for (int call = 0; call < 5; ++call)
            {
                AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"Push client: no backlog is added");
            }
        }
        {
            Pattern<PushPull, Client> pattern(1000);
            for (int call = 0; call < 5; ++call)
            {
                AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 300, L"PushPull: the segment is not consumed");
            }
        }
        {
            Pattern<Duplex, Client> pattern(1000);
            for (int call = 0; call < 5; ++call)
            {
                AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, 500, L"Duplex: neither budget is reserved");
            }
        }
    }

    //
    // no-task periods and resumption
    //
    TEST_METHOD(ReceiverResumesWhenASlotIsReturned)
    {
        g_bufferSize = 100;
        ctsConfig::g_configSettings->PrePostRecvs = 2;
        Pattern<Pull, Client> pattern(1000);
        const auto first = Issue(pattern, 1000, L"first Recv");
        const auto second = Issue(pattern, 900, L"second Recv");
        AssertNoRequest(pattern.NextRequest(), L"both slots in use");
        pattern.Completed(second, 100);
        const auto third = Issue(pattern, 800, L"a slot was returned");
        AssertNoRequest(pattern.NextRequest(), L"both slots in use again");
        pattern.Completed(first, 50);
        pattern.Completed(third, 100);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, 0, L"slots returned whatever the completed bytes");
    }

    TEST_METHOD(SenderResumesWhenTheBacklogDrops)
    {
        g_bufferSize = 100;
        Pattern<Pull, Server> pattern(1000);
        pattern.SetIdealSendBacklog(100);
        const auto send = Issue(pattern, 1000, L"first Send");
        AssertNoRequest(pattern.NextRequest(), L"the backlog is at the ISB");
        pattern.Completed(send, 100);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"the backlog dropped");
    }

    //
    // P4 / Q4c: a completed send reduces the backlog by the issued length, so partial sends never stall the sender.
    // The worked example of contract section 3: ISB 1024, two 1024-byte sends each completing 1 byte.
    //
    TEST_METHOD(P4_PartialSendsDoNotStallThePolicyWhereLegacyStalls)
    {
        Configure(false, ctsConfig::IoPatternType::Push, 100000, 1024);
        LegacyPattern legacy;
        (*legacy).SetIdealSendBacklog(1024);
        Pattern<Push, Client> pattern(g_transferSize);
        pattern.SetIdealSendBacklog(1024);

        // legacy: backlog 1024 -> 1023 after 1 byte -> a second send (2047) -> 2046 after 1 byte -> None with nothing in flight
        auto legacySend = legacy.Next();
        Assert::AreEqual(ctsTaskAction::Send, legacySend.m_ioAction);
        Assert::AreEqual(1024u, legacySend.m_bufferLength);
        Assert::IsTrue(ctsIoStatus::ContinueIo == legacy.Complete(legacySend, 1));
        legacySend = legacy.Next();
        Assert::AreEqual(ctsTaskAction::Send, legacySend.m_ioAction, L"legacy: backlog 1023 is below 1024");
        Assert::IsTrue(ctsIoStatus::ContinueIo == legacy.Complete(legacySend, 1));
        Assert::AreEqual(ctsTaskAction::None, legacy.Next().m_ioAction, L"legacy stalls: backlog 2046 with no IO outstanding");
        Assert::AreEqual(static_cast<uint32_t>(c_statusIoRunning), (*legacy).GetLastPatternError(), L"legacy is still running");

        // the policy: each completed send removes its issued length, so the sender keeps issuing
        for (int send = 0; send < 4; ++send)
        {
            const auto task = Issue(pattern, 100000, L"policy Send");
            Assert::AreEqual(1024u, task.m_bufferLength);
            AssertNoRequest(pattern.NextRequest(), L"policy: one 1024-byte send is the whole ISB");
            pattern.Completed(task, 1);
            AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"policy: no residue after a partial send");
        }
    }

    TEST_METHOD(P4_DuplexPartialSendsDoNotLeaveResidue)
    {
        g_bufferSize = 1024;
        ctsConfig::g_configSettings->PrePostRecvs = 0;
        Pattern<Duplex, Client> pattern(100000);
        pattern.SetIdealSendBacklog(1024);
        const auto first = Issue(pattern, 100000, L"first Send");
        AssertNoRequest(pattern.NextRequest(), L"one 1024-byte send is the whole ISB");
        pattern.Completed(first, 1);
        // the 1023 bytes not sent go back to the send budget
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 50000 - 1, L"the backlog is empty again");
    }

    //
    // PushPull segments
    //
    TEST_METHOD(PushPull_ClientFlipsAtEachSegmentBoundary)
    {
        g_bufferSize = 1000;
        ctsConfig::g_configSettings->PushBytes = 300;
        ctsConfig::g_configSettings->PullBytes = 200;
        Pattern<PushPull, Client> pattern(10000);
        auto task = Issue(pattern, 10000, L"push segment");
        Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
        Assert::AreEqual(300u, task.m_bufferLength);
        AssertNoRequest(pattern.NextRequest(), L"one IO at a time");
        pattern.Completed(task, 300);
        task = Issue(pattern, 9700, L"pull segment");
        Assert::AreEqual(ctsTaskAction::Recv, task.m_ioAction);
        Assert::AreEqual(200u, task.m_bufferLength);
        pattern.Completed(task, 200);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 300, L"back to the push segment");
    }

    TEST_METHOD(PushPull_ServerMirrorsTheClient)
    {
        g_bufferSize = 1000;
        ctsConfig::g_configSettings->PushBytes = 300;
        ctsConfig::g_configSettings->PullBytes = 200;
        Pattern<PushPull, Server> pattern(10000);
        auto task = Issue(pattern, 10000, L"receives the client's push segment");
        Assert::AreEqual(ctsTaskAction::Recv, task.m_ioAction);
        Assert::AreEqual(300u, task.m_bufferLength);
        pattern.Completed(task, 300);
        task = Issue(pattern, 9700, L"sends the client's pull segment");
        Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
        Assert::AreEqual(200u, task.m_bufferLength);
        pattern.Completed(task, 200);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, 300, L"back to the push segment");
    }

    TEST_METHOD(PushPull_PartialCompletionsRequestTheRestOfTheSegment)
    {
        g_bufferSize = 1000;
        ctsConfig::g_configSettings->PushBytes = 300;
        ctsConfig::g_configSettings->PullBytes = 200;
        Pattern<PushPull, Client> pattern(10000);
        auto task = Issue(pattern, 10000, L"push segment");
        pattern.Completed(task, 100);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 200, L"200 bytes left in the push segment");
        task = Issue(pattern, 9900, L"rest of the push segment");
        pattern.Completed(task, 150);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 50, L"50 bytes left in the push segment");
        task = Issue(pattern, 9750, L"last of the push segment");
        pattern.Completed(task, 50);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, 200, L"flipped exactly at the boundary");
    }

    TEST_METHOD(PushPull_BufferSmallerThanTheSegmentTakesSeveralIos)
    {
        g_bufferSize = 128;
        ctsConfig::g_configSettings->PushBytes = 300;
        ctsConfig::g_configSettings->PullBytes = 200;
        Pattern<PushPull, Client> pattern(10000);
        for (const uint32_t expected : {128u, 128u, 44u})
        {
            const auto task = Issue(pattern, 10000, L"push IO");
            Assert::AreEqual(ctsTaskAction::Send, task.m_ioAction);
            Assert::AreEqual(expected, task.m_bufferLength);
            pattern.Completed(task, task.m_bufferLength);
        }
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, 200, L"flip after 300 bytes");
    }

    TEST_METHOD(PushPull_MatchesLegacyIncludingPartialCompletions)
    {
        for (const bool listening : {false, true})
        {
            ResetPatternTestState();
            Configure(listening, ctsConfig::IoPatternType::PushPull, 1000, 1000);
            ctsConfig::g_configSettings->PushBytes = 300;
            ctsConfig::g_configSettings->PullBytes = 200;
            LegacyPattern legacy;
            uint64_t remaining = g_transferSize;
            const auto runStep = [&](auto& pattern, uint32_t completedBytes) {
                const auto legacyTask = legacy.Next();
                const auto policyTask = Issue(pattern, remaining, L"policy IO");
                Assert::AreEqual(legacyTask.m_ioAction, policyTask.m_ioAction, L"action");
                Assert::AreEqual(legacyTask.m_bufferLength, policyTask.m_bufferLength, L"length");
                Assert::AreEqual(ctsTaskAction::None, legacy.Next().m_ioAction, L"legacy: one IO at a time");
                AssertNoRequest(pattern.NextRequest(), L"policy: one IO at a time");
                (void)legacy.Complete(legacyTask, completedBytes);
                pattern.Completed(policyTask, completedBytes);
                remaining -= completedBytes;
            };
            const auto run = [&](auto& pattern) {
                runStep(pattern, 100); // 100 of the 300-byte push segment
                runStep(pattern, 200); // the rest of it
                runStep(pattern, 50);  // 50 of the 200-byte pull segment
                runStep(pattern, 150); // the rest of it
                runStep(pattern, 300); // a full push segment
                runStep(pattern, 200); // a full pull segment: 1000 bytes
            };
            if (listening)
            {
                Pattern<PushPull, Server> pattern(g_transferSize);
                run(pattern);
            }
            else
            {
                Pattern<PushPull, Client> pattern(g_transferSize);
                run(pattern);
            }
            Assert::AreEqual(0ULL, remaining);
            Assert::AreEqual(
                listening ? ctsTaskAction::Send : ctsTaskAction::Recv, legacy.Next().m_ioAction, L"legacy moves on to the completion message");
        }
    }

    //
    // Duplex budgets
    //
    TEST_METHOD(Duplex_OddTotalIsRoundedUpAndSplitEvenly)
    {
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        Pattern<Duplex, Client> odd(301);
        Assert::AreEqual(302ULL, odd.TotalTransfer());
        AssertRequest(odd.NextRequest(), ctsTaskAction::Recv, 151, L"half of the rounded total");
        Pattern<Duplex, Server> even(300);
        Assert::AreEqual(300ULL, even.TotalTransfer());
        Assert::AreEqual(301ULL, Pattern<Push, Client>(301).TotalTransfer(), L"only Duplex rounds");
        Assert::AreEqual(301ULL, Pattern<PushPull, Server>(301).TotalTransfer(), L"only Duplex rounds");
    }

    TEST_METHOD(Duplex_OddTotalMatchesLegacy)
    {
        Configure(false, ctsConfig::IoPatternType::Duplex, 301, 1000);
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        LegacyPattern legacy;
        Pattern<Duplex, Client> pattern(g_transferSize);
        const auto legacyRecv = legacy.Next();
        const auto legacySend = legacy.Next();
        Assert::AreEqual(ctsTaskAction::Recv, legacyRecv.m_ioAction);
        Assert::AreEqual(151u, legacyRecv.m_bufferLength, L"legacy: half of the rounded total");
        Assert::AreEqual(ctsTaskAction::Send, legacySend.m_ioAction);
        Assert::AreEqual(151u, legacySend.m_bufferLength, L"legacy: half of the rounded total");
        Assert::AreEqual(ctsTaskAction::None, legacy.Next().m_ioAction, L"legacy: both budgets reserved");

        const auto recv = Issue(pattern, pattern.TotalTransfer(), L"policy Recv");
        const auto send = Issue(pattern, pattern.TotalTransfer() - 151, L"policy Send");
        Assert::AreEqual(ctsTaskAction::Recv, recv.m_ioAction);
        Assert::AreEqual(151u, recv.m_bufferLength);
        Assert::AreEqual(ctsTaskAction::Send, send.m_ioAction);
        Assert::AreEqual(151u, send.m_bufferLength);
        AssertNoRequest(pattern.NextRequest(), L"policy: both budgets reserved");
    }

    TEST_METHOD(Duplex_PrefersReceivesWhileASlotIsFree)
    {
        g_bufferSize = 100;
        ctsConfig::g_configSettings->PrePostRecvs = 2;
        Pattern<Duplex, Server> pattern(1000);
        Assert::AreEqual(ctsTaskAction::Recv, Issue(pattern, 1000, L"first").m_ioAction);
        Assert::AreEqual(ctsTaskAction::Recv, Issue(pattern, 900, L"second").m_ioAction);
        const auto send = Issue(pattern, 800, L"third");
        Assert::AreEqual(ctsTaskAction::Send, send.m_ioAction, L"slots full: Send");
        pattern.Completed(send, 100);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 400, L"still no free slot");
    }

    TEST_METHOD(Duplex_BudgetsAreReservedAtIssueAndPartialCompletionsRestoreTheRest)
    {
        g_bufferSize = 100;
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        Pattern<Duplex, Client> pattern(400);
        const auto recv = Issue(pattern, 400, L"Recv 100 of 200");
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 200, L"no free slot: Send");
        const auto send = Issue(pattern, 300, L"Send 100 of 200");
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 100, L"100 bytes left in the send budget");
        pattern.Completed(recv, 40);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, 160, L"60 bytes restored to the receive budget");
        pattern.Completed(send, 100);
        const auto recv2 = Issue(pattern, 260, L"Recv 100 of 160");
        const auto send2 = Issue(pattern, 160, L"Send 100 of 100");
        Assert::AreEqual(ctsTaskAction::Send, send2.m_ioAction);
        AssertNoRequest(pattern.NextRequest(), L"no slot and no send budget");
        pattern.Completed(recv2, 100);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, 60, L"the receive budget is 60");
        pattern.Completed(send2, 100);
    }

    TEST_METHOD(Duplex_SendBudgetExhaustedStopsSendsWhateverTheBacklog)
    {
        g_bufferSize = 100;
        ctsConfig::g_configSettings->PrePostRecvs = 0;
        Pattern<Duplex, Client> pattern(200);
        const auto send = Issue(pattern, 200, L"the whole send budget");
        Assert::AreEqual(100u, send.m_bufferLength);
        AssertNoRequest(pattern.NextRequest(), L"no send budget left");
        pattern.Completed(send, 100);
        AssertNoRequest(pattern.NextRequest(), L"no send budget after a full completion");
    }

    TEST_METHOD(Duplex_RequestsAreCappedAtMaxLong)
    {
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        constexpr uint64_t total = 2ULL * MAXLONG + 10;
        Pattern<Duplex, Client> pattern(total);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Recv, static_cast<uint32_t>(MAXLONG), L"Recv capped at MAXLONG");
        ctsConfig::g_configSettings->PrePostRecvs = 0;
        Pattern<Duplex, Server> sender(total);
        AssertRequest(sender.NextRequest(), ctsTaskAction::Send, static_cast<uint32_t>(MAXLONG), L"Send capped at MAXLONG");

        // below the cap the request is the remaining budget
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        Pattern<Duplex, Client> belowCap(2ULL * MAXLONG - 2);
        AssertRequest(belowCap.NextRequest(), ctsTaskAction::Recv, static_cast<uint32_t>(MAXLONG) - 1, L"just below the cap");
    }

    TEST_METHOD(PushAndPullRequestsHaveNoMaxTransfer)
    {
        ctsConfig::g_configSettings->PrePostRecvs = 1;
        AssertRequest(Pattern<Push, Client>(0xFFFFFFFFFULL).NextRequest(), ctsTaskAction::Send, 0, L"Push client");
        AssertRequest(Pattern<Push, Server>(0xFFFFFFFFFULL).NextRequest(), ctsTaskAction::Recv, 0, L"Push server");
        AssertRequest(Pattern<Pull, Client>(0xFFFFFFFFFULL).NextRequest(), ctsTaskAction::Recv, 0, L"Pull client");
        AssertRequest(Pattern<Pull, Server>(0xFFFFFFFFFULL).NextRequest(), ctsTaskAction::Send, 0, L"Pull server");
    }

    // the policy tracks sends issued from the built task's length, not the request (contract section 3)
    TEST_METHOD(BacklogUsesTheBuiltLengthNotTheRequest)
    {
        g_bufferSize = 100;
        Pattern<Push, Client> pattern(1000);
        pattern.SetIdealSendBacklog(150);
        const auto shortSend = MakeTask(ctsTaskAction::Send, 30);
        pattern.NotifyIssued(shortSend);
        const auto longSend = MakeTask(ctsTaskAction::Send, 100);
        pattern.NotifyIssued(longSend);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"backlog 130 is below 150");
        pattern.NotifyIssued(MakeTask(ctsTaskAction::Send, 20));
        AssertNoRequest(pattern.NextRequest(), L"backlog 150 is not below 150");
        pattern.Completed(shortSend, 30);
        AssertRequest(pattern.NextRequest(), ctsTaskAction::Send, 0, L"backlog 120");
    }
};
}
