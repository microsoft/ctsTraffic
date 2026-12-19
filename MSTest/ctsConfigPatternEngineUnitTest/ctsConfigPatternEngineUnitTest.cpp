/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// ReSharper disable CppInconsistentNaming
// Batch 5+6 independent tests: -PatternEngine:legacy|template parsing and validation, and the rate-limit
// predicate the engine factory uses. These run the real ctsConfig::Startup (argument parsing only; nothing
// connects or listens), so no network traffic is generated.
// ctsConfig is process-wide state: arguments that were parsed stay in effect for later Startup calls, so tests
// that depend on a clean rate or burst configuration are kept in one ordered test method.
#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <fcntl.h>
#include <io.h>
#include <cstdio>
#include <cstring>
#include <exception>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "ctsConfig.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace ctsTraffic;

namespace ctsUnitTest
{
namespace
{
// returns what Startup returned; exceptions propagate to the caller
// - Startup initializes COM itself, which fails on the test host's thread (already initialized with another apartment),
//   so it runs on a fresh thread
bool StartupWith(const std::vector<std::wstring>& arguments)
{
    // parsed addresses and burst settings accumulate in the process-wide config; every call starts without them.
    // (any getter runs the config's one-time initialization, which allocates g_configSettings)
    (void)ctsConfig::IsTcpRateLimited();
    ctsConfig::g_configSettings->ListenAddresses.clear();
    ctsConfig::g_configSettings->TargetAddresses.clear();
    ctsConfig::g_configSettings->TargetAddressStrings.clear();
    ctsConfig::g_configSettings->BindAddresses.clear();
    ctsConfig::g_configSettings->BurstCount.reset();
    ctsConfig::g_configSettings->BurstDelay.reset();

    std::vector<const wchar_t*> argv;
    argv.push_back(L"ctsTraffic.exe");
    for (const auto& argument : arguments)
    {
        argv.push_back(argument.c_str());
    }

    bool result = false;
    std::exception_ptr failure;
    std::thread worker([&] {
        try
        {
            result = ctsConfig::Startup(static_cast<int>(argv.size()), argv.data());
        }
        catch (const std::invalid_argument&)
        {
            failure = std::current_exception();
        }
        catch (const std::exception& e)
        {
            failure = std::make_exception_ptr(std::runtime_error(std::string(typeid(e).name()) + ": " + e.what()));
        }
    });
    worker.join();
    if (failure)
    {
        std::rethrow_exception(failure);
    }
    return result;
}

void ResetBurstSettings()
{
    // any getter runs the config's one-time initialization, which allocates g_configSettings
    (void)ctsConfig::IsTcpRateLimited();
    ctsConfig::g_configSettings->BurstCount.reset();
    ctsConfig::g_configSettings->BurstDelay.reset();
}

int Engine()
{
    return static_cast<int>(ctsConfig::g_configSettings->PatternEngine);
}

constexpr int c_legacy = static_cast<int>(ctsConfig::PatternEngineType::Legacy);
constexpr int c_template = static_cast<int>(ctsConfig::PatternEngineType::Template);
}

TEST_CLASS(ctsConfigPatternEngineUnitTest)
{
public:
    TEST_METHOD(PatternEngine_DefaultIsLegacy)
    {
        Assert::IsTrue(StartupWith({L"-listen:127.0.0.1"}));
        Assert::AreEqual(c_legacy, Engine());
    }

    TEST_METHOD(ConnectByName_HonorsShutdownMode)
    {
        using Shutdown = ctsConfig::TcpShutdownType;
        const struct
        {
            const wchar_t* option;
            Shutdown expected;
        } cases[] = {
            {nullptr, Shutdown::GracefulShutdown},
            {L"-Shutdown:graceful", Shutdown::GracefulShutdown},
            {L"-Shutdown:rude", Shutdown::HardShutdown},
            {L"-Shutdown:random", Shutdown::Random},
        };
        for (const auto& test : cases)
        {
            std::vector<std::wstring> args{L"-Target:localhost", L"-Conn:ConnectByName"};
            if (test.option)
            {
                args.emplace_back(test.option);
            }
            Assert::IsTrue(StartupWith(args));
            Assert::AreEqual(static_cast<int>(test.expected), static_cast<int>(ctsConfig::g_configSettings->TcpShutdown),
                test.option ? test.option : L"default shutdown");
        }
    }

    TEST_METHOD(ListenCompat_UsesDistinctEndpointsInOneServer)
    {
        Assert::IsTrue(StartupWith({L"-Listen:127.0.0.1:4444", L"-Listen:[::1]:4448", L"-Port:12345",
            L"-ListenCompat:127.0.0.1:4445", L"-ListenCompat:[::1]:4446", L"-ListenCompat:::1", L"-PatternEngine:template"}));
        const auto& endpoints = ctsConfig::g_configSettings->ListenAddresses;
        Assert::AreEqual(size_t{5}, endpoints.size());
        Assert::IsTrue(endpoints[0].RequireAck);
        Assert::AreEqual(uint16_t{4444}, endpoints[0].Address.port());
        Assert::IsTrue(endpoints[1].RequireAck);
        Assert::AreEqual(uint16_t{4448}, endpoints[1].Address.port());
        Assert::IsFalse(endpoints[2].RequireAck);
        Assert::AreEqual(uint16_t{4445}, endpoints[2].Address.port());
        Assert::IsFalse(endpoints[3].RequireAck);
        Assert::AreEqual(uint16_t{4446}, endpoints[3].Address.port());
        Assert::IsFalse(endpoints[4].RequireAck);
        Assert::AreEqual(uint16_t{12345}, endpoints[4].Address.port());

        Assert::IsTrue(StartupWith({L"-ListenCompat:127.0.0.1", L"-Port:4447", L"-PatternEngine:template"}));
        Assert::IsTrue(ctsConfig::IsListening());
        Assert::AreEqual(size_t{1}, endpoints.size());
        Assert::IsFalse(endpoints[0].RequireAck);
        Assert::AreEqual(uint16_t{4447}, endpoints[0].Address.port());
    }

    TEST_METHOD(Listen_UsesExplicitWildcardPortForBothFamilies)
    {
        Assert::IsTrue(StartupWith({L"-Listen:*:4444", L"-Port:12345"}));
        const auto& endpoints = ctsConfig::g_configSettings->ListenAddresses;
        Assert::AreEqual(size_t{2}, endpoints.size());
        Assert::AreEqual(uint16_t{4444}, endpoints[0].Address.port());
        Assert::AreEqual(uint16_t{4444}, endpoints[1].Address.port());
    }

    TEST_METHOD(Listen_RejectsMisplacedBracketsAndInvalidPorts)
    {
        Assert::ExpectException<std::invalid_argument>([] { StartupWith({L"-Listen:127.0.0.1[:4444]"}); });
        Assert::ExpectException<std::invalid_argument>([] {
            StartupWith({L"-ListenCompat:::1:[4444]", L"-PatternEngine:template"});
        });
        Assert::ExpectException<std::invalid_argument>([] { StartupWith({L"-Listen:[::1]:"}); });
        Assert::ExpectException<std::invalid_argument>([] { StartupWith({L"-Listen:127.0.0.1:0"}); });
        Assert::ExpectException<std::invalid_argument>([] { StartupWith({L"-Listen:127.0.0.1:65536"}); });
    }

    TEST_METHOD(ListenCompat_RejectsOverlapAndClientUse)
    {
        Assert::ExpectException<std::invalid_argument>([] {
            StartupWith({L"-Listen:*", L"-ListenCompat:127.0.0.1", L"-PatternEngine:template"});
        });
        Assert::ExpectException<std::invalid_argument>([] {
            StartupWith({L"-Listen:127.0.0.1", L"-ListenCompat:127.0.0.1:4445", L"-Acc:accept", L"-PatternEngine:template"});
        });
        Assert::ExpectException<std::invalid_argument>([] {
            StartupWith({L"-Target:127.0.0.1", L"-ListenCompat:127.0.0.1", L"-PatternEngine:template"});
        });
        Assert::ExpectException<std::invalid_argument>([] {
            StartupWith({L"-ListenCompat:127.0.0.1", L"-PatternEngine:legacy"});
        });
        Assert::ExpectException<std::invalid_argument>([] {
            StartupWith({L"-Target:127.0.0.1", L"-CompletionMode:compatibility", L"-PatternEngine:template"});
        });
    }

    TEST_METHOD(PatternEngine_LegacyAndTemplateAreAccepted)
    {
        Assert::IsTrue(StartupWith({L"-listen:127.0.0.1", L"-patternengine:template"}));
        Assert::AreEqual(c_template, Engine());

        Assert::IsTrue(StartupWith({L"-listen:127.0.0.1", L"-patternengine:legacy"}));
        Assert::AreEqual(c_legacy, Engine());
    }

    TEST_METHOD(PatternEngine_ValueAndOptionAreCaseInsensitive)
    {
        Assert::IsTrue(StartupWith({L"-listen:127.0.0.1", L"-PatternEngine:TEMPLATE"}));
        Assert::AreEqual(c_template, Engine());
        Assert::IsTrue(StartupWith({L"-listen:127.0.0.1", L"-PATTERNENGINE:Legacy"}));
        Assert::AreEqual(c_legacy, Engine());
    }

    TEST_METHOD(PatternEngine_OmittingTheOptionAfterTemplateGoesBackToLegacy)
    {
        Assert::IsTrue(StartupWith({L"-listen:127.0.0.1", L"-patternengine:template"}));
        Assert::IsTrue(StartupWith({L"-listen:127.0.0.1"}));
        Assert::AreEqual(c_legacy, Engine());
    }

    TEST_METHOD(PatternEngine_TemplateIsAcceptedForEveryTcpPattern)
    {
        for (const auto* pattern : {L"-pattern:push", L"-pattern:pull", L"-pattern:pushpull", L"-pattern:duplex"})
        {
            Assert::IsTrue(StartupWith({L"-listen:127.0.0.1", pattern, L"-patternengine:template"}), pattern);
            Assert::AreEqual(c_template, Engine(), pattern);
        }
    }

    // the rejection must come from the -PatternEngine rule, not from an unrelated argument rule
    static void ExpectEngineRejection(const std::vector<std::wstring>& arguments)
    {
        try
        {
            StartupWith(arguments);
        }
        catch (const std::invalid_argument& e)
        {
            Assert::IsNotNull(strstr(e.what(), "-PatternEngine"), std::wstring(L"the rejection must name -PatternEngine: ")
                .append(std::wstring(e.what(), e.what() + strlen(e.what()))).c_str());
            return;
        }
        Assert::Fail(L"expected std::invalid_argument");
    }

    TEST_METHOD(PatternEngine_UnknownValueThrows)
    {
        ExpectEngineRejection({L"-listen:127.0.0.1", L"-patternengine:bogus"});
        ExpectEngineRejection({L"-listen:127.0.0.1", L"-patternengine:legacytemplate"});
        // an empty value is rejected by the generic argument parser, before the engine value is read
        Assert::ExpectException<std::invalid_argument>([] { StartupWith({L"-listen:127.0.0.1", L"-patternengine:"}); });
    }

    TEST_METHOD(PatternEngine_TemplateWithUdpIsRejected)
    {
        ExpectEngineRejection({L"-listen:127.0.0.1", L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5", L"-patternengine:template"});
    }

    TEST_METHOD(PatternEngine_TemplateWithUdpIsRejectedForClientsToo)
    {
        ExpectEngineRejection({L"-target:127.0.0.1", L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5", L"-patternengine:template"});
    }

    // BH2: template cannot run MediaStream or NoIoSet. On the command line TCP only accepts push/pull/pushpull/duplex,
    // so those two values can only be requested through -pattern, which the parser rejects for either engine
    TEST_METHOD(PatternEngine_TemplateWithMediaStreamOrNoIoSetOnTcpIsRejectedAndLegacyDoesNotAcceptThemEither)
    {
        for (const auto* pattern : {L"-pattern:mediastream", L"-pattern:noioset"})
        {
            for (const auto* engine : {L"-patternengine:template", L"-patternengine:legacy"})
            {
                Assert::ExpectException<std::invalid_argument>(
                    [&] { StartupWith({L"-listen:127.0.0.1", L"-protocol:tcp", pattern, engine}); }, pattern);
                Assert::ExpectException<std::invalid_argument>(
                    [&] { StartupWith({L"-target:127.0.0.1", L"-protocol:tcp", pattern, engine}); }, pattern);
            }
        }
    }

    // BH2: the MediaStream pattern (UDP's default) is what the template engine must refuse; legacy keeps running it
    TEST_METHOD(PatternEngine_TemplateRejectsMediaStreamDefaultButLegacyStillAcceptsIt)
    {
        const std::vector<std::wstring> udp{L"-target:127.0.0.1", L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5"};

        auto legacy = udp;
        legacy.emplace_back(L"-patternengine:legacy");
        Assert::IsTrue(MustStart(legacy));
        Assert::AreEqual(c_legacy, Engine());

        auto tmpl = udp;
        tmpl.emplace_back(L"-patternengine:template");
        ExpectEngineRejection(tmpl);
    }

    // BH3: shared receive buffer + data verification. -verify makes the two mutually exclusive, so test what is reachable
    TEST_METHOD(PatternEngine_TemplateAcceptsEveryReachableVerifyAndSharedBufferCombination)
    {
        for (const auto* engine : {L"-patternengine:template", L"-patternengine:legacy"})
        {
            for (const auto* verify : {L"-verify:data", L"-verify:connection", L"-verify:always", L"-verify:never"})
            {
                Assert::IsTrue(StartupWith({L"-listen:127.0.0.1", verify, engine}), verify);
                const auto& settings = *ctsConfig::g_configSettings;
                const bool verifying = settings.ShouldVerifyBuffers;
                Assert::IsFalse(verifying && settings.UseSharedBuffer, L"data verification and a shared receive buffer must never both be set");
            }
        }
    }

    // the media stream frame size is derived from -BitsPerSecond / 8 / -FrameRate; 40 bytes is the minimum
    static void ExpectFrameSizeRejection(const std::vector<std::wstring>& arguments)
    {
        try
        {
            StartupWith(arguments);
        }
        catch (const std::invalid_argument& e)
        {
            Assert::IsNotNull(strstr(e.what(), "at least 40 bytes"), std::wstring(L"the rejection must name the 40 byte minimum: ")
                .append(std::wstring(e.what(), e.what() + strlen(e.what()))).c_str());
            return;
        }
        Assert::Fail(L"expected std::invalid_argument");
    }

    // template is rejected for UDP at config, so only the legacy engine can reach the frame size rule
    TEST_METHOD(MediaStream_FrameSizeMinimumIs40BytesForBothRoles)
    {
        const auto* engine = L"-patternengine:legacy";
        {
            for (const auto* role : {L"-target:127.0.0.1", L"-listen:127.0.0.1"})
            {
                // 3120 bits/second at 10 frames/second is 39 bytes per frame; 3200 is 40
                for (const auto* belowMinimum : {L"-bitspersecond:3120", L"-bitspersecond:80", L"-bitspersecond:2400"})
                {
                    ExpectFrameSizeRejection({role, L"-protocol:udp", belowMinimum, L"-framerate:10", L"-streamlength:5", engine});
                }
                Assert::IsTrue(MustStart({role, L"-protocol:udp", L"-bitspersecond:3200", L"-framerate:10", L"-streamlength:5", engine}), role);
                Assert::AreEqual(40u, ctsConfig::GetMediaStream().FrameSizeBytes);
                Assert::IsTrue(MustStart({role, L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5", engine}), role);
            }
        }
        // leave no media stream frame size behind in the process-wide config
        const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
    }

    TEST_METHOD(PatternEngine_LegacyWithUdpIsNotRejectedByTheEngineCheck)
    {
        // legacy + UDP must not fail on the engine rule; it may still fail on other UDP argument rules,
        // but never with the engine message
        try
        {
            StartupWith({L"-listen:127.0.0.1", L"-protocol:udp", L"-patternengine:legacy"});
        }
        catch (const std::invalid_argument& e)
        {
            Assert::IsTrue(nullptr == strstr(e.what(), "-PatternEngine"), L"legacy must not trip the PatternEngine UDP rule");
        }
    }

    // one ordered sequence: parsed rate and burst values persist across Startup calls
    static bool MustStart(const std::vector<std::wstring>& arguments)
    {
        try
        {
            return StartupWith(arguments);
        }
        catch (const std::exception& e)
        {
            const std::string what = e.what();
            Assert::Fail(std::wstring(what.begin(), what.end()).c_str());
            return false;
        }
    }

    TEST_METHOD(IsTcpRateLimited_FollowsTheRateLimitSettingsAndZeroSpanningRatesAreRejected)
    {
        // no rate, burst configured: not rate limited
        RateStateRestorer cleanStart;
        ResetBurstSettings();
        Assert::IsTrue(MustStart({L"-target:127.0.0.1", L"-patternengine:template", L"-burstcount:3", L"-burstdelay:10"}));
        Assert::IsFalse(ctsConfig::IsTcpRateLimited());
        ResetBurstSettings();

        // single positive rate
        Assert::IsTrue(MustStart({L"-target:127.0.0.1", L"-patternengine:template", L"-ratelimit:100000"}));
        Assert::IsTrue(ctsConfig::IsTcpRateLimited());

        // positive range
        Assert::IsTrue(MustStart({L"-target:127.0.0.1", L"-patternengine:template", L"-ratelimit:[100000,200000]"}));
        Assert::IsTrue(ctsConfig::IsTcpRateLimited());

        ExpectZeroSpanningRatesRejected();
    }

    // ---- template-only send delay ceiling (3,600,000 ms) ----
    // -RateLimit, -RateLimitPeriod and -Buffer values persist in the process-wide config, so every case passes its own
    // -RateLimitPeriod and -Buffer, and the burst cases first clear the rate limit (a rejected -RateLimit:0 leaves it at 0)
    static void ClearRateLimit()
    {
        Assert::ExpectException<std::invalid_argument>([] { StartupWith({L"-target:127.0.0.1", L"-ratelimit:0"}); });
    }

    // leaves the process-wide rate settings the way other tests expect them: no rate limit and the default period
    struct RateStateRestorer
    {
        RateStateRestorer() { Restore(); }
        ~RateStateRestorer() { Restore(); }
        RateStateRestorer(const RateStateRestorer&) = delete;
        RateStateRestorer& operator=(const RateStateRestorer&) = delete;

        static void Restore()
        {
            try
            {
                StartupWith({L"-target:127.0.0.1", L"-ratelimit:[-2,-1]", L"-ratelimitperiod:100"});
                StartupWith({L"-target:127.0.0.1", L"-ratelimit:0"});
            }
            catch (const std::exception&)
            {
                // the final -RateLimit:0 is expected to be rejected after it has cleared the stored rate
            }
        }
    };

    static void ExpectRejectionNaming(const std::vector<std::wstring>& arguments, const char* option)
    {
        try
        {
            StartupWith(arguments);
        }
        catch (const std::invalid_argument& e)
        {
            Assert::IsNotNull(strstr(e.what(), option), L"the rejection must name the option");
            Assert::IsNotNull(strstr(e.what(), "3600000"), L"the rejection must name the 3600000 ms ceiling");
            return;
        }
        Assert::Fail(L"expected std::invalid_argument");
    }

    static std::vector<std::wstring> BurstArgs(const wchar_t* delay, const wchar_t* engine)
    {
        return {L"-target:127.0.0.1", L"-burstcount:3", std::wstring(L"-burstdelay:") + delay, engine};
    }

    static std::vector<std::wstring> RateArgs(
        const wchar_t* rate, const wchar_t* period, const wchar_t* buffer, const wchar_t* engine)
    {
        return {
            L"-target:127.0.0.1", std::wstring(L"-ratelimit:") + rate, std::wstring(L"-ratelimitperiod:") + period,
            std::wstring(L"-buffer:") + buffer, engine};
    }

    TEST_METHOD(TemplateSendDelayCeiling_BurstDelayAtOneHourAcceptedAndOneMsOverRejected)
    {
        ClearRateLimit();
        Assert::IsTrue(MustStart(BurstArgs(L"3600000", L"-patternengine:template")));
        ExpectRejectionNaming(BurstArgs(L"3600001", L"-patternengine:template"), "-BurstDelay");
    }

    TEST_METHOD(TemplateSendDelayCeiling_LegacyAcceptsLargeBurstDelay)
    {
        ClearRateLimit();
        Assert::IsTrue(MustStart(BurstArgs(L"3600001", L"-patternengine:legacy")));
        Assert::IsTrue(MustStart(BurstArgs(L"4000000000", L"-patternengine:legacy")));
    }

    // period 1000 ms, rate 1 byte/s: budget is 1 byte per quantum, so a 3600-byte buffer needs exactly 3600 quanta of 1000 ms
    TEST_METHOD(TemplateSendDelayCeiling_RateLimitWorstCaseAtOneHourAcceptedAndOneQuantumOverRejected)
    {
        RateStateRestorer restore;
        Assert::IsTrue(MustStart(RateArgs(L"1", L"1000", L"3600", L"-patternengine:template")));
        ExpectRejectionNaming(RateArgs(L"1", L"1000", L"3601", L"-patternengine:template"), "-RateLimit");
    }

    // the quantum length is the period: 1 quantum of 3600000 ms is accepted, one of 3600001 ms is not (budget covers the buffer)
    TEST_METHOD(TemplateSendDelayCeiling_RateLimitPeriodAtOneHourAcceptedAndOneMsOverRejected)
    {
        RateStateRestorer restore;
        Assert::IsTrue(MustStart(RateArgs(L"1000", L"3600000", L"65536", L"-patternengine:template")));
        ExpectRejectionNaming(RateArgs(L"1000", L"3600001", L"65536", L"-patternengine:template"), "-RateLimit");
    }

    // ceil: 7 bytes per quantum with 25200 bytes is exactly 3600 quanta, 25201 bytes rounds up to 3601
    TEST_METHOD(TemplateSendDelayCeiling_RateLimitRoundsQuantaUp)
    {
        RateStateRestorer restore;
        Assert::IsTrue(MustStart(RateArgs(L"7", L"1000", L"25200", L"-patternengine:template")));
        ExpectRejectionNaming(RateArgs(L"7", L"1000", L"25201", L"-patternengine:template"), "-RateLimit");
    }

    TEST_METHOD(TemplateSendDelayCeiling_RateLimitRangeUsesTheLowEnd)
    {
        RateStateRestorer restore;
        // low end 1 byte/s decides, not the high end
        Assert::IsTrue(MustStart(RateArgs(L"[1,5000]", L"1000", L"3600", L"-patternengine:template")));
        ExpectRejectionNaming(RateArgs(L"[1,5000]", L"1000", L"3601", L"-patternengine:template"), "-RateLimit");
        // a rate range does not rescue a buffer that is only fine at the high rate
        ExpectRejectionNaming(RateArgs(L"[1,100000]", L"1000", L"65536", L"-patternengine:template"), "-RateLimit");
        Assert::IsTrue(MustStart(RateArgs(L"[100,100000]", L"1000", L"65536", L"-patternengine:template")));
    }

    TEST_METHOD(TemplateSendDelayCeiling_RateLimitUsesTheLargestBufferOfARange)
    {
        RateStateRestorer restore;
        Assert::IsTrue(MustStart(RateArgs(L"1", L"1000", L"[10,3600]", L"-patternengine:template")));
        ExpectRejectionNaming(RateArgs(L"1", L"1000", L"[10,3601]", L"-patternengine:template"), "-RateLimit");
    }

    // a non-positive rate means unpaced (the zero-budget case a positive rate cannot reach: it is rejected earlier)
    TEST_METHOD(TemplateSendDelayCeiling_UnpacedRateLimitIsNotRejected)
    {
        RateStateRestorer restore;
        // a range, so that a stale upper bound from an earlier test cannot make a single negative value span zero
        Assert::IsTrue(MustStart(RateArgs(L"[-10,-5]", L"1000", L"1000000", L"-patternengine:template")));
        Assert::IsFalse(ctsConfig::IsTcpRateLimited());
    }

    // the zero-budget (rate * period / 1000 == 0) command line is rejected for BOTH engines by the pre-existing
    // "must be greater than zero" rule, so the template ceiling never sees it; this pins that behavior
    TEST_METHOD(TemplateSendDelayCeiling_PositiveRateWithZeroBudgetIsRejectedByBothEnginesNotByTheCeiling)
    {
        RateStateRestorer restore;
        for (const auto* engine : {L"-patternengine:template", L"-patternengine:legacy"})
        {
            for (const auto* rate : {L"1", L"[1,100000]"})
            {
                try
                {
                    StartupWith(RateArgs(rate, L"100", L"65536", engine));
                    Assert::Fail(L"expected std::invalid_argument");
                }
                catch (const std::invalid_argument& e)
                {
                    Assert::IsNotNull(strstr(e.what(), "greater than zero"), L"the zero-budget rule must reject it");
                    Assert::IsNull(strstr(e.what(), "3600000"), L"it must not be the send delay ceiling");
                }
            }
        }
    }

    static void ExpectRateCapRejection(const std::vector<std::wstring>& arguments)
    {
        try
        {
            StartupWith(arguments);
        }
        catch (const std::invalid_argument& e)
        {
            Assert::IsNotNull(strstr(e.what(), "-RateLimit"), L"the rejection must name the option");
            Assert::IsNotNull(strstr(e.what(), "1099511627776"), L"the rejection must name the 2^40 cap");
            return;
        }
        Assert::Fail(L"expected std::invalid_argument");
    }

    // 2^40 bytes/second is the template's -RateLimit cap: it keeps the Throttle policy's int64_t arithmetic overflow free
    TEST_METHOD(TemplateRateCap_RateAtTheCapAcceptedAndOneOverRejected)
    {
        RateStateRestorer restore;
        Assert::IsTrue(MustStart(RateArgs(L"1099511627776", L"1000", L"65536", L"-patternengine:template")));
        ExpectRateCapRejection(RateArgs(L"1099511627777", L"1000", L"65536", L"-patternengine:template"));
    }

    TEST_METHOD(TemplateRateCap_RangeWithHighEndOverTheCapIsRejected)
    {
        RateStateRestorer restore;
        Assert::IsTrue(MustStart(RateArgs(L"[1000000,1099511627776]", L"1000", L"65536", L"-patternengine:template")));
        ExpectRateCapRejection(RateArgs(L"[1000000,1099511627777]", L"1000", L"65536", L"-patternengine:template"));
    }

    TEST_METHOD(TemplateRateCap_LegacyAcceptsRatesOverTheCap)
    {
        RateStateRestorer restore;
        Assert::IsTrue(MustStart(RateArgs(L"1099511627777", L"1000", L"65536", L"-patternengine:legacy")));
        Assert::IsTrue(MustStart(RateArgs(L"[1000000,9000000000000]", L"1000", L"65536", L"-patternengine:legacy")));
    }

    // very large period: one quantum alone exceeds the ceiling; no overflow involved
    TEST_METHOD(TemplateSendDelayCeiling_HugePeriodRejectedByTemplateAcceptedByLegacy)
    {
        RateStateRestorer restore;
        ExpectRejectionNaming(RateArgs(L"1000", L"9000000000000", L"65536", L"-patternengine:template"), "-RateLimit");
        Assert::IsTrue(MustStart(RateArgs(L"1000", L"9000000000000", L"65536", L"-patternengine:legacy")));
    }

    TEST_METHOD(TemplateSendDelayCeiling_LegacyAcceptsTheRateLimitsTemplateRejects)
    {
        RateStateRestorer restore;
        Assert::IsTrue(MustStart(RateArgs(L"1", L"1000", L"3601", L"-patternengine:legacy")));
        Assert::IsTrue(MustStart(RateArgs(L"1000", L"3600001", L"65536", L"-patternengine:legacy")));
        Assert::IsTrue(MustStart(RateArgs(L"[1,100000]", L"1000", L"65536", L"-patternengine:legacy")));
    }

    static bool MsgWaitAllIsSet()
    {
        return 0 != (ctsConfig::g_configSettings->Options & ctsConfig::MsgWaitAll);
    }

    TEST_METHOD(MsgWaitAll_TemplateRejectsOnWithReadWriteFileInEitherArgumentOrder)
    {
        for (const auto* engine : {L"-patternengine:template"})
        {
            for (const bool onFirst : {true, false})
            {
                try
                {
                    if (onFirst)
                    {
                        StartupWith({L"-listen:127.0.0.1", engine, L"-msgwaitall:on", L"-io:ReadWriteFile"});
                    }
                    else
                    {
                        StartupWith({L"-listen:127.0.0.1", engine, L"-io:ReadWriteFile", L"-msgwaitall:on"});
                    }
                }
                catch (const std::invalid_argument& e)
                {
                    Assert::IsNotNull(strstr(e.what(), "-MsgWaitAll"), L"names the option");
                    Assert::IsNotNull(strstr(e.what(), "ReadWriteFile"), L"names the IO function");
                    continue;
                }
                Assert::Fail(L"expected std::invalid_argument");
            }
        }
    }

    TEST_METHOD(MsgWaitAll_TemplateAcceptsOnWithIocpAndRioIocp)
    {
        for (const auto* io : {L"-io:iocp", L"-io:rioiocp"})
        {
            Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:template", L"-msgwaitall:on", io}), io);
            Assert::IsTrue(MsgWaitAllIsSet(), io);
        }
    }

    TEST_METHOD(MsgWaitAll_TemplateHonorsOffAndDefaultsOffForReadWriteFileOnOtherwise)
    {
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:template", L"-msgwaitall:off", L"-io:ReadWriteFile"}));
        Assert::IsFalse(MsgWaitAllIsSet());
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:template", L"-io:ReadWriteFile"}));
        Assert::IsFalse(MsgWaitAllIsSet(), L"the default is off when the IO function cannot honor it");
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:template", L"-msgwaitall:off", L"-io:iocp"}));
        Assert::IsFalse(MsgWaitAllIsSet(), L"an explicit off is honored by the template engine");
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:template", L"-io:iocp"}));
        Assert::IsFalse(MsgWaitAllIsSet(), L"the template default is off unless -Verify:data and -PrePostRecvs > 1");
    }

    TEST_METHOD(MsgWaitAll_TemplateDefaultMatrix)
    {
        // default on only with -Verify:data, -PrePostRecvs > 1 and an IO function that can pass MSG_WAITALL; explicit values always win
        for (const auto* io : {L"-io:iocp", L"-io:rioiocp", L"-io:ReadWriteFile"})
        {
            const bool readWrite = std::wstring(io) == L"-io:ReadWriteFile";
            for (const auto* verify : {L"-verify:data", L"-verify:connection"})
            {
                const bool verifyData = std::wstring(verify) == L"-verify:data";
                for (const auto* recvs : {L"-prepostrecvs:1", L"-prepostrecvs:4"})
                {
                    const bool manyRecvs = std::wstring(recvs) == L"-prepostrecvs:4";
                    for (const auto* waitAll : {static_cast<const wchar_t*>(nullptr), L"-msgwaitall:on", L"-msgwaitall:off"})
                    {
                        const bool specified = waitAll != nullptr;
                        if (specified && readWrite && std::wstring(waitAll) == L"-msgwaitall:on")
                        {
                            continue; // rejected: see MsgWaitAll_TemplateRejectsOnWithReadWriteFileInEitherArgumentOrder
                        }

                        // the banner only prints the receive-memory and policy lines with -PrePostRecvs > 1
                        std::vector<std::wstring> arguments{
                            L"-listen:127.0.0.1", L"-patternengine:template", L"-buffer:65536", io, verify, recvs};
                        if (specified)
                        {
                            arguments.emplace_back(waitAll);
                        }
                        const bool expectedOn = specified ? std::wstring(waitAll) == L"-msgwaitall:on"
                                                          : (verifyData && manyRecvs && !readWrite);
                        const auto description = std::wstring(io) + L" " + verify + L" " + recvs + L" " + (specified ? waitAll : L"(default)");

                        const auto banner = BannerFor(arguments);
                        Assert::AreEqual(expectedOn, s_bannerStartMsgWaitAll, description.c_str());
                        if (manyRecvs)
                        {
                            const char* policy = !verifyData ? "no data verification"
                                               : expectedOn  ? "MsgWaitAll verification"
                                                             : "queued verification";
                            Assert::IsTrue(banner.find(policy) != std::string::npos, description.c_str());
                            const bool expectedNote = !specified && readWrite && verifyData;
                            Assert::AreEqual(expectedNote, banner.find("MsgWaitAll defaulted off") != std::string::npos, description.c_str());
                        }
                        else
                        {
                            Assert::IsTrue(banner.find("receive buffers per connection") == std::string::npos, description.c_str());
                        }
                    }
                }
            }
        }
    }

    TEST_METHOD(MsgWaitAll_TemplateDefaultDoesNotDependOnArgumentOrder)
    {
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:template", L"-prepostrecvs:4", L"-verify:data", L"-io:iocp"}));
        Assert::IsTrue(MsgWaitAllIsSet());
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-io:rioiocp", L"-verify:data", L"-prepostrecvs:4", L"-patternengine:template"}));
        Assert::IsTrue(MsgWaitAllIsSet());
    }

    TEST_METHOD(MsgWaitAll_LegacyDefaultIsStillAlwaysOn)
    {
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:legacy", L"-verify:connection", L"-prepostrecvs:1", L"-io:iocp"}));
        Assert::IsTrue(MsgWaitAllIsSet());
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:legacy", L"-verify:connection", L"-prepostrecvs:4", L"-io:ReadWriteFile"}));
        Assert::IsTrue(MsgWaitAllIsSet());
    }

    TEST_METHOD(MsgWaitAll_LegacyIsUnchanged)
    {
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:legacy", L"-msgwaitall:on", L"-io:ReadWriteFile"}));
        Assert::IsTrue(MsgWaitAllIsSet());
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:legacy", L"-msgwaitall:off", L"-io:iocp"}));
        Assert::IsTrue(MsgWaitAllIsSet(), L"legacy always sets the flag, as before");
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-msgwaitall:on", L"-io:ReadWriteFile"}));
    }

    // ---- configuration banner: receive memory per connection ----
    // PrintSettings writes to stdout; the process's stdout is pointed at a pipe for the call
    static std::string CaptureBanner()
    {
        int pipeFds[2]{};
        Assert::AreEqual(0, _pipe(pipeFds, 1 << 20, _O_TEXT));
        (void)fflush(stdout);
        const int savedStdout = _dup(1);
        Assert::IsTrue(savedStdout >= 0);
        Assert::AreNotEqual(-1, _dup2(pipeFds[1], 1));
        std::exception_ptr failure;
        try
        {
            ctsConfig::PrintSettings();
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        (void)fflush(stdout);
        _dup2(savedStdout, 1);
        _close(savedStdout);
        _close(pipeFds[1]);
        if (failure)
        {
            _close(pipeFds[0]);
            std::rethrow_exception(failure);
        }

        std::string text;
        char chunk[4096];
        int count{};
        while ((count = _read(pipeFds[0], chunk, sizeof chunk)) > 0)
        {
            text.append(chunk, static_cast<size_t>(count));
        }
        _close(pipeFds[0]);
        return text;
    }

    static std::string BannerFor(const std::vector<std::wstring>& arguments)
    {
        RateStateRestorer cleanStart;
        // earlier UDP cases leave a media stream frame size in the process-wide config, and Startup turns it into the TCP buffer size;
        // a legacy UDP start guarantees GetMediaStream is valid to clear
        Assert::IsTrue(MustStart({L"-target:127.0.0.1", L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5"}));
        const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
        // omitting -Buffer resets a range left in the process-wide config by an earlier test (a single -Buffer value keeps the old range's high end)
        Assert::IsTrue(MustStart({L"-target:127.0.0.1"}));
        Assert::IsTrue(MustStart(arguments));
        // the state restorer reverts the options when this function returns, so record the started configuration here
        s_bannerStartMsgWaitAll = MsgWaitAllIsSet();
        return CaptureBanner();
    }
    static inline bool s_bannerStartMsgWaitAll{};

    static void AssertBanner(
        const std::vector<std::wstring>& arguments, const char* expectedBytes, const char* expectedPolicy, const wchar_t* message)
    {
        const auto banner = BannerFor(arguments);
        const auto line = std::string("receive buffers per connection: ") + expectedBytes + " bytes";
        const auto describe = [&](const char* what) {
            const auto text = std::string(what) + " in banner:\n" + banner;
            return std::wstring(message) + L": " + std::wstring(text.begin(), text.end());
        };
        Assert::IsTrue(banner.find(line) != std::string::npos, describe(line.c_str()).c_str());
        Assert::IsTrue(banner.find(expectedPolicy) != std::string::npos, describe(expectedPolicy).c_str());
    }

    TEST_METHOD(Banner_ReportsDoubledReceiveMemoryForQueuedVerification)
    {
        // Push server posts PrePostRecvs receives; the queued verifier doubles the pool: 2 x 4 x 65536
        AssertBanner(
            {L"-listen:127.0.0.1", L"-patternengine:template", L"-verify:data", L"-msgwaitall:off", L"-prepostrecvs:4", L"-buffer:65536"},
            "524288", "queued verification", L"template, verify:data, MsgWaitAll off");
    }

    TEST_METHOD(Banner_ReportsUndoubledReceiveMemoryForWaitAllNoVerifyAndLegacy)
    {
        AssertBanner(
            {L"-listen:127.0.0.1", L"-patternengine:template", L"-verify:data", L"-msgwaitall:on", L"-prepostrecvs:4", L"-buffer:65536"},
            "262144", "MsgWaitAll verification", L"template, verify:data, MsgWaitAll on");
        AssertBanner(
            {L"-listen:127.0.0.1", L"-patternengine:template", L"-verify:connection", L"-msgwaitall:off", L"-prepostrecvs:4", L"-buffer:65536"},
            "262144", "no data verification", L"template without data verification is never doubled");
        AssertBanner(
            {L"-listen:127.0.0.1", L"-patternengine:legacy", L"-verify:connection", L"-prepostrecvs:4", L"-buffer:65536"},
            "262144", "legacy engine", L"legacy");
    }

    TEST_METHOD(Banner_NotesMsgWaitAllDefaultedOffOnlyForUnspecifiedReadWriteFile)
    {
        const char* note = "MsgWaitAll defaulted off";
        const auto bannerFor = [](const wchar_t* io, const wchar_t* waitAll) {
            std::vector<std::wstring> args{
                L"-listen:127.0.0.1", L"-patternengine:template", L"-verify:data", L"-prepostrecvs:4", L"-buffer:65536", io};
            if (waitAll != nullptr)
            {
                args.emplace_back(waitAll);
            }
            return BannerFor(args);
        };
        const auto defaulted = bannerFor(L"-io:ReadWriteFile", nullptr);
        Assert::IsTrue(defaulted.find("queued verification") != std::string::npos);
        Assert::IsTrue(defaulted.find(note) != std::string::npos, L"unspecified MsgWaitAll with ReadWriteFile");
        Assert::IsTrue(bannerFor(L"-io:ReadWriteFile", L"-msgwaitall:off").find(note) == std::string::npos, L"explicit off");
        Assert::IsTrue(bannerFor(L"-io:iocp", nullptr).find(note) == std::string::npos, L"iocp default is on");
        const auto iocpOff = bannerFor(L"-io:iocp", L"-msgwaitall:off");
        Assert::IsTrue(iocpOff.find("queued verification") != std::string::npos);
        Assert::IsTrue(iocpOff.find(note) == std::string::npos, L"iocp explicit off");
    }

    TEST_METHOD(Banner_UsesTheLargestBufferOfARange)
    {
        AssertBanner(
            {L"-listen:127.0.0.1", L"-patternengine:template", L"-verify:data", L"-msgwaitall:off", L"-prepostrecvs:2", L"-buffer:[4096,65536]"},
            "262144", "queued verification", L"2 x 2 x 65536");
    }

    TEST_METHOD(Banner_CountsOnlyTheReceivesThePatternAndRolePost)
    {
        const auto queued = [](const wchar_t* connect, const wchar_t* pattern) {
            return std::vector<std::wstring>{
                connect, L"-patternengine:template", pattern, L"-verify:data", L"-msgwaitall:off", L"-prepostrecvs:4", L"-buffer:65536"};
        };
        // the stream-sending side posts no receives: Push client, Pull server
        AssertBanner(queued(L"-target:127.0.0.1", L"-pattern:push"), "0", "queued verification", L"Push client");
        AssertBanner(queued(L"-listen:127.0.0.1", L"-pattern:pull"), "0", "queued verification", L"Pull server");
        // the receiving side posts PrePostRecvs: Push server, Pull client, Duplex
        AssertBanner(queued(L"-target:127.0.0.1", L"-pattern:pull"), "524288", "queued verification", L"Pull client");
        AssertBanner(queued(L"-listen:127.0.0.1", L"-pattern:duplex"), "524288", "queued verification", L"Duplex server");
        // PushPull posts one receive at a time
        AssertBanner(queued(L"-target:127.0.0.1", L"-pattern:pushpull"), "131072", "queued verification", L"PushPull client");
        AssertBanner(queued(L"-listen:127.0.0.1", L"-pattern:pushpull"), "131072", "queued verification", L"PushPull server");
    }

    TEST_METHOD(Banner_OmitsTheReceiveMemoryLineForASingleReceive)
    {
        const auto banner = BannerFor(
            {L"-listen:127.0.0.1", L"-patternengine:template", L"-verify:data", L"-msgwaitall:off", L"-prepostrecvs:1", L"-buffer:65536"});
        Assert::IsTrue(banner.find("PatternEngine: template") != std::string::npos);
        Assert::IsTrue(banner.find("receive buffers per connection") == std::string::npos);
        Assert::IsTrue(BannerFor({L"-listen:127.0.0.1", L"-patternengine:legacy"}).find("PatternEngine: legacy") != std::string::npos);
    }

    TEST_METHOD(VerifyData_WithMoreThanOneReceive_TemplateAcceptsAndLegacyRejects)
    {
        RateStateRestorer cleanStart;
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:template", L"-verify:data", L"-prepostrecvs:4"}));
        Assert::AreEqual(4u, ctsConfig::g_configSettings->PrePostRecvs);
        Assert::IsTrue(ctsConfig::g_configSettings->ShouldVerifyBuffers);

        Assert::ExpectException<std::invalid_argument>(
            [] { StartupWith({L"-listen:127.0.0.1", L"-patternengine:legacy", L"-verify:data", L"-prepostrecvs:4"}); });
        // one receive stays valid for both engines
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-patternengine:legacy", L"-verify:data", L"-prepostrecvs:1"}));
    }

    // Forge-noted edge case: a rate range with low <= 0 < high combined with -BurstDelay. The factory would pick Throttle
    // (the range's upper bound is positive) where legacy bursts when it draws a non-positive rate. The tree under test
    // closes it at parse time: a range spanning zero is rejected, and -RateLimit:0 is rejected.
    // Runs last in the ordered sequence: a rejected -RateLimit leaves its values in the process-wide config.
    static void ExpectZeroSpanningRatesRejected()
    {
        Assert::ExpectException<std::invalid_argument>(
            [] { StartupWith({L"-target:127.0.0.1", L"-ratelimit:[-5,10]", L"-burstcount:2", L"-burstdelay:5"}); });
        Assert::ExpectException<std::invalid_argument>([] { StartupWith({L"-target:127.0.0.1", L"-ratelimit:[0,10]"}); });
        Assert::ExpectException<std::invalid_argument>([] { StartupWith({L"-target:127.0.0.1", L"-ratelimit:0"}); });
    }
};
}
