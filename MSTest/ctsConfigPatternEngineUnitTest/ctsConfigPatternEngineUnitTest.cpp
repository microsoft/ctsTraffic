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
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "ctsConfig.h"
#include "ctsSocket.h"
#include "ctsSocketState.h"
#include "ctsTCPFunctions.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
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

wil::network::socket_address MakeLoopbackAddress(uint16_t port)
{
    wil::network::socket_address addr(AF_INET);
    addr.set_address_loopback();
    addr.set_port(port);
    return addr;
}

struct BoundLoopbackPort
{
    wil::unique_socket m_socket;
    uint16_t m_port = 0;
};

BoundLoopbackPort BindLoopbackPort(uint16_t port = 0)
{
    wil::unique_socket sock(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    Assert::IsTrue(!!sock, L"fixture: WSASocketW failed");

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    Assert::AreEqual(0, bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr),
        wil::str_printf<std::wstring>(L"fixture: bind on 127.0.0.1:%u failed (gle %d)", port, WSAGetLastError()).c_str());

    int addrLen = sizeof addr;
    Assert::AreEqual(0, getsockname(sock.get(), reinterpret_cast<sockaddr*>(&addr), &addrLen), L"fixture: getsockname failed");
    return {std::move(sock), ntohs(addr.sin_port)};
}

int TryBindLoopbackPort(uint16_t port)
{
    wil::unique_socket sock(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    Assert::IsTrue(!!sock, L"fixture: WSASocketW failed");

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (0 == bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr))
    {
        return 0;
    }
    return WSAGetLastError();
}

void RecvExact(SOCKET sock, char* buffer, int length)
{
    int total = 0;
    while (total < length)
    {
        const int received = recv(sock, buffer + total, length - total, 0);
        Assert::IsTrue(received > 0,
            wil::str_printf<std::wstring>(L"expected %d bytes, recv returned %d (gle %d)", length, received, WSAGetLastError()).c_str());
        total += received;
    }
}

size_t CountOccurrences(const std::string& haystack, const std::string& needle)
{
    size_t count = 0;
    size_t pos = 0;
    while ((pos = haystack.find(needle, pos)) != std::string::npos)
    {
        ++count;
        pos += needle.size();
    }
    return count;
}

struct ScopedSimpleAcceptEnv
{
    bool m_wsaStarted = false;
    std::vector<ctsConfig::ListenEndpoint> m_savedListenAddresses;
    ctsConfig::ProtocolType m_savedProtocol{};
    ctsConfig::OptionType m_savedOptions{};
    uint32_t m_savedSocketFlags = 0;
    uint32_t m_savedAcceptLimit = 0;
    uint32_t m_savedOutgoingIfIndex = 0;
    uint32_t m_savedRecvBufValue = 0;
    uint32_t m_savedSendBufValue = 0;
    uint32_t m_savedKeepAliveValue = 0;
    ctsSocketFunction m_savedCreateFunction;
    ctsSocketFunction m_savedConnectFunction;
    ctsSocketFunction m_savedAcceptFunction;
    ctsSocketFunction m_savedIoFunction;
    ctsSocketFunction m_savedClosingFunction;

    ScopedSimpleAcceptEnv()
    {
        WSADATA wsa{};
        Assert::AreEqual(0, WSAStartup(WINSOCK_VERSION, &wsa), L"fixture: WSAStartup failed");
        m_wsaStarted = true;

        // Ensure process-wide g_configSettings is initialized before saving/modifying fields.
        (void)ctsConfig::IsTcpRateLimited();
        auto& cfg = *ctsConfig::g_configSettings;
        m_savedListenAddresses = cfg.ListenAddresses;
        m_savedProtocol = cfg.Protocol;
        m_savedOptions = cfg.Options;
        m_savedSocketFlags = cfg.SocketFlags;
        m_savedAcceptLimit = cfg.AcceptLimit;
        m_savedOutgoingIfIndex = cfg.OutgoingIfIndex;
        m_savedRecvBufValue = cfg.RecvBufValue;
        m_savedSendBufValue = cfg.SendBufValue;
        m_savedKeepAliveValue = cfg.KeepAliveValue;
        m_savedCreateFunction = cfg.CreateFunction;
        m_savedConnectFunction = cfg.ConnectFunction;
        m_savedAcceptFunction = cfg.AcceptFunction;
        m_savedIoFunction = cfg.IoFunction;
        m_savedClosingFunction = cfg.ClosingFunction;

        cfg.ListenAddresses.clear();
        cfg.Protocol = ctsConfig::ProtocolType::TCP;
        cfg.Options = ctsConfig::NoOptionSet;
        cfg.SocketFlags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
        cfg.AcceptLimit = 1;
        cfg.OutgoingIfIndex = 0;
        cfg.RecvBufValue = 0;
        cfg.SendBufValue = 0;
        cfg.KeepAliveValue = 0;
        cfg.CreateFunction = nullptr;
        cfg.ConnectFunction = nullptr;
        cfg.AcceptFunction = nullptr;
        cfg.IoFunction = nullptr;
        cfg.ClosingFunction = nullptr;
    }

    ~ScopedSimpleAcceptEnv() noexcept
    {
        ctsTraffic::ShutdownSimpleAccept();
        if (ctsConfig::g_configSettings != nullptr)
        {
            auto& cfg = *ctsConfig::g_configSettings;
            cfg.ListenAddresses = std::move(m_savedListenAddresses);
            cfg.Protocol = m_savedProtocol;
            cfg.Options = m_savedOptions;
            cfg.SocketFlags = m_savedSocketFlags;
            cfg.AcceptLimit = m_savedAcceptLimit;
            cfg.OutgoingIfIndex = m_savedOutgoingIfIndex;
            cfg.RecvBufValue = m_savedRecvBufValue;
            cfg.SendBufValue = m_savedSendBufValue;
            cfg.KeepAliveValue = m_savedKeepAliveValue;
            cfg.CreateFunction = std::move(m_savedCreateFunction);
            cfg.ConnectFunction = std::move(m_savedConnectFunction);
            cfg.AcceptFunction = std::move(m_savedAcceptFunction);
            cfg.IoFunction = std::move(m_savedIoFunction);
            cfg.ClosingFunction = std::move(m_savedClosingFunction);
        }
        if (m_wsaStarted)
        {
            WSACleanup();
        }
    }

    ScopedSimpleAcceptEnv(const ScopedSimpleAcceptEnv&) = delete;
    ScopedSimpleAcceptEnv& operator=(const ScopedSimpleAcceptEnv&) = delete;
    ScopedSimpleAcceptEnv(ScopedSimpleAcceptEnv&&) = delete;
    ScopedSimpleAcceptEnv& operator=(ScopedSimpleAcceptEnv&&) = delete;
};

struct SimpleAcceptTracker
{
    uint32_t m_expectedSubmits = 0;
    uint32_t m_expectedCloses = 0;
    std::atomic<uint32_t> m_submittedCount{0};
    std::atomic<uint32_t> m_closedCount{0};
    wil::unique_event m_allSubmitted{wil::EventOptions::ManualReset};
    wil::unique_event m_allClosed{wil::EventOptions::ManualReset};

    std::mutex m_lock;
    std::shared_ptr<ctsSocket> m_acceptedSocket;
    uint32_t m_acceptedCount = 0;
    wil::unique_event m_accepted{wil::EventOptions::ManualReset};
};

void ConfigureSimpleAcceptCallbacks(const std::shared_ptr<SimpleAcceptTracker>& tracker)
{
    auto& cfg = *ctsConfig::g_configSettings;
    cfg.CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
        ctsTraffic::ctsSimpleAccept(weakSocket);
        if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
        {
            tracker->m_allSubmitted.SetEvent();
        }
    };
    cfg.ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
        if (auto sock = weakSocket.lock())
        {
            {
                const auto lock = std::scoped_lock(tracker->m_lock);
                tracker->m_acceptedSocket = std::move(sock);
                ++tracker->m_acceptedCount;
            }
            tracker->m_accepted.SetEvent();
        }
    };
    cfg.ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
        if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
        {
            tracker->m_allClosed.SetEvent();
        }
    };
}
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

    TEST_METHOD(PatternEngine_TemplateWithUdpIsAcceptedForServers)
    {
        Assert::IsTrue(MustStart({L"-listen:127.0.0.1", L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5", L"-patternengine:template"}));
        Assert::AreEqual(c_template, Engine());
        Assert::IsTrue(ctsConfig::ProtocolType::UDP == ctsConfig::g_configSettings->Protocol);
        Assert::IsTrue(ctsConfig::IoPatternType::MediaStream == ctsConfig::g_configSettings->IoPattern);
        Assert::AreEqual(1u, ctsConfig::GetMediaStream().BufferDepthSeconds, L"-BufferDepth should default to 1");
        const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
    }

    TEST_METHOD(PatternEngine_TemplateWithUdpIsAcceptedForClientsToo)
    {
        Assert::IsTrue(MustStart({L"-target:127.0.0.1", L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5", L"-patternengine:template"}));
        Assert::AreEqual(c_template, Engine());
        Assert::IsTrue(ctsConfig::ProtocolType::UDP == ctsConfig::g_configSettings->Protocol);
        Assert::IsTrue(ctsConfig::IoPatternType::MediaStream == ctsConfig::g_configSettings->IoPattern);
        Assert::AreEqual(1u, ctsConfig::GetMediaStream().BufferDepthSeconds, L"-BufferDepth should default to 1");
        const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
    }

    // On TCP, MediaStream and NoIoSet are rejected for both engines through -pattern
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

    // UDP defaults to legacy when -PatternEngine is omitted, and accepts both legacy and template with MediaStream
    TEST_METHOD(PatternEngine_UdpDefaultRemainsLegacyAndBothEnginesAcceptMediaStream)
    {
        const std::vector<std::wstring> udp{L"-target:127.0.0.1", L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5"};

        Assert::IsTrue(MustStart(udp));
        Assert::AreEqual(c_legacy, Engine(), L"UDP must still default to legacy when -PatternEngine is omitted");
        Assert::IsTrue(ctsConfig::IoPatternType::MediaStream == ctsConfig::g_configSettings->IoPattern);

        auto legacy = udp;
        legacy.emplace_back(L"-patternengine:legacy");
        Assert::IsTrue(MustStart(legacy));
        Assert::AreEqual(c_legacy, Engine());
        Assert::IsTrue(ctsConfig::IoPatternType::MediaStream == ctsConfig::g_configSettings->IoPattern);

        auto tmpl = udp;
        tmpl.emplace_back(L"-patternengine:template");
        Assert::IsTrue(MustStart(tmpl));
        Assert::AreEqual(c_template, Engine());
        Assert::IsTrue(ctsConfig::IoPatternType::MediaStream == ctsConfig::g_configSettings->IoPattern);

        const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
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

    // Both legacy and template enforce the 40-byte minimum frame size for UDP server and client
    TEST_METHOD(MediaStream_FrameSizeMinimumIs40BytesForBothRoles)
    {
        for (const auto* engine : {L"-patternengine:legacy", L"-patternengine:template"})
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

    TEST_METHOD(PatternEngine_TemplateUdpWithPrePostRecvsDoesNotDefaultMsgWaitAll)
    {
        RateStateRestorer cleanStart;
        for (const auto* role : {L"-target:127.0.0.1", L"-listen:127.0.0.1"})
        {
            Assert::IsTrue(MustStart({
                role, L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5",
                L"-patternengine:template", L"-prepostrecvs:2"}), role);
            Assert::AreEqual(2u, ctsConfig::g_configSettings->PrePostRecvs);
            Assert::IsFalse(MsgWaitAllIsSet(), L"UDP template must not enable MsgWaitAll by default when PrePostRecvs > 1");
        }
        const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
    }

    TEST_METHOD(PatternEngine_TemplateUdpRejectsListenCompat)
    {
        Assert::ExpectException<std::invalid_argument>([] {
            StartupWith({
                L"-listencompat:127.0.0.1", L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5",
                L"-patternengine:template"});
        });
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
    // PrintSettings / PrintUsage write to stdout; point stdout at a pipe for the call
    template <typename Fn>
    static std::string CaptureStdout(Fn&& fn)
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
            fn();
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

    static std::string CaptureBanner()
    {
        return CaptureStdout([] { ctsConfig::PrintSettings(); });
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

    TEST_METHOD(Banner_UdpTemplateReportsPatternEngineAndMediaStreamAndOmitsCompletionMode)
    {
        for (const auto* role : {L"-listen:127.0.0.1", L"-target:127.0.0.1"})
        {
            const auto banner = BannerFor({
                role, L"-protocol:udp", L"-bitspersecond:1000000", L"-framerate:10", L"-streamlength:5",
                L"-patternengine:template"});
            Assert::IsTrue(banner.find("PatternEngine: template") != std::string::npos, L"UDP template banner must contain PatternEngine: template");
            Assert::IsTrue(banner.find("IoPattern: MediaStream") != std::string::npos, L"UDP template banner must contain IoPattern: MediaStream");
            Assert::IsTrue(banner.find("CompletionMode:") == std::string::npos, L"UDP template banner must omit TCP-only CompletionMode:");
        }
        const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
    }

    TEST_METHOD(Help_PatternEngineDoesNotClaimUdpUnsupported)
    {
        const auto allHelp = CaptureStdout([] {
            for (const auto option : {
                     ctsConfig::PrintUsageOption::Default,
                     ctsConfig::PrintUsageOption::Tcp,
                     ctsConfig::PrintUsageOption::Udp,
                     ctsConfig::PrintUsageOption::Logging,
                     ctsConfig::PrintUsageOption::Advanced})
            {
                ctsConfig::PrintUsage(option);
            }
        });
        Assert::IsTrue(allHelp.find("-PatternEngine") != std::string::npos, L"help text must document -PatternEngine");
        Assert::IsTrue(allHelp.find("(not supported with UDP)") == std::string::npos,
            L"-Help text for -PatternEngine must no longer claim '(not supported with UDP)'");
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

    // ---- ctsSimpleAccept cancellation, teardown, blocking-mode, and partial-init regression tests ----

    TEST_METHOD(SimpleAccept_ShutdownUninitializedAndRepeatedCallsAreIdempotent)
    {
        ScopedSimpleAcceptEnv env;

        constexpr uint32_t threadCount = 4;
        struct ConcurrentSync
        {
            std::atomic<uint32_t> m_ready{0};
            std::atomic<bool> m_go{false};
            std::atomic<bool> m_abort{false};
            std::vector<std::shared_ptr<ctsSocketState>> m_states;
            std::array<std::atomic<bool>, threadCount> m_observedAllCompleted{};
        };

        const auto runConcurrentShutdowns = [](const std::vector<std::shared_ptr<ctsSocketState>>& statesToCheck) {
            const auto sync = std::make_shared<ConcurrentSync>();
            sync->m_states = statesToCheck;
            std::vector<std::thread> threads;
            threads.reserve(threadCount);
            const auto joinThreads = wil::scope_exit([&threads, &sync]() noexcept {
                if (!sync->m_go.load(std::memory_order_acquire))
                {
                    sync->m_abort.store(true, std::memory_order_release);
                    sync->m_go.store(true, std::memory_order_release);
                }
                for (auto& thread : threads)
                {
                    if (thread.joinable())
                    {
                        thread.join();
                    }
                }
            });

            for (uint32_t i = 0; i < threadCount; ++i)
            {
                threads.emplace_back([sync, i]() noexcept {
                    sync->m_ready.fetch_add(1, std::memory_order_acq_rel);
                    while (!sync->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    if (sync->m_abort.load(std::memory_order_acquire))
                    {
                        return;
                    }
                    ctsTraffic::ShutdownSimpleAccept();
                    bool allCompleted = true;
                    for (const auto& state : sync->m_states)
                    {
                        const auto currentState = state->GetCurrentState();
                        if (currentState != ctsSocketState::InternalState::Closing &&
                            currentState != ctsSocketState::InternalState::Closed)
                        {
                            allCompleted = false;
                            break;
                        }
                    }
                    sync->m_observedAllCompleted[i].store(allCompleted, std::memory_order_release);
                });
            }

            while (sync->m_ready.load(std::memory_order_acquire) < threadCount)
            {
                std::this_thread::yield();
            }
            sync->m_go.store(true, std::memory_order_release);

            for (auto& thread : threads)
            {
                thread.join();
            }

            for (uint32_t i = 0; i < threadCount; ++i)
            {
                Assert::IsTrue(sync->m_observedAllCompleted[i].load(std::memory_order_acquire),
                    L"every concurrent ShutdownSimpleAccept caller must observe all blocked workers completed before returning");
            }
        };

        // Uninitialized / already shut down: repeated sequential and concurrent calls must be safe no-ops.
        ctsTraffic::ShutdownSimpleAccept();
        ctsTraffic::ShutdownSimpleAccept();
        runConcurrentShutdowns({});

        // Initialize on 127.0.0.1:0 with blocked accept workers, invoke concurrent shutdowns FIRST while
        // LifecycleState::Running so callers contend on LifecycleState::ShuttingDown, then follow with
        // repeated sequential ShutdownSimpleAccept() calls.
        constexpr uint32_t workerCount = 2;
        ctsConfig::g_configSettings->ListenAddresses = {{MakeLoopbackAddress(0), true}};
        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = workerCount;
        tracker->m_expectedCloses = workerCount;
        ConfigureSimpleAcceptCallbacks(tracker);

        const auto output = CaptureStdout([&tracker, &runConcurrentShutdowns, workerCount]() {
            std::vector<std::shared_ptr<ctsSocketState>> states;
            const auto teardown = wil::scope_exit([&states]() noexcept {
                ctsTraffic::ShutdownSimpleAccept();
                states.clear();
            });

            for (uint32_t i = 0; i < workerCount; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }
            Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsSimpleAccept did not initialize");
            Assert::AreEqual(0u, tracker->m_closedCount.load(std::memory_order_acquire),
                L"blocked accept workers must not complete before ShutdownSimpleAccept");

            runConcurrentShutdowns(states);
            ctsTraffic::ShutdownSimpleAccept();
            ctsTraffic::ShutdownSimpleAccept();

            Assert::IsTrue(tracker->m_allClosed.wait(5000), L"cancelled accept workers did not complete");
            Assert::AreEqual(workerCount, tracker->m_closedCount.load(std::memory_order_acquire));
            states.clear();
        });

        Assert::AreEqual(static_cast<size_t>(workerCount),
            CountOccurrences(output, "TCP connection failed with the error 10053:"),
            L"all concurrently cancelled accept workers must complete with WSAECONNABORTED (10053)");
    }

    TEST_METHOD(SimpleAccept_ShutdownCancelsBlockedAcceptsWithConnAbortedReleasesPortAndAllowsReinit)
    {
        ScopedSimpleAcceptEnv env;

        // Phase 1: two blocked ctsSimpleAccept workers on 127.0.0.1:0 cancelled via ShutdownSimpleAccept().
        {
            ctsConfig::g_configSettings->ListenAddresses = {{MakeLoopbackAddress(0), true}};
            const auto tracker = std::make_shared<SimpleAcceptTracker>();
            tracker->m_expectedSubmits = 2;
            tracker->m_expectedCloses = 2;
            ConfigureSimpleAcceptCallbacks(tracker);

            const auto output = CaptureStdout([&]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto teardown = wil::scope_exit([&states]() noexcept {
                    ctsTraffic::ShutdownSimpleAccept();
                    states.clear();
                });

                for (uint32_t i = 0; i < 2; ++i)
                {
                    states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                    states.back()->Start();
                }

                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"blocked ctsSimpleAccept workers did not submit");
                Assert::AreEqual(0u, tracker->m_closedCount.load(std::memory_order_acquire),
                    L"blocked accept workers must not fail before ShutdownSimpleAccept");

                ctsTraffic::ShutdownSimpleAccept();

                Assert::IsTrue(tracker->m_allClosed.wait(5000), L"ShutdownSimpleAccept did not complete blocked workers within 5s");
                Assert::AreEqual(2u, tracker->m_closedCount.load(std::memory_order_acquire));
                states.clear();
            });

            Assert::AreEqual(size_t{2}, CountOccurrences(output, "TCP connection failed with the error 10053:"),
                L"both cancelled accept workers must complete with WSAECONNABORTED (10053)");
        }

        // Phase 2: clean re-initialization on a known free loopback port, then immediate port release on shutdown.
        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }

        ctsConfig::g_configSettings->ListenAddresses = {{MakeLoopbackAddress(port), true}};
        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = 1;
        tracker->m_expectedCloses = 1;
        ConfigureSimpleAcceptCallbacks(tracker);

        const auto reinitOutput = CaptureStdout([&]() {
            std::vector<std::shared_ptr<ctsSocketState>> states;
            const auto teardown = wil::scope_exit([&states]() noexcept {
                ctsTraffic::ShutdownSimpleAccept();
                states.clear();
            });

            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();
            Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"re-initialized ctsSimpleAccept did not submit");
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port),
                L"re-initialized listener must actively hold the configured loopback port");

            ctsTraffic::ShutdownSimpleAccept();

            Assert::IsTrue(tracker->m_allClosed.wait(5000), L"re-initialized worker did not complete on ShutdownSimpleAccept");
            Assert::AreEqual(0, TryBindLoopbackPort(port),
                L"ShutdownSimpleAccept must close the listener and release the port before returning");
            states.clear();
        });

        Assert::AreEqual(size_t{1}, CountOccurrences(reinitOutput, "TCP connection failed with the error 10053:"),
            L"re-initialized cancelled worker must complete with WSAECONNABORTED (10053)");
    }

    TEST_METHOD(SimpleAccept_AcceptsLoopbackConnectionRestoresBlockingModeAndCancelsIdleWaiter)
    {
        ScopedSimpleAcceptEnv env;

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }

        ctsConfig::g_configSettings->ListenAddresses = {{MakeLoopbackAddress(port), true}};
        ctsConfig::g_configSettings->Options = ctsConfig::NoOptionSet;

        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = 2;
        tracker->m_expectedCloses = 2;
        ConfigureSimpleAcceptCallbacks(tracker);

        const auto output = CaptureStdout([&]() {
            std::vector<std::shared_ptr<ctsSocketState>> states;
            const auto teardown = wil::scope_exit([&states, &tracker]() noexcept {
                ctsTraffic::ShutdownSimpleAccept();
                {
                    const auto lock = std::scoped_lock(tracker->m_lock);
                    tracker->m_acceptedSocket.reset();
                }
                states.clear();
            });

            // Start two accept workers: one will accept the loopback connection, the second stays idle for shutdown cancellation.
            for (uint32_t i = 0; i < 2; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }
            Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsSimpleAccept workers did not submit");

            wil::unique_socket client(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!client, L"fixture: client WSASocketW failed");
            const DWORD clientTimeoutMs = 2000;
            Assert::AreEqual(0, setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO,
                reinterpret_cast<const char*>(&clientTimeoutMs), sizeof clientTimeoutMs));

            const auto serverAddr = MakeLoopbackAddress(port);
            Assert::AreEqual(0, connect(client.get(), serverAddr.sockaddr(), serverAddr.size()),
                wil::str_printf<std::wstring>(L"loopback connect to 127.0.0.1:%u failed (gle %d)", port, WSAGetLastError()).c_str());

            // ConnectFunction runs only when ctsSimpleAccept calls CompleteState(NO_ERROR).
            Assert::IsTrue(tracker->m_accepted.wait(5000), L"ctsSimpleAccept did not complete accepted socket with NO_ERROR");

            std::shared_ptr<ctsSocket> acceptedSocket;
            {
                const auto lock = std::scoped_lock(tracker->m_lock);
                Assert::AreEqual(1u, tracker->m_acceptedCount, L"expected exactly one accepted socket");
                acceptedSocket = tracker->m_acceptedSocket;
            }
            Assert::IsNotNull(acceptedSocket.get());
            Assert::AreEqual(port, acceptedSocket->GetLocalSockaddr().port(), L"accepted socket local port mismatch");
            Assert::AreEqual(static_cast<int>(AF_INET), static_cast<int>(acceptedSocket->GetRemoteSockaddr().family()),
                L"accepted socket remote family mismatch");

            {
                const auto socketRef = acceptedSocket->AcquireSocketLock();
                const SOCKET rawAccepted = socketRef.GetSocket();
                Assert::AreNotEqual(INVALID_SOCKET, rawAccepted, L"accepted SOCKET must be valid");

                // Verify real bidirectional blocking TCP data transfer on the accepted socket.
                const DWORD transferTimeoutMs = 2000;
                Assert::AreEqual(0, setsockopt(rawAccepted, SOL_SOCKET, SO_RCVTIMEO,
                    reinterpret_cast<const char*>(&transferTimeoutMs), sizeof transferTimeoutMs));

                constexpr char ping[] = "PING";
                Assert::AreEqual(4, send(client.get(), ping, 4, 0));
                char serverRecv[4]{};
                RecvExact(rawAccepted, serverRecv, 4);
                Assert::AreEqual(0, memcmp(serverRecv, ping, 4), L"accepted socket received wrong payload");

                constexpr char pong[] = "PONG";
                Assert::AreEqual(4, send(rawAccepted, pong, 4, 0));
                char clientRecv[4]{};
                RecvExact(client.get(), clientRecv, 4);
                Assert::AreEqual(0, memcmp(clientRecv, pong, 4), L"client received wrong payload");

                // Verify blocking mode was restored (FIONBIO == 0) before touching ioctlsocket:
                // with no further bytes sent by client, a blocking socket times out (WSAETIMEDOUT),
                // whereas a socket left non-blocking by WSAEventSelect fails immediately with WSAEWOULDBLOCK.
                const DWORD probeTimeoutMs = 50;
                Assert::AreEqual(0, setsockopt(rawAccepted, SOL_SOCKET, SO_RCVTIMEO,
                    reinterpret_cast<const char*>(&probeTimeoutMs), sizeof probeTimeoutMs));
                char extraByte = 0;
                const int probeResult = recv(rawAccepted, &extraByte, 1, 0);
                const int probeGle = WSAGetLastError();
                Assert::AreEqual(SOCKET_ERROR, probeResult);
                Assert::AreEqual(static_cast<int>(WSAETIMEDOUT), probeGle,
                    L"accepted socket must be in blocking mode (WSAETIMEDOUT, not WSAEWOULDBLOCK)");

                // Verify WSAEventSelect was detached: ioctlsocket(FIONBIO, 0) fails with WSAEINVAL if still attached.
                u_long blockingMode = 0;
                Assert::AreEqual(0, ioctlsocket(rawAccepted, FIONBIO, &blockingMode),
                    L"accepted socket must have WSAEventSelect detached");
            }

            client.reset();
            // Close the accepted socket with a distinct error code (ERROR_CANCELLED = 1223) so WSAECONNABORTED (10053)
            // in captured output unambiguously identifies the cancelled idle accept worker.
            acceptedSocket->CompleteState(ERROR_CANCELLED);
            acceptedSocket.reset();
            {
                const auto lock = std::scoped_lock(tracker->m_lock);
                tracker->m_acceptedSocket.reset();
            }

            // ShutdownSimpleAccept() must cleanly cancel the remaining idle waiting accept worker without hanging.
            ctsTraffic::ShutdownSimpleAccept();

            Assert::IsTrue(tracker->m_allClosed.wait(5000), L"idle waiting accept worker did not complete on ShutdownSimpleAccept");
            Assert::AreEqual(2u, tracker->m_closedCount.load(std::memory_order_acquire));
            states.clear();
        });

        Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 1223:"),
            L"accepted socket must close via test-driven ERROR_CANCELLED after ConnectFunction");
        Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 10053:"),
            L"idle waiting accept worker must be cancelled with WSAECONNABORTED (10053)");
    }

    TEST_METHOD(SimpleAccept_PartialInitBindFailureUnwindsPriorListenersWithoutLeak)
    {
        ScopedSimpleAcceptEnv env;

        // Allocate two distinct loopback ports; keep port2 bound as a blocker while releasing port1.
        auto probe1 = BindLoopbackPort();
        auto blocker2 = BindLoopbackPort();
        const uint16_t port1 = probe1.m_port;
        const uint16_t port2 = blocker2.m_port;
        Assert::AreNotEqual(port1, port2, L"fixture must allocate two distinct loopback ports");
        Assert::AreEqual(0, listen(blocker2.m_socket.get(), 1), L"fixture: blocker listen failed");
        probe1.m_socket.reset();

        ctsConfig::g_configSettings->ListenAddresses = {
            {MakeLoopbackAddress(port1), true},
            {MakeLoopbackAddress(port2), true},
        };

        const auto failTracker = std::make_shared<SimpleAcceptTracker>();
        failTracker->m_expectedSubmits = 1;
        failTracker->m_expectedCloses = 1;
        ConfigureSimpleAcceptCallbacks(failTracker);

        const auto failOutput = CaptureStdout([&]() {
            std::vector<std::shared_ptr<ctsSocketState>> states;
            const auto teardown = wil::scope_exit([&states]() noexcept {
                ctsTraffic::ShutdownSimpleAccept();
                states.clear();
            });

            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();

            Assert::IsTrue(failTracker->m_allClosed.wait(5000),
                L"partial-init bind failure must complete the socket state");
            {
                const auto lock = std::scoped_lock(failTracker->m_lock);
                Assert::AreEqual(0u, failTracker->m_acceptedCount, L"failed init must not accept any socket");
            }
            states.clear();

            // Verify BEFORE calling ShutdownSimpleAccept() that listener 1 was unwound on the 2nd bind throw
            // and is NOT leaked holding port1.
            Assert::AreEqual(0, TryBindLoopbackPort(port1),
                L"listener 1 on port1 must be closed on partial-init failure (no leaked listening socket)");
        });

        Assert::AreEqual(size_t{1}, CountOccurrences(failOutput, "TCP connection failed with the error 10048:"),
            L"partial-init bind failure must complete with WSAEADDRINUSE (10048)");

        // Release the blocker and verify ctsSimpleAccept was left cleanly uninitialized so a retry binds both ports.
        blocker2.m_socket.reset();

        const auto retryTracker = std::make_shared<SimpleAcceptTracker>();
        retryTracker->m_expectedSubmits = 1;
        retryTracker->m_expectedCloses = 1;
        ConfigureSimpleAcceptCallbacks(retryTracker);

        const auto retryOutput = CaptureStdout([&]() {
            std::vector<std::shared_ptr<ctsSocketState>> states;
            const auto teardown = wil::scope_exit([&states]() noexcept {
                ctsTraffic::ShutdownSimpleAccept();
                states.clear();
            });

            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();

            Assert::IsTrue(retryTracker->m_allSubmitted.wait(5000),
                L"retry after partial-init failure must initialize cleanly");
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port1),
                L"retry must bind port1");
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port2),
                L"retry must bind port2");

            ctsTraffic::ShutdownSimpleAccept();

            Assert::IsTrue(retryTracker->m_allClosed.wait(5000),
                L"retry worker must complete on ShutdownSimpleAccept");
            Assert::AreEqual(0, TryBindLoopbackPort(port1), L"shutdown must release port1");
            Assert::AreEqual(0, TryBindLoopbackPort(port2), L"shutdown must release port2");
            states.clear();
        });

        Assert::AreEqual(size_t{1}, CountOccurrences(retryOutput, "TCP connection failed with the error 10053:"),
            L"retry cancelled worker must complete with WSAECONNABORTED (10053)");
    }

    TEST_METHOD(SimpleAccept_ConcurrentEntrantsRacingShutdownCompleteCleanly)
    {
        ScopedSimpleAcceptEnv env;

        struct RaceSync
        {
            std::atomic<uint32_t> m_ready{0};
            std::atomic<bool> m_go{false};
            std::atomic<bool> m_abort{false};
        };

        struct RaceTracker
        {
            std::shared_ptr<SimpleAcceptTracker> m_base = std::make_shared<SimpleAcceptTracker>();
            uint32_t m_initialWaiterCount = 0;
            uint32_t m_entrantCount = 0;
            std::atomic<uint32_t> m_createdCount{0};
            std::mutex m_entrantLock;
            std::vector<std::weak_ptr<ctsSocket>> m_entrantSockets;
            wil::unique_event m_entrantsReady{wil::EventOptions::ManualReset};
        };

        constexpr uint32_t roundCount = 10;
        constexpr uint32_t initialWaiterCount = 2;
        constexpr uint32_t entrantCount = 3;
        constexpr uint32_t totalSocketCount = initialWaiterCount + entrantCount;
        constexpr uint32_t totalThreadCount = 1 + entrantCount;

        for (uint32_t round = 0; round < roundCount; ++round)
        {
            ctsConfig::g_configSettings->ListenAddresses = {{MakeLoopbackAddress(0), true}};

            const auto race = std::make_shared<RaceTracker>();
            race->m_initialWaiterCount = initialWaiterCount;
            race->m_entrantCount = entrantCount;
            race->m_base->m_expectedSubmits = initialWaiterCount;
            race->m_base->m_expectedCloses = totalSocketCount;

            ConfigureSimpleAcceptCallbacks(race->m_base);
            // Set CreateFunction once per round before starting any ctsSocketState so it is never mutated concurrently.
            ctsConfig::g_configSettings->CreateFunction = [race](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                const uint32_t index = race->m_createdCount.fetch_add(1, std::memory_order_acq_rel);
                if (index < race->m_initialWaiterCount)
                {
                    ctsTraffic::ctsSimpleAccept(weakSocket);
                    if (race->m_base->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 ==
                        race->m_base->m_expectedSubmits)
                    {
                        race->m_base->m_allSubmitted.SetEvent();
                    }
                }
                else
                {
                    bool ready = false;
                    {
                        const auto lock = std::scoped_lock(race->m_entrantLock);
                        race->m_entrantSockets.push_back(std::move(weakSocket));
                        ready = race->m_entrantSockets.size() == race->m_entrantCount;
                    }
                    if (ready)
                    {
                        race->m_entrantsReady.SetEvent();
                    }
                }
            };

            const auto roundOutput = CaptureStdout([&race, totalSocketCount]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto teardown = wil::scope_exit([&states]() noexcept {
                    ctsTraffic::ShutdownSimpleAccept();
                    states.clear();
                });

                // Bring ctsSimpleAccept into LifecycleState::Running with blocked accept waiters on 127.0.0.1:0.
                for (uint32_t i = 0; i < initialWaiterCount; ++i)
                {
                    states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                    states.back()->Start();
                }
                Assert::IsTrue(race->m_base->m_allSubmitted.wait(5000),
                    L"initial blocked ctsSimpleAccept waiters did not submit");

                // Prepare racing entrant sockets in InternalState::Created before releasing the simultaneous race.
                for (uint32_t i = 0; i < entrantCount; ++i)
                {
                    states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                    states.back()->Start();
                }
                Assert::IsTrue(race->m_entrantsReady.wait(5000),
                    L"racing entrant ctsSockets were not created");

                std::vector<std::weak_ptr<ctsSocket>> entrantSockets;
                {
                    const auto lock = std::scoped_lock(race->m_entrantLock);
                    entrantSockets = race->m_entrantSockets;
                }
                Assert::AreEqual(static_cast<size_t>(entrantCount), entrantSockets.size());
                Assert::AreEqual(0u, race->m_base->m_closedCount.load(std::memory_order_acquire),
                    L"no socket may complete before the shutdown race starts");

                const auto sync = std::make_shared<RaceSync>();
                std::vector<std::thread> threads;
                threads.reserve(totalThreadCount);
                const auto joinThreads = wil::scope_exit([&threads, &sync]() noexcept {
                    if (!sync->m_go.load(std::memory_order_acquire))
                    {
                        sync->m_abort.store(true, std::memory_order_release);
                        sync->m_go.store(true, std::memory_order_release);
                    }
                    for (auto& thread : threads)
                    {
                        if (thread.joinable())
                        {
                            thread.join();
                        }
                    }
                });

                threads.emplace_back([sync]() noexcept {
                    sync->m_ready.fetch_add(1, std::memory_order_acq_rel);
                    while (!sync->m_go.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    if (sync->m_abort.load(std::memory_order_acquire))
                    {
                        return;
                    }
                    ctsTraffic::ShutdownSimpleAccept();
                });

                for (const auto& weakSocket : entrantSockets)
                {
                    threads.emplace_back([sync, weakSocket]() noexcept {
                        sync->m_ready.fetch_add(1, std::memory_order_acq_rel);
                        while (!sync->m_go.load(std::memory_order_acquire))
                        {
                            std::this_thread::yield();
                        }
                        if (sync->m_abort.load(std::memory_order_acquire))
                        {
                            return;
                        }
                        ctsTraffic::ctsSimpleAccept(weakSocket);
                    });
                }

                while (sync->m_ready.load(std::memory_order_acquire) < totalThreadCount)
                {
                    std::this_thread::yield();
                }
                sync->m_go.store(true, std::memory_order_release);

                for (auto& thread : threads)
                {
                    thread.join();
                }

                // Final cleanup shutdown in case any entrant arrived after the first ShutdownSimpleAccept()
                // finished transitioning back to LifecycleState::Uninitialized.
                ctsTraffic::ShutdownSimpleAccept();

                for (const auto& state : states)
                {
                    const auto currentState = state->GetCurrentState();
                    Assert::IsTrue(
                        currentState == ctsSocketState::InternalState::Closing ||
                            currentState == ctsSocketState::InternalState::Closed,
                        L"every initial waiter and racing entrant must complete before cleanup ShutdownSimpleAccept returns");
                }

                Assert::IsTrue(race->m_base->m_allClosed.wait(5000),
                    L"all racing ctsSimpleAccept sockets did not finish closing within 5s");
                Assert::AreEqual(totalSocketCount, race->m_base->m_closedCount.load(std::memory_order_acquire));
                {
                    const auto lock = std::scoped_lock(race->m_base->m_lock);
                    Assert::AreEqual(0u, race->m_base->m_acceptedCount, L"no connection should be accepted during shutdown race");
                }
                states.clear();
            });

            Assert::AreEqual(static_cast<size_t>(totalSocketCount),
                CountOccurrences(roundOutput, "TCP connection failed with the error 10053:"),
                L"every initial waiter and racing entrant must complete with WSAECONNABORTED (10053)");
        }

        // Verify clean subsequent ctsSimpleAccept + loopback accept and immediate port release after all race rounds.
        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }

        ctsConfig::g_configSettings->ListenAddresses = {{MakeLoopbackAddress(port), true}};
        const auto postTracker = std::make_shared<SimpleAcceptTracker>();
        postTracker->m_expectedSubmits = 1;
        postTracker->m_expectedCloses = 1;
        ConfigureSimpleAcceptCallbacks(postTracker);

        const auto postOutput = CaptureStdout([&postTracker, port]() {
            std::vector<std::shared_ptr<ctsSocketState>> states;
            const auto teardown = wil::scope_exit([&states, &postTracker]() noexcept {
                ctsTraffic::ShutdownSimpleAccept();
                {
                    const auto lock = std::scoped_lock(postTracker->m_lock);
                    postTracker->m_acceptedSocket.reset();
                }
                states.clear();
            });

            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();
            Assert::IsTrue(postTracker->m_allSubmitted.wait(5000),
                L"post-race ctsSimpleAccept did not initialize cleanly");
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port),
                L"post-race listener must actively hold the configured loopback port");

            wil::unique_socket client(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!client, L"fixture: post-race client WSASocketW failed");
            const auto serverAddr = MakeLoopbackAddress(port);
            Assert::AreEqual(0, connect(client.get(), serverAddr.sockaddr(), serverAddr.size()),
                wil::str_printf<std::wstring>(L"post-race loopback connect to 127.0.0.1:%u failed (gle %d)",
                    port, WSAGetLastError()).c_str());

            Assert::IsTrue(postTracker->m_accepted.wait(5000),
                L"post-race ctsSimpleAccept did not accept loopback connection");

            std::shared_ptr<ctsSocket> acceptedSocket;
            {
                const auto lock = std::scoped_lock(postTracker->m_lock);
                Assert::AreEqual(1u, postTracker->m_acceptedCount);
                acceptedSocket = postTracker->m_acceptedSocket;
            }
            Assert::IsNotNull(acceptedSocket.get());
            Assert::AreEqual(port, acceptedSocket->GetLocalSockaddr().port());
            {
                const auto socketRef = acceptedSocket->AcquireSocketLock();
                Assert::AreNotEqual(INVALID_SOCKET, socketRef.GetSocket());
            }

            client.reset();
            acceptedSocket->CompleteState(ERROR_CANCELLED);
            acceptedSocket.reset();
            {
                const auto lock = std::scoped_lock(postTracker->m_lock);
                postTracker->m_acceptedSocket.reset();
            }

            ctsTraffic::ShutdownSimpleAccept();

            Assert::IsTrue(postTracker->m_allClosed.wait(5000),
                L"post-race accepted socket did not close cleanly");
            Assert::AreEqual(0, TryBindLoopbackPort(port),
                L"post-race ShutdownSimpleAccept must release listening port with zero leak");
            states.clear();
        });

        Assert::AreEqual(size_t{1}, CountOccurrences(postOutput, "TCP connection failed with the error 1223:"),
            L"post-race accepted socket must close with test-driven ERROR_CANCELLED");
    }
};
}
