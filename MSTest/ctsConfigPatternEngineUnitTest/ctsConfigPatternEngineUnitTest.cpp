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
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "ctTimer.hpp"
#include "ctsConfig.h"
#include "ctsIOPattern.h"
#include "ctsIOPatternBufferPolicy.hpp"
#include "ctsMediaStreamProtocol.hpp"
#include "ctsMediaStreamServer.h"
#include "ctsSocket.h"
#include "ctsSocketState.h"
#include "ctsTCPFunctions.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>

#include "..\ctsStressSupport.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace ctsTraffic;

namespace ctsUnitTest
{
using SnapQpfFn = int64_t (*)() noexcept;
int64_t ProbeSnapQpfFromSecondTu() noexcept;
SnapQpfFn ProbeSnapQpfAddressFromSecondTu() noexcept;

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

wil::network::socket_address MakeLoopbackAddressOnHost(uint8_t lastOctet, uint16_t port)
{
    SOCKADDR_IN raw{};
    raw.sin_family = AF_INET;
    raw.sin_addr.s_addr = htonl((127u << 24) | static_cast<uint32_t>(lastOctet));
    raw.sin_port = htons(port);
    return wil::network::socket_address(&raw);
}

struct BoundLoopbackPort
{
    wil::unique_socket m_socket;
    uint16_t m_port = 0;
};

BoundLoopbackPort BindLoopbackPortOnHost(uint8_t lastOctet, uint16_t port = 0)
{
    wil::unique_socket sock(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    Assert::IsTrue(!!sock, L"fixture: WSASocketW failed");

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl((127u << 24) | static_cast<uint32_t>(lastOctet));
    addr.sin_port = htons(port);
    Assert::AreEqual(0, bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr),
        wil::str_printf<std::wstring>(L"fixture: bind on 127.0.0.%u:%u failed (gle %d)", lastOctet, port, WSAGetLastError()).c_str());

    int addrLen = sizeof addr;
    Assert::AreEqual(0, getsockname(sock.get(), reinterpret_cast<sockaddr*>(&addr), &addrLen), L"fixture: getsockname failed");
    return {.m_socket = std::move(sock), .m_port = ntohs(addr.sin_port)};
}

int TryBindLoopbackPortOnHost(uint8_t lastOctet, uint16_t port)
{
    wil::unique_socket sock(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    Assert::IsTrue(!!sock, L"fixture: WSASocketW failed");

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl((127u << 24) | static_cast<uint32_t>(lastOctet));
    addr.sin_port = htons(port);
    if (0 == bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr))
    {
        return 0;
    }
    return WSAGetLastError();
}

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
    return {.m_socket = std::move(sock), .m_port = ntohs(addr.sin_port)};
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

BoundLoopbackPort BindUdpLoopbackPort(uint16_t port = 0)
{
    wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    Assert::IsTrue(!!sock, L"fixture: UDP WSASocketW failed");

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    Assert::AreEqual(0, bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr),
        wil::str_printf<std::wstring>(L"fixture: UDP bind on 127.0.0.1:%u failed (gle %d)", port, WSAGetLastError()).c_str());

    int addrLen = sizeof addr;
    Assert::AreEqual(0, getsockname(sock.get(), reinterpret_cast<sockaddr*>(&addr), &addrLen), L"fixture: UDP getsockname failed");
    return {.m_socket = std::move(sock), .m_port = ntohs(addr.sin_port)};
}

int TryBindUdpLoopbackPort(uint16_t port)
{
    wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    Assert::IsTrue(!!sock, L"fixture: UDP WSASocketW failed");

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

LPFN_ACCEPTEX g_realAcceptEx = nullptr;
std::atomic<uint32_t> g_acceptExHookCalls{0};
uint32_t g_acceptExFaultAfterCalls = 0;

BOOL PASCAL InjectSocketFlagsFaultAfterNCallsAcceptEx(
    SOCKET sListenSocket,
    SOCKET sAcceptSocket,
    PVOID lpOutputBuffer,
    DWORD dwReceiveDataLength,
    DWORD dwLocalAddressLength,
    DWORD dwRemoteAddressLength,
    LPDWORD lpdwBytesReceived,
    LPOVERLAPPED lpOverlapped) noexcept
{
    const BOOL ok = g_realAcceptEx(
        sListenSocket,
        sAcceptSocket,
        lpOutputBuffer,
        dwReceiveDataLength,
        dwLocalAddressLength,
        dwRemoteAddressLength,
        lpdwBytesReceived,
        lpOverlapped);
    const uint32_t calls = g_acceptExHookCalls.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (calls == g_acceptExFaultAfterCalls && ctsConfig::g_configSettings != nullptr)
    {
        // Force WSASocket failure (WSAEINVAL) on subsequent ctsAcceptContext::Initiate -> ctsConfig::CreateSocket
        // calls after earlier posts have already pended real AcceptEx IRPs on both listeners.
        ctsConfig::g_configSettings->SocketFlags = 0xFFFFFFFFu;
    }
    return ok;
}

LPFN_ACCEPTEX g_syncErrorRealAcceptEx = nullptr;
std::atomic<uint32_t> g_syncErrorAcceptExCalls{0};
DWORD g_syncErrorFirstCallError = NO_ERROR;
// number of leading AcceptEx calls that fail synchronously with g_syncErrorFirstCallError
uint32_t g_syncErrorFailCount = 1;

BOOL PASCAL InjectSyncErrorOnFirstAcceptEx(
    SOCKET sListenSocket,
    SOCKET sAcceptSocket,
    PVOID lpOutputBuffer,
    DWORD dwReceiveDataLength,
    DWORD dwLocalAddressLength,
    DWORD dwRemoteAddressLength,
    LPDWORD lpdwBytesReceived,
    LPOVERLAPPED lpOverlapped) noexcept
{
    const uint32_t callIndex = g_syncErrorAcceptExCalls.fetch_add(1, std::memory_order_acq_rel);
    if (callIndex < g_syncErrorFailCount && g_syncErrorFirstCallError != NO_ERROR)
    {
        SetLastError(g_syncErrorFirstCallError);
        return FALSE;
    }
    if (g_syncErrorRealAcceptEx == nullptr)
    {
        SetLastError(WSAEINVAL);
        return FALSE;
    }
    return g_syncErrorRealAcceptEx(
        sListenSocket,
        sAcceptSocket,
        lpOutputBuffer,
        dwReceiveDataLength,
        dwLocalAddressLength,
        dwRemoteAddressLength,
        lpdwBytesReceived,
        lpOverlapped);
}

LPFN_ACCEPTEX g_inlineNoAcceptRealAcceptEx = nullptr;
std::atomic<uint32_t> g_inlineNoAcceptCalls{0};

BOOL PASCAL InjectInlineSuccessWithoutAcceptOnFirstAcceptEx(
    SOCKET sListenSocket,
    SOCKET sAcceptSocket,
    PVOID lpOutputBuffer,
    DWORD dwReceiveDataLength,
    DWORD dwLocalAddressLength,
    DWORD dwRemoteAddressLength,
    LPDWORD lpdwBytesReceived,
    LPOVERLAPPED lpOverlapped) noexcept
{
    const uint32_t callIndex = g_inlineNoAcceptCalls.fetch_add(1, std::memory_order_acq_rel);
    if (callIndex == 0)
    {
        // Return TRUE without invoking real AcceptEx so HandleInlineIocp takes the inline
        // completion path with an unconnected sAcceptSocket, causing GetAcceptedSocket()'s
        // setsockopt(SO_UPDATE_ACCEPT_CONTEXT) to fail deterministically with WSAENOTCONN.
        if (lpdwBytesReceived != nullptr)
        {
            *lpdwBytesReceived = 0;
        }
        return TRUE;
    }
    if (g_inlineNoAcceptRealAcceptEx == nullptr)
    {
        SetLastError(WSAEINVAL);
        return FALSE;
    }
    return g_inlineNoAcceptRealAcceptEx(
        sListenSocket,
        sAcceptSocket,
        lpOutputBuffer,
        dwReceiveDataLength,
        dwLocalAddressLength,
        dwRemoteAddressLength,
        lpdwBytesReceived,
        lpOverlapped);
}

LPFN_ACCEPTEX g_asyncCancelRealAcceptEx = nullptr;
std::atomic<uint32_t> g_asyncCancelAcceptExCalls{0};
SOCKET g_asyncCancelListenSocket = INVALID_SOCKET;
OVERLAPPED* g_asyncCancelOverlapped = nullptr;
uint32_t g_asyncCancelRepostTriggerIndex = 0;
std::atomic<HANDLE> g_asyncCancelRepostedEvent{nullptr};

BOOL PASCAL RecordFirstPendingAcceptExAndSignalRepost(
    SOCKET sListenSocket,
    SOCKET sAcceptSocket,
    PVOID lpOutputBuffer,
    DWORD dwReceiveDataLength,
    DWORD dwLocalAddressLength,
    DWORD dwRemoteAddressLength,
    LPDWORD lpdwBytesReceived,
    LPOVERLAPPED lpOverlapped) noexcept
{
    if (g_asyncCancelRealAcceptEx == nullptr)
    {
        SetLastError(WSAEINVAL);
        return FALSE;
    }
    const uint32_t callIndex = g_asyncCancelAcceptExCalls.fetch_add(1, std::memory_order_acq_rel);
    const BOOL ok = g_asyncCancelRealAcceptEx(
        sListenSocket,
        sAcceptSocket,
        lpOutputBuffer,
        dwReceiveDataLength,
        dwLocalAddressLength,
        dwRemoteAddressLength,
        lpdwBytesReceived,
        lpOverlapped);
    const DWORD lastError = static_cast<DWORD>(WSAGetLastError());
    if (callIndex == 0 && !ok && lastError == ERROR_IO_PENDING)
    {
        g_asyncCancelListenSocket = sListenSocket;
        g_asyncCancelOverlapped = lpOverlapped;
    }
    if (g_asyncCancelRepostTriggerIndex != 0 && callIndex == g_asyncCancelRepostTriggerIndex)
    {
        if (const HANDLE evt = g_asyncCancelRepostedEvent.load(std::memory_order_acquire); evt != nullptr)
        {
            SetEvent(evt);
        }
    }
    SetLastError(lastError);
    return ok;
}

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

// Polls until counter >= target or timeoutMs elapses; returns the final observed value.
uint32_t WaitForAtLeast(const std::atomic<uint32_t>& counter, uint32_t target, DWORD timeoutMs)
{
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    uint32_t value = counter.load(std::memory_order_acquire);
    while (value < target && GetTickCount64() < deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        value = counter.load(std::memory_order_acquire);
    }
    return value;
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
            {.option = nullptr, .expected = Shutdown::GracefulShutdown},
            {.option = L"-Shutdown:graceful", .expected = Shutdown::GracefulShutdown},
            {.option = L"-Shutdown:rude", .expected = Shutdown::HardShutdown},
            {.option = L"-Shutdown:random", .expected = Shutdown::Random},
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

    template <typename Fn>
    static std::string CaptureStderr(Fn&& fn)
    {
        int pipeFds[2]{-1, -1};
        Assert::AreEqual(0, _pipe(pipeFds, 1 << 20, _O_TEXT));
        const auto closeReadFd = wil::scope_exit([&pipeFds]() noexcept {
            if (pipeFds[0] >= 0)
            {
                _close(pipeFds[0]);
                pipeFds[0] = -1;
            }
        });
        {
            const auto closeWriteFd = wil::scope_exit([&pipeFds]() noexcept {
                if (pipeFds[1] >= 0)
                {
                    _close(pipeFds[1]);
                    pipeFds[1] = -1;
                }
            });
            (void)fflush(stderr);
            int savedStderr = _dup(2);
            Assert::IsTrue(savedStderr >= 0);
            bool stderrRedirected = false;
            const auto restoreStderr = wil::scope_exit([&savedStderr, &stderrRedirected]() noexcept {
                if (stderrRedirected && savedStderr >= 0)
                {
                    (void)fflush(stderr);
                    (void)_dup2(savedStderr, 2);
                    stderrRedirected = false;
                }
                if (savedStderr >= 0)
                {
                    _close(savedStderr);
                    savedStderr = -1;
                }
            });
            Assert::AreNotEqual(-1, _dup2(pipeFds[1], 2));
            stderrRedirected = true;
            fn();
        }

        std::string text;
        char chunk[4096];
        int count{};
        while ((count = _read(pipeFds[0], chunk, sizeof chunk)) > 0)
        {
            text.append(chunk, static_cast<size_t>(count));
        }
        return text;
    }

    // Preconditions: InitializeAcceptEx() succeeded for listeners on every port in ports.
    // Connects one loopback client per port and starts ports.size() + extraWaiters ctsAcceptEx waiters
    // (extraWaiters consume any queued accept failures first). Returns how many waiters received a real
    // accepted connection within timeoutMs. Postconditions: calls ShutdownAcceptEx() before destroying
    // the waiters, so any still-pended waiters complete with WSAECONNABORTED.
    static uint32_t AcceptOneConnectionPerPortViaAcceptEx(const std::vector<uint16_t>& ports, uint32_t extraWaiters, DWORD timeoutMs)
    {
        struct Tracker
        {
            std::atomic<uint32_t> m_accepted{0};
        };
        const auto tracker = std::make_shared<Tracker>();
        auto& cfg = *ctsConfig::g_configSettings;
        cfg.CreateFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            ctsTraffic::ctsAcceptEx(weakSocket);
        };
        cfg.ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            if (const auto sock = weakSocket.lock())
            {
                tracker->m_accepted.fetch_add(1, std::memory_order_acq_rel);
                // ERROR_CANCELLED transitions straight to Closing without needing an IoPattern
                sock->CompleteState(ERROR_CANCELLED);
            }
        };
        cfg.IoFunction = nullptr;
        cfg.ClosingFunction = [](std::weak_ptr<ctsSocket>) noexcept {};

        uint32_t accepted = 0;
        (void)CaptureStdout([&ports, extraWaiters, &tracker, &accepted, timeoutMs]() {
            std::vector<wil::unique_socket> clients;
            for (const auto port : ports)
            {
                sockaddr_in connectAddr{};
                connectAddr.sin_family = AF_INET;
                connectAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                connectAddr.sin_port = htons(port);
                wil::unique_socket s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
                Assert::IsTrue(!!s, L"fixture: client socket");
                linger rst{.l_onoff = 1, .l_linger = 0};
                (void)setsockopt(s.get(), SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&rst), sizeof rst);
                Assert::AreEqual(
                    0,
                    connect(s.get(), reinterpret_cast<const sockaddr*>(&connectAddr), sizeof connectAddr),
                    wil::str_printf<std::wstring>(L"fixture: connect to %u failed (gle %d)", port, WSAGetLastError()).c_str());
                clients.push_back(std::move(s));
            }

            std::vector<std::shared_ptr<ctsSocketState>> states;
            const auto cleanupStates = wil::scope_exit([&states]() noexcept {
                ctsTraffic::ShutdownAcceptEx();
                states.clear();
            });
            for (size_t i = 0; i < ports.size() + extraWaiters; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }
            accepted = WaitForAtLeast(tracker->m_accepted, static_cast<uint32_t>(ports.size()), timeoutMs);
        });
        return accepted;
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

        uint16_t probePort = 0;
        {
            const auto probe = BindLoopbackPort();
            probePort = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(probePort), .RequireAck = true}};

        const auto assertSimpleAcceptFailsFast = [probePort](const wchar_t* phaseDescription) {
            const auto failTracker = std::make_shared<SimpleAcceptTracker>();
            failTracker->m_expectedSubmits = 1;
            failTracker->m_expectedCloses = 1;
            ConfigureSimpleAcceptCallbacks(failTracker);

            const auto failOutput = CaptureStdout([&failTracker, probePort, phaseDescription]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(failTracker->m_allClosed.wait(5000), phaseDescription);
                Assert::AreEqual(0, TryBindLoopbackPort(probePort), phaseDescription);
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(failOutput, "TCP connection failed with the error 10053:"),
                phaseDescription);
        };

        // Before InitializeSimpleAccept() (Uninitialized): ctsSimpleAccept must immediately fail with WSAECONNABORTED
        // without lazily binding the port.
        assertSimpleAcceptFailsFast(L"ctsSimpleAccept while Uninitialized must fail immediately with WSAECONNABORTED");

        // Uninitialized / already shut down: repeated sequential and concurrent calls must be safe no-ops.
        ctsTraffic::ShutdownSimpleAccept();
        ctsTraffic::ShutdownSimpleAccept();
        runConcurrentShutdowns({});

        // After ShutdownSimpleAccept() from Uninitialized (Stopped): ctsSimpleAccept must still fail fast.
        assertSimpleAcceptFailsFast(L"ctsSimpleAccept while Stopped after uninitialized shutdown must fail with WSAECONNABORTED");

        // Initialize on 127.0.0.1:0 with blocked accept workers, invoke concurrent shutdowns FIRST while
        // LifecycleState::Running so callers contend on LifecycleState::ShuttingDown, then follow with
        // repeated sequential ShutdownSimpleAccept() calls.
        constexpr uint32_t workerCount = 2;
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(0), .RequireAck = true}};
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

            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeSimpleAccept());
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeSimpleAccept()); // idempotent while Running

            for (uint32_t i = 0; i < workerCount; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }
            Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsSimpleAccept did not submit");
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

        // After ShutdownSimpleAccept() (Stopped): ctsSimpleAccept must fail fast without resurrecting.
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(probePort), .RequireAck = true}};
        assertSimpleAcceptFailsFast(L"ctsSimpleAccept after ShutdownSimpleAccept must fail immediately with WSAECONNABORTED");
    }

    TEST_METHOD(SimpleAccept_ShutdownCancelsBlockedAcceptsWithConnAbortedReleasesPortAndAllowsReinit)
    {
        ScopedSimpleAcceptEnv env;

        // Phase 1: two blocked ctsSimpleAccept workers on 127.0.0.1:0 cancelled via ShutdownSimpleAccept().
        {
            ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(0), .RequireAck = true}};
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

                Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeSimpleAccept());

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

        // Phase 2: post-shutdown ctsSimpleAccept without InitializeSimpleAccept must fail fast without binding the port,
        // then explicit re-initialization binds the port and releases it cleanly on ShutdownSimpleAccept.
        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }

        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};
        {
            const auto stoppedTracker = std::make_shared<SimpleAcceptTracker>();
            stoppedTracker->m_expectedSubmits = 1;
            stoppedTracker->m_expectedCloses = 1;
            ConfigureSimpleAcceptCallbacks(stoppedTracker);

            const auto stoppedOutput = CaptureStdout([&stoppedTracker, port]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(stoppedTracker->m_allClosed.wait(5000),
                    L"post-shutdown ctsSimpleAccept must fail immediately");
                Assert::AreEqual(0, TryBindLoopbackPort(port),
                    L"post-shutdown ctsSimpleAccept must not resurrect or bind the port");
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(stoppedOutput, "TCP connection failed with the error 10053:"),
                L"post-shutdown ctsSimpleAccept must complete with WSAECONNABORTED (10053)");
        }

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

            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeSimpleAccept());
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port),
                L"re-initialized listener must actively hold the configured loopback port");

            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();
            Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"re-initialized ctsSimpleAccept did not submit");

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

        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};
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

            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeSimpleAccept());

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
            {.Address = MakeLoopbackAddress(port1), .RequireAck = true},
            {.Address = MakeLoopbackAddress(port2), .RequireAck = true},
        };

        const auto failTracker = std::make_shared<SimpleAcceptTracker>();
        failTracker->m_expectedSubmits = 1;
        failTracker->m_expectedCloses = 1;
        ConfigureSimpleAcceptCallbacks(failTracker);

        const auto failOutput = CaptureStdout([&]() {
            const auto teardown = wil::scope_exit([]() noexcept {
                ctsTraffic::ShutdownSimpleAccept();
            });

            // InitializeSimpleAccept() itself must return WSAEADDRINUSE and unwind listener 1 before returning.
            Assert::AreEqual(
                static_cast<DWORD>(WSAEADDRINUSE),
                ctsTraffic::InitializeSimpleAccept(),
                L"partial-init bind failure must return WSAEADDRINUSE directly from InitializeSimpleAccept");

            // Verify BEFORE calling ShutdownSimpleAccept() that listener 1 was unwound on the 2nd bind throw
            // and is NOT leaked holding port1.
            Assert::AreEqual(0, TryBindLoopbackPort(port1),
                L"listener 1 on port1 must be closed on partial-init failure (no leaked listening socket)");

            // Calling ctsSimpleAccept() after failed init must fail fast with WSAECONNABORTED without binding port1.
            std::vector<std::shared_ptr<ctsSocketState>> states;
            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();

            Assert::IsTrue(failTracker->m_allClosed.wait(5000),
                L"ctsSimpleAccept after failed InitializeSimpleAccept must complete immediately");
            {
                const auto lock = std::scoped_lock(failTracker->m_lock);
                Assert::AreEqual(0u, failTracker->m_acceptedCount, L"failed init must not accept any socket");
            }
            Assert::AreEqual(0, TryBindLoopbackPort(port1),
                L"ctsSimpleAccept after failed InitializeSimpleAccept must not bind port1");
            states.clear();
        });

        Assert::AreEqual(size_t{1}, CountOccurrences(failOutput, "TCP connection failed with the error 10053:"),
            L"ctsSimpleAccept after failed InitializeSimpleAccept must complete with WSAECONNABORTED (10053)");

        // Release the blocker and verify explicit InitializeSimpleAccept retry binds both ports cleanly.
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

            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeSimpleAccept(),
                L"retry InitializeSimpleAccept after partial-init failure must succeed");
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port1),
                L"retry must bind port1");
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port2),
                L"retry must bind port2");

            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();

            Assert::IsTrue(retryTracker->m_allSubmitted.wait(5000),
                L"retry worker did not submit after InitializeSimpleAccept");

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

    CTS_STRESS_TEST_METHOD(SimpleAccept_ConcurrentEntrantsRacingShutdownCompleteCleanly)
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

        const uint32_t roundCount = ctsUnitTest::StressIterations(10);
        constexpr uint32_t initialWaiterCount = 2;
        constexpr uint32_t entrantCount = 3;
        constexpr uint32_t totalSocketCount = initialWaiterCount + entrantCount;
        constexpr uint32_t totalThreadCount = 1 + entrantCount;

        for (uint32_t round = 0; round < roundCount; ++round)
        {
            ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(0), .RequireAck = true}};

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
                Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeSimpleAccept());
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

                // Idempotent cleanup shutdown after the race completes.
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

        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};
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

            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeSimpleAccept(),
                L"post-race InitializeSimpleAccept must succeed cleanly");
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port),
                L"post-race listener must actively hold the configured loopback port");

            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();
            Assert::IsTrue(postTracker->m_allSubmitted.wait(5000),
                L"post-race ctsSimpleAccept did not submit cleanly");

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

    // ---- ctsSocketFunctor lifecycle, deduplication, rollback, and compatibility tests ----

    TEST_METHOD(SocketFunctor_SharedLifecycleDeduplicatesInitAndShutdownWhenCreateEqualsAccept)
    {
        std::vector<std::string> events;
        events.reserve(16);
        uint32_t sharedInitCount = 0;
        uint32_t sharedShutdownCount = 0;
        uint32_t ioInitCount = 0;
        uint32_t ioShutdownCount = 0;
        uint32_t closingInitCount = 0;
        uint32_t closingShutdownCount = 0;

        ctsConfig::ctsConfigSettings settings;
        settings.AcceptFunction = ctsSocketFunctor(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&events, &sharedInitCount]() noexcept -> DWORD {
                ++sharedInitCount;
                events.emplace_back("init:shared");
                return NO_ERROR;
            },
            [&events, &sharedShutdownCount]() noexcept {
                ++sharedShutdownCount;
                events.emplace_back("stop:shared");
            });
        // Mirror listening server configuration where CreateFunction aliases AcceptFunction.
        settings.CreateFunction = settings.AcceptFunction;
        settings.IoFunction = ctsSocketFunctor(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&events, &ioInitCount]() noexcept -> DWORD {
                ++ioInitCount;
                events.emplace_back("init:io");
                return NO_ERROR;
            },
            [&events, &ioShutdownCount]() noexcept {
                ++ioShutdownCount;
                events.emplace_back("stop:io");
            });
        settings.ClosingFunction = ctsSocketFunctor(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&events, &closingInitCount]() noexcept -> DWORD {
                ++closingInitCount;
                events.emplace_back("init:closing");
                return NO_ERROR;
            },
            [&events, &closingShutdownCount]() noexcept {
                ++closingShutdownCount;
                events.emplace_back("stop:closing");
            });

        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), settings.InitializeFunctors());
        Assert::AreEqual(1u, sharedInitCount, L"shared Create/Accept lifecycle must Initialize only once");
        Assert::AreEqual(1u, ioInitCount);
        Assert::AreEqual(1u, closingInitCount);
        Assert::AreEqual(0u, sharedShutdownCount);
        Assert::AreEqual(size_t{3}, events.size());
        Assert::AreEqual(std::string("init:shared"), events[0]);
        Assert::AreEqual(std::string("init:io"), events[1]);
        Assert::AreEqual(std::string("init:closing"), events[2]);

        // Second InitializeFunctors() while already started must be a no-op.
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), settings.InitializeFunctors());
        Assert::AreEqual(1u, sharedInitCount);
        Assert::AreEqual(1u, ioInitCount);
        Assert::AreEqual(1u, closingInitCount);

        settings.ShutdownFunctors();
        Assert::AreEqual(1u, sharedShutdownCount, L"shared Create/Accept lifecycle must Shutdown only once");
        Assert::AreEqual(1u, ioShutdownCount);
        Assert::AreEqual(1u, closingShutdownCount);
        Assert::AreEqual(size_t{6}, events.size());
        Assert::AreEqual(std::string("stop:closing"), events[3]);
        Assert::AreEqual(std::string("stop:io"), events[4]);
        Assert::AreEqual(std::string("stop:shared"), events[5]);

        // Repeated ShutdownFunctors() and direct Stop() calls must be idempotent no-ops.
        settings.ShutdownFunctors();
        settings.AcceptFunction.Stop();
        settings.CreateFunction.Stop();
        settings.IoFunction.Stop();
        settings.ClosingFunction.Stop();
        Assert::AreEqual(1u, sharedShutdownCount);
        Assert::AreEqual(1u, ioShutdownCount);
        Assert::AreEqual(1u, closingShutdownCount);

        // Re-initializing after shutdown must start every lifecycle once more.
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), settings.InitializeFunctors());
        Assert::AreEqual(2u, sharedInitCount);
        Assert::AreEqual(2u, ioInitCount);
        Assert::AreEqual(2u, closingInitCount);
        settings.ShutdownFunctors();
        Assert::AreEqual(2u, sharedShutdownCount);
        Assert::AreEqual(2u, ioShutdownCount);
        Assert::AreEqual(2u, closingShutdownCount);
    }

    TEST_METHOD(SocketFunctor_PartialInitializeRollbackStopsStartedInReverseWithoutDoubleStop)
    {
        std::vector<std::string> events;
        events.reserve(16);
        bool failAccept = true;
        uint32_t createStopCount = 0;
        uint32_t connectStopCount = 0;
        uint32_t acceptStopCount = 0;
        uint32_t ioInitCount = 0;
        uint32_t ioStopCount = 0;
        uint32_t closingInitCount = 0;
        uint32_t closingStopCount = 0;

        ctsConfig::ctsConfigSettings settings;
        settings.CreateFunction = ctsSocketFunctor(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&events]() noexcept -> DWORD {
                events.emplace_back("init:create");
                return NO_ERROR;
            },
            [&events, &createStopCount]() noexcept {
                ++createStopCount;
                events.emplace_back("stop:create");
            });
        settings.ConnectFunction = ctsSocketFunctor(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&events]() noexcept -> DWORD {
                events.emplace_back("init:connect");
                return NO_ERROR;
            },
            [&events, &connectStopCount]() noexcept {
                ++connectStopCount;
                events.emplace_back("stop:connect");
            });
        settings.AcceptFunction = ctsSocketFunctor(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&events, &failAccept]() noexcept -> DWORD {
                events.emplace_back("init:accept");
                return failAccept ? ERROR_INVALID_DATA : NO_ERROR;
            },
            [&events, &acceptStopCount]() noexcept {
                ++acceptStopCount;
                events.emplace_back("stop:accept");
            });
        settings.IoFunction = ctsSocketFunctor(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&events, &ioInitCount]() noexcept -> DWORD {
                ++ioInitCount;
                events.emplace_back("init:io");
                return NO_ERROR;
            },
            [&events, &ioStopCount]() noexcept {
                ++ioStopCount;
                events.emplace_back("stop:io");
            });
        settings.ClosingFunction = ctsSocketFunctor(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&events, &closingInitCount]() noexcept -> DWORD {
                ++closingInitCount;
                events.emplace_back("init:closing");
                return NO_ERROR;
            },
            [&events, &closingStopCount]() noexcept {
                ++closingStopCount;
                events.emplace_back("stop:closing");
            });

        Assert::AreEqual(
            static_cast<DWORD>(ERROR_INVALID_DATA),
            settings.InitializeFunctors(),
            L"InitializeFunctors must propagate non-zero DWORD from failing InitFn");

        Assert::AreEqual(1u, connectStopCount, L"ConnectFunction must be stopped on AcceptFunction failure");
        Assert::AreEqual(1u, createStopCount, L"CreateFunction must be stopped on AcceptFunction failure");
        Assert::AreEqual(0u, acceptStopCount, L"failing AcceptFunction must not have Shutdown called");
        Assert::AreEqual(0u, ioInitCount, L"IoFunction must not be initialized after AcceptFunction fails");
        Assert::AreEqual(0u, ioStopCount);
        Assert::AreEqual(0u, closingInitCount, L"ClosingFunction must not be initialized after AcceptFunction fails");
        Assert::AreEqual(0u, closingStopCount);

        Assert::AreEqual(size_t{5}, events.size());
        Assert::AreEqual(std::string("init:create"), events[0]);
        Assert::AreEqual(std::string("init:connect"), events[1]);
        Assert::AreEqual(std::string("init:accept"), events[2]);
        Assert::AreEqual(std::string("stop:connect"), events[3]);
        Assert::AreEqual(std::string("stop:create"), events[4]);

        // Subsequent ShutdownFunctors() (such as scope_exit in wmain) must NOT double-stop rolled-back functors.
        settings.ShutdownFunctors();
        Assert::AreEqual(1u, connectStopCount);
        Assert::AreEqual(1u, createStopCount);
        Assert::AreEqual(0u, acceptStopCount);
        Assert::AreEqual(0u, ioStopCount);
        Assert::AreEqual(0u, closingStopCount);

        // Retry after clearing the failure must start and stop all 5 functors cleanly.
        failAccept = false;
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), settings.InitializeFunctors());
        Assert::AreEqual(1u, ioInitCount);
        Assert::AreEqual(1u, closingInitCount);
        settings.ShutdownFunctors();
        Assert::AreEqual(2u, createStopCount);
        Assert::AreEqual(2u, connectStopCount);
        Assert::AreEqual(1u, acceptStopCount);
        Assert::AreEqual(1u, ioStopCount);
        Assert::AreEqual(1u, closingStopCount);
    }

    TEST_METHOD(SocketFunctor_NullptrAndCallableCompatibility)
    {
        ctsSocketFunctor emptyDefault;
        ctsSocketFunctor emptyNull(nullptr);
        Assert::IsFalse(static_cast<bool>(emptyDefault));
        Assert::IsTrue(emptyDefault == nullptr);
        Assert::IsTrue(nullptr == emptyDefault);
        Assert::IsFalse(emptyDefault != nullptr);
        Assert::IsFalse(nullptr != emptyDefault);
        Assert::IsFalse(static_cast<bool>(emptyNull));
        Assert::IsTrue(emptyNull == nullptr);
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), emptyDefault.Start());
        emptyDefault.Stop();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), emptyNull.Start());
        emptyNull.Stop();

        uint32_t invokeCount = 0;
        ctsSocketFunctor plainCallable([&invokeCount](std::weak_ptr<ctsSocket>) noexcept {
            ++invokeCount;
        });
        Assert::IsTrue(static_cast<bool>(plainCallable));
        Assert::IsTrue(plainCallable != nullptr);
        Assert::IsTrue(nullptr != plainCallable);
        Assert::IsFalse(plainCallable == nullptr);
        Assert::IsFalse(nullptr == plainCallable);
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), plainCallable.Start());
        plainCallable(std::weak_ptr<ctsSocket>{});
        plainCallable.Stop();
        Assert::AreEqual(1u, invokeCount);

        // One-sided lifecycle hooks (init-only and shutdown-only) must still track Started state.
        uint32_t initOnlyCount = 0;
        ctsSocketFunctor initOnly(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            [&initOnlyCount]() noexcept -> DWORD {
                ++initOnlyCount;
                return NO_ERROR;
            },
            nullptr);
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), initOnly.Start());
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), initOnly.Start());
        initOnly.Stop();
        Assert::AreEqual(1u, initOnlyCount);

        uint32_t stopOnlyCount = 0;
        ctsSocketFunctor stopOnly(
            [](std::weak_ptr<ctsSocket>) noexcept {},
            nullptr,
            [&stopOnlyCount]() noexcept { ++stopOnlyCount; });
        stopOnly.Stop(); // not started yet
        Assert::AreEqual(0u, stopOnlyCount);
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), stopOnly.Start());
        stopOnly.Stop();
        stopOnly.Stop();
        Assert::AreEqual(1u, stopOnlyCount);

        // Assigning nullptr clears both Invoke and m_lifecycle.
        stopOnly = nullptr;
        Assert::IsFalse(static_cast<bool>(stopOnly));
        Assert::IsTrue(stopOnly == nullptr);
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), stopOnly.Start());
        stopOnly.Stop();
        Assert::AreEqual(1u, stopOnlyCount);
    }

    // ---- Explicit functor lifecycle & Stopped non-resurrection regression tests ----

    // Placed as the very first AcceptEx test so g_acceptExState starts in LifecycleState::Uninitialized
    // in both full-suite runs and isolated runs of this test method.
    TEST_METHOD(AcceptEx_ShutdownFromUninitializedPreventsLazyReinitAndExplicitInitSucceeds)
    {
        ScopedSimpleAcceptEnv env;
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        // Phase 0: Before any InitializeAcceptEx() or ShutdownAcceptEx() (LifecycleState::Uninitialized),
        // ctsAcceptEx() must fail immediately with WSAECONNABORTED and must NOT lazily bind the port.
        {
            const auto tracker = std::make_shared<SimpleAcceptTracker>();
            tracker->m_expectedSubmits = 1;
            tracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
                {
                    tracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = nullptr;
            ctsConfig::g_configSettings->IoFunction = nullptr;
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            const auto output = CaptureStdout([&tracker, port]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto clearStates = wil::scope_exit([&states]() noexcept {
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"ctsAcceptEx while Uninitialized must fail immediately instead of hanging");
                Assert::AreEqual(0, TryBindLoopbackPort(port),
                    L"ctsAcceptEx while Uninitialized must NOT lazily bind the listener port");
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 10053:"),
                L"ctsAcceptEx while Uninitialized must fail with WSAECONNABORTED (10053)");
        }

        // Phase 1: Call ShutdownAcceptEx() directly from Uninitialized (before any InitializeAcceptEx).
        // Must transition Uninitialized -> ShuttingDown -> Stopped without binding the port.
        ctsTraffic::ShutdownAcceptEx();
        Assert::AreEqual(0, TryBindLoopbackPort(port),
            L"ShutdownAcceptEx from Uninitialized must not bind any listening socket");

        // Phase 2: Direct ctsAcceptEx() without InitializeAcceptEx() must fail immediately with WSAECONNABORTED
        // and must NOT lazily start listeners.
        {
            const auto tracker = std::make_shared<SimpleAcceptTracker>();
            tracker->m_expectedSubmits = 1;
            tracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
                {
                    tracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = nullptr;
            ctsConfig::g_configSettings->IoFunction = nullptr;
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            const auto output = CaptureStdout([&tracker, port]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto clearStates = wil::scope_exit([&states]() noexcept {
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"ctsAcceptEx after ShutdownAcceptEx from Uninitialized must fail immediately instead of hanging");
                Assert::AreEqual(0, TryBindLoopbackPort(port),
                    L"ctsAcceptEx after ShutdownAcceptEx from Uninitialized must NOT lazily bind the listener port");
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 10053:"),
                L"ctsAcceptEx after ShutdownAcceptEx from Uninitialized must fail with WSAECONNABORTED (10053)");
        }

        // Phase 3: Subsequent explicit InitializeAcceptEx() must succeed, bind the port, accept a connection,
        // and release the port cleanly on ShutdownAcceptEx().
        {
            const auto tracker = std::make_shared<SimpleAcceptTracker>();
            tracker->m_expectedSubmits = 1;
            tracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
                {
                    tracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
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
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            (void)CaptureStdout([&tracker, port]() {
                Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx(),
                    L"explicit InitializeAcceptEx must succeed after ShutdownAcceptEx from Uninitialized");
                Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port),
                    L"explicit InitializeAcceptEx must bind the configured port");

                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto teardown = wil::scope_exit([&states]() noexcept {
                    ctsTraffic::ShutdownAcceptEx();
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"explicitly initialized ctsAcceptEx waiter did not submit");

                wil::unique_socket client(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
                Assert::IsTrue(!!client, L"fixture: client socket");
                linger rst{.l_onoff = 1, .l_linger = 0};
                (void)setsockopt(client.get(), SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&rst), sizeof rst);
                sockaddr_in connectAddr{};
                connectAddr.sin_family = AF_INET;
                connectAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                connectAddr.sin_port = htons(port);
                Assert::AreEqual(
                    0,
                    connect(client.get(), reinterpret_cast<const sockaddr*>(&connectAddr), sizeof connectAddr),
                    wil::str_printf<std::wstring>(L"fixture: connect failed (gle %d)", WSAGetLastError()).c_str());

                Assert::IsTrue(tracker->m_accepted.wait(5000),
                    L"explicitly initialized ctsAcceptEx did not accept loopback connection");
                Assert::AreEqual(1u, tracker->m_acceptedCount);

                {
                    const auto lock = std::scoped_lock(tracker->m_lock);
                    if (tracker->m_acceptedSocket)
                    {
                        tracker->m_acceptedSocket->CompleteState(ERROR_CANCELLED);
                        tracker->m_acceptedSocket.reset();
                    }
                }
                Assert::IsTrue(tracker->m_allClosed.wait(5000), L"accepted socket state did not close cleanly");
                ctsTraffic::ShutdownAcceptEx();
                Assert::AreEqual(0, TryBindLoopbackPort(port),
                    L"ShutdownAcceptEx must release listening port after explicit re-initialization");
                states.clear();
            });
        }
    }

    TEST_METHOD(AcceptEx_ExplicitLifecycleShutdownPreventsResurrectionAndAllowsReinit)
    {
        ScopedSimpleAcceptEnv env;
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        // Phase 1: Explicit InitializeAcceptEx -> holds port -> ShutdownAcceptEx drains waiter and releases port.
        {
            const auto tracker = std::make_shared<SimpleAcceptTracker>();
            tracker->m_expectedSubmits = 1;
            tracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
                {
                    tracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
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
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            const auto output = CaptureStdout([&tracker, port]() {
                Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());
                Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port),
                    L"InitializeAcceptEx must bind and listen on the configured loopback port");

                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto teardown = wil::scope_exit([&states]() noexcept {
                    ctsTraffic::ShutdownAcceptEx();
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsAcceptEx waiter did not submit");
                Assert::AreEqual(0u, tracker->m_closedCount.load(std::memory_order_acquire));

                ctsTraffic::ShutdownAcceptEx();
                // Repeated ShutdownAcceptEx is an idempotent no-op.
                ctsTraffic::ShutdownAcceptEx();

                Assert::IsTrue(tracker->m_allClosed.wait(5000), L"ShutdownAcceptEx did not complete waiting socket");
                Assert::AreEqual(0, TryBindLoopbackPort(port),
                    L"ShutdownAcceptEx must drain AcceptEx IOCP and release listening port");
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 10053:"),
                L"waiting ctsAcceptEx socket must complete with WSAECONNABORTED (10053) on shutdown");
        }

        // Phase 2: Post-shutdown ctsAcceptEx must NOT resurrect (LifecycleState::Stopped -> WSAECONNABORTED, port stays free).
        {
            const auto postTracker = std::make_shared<SimpleAcceptTracker>();
            postTracker->m_expectedSubmits = 1;
            postTracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [postTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (postTracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == postTracker->m_expectedSubmits)
                {
                    postTracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ClosingFunction = [postTracker](std::weak_ptr<ctsSocket>) noexcept {
                if (postTracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == postTracker->m_expectedCloses)
                {
                    postTracker->m_allClosed.SetEvent();
                }
            };

            const auto stoppedOutput = CaptureStdout([&postTracker, port]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(postTracker->m_allClosed.wait(5000),
                    L"post-shutdown ctsAcceptEx call must fail immediately rather than hanging");
                Assert::AreEqual(0, TryBindLoopbackPort(port),
                    L"post-shutdown ctsAcceptEx must not resurrect or rebind the listening port");
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(stoppedOutput, "TCP connection failed with the error 10053:"),
                L"post-shutdown ctsAcceptEx call must fail with WSAECONNABORTED (10053)");
        }

        // Phase 3: Explicit re-InitializeAcceptEx recovers from Stopped and accepts a real loopback TCP connection.
        {
            const auto reinitTracker = std::make_shared<SimpleAcceptTracker>();
            reinitTracker->m_expectedSubmits = 1;
            reinitTracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [reinitTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (reinitTracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == reinitTracker->m_expectedSubmits)
                {
                    reinitTracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = [reinitTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (auto sock = weakSocket.lock())
                {
                    {
                        const auto lock = std::scoped_lock(reinitTracker->m_lock);
                        reinitTracker->m_acceptedSocket = std::move(sock);
                        ++reinitTracker->m_acceptedCount;
                    }
                    reinitTracker->m_accepted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ClosingFunction = [reinitTracker](std::weak_ptr<ctsSocket>) noexcept {
                if (reinitTracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == reinitTracker->m_expectedCloses)
                {
                    reinitTracker->m_allClosed.SetEvent();
                }
            };

            const auto reinitOutput = CaptureStdout([&reinitTracker, port]() {
                Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());
                Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port),
                    L"re-initialized ctsAcceptEx must rebind the configured loopback port");

                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto teardown = wil::scope_exit([&states, &reinitTracker]() noexcept {
                    ctsTraffic::ShutdownAcceptEx();
                    {
                        const auto lock = std::scoped_lock(reinitTracker->m_lock);
                        reinitTracker->m_acceptedSocket.reset();
                    }
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
                Assert::IsTrue(reinitTracker->m_allSubmitted.wait(5000), L"re-initialized ctsAcceptEx waiter did not submit");

                wil::unique_socket client(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
                Assert::IsTrue(!!client, L"fixture: client WSASocketW failed");
                const auto serverAddr = MakeLoopbackAddress(port);
                Assert::AreEqual(0, connect(client.get(), serverAddr.sockaddr(), serverAddr.size()),
                    wil::str_printf<std::wstring>(L"loopback connect to 127.0.0.1:%u failed (gle %d)",
                        port, WSAGetLastError()).c_str());

                Assert::IsTrue(reinitTracker->m_accepted.wait(5000),
                    L"re-initialized ctsAcceptEx did not accept loopback connection");

                std::shared_ptr<ctsSocket> acceptedSocket;
                {
                    const auto lock = std::scoped_lock(reinitTracker->m_lock);
                    Assert::AreEqual(1u, reinitTracker->m_acceptedCount);
                    acceptedSocket = reinitTracker->m_acceptedSocket;
                }
                Assert::IsNotNull(acceptedSocket.get());
                Assert::AreEqual(port, acceptedSocket->GetLocalSockaddr().port());

                client.reset();
                acceptedSocket->CompleteState(ERROR_CANCELLED);
                acceptedSocket.reset();
                {
                    const auto lock = std::scoped_lock(reinitTracker->m_lock);
                    reinitTracker->m_acceptedSocket.reset();
                }

                ctsTraffic::ShutdownAcceptEx();
                Assert::IsTrue(reinitTracker->m_allClosed.wait(5000), L"re-initialized accepted socket did not close");
                Assert::AreEqual(0, TryBindLoopbackPort(port),
                    L"final ShutdownAcceptEx must release listening port");
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(reinitOutput, "TCP connection failed with the error 1223:"),
                L"re-initialized accepted socket must close with test-driven ERROR_CANCELLED");
        }
    }

    TEST_METHOD(AcceptEx_InitBindFailureRollsBackStateAndAllowsCleanRetry)
    {
        ScopedSimpleAcceptEnv env;
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        auto probe1 = BindLoopbackPort();
        auto blocker2 = BindLoopbackPort();
        const uint16_t port1 = probe1.m_port;
        const uint16_t port2 = blocker2.m_port;
        Assert::AreNotEqual(port1, port2, L"fixture must allocate two distinct loopback ports");
        Assert::AreEqual(0, listen(blocker2.m_socket.get(), 1), L"fixture: blocker listen failed");
        probe1.m_socket.reset();

        // Subcase A: All endpoints blocked -> InitializeAcceptEx returns WSAEADDRINUSE and rolls back state
        // so ctsAcceptEx fails fast with WSAECONNABORTED and a subsequent retry succeeds cleanly once unblocked.
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port2), .RequireAck = true}};
        Assert::AreEqual(
            static_cast<DWORD>(WSAEADDRINUSE),
            ctsTraffic::InitializeAcceptEx(),
            L"InitializeAcceptEx must return WSAEADDRINUSE when all endpoints fail to bind");
        {
            const auto failTracker = std::make_shared<SimpleAcceptTracker>();
            failTracker->m_expectedSubmits = 1;
            failTracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [failTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (failTracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == failTracker->m_expectedSubmits)
                {
                    failTracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ClosingFunction = [failTracker](std::weak_ptr<ctsSocket>) noexcept {
                if (failTracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == failTracker->m_expectedCloses)
                {
                    failTracker->m_allClosed.SetEvent();
                }
            };

            const auto failOutput = CaptureStdout([&failTracker]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
                Assert::IsTrue(failTracker->m_allClosed.wait(5000),
                    L"ctsAcceptEx after failed InitializeAcceptEx must complete immediately");
                states.clear();
            });
            Assert::AreEqual(size_t{1}, CountOccurrences(failOutput, "TCP connection failed with the error 10053:"),
                L"ctsAcceptEx after failed InitializeAcceptEx must fail with WSAECONNABORTED (10053)");
        }

        // Subcase B: Mixed endpoints (port1 free, port2 blocked) -> InitializeAcceptEx unwinds failed port2,
        // keeps port1 bound, and ShutdownAcceptEx releases port1 cleanly.
        ctsConfig::g_configSettings->ListenAddresses = {
            {.Address = MakeLoopbackAddress(port1), .RequireAck = true},
            {.Address = MakeLoopbackAddress(port2), .RequireAck = true},
        };
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());
        Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port1),
            L"mixed-endpoint InitializeAcceptEx must keep valid port1 bound");
        ctsTraffic::ShutdownAcceptEx();
        Assert::AreEqual(0, TryBindLoopbackPort(port1),
            L"ShutdownAcceptEx must drain and release port1");

        // Subcase C: Release blocker and verify explicit re-InitializeAcceptEx binds both ports and shuts down cleanly.
        blocker2.m_socket.reset();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());
        Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port1), L"retry must bind port1");
        Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port2), L"retry must bind port2");

        ctsTraffic::ShutdownAcceptEx();
        Assert::AreEqual(0, TryBindLoopbackPort(port1), L"ShutdownAcceptEx must release port1");
        Assert::AreEqual(0, TryBindLoopbackPort(port2), L"ShutdownAcceptEx must release port2");
    }

    // Post failures after the listeners are bound (here: CreateSocket throwing for every accept socket) must
    // never fail InitializeAcceptEx or permanently lose accept capacity: each listener is blocked for an
    // exponential backoff and replenishes to c_pendedAcceptRequests once the failure clears.
    TEST_METHOD(AcceptEx_PostFailuresAfterBindNeverFailInitAndRecoverAfterBackoff)
    {
        ScopedSimpleAcceptEnv env;

        auto probe1 = BindLoopbackPort();
        auto probe2 = BindLoopbackPort();
        const uint16_t port1 = probe1.m_port;
        const uint16_t port2 = probe2.m_port;
        Assert::AreNotEqual(port1, port2, L"fixture must allocate two distinct loopback ports");
        probe1.m_socket.reset();
        probe2.m_socket.reset();

        ctsConfig::g_configSettings->ListenAddresses = {
            {.Address = MakeLoopbackAddress(port1), .RequireAck = true},
            {.Address = MakeLoopbackAddress(port2), .RequireAck = true},
        };

        auto* const winsockTable = const_cast<wil::network::WINSOCK_EXTENSION_FUNCTION_TABLE*>(
            ctsConfig::g_configSettings->winsockFunctions.operator->());
        Assert::IsNotNull(winsockTable, L"winsock extension function table must be available");
        Assert::IsNotNull(winsockTable->AcceptEx, L"AcceptEx extension pointer must be loaded");

        const uint32_t savedSocketFlags = ctsConfig::g_configSettings->SocketFlags;
        // Fail every CreateSocket after 105 posted AcceptEx calls, so both listeners have live AcceptEx
        // IRPs (the initial fill is round-robin) and both are below target when posting starts failing.
        constexpr uint32_t faultAfterCalls = 105;
        constexpr uint32_t c_pendedAcceptRequests = 100;
        g_realAcceptEx = winsockTable->AcceptEx;
        g_acceptExHookCalls.store(0, std::memory_order_release);
        g_acceptExFaultAfterCalls = faultAfterCalls;
        winsockTable->AcceptEx = InjectSocketFlagsFaultAfterNCallsAcceptEx;
        // Declare restoreHook BEFORE shutdownAcceptEx so unwinding drains AcceptEx before restoring the hook.
        const auto restoreHook = wil::scope_exit([winsockTable, savedSocketFlags]() noexcept {
            winsockTable->AcceptEx = g_realAcceptEx;
            g_realAcceptEx = nullptr;
            g_acceptExFaultAfterCalls = 0;
            if (ctsConfig::g_configSettings != nullptr)
            {
                ctsConfig::g_configSettings->SocketFlags = savedSocketFlags;
            }
        });
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        DWORD initError = ERROR_GEN_FAILURE;
        (void)CaptureStderr([&initError]() {
            (void)CaptureStdout([&initError]() {
                initError = ctsTraffic::InitializeAcceptEx();
            });
        });
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), initError,
            L"post failures after bind must not fail InitializeAcceptEx");
        Assert::AreEqual(faultAfterCalls, g_acceptExHookCalls.load(std::memory_order_acquire),
            L"both listeners must stop posting (blocked for backoff) once CreateSocket starts failing");
        Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port1), L"listener 1 must stay bound");
        Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port2), L"listener 2 must stay bound");

        // Let several backoff retries fail (CreateSocket still throws, so AcceptEx is never reached).
        (void)CaptureStderr([]() {
            (void)CaptureStdout([]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(400));
            });
        });
        Assert::AreEqual(faultAfterCalls, g_acceptExHookCalls.load(std::memory_order_acquire),
            L"failing retries must not reach AcceptEx");

        // Clear the failure: both listeners must replenish to the full target after their backoff expires.
        ctsConfig::g_configSettings->SocketFlags = savedSocketFlags;
        const uint32_t replenished = WaitForAtLeast(g_acceptExHookCalls, 2 * c_pendedAcceptRequests, 10000);
        Assert::IsTrue(replenished >= 2 * c_pendedAcceptRequests,
            wil::str_printf<std::wstring>(
                L"both listeners must replenish to %u outstanding AcceptEx calls after recovery (got %u total calls)",
                c_pendedAcceptRequests, replenished).c_str());

        Assert::AreEqual(2u, AcceptOneConnectionPerPortViaAcceptEx({port1, port2}, 0, 5000),
            L"both recovered listeners must accept a real connection");
        Assert::AreEqual(0, TryBindLoopbackPort(port1), L"ShutdownAcceptEx must release port1");
        Assert::AreEqual(0, TryBindLoopbackPort(port2), L"ShutdownAcceptEx must release port2");
    }

    TEST_METHOD(MediaStreamServer_ExplicitLifecycleShutdownPreventsResurrectionAndAllowsReinit)
    {
        ScopedSimpleAcceptEnv env;
        const bool savedEnableRecvSharding = ctsConfig::g_configSettings->EnableRecvSharding;
        const auto savedIoPattern = ctsConfig::g_configSettings->IoPattern;
        const auto savedShouldVerify = ctsConfig::g_configSettings->ShouldVerifyBuffers;
        const auto savedPrePostSends = ctsConfig::g_configSettings->PrePostSends;
        const auto restoreMediaStream = wil::scope_exit([savedEnableRecvSharding, savedIoPattern, savedShouldVerify, savedPrePostSends]() noexcept {
            ctsMediaStreamServerImpl::Shutdown();
            if (ctsConfig::g_configSettings != nullptr)
            {
                ctsConfig::g_configSettings->EnableRecvSharding = savedEnableRecvSharding;
                ctsConfig::g_configSettings->IoPattern = savedIoPattern;
                ctsConfig::g_configSettings->ShouldVerifyBuffers = savedShouldVerify;
                ctsConfig::g_configSettings->PrePostSends = savedPrePostSends;
            }
        });

        Assert::IsTrue(
            StartupWith({L"-Listen:127.0.0.1", L"-Protocol:udp", L"-BitsPerSecond:80000", L"-FrameRate:10", L"-StreamLength:1"}),
            L"fixture: StartupWith UDP MediaStream server config must succeed");
        const auto sharedBuffersGuard = ctsIoPatternSharedBuffersGuard::Initialize();

        uint16_t port = 0;
        {
            const auto probe = BindUdpLoopbackPort();
            port = probe.m_port;
        }

        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::UDP;
        ctsConfig::g_configSettings->EnableRecvSharding = false;
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        const auto assertListenerAndIoFailFast = [port](const wchar_t* phaseDescription) {
            // 1. ctsMediaStreamServerListener() must fail fast with WSAECONNABORTED without binding the UDP port.
            {
                const auto listenerTracker = std::make_shared<SimpleAcceptTracker>();
                listenerTracker->m_expectedSubmits = 1;
                listenerTracker->m_expectedCloses = 1;
                ctsConfig::g_configSettings->CreateFunction = [listenerTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                    ctsTraffic::ctsMediaStreamServerListener(weakSocket);
                    if (listenerTracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 ==
                        listenerTracker->m_expectedSubmits)
                    {
                        listenerTracker->m_allSubmitted.SetEvent();
                    }
                };
                ctsConfig::g_configSettings->ConnectFunction = nullptr;
                ctsConfig::g_configSettings->IoFunction = nullptr;
                ctsConfig::g_configSettings->ClosingFunction = [listenerTracker](std::weak_ptr<ctsSocket>) noexcept {
                    if (listenerTracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 ==
                        listenerTracker->m_expectedCloses)
                    {
                        listenerTracker->m_allClosed.SetEvent();
                    }
                };

                const auto listenerOutput = CaptureStdout([&listenerTracker, port, phaseDescription]() {
                    std::vector<std::shared_ptr<ctsSocketState>> states;
                    states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                    states.back()->Start();

                    Assert::IsTrue(listenerTracker->m_allClosed.wait(5000), phaseDescription);
                    Assert::AreEqual(0, TryBindUdpLoopbackPort(port), phaseDescription);
                    states.clear();
                });

                Assert::AreEqual(size_t{1}, CountOccurrences(listenerOutput, "connection failed with the error 10053:"),
                    phaseDescription);
            }

            // 2. ctsMediaStreamServerIo() must fail fast with WSAECONNABORTED even when InitiateIo() returns None,
            //    without binding or resurrecting the UDP listener port.
            {
                struct IoFailTracker
                {
                    std::atomic<bool> m_hasPattern{false};
                    std::atomic<bool> m_patternReturnedNone{false};
                    std::atomic<bool> m_pendedIoWasZero{false};
                    wil::unique_event m_closed{wil::EventOptions::ManualReset};
                };

                const auto ioTracker = std::make_shared<IoFailTracker>();
                ctsConfig::g_configSettings->CreateFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                    if (const auto sock = weakSocket.lock())
                    {
                        wil::unique_socket udpSock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
                        if (udpSock)
                        {
                            sock->SetSocket(udpSock.release());
                            sock->CompleteState(NO_ERROR);
                        }
                        else
                        {
                            sock->CompleteState(WSAGetLastError());
                        }
                    }
                };
                ctsConfig::g_configSettings->ConnectFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                    if (const auto sock = weakSocket.lock())
                    {
                        sock->CompleteState(NO_ERROR);
                    }
                };
                ctsConfig::g_configSettings->IoFunction = [ioTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                    if (const auto sock = weakSocket.lock())
                    {
                        {
                            const auto lockedSocket = sock->AcquireSocketLock();
                            const auto lockedPattern = lockedSocket.GetPattern();
                            if (lockedPattern)
                            {
                                ioTracker->m_hasPattern.store(true, std::memory_order_release);
                                // Advance ctsIoPatternMediaStreamServer past UdpConnectionId + first frame Send
                                // so subsequent InitiateIo() calls return ctsTaskAction::None.
                                (void)lockedPattern->InitiateIo();
                                (void)lockedPattern->InitiateIo();
                                const auto nextTask = lockedPattern->InitiateIo();
                                ioTracker->m_patternReturnedNone.store(
                                    nextTask.m_ioAction == ctsTaskAction::None,
                                    std::memory_order_release);
                            }
                        }
                        ioTracker->m_pendedIoWasZero.store(
                            0 == sock->GetPendedIoCount(),
                            std::memory_order_release);
                        ctsTraffic::ctsMediaStreamServerIo(weakSocket);
                    }
                };
                ctsConfig::g_configSettings->ClosingFunction = [ioTracker](std::weak_ptr<ctsSocket>) noexcept {
                    ioTracker->m_closed.SetEvent();
                };

                const auto ioOutput = CaptureStdout([&ioTracker, port, phaseDescription]() {
                    std::vector<std::shared_ptr<ctsSocketState>> states;
                    states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                    states.back()->Start();

                    Assert::IsTrue(ioTracker->m_closed.wait(5000), phaseDescription);
                    Assert::AreEqual(0, TryBindUdpLoopbackPort(port), phaseDescription);
                    states.clear();
                });

                Assert::IsTrue(ioTracker->m_hasPattern.load(std::memory_order_acquire), phaseDescription);
                Assert::IsTrue(ioTracker->m_patternReturnedNone.load(std::memory_order_acquire), phaseDescription);
                Assert::IsTrue(ioTracker->m_pendedIoWasZero.load(std::memory_order_acquire), phaseDescription);
                Assert::AreEqual(size_t{1}, CountOccurrences(ioOutput, "connection failed with the error 10053:"),
                    phaseDescription);
            }
        };

        // Phase 0: Before Initialize() (Uninitialized), both ctsMediaStreamServerListener() and ctsMediaStreamServerIo()
        // must fail fast with WSAECONNABORTED without binding the UDP port.
        assertListenerAndIoFailFast(L"MediaStreamServer calls before Initialize must fail fast with WSAECONNABORTED");

        // Phase 1: Explicit Initialize() binds UDP port -> waiting listener socket drained on Shutdown() with WSAECONNABORTED.
        {
            const auto tracker = std::make_shared<SimpleAcceptTracker>();
            tracker->m_expectedSubmits = 1;
            tracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsMediaStreamServerListener(weakSocket);
                if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
                {
                    tracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = nullptr;
            ctsConfig::g_configSettings->IoFunction = nullptr;
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            const auto output = CaptureStdout([&tracker, port]() {
                Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsMediaStreamServerImpl::Initialize());
                Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindUdpLoopbackPort(port),
                    L"ctsMediaStreamServerImpl::Initialize must bind the configured UDP loopback port");

                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto teardown = wil::scope_exit([&states]() noexcept {
                    ctsMediaStreamServerImpl::Shutdown();
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"MediaStreamServer listener waiter did not submit");
                Assert::AreEqual(0u, tracker->m_closedCount.load(std::memory_order_acquire));

                ctsMediaStreamServerImpl::Shutdown();
                ctsMediaStreamServerImpl::Shutdown(); // idempotent

                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"ctsMediaStreamServerImpl::Shutdown did not complete waiting socket");
                Assert::AreEqual(0, TryBindUdpLoopbackPort(port),
                    L"ctsMediaStreamServerImpl::Shutdown must drain listener IOCP and release UDP port");
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(output, "connection failed with the error 10053:"),
                L"waiting MediaStreamServer socket must complete with WSAECONNABORTED (10053) on shutdown");
        }

        // Phase 2: Post-shutdown (Stopped), both ctsMediaStreamServerListener() and ctsMediaStreamServerIo()
        // must fail fast with WSAECONNABORTED and must NOT resurrect or rebind the UDP port.
        assertListenerAndIoFailFast(L"MediaStreamServer calls after Shutdown must fail fast with WSAECONNABORTED");

        // Phase 3: Explicit re-Initialize() recovers cleanly from Stopped and rebinds the UDP port.
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsMediaStreamServerImpl::Initialize());
        Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindUdpLoopbackPort(port),
            L"re-initialized ctsMediaStreamServerImpl must rebind the UDP loopback port");
        ctsMediaStreamServerImpl::Shutdown();
        Assert::AreEqual(0, TryBindUdpLoopbackPort(port),
            L"final ctsMediaStreamServerImpl::Shutdown must release the UDP loopback port");
    }

    TEST_METHOD(MediaStreamServer_GetListenerInfosReturnsLiveStatsAndPreservesSnapshotAfterShutdown)
    {
        ScopedSimpleAcceptEnv env;
        const bool savedEnableRecvSharding = ctsConfig::g_configSettings->EnableRecvSharding;
        const auto restoreMediaStream = wil::scope_exit([savedEnableRecvSharding]() noexcept {
            ctsMediaStreamServerImpl::Shutdown();
            if (ctsConfig::g_configSettings != nullptr)
            {
                ctsConfig::g_configSettings->EnableRecvSharding = savedEnableRecvSharding;
            }
        });

        auto probe1 = BindUdpLoopbackPort();
        auto probe2 = BindUdpLoopbackPort();
        const uint16_t port1 = probe1.m_port;
        const uint16_t port2 = probe2.m_port;
        Assert::AreNotEqual(port1, port2, L"fixture must allocate two distinct UDP loopback ports");
        probe1.m_socket.reset();
        probe2.m_socket.reset();

        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::UDP;
        ctsConfig::g_configSettings->EnableRecvSharding = false;
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port1), .RequireAck = true}};

        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = 1;
        tracker->m_expectedCloses = 1;
        ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            ctsTraffic::ctsMediaStreamServerListener(weakSocket);
            if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
            {
                tracker->m_allSubmitted.SetEvent();
            }
        };
        ctsConfig::g_configSettings->ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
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
        ctsConfig::g_configSettings->IoFunction = nullptr;
        ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            ctsTraffic::ctsMediaStreamServerClose(weakSocket);
            if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
            {
                tracker->m_allClosed.SetEvent();
            }
        };

        (void)CaptureStdout([&tracker, port1]() {
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsMediaStreamServerImpl::Initialize());

            std::vector<std::shared_ptr<ctsSocketState>> states;
            const auto teardown = wil::scope_exit([&states, &tracker]() noexcept {
                ctsMediaStreamServerImpl::Shutdown();
                {
                    const auto lock = std::scoped_lock(tracker->m_lock);
                    tracker->m_acceptedSocket.reset();
                }
                states.clear();
            });

            // While Running before any client START: live stats report port1 with 0 connections.
            const auto initialInfos = ctsMediaStreamServerImpl::GetListenerInfos();
            Assert::AreEqual(size_t{1}, initialInfos.size(), L"expected 1 live listener info entry");
            Assert::AreEqual(port1, initialInfos[0].ListeningAddress.port());
            Assert::AreEqual(0u, initialInfos[0].ConnectionCount);
            Assert::AreEqual(size_t{0}, initialInfos[0].ShardIndex);

            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();
            Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"MediaStreamServer listener did not submit");

            // Send a real UDP START datagram so the listening socket increments ConnectionCount and accepts.
            wil::unique_socket udpClient(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!udpClient, L"fixture: UDP client WSASocketW failed");
            const auto serverAddr = MakeLoopbackAddress(port1);
            const int sent = sendto(
                udpClient.get(),
                g_udpDatagramStartString,
                static_cast<int>(c_udpDatagramStartStringLength),
                0,
                serverAddr.sockaddr(),
                serverAddr.size());
            Assert::AreEqual(static_cast<int>(c_udpDatagramStartStringLength), sent,
                wil::str_printf<std::wstring>(L"fixture: UDP START sendto failed (gle %d)", WSAGetLastError()).c_str());

            Assert::IsTrue(tracker->m_accepted.wait(5000), L"MediaStreamServer did not accept UDP START");

            // While Running after START: live stats reflect ConnectionCount == 1.
            const auto liveInfos = ctsMediaStreamServerImpl::GetListenerInfos();
            Assert::AreEqual(size_t{1}, liveInfos.size(), L"expected 1 live listener info entry after START");
            Assert::AreEqual(port1, liveInfos[0].ListeningAddress.port());
            Assert::AreEqual(1u, liveInfos[0].ConnectionCount,
                L"live GetListenerInfos must reflect the accepted UDP START connection");
            Assert::AreEqual(size_t{0}, liveInfos[0].ShardIndex);

            {
                const auto lock = std::scoped_lock(tracker->m_lock);
                Assert::IsNotNull(tracker->m_acceptedSocket.get());
                tracker->m_acceptedSocket->CompleteState(ERROR_CANCELLED);
                tracker->m_acceptedSocket.reset();
            }
            Assert::IsTrue(tracker->m_allClosed.wait(5000), L"accepted MediaStream socket did not close");

            ctsMediaStreamServerImpl::Shutdown();
            states.clear();

            // After Shutdown() (Stopped): GetListenerInfos() must return the preserved final snapshot.
            const auto postShutdownInfos = ctsMediaStreamServerImpl::GetListenerInfos();
            Assert::AreEqual(size_t{1}, postShutdownInfos.size(),
                L"GetListenerInfos must preserve final snapshot after Shutdown");
            Assert::AreEqual(port1, postShutdownInfos[0].ListeningAddress.port());
            Assert::AreEqual(1u, postShutdownInfos[0].ConnectionCount,
                L"preserved final snapshot must retain ConnectionCount == 1 after Shutdown");
            Assert::AreEqual(size_t{0}, postShutdownInfos[0].ShardIndex);
        });

        // Re-Initialize() on a new port must clear the previous final snapshot and report fresh live stats.
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port2), .RequireAck = true}};
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsMediaStreamServerImpl::Initialize());
        const auto reinitInfos = ctsMediaStreamServerImpl::GetListenerInfos();
        Assert::AreEqual(size_t{1}, reinitInfos.size());
        Assert::AreEqual(port2, reinitInfos[0].ListeningAddress.port(),
            L"re-initialized GetListenerInfos must report the new listener port");
        Assert::AreEqual(0u, reinitInfos[0].ConnectionCount,
            L"re-initialized GetListenerInfos must start with fresh ConnectionCount == 0");
        Assert::AreEqual(size_t{0}, reinitInfos[0].ShardIndex);

        ctsMediaStreamServerImpl::Shutdown();
        const auto finalInfos = ctsMediaStreamServerImpl::GetListenerInfos();
        Assert::AreEqual(size_t{1}, finalInfos.size());
        Assert::AreEqual(port2, finalInfos[0].ListeningAddress.port());
        Assert::AreEqual(0u, finalInfos[0].ConnectionCount);
        Assert::AreEqual(size_t{0}, finalInfos[0].ShardIndex);
    }

    TEST_METHOD(MediaStreamServerIo_NotRunningReturnsConnAbortedEvenWhenPatternReturnsNone)
    {
        ScopedSimpleAcceptEnv env;
        const bool savedEnableRecvSharding = ctsConfig::g_configSettings->EnableRecvSharding;
        const auto savedIoPattern = ctsConfig::g_configSettings->IoPattern;
        const auto savedShouldVerify = ctsConfig::g_configSettings->ShouldVerifyBuffers;
        const auto savedPrePostSends = ctsConfig::g_configSettings->PrePostSends;
        const auto restoreMediaStream = wil::scope_exit([savedEnableRecvSharding, savedIoPattern, savedShouldVerify, savedPrePostSends]() noexcept {
            ctsMediaStreamServerImpl::Shutdown();
            if (ctsConfig::g_configSettings != nullptr)
            {
                ctsConfig::g_configSettings->EnableRecvSharding = savedEnableRecvSharding;
                ctsConfig::g_configSettings->IoPattern = savedIoPattern;
                ctsConfig::g_configSettings->ShouldVerifyBuffers = savedShouldVerify;
                ctsConfig::g_configSettings->PrePostSends = savedPrePostSends;
            }
        });

        Assert::IsTrue(
            StartupWith({L"-Listen:127.0.0.1", L"-Protocol:udp", L"-BitsPerSecond:80000", L"-FrameRate:10", L"-StreamLength:1"}),
            L"fixture: StartupWith UDP MediaStream server config must succeed");
        const auto sharedBuffersGuard = ctsIoPatternSharedBuffersGuard::Initialize();

        uint16_t port = 0;
        {
            const auto probe = BindUdpLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::UDP;
        ctsConfig::g_configSettings->EnableRecvSharding = false;
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        // Ensure server is explicitly Stopped (not running).
        ctsMediaStreamServerImpl::Shutdown();

        struct NoneIoTracker
        {
            std::atomic<bool> m_hasPattern{false};
            std::atomic<bool> m_firstTaskWasConnId{false};
            std::atomic<bool> m_secondTaskWasSend{false};
            std::atomic<bool> m_thirdTaskWasNone{false};
            std::atomic<bool> m_pendedIoWasZero{false};
            wil::unique_event m_closed{wil::EventOptions::ManualReset};
        };

        const auto tracker = std::make_shared<NoneIoTracker>();
        ctsConfig::g_configSettings->CreateFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            if (const auto sock = weakSocket.lock())
            {
                wil::unique_socket udpSock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
                if (udpSock)
                {
                    sock->SetSocket(udpSock.release());
                    sock->CompleteState(NO_ERROR);
                }
                else
                {
                    sock->CompleteState(WSAGetLastError());
                }
            }
        };
        ctsConfig::g_configSettings->ConnectFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            if (const auto sock = weakSocket.lock())
            {
                sock->CompleteState(NO_ERROR);
            }
        };
        ctsConfig::g_configSettings->IoFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            if (const auto sock = weakSocket.lock())
            {
                {
                    const auto lockedSocket = sock->AcquireSocketLock();
                    const auto lockedPattern = lockedSocket.GetPattern();
                    if (lockedPattern)
                    {
                        tracker->m_hasPattern.store(true, std::memory_order_release);
                        const auto t1 = lockedPattern->InitiateIo();
                        const auto t2 = lockedPattern->InitiateIo();
                        const auto t3 = lockedPattern->InitiateIo();
                        tracker->m_firstTaskWasConnId.store(
                            t1.m_bufferType == ctsTask::BufferType::UdpConnectionId,
                            std::memory_order_release);
                        tracker->m_secondTaskWasSend.store(
                            t2.m_ioAction == ctsTaskAction::Send,
                            std::memory_order_release);
                        tracker->m_thirdTaskWasNone.store(
                            t3.m_ioAction == ctsTaskAction::None,
                            std::memory_order_release);
                    }
                }
                tracker->m_pendedIoWasZero.store(0 == sock->GetPendedIoCount(), std::memory_order_release);
                ctsTraffic::ctsMediaStreamServerIo(weakSocket);
            }
        };
        ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
            tracker->m_closed.SetEvent();
        };

        const auto output = CaptureStdout([&tracker, port]() {
            std::vector<std::shared_ptr<ctsSocketState>> states;
            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();

            Assert::IsTrue(tracker->m_closed.wait(5000),
                L"ctsMediaStreamServerIo when not running must complete immediately even if InitiateIo returns None");
            Assert::AreEqual(0, TryBindUdpLoopbackPort(port),
                L"ctsMediaStreamServerIo when not running must not bind the UDP port");
            states.clear();
        });

        Assert::IsTrue(tracker->m_hasPattern.load(std::memory_order_acquire));
        Assert::IsTrue(tracker->m_firstTaskWasConnId.load(std::memory_order_acquire));
        Assert::IsTrue(tracker->m_secondTaskWasSend.load(std::memory_order_acquire));
        Assert::IsTrue(tracker->m_thirdTaskWasNone.load(std::memory_order_acquire),
            L"pattern must be in the state where InitiateIo() returns ctsTaskAction::None");
        Assert::IsTrue(tracker->m_pendedIoWasZero.load(std::memory_order_acquire));
        Assert::AreEqual(size_t{1}, CountOccurrences(output, "connection failed with the error 10053:"),
            L"ctsMediaStreamServerIo when not running must complete with WSAECONNABORTED (10053)");
    }

    TEST_METHOD(RioIocp_ExplicitLifecycleShutdownPreventsResurrectionAndAllowsReinit)
    {
        ScopedSimpleAcceptEnv env;
        const auto savedIoPattern = ctsConfig::g_configSettings->IoPattern;
        const auto savedShouldVerify = ctsConfig::g_configSettings->ShouldVerifyBuffers;
        const auto savedPrePostSends = ctsConfig::g_configSettings->PrePostSends;
        const auto restoreRio = wil::scope_exit([savedIoPattern, savedShouldVerify, savedPrePostSends]() noexcept {
            ctsTraffic::ShutdownRioIocp();
            if (ctsConfig::g_configSettings != nullptr)
            {
                ctsConfig::g_configSettings->IoPattern = savedIoPattern;
                ctsConfig::g_configSettings->ShouldVerifyBuffers = savedShouldVerify;
                ctsConfig::g_configSettings->PrePostSends = savedPrePostSends;
            }
        });

        // Use explicit [v,v] ranges so any stale *High static left by earlier tests in the same DLL
        // (such as RateStateRestorer leaving g_rateLimitLow=0, g_rateLimitHigh=-1) cannot invert [low, high].
        Assert::IsTrue(
            StartupWith({L"-Target:127.0.0.1", L"-Port:4444", L"-Io:rioiocp", L"-Pattern:push",
                L"-Transfer:[1024,1024]", L"-Buffer:[1024,1024]", L"-RateLimit:[-1,-1]",
                L"-PrePostSends:1", L"-Verify:connection", L"-Connections:1", L"-Iterations:1"}),
            L"fixture: StartupWith RIO Push config must succeed");

        const auto sharedBuffersGuard = ctsIoPatternSharedBuffersGuard::Initialize();

        Assert::IsTrue(static_cast<bool>(ctsConfig::g_configSettings->rioFunctions),
            L"RIO extension function table must be available");

        auto makeConnectedRioPair = []() {
            auto listener = BindLoopbackPort();
            Assert::AreEqual(0, listen(listener.m_socket.get(), 1), L"fixture: RIO listener listen failed");

            wil::unique_socket client(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO));
            Assert::IsTrue(!!client, L"fixture: RIO client WSASocketW failed");

            const auto serverAddr = MakeLoopbackAddress(listener.m_port);
            Assert::AreEqual(0, connect(client.get(), serverAddr.sockaddr(), serverAddr.size()),
                L"fixture: RIO client connect failed");

            wil::unique_socket peer(accept(listener.m_socket.get(), nullptr, nullptr));
            Assert::IsTrue(!!peer, L"fixture: RIO peer accept failed");
            return std::pair{std::move(client), std::move(peer)};
        };

        // Phase 1: Explicit InitializeRioIocp() -> ShutdownRioIocp() transitions to LifecycleState::Stopped.
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp());
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp()); // idempotent while Running
        ctsTraffic::ShutdownRioIocp();
        ctsTraffic::ShutdownRioIocp(); // idempotent while Stopped

        // Phase 2: Post-shutdown ctsRioIocp must NOT resurrect: fails immediately with WSAECONNABORTED (10053)
        // without transferring any bytes to the connected loopback peer.
        {
            auto [rioClient, peer] = makeConnectedRioPair();
            const auto tracker = std::make_shared<SimpleAcceptTracker>();
            tracker->m_expectedCloses = 1;
            const auto clientSocket = std::make_shared<wil::unique_socket>(std::move(rioClient));

            ctsConfig::g_configSettings->CreateFunction = [clientSocket](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (const auto sock = weakSocket.lock())
                {
                    sock->SetSocket(clientSocket->release());
                    sock->CompleteState(NO_ERROR);
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (const auto sock = weakSocket.lock())
                {
                    sock->CompleteState(NO_ERROR);
                }
            };
            ctsConfig::g_configSettings->IoFunction = ctsTraffic::ctsRioIocp;
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            const auto stoppedOutput = CaptureStdout([&tracker]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"post-shutdown ctsRioIocp must fail immediately rather than hanging");
                states.clear();
            });

            Assert::AreEqual(size_t{1}, CountOccurrences(stoppedOutput, "TCP connection failed with the error 10053:"),
                L"post-shutdown ctsRioIocp must fail with WSAECONNABORTED (10053) instead of resurrecting");
            peer.reset();
        }

        // Phase 3: Explicit re-InitializeRioIocp() recovers from Stopped and completes a real RIO loopback transfer.
        {
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeRioIocp());
            auto [rioClient, peer] = makeConnectedRioPair();
            const auto tracker = std::make_shared<SimpleAcceptTracker>();
            tracker->m_expectedCloses = 1;
            const auto clientSocket = std::make_shared<wil::unique_socket>(std::move(rioClient));
            const auto peerBytes = std::make_shared<std::atomic<int>>(0);

            constexpr DWORD c_peerTimeoutMs = 5000;
            (void)setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO,
                reinterpret_cast<const char*>(&c_peerTimeoutMs), sizeof c_peerTimeoutMs);

            std::thread peerReader([peerSock = std::move(peer), peerBytes]() mutable noexcept {
                // Server wire protocol for Push client:
                // 1) send 36-byte ConnectionId; 2) recv 1024 payload bytes; 3) send "DONE" + FIN.
                constexpr char c_connId[ctsStatistics::ConnectionIdLength] = {
                    '0','0','0','0','0','0','0','0','-','0','0','0','0','-','0','0','0','0',
                    '-','0','0','0','0','-','0','0','0','0','0','0','0','0','0','0','0','1'
                };
                if (send(peerSock.get(), c_connId, static_cast<int>(sizeof c_connId), 0) != static_cast<int>(sizeof c_connId))
                {
                    return;
                }

                constexpr int c_expectedPayload = 1024;
                char buf[256]{};
                int total = 0;
                while (total < c_expectedPayload)
                {
                    const int n = recv(peerSock.get(), buf, sizeof buf, 0);
                    if (n <= 0)
                    {
                        break;
                    }
                    total += n;
                }
                peerBytes->store(total, std::memory_order_release);
                if (total >= c_expectedPayload)
                {
                    (void)send(peerSock.get(), "DONE", 4, 0);
                    (void)shutdown(peerSock.get(), SD_SEND);
                    // Wait for client FIN so close does not race with RIO completion.
                    while (recv(peerSock.get(), buf, sizeof buf, 0) > 0)
                    {
                    }
                }
            });
            const auto joinPeer = wil::scope_exit([&peerReader]() noexcept {
                if (peerReader.joinable())
                {
                    peerReader.join();
                }
            });

            ctsConfig::g_configSettings->CreateFunction = [clientSocket](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (const auto sock = weakSocket.lock())
                {
                    sock->SetSocket(clientSocket->release());
                    sock->CompleteState(NO_ERROR);
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (const auto sock = weakSocket.lock())
                {
                    sock->CompleteState(NO_ERROR);
                }
            };
            ctsConfig::g_configSettings->IoFunction = ctsTraffic::ctsRioIocp;
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            const auto reinitOutput = CaptureStdout([&tracker]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto teardown = wil::scope_exit([&states]() noexcept {
                    states.clear();
                    ctsTraffic::ShutdownRioIocp();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"re-initialized ctsRioIocp did not complete loopback transfer");
                states.clear();
                ctsTraffic::ShutdownRioIocp();
            });

            peerReader.join();
            Assert::AreEqual(1024, peerBytes->load(std::memory_order_acquire),
                L"re-initialized ctsRioIocp must transfer exact 1024 payload bytes to loopback peer");
            Assert::AreEqual(size_t{1}, CountOccurrences(reinitOutput, "TCP connection succeeded :"),
                L"re-initialized ctsRioIocp must complete loopback transfer with success");
        }
    }

    // ---- -TimeLimit, -RudeExit, -Workaround, and ReadRangeValues regression tests ----

    struct ScopedConfigCleanup
    {
        bool m_usedUdp = false;
        ScopedConfigCleanup() = default;
        ~ScopedConfigCleanup() noexcept
        {
            try
            {
                if (m_usedUdp)
                {
                    const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
                }
                (void)StartupWith({L"-Target:127.0.0.1"});
            }
            catch (...)
            {
            }
            ctsConfig::CleanupTimerResolution();
        }
        ScopedConfigCleanup(const ScopedConfigCleanup&) = delete;
        ScopedConfigCleanup& operator=(const ScopedConfigCleanup&) = delete;
    };

    static void ResetMediaStreamFrameSize() noexcept
    {
        const_cast<ctsConfig::MediaStreamSettings&>(ctsConfig::GetMediaStream()).FrameSizeBytes = 0;
    }

    static std::vector<std::wstring> RoleProtocolArgs(bool isServer, bool isUdp)
    {
        if (isUdp)
        {
            return {
                isServer ? L"-Listen:127.0.0.1" : L"-Target:127.0.0.1",
                L"-Protocol:udp",
                L"-BitsPerSecond:1000000",
                L"-FrameRate:10",
                L"-StreamLength:5"
            };
        }
        return {isServer ? L"-Listen:127.0.0.1" : L"-Target:127.0.0.1"};
    }

    static void AssertInvalidArgument(
        const std::vector<std::wstring>& arguments,
        const wchar_t* caseLabel,
        const char* expectedSubstring = nullptr)
    {
        try
        {
            (void)StartupWith(arguments);
        }
        catch (const std::invalid_argument& ex)
        {
            if (expectedSubstring != nullptr)
            {
                const std::string what = ex.what();
                Assert::IsTrue(
                    what.find(expectedSubstring) != std::string::npos,
                    wil::str_printf<std::wstring>(
                        L"%ws: expected invalid_argument containing '%hs', got '%hs'",
                        caseLabel, expectedSubstring, what.c_str()).c_str());
            }
            return;
        }
        Assert::Fail(wil::str_printf<std::wstring>(L"%ws: expected std::invalid_argument", caseLabel).c_str());
    }

    TEST_METHOD(TimeLimit_ValidSingleValuesRangesBoundariesAndRoles)
    {
        RateStateRestorer cleanRates;
        ScopedConfigCleanup cleanup;

        // Default: omitted leaves TimeLimit, TimeLimitLow, TimeLimitHigh all zero
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1"}));
        Assert::AreEqual(0u, ctsConfig::g_configSettings->TimeLimit);
        Assert::AreEqual(0u, ctsConfig::g_configSettings->TimeLimitLow);
        Assert::AreEqual(0u, ctsConfig::g_configSettings->TimeLimitHigh);
        const auto defaultBanner = CaptureBanner();
        Assert::IsTrue(defaultBanner.find("Time limit:") == std::string::npos,
            L"omitted -TimeLimit must not print a Time limit banner line");

        // Single values: min boundary (1), typical (5000), max boundary (INFINITE - 1 == 4294967294), case-insensitive
        const struct
        {
            const wchar_t* arg;
            uint32_t expected;
        } singleCases[] = {
            {.arg = L"-TimeLimit:1", .expected = 1u},
            {.arg = L"-TimeLimit:5000", .expected = 5000u},
            {.arg = L"-TimeLimit:4294967294", .expected = 4294967294u},
            {.arg = L"-timelimit:250", .expected = 250u},
        };
        for (const auto& testCase : singleCases)
        {
            Assert::IsTrue(MustStart({L"-Target:127.0.0.1", testCase.arg}));
            Assert::AreEqual(testCase.expected, ctsConfig::g_configSettings->TimeLimit);
            Assert::AreEqual(testCase.expected, ctsConfig::g_configSettings->TimeLimitLow);
            Assert::AreEqual(0u, ctsConfig::g_configSettings->TimeLimitHigh);
        }

        // Single-value banner formatting
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-TimeLimit:5000"}));
        const auto singleBanner = CaptureBanner();
        Assert::IsTrue(singleBanner.find("Time limit: 5000 ms\n") != std::string::npos,
            L"single -TimeLimit must print 'Time limit: 5000 ms' without a range suffix");

        // Equal-bound ranges and full domain boundary range
        const struct
        {
            const wchar_t* arg;
            uint32_t low;
            uint32_t high;
        } rangeCases[] = {
            {.arg = L"-TimeLimit:[1,1]", .low = 1u, .high = 1u},
            {.arg = L"-TimeLimit:[100,100]", .low = 100u, .high = 100u},
            {.arg = L"-TimeLimit:[4294967294,4294967294]", .low = 4294967294u, .high = 4294967294u},
            {.arg = L"-TimeLimit:[1,4294967294]", .low = 1u, .high = 4294967294u},
        };
        for (const auto& testCase : rangeCases)
        {
            Assert::IsTrue(MustStart({L"-Target:127.0.0.1", testCase.arg}));
            Assert::AreEqual(testCase.low, ctsConfig::g_configSettings->TimeLimitLow);
            Assert::AreEqual(testCase.high, ctsConfig::g_configSettings->TimeLimitHigh);
            Assert::IsTrue(
                ctsConfig::g_configSettings->TimeLimit >= testCase.low &&
                ctsConfig::g_configSettings->TimeLimit <= testCase.high,
                L"sampled TimeLimit must lie within [low, high]");
        }

        // Repeated range sampling stays inside [300, 500] and banner includes sampled value + range
        for (int i = 0; i < 5; ++i)
        {
            Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-TimeLimit:[300,500]"}));
            const auto sampled = ctsConfig::g_configSettings->TimeLimit;
            Assert::IsTrue(sampled >= 300u && sampled <= 500u, L"TimeLimit sample must stay within [300, 500]");
            Assert::AreEqual(300u, ctsConfig::g_configSettings->TimeLimitLow);
            Assert::AreEqual(500u, ctsConfig::g_configSettings->TimeLimitHigh);
        }
        const auto rangeBanner = CaptureBanner();
        const auto expectedRangeLine =
            "Time limit: " + std::to_string(ctsConfig::g_configSettings->TimeLimit) + " ms (range [300, 500] ms)\n";
        Assert::IsTrue(rangeBanner.find(expectedRangeLine) != std::string::npos,
            L"range -TimeLimit banner must include sampled value and [300, 500] range");

        // Omitting -TimeLimit after setting it resets all three fields to 0
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1"}));
        Assert::AreEqual(0u, ctsConfig::g_configSettings->TimeLimit);
        Assert::AreEqual(0u, ctsConfig::g_configSettings->TimeLimitLow);
        Assert::AreEqual(0u, ctsConfig::g_configSettings->TimeLimitHigh);

        // Client & server, TCP & UDP matrix
        for (const bool isServer : {false, true})
        {
            for (const bool isUdp : {false, true})
            {
                auto args = RoleProtocolArgs(isServer, isUdp);
                args.push_back(L"-TimeLimit:[300,500]");
                Assert::IsTrue(MustStart(args));
                if (isUdp)
                {
                    cleanup.m_usedUdp = true;
                    ResetMediaStreamFrameSize();
                }
                Assert::IsTrue(
                    ctsConfig::g_configSettings->TimeLimit >= 300u &&
                    ctsConfig::g_configSettings->TimeLimit <= 500u,
                    L"TimeLimit range must work for all role/protocol combinations");
                Assert::AreEqual(300u, ctsConfig::g_configSettings->TimeLimitLow);
                Assert::AreEqual(500u, ctsConfig::g_configSettings->TimeLimitHigh);
            }
        }
    }

    TEST_METHOD(TimeLimit_RejectsOutOfDomainMalformedAndDuplicateValues)
    {
        RateStateRestorer cleanRates;
        ScopedConfigCleanup cleanup;

        // Baseline valid args succeed so every rejection below is discriminating (TS-2)
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1"}));

        const wchar_t* const invalidValues[] = {
            L"-TimeLimit:0",
            L"-TimeLimit:4294967295",
            L"-TimeLimit:4294967296",
            L"-TimeLimit:99999999999999999999",
            L"-TimeLimit:-1",
            L"-TimeLimit:[-1,100]",
            L"-TimeLimit:[200,100]",
            L"-TimeLimit:[0,100]",
            L"-TimeLimit:[100,4294967295]",
            L"-TimeLimit:[100,4294967296]",
            L"-TimeLimit:[100,]",
            L"-TimeLimit:[,100]",
            L"-TimeLimit:[100]",
            L"-TimeLimit:[100,200",
            L"-TimeLimit:100,200]",
            L"-TimeLimit:[]",
            L"-TimeLimit:[,]",
            L"-TimeLimit:",
            L"-TimeLimit:abc",
            L"-TimeLimit:[abc,100]",
            L"-TimeLimit:[100,abc]",
        };
        for (const auto* invalidArg : invalidValues)
        {
            AssertInvalidArgument({L"-Target:127.0.0.1", invalidArg}, invalidArg);
        }

        // Duplicate -TimeLimit is rejected with the unparsed second flag named
        AssertInvalidArgument(
            {L"-Target:127.0.0.1", L"-TimeLimit:100", L"-TimeLimit:200"},
            L"duplicate -TimeLimit",
            "-TimeLimit:200");

        // Invalid values are also rejected on TCP server and UDP client
        AssertInvalidArgument({L"-Listen:127.0.0.1", L"-TimeLimit:4294967295"}, L"server -TimeLimit:INFINITE", "-TimeLimit");
        cleanup.m_usedUdp = true;
        auto udpArgs = RoleProtocolArgs(false, true);
        udpArgs.push_back(L"-TimeLimit:0");
        AssertInvalidArgument(udpArgs, L"udp -TimeLimit:0", "-TimeLimit");
    }

    TEST_METHOD(RudeExit_ValidSingleValuesRangesBoundariesRolesAndRejectedWithTimeLimit)
    {
        RateStateRestorer cleanRates;
        ScopedConfigCleanup cleanup;

        // Default: omitted leaves RudeExit, RudeExitLow, RudeExitHigh all zero
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1"}));
        Assert::AreEqual(0u, ctsConfig::g_configSettings->RudeExit);
        Assert::AreEqual(0u, ctsConfig::g_configSettings->RudeExitLow);
        Assert::AreEqual(0u, ctsConfig::g_configSettings->RudeExitHigh);
        const auto defaultBanner = CaptureBanner();
        Assert::IsTrue(defaultBanner.find("Rude exit:") == std::string::npos,
            L"omitted -RudeExit must not print a Rude exit banner line");

        // Single values: boundaries [1, 4294967294], typical, case-insensitive
        const struct
        {
            const wchar_t* arg;
            uint32_t expected;
        } singleCases[] = {
            {.arg = L"-RudeExit:1", .expected = 1u},
            {.arg = L"-RudeExit:400", .expected = 400u},
            {.arg = L"-RudeExit:4294967294", .expected = 4294967294u},
            {.arg = L"-rudeexit:750", .expected = 750u},
        };
        for (const auto& testCase : singleCases)
        {
            Assert::IsTrue(MustStart({L"-Target:127.0.0.1", testCase.arg}));
            Assert::AreEqual(testCase.expected, ctsConfig::g_configSettings->RudeExit);
            Assert::AreEqual(testCase.expected, ctsConfig::g_configSettings->RudeExitLow);
            Assert::AreEqual(0u, ctsConfig::g_configSettings->RudeExitHigh);
        }

        // Single-value banner formatting
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-RudeExit:400"}));
        const auto singleBanner = CaptureBanner();
        Assert::IsTrue(singleBanner.find("Rude exit: 400 ms\n") != std::string::npos,
            L"single -RudeExit must print 'Rude exit: 400 ms' without a range suffix");

        // Equal-bound and boundary ranges
        const struct
        {
            const wchar_t* arg;
            uint32_t low;
            uint32_t high;
        } rangeCases[] = {
            {.arg = L"-RudeExit:[1,1]", .low = 1u, .high = 1u},
            {.arg = L"-RudeExit:[250,250]", .low = 250u, .high = 250u},
            {.arg = L"-RudeExit:[4294967294,4294967294]", .low = 4294967294u, .high = 4294967294u},
            {.arg = L"-RudeExit:[1,4294967294]", .low = 1u, .high = 4294967294u},
        };
        for (const auto& testCase : rangeCases)
        {
            Assert::IsTrue(MustStart({L"-Target:127.0.0.1", testCase.arg}));
            Assert::AreEqual(testCase.low, ctsConfig::g_configSettings->RudeExitLow);
            Assert::AreEqual(testCase.high, ctsConfig::g_configSettings->RudeExitHigh);
            Assert::IsTrue(
                ctsConfig::g_configSettings->RudeExit >= testCase.low &&
                ctsConfig::g_configSettings->RudeExit <= testCase.high,
                L"sampled RudeExit must lie within [low, high]");
        }

        // Repeated range sampling and banner formatting
        for (int i = 0; i < 5; ++i)
        {
            Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-RudeExit:[300,500]"}));
            const auto sampled = ctsConfig::g_configSettings->RudeExit;
            Assert::IsTrue(sampled >= 300u && sampled <= 500u, L"RudeExit sample must stay within [300, 500]");
            Assert::AreEqual(300u, ctsConfig::g_configSettings->RudeExitLow);
            Assert::AreEqual(500u, ctsConfig::g_configSettings->RudeExitHigh);
        }
        const auto rangeBanner = CaptureBanner();
        const auto expectedRangeLine =
            "Rude exit: " + std::to_string(ctsConfig::g_configSettings->RudeExit) + " ms (range [300, 500] ms)\n";
        Assert::IsTrue(rangeBanner.find(expectedRangeLine) != std::string::npos,
            L"range -RudeExit banner must include sampled value and [300, 500] range");

        // Omitting -RudeExit after setting it resets all three fields to 0
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1"}));
        Assert::AreEqual(0u, ctsConfig::g_configSettings->RudeExit);
        Assert::AreEqual(0u, ctsConfig::g_configSettings->RudeExitLow);
        Assert::AreEqual(0u, ctsConfig::g_configSettings->RudeExitHigh);

        // -RudeExit and -TimeLimit are mutually exclusive across client & server, TCP & UDP, in either order
        for (const bool isServer : {false, true})
        {
            for (const bool isUdp : {false, true})
            {
                if (isUdp)
                {
                    cleanup.m_usedUdp = true;
                }

                auto args = RoleProtocolArgs(isServer, isUdp);
                args.push_back(L"-TimeLimit:[200,400]");
                args.push_back(L"-RudeExit:[600,900]");
                AssertInvalidArgument(args, L"-TimeLimit with -RudeExit", "-TimeLimit and -RudeExit cannot be used concurrently");

                auto reversed = RoleProtocolArgs(isServer, isUdp);
                reversed.push_back(L"-RudeExit:600");
                reversed.push_back(L"-TimeLimit:200");
                AssertInvalidArgument(reversed, L"-RudeExit with -TimeLimit", "-TimeLimit and -RudeExit cannot be used concurrently");
            }
        }

        // either option alone still starts after a rejected combination
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-TimeLimit:200"}));
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-RudeExit:600"}));
        Assert::AreEqual(0u, ctsConfig::g_configSettings->TimeLimit, L"-TimeLimit must not leak into the next parse");
    }

    TEST_METHOD(RudeExit_RejectsOutOfDomainMalformedAndDuplicateValues)
    {
        RateStateRestorer cleanRates;
        ScopedConfigCleanup cleanup;

        // Baseline valid args succeed so every rejection below is discriminating (TS-2)
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1"}));

        const wchar_t* const invalidValues[] = {
            L"-RudeExit:0",
            L"-RudeExit:4294967295",
            L"-RudeExit:4294967296",
            L"-RudeExit:99999999999999999999",
            L"-RudeExit:-1",
            L"-RudeExit:[-1,100]",
            L"-RudeExit:[200,100]",
            L"-RudeExit:[0,100]",
            L"-RudeExit:[100,4294967295]",
            L"-RudeExit:[100,4294967296]",
            L"-RudeExit:[100,]",
            L"-RudeExit:[,100]",
            L"-RudeExit:[100]",
            L"-RudeExit:[100,200",
            L"-RudeExit:100,200]",
            L"-RudeExit:[]",
            L"-RudeExit:[,]",
            L"-RudeExit:",
            L"-RudeExit:abc",
            L"-RudeExit:[abc,100]",
            L"-RudeExit:[100,abc]",
        };
        for (const auto* invalidArg : invalidValues)
        {
            AssertInvalidArgument({L"-Target:127.0.0.1", invalidArg}, invalidArg);
        }

        // Duplicate -RudeExit is rejected with the unparsed second flag named
        AssertInvalidArgument(
            {L"-Target:127.0.0.1", L"-RudeExit:100", L"-RudeExit:200"},
            L"duplicate -RudeExit",
            "-RudeExit:200");

        // Invalid values are also rejected on TCP server and UDP server
        AssertInvalidArgument({L"-Listen:127.0.0.1", L"-RudeExit:4294967295"}, L"server -RudeExit:INFINITE", "-RudeExit");
        cleanup.m_usedUdp = true;
        auto udpArgs = RoleProtocolArgs(true, true);
        udpArgs.push_back(L"-RudeExit:0");
        AssertInvalidArgument(udpArgs, L"udp server -RudeExit:0", "-RudeExit");
    }

    TEST_METHOD(Workaround_ValidParsingCaseInsensitiveRepeatedRolesAndRejection)
    {
        RateStateRestorer cleanRates;
        ScopedConfigCleanup cleanup;

        // Default: NoWorkaroundSet (0) and omitted from banner
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1"}));
        Assert::AreEqual(
            static_cast<uint32_t>(ctsConfig::WorkaroundType::NoWorkaroundSet),
            static_cast<uint32_t>(ctsConfig::g_configSettings->Workarounds));
        Assert::IsTrue(CaptureBanner().find("Workarounds:") == std::string::npos,
            L"default config must not print Workarounds in banner");

        // Valid forms: exact case, case-insensitive, comma-separated, repeatable
        const std::vector<std::vector<std::wstring>> validCases = {
            {L"-Target:127.0.0.1", L"-Workaround:AfdRioCloseHang"},
            {L"-Target:127.0.0.1", L"-workaround:afdrioclosehang"},
            {L"-Target:127.0.0.1", L"-Workaround:AFDRIOCLOSEHANG"},
            {L"-Target:127.0.0.1", L"-Workaround:AfdRioCloseHang,AfdRioCloseHang"},
            {L"-Target:127.0.0.1", L"-Workaround:afdrioclosehang,AfdRioCloseHang"},
            {L"-Target:127.0.0.1", L"-Workaround:AfdRioCloseHang", L"-Workaround:AfdRioCloseHang"},
            {L"-Target:127.0.0.1", L"-Workaround:AfdRioCloseHang", L"-workaround:afdrioclosehang"},
        };
        for (const auto& args : validCases)
        {
            Assert::IsTrue(MustStart(args));
            Assert::AreEqual(
                static_cast<uint32_t>(ctsConfig::WorkaroundType::AfdRioCloseHang),
                static_cast<uint32_t>(ctsConfig::g_configSettings->Workarounds));
        }

        const auto banner = CaptureBanner();
        Assert::IsTrue(banner.find("Workarounds: AfdRioCloseHang\n") != std::string::npos,
            L"banner must print 'Workarounds: AfdRioCloseHang'");

        // All 4 role/protocol combinations accept -Workaround:AfdRioCloseHang
        for (const bool isServer : {false, true})
        {
            for (const bool isUdp : {false, true})
            {
                auto args = RoleProtocolArgs(isServer, isUdp);
                args.push_back(L"-Workaround:AfdRioCloseHang");
                Assert::IsTrue(MustStart(args));
                if (isUdp)
                {
                    cleanup.m_usedUdp = true;
                    ResetMediaStreamFrameSize();
                }
                Assert::AreEqual(
                    static_cast<uint32_t>(ctsConfig::WorkaroundType::AfdRioCloseHang),
                    static_cast<uint32_t>(ctsConfig::g_configSettings->Workarounds));
            }
        }

        // Omitting -Workaround resets Workarounds back to NoWorkaroundSet
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1"}));
        Assert::AreEqual(
            static_cast<uint32_t>(ctsConfig::WorkaroundType::NoWorkaroundSet),
            static_cast<uint32_t>(ctsConfig::g_configSettings->Workarounds));

        // Discriminating invalid cases (TS-2): every rejection names -Workaround
        const wchar_t* const invalidSingleFlags[] = {
            L"-Workaround:",
            L"-Workaround:AfdRioCloseHang,",
            L"-Workaround:,AfdRioCloseHang",
            L"-Workaround:AfdRioCloseHang,,AfdRioCloseHang",
            L"-Workaround:,",
            L"-Workaround:none",
            L"-Workaround:NotARealWorkaround",
            L"-Workaround:AfdRioCloseHang,NotARealWorkaround",
        };
        for (const auto* badFlag : invalidSingleFlags)
        {
            AssertInvalidArgument({L"-Target:127.0.0.1", badFlag}, badFlag, "-Workaround");
        }

        AssertInvalidArgument(
            {L"-Target:127.0.0.1", L"-Workaround:AfdRioCloseHang", L"-Workaround:NotARealWorkaround"},
            L"valid then invalid repeated -Workaround",
            "-Workaround");
    }

    TEST_METHOD(ReadRangeValues_BufferAndRateLimitValidAndMalformedRanges)
    {
        RateStateRestorer cleanRates;
        ScopedConfigCleanup cleanup;

        // Earlier UDP tests in this process can leave MediaStreamSettings::FrameSizeBytes non-zero,
        // which Startup applies over TCP -Buffer; clear it explicitly so this test is order-independent.
        Assert::IsTrue(MustStart(RoleProtocolArgs(false, true)));
        cleanup.m_usedUdp = true;
        ResetMediaStreamFrameSize();

        // Valid -Buffer ranges (distinct bounds and equal bounds)
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-Buffer:[1024,4096]"}));
        Assert::AreEqual(uint32_t{4096}, ctsConfig::GetMaxBufferSize());
        for (int i = 0; i < 8; ++i)
        {
            const auto bufSize = ctsConfig::GetBufferSize();
            Assert::IsTrue(bufSize >= 1024u && bufSize <= 4096u, L"GetBufferSize() must lie in [1024, 4096]");
        }

        Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-Buffer:[2048,2048]"}));
        Assert::AreEqual(uint32_t{2048}, ctsConfig::GetMaxBufferSize());
        Assert::AreEqual(uint32_t{2048}, ctsConfig::GetBufferSize());

        // Valid -RateLimit ranges (distinct bounds and equal bounds)
        Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-RateLimit:[10000,20000]"}));
        Assert::IsTrue(ctsConfig::IsTcpRateLimited());
        for (int i = 0; i < 8; ++i)
        {
            const auto bps = ctsConfig::GetTcpBytesPerSecond();
            Assert::IsTrue(bps >= 10000LL && bps <= 20000LL, L"GetTcpBytesPerSecond() must lie in [10000, 20000]");
        }

        Assert::IsTrue(MustStart({L"-Target:127.0.0.1", L"-RateLimit:[15000,15000]"}));
        Assert::AreEqual(15000LL, ctsConfig::GetTcpBytesPerSecond());

        // Non-mutation regression: ReadRangeValues must not clobber ',' or ']' with NUL in the caller's argument buffer
        {
            std::vector<std::wstring> rangeArgs = {L"-Target:127.0.0.1", L"-Buffer:[1024,4096]"};
            Assert::IsTrue(MustStart(rangeArgs));
            Assert::AreEqual(0, wcscmp(rangeArgs[1].c_str(), L"-Buffer:[1024,4096]"),
                L"ReadRangeValues must not mutate the caller's range argument buffer in place");
        }

        // Malformed ranges on both -Buffer and -RateLimit must throw std::invalid_argument without UB/crash
        const wchar_t* const malformedSuffixes[] = {
            L"[100,]",
            L"[,100]",
            L"[100]",
            L"[200,100]",
            L"[100,200",
            L"100,200]",
            L"[]",
            L"[,]",
            L"[abc,100]",
            L"[100,abc]",
        };
        for (const auto* suffix : malformedSuffixes)
        {
            const auto badBuffer = std::wstring(L"-Buffer:") + suffix;
            AssertInvalidArgument({L"-Target:127.0.0.1", badBuffer}, badBuffer.c_str());

            const auto badRate = std::wstring(L"-RateLimit:") + suffix;
            AssertInvalidArgument({L"-Target:127.0.0.1", badRate}, badRate.c_str());
        }
    }

    // Verifies that ctsConfig::Startup populates the single hot pTpEnvironment with the configured
    // -threadpool policy, and that CreateThreadpoolEnvironment() produces a distinct owning
    // environment matching the active policy.
    TEST_METHOD(Config_ThreadpoolEnvironment_SinglePoolSharesPolicyAndExtraEnvIsDisjoint)
    {
        ScopedConfigCleanup cleanup;

        struct WorkContext
        {
            wil::unique_event m_ran{wil::EventOptions::ManualReset};

            static VOID CALLBACK Callback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept
            {
                if (auto* workCtx = static_cast<WorkContext*>(context))
                {
                    workCtx->m_ran.SetEvent();
                }
            }
        };

        const auto runWorkOnEnvironment = [](PTP_CALLBACK_ENVIRON tpEnv, const wchar_t* label) {
            WorkContext workCtx;
            wil::unique_threadpool_work work(CreateThreadpoolWork(&WorkContext::Callback, &workCtx, tpEnv));
            Assert::IsNotNull(work.get(), label);
            SubmitThreadpoolWork(work.get());
            Assert::IsTrue(workCtx.m_ran.wait(5000), label);
            WaitForThreadpoolWorkCallbacks(work.get(), FALSE);
            work.reset();
        };

        const auto verifyActiveEnvironment = [&runWorkOnEnvironment](bool expectedRunsLong, const wchar_t* caseLabel) {
            const auto* const hotEnv = ctsConfig::g_configSettings->pTpEnvironment;

            Assert::IsNotNull(hotEnv, caseLabel);
            Assert::IsNotNull(hotEnv->Pool, caseLabel);

            if (expectedRunsLong)
            {
                Assert::AreNotEqual(0ul, static_cast<unsigned long>(hotEnv->u.s.LongFunction), caseLabel);
            }
            else
            {
                Assert::AreEqual(0ul, static_cast<unsigned long>(hotEnv->u.s.LongFunction), caseLabel);
            }

            runWorkOnEnvironment(ctsConfig::g_configSettings->pTpEnvironment, caseLabel);

            auto extraEnv = ctsConfig::CreateThreadpoolEnvironment();
            Assert::IsNotNull(extraEnv.get(), caseLabel);
            auto* const extraTpEnv = extraEnv->Get();
            Assert::IsNotNull(extraTpEnv, caseLabel);
            Assert::AreNotEqual(static_cast<const void*>(extraTpEnv), static_cast<const void*>(hotEnv), caseLabel);
            Assert::IsNotNull(extraTpEnv->Pool, caseLabel);
            Assert::AreNotEqual(static_cast<const void*>(extraTpEnv->Pool), static_cast<const void*>(hotEnv->Pool), caseLabel);

            if (expectedRunsLong)
            {
                Assert::AreNotEqual(0ul, static_cast<unsigned long>(extraTpEnv->u.s.LongFunction), caseLabel);
            }
            else
            {
                Assert::AreEqual(0ul, static_cast<unsigned long>(extraTpEnv->u.s.LongFunction), caseLabel);
            }

            runWorkOnEnvironment(extraTpEnv, caseLabel);
            extraEnv.reset();
        };

        // Explicit -threadpool:default -> LongFunction == 0 on pTpEnvironment and extra environments.
        Assert::IsTrue(MustStart({L"-Listen:127.0.0.1", L"-Threadpool:default", L"-RateLimit:[-1,-1]"}));
        verifyActiveEnvironment(false, L"-threadpool:default");

        // Explicit -threadpool:runslong -> LongFunction != 0 on pTpEnvironment and extra environments.
        Assert::IsTrue(MustStart({L"-Listen:127.0.0.1", L"-Threadpool:runslong", L"-RateLimit:[-1,-1]"}));
        verifyActiveEnvironment(true, L"-threadpool:runslong");

        // Omitting -threadpool after -threadpool:runslong resets pTpEnvironment back to default.
        Assert::IsTrue(MustStart({L"-Listen:127.0.0.1", L"-RateLimit:[-1,-1]"}));
        verifyActiveEnvironment(false, L"omitted -threadpool reverts to default");

        // Boundary: ctsThreadpoolEnvironment(0, false) clamps thread maximum to 1 and runs work cleanly.
        ctsConfig::ctsThreadpoolEnvironment zeroCapEnv(0, false);
        Assert::IsNotNull(zeroCapEnv.Get(), L"zeroCapEnv must expose a valid TP_CALLBACK_ENVIRON");
        Assert::IsNotNull(zeroCapEnv.Get()->Pool, L"zeroCapEnv must own a valid TP_POOL");
        Assert::AreEqual(0ul, static_cast<unsigned long>(zeroCapEnv.Get()->u.s.LongFunction),
            L"zeroCapEnv(0, false) must have LongFunction == 0");
        runWorkOnEnvironment(zeroCapEnv.Get(), L"zeroCapEnv TP_WORK execution");
    }

    // Verifies ctsSocketState binds its TP_WORK to the single g_configSettings->pTpEnvironment
    // and still falls back cleanly when pTpEnvironment is nullptr.
    TEST_METHOD(SocketState_BindsToConfiguredSingleThreadpoolEnvironment)
    {
        ScopedConfigCleanup cleanup;

        Assert::IsTrue(MustStart({L"-Listen:127.0.0.1", L"-RateLimit:[-1,-1]"}));

        struct BlockerContext
        {
            wil::unique_event m_blockerRunning{wil::EventOptions::ManualReset};
            wil::unique_event m_releaseBlocker{wil::EventOptions::ManualReset};

            static VOID CALLBACK Callback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK) noexcept
            {
                if (auto* ctx = static_cast<BlockerContext*>(context))
                {
                    ctx->m_blockerRunning.SetEvent();
                    (void)ctx->m_releaseBlocker.wait(10000);
                }
            }
        };

        auto& cfg = *ctsConfig::g_configSettings;
        const auto savedTpEnvironment = cfg.pTpEnvironment;
        auto savedCreateFunction = cfg.CreateFunction;
        auto savedConnectFunction = cfg.ConnectFunction;
        auto savedIoFunction = cfg.IoFunction;
        auto savedClosingFunction = cfg.ClosingFunction;
        const auto restoreConfig = wil::scope_exit(
            [&cfg, savedTpEnvironment,
             &savedCreateFunction, &savedConnectFunction, &savedIoFunction, &savedClosingFunction]() noexcept {
                cfg.pTpEnvironment = savedTpEnvironment;
                cfg.CreateFunction = std::move(savedCreateFunction);
                cfg.ConnectFunction = std::move(savedConnectFunction);
                cfg.IoFunction = std::move(savedIoFunction);
                cfg.ClosingFunction = std::move(savedClosingFunction);
            });

        // Subcase A: Occupy a 1-thread pTpEnvironment and confirm ctsSocketState::Start()
        // queues behind the occupied thread rather than bypassing onto the process default pool.
        {
            ctsConfig::ctsThreadpoolEnvironment dedicatedEnv(1, false);
            cfg.pTpEnvironment = dedicatedEnv.Get();

            const auto createEntered = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
            const auto closingEntered = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
            cfg.CreateFunction = [createEntered](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                createEntered->SetEvent();
                if (const auto sock = weakSocket.lock())
                {
                    sock->CompleteState(ERROR_CANCELLED);
                }
            };
            cfg.ConnectFunction = nullptr;
            cfg.IoFunction = nullptr;
            cfg.ClosingFunction = [closingEntered](std::weak_ptr<ctsSocket>) noexcept {
                closingEntered->SetEvent();
            };

            BlockerContext blockerCtx;
            wil::unique_threadpool_work blockerWork(
                CreateThreadpoolWork(&BlockerContext::Callback, &blockerCtx, dedicatedEnv.Get()));
            Assert::IsNotNull(blockerWork.get(), L"fixture: CreateThreadpoolWork for blocker failed");

            std::shared_ptr<ctsSocketState> state;
            const auto releaseAndDrain = wil::scope_exit([&blockerCtx, &state, &blockerWork]() noexcept {
                blockerCtx.m_releaseBlocker.SetEvent();
                state.reset();
                if (blockerWork)
                {
                    WaitForThreadpoolWorkCallbacks(blockerWork.get(), FALSE);
                    blockerWork.reset();
                }
            });

            (void)CaptureStdout([&]() {
                SubmitThreadpoolWork(blockerWork.get());
                Assert::IsTrue(blockerCtx.m_blockerRunning.wait(5000),
                    L"fixture: blocker callback did not occupy 1-thread pTpEnvironment");

                state = std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{});
                state->Start();

                Assert::IsFalse(createEntered->wait(200),
                    L"ctsSocketState must run on g_configSettings->pTpEnvironment and queue while its 1-thread pool is occupied");

                blockerCtx.m_releaseBlocker.SetEvent();
                Assert::IsTrue(createEntered->wait(5000),
                    L"ctsSocketState must execute CreateFunction once the 1-thread pool is released");
                Assert::IsTrue(closingEntered->wait(5000),
                    L"ctsSocketState must execute ClosingFunction cleanly after CreateFunction completes");

                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                while (state->GetCurrentState() != ctsSocketState::InternalState::Closed &&
                       std::chrono::steady_clock::now() < deadline)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
                Assert::AreEqual(
                    static_cast<int>(ctsSocketState::InternalState::Closed),
                    static_cast<int>(state->GetCurrentState()),
                    L"ctsSocketState must reach InternalState::Closed on dedicated pTpEnvironment");
            });
        }

        // Subcase B: Standalone-test fallback when pTpEnvironment == nullptr.
        {
            cfg.pTpEnvironment = nullptr;
            const auto createEntered = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
            const auto closingEntered = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
            cfg.CreateFunction = [createEntered](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                createEntered->SetEvent();
                if (const auto sock = weakSocket.lock())
                {
                    sock->CompleteState(ERROR_CANCELLED);
                }
            };
            cfg.ConnectFunction = nullptr;
            cfg.IoFunction = nullptr;
            cfg.ClosingFunction = [closingEntered](std::weak_ptr<ctsSocket>) noexcept {
                closingEntered->SetEvent();
            };

            (void)CaptureStdout([&createEntered, &closingEntered]() {
                auto state = std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{});
                state->Start();
                Assert::IsTrue(createEntered->wait(5000),
                    L"ctsSocketState must fall back to default pool when pTpEnvironment is nullptr");
                Assert::IsTrue(closingEntered->wait(5000),
                    L"ctsSocketState must execute ClosingFunction when pTpEnvironment is nullptr");
                state.reset();
            });
        }
    }

    // Regression test for non-blocking async Closing on a single 1-thread bounded pTpEnvironment:
    // both ctsSocketState lifecycle callbacks AND ctThreadIocp completions share the single
    // 1-thread pTpEnvironment. Concurrent Closing across 6 sockets with pending WSARecv + ISB
    // notifications must complete cleanly without deadlocking the single worker thread.
    CTS_STRESS_TEST_METHOD(SocketState_ConcurrentClosingDoesNotDeadlockSingleThreadBoundedPool)
    {
        ScopedConfigCleanup cleanup;

        WSADATA wsa{};
        Assert::AreEqual(0, WSAStartup(WINSOCK_VERSION, &wsa), L"fixture: WSAStartup failed");
        const auto wsaCleanup = wil::scope_exit([]() noexcept {
            WSACleanup();
        });

        // Configure TCP duplex IOCP with -PrePostSends:0 so ctsSocket::SetIoPattern() also arms
        // InitiateIsbNotification() on the socket's ctThreadIocp, and pass an explicit unpaced
        // -RateLimit:[-1,-1] so earlier tests' RateStateRestorer cannot leave low > high.
        Assert::IsTrue(MustStart({
            L"-Listen:127.0.0.1",
            L"-Pattern:duplex",
            L"-Io:iocp",
            L"-PrePostSends:0",
            L"-Transfer:[1000000,1000000]",
            L"-Buffer:[65536,65536]",
            L"-RateLimit:[-1,-1]",
        }));

        const auto sharedBuffersGuard = ctsIoPatternSharedBuffersGuard::Initialize();

        constexpr uint32_t c_boundedPoolMaxThreads = 1;
        constexpr uint32_t c_socketCount = 6;

        ctsConfig::ctsThreadpoolEnvironment singleHotTpEnv(c_boundedPoolMaxThreads, false);

        auto& cfg = *ctsConfig::g_configSettings;
        const auto savedTpEnvironment = cfg.pTpEnvironment;
        auto savedCreateFunction = cfg.CreateFunction;
        auto savedConnectFunction = cfg.ConnectFunction;
        auto savedIoFunction = cfg.IoFunction;
        auto savedClosingFunction = cfg.ClosingFunction;
        const auto restoreConfig = wil::scope_exit(
            [&cfg, savedTpEnvironment,
             &savedCreateFunction, &savedConnectFunction, &savedIoFunction, &savedClosingFunction]() noexcept {
                cfg.pTpEnvironment = savedTpEnvironment;
                cfg.CreateFunction = std::move(savedCreateFunction);
                cfg.ConnectFunction = std::move(savedConnectFunction);
                cfg.IoFunction = std::move(savedIoFunction);
                cfg.ClosingFunction = std::move(savedClosingFunction);
            });

        cfg.pTpEnvironment = singleHotTpEnv.Get();

        struct ClosingStarvationTracker
        {
            std::array<wil::unique_socket, c_socketCount> m_serverSockets;
            std::array<std::array<char, 64>, c_socketCount> m_recvBuffers{};
            std::array<WSABUF, c_socketCount> m_wsaBufs{};
            std::atomic<uint32_t> m_nextSocketIndex{0};
            std::atomic<uint32_t> m_pendingRecvCount{0};
            std::atomic<uint32_t> m_readyForCloseCount{0};
            std::atomic<uint32_t> m_closingEnteredCount{0};
            std::atomic<uint32_t> m_ioCallbacksCompleted{0};
            std::atomic<uint32_t> m_unexpectedIoError{0};
            wil::unique_event m_allReadyForClose{wil::EventOptions::ManualReset};
            wil::unique_event m_allIoCallbacksCompleted{wil::EventOptions::ManualReset};
        };

        const auto tracker = std::make_shared<ClosingStarvationTracker>();
        std::vector<wil::unique_socket> peerSockets;
        peerSockets.reserve(c_socketCount);

        // Build c_socketCount connected loopback TCP pairs; peers stay connected and silent so
        // overlapped WSARecv and InitiateIsbNotification remain pending until Closing cancels them.
        {
            auto listener = BindLoopbackPort(0);
            Assert::AreEqual(0, listen(listener.m_socket.get(), SOMAXCONN), L"fixture: listen failed");

            sockaddr_in connectAddr{};
            connectAddr.sin_family = AF_INET;
            connectAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            connectAddr.sin_port = htons(listener.m_port);

            for (uint32_t i = 0; i < c_socketCount; ++i)
            {
                wil::unique_socket peer(WSASocketW(
                    AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
                Assert::IsTrue(!!peer, L"fixture: peer WSASocketW failed");
                Assert::AreEqual(
                    0,
                    connect(peer.get(), reinterpret_cast<const sockaddr*>(&connectAddr), sizeof connectAddr),
                    wil::str_printf<std::wstring>(L"fixture: connect pair %u failed (gle %d)", i, WSAGetLastError()).c_str());

                wil::unique_socket accepted(accept(listener.m_socket.get(), nullptr, nullptr));
                Assert::IsTrue(
                    !!accepted,
                    wil::str_printf<std::wstring>(L"fixture: accept pair %u failed (gle %d)", i, WSAGetLastError()).c_str());
                Assert::IsTrue(
                    !!SetFileCompletionNotificationModes(
                        reinterpret_cast<HANDLE>(accepted.get()),
                        FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                    L"SetFileCompletionNotificationModes(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) failed on fixture socket");

                tracker->m_serverSockets[i] = std::move(accepted);
                tracker->m_wsaBufs[i].buf = tracker->m_recvBuffers[i].data();
                tracker->m_wsaBufs[i].len = static_cast<ULONG>(tracker->m_recvBuffers[i].size());
                peerSockets.push_back(std::move(peer));
            }
        }

        cfg.CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            const auto sock = weakSocket.lock();
            if (!sock)
            {
                return;
            }
            const uint32_t idx = tracker->m_nextSocketIndex.fetch_add(1, std::memory_order_acq_rel);
            if (idx < c_socketCount)
            {
                sock->SetSocket(tracker->m_serverSockets[idx].release());
            }
            sock->CompleteState(NO_ERROR);
        };
        cfg.ConnectFunction = nullptr;
        cfg.IoFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            const auto sock = weakSocket.lock();
            if (!sock)
            {
                return;
            }
            try
            {
                const auto sharedIocp = sock->GetIocpThreadpool();
                if (!sharedIocp)
                {
                    tracker->m_unexpectedIoError.store(ERROR_INVALID_HANDLE, std::memory_order_release);
                }
                else
                {
                    const auto lockedSocket = sock->AcquireSocketLock();
                    const SOCKET rawSocket = lockedSocket.GetSocket();
                    const uint32_t idx = tracker->m_pendingRecvCount.fetch_add(1, std::memory_order_acq_rel);
                    if (rawSocket == INVALID_SOCKET || idx >= c_socketCount)
                    {
                        tracker->m_unexpectedIoError.store(ERROR_INVALID_HANDLE, std::memory_order_release);
                    }
                    else
                    {
                        OVERLAPPED* ov = sharedIocp->new_request([tracker](OVERLAPPED* pOverlapped) noexcept {
                            if (pOverlapped != nullptr &&
                                tracker->m_ioCallbacksCompleted.fetch_add(1, std::memory_order_acq_rel) + 1 == c_socketCount)
                            {
                                tracker->m_allIoCallbacksCompleted.SetEvent();
                            }
                        });
                        DWORD flags = 0;
                        const int rc = WSARecv(rawSocket, &tracker->m_wsaBufs[idx], 1, nullptr, &flags, ov, nullptr);
                        if (rc != SOCKET_ERROR)
                        {
                            if (WI_IsFlagSet(ctsConfig::g_configSettings->Options, ctsConfig::OptionType::HandleInlineIocp))
                            {
                                sharedIocp->cancel_request(ov);
                            }
                            tracker->m_unexpectedIoError.store(ERROR_UNEXP_NET_ERR, std::memory_order_release);
                        }
                        else
                        {
                            const DWORD gle = static_cast<DWORD>(WSAGetLastError());
                            if (gle != WSA_IO_PENDING)
                            {
                                sharedIocp->cancel_request(ov);
                                tracker->m_unexpectedIoError.store(gle, std::memory_order_release);
                            }
                        }
                    }
                }
            }
            catch (...)
            {
                tracker->m_unexpectedIoError.store(static_cast<uint32_t>(wil::ResultFromCaughtException()), std::memory_order_release);
            }

            if (tracker->m_readyForCloseCount.fetch_add(1, std::memory_order_acq_rel) + 1 == c_socketCount)
            {
                tracker->m_allReadyForClose.SetEvent();
            }
        };
        cfg.ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
            tracker->m_closingEnteredCount.fetch_add(1, std::memory_order_acq_rel);
        };

        std::vector<std::shared_ptr<ctsSocketState>> states;
        states.reserve(c_socketCount);
        const auto clearStates = wil::scope_exit([&states]() noexcept {
            states.clear();
        });

        for (uint32_t i = 0; i < c_socketCount; ++i)
        {
            states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
            states.back()->Start();
        }

        Assert::IsTrue(
            tracker->m_allReadyForClose.wait(5000),
            L"all ctsSocketState instances must reach InitiatedIo with pending overlapped WSARecv");
        Assert::AreEqual(
            0u,
            tracker->m_unexpectedIoError.load(std::memory_order_acquire),
            L"overlapped WSARecv must pend with WSA_IO_PENDING on every loopback socket");
        Assert::AreEqual(
            c_socketCount,
            tracker->m_pendingRecvCount.load(std::memory_order_acquire),
            L"every socket must have issued a pending overlapped WSARecv");

        // Transition all c_socketCount instances into InternalState::Closing simultaneously,
        // exceeding c_boundedPoolMaxThreads (1) so Closing workers would saturate the bounded
        // pool if ctsSocketState ran on g_configSettings->pTpEnvironment.
        for (const auto& state : states)
        {
            state->CompleteState(NO_ERROR);
        }

        constexpr DWORD c_drainTimeoutMs = 10000;
        Assert::IsTrue(
            tracker->m_allIoCallbacksCompleted.wait(c_drainTimeoutMs),
            L"IOCP completion callbacks on bounded pTpEnvironment starved/deadlocked during concurrent Closing");

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(c_drainTimeoutMs);
        bool allClosed = false;
        while (std::chrono::steady_clock::now() < deadline)
        {
            allClosed = true;
            for (const auto& state : states)
            {
                if (state->GetCurrentState() != ctsSocketState::InternalState::Closed)
                {
                    allClosed = false;
                    break;
                }
            }
            if (allClosed)
            {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }

        Assert::IsTrue(
            allClosed,
            L"all ctsSocketState instances must reach InternalState::Closed within 10s");
        Assert::AreEqual(
            c_socketCount,
            tracker->m_closingEnteredCount.load(std::memory_order_acquire),
            L"all ctsSocketState instances must execute InternalState::Closing");
        Assert::AreEqual(
            c_socketCount,
            tracker->m_ioCallbacksCompleted.load(std::memory_order_acquire),
            L"all pending IOCP completion callbacks must run with zero hung callbacks");

        // Destroy all ctsSocketState instances before teardown of ioTpEnv/socketStateTpEnv.
        states.clear();

        // Confirm every server-side socket handle was closed (no leaked sockets).
        for (uint32_t i = 0; i < c_socketCount; ++i)
        {
            DWORD rcvTimeoutMs = 2000;
            Assert::AreEqual(
                0,
                setsockopt(
                    peerSockets[i].get(),
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    reinterpret_cast<const char*>(&rcvTimeoutMs),
                    sizeof rcvTimeoutMs),
                L"fixture: setsockopt(SO_RCVTIMEO) failed");
            char byte = 0;
            const int recvResult = recv(peerSockets[i].get(), &byte, 1, 0);
            const int recvError = (recvResult == SOCKET_ERROR) ? WSAGetLastError() : 0;
            const bool peerSawClose = (recvResult == 0) || (recvResult == SOCKET_ERROR && recvError == WSAECONNRESET);
            Assert::IsTrue(
                peerSawClose,
                wil::str_printf<std::wstring>(
                    L"peer %u must observe server socket close (FIN or RST), confirming no leaked handle (recv=%d, gle=%d)",
                    i, recvResult, recvError).c_str());
        }
    }

    TEST_METHOD(AcceptEx_SkipsExpiredWeakPtrWaitersAndDeliversLiveConnections)
    {
        ScopedSimpleAcceptEnv env;
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        sockaddr_in connectAddr{};
        connectAddr.sin_family = AF_INET;
        connectAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        connectAddr.sin_port = htons(port);

        auto connectClient = [&connectAddr]() -> wil::unique_socket {
            wil::unique_socket s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
            Assert::IsTrue(!!s, L"fixture: client socket");
            Assert::AreEqual(
                0,
                connect(s.get(), reinterpret_cast<const sockaddr*>(&connectAddr), sizeof connectAddr),
                wil::str_printf<std::wstring>(L"fixture: connect failed (gle %d)", WSAGetLastError()).c_str());
            return s;
        };

        (void)CaptureStdout([&connectClient]() {
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());

            // Part A: Queue 3 waiters that immediately expire, followed by 1 live waiter.
            // A single incoming loopback connection must skip all 3 expired waiters and complete the live waiter.
            for (int i = 0; i < 3; ++i)
            {
                auto doomed = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
                ctsTraffic::ctsAcceptEx(doomed);
                doomed.reset();
            }

            const auto liveTracker = std::make_shared<SimpleAcceptTracker>();
            liveTracker->m_expectedSubmits = 1;
            liveTracker->m_expectedCloses = 1;
            ctsConfig::g_configSettings->CreateFunction = [liveTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (liveTracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == liveTracker->m_expectedSubmits)
                {
                    liveTracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = [liveTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (auto sock = weakSocket.lock())
                {
                    {
                        const std::scoped_lock lock(liveTracker->m_lock);
                        liveTracker->m_acceptedSocket = std::move(sock);
                        ++liveTracker->m_acceptedCount;
                    }
                    liveTracker->m_accepted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ClosingFunction = [liveTracker](std::weak_ptr<ctsSocket>) noexcept {
                if (liveTracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == liveTracker->m_expectedCloses)
                {
                    liveTracker->m_allClosed.SetEvent();
                }
            };

            auto liveState = std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{});
            liveState->Start();
            Assert::IsTrue(liveTracker->m_allSubmitted.wait(5000), L"live waiter did not submit");

            auto clientA = connectClient();
            Assert::IsTrue(liveTracker->m_accepted.wait(5000),
                L"incoming connection was dropped instead of skipping expired weak_ptr waiters");
            Assert::AreEqual(1u, liveTracker->m_acceptedCount);

            // Part B: Queue 3 expired waiters with NO live waiter behind them -> incoming connection
            // must be queued in m_acceptedConnections (not dropped) and delivered to the next ctsAcceptEx caller!
            for (int i = 0; i < 3; ++i)
            {
                auto doomed = std::make_shared<ctsSocket>(std::weak_ptr<ctsSocketState>{});
                ctsTraffic::ctsAcceptEx(doomed);
                doomed.reset();
            }

            auto clientB = connectClient();
            // Brief yield so AcceptEx completion runs while only expired waiters exist.
            std::this_thread::sleep_for(std::chrono::milliseconds(50));

            const auto laterTracker = std::make_shared<SimpleAcceptTracker>();
            laterTracker->m_expectedSubmits = 1;
            ctsConfig::g_configSettings->CreateFunction = [laterTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
                if (laterTracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == laterTracker->m_expectedSubmits)
                {
                    laterTracker->m_allSubmitted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ConnectFunction = [laterTracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (auto sock = weakSocket.lock())
                {
                    {
                        const std::scoped_lock lock(laterTracker->m_lock);
                        laterTracker->m_acceptedSocket = std::move(sock);
                        ++laterTracker->m_acceptedCount;
                    }
                    laterTracker->m_accepted.SetEvent();
                }
            };
            ctsConfig::g_configSettings->ClosingFunction = [](std::weak_ptr<ctsSocket>) noexcept {};

            auto laterState = std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{});
            laterState->Start();
            Assert::IsTrue(laterTracker->m_accepted.wait(5000),
                L"queued incoming connection after expired waiters was dropped instead of delivered to next caller");
            Assert::AreEqual(1u, laterTracker->m_acceptedCount);

            // Cleanly complete both live states (ERROR_CANCELLED transitions directly to Closing
            // without requiring an IoPattern on the bare ScopedSimpleAcceptEnv fixture).
            if (liveTracker->m_acceptedSocket)
            {
                liveTracker->m_acceptedSocket->CompleteState(ERROR_CANCELLED);
                liveTracker->m_acceptedSocket.reset();
            }
            if (laterTracker->m_acceptedSocket)
            {
                laterTracker->m_acceptedSocket->CompleteState(ERROR_CANCELLED);
                laterTracker->m_acceptedSocket.reset();
            }
            ctsTraffic::ShutdownAcceptEx();
            liveState.reset();
            laterState.reset();
        });
    }

    TEST_METHOD(AcceptEx_RapidBurstExceedingQueueCapBackpressuresAndDrainsZeroLostConnections)
    {
        ScopedSimpleAcceptEnv env;
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        // 240 concurrent connections exceeds both c_pendedAcceptRequests (100) and
        // c_maxQueuedAcceptedConnections (200), forcing backpressure (posting stops) + pump replenishment.
        constexpr uint32_t c_burstCount = 240;

        sockaddr_in connectAddr{};
        connectAddr.sin_family = AF_INET;
        connectAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        connectAddr.sin_port = htons(port);

        (void)CaptureStdout([&connectAddr, c_burstCount]() {
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());

            // Connect first 220 clients BEFORE posting any ctsAcceptEx waiters so AcceptEx fills
            // m_acceptedConnections past c_maxQueuedAcceptedConnections (200) and stops posting.
            std::vector<wil::unique_socket> clients;
            clients.reserve(c_burstCount);
            for (uint32_t i = 0; i < 220; ++i)
            {
                wil::unique_socket s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
                Assert::IsTrue(!!s, L"fixture: burst client socket");
                // Set SO_LINGER hard-reset on close so teardown does not accumulate TIME_WAIT ports.
                linger rst{.l_onoff = 1, .l_linger = 0};
                (void)setsockopt(s.get(), SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&rst), sizeof rst);
                Assert::AreEqual(
                    0,
                    connect(s.get(), reinterpret_cast<const sockaddr*>(&connectAddr), sizeof connectAddr),
                    wil::str_printf<std::wstring>(L"fixture: burst connect %u failed (gle %d)", i, WSAGetLastError()).c_str());
                clients.push_back(std::move(s));
            }

            // Allow AcceptEx completions to fill the queue and engage backpressure pausing.
            std::this_thread::sleep_for(std::chrono::milliseconds(150));

            struct BurstTracker
            {
                std::atomic<uint32_t> m_accepted{0};
                std::atomic<uint32_t> m_closed{0};
                wil::unique_event m_allAccepted{wil::EventOptions::ManualReset};
                wil::unique_event m_allClosed{wil::EventOptions::ManualReset};
            };

            const auto tracker = std::make_shared<BurstTracker>();
            ctsConfig::g_configSettings->CreateFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
            };
            ctsConfig::g_configSettings->ConnectFunction = [tracker, c_burstCount](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (const auto sock = weakSocket.lock())
                {
                    if (tracker->m_accepted.fetch_add(1, std::memory_order_acq_rel) + 1 == c_burstCount)
                    {
                        tracker->m_allAccepted.SetEvent();
                    }
                    // Complete with ERROR_CANCELLED to transition straight to Closing without needing IoPattern.
                    sock->CompleteState(ERROR_CANCELLED);
                }
            };
            ctsConfig::g_configSettings->IoFunction = nullptr;
            ctsConfig::g_configSettings->ClosingFunction = [tracker, c_burstCount](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closed.fetch_add(1, std::memory_order_acq_rel) + 1 == c_burstCount)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            std::vector<std::shared_ptr<ctsSocketState>> states;
            states.reserve(c_burstCount);
            const auto cleanupStates = wil::scope_exit([&states]() noexcept {
                ctsTraffic::ShutdownAcceptEx();
                states.clear();
            });

            // Start all c_burstCount waiters -> drains queued connections and must restart posting via the pump.
            for (uint32_t i = 0; i < c_burstCount; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }

            // Connect the remaining 20 clients AFTER draining begins to confirm posting resumed.
            for (uint32_t i = 220; i < c_burstCount; ++i)
            {
                wil::unique_socket s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
                Assert::IsTrue(!!s, L"fixture: post-refill client socket");
                linger rst{.l_onoff = 1, .l_linger = 0};
                (void)setsockopt(s.get(), SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&rst), sizeof rst);
                Assert::AreEqual(
                    0,
                    connect(s.get(), reinterpret_cast<const sockaddr*>(&connectAddr), sizeof connectAddr),
                    wil::str_printf<std::wstring>(L"fixture: post-refill connect %u failed (gle %d)", i, WSAGetLastError()).c_str());
                clients.push_back(std::move(s));
            }

            Assert::IsTrue(tracker->m_allAccepted.wait(10000),
                wil::str_printf<std::wstring>(
                    L"AcceptEx lost connections or failed to resume posting under backpressure (accepted %u / %u)",
                    tracker->m_accepted.load(std::memory_order_acquire), c_burstCount).c_str());
            Assert::IsTrue(tracker->m_allClosed.wait(10000),
                L"accepted states did not finish Closing cleanly");

            ctsTraffic::ShutdownAcceptEx();
            states.clear();
            clients.clear();
        });
    }

    TEST_METHOD(AcceptEx_MultiListenerBackpressureAndHeadroomBoundedResumeDrainsAllConnections)
    {
        ScopedSimpleAcceptEnv env;
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        // Two distinct loopback listeners (127.0.0.1:port1 and 127.0.0.2:port2), each owning
        // c_pendedAcceptRequests (100) outstanding AcceptEx calls sharing the c_maxQueuedAcceptedConnections (200) queue cap.
        uint16_t port1 = 0;
        uint16_t port2 = 0;
        {
            const auto probe1 = BindLoopbackPortOnHost(1);
            const auto probe2 = BindLoopbackPortOnHost(2);
            port1 = probe1.m_port;
            port2 = probe2.m_port;
        }

        const auto addr1 = MakeLoopbackAddressOnHost(1, port1);
        const auto addr2 = MakeLoopbackAddressOnHost(2, port2);
        ctsConfig::g_configSettings->ListenAddresses = {
            {.Address = addr1, .RequireAck = true},
            {.Address = addr2, .RequireAck = true},
        };

        // Pre-connect 120 clients per listener (240 total > c_maxQueuedAcceptedConnections = 200),
        // then drain incrementally while the queue is non-empty (exercising headroom-gated posting
        // resumption) and finally drain + connect 10 more per listener (260 total: 130 per listener).
        static constexpr uint32_t c_initialPerListener = 120;
        static constexpr uint32_t c_postDrainPerListener = 10;
        static constexpr uint32_t c_expectedPerListener = c_initialPerListener + c_postDrainPerListener;
        static constexpr uint32_t c_totalConnections = c_expectedPerListener * 2;
        static constexpr uint32_t c_incrementalDrainCount = 40;

        const auto makeConnectAddr = [](uint8_t lastOctet, uint16_t port) noexcept {
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl((127u << 24) | static_cast<uint32_t>(lastOctet));
            sa.sin_port = htons(port);
            return sa;
        };
        const sockaddr_in connectAddr1 = makeConnectAddr(1, port1);
        const sockaddr_in connectAddr2 = makeConnectAddr(2, port2);

        const auto connectOne = [](const sockaddr_in& target, uint32_t index) -> wil::unique_socket {
            wil::unique_socket s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
            Assert::IsTrue(!!s, L"fixture: multi-listener client socket");
            linger rst{.l_onoff = 1, .l_linger = 0};
            (void)setsockopt(s.get(), SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&rst), sizeof rst);
            Assert::AreEqual(
                0,
                connect(s.get(), reinterpret_cast<const sockaddr*>(&target), sizeof target),
                wil::str_printf<std::wstring>(L"fixture: multi-listener connect %u failed (gle %d)", index, WSAGetLastError()).c_str());
            return s;
        };

        (void)CaptureStdout([&connectAddr1, &connectAddr2, &connectOne, port1, port2]() {
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPortOnHost(1, port1));
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPortOnHost(2, port2));

            // Burst 240 connections interleaved across both listeners before posting any ctsAcceptEx waiters.
            std::vector<wil::unique_socket> clients;
            clients.reserve(c_totalConnections);
            for (uint32_t i = 0; i < c_initialPerListener; ++i)
            {
                clients.push_back(connectOne(connectAddr1, i * 2));
                clients.push_back(connectOne(connectAddr2, i * 2 + 1));
            }

            // Allow both listeners' AcceptEx completions to fill the shared 200-entry queue and stop posting.
            std::this_thread::sleep_for(std::chrono::milliseconds(150));

            struct MultiListenerTracker
            {
                std::atomic<uint32_t> m_acceptedTotal{0};
                std::atomic<uint32_t> m_acceptedListener1{0};
                std::atomic<uint32_t> m_acceptedListener2{0};
                std::atomic<uint32_t> m_closed{0};
                wil::unique_event m_incrementalDrained{wil::EventOptions::ManualReset};
                wil::unique_event m_allAccepted{wil::EventOptions::ManualReset};
                wil::unique_event m_allClosed{wil::EventOptions::ManualReset};
            };

            const auto tracker = std::make_shared<MultiListenerTracker>();
            ctsConfig::g_configSettings->CreateFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
            };
            ctsConfig::g_configSettings->ConnectFunction = [tracker, port1, port2](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (const auto sock = weakSocket.lock())
                {
                    const auto localPort = sock->GetLocalSockaddr().port();
                    if (localPort == port1)
                    {
                        tracker->m_acceptedListener1.fetch_add(1, std::memory_order_acq_rel);
                    }
                    else if (localPort == port2)
                    {
                        tracker->m_acceptedListener2.fetch_add(1, std::memory_order_acq_rel);
                    }

                    const uint32_t total = tracker->m_acceptedTotal.fetch_add(1, std::memory_order_acq_rel) + 1;
                    if (total == c_incrementalDrainCount)
                    {
                        tracker->m_incrementalDrained.SetEvent();
                    }
                    if (total == c_totalConnections)
                    {
                        tracker->m_allAccepted.SetEvent();
                    }
                    sock->CompleteState(ERROR_CANCELLED);
                }
            };
            ctsConfig::g_configSettings->IoFunction = nullptr;
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                if (tracker->m_closed.fetch_add(1, std::memory_order_acq_rel) + 1 == c_totalConnections)
                {
                    tracker->m_allClosed.SetEvent();
                }
            };

            std::vector<std::shared_ptr<ctsSocketState>> states;
            states.reserve(c_totalConnections);
            const auto cleanupStates = wil::scope_exit([&states]() noexcept {
                ctsTraffic::ShutdownAcceptEx();
                states.clear();
            });

            // Stage 1: Drain c_incrementalDrainCount (40) connections while queue stays non-empty,
            // exercising headroom-gated resumption of posting.
            for (uint32_t i = 0; i < c_incrementalDrainCount; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }
            Assert::IsTrue(tracker->m_incrementalDrained.wait(10000),
                L"incremental drain stage did not complete under multi-listener backpressure");

            // Stage 2: Drain the remaining connections and open 10 additional connections per listener
            // to prove posting on BOTH listeners resumed cleanly with zero lost capacity.
            for (uint32_t i = c_incrementalDrainCount; i < c_totalConnections; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }
            for (uint32_t i = 0; i < c_postDrainPerListener; ++i)
            {
                clients.push_back(connectOne(connectAddr1, 240 + i * 2));
                clients.push_back(connectOne(connectAddr2, 240 + i * 2 + 1));
            }

            Assert::IsTrue(tracker->m_allAccepted.wait(10000),
                wil::str_printf<std::wstring>(
                    L"multi-listener AcceptEx lost connections or failed to resume posting (total=%u/%u, L1=%u/%u, L2=%u/%u)",
                    tracker->m_acceptedTotal.load(std::memory_order_acquire), c_totalConnections,
                    tracker->m_acceptedListener1.load(std::memory_order_acquire), c_expectedPerListener,
                    tracker->m_acceptedListener2.load(std::memory_order_acquire), c_expectedPerListener).c_str());
            Assert::AreEqual(c_expectedPerListener, tracker->m_acceptedListener1.load(std::memory_order_acquire),
                L"listener 1 (127.0.0.1) must accept all 130 connections without loss");
            Assert::AreEqual(c_expectedPerListener, tracker->m_acceptedListener2.load(std::memory_order_acquire),
                L"listener 2 (127.0.0.2) must accept all 130 connections without loss");
            Assert::IsTrue(tracker->m_allClosed.wait(10000),
                L"multi-listener accepted states did not finish Closing cleanly");

            ctsTraffic::ShutdownAcceptEx();
            Assert::AreEqual(0, TryBindLoopbackPortOnHost(1, port1),
                L"ShutdownAcceptEx must release listener 1 port");
            Assert::AreEqual(0, TryBindLoopbackPortOnHost(2, port2),
                L"ShutdownAcceptEx must release listener 2 port");
            states.clear();
            clients.clear();
        });
    }

    // Regression test for BH-R2-1 (listener fairness under sustained 199 <-> 200 backpressure): with two
    // listeners sharing c_maxQueuedAcceptedConnections (200), drain both listeners' outstanding AcceptEx
    // calls to zero (Listener 1 first), then oscillate m_acceptedConnections between 199 and 200 by
    // popping 1 connection and pushing 1 fresh connection onto Listener 2. The pump posts round-robin
    // across listeners, so Listener 1 resumes posting and accepts its pending connections during the
    // sustained oscillation instead of being starved by Listener 2.
    TEST_METHOD(AcceptEx_MultiListenerSustainedBackpressureFifoPreventsListenerStarvation)
    {
        ScopedSimpleAcceptEnv env;
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        uint16_t port1 = 0;
        uint16_t port2 = 0;
        {
            const auto probe1 = BindLoopbackPortOnHost(1);
            const auto probe2 = BindLoopbackPortOnHost(2);
            port1 = probe1.m_port;
            port2 = probe2.m_port;
        }

        const auto addr1 = MakeLoopbackAddressOnHost(1, port1);
        const auto addr2 = MakeLoopbackAddressOnHost(2, port2);
        ctsConfig::g_configSettings->ListenAddresses = {
            {.Address = addr1, .RequireAck = true},
            {.Address = addr2, .RequireAck = true},
        };

        // Phase 1 fills m_acceptedConnections to 199 (100 L1 + 99 L2, below the cap so every completion
        // reposts), then connects 100 more on L1 (draining all 100 L1 AcceptEx calls without reposting,
        // queue=299) and 100 more on L2 (draining all 100 L2 AcceptEx calls, queue=399).
        static constexpr uint32_t c_phase1PreCapL1 = 100;
        static constexpr uint32_t c_phase1PreCapL2 = 99;
        static constexpr uint32_t c_phase1PauseL1 = 100;
        static constexpr uint32_t c_phase1PauseL2 = 100;
        static constexpr uint32_t c_phase1L1Count = c_phase1PreCapL1 + c_phase1PauseL1; // 200
        static constexpr uint32_t c_phase1L2Count = c_phase1PreCapL2 + c_phase1PauseL2; // 199
        static constexpr uint32_t c_trimToCapPops = 199; // 399 -> 200 without reopening headroom

        // Phase 2 queues pending clients on both listeners while neither listener has AcceptEx outstanding,
        // then runs 240 single-pop oscillation steps (> 200 queue cap so newly accepted Phase 2 connections
        // exit the FIFO m_acceptedConnections queue during the oscillation itself) while pushing
        // 1 fresh connection onto Listener 2 on every step.
        static constexpr uint32_t c_phase2PendingL1 = 40;
        static constexpr uint32_t c_phase2InitialPendingL2 = 20;
        static constexpr uint32_t c_oscillationSteps = 240;
        static constexpr uint32_t c_expectedL1Total = c_phase1L1Count + c_phase2PendingL1; // 240
        static constexpr uint32_t c_expectedL2Total = c_phase1L2Count + c_phase2InitialPendingL2 + c_oscillationSteps; // 459
        static constexpr uint32_t c_totalConnections = c_expectedL1Total + c_expectedL2Total; // 699

        const auto makeConnectAddr = [](uint8_t lastOctet, uint16_t port) noexcept {
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl((127u << 24) | static_cast<uint32_t>(lastOctet));
            sa.sin_port = htons(port);
            return sa;
        };
        const sockaddr_in connectAddr1 = makeConnectAddr(1, port1);
        const sockaddr_in connectAddr2 = makeConnectAddr(2, port2);

        const auto connectOne = [](const sockaddr_in& target, uint32_t index) -> wil::unique_socket {
            wil::unique_socket s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
            Assert::IsTrue(!!s, L"fixture: fifo fairness client socket");
            linger rst{.l_onoff = 1, .l_linger = 0};
            (void)setsockopt(s.get(), SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&rst), sizeof rst);
            Assert::AreEqual(
                0,
                connect(s.get(), reinterpret_cast<const sockaddr*>(&target), sizeof target),
                wil::str_printf<std::wstring>(L"fixture: fifo fairness connect %u failed (gle %d)", index, WSAGetLastError()).c_str());
            return s;
        };

        (void)CaptureStdout([&connectAddr1, &connectAddr2, &connectOne, port1, port2]() {
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPortOnHost(1, port1));
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPortOnHost(2, port2));

            std::vector<wil::unique_socket> clients;
            clients.reserve(c_totalConnections);
            uint32_t connectSeq = 0;

            // Phase 1a: Fill m_acceptedConnections to 199 (< 200 cap) so every completion reposts.
            for (uint32_t i = 0; i < c_phase1PreCapL1; ++i)
            {
                clients.push_back(connectOne(connectAddr1, connectSeq++));
            }
            for (uint32_t i = 0; i < c_phase1PreCapL2; ++i)
            {
                clients.push_back(connectOne(connectAddr2, connectSeq++));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(150));

            // Phase 1b: Connect 100 more on Listener 1 -> queue hits 200..299 and all 100 Listener 1
            // AcceptEx calls complete without reposting.
            for (uint32_t i = 0; i < c_phase1PauseL1; ++i)
            {
                clients.push_back(connectOne(connectAddr1, connectSeq++));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(150));

            // Phase 1c: Connect 100 more on Listener 2 -> queue hits 300..399 and all 100 Listener 2
            // AcceptEx calls complete without reposting.
            for (uint32_t i = 0; i < c_phase1PauseL2; ++i)
            {
                clients.push_back(connectOne(connectAddr2, connectSeq++));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(150));

            struct FifoFairnessTracker
            {
                std::mutex m_mutex;
                std::condition_variable m_cv;
                uint32_t m_acceptedTotal{0};
                uint32_t m_acceptedListener1{0};
                uint32_t m_acceptedListener2{0};
                uint32_t m_closed{0};

                bool WaitForAcceptedAtLeast(uint32_t target, std::chrono::milliseconds timeout)
                {
                    std::unique_lock<std::mutex> lock(m_mutex);
                    return m_cv.wait_for(lock, timeout, [this, target]() noexcept {
                        return m_acceptedTotal >= target;
                    });
                }

                bool WaitForClosedAtLeast(uint32_t target, std::chrono::milliseconds timeout)
                {
                    std::unique_lock<std::mutex> lock(m_mutex);
                    return m_cv.wait_for(lock, timeout, [this, target]() noexcept {
                        return m_closed >= target;
                    });
                }
            };

            const auto tracker = std::make_shared<FifoFairnessTracker>();
            ctsConfig::g_configSettings->CreateFunction = [](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                ctsTraffic::ctsAcceptEx(weakSocket);
            };
            ctsConfig::g_configSettings->ConnectFunction = [tracker, port1, port2](std::weak_ptr<ctsSocket> weakSocket) noexcept {
                if (const auto sock = weakSocket.lock())
                {
                    const auto localPort = sock->GetLocalSockaddr().port();
                    {
                        const std::scoped_lock lock(tracker->m_mutex);
                        if (localPort == port1)
                        {
                            ++tracker->m_acceptedListener1;
                        }
                        else if (localPort == port2)
                        {
                            ++tracker->m_acceptedListener2;
                        }
                        ++tracker->m_acceptedTotal;
                    }
                    tracker->m_cv.notify_all();
                    sock->CompleteState(ERROR_CANCELLED);
                }
            };
            ctsConfig::g_configSettings->IoFunction = nullptr;
            ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
                {
                    const std::scoped_lock lock(tracker->m_mutex);
                    ++tracker->m_closed;
                }
                tracker->m_cv.notify_all();
            };

            std::vector<std::shared_ptr<ctsSocketState>> states;
            states.reserve(c_totalConnections);
            const auto cleanupStates = wil::scope_exit([&states, &clients]() noexcept {
                ctsTraffic::ShutdownAcceptEx();
                states.clear();
                clients.clear();
            });

            // Trim m_acceptedConnections from 399 down to exactly 200 (the queue cap); because the
            // queue stays >= 200 throughout, nothing is posted yet.
            for (uint32_t i = 0; i < c_trimToCapPops; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }
            Assert::IsTrue(
                tracker->WaitForAcceptedAtLeast(c_trimToCapPops, std::chrono::seconds(10)),
                L"trim stage (399 -> 200) did not complete");

            // Queue pending connections on BOTH listeners while neither listener has AcceptEx outstanding.
            for (uint32_t i = 0; i < c_phase2PendingL1; ++i)
            {
                clients.push_back(connectOne(connectAddr1, connectSeq++));
            }
            for (uint32_t i = 0; i < c_phase2InitialPendingL2; ++i)
            {
                clients.push_back(connectOne(connectAddr2, connectSeq++));
            }

            // Phase 2: Sustained 199 <-> 200 oscillation. Pop 1 connection, wait for delivery,
            // push 1 fresh connection onto Listener 2, and allow the resumed posting to
            // complete back to 200 before the next pop.
            for (uint32_t step = 0; step < c_oscillationSteps; ++step)
            {
                const uint32_t expectedAfterPop = c_trimToCapPops + step + 1;
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(
                    tracker->WaitForAcceptedAtLeast(expectedAfterPop, std::chrono::seconds(5)),
                    wil::str_printf<std::wstring>(
                        L"oscillation pop %u did not complete (expected %u)", step, expectedAfterPop).c_str());

                clients.push_back(connectOne(connectAddr2, connectSeq++));
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }

            uint32_t l1DuringOscillation = 0;
            uint32_t l2DuringOscillation = 0;
            {
                const std::scoped_lock lock(tracker->m_mutex);
                l1DuringOscillation = tracker->m_acceptedListener1;
                l2DuringOscillation = tracker->m_acceptedListener2;
            }
            Assert::IsTrue(
                l1DuringOscillation > c_phase1L1Count,
                wil::str_printf<std::wstring>(
                    L"Listener 1 (127.0.0.1) was starved during sustained 199 <-> 200 backpressure: "
                    L"accepted L1=%u (must exceed Phase 1 count %u), L2=%u",
                    l1DuringOscillation, c_phase1L1Count, l2DuringOscillation).c_str());

            // Final drain: pop all remaining connections and verify zero loss across both listeners.
            const uint32_t remaining = c_totalConnections - (c_trimToCapPops + c_oscillationSteps);
            for (uint32_t i = 0; i < remaining; ++i)
            {
                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();
            }

            Assert::IsTrue(
                tracker->WaitForAcceptedAtLeast(c_totalConnections, std::chrono::seconds(10)),
                L"final drain did not accept all remaining connections");
            Assert::IsTrue(
                tracker->WaitForClosedAtLeast(c_totalConnections, std::chrono::seconds(10)),
                L"final drain did not finish Closing all socket states");

            uint32_t finalL1 = 0;
            uint32_t finalL2 = 0;
            {
                const std::scoped_lock lock(tracker->m_mutex);
                finalL1 = tracker->m_acceptedListener1;
                finalL2 = tracker->m_acceptedListener2;
            }
            Assert::AreEqual(c_expectedL1Total, finalL1,
                L"Listener 1 (127.0.0.1) must accept all Phase 1 + Phase 2 connections without loss");
            Assert::AreEqual(c_expectedL2Total, finalL2,
                L"Listener 2 (127.0.0.2) must accept all Phase 1 + Phase 2 connections without loss");

            ctsTraffic::ShutdownAcceptEx();
            Assert::AreEqual(0, TryBindLoopbackPortOnHost(1, port1),
                L"ShutdownAcceptEx must release listener 1 port");
            Assert::AreEqual(0, TryBindLoopbackPortOnHost(2, port2),
                L"ShutdownAcceptEx must release listener 2 port");
            states.clear();
            clients.clear();
        });
    }

    CTS_STRESS_TEST_METHOD(AcceptEx_PartialStartRollbackOnSingleThreadPoolDoesNotDeadlock)
    {
        ScopedSimpleAcceptEnv env;

        ctsConfig::ctsThreadpoolEnvironment singleThreadEnv(1, false);
        const auto savedTpEnv = ctsConfig::g_configSettings->pTpEnvironment;
        const auto restoreTpEnv = wil::scope_exit([savedTpEnv]() noexcept {
            ctsConfig::g_configSettings->pTpEnvironment = savedTpEnv;
        });
        // Declare shutdownAcceptEx AFTER singleThreadEnv so ShutdownAcceptEx always drains TP_IO
        // before ~ctsThreadpoolEnvironment() calls CloseThreadpool(), even on assertion failure.
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });
        ctsConfig::g_configSettings->pTpEnvironment = singleThreadEnv.Get();

        auto blocker1 = BindLoopbackPort();
        auto blocker2 = BindLoopbackPort();
        const uint16_t port1 = blocker1.m_port;
        const uint16_t port2 = blocker2.m_port;
        Assert::AreNotEqual(port1, port2);

        ctsConfig::g_configSettings->ListenAddresses = {
            {.Address = MakeLoopbackAddress(port1), .RequireAck = true},
            {.Address = MakeLoopbackAddress(port2), .RequireAck = true},
        };

        (void)CaptureStdout([&blocker1, &blocker2, port1, port2]() {
            // Case A: All endpoints blocked in Phase 1 -> InitializeAcceptEx fails cleanly without hanging
            // on the 1-thread pTpEnvironment.
            const DWORD allBlockedErr = ctsTraffic::InitializeAcceptEx();
            Assert::AreNotEqual(static_cast<DWORD>(NO_ERROR), allBlockedErr,
                L"InitializeAcceptEx must fail when all listen addresses are already bound");

            // Case B: Partial Phase 1 bind (port1 free, port2 still blocked) -> binds port1, skips port2,
            // and ShutdownAcceptEx cleanly drains and releases port1 on the 1-thread pool.
            blocker1.m_socket.reset();
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx(),
                L"InitializeAcceptEx with one valid and one blocked endpoint must bind the valid endpoint");
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port1));
            ctsTraffic::ShutdownAcceptEx();
            Assert::AreEqual(0, TryBindLoopbackPort(port1),
                L"ShutdownAcceptEx must drain and release port1 cleanly on 1-thread pool");

            // Case C: Both ports free -> clean InitializeAcceptEx + ShutdownAcceptEx binds and releases both.
            blocker2.m_socket.reset();
            Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port1));
            Assert::AreEqual(static_cast<int>(WSAEADDRINUSE), TryBindLoopbackPort(port2));

            ctsTraffic::ShutdownAcceptEx();
            Assert::AreEqual(0, TryBindLoopbackPort(port1));
            Assert::AreEqual(0, TryBindLoopbackPort(port2));
        });
    }

    TEST_METHOD(AcceptEx_SyncTransientErrorReportsFailureAndRepostsImmediately)
    {
        ScopedSimpleAcceptEnv env;

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        auto* const winsockTable = const_cast<wil::network::WINSOCK_EXTENSION_FUNCTION_TABLE*>(
            ctsConfig::g_configSettings->winsockFunctions.operator->());
        Assert::IsNotNull(winsockTable, L"winsock extension function table must be available");
        Assert::IsNotNull(winsockTable->AcceptEx, L"AcceptEx extension pointer must be loaded");

        // Declare restoreHook BEFORE shutdownAcceptEx so stack unwinding always drains
        // ShutdownAcceptEx() (canceling all real AcceptEx IRPs) before restoring the hook.
        const LPFN_ACCEPTEX savedAcceptEx = winsockTable->AcceptEx;
        g_syncErrorRealAcceptEx = savedAcceptEx;
        g_syncErrorFirstCallError = static_cast<DWORD>(WSAECONNRESET);
        g_syncErrorAcceptExCalls.store(0, std::memory_order_release);
        winsockTable->AcceptEx = InjectSyncErrorOnFirstAcceptEx;
        const auto restoreHook = wil::scope_exit([winsockTable, savedAcceptEx]() noexcept {
            winsockTable->AcceptEx = savedAcceptEx;
            g_syncErrorRealAcceptEx = nullptr;
            g_syncErrorFirstCallError = NO_ERROR;
            g_syncErrorAcceptExCalls.store(0, std::memory_order_release);
        });
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        constexpr uint32_t c_pendedAcceptRequests = 100;
        Assert::IsFalse(ctsConfig::ShutdownCalled(), L"PrintErrorIfFailed requires process status Running");
        const auto verbosity = ctsConfig::ConsoleVerbosity();
        Assert::IsTrue(verbosity == 2u || verbosity >= 4u,
            L"PrintErrorIfFailed requires error-logging ConsoleVerbosity to observe stderr");

        DWORD initError = NO_ERROR;
        const auto initStderr = CaptureStderr([&initError]() {
            initError = ctsTraffic::InitializeAcceptEx();
        });
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), initError,
            L"InitializeAcceptEx must succeed when first AcceptEx fails synchronously with transient WSAECONNRESET");
        Assert::AreEqual(size_t{0}, CountOccurrences(initStderr, "AcceptEx failed"),
            L"posting must not duplicate-log synchronous WSAECONNRESET before delivery");

        const uint32_t totalCalls = g_syncErrorAcceptExCalls.load(std::memory_order_acquire);
        Assert::IsTrue(totalCalls >= c_pendedAcceptRequests + 1,
            wil::str_printf<std::wstring>(
                L"transient synchronous WSAECONNRESET must repost immediately (expected >= %u AcceptEx calls, got %u)",
                c_pendedAcceptRequests + 1, totalCalls).c_str());

        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = 1;
        tracker->m_expectedCloses = 1;
        ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            ctsTraffic::ctsAcceptEx(weakSocket);
            if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
            {
                tracker->m_allSubmitted.SetEvent();
            }
        };
        ctsConfig::g_configSettings->ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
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
        ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
            if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
            {
                tracker->m_allClosed.SetEvent();
            }
        };

        std::string output;
        const auto deliveryStderr = CaptureStderr([&tracker, &output]() {
            output = CaptureStdout([&tracker]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto clearStates = wil::scope_exit([&states]() noexcept {
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsAcceptEx waiter did not submit");
                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"ctsAcceptEx must immediately deliver queued synchronous WSAECONNRESET failure to ctsSocket");
                states.clear();
            });
        });

        {
            const auto lock = std::scoped_lock(tracker->m_lock);
            Assert::AreEqual(0u, tracker->m_acceptedCount,
                L"failed synchronous AcceptEx must not invoke ConnectFunction");
        }
        Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 10054:"),
            L"ctsAcceptEx must complete ctsSocket with WSAECONNRESET (10054) matching the async path");
        Assert::AreEqual(size_t{1}, CountOccurrences(deliveryStderr, "AcceptEx failed (10054)"),
            L"synchronous WSAECONNRESET must log PrintErrorIfFailed exactly once at delivery");
        Assert::AreEqual(size_t{1}, CountOccurrences(initStderr + deliveryStderr, "AcceptEx failed"),
            L"single synchronous WSAECONNRESET must produce exactly one 'AcceptEx failed' log across init and delivery");

        ctsTraffic::ShutdownAcceptEx();
        Assert::AreEqual(0, TryBindLoopbackPort(port),
            L"ShutdownAcceptEx must cancel and drain all real AcceptEx IRPs and release the listening port");
    }

    TEST_METHOD(AcceptEx_SyncNonTransientErrorReportsFailureOnceAndRetriesAfterBackoff)
    {
        ScopedSimpleAcceptEnv env;

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        auto* const winsockTable = const_cast<wil::network::WINSOCK_EXTENSION_FUNCTION_TABLE*>(
            ctsConfig::g_configSettings->winsockFunctions.operator->());
        Assert::IsNotNull(winsockTable, L"winsock extension function table must be available");
        Assert::IsNotNull(winsockTable->AcceptEx, L"AcceptEx extension pointer must be loaded");

        // Declare restoreHook BEFORE shutdownAcceptEx so stack unwinding always drains
        // ShutdownAcceptEx() (canceling all real AcceptEx IRPs) before restoring the hook.
        const LPFN_ACCEPTEX savedAcceptEx = winsockTable->AcceptEx;
        g_syncErrorRealAcceptEx = savedAcceptEx;
        g_syncErrorFirstCallError = static_cast<DWORD>(WSAEINVAL);
        g_syncErrorAcceptExCalls.store(0, std::memory_order_release);
        winsockTable->AcceptEx = InjectSyncErrorOnFirstAcceptEx;
        const auto restoreHook = wil::scope_exit([winsockTable, savedAcceptEx]() noexcept {
            winsockTable->AcceptEx = savedAcceptEx;
            g_syncErrorRealAcceptEx = nullptr;
            g_syncErrorFirstCallError = NO_ERROR;
            g_syncErrorAcceptExCalls.store(0, std::memory_order_release);
        });
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        constexpr uint32_t c_pendedAcceptRequests = 100;
        Assert::IsFalse(ctsConfig::ShutdownCalled(), L"PrintErrorIfFailed requires process status Running");
        const auto verbosity = ctsConfig::ConsoleVerbosity();
        Assert::IsTrue(verbosity == 2u || verbosity >= 4u,
            L"PrintErrorIfFailed requires error-logging ConsoleVerbosity to observe stderr");

        DWORD initError = NO_ERROR;
        const auto initStderr = CaptureStderr([&initError]() {
            initError = ctsTraffic::InitializeAcceptEx();
        });
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), initError,
            L"InitializeAcceptEx must succeed when first AcceptEx fails synchronously with non-transient WSAEINVAL");
        Assert::AreEqual(size_t{0}, CountOccurrences(initStderr, "AcceptEx failed"),
            L"posting must not duplicate-log synchronous WSAEINVAL before delivery");

        const uint32_t totalCalls = g_syncErrorAcceptExCalls.load(std::memory_order_acquire);
        Assert::AreEqual(1u, totalCalls,
            L"non-transient synchronous WSAEINVAL must block the listener for backoff instead of posting more");

        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = 1;
        tracker->m_expectedCloses = 1;
        ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            ctsTraffic::ctsAcceptEx(weakSocket);
            if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
            {
                tracker->m_allSubmitted.SetEvent();
            }
        };
        ctsConfig::g_configSettings->ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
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
        ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
            if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
            {
                tracker->m_allClosed.SetEvent();
            }
        };

        std::string output;
        const auto deliveryStderr = CaptureStderr([&tracker, &output]() {
            output = CaptureStdout([&tracker]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto clearStates = wil::scope_exit([&states]() noexcept {
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsAcceptEx waiter did not submit");
                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"ctsAcceptEx must immediately deliver queued synchronous WSAEINVAL failure to ctsSocket");
                states.clear();
            });
        });

        {
            const auto lock = std::scoped_lock(tracker->m_lock);
            Assert::AreEqual(0u, tracker->m_acceptedCount,
                L"failed synchronous AcceptEx must not invoke ConnectFunction");
        }
        Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 10022:"),
            L"ctsAcceptEx must complete ctsSocket with WSAEINVAL (10022) matching the async path");
        Assert::AreEqual(size_t{1}, CountOccurrences(deliveryStderr, "AcceptEx failed (10022)"),
            L"synchronous WSAEINVAL must log PrintErrorIfFailed exactly once at delivery");
        Assert::AreEqual(size_t{1}, CountOccurrences(initStderr + deliveryStderr, "AcceptEx failed"),
            L"single synchronous WSAEINVAL must produce exactly one 'AcceptEx failed' log across init and delivery");

        // After the backoff expires the listener must replenish to the full target and accept connections.
        const uint32_t replenished = WaitForAtLeast(g_syncErrorAcceptExCalls, c_pendedAcceptRequests + 1, 5000);
        Assert::IsTrue(replenished >= c_pendedAcceptRequests + 1,
            wil::str_printf<std::wstring>(
                L"listener must replenish after backoff (expected >= %u AcceptEx calls, got %u)",
                c_pendedAcceptRequests + 1, replenished).c_str());
        Assert::AreEqual(1u, AcceptOneConnectionPerPortViaAcceptEx({port}, 0, 5000),
            L"listener must accept a real connection after recovering from a non-transient AcceptEx failure");
        Assert::AreEqual(0, TryBindLoopbackPort(port),
            L"ShutdownAcceptEx must cancel and drain all remaining real AcceptEx IRPs and release the listening port");
    }

    // Repeated non-transient synchronous AcceptEx failures must back off (bounded retry rate), report each
    // failure exactly once, and never permanently reduce accept capacity.
    TEST_METHOD(AcceptEx_RepeatedSyncNonTransientErrorsBackOffAndRecoverFullCapacity)
    {
        ScopedSimpleAcceptEnv env;

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        auto* const winsockTable = const_cast<wil::network::WINSOCK_EXTENSION_FUNCTION_TABLE*>(
            ctsConfig::g_configSettings->winsockFunctions.operator->());
        Assert::IsNotNull(winsockTable, L"winsock extension function table must be available");
        Assert::IsNotNull(winsockTable->AcceptEx, L"AcceptEx extension pointer must be loaded");

        // backoff before each retry: 100 + 200 + 400 ms -> the 4th failure occurs about 700 ms after Init
        constexpr uint32_t c_failCount = 4;
        constexpr uint32_t c_pendedAcceptRequests = 100;
        const LPFN_ACCEPTEX savedAcceptEx = winsockTable->AcceptEx;
        g_syncErrorRealAcceptEx = savedAcceptEx;
        g_syncErrorFirstCallError = static_cast<DWORD>(WSAEINVAL);
        g_syncErrorFailCount = c_failCount;
        g_syncErrorAcceptExCalls.store(0, std::memory_order_release);
        winsockTable->AcceptEx = InjectSyncErrorOnFirstAcceptEx;
        // Declare restoreHook BEFORE shutdownAcceptEx so unwinding drains AcceptEx before restoring the hook.
        const auto restoreHook = wil::scope_exit([winsockTable, savedAcceptEx]() noexcept {
            winsockTable->AcceptEx = savedAcceptEx;
            g_syncErrorRealAcceptEx = nullptr;
            g_syncErrorFirstCallError = NO_ERROR;
            g_syncErrorFailCount = 1;
            g_syncErrorAcceptExCalls.store(0, std::memory_order_release);
        });
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        const ULONGLONG startTick = GetTickCount64();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());

        // Not yet failed c_failCount times: the retries are paced by the backoff, not a hot loop.
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        Assert::AreEqual(1u, g_syncErrorAcceptExCalls.load(std::memory_order_acquire),
            L"a non-transient failure must not be retried before its backoff expires");

        const uint32_t replenished = WaitForAtLeast(g_syncErrorAcceptExCalls, c_failCount + c_pendedAcceptRequests, 10000);
        const ULONGLONG elapsedMs = GetTickCount64() - startTick;
        Assert::IsTrue(replenished >= c_failCount + c_pendedAcceptRequests,
            wil::str_printf<std::wstring>(
                L"listener must replenish after repeated failures (expected >= %u AcceptEx calls, got %u)",
                c_failCount + c_pendedAcceptRequests, replenished).c_str());
        Assert::IsTrue(elapsedMs >= 600,
            wil::str_printf<std::wstring>(
                L"repeated failures must back off exponentially (recovered after only %llu ms)", elapsedMs).c_str());

        // The c_failCount failures are queued for delivery ahead of the real connection.
        Assert::AreEqual(1u, AcceptOneConnectionPerPortViaAcceptEx({port}, c_failCount, 5000),
            L"listener must accept a real connection after repeated non-transient AcceptEx failures");
        Assert::AreEqual(0, TryBindLoopbackPort(port), L"ShutdownAcceptEx must release the listening port");
    }

    // Persistent synchronous *transient* AcceptEx failures must not spin: after 100 consecutive failures
    // without a usable accepted connection the listener backs off, then recovers full capacity, and every
    // queued failure is still delivered ahead of the real connection.
    TEST_METHOD(AcceptEx_PersistentSyncTransientErrorsArePacedAndRecoverFullCapacity)
    {
        ScopedSimpleAcceptEnv env;

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        auto* const winsockTable = const_cast<wil::network::WINSOCK_EXTENSION_FUNCTION_TABLE*>(
            ctsConfig::g_configSettings->winsockFunctions.operator->());
        Assert::IsNotNull(winsockTable, L"winsock extension function table must be available");
        Assert::IsNotNull(winsockTable->AcceptEx, L"AcceptEx extension pointer must be loaded");

        // c_maxConsecutiveFailuresBeforeBackoff (100) failures at Init, then one more after the first
        // 100 ms backoff, then a 200 ms backoff before posting succeeds.
        constexpr uint32_t c_pendedAcceptRequests = 100;
        constexpr uint32_t c_failCount = c_pendedAcceptRequests + 1;
        const LPFN_ACCEPTEX savedAcceptEx = winsockTable->AcceptEx;
        g_syncErrorRealAcceptEx = savedAcceptEx;
        g_syncErrorFirstCallError = static_cast<DWORD>(WSAECONNRESET);
        g_syncErrorFailCount = c_failCount;
        g_syncErrorAcceptExCalls.store(0, std::memory_order_release);
        winsockTable->AcceptEx = InjectSyncErrorOnFirstAcceptEx;
        // Declare restoreHook BEFORE shutdownAcceptEx so unwinding drains AcceptEx before restoring the hook.
        const auto restoreHook = wil::scope_exit([winsockTable, savedAcceptEx]() noexcept {
            winsockTable->AcceptEx = savedAcceptEx;
            g_syncErrorRealAcceptEx = nullptr;
            g_syncErrorFirstCallError = NO_ERROR;
            g_syncErrorFailCount = 1;
            g_syncErrorAcceptExCalls.store(0, std::memory_order_release);
        });
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        const ULONGLONG startTick = GetTickCount64();
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx());

        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        Assert::AreEqual(c_pendedAcceptRequests, g_syncErrorAcceptExCalls.load(std::memory_order_acquire),
            L"persistent transient failures must stop after 100 consecutive failures (backoff), not hot-loop");

        const uint32_t replenished = WaitForAtLeast(g_syncErrorAcceptExCalls, c_failCount + c_pendedAcceptRequests, 10000);
        const ULONGLONG elapsedMs = GetTickCount64() - startTick;
        Assert::IsTrue(replenished >= c_failCount + c_pendedAcceptRequests,
            wil::str_printf<std::wstring>(
                L"listener must replenish after paced transient failures (expected >= %u AcceptEx calls, got %u)",
                c_failCount + c_pendedAcceptRequests, replenished).c_str());
        Assert::IsTrue(elapsedMs >= 250,
            wil::str_printf<std::wstring>(
                L"transient failures must back off 100 ms then 200 ms (recovered after only %llu ms)", elapsedMs).c_str());

        // all c_failCount failures are queued (they do not consume accepted-connection headroom) ahead of the real one
        Assert::AreEqual(1u, AcceptOneConnectionPerPortViaAcceptEx({port}, c_failCount, 10000),
            L"listener must accept a real connection after persistent transient AcceptEx failures");
        Assert::AreEqual(0, TryBindLoopbackPort(port), L"ShutdownAcceptEx must release the listening port");
    }

    TEST_METHOD(AcceptEx_UpdateAcceptContextFailureLogsOnceWithExactApiNameOffLock)
    {
        ScopedSimpleAcceptEnv env;

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};
        ctsConfig::g_configSettings->Options = ctsConfig::OptionType::HandleInlineIocp;

        auto* const winsockTable = const_cast<wil::network::WINSOCK_EXTENSION_FUNCTION_TABLE*>(
            ctsConfig::g_configSettings->winsockFunctions.operator->());
        Assert::IsNotNull(winsockTable, L"winsock extension function table must be available");
        Assert::IsNotNull(winsockTable->AcceptEx, L"AcceptEx extension pointer must be loaded");

        // Declare restoreHook BEFORE shutdownAcceptEx so stack unwinding always drains
        // ShutdownAcceptEx() (canceling all real AcceptEx IRPs) before restoring the hook.
        const LPFN_ACCEPTEX savedAcceptEx = winsockTable->AcceptEx;
        g_inlineNoAcceptRealAcceptEx = savedAcceptEx;
        g_inlineNoAcceptCalls.store(0, std::memory_order_release);
        winsockTable->AcceptEx = InjectInlineSuccessWithoutAcceptOnFirstAcceptEx;
        const auto restoreHook = wil::scope_exit([winsockTable, savedAcceptEx]() noexcept {
            winsockTable->AcceptEx = savedAcceptEx;
            g_inlineNoAcceptRealAcceptEx = nullptr;
            g_inlineNoAcceptCalls.store(0, std::memory_order_release);
        });
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        constexpr uint32_t c_pendedAcceptRequests = 100;
        Assert::IsFalse(ctsConfig::ShutdownCalled(), L"PrintErrorIfFailed requires process status Running");
        const auto verbosity = ctsConfig::ConsoleVerbosity();
        Assert::IsTrue(verbosity == 2u || verbosity >= 4u,
            L"PrintErrorIfFailed requires error-logging ConsoleVerbosity to observe stderr");

        DWORD initError = NO_ERROR;
        const auto initStderr = CaptureStderr([&initError]() {
            initError = ctsTraffic::InitializeAcceptEx();
        });
        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), initError,
            L"InitializeAcceptEx must succeed when first AcceptEx fails setsockopt(SO_UPDATE_ACCEPT_CONTEXT)");
        Assert::AreEqual(size_t{0}, CountOccurrences(initStderr, "setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failed"),
            L"GetAcceptedSocket must not log setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failure under m_lock/m_ioLock");
        Assert::AreEqual(size_t{0}, CountOccurrences(initStderr, "AcceptEx failed"),
            L"InitializeAcceptEx must not emit AcceptEx failed on setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failure");

        const uint32_t totalCalls = g_inlineNoAcceptCalls.load(std::memory_order_acquire);
        Assert::IsTrue(totalCalls >= c_pendedAcceptRequests + 1,
            wil::str_printf<std::wstring>(
                L"posting must continue after an inline completion fails setsockopt (expected >= %u AcceptEx calls, got %u)",
                c_pendedAcceptRequests + 1, totalCalls).c_str());

        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = 1;
        tracker->m_expectedCloses = 1;
        ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            ctsTraffic::ctsAcceptEx(weakSocket);
            if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
            {
                tracker->m_allSubmitted.SetEvent();
            }
        };
        ctsConfig::g_configSettings->ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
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
        ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
            if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
            {
                tracker->m_allClosed.SetEvent();
            }
        };

        std::string output;
        const auto deliveryStderr = CaptureStderr([&tracker, &output]() {
            output = CaptureStdout([&tracker]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto clearStates = wil::scope_exit([&states]() noexcept {
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsAcceptEx waiter did not submit");
                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"ctsAcceptEx must deliver queued setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failure to ctsSocket");
                states.clear();
            });
        });

        {
            const auto lock = std::scoped_lock(tracker->m_lock);
            Assert::AreEqual(0u, tracker->m_acceptedCount,
                L"failed setsockopt(SO_UPDATE_ACCEPT_CONTEXT) must not invoke ConnectFunction");
        }
        Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 10057:"),
            L"ctsAcceptEx must complete ctsSocket with WSAENOTCONN (10057) from setsockopt(SO_UPDATE_ACCEPT_CONTEXT)");
        Assert::AreEqual(
            size_t{1},
            CountOccurrences(deliveryStderr, "setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failed (10057)"),
            L"setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failure must log exact API name and WSAENOTCONN once at delivery");
        Assert::AreEqual(
            size_t{1},
            CountOccurrences(initStderr + deliveryStderr, "setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failed"),
            L"setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failure must log exactly once across init and delivery");
        Assert::AreEqual(
            size_t{0},
            CountOccurrences(initStderr + deliveryStderr, "AcceptEx failed"),
            L"setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failure must preserve m_errorFunction and never log 'AcceptEx failed'");

        ctsTraffic::ShutdownAcceptEx();
        Assert::AreEqual(0, TryBindLoopbackPort(port),
            L"ShutdownAcceptEx must cancel and drain all real AcceptEx IRPs and release the listening port");
    }

    TEST_METHOD(AcceptEx_AsyncOverlappedFailureDoesNotLogUnderLockAndLogsOnceAtQueuedDelivery)
    {
        ScopedSimpleAcceptEnv env;

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        auto* const winsockTable = const_cast<wil::network::WINSOCK_EXTENSION_FUNCTION_TABLE*>(
            ctsConfig::g_configSettings->winsockFunctions.operator->());
        Assert::IsNotNull(winsockTable, L"winsock extension function table must be available");
        Assert::IsNotNull(winsockTable->AcceptEx, L"AcceptEx extension pointer must be loaded");

        constexpr uint32_t c_pendedAcceptRequests = 100;
        // Declare repostedEvent BEFORE restoreHook and shutdownAcceptEx so teardown always drains
        // ShutdownAcceptEx() and clears globals before closing the event handle (SQ4).
        wil::unique_event repostedEvent{wil::EventOptions::ManualReset};

        const LPFN_ACCEPTEX savedAcceptEx = winsockTable->AcceptEx;
        g_asyncCancelRealAcceptEx = savedAcceptEx;
        g_asyncCancelAcceptExCalls.store(0, std::memory_order_release);
        g_asyncCancelListenSocket = INVALID_SOCKET;
        g_asyncCancelOverlapped = nullptr;
        g_asyncCancelRepostTriggerIndex = c_pendedAcceptRequests;
        g_asyncCancelRepostedEvent.store(repostedEvent.get(), std::memory_order_release);
        winsockTable->AcceptEx = RecordFirstPendingAcceptExAndSignalRepost;
        const auto restoreHook = wil::scope_exit([winsockTable, savedAcceptEx]() noexcept {
            winsockTable->AcceptEx = savedAcceptEx;
            g_asyncCancelRepostedEvent.store(nullptr, std::memory_order_release);
            g_asyncCancelRepostTriggerIndex = 0;
            g_asyncCancelOverlapped = nullptr;
            g_asyncCancelListenSocket = INVALID_SOCKET;
            g_asyncCancelRealAcceptEx = nullptr;
            g_asyncCancelAcceptExCalls.store(0, std::memory_order_release);
        });
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        Assert::IsFalse(ctsConfig::ShutdownCalled(), L"PrintErrorIfFailed requires process status Running");
        const auto verbosity = ctsConfig::ConsoleVerbosity();
        Assert::IsTrue(verbosity == 2u || verbosity >= 4u,
            L"PrintErrorIfFailed requires error-logging ConsoleVerbosity to observe stderr");

        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx(),
            L"InitializeAcceptEx must succeed and post the initial AcceptEx calls");
        const SOCKET listenSocket = g_asyncCancelListenSocket;
        OVERLAPPED* const overlapped = g_asyncCancelOverlapped;
        Assert::IsTrue(listenSocket != INVALID_SOCKET, L"the first AcceptEx must have recorded its listen socket");
        Assert::IsNotNull(overlapped, L"the first AcceptEx must have recorded its pending OVERLAPPED*");

        // Cancel only the first pending AcceptEx IRP while no ctsSocket waiter is pended.
        // Waiting for repostedEvent (the completion callback reposts after delivering the failure)
        // proves GetAcceptedSocket() ran to completion without logging under m_lock/m_ioLock.
        const auto cancelStderr = CaptureStderr([&repostedEvent, listenSocket, overlapped]() {
            Assert::IsTrue(
                !!CancelIoEx(reinterpret_cast<HANDLE>(listenSocket), overlapped),
                L"CancelIoEx must cancel the first pending AcceptEx IRP");
            Assert::IsTrue(
                repostedEvent.wait(5000),
                L"the AcceptEx completion callback must process the canceled request and repost");
        });
        Assert::AreEqual(size_t{0}, CountOccurrences(cancelStderr, "AcceptEx failed"),
            L"GetAcceptedSocket must not log async WSAGetOverlappedResult failure under m_lock/m_ioLock");

        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = 1;
        tracker->m_expectedCloses = 1;
        ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            ctsTraffic::ctsAcceptEx(weakSocket);
            if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
            {
                tracker->m_allSubmitted.SetEvent();
            }
        };
        ctsConfig::g_configSettings->ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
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
        ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
            if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
            {
                tracker->m_allClosed.SetEvent();
            }
        };

        std::string output;
        const auto deliveryStderr = CaptureStderr([&tracker, &output]() {
            output = CaptureStdout([&tracker]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto clearStates = wil::scope_exit([&states]() noexcept {
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsAcceptEx waiter did not submit");
                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"ctsAcceptEx must deliver queued async ERROR_OPERATION_ABORTED failure to ctsSocket");
                states.clear();
            });
        });

        {
            const auto lock = std::scoped_lock(tracker->m_lock);
            Assert::AreEqual(0u, tracker->m_acceptedCount,
                L"failed async AcceptEx must not invoke ConnectFunction");
        }
        Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 995:"),
            L"ctsAcceptEx must complete ctsSocket with ERROR_OPERATION_ABORTED (995)");
        Assert::AreEqual(size_t{1}, CountOccurrences(deliveryStderr, "AcceptEx failed (995)"),
            L"queued async AcceptEx failure must log 'AcceptEx failed (995)' exactly once at delivery");
        Assert::AreEqual(size_t{1}, CountOccurrences(cancelStderr + deliveryStderr, "AcceptEx failed"),
            L"single async AcceptEx failure must log 'AcceptEx failed' exactly once across completion and delivery");

        ctsTraffic::ShutdownAcceptEx();
        Assert::AreEqual(0, TryBindLoopbackPort(port),
            L"ShutdownAcceptEx must cancel and drain all real AcceptEx IRPs and release the listening port");
    }

    TEST_METHOD(AcceptEx_AsyncOverlappedFailureLogsOnceWhenDeliveredToPendedWaiter)
    {
        ScopedSimpleAcceptEnv env;

        uint16_t port = 0;
        {
            const auto probe = BindLoopbackPort();
            port = probe.m_port;
        }
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        auto* const winsockTable = const_cast<wil::network::WINSOCK_EXTENSION_FUNCTION_TABLE*>(
            ctsConfig::g_configSettings->winsockFunctions.operator->());
        Assert::IsNotNull(winsockTable, L"winsock extension function table must be available");
        Assert::IsNotNull(winsockTable->AcceptEx, L"AcceptEx extension pointer must be loaded");

        constexpr uint32_t c_pendedAcceptRequests = 100;
        // Declare repostedEvent BEFORE restoreHook and shutdownAcceptEx so teardown always drains
        // ShutdownAcceptEx() and clears globals before closing the event handle (SQ4).
        wil::unique_event repostedEvent{wil::EventOptions::ManualReset};

        const LPFN_ACCEPTEX savedAcceptEx = winsockTable->AcceptEx;
        g_asyncCancelRealAcceptEx = savedAcceptEx;
        g_asyncCancelAcceptExCalls.store(0, std::memory_order_release);
        g_asyncCancelListenSocket = INVALID_SOCKET;
        g_asyncCancelOverlapped = nullptr;
        g_asyncCancelRepostTriggerIndex = c_pendedAcceptRequests;
        g_asyncCancelRepostedEvent.store(repostedEvent.get(), std::memory_order_release);
        winsockTable->AcceptEx = RecordFirstPendingAcceptExAndSignalRepost;
        const auto restoreHook = wil::scope_exit([winsockTable, savedAcceptEx]() noexcept {
            winsockTable->AcceptEx = savedAcceptEx;
            g_asyncCancelRepostedEvent.store(nullptr, std::memory_order_release);
            g_asyncCancelRepostTriggerIndex = 0;
            g_asyncCancelOverlapped = nullptr;
            g_asyncCancelListenSocket = INVALID_SOCKET;
            g_asyncCancelRealAcceptEx = nullptr;
            g_asyncCancelAcceptExCalls.store(0, std::memory_order_release);
        });
        const auto shutdownAcceptEx = wil::scope_exit([]() noexcept {
            ctsTraffic::ShutdownAcceptEx();
        });

        Assert::IsFalse(ctsConfig::ShutdownCalled(), L"PrintErrorIfFailed requires process status Running");
        const auto verbosity = ctsConfig::ConsoleVerbosity();
        Assert::IsTrue(verbosity == 2u || verbosity >= 4u,
            L"PrintErrorIfFailed requires error-logging ConsoleVerbosity to observe stderr");

        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsTraffic::InitializeAcceptEx(),
            L"InitializeAcceptEx must succeed and post the initial AcceptEx calls");
        const SOCKET listenSocket = g_asyncCancelListenSocket;
        OVERLAPPED* const overlapped = g_asyncCancelOverlapped;
        Assert::IsTrue(listenSocket != INVALID_SOCKET, L"the first AcceptEx must have recorded its listen socket");
        Assert::IsNotNull(overlapped, L"the first AcceptEx must have recorded its pending OVERLAPPED*");

        const auto tracker = std::make_shared<SimpleAcceptTracker>();
        tracker->m_expectedSubmits = 1;
        tracker->m_expectedCloses = 1;
        ctsConfig::g_configSettings->CreateFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
            ctsTraffic::ctsAcceptEx(weakSocket);
            if (tracker->m_submittedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedSubmits)
            {
                tracker->m_allSubmitted.SetEvent();
            }
        };
        ctsConfig::g_configSettings->ConnectFunction = [tracker](std::weak_ptr<ctsSocket> weakSocket) noexcept {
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
        ctsConfig::g_configSettings->ClosingFunction = [tracker](std::weak_ptr<ctsSocket>) noexcept {
            if (tracker->m_closedCount.fetch_add(1, std::memory_order_acq_rel) + 1 == tracker->m_expectedCloses)
            {
                tracker->m_allClosed.SetEvent();
            }
        };

        // Pend a ctsSocket waiter BEFORE canceling the first AcceptEx so DeliverAcceptedConnection takes
        // the CompleteAcceptedSocket() delivery path rather than queueing in m_acceptedConnections.
        std::string output;
        const auto deliveryStderr = CaptureStderr([&tracker, &output, &repostedEvent, listenSocket, overlapped]() {
            output = CaptureStdout([&tracker, &repostedEvent, listenSocket, overlapped]() {
                std::vector<std::shared_ptr<ctsSocketState>> states;
                const auto clearStates = wil::scope_exit([&states]() noexcept {
                    states.clear();
                });

                states.push_back(std::make_shared<ctsSocketState>(std::weak_ptr<ctsSocketBroker>{}));
                states.back()->Start();

                Assert::IsTrue(tracker->m_allSubmitted.wait(5000), L"ctsAcceptEx waiter did not submit");
                Assert::IsTrue(
                    !!CancelIoEx(reinterpret_cast<HANDLE>(listenSocket), overlapped),
                    L"CancelIoEx must cancel the first pending AcceptEx IRP");
                Assert::IsTrue(tracker->m_allClosed.wait(5000),
                    L"CompleteAcceptedSocket must deliver async ERROR_OPERATION_ABORTED to pended ctsSocket waiter");
                Assert::IsTrue(repostedEvent.wait(5000),
                    L"the AcceptEx completion callback must repost after delivering the async failure");
                states.clear();
            });
        });

        {
            const auto lock = std::scoped_lock(tracker->m_lock);
            Assert::AreEqual(0u, tracker->m_acceptedCount,
                L"failed async AcceptEx delivered to pended waiter must not invoke ConnectFunction");
        }
        Assert::AreEqual(size_t{1}, CountOccurrences(output, "TCP connection failed with the error 995:"),
            L"CompleteAcceptedSocket must complete pended ctsSocket with ERROR_OPERATION_ABORTED (995)");
        Assert::AreEqual(size_t{1}, CountOccurrences(deliveryStderr, "AcceptEx failed (995)"),
            L"CompleteAcceptedSocket delivery of async AcceptEx failure must log 'AcceptEx failed (995)' once");
        Assert::AreEqual(size_t{1}, CountOccurrences(deliveryStderr, "AcceptEx failed"),
            L"single async AcceptEx failure delivered via CompleteAcceptedSocket must not double-log");

        ctsTraffic::ShutdownAcceptEx();
        Assert::AreEqual(0, TryBindLoopbackPort(port),
            L"ShutdownAcceptEx must cancel and drain all real AcceptEx IRPs and release the listening port");
    }

    TEST_METHOD(TimerAndMediaStreamProtocol_SingleTuQpfAndInlineConstexprStartString)
    {
        // Verify ctl::ctTimer::snap_qpf() returns a positive, consistent process-wide frequency.
        const int64_t qpf1 = ctl::ctTimer::snap_qpf();
        const int64_t qpf2 = ctl::ctTimer::snap_qpf();
        Assert::IsTrue(qpf1 > 0, L"ctl::ctTimer::snap_qpf() must return a positive frequency");
        Assert::AreEqual(qpf1, qpf2, L"ctl::ctTimer::snap_qpf() must return a stable frequency");

        LARGE_INTEGER osQpf{};
        Assert::IsTrue(!!QueryPerformanceFrequency(&osQpf));
        Assert::AreEqual(static_cast<int64_t>(osQpf.QuadPart), qpf1,
            L"ctl::ctTimer::snap_qpf() must match OS QueryPerformanceFrequency");

        // Verify g_udpDatagramStartString is inline constexpr with exact "START" value and length.
        static_assert(sizeof(ctsTraffic::g_udpDatagramStartString) == 6);
        static_assert(ctsTraffic::g_udpDatagramStartString[0] == 'S' &&
                      ctsTraffic::g_udpDatagramStartString[4] == 'T' &&
                      ctsTraffic::g_udpDatagramStartString[5] == '\0');
        Assert::AreEqual(0, std::strcmp(ctsTraffic::g_udpDatagramStartString, "START"));
    }

    TEST_METHOD(Timer_CrossTuSnapQpfUsesSingleExternalDefinitionAndMatchesOsFrequency)
    {
        LARGE_INTEGER osQpf{};
        Assert::IsTrue(!!QueryPerformanceFrequency(&osQpf));
        const auto expectedQpf = static_cast<int64_t>(osQpf.QuadPart);
        Assert::IsTrue(expectedQpf > 0);

        // Verify both translation units resolve to the exact same external-linkage function in ctTimer.cpp
        // (would fail if ctl::ctTimer::snap_qpf had internal/per-TU linkage).
        const SnapQpfFn localFn = &ctl::ctTimer::snap_qpf;
        const SnapQpfFn secondTuFn = ProbeSnapQpfAddressFromSecondTu();
        Assert::IsTrue(localFn == secondTuFn,
            L"ctl::ctTimer::snap_qpf must resolve to a single external-linkage definition across translation units");

        Assert::AreEqual(expectedQpf, ctl::ctTimer::snap_qpf(),
            L"ctl::ctTimer::snap_qpf() in primary TU must match OS QueryPerformanceFrequency");
        Assert::AreEqual(expectedQpf, ProbeSnapQpfFromSecondTu(),
            L"ctl::ctTimer::snap_qpf() in second TU must match OS QueryPerformanceFrequency");

        // Concurrent calls from both TUs must all observe the exact same frequency.
        constexpr size_t c_threads = 4;
        std::array<int64_t, c_threads> observed{};
        std::vector<std::thread> workers;
        workers.reserve(c_threads);
        const auto joinWorkers = wil::scope_exit([&workers]() noexcept {
            for (auto& t : workers)
            {
                if (t.joinable())
                {
                    t.join();
                }
            }
        });
        for (size_t i = 0; i < c_threads; ++i)
        {
            workers.emplace_back([&observed, i]() noexcept {
                observed[i] = ((i % 2) == 0) ? ctl::ctTimer::snap_qpf() : ProbeSnapQpfFromSecondTu();
            });
        }
        for (auto& t : workers)
        {
            t.join();
        }
        for (size_t i = 0; i < c_threads; ++i)
        {
            Assert::AreEqual(expectedQpf, observed[i],
                L"concurrent cross-TU ctl::ctTimer::snap_qpf() calls must all observe identical frequency");
        }
    }

    TEST_METHOD(IoPatternSharedBuffers_PerEpochInitSwitchesBetweenNonRioReadOnlyAndRioWritable)
    {
        ScopedConfigCleanup cleanup;
        // Clear any MediaStreamSettings::FrameSizeBytes left by earlier UDP tests in this process.
        Assert::IsTrue(MustStart(RoleProtocolArgs(false, true)));
        cleanup.m_usedUdp = true;
        ResetMediaStreamFrameSize();

        const bool hadConfigSettings = (ctsConfig::g_configSettings != nullptr);
        const DWORD savedSocketFlags = hadConfigSettings ? ctsConfig::g_configSettings->SocketFlags : 0u;
        const auto restoreFlags = wil::scope_exit([hadConfigSettings, savedSocketFlags]() noexcept {
            if (hadConfigSettings && ctsConfig::g_configSettings != nullptr)
            {
                ctsConfig::g_configSettings->SocketFlags = savedSocketFlags;
            }
        });

        WSADATA wsa{};
        Assert::AreEqual(0, WSAStartup(WINSOCK_VERSION, &wsa), L"fixture: WSAStartup failed");
        const auto wsaCleanup = wil::scope_exit([]() noexcept {
            WSACleanup();
        });

        // Epoch 1: Non-RIO (IOCP) -> sender shared buffer must be protected PAGE_READONLY.
        if (ctsConfig::g_configSettings != nullptr)
        {
            WI_ClearFlag(ctsConfig::g_configSettings->SocketFlags, WSA_FLAG_REGISTERED_IO);
        }
        Assert::IsTrue(
            StartupWith({L"-Target:127.0.0.1", L"-Io:iocp", L"-Pattern:push",
                L"-Transfer:[4096,4096]", L"-Buffer:[4096,4096]", L"-RateLimit:[-1,-1]"}),
            L"Epoch 1 StartupWith non-RIO config must succeed");
        Assert::AreEqual(0u, ctsConfig::g_configSettings->SocketFlags & WSA_FLAG_REGISTERED_IO);
        {
            const auto guard = ctsIoPatternSharedBuffersGuard::Initialize();
            const ctsIoPatternSharedBuffers buffers = ctsIoPatternAccessSharedBuffers();
            Assert::IsNotNull(buffers.m_sendBuffer);
            Assert::IsNotNull(buffers.m_receiveBuffer);
            Assert::AreEqual(4096u, buffers.m_maxBufferSize);

            MEMORY_BASIC_INFORMATION mbi{};
            Assert::AreNotEqual<size_t>(0, VirtualQuery(buffers.m_sendBuffer, &mbi, sizeof(mbi)));
            Assert::AreEqual(static_cast<DWORD>(PAGE_READONLY), mbi.Protect,
                L"Non-RIO epoch must protect sender shared buffer as PAGE_READONLY");
        }

        // Epoch 2: RIO -> sender shared buffer must be writable (PAGE_READWRITE) without first-config lock-in.
        Assert::IsTrue(
            StartupWith({L"-Target:127.0.0.1", L"-Io:rioiocp", L"-Pattern:push",
                L"-Transfer:[8192,8192]", L"-Buffer:[8192,8192]", L"-RateLimit:[-1,-1]"}),
            L"Epoch 2 StartupWith RIO config must succeed");
        Assert::AreNotEqual(0u, ctsConfig::g_configSettings->SocketFlags & WSA_FLAG_REGISTERED_IO);
        {
            const auto guard = ctsIoPatternSharedBuffersGuard::Initialize();
            const ctsIoPatternSharedBuffers buffers = ctsIoPatternAccessSharedBuffers();
            Assert::IsNotNull(buffers.m_sendBuffer);
            Assert::IsNotNull(buffers.m_receiveBuffer);
            Assert::AreEqual(8192u, buffers.m_maxBufferSize);

            MEMORY_BASIC_INFORMATION mbi{};
            Assert::AreNotEqual<size_t>(0, VirtualQuery(buffers.m_sendBuffer, &mbi, sizeof(mbi)));
            Assert::AreEqual(static_cast<DWORD>(PAGE_READWRITE), mbi.Protect,
                L"RIO epoch must keep sender shared buffer writable (PAGE_READWRITE)");
        }

        // Epoch 3: Switching back to non-RIO via explicit Initialize/Shutdown restores PAGE_READONLY.
        WI_ClearFlag(ctsConfig::g_configSettings->SocketFlags, WSA_FLAG_REGISTERED_IO);
        Assert::IsTrue(
            StartupWith({L"-Target:127.0.0.1", L"-Io:iocp", L"-Pattern:push",
                L"-Transfer:[2048,2048]", L"-Buffer:[2048,2048]", L"-RateLimit:[-1,-1]"}),
            L"Epoch 3 StartupWith non-RIO config must succeed");
        Assert::AreEqual(0u, ctsConfig::g_configSettings->SocketFlags & WSA_FLAG_REGISTERED_IO);
        InitializeIoPatternSharedBuffers();
        const auto shutdownBuffers = wil::scope_exit([]() noexcept {
            ShutdownIoPatternSharedBuffers();
        });
        const ctsIoPatternSharedBuffers epoch3Buffers = ctsIoPatternAccessSharedBuffers();
        Assert::AreEqual(2048u, epoch3Buffers.m_maxBufferSize);
        MEMORY_BASIC_INFORMATION mbi3{};
        Assert::AreNotEqual<size_t>(0, VirtualQuery(epoch3Buffers.m_sendBuffer, &mbi3, sizeof(mbi3)));
        Assert::AreEqual(static_cast<DWORD>(PAGE_READONLY), mbi3.Protect,
            L"Subsequent non-RIO epoch must restore PAGE_READONLY protection");
    }

    TEST_METHOD(Config_CleanupAfterStartupAndShutdownResetsStateForSubsequentStartup)
    {
        ScopedConfigCleanup cleanup;
        Assert::IsTrue(MustStart(RoleProtocolArgs(false, true)));
        cleanup.m_usedUdp = true;
        ResetMediaStreamFrameSize();

        Assert::IsTrue(
            StartupWith({L"-Target:127.0.0.1", L"-Pattern:push",
                L"-Transfer:[4096,4096]", L"-Buffer:[4096,4096]", L"-RateLimit:[-1,-1]"}),
            L"First StartupWith must succeed");
        Assert::IsFalse(ctsConfig::ShutdownCalled(), L"Fresh Startup must report ShutdownCalled() == false");

        ctsConfig::Shutdown(ctsConfig::ExitProcessType::Normal);
        Assert::IsTrue(ctsConfig::ShutdownCalled(), L"Shutdown(Normal) must set ShutdownCalled() == true");

        ctsConfig::Cleanup();
        ctsConfig::Cleanup(); // idempotent

        // Subsequent Startup() must succeed cleanly and reset g_processStatus back to Running.
        Assert::IsTrue(
            StartupWith({L"-Target:127.0.0.1", L"-Pattern:pull",
                L"-Transfer:[8192,8192]", L"-Buffer:[8192,8192]", L"-RateLimit:[-1,-1]"}),
            L"Second StartupWith after Shutdown + Cleanup must succeed");
        Assert::IsFalse(ctsConfig::ShutdownCalled(),
            L"Subsequent Startup() after Cleanup() must reset g_processStatus to Running");
        Assert::AreEqual(static_cast<uint8_t>(ctsConfig::IoPatternType::Pull),
            static_cast<uint8_t>(ctsConfig::g_configSettings->IoPattern));
    }

    TEST_METHOD(Config_RegisterConsoleCtrlHandlerAndCleanupAcrossEpochsIsIdempotent)
    {
        ScopedConfigCleanup cleanup;
        const auto ensureCleanup = wil::scope_exit([]() noexcept {
            ctsConfig::Cleanup();
        });

        // Epoch 1: Startup -> RegisterConsoleCtrlHandler (idempotent duplicate) -> Cleanup (idempotent duplicate).
        Assert::IsTrue(
            StartupWith({L"-Target:127.0.0.1", L"-Pattern:push",
                L"-Transfer:[4096,4096]", L"-Buffer:[4096,4096]", L"-RateLimit:[-1,-1]"}),
            L"Epoch 1 StartupWith must succeed");
        Assert::IsNotNull(ctsConfig::g_configSettings->CtrlCHandle,
            L"Epoch 1 Startup must initialize CtrlCHandle");
        Assert::IsFalse(ctsConfig::ShutdownCalled(),
            L"Epoch 1 Startup must report ShutdownCalled() == false");

        ctsConfig::RegisterConsoleCtrlHandler();
        ctsConfig::RegisterConsoleCtrlHandler(); // duplicate registration is idempotent

        ctsConfig::Cleanup();
        Assert::IsNull(ctsConfig::g_configSettings->CtrlCHandle,
            L"Epoch 1 Cleanup must clear CtrlCHandle");
        ctsConfig::Cleanup(); // duplicate cleanup is idempotent
        Assert::IsNull(ctsConfig::g_configSettings->CtrlCHandle,
            L"Duplicate Epoch 1 Cleanup must leave CtrlCHandle cleared");

        // Epoch 2: Subsequent Startup -> RegisterConsoleCtrlHandler (idempotent duplicate) -> Cleanup (idempotent duplicate).
        Assert::IsTrue(
            StartupWith({L"-Target:127.0.0.1", L"-Pattern:pull",
                L"-Transfer:[8192,8192]", L"-Buffer:[8192,8192]", L"-RateLimit:[-1,-1]"}),
            L"Epoch 2 StartupWith after Cleanup must succeed");
        Assert::IsNotNull(ctsConfig::g_configSettings->CtrlCHandle,
            L"Epoch 2 Startup must recreate CtrlCHandle");
        Assert::IsFalse(ctsConfig::ShutdownCalled(),
            L"Epoch 2 Startup must reset ShutdownCalled() to false");

        ctsConfig::RegisterConsoleCtrlHandler();
        ctsConfig::RegisterConsoleCtrlHandler(); // duplicate registration in second epoch is idempotent

        ctsConfig::Cleanup();
        Assert::IsNull(ctsConfig::g_configSettings->CtrlCHandle,
            L"Epoch 2 Cleanup must clear CtrlCHandle");
        ctsConfig::Cleanup(); // duplicate cleanup in second epoch is idempotent
        Assert::IsNull(ctsConfig::g_configSettings->CtrlCHandle,
            L"Duplicate Epoch 2 Cleanup must leave CtrlCHandle cleared");
    }

    CTS_STRESS_TEST_METHOD(Config_ConcurrentMultiThreadRngSamplingProducesInRangeValuesWithoutRace)
    {
        ScopedConfigCleanup cleanup;
        Assert::IsTrue(MustStart(RoleProtocolArgs(false, true)));
        cleanup.m_usedUdp = true;
        ResetMediaStreamFrameSize();
        const auto resetRateLimit = wil::scope_exit([]() noexcept {
            try
            {
                (void)StartupWith({L"-Target:127.0.0.1", L"-Buffer:[65536,65536]", L"-Transfer:[65536,65536]", L"-RateLimit:[-1,-1]"});
            }
            catch (...)
            {
            }
        });

        constexpr uint32_t c_bufLow = 1024;
        constexpr uint32_t c_bufHigh = 8192;
        constexpr uint64_t c_xferLow = 16384;
        constexpr uint64_t c_xferHigh = 65536;
        constexpr int64_t c_rateLow = 10000;
        constexpr int64_t c_rateHigh = 50000;

        Assert::IsTrue(
            StartupWith({
                L"-Target:127.0.0.1",
                L"-Pattern:push",
                L"-Buffer:[1024,8192]",
                L"-Transfer:[16384,65536]",
                L"-RateLimit:[10000,50000]",
                L"-Shutdown:random",
            }),
            L"StartupWith randomized range config must succeed");

        constexpr size_t c_threadCount = 8;
        const size_t c_samplesPerThread = ctsUnitTest::StressIterations(2000);
        wil::unique_event startGate{wil::EventOptions::ManualReset};
        std::atomic<uint32_t> outOfRangeCount{0};
        std::atomic<uint32_t> gracefulCount{0};
        std::atomic<uint32_t> hardCount{0};

        std::vector<std::thread> workers;
        workers.reserve(c_threadCount);
        const auto joinWorkers = wil::scope_exit([&workers, &startGate]() noexcept {
            startGate.SetEvent();
            for (auto& t : workers)
            {
                if (t.joinable())
                {
                    t.join();
                }
            }
        });

        for (size_t i = 0; i < c_threadCount; ++i)
        {
            workers.emplace_back([&startGate, &outOfRangeCount, &gracefulCount, &hardCount, c_samplesPerThread]() noexcept {
                (void)startGate.wait(5000);
                for (size_t iter = 0; iter < c_samplesPerThread; ++iter)
                {
                    const uint32_t buf = ctsConfig::GetBufferSize();
                    const uint64_t xfer = ctsConfig::GetTransferSize();
                    const int64_t rate = ctsConfig::GetTcpBytesPerSecond();
                    const ctsConfig::TcpShutdownType shutdownType = ctsConfig::GetShutdownType();

                    if (buf < c_bufLow || buf > c_bufHigh ||
                        xfer < c_xferLow || xfer > c_xferHigh ||
                        rate < c_rateLow || rate > c_rateHigh)
                    {
                        outOfRangeCount.fetch_add(1, std::memory_order_acq_rel);
                    }

                    if (shutdownType == ctsConfig::TcpShutdownType::GracefulShutdown)
                    {
                        gracefulCount.fetch_add(1, std::memory_order_acq_rel);
                    }
                    else if (shutdownType == ctsConfig::TcpShutdownType::HardShutdown)
                    {
                        hardCount.fetch_add(1, std::memory_order_acq_rel);
                    }
                    else
                    {
                        outOfRangeCount.fetch_add(1, std::memory_order_acq_rel);
                    }
                }
            });
        }

        startGate.SetEvent();
        for (auto& t : workers)
        {
            t.join();
        }

        Assert::AreEqual(0u, outOfRangeCount.load(std::memory_order_acquire),
            L"Every concurrent RNG sample must stay strictly within configured [low, high] bounds");
        Assert::AreEqual(
            static_cast<uint32_t>(c_threadCount * c_samplesPerThread),
            gracefulCount.load(std::memory_order_acquire) + hardCount.load(std::memory_order_acquire),
            L"Every GetShutdownType() sample in random mode must return GracefulShutdown or HardShutdown");
    }

    TEST_METHOD(MediaStreamServer_AwaitingEndpointsDeduplicatesAndEnforcesCap)
    {
        ScopedSimpleAcceptEnv env;
        const bool savedEnableRecvSharding = ctsConfig::g_configSettings->EnableRecvSharding;
        const auto restoreMediaStream = wil::scope_exit([savedEnableRecvSharding]() noexcept {
            ctsMediaStreamServerImpl::Shutdown();
            if (ctsConfig::g_configSettings != nullptr)
            {
                ctsConfig::g_configSettings->EnableRecvSharding = savedEnableRecvSharding;
            }
        });

        uint16_t port = 0;
        {
            const auto probe = BindUdpLoopbackPort();
            port = probe.m_port;
        }

        ctsConfig::g_configSettings->Protocol = ctsConfig::ProtocolType::UDP;
        ctsConfig::g_configSettings->EnableRecvSharding = false;
        ctsConfig::g_configSettings->ListenAddresses = {{.Address = MakeLoopbackAddress(port), .RequireAck = true}};

        Assert::AreEqual(static_cast<DWORD>(NO_ERROR), ctsMediaStreamServerImpl::Initialize());
        const auto shutdownServer = wil::scope_exit([]() noexcept {
            ctsMediaStreamServerImpl::Shutdown();
        });

        const wil::network::socket_address localAddr = MakeLoopbackAddress(port);
        constexpr SOCKET c_dummySocket = static_cast<SOCKET>(1);
        constexpr uint16_t c_basePeerPort = 10000;
        constexpr size_t c_expectedCap = 4096;

        const auto baseDuplicates = ctsConfig::g_configSettings->UdpStatusDetails.m_duplicateFrames.GetValue();

        // 1. Insert first endpoint, then send a duplicate START for the same endpoint -> deduplicated.
        const wil::network::socket_address firstPeer = MakeLoopbackAddress(c_basePeerPort);
        ctsMediaStreamServerImpl::Start(c_dummySocket, localAddr, firstPeer);
        Assert::AreEqual(baseDuplicates, ctsConfig::g_configSettings->UdpStatusDetails.m_duplicateFrames.GetValue(),
            L"First unique awaiting endpoint must not be counted as a duplicate");

        ctsMediaStreamServerImpl::Start(c_dummySocket, localAddr, firstPeer);
        Assert::AreEqual(baseDuplicates + 1, ctsConfig::g_configSettings->UdpStatusDetails.m_duplicateFrames.GetValue(),
            L"Duplicate START for an existing awaiting endpoint must be deduplicated");

        // 2. Fill m_awaitingEndpoints to exact capacity (c_maxAwaitingEndpoints = 4096).
        for (size_t i = 1; i < c_expectedCap; ++i)
        {
            ctsMediaStreamServerImpl::Start(
                c_dummySocket, localAddr, MakeLoopbackAddress(static_cast<uint16_t>(c_basePeerPort + i)));
        }
        Assert::AreEqual(baseDuplicates + 1, ctsConfig::g_configSettings->UdpStatusDetails.m_duplicateFrames.GetValue(),
            L"Unique endpoints up to capacity 4096 must queue without triggering duplicate counting");

        // 3. Send 32 distinct endpoints past capacity -> must be dropped, NOT queued.
        const wil::network::socket_address overflowPeer =
            MakeLoopbackAddress(static_cast<uint16_t>(c_basePeerPort + c_expectedCap));
        for (size_t i = 0; i < 32; ++i)
        {
            ctsMediaStreamServerImpl::Start(
                c_dummySocket,
                localAddr,
                MakeLoopbackAddress(static_cast<uint16_t>(c_basePeerPort + c_expectedCap + i)));
        }
        Assert::AreEqual(baseDuplicates + 1, ctsConfig::g_configSettings->UdpStatusDetails.m_duplicateFrames.GetValue(),
            L"Endpoints beyond cap 4096 must be dropped cleanly");

        // Re-sending the dropped overflowPeer must NOT count as a duplicate (proves cap prevented insertion).
        ctsMediaStreamServerImpl::Start(c_dummySocket, localAddr, overflowPeer);
        Assert::AreEqual(baseDuplicates + 1, ctsConfig::g_configSettings->UdpStatusDetails.m_duplicateFrames.GetValue(),
            L"Dropped overflow endpoint must not reside in m_awaitingEndpoints");

        // Re-sending firstPeer (inserted before cap) MUST still count as a duplicate (proves 4096 entries retained).
        ctsMediaStreamServerImpl::Start(c_dummySocket, localAddr, firstPeer);
        Assert::AreEqual(baseDuplicates + 2, ctsConfig::g_configSettings->UdpStatusDetails.m_duplicateFrames.GetValue(),
            L"Existing endpoint admitted before cap must still be deduplicated");
    }
};
}
