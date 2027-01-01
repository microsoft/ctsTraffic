/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <atomic>
#include <chrono>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>

#include <windows.h>
#include "ctEtwReader.hpp"
#include "ctEtwRecord.hpp"
#include "ctPerformanceCounter.hpp"
#include "ctThreadIocp_shard.hpp"
#include "ctThreadIocp.hpp"
#include "ctThreadpoolQueue.hpp"
#include <vector>
#include <memory>
#include <functional>

// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>

#include "..\ctsStressSupport.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace std;

#if defined(_DEBUG)
// Entry point for the re-entrant drain() death test: the test launches
// `rundll32.exe <this dll>,ctsTestReentrantDrainChild` so the expected fail-fast kills only the child.
// cdecl keeps the export name undecorated on Win32; the process never returns from this function.
extern "C" __declspec(dllexport) void ctsTestReentrantDrainChild(HWND, HINSTANCE, LPSTR, int)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);

    WSADATA wsa;
    if (WSAStartup(WINSOCK_VERSION, &wsa) != 0)
    {
        ExitProcess(2);
    }

    const wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (!sock || ::bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0)
    {
        ExitProcess(3);
    }
    int addrLen = sizeof addr;
    getsockname(sock.get(), reinterpret_cast<sockaddr*>(&addr), &addrLen);

    ctl::ctThreadIocp iocp(sock.get());
    char buffer[16]{};
    WSABUF wbuf{ .len = sizeof buffer, .buf = buffer };
    DWORD flags = 0;
    OVERLAPPED* const ov = iocp.new_request([&iocp](OVERLAPPED*) noexcept {
        // the contract violation under test: waiting for this very callback to finish
        iocp.drain();
    });
    if (WSARecv(sock.get(), &wbuf, 1, nullptr, &flags, ov, nullptr) == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING)
    {
        iocp.cancel_request(ov);
        ExitProcess(4);
    }

    const wil::unique_socket sender(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
    sendto(sender.get(), "z", 1, 0, reinterpret_cast<const sockaddr*>(&addr), sizeof addr);

    // the callback fails fast the process; reaching the end means no fail-fast fired
    Sleep(60000);
    ExitProcess(5);
}
#endif

namespace ctsUnitTest
{
TEST_CLASS(ctsThreadIocpBaseImplementationsTest)
{
public:
    TEST_CLASS_INITIALIZE(Setup)
    {
        WSADATA wsa;
        const int startup = WSAStartup(WINSOCK_VERSION, &wsa);
        Assert::AreEqual(0, startup);
    }

    TEST_CLASS_CLEANUP(Cleanup)
    {
        WSACleanup();
    }

    TEST_METHOD(UdpReceiveInvokesCallback)
    {
        using Factory = std::function<std::unique_ptr<ctl::ctThreadIocp_base>(SOCKET)>;

        std::vector<Factory> factories;
        factories.push_back([](SOCKET s) { return std::make_unique<ctl::ctThreadIocp_shard>(s, 1, std::vector<ctl::GroupAffinity>{}, 1); });
        factories.push_back([](SOCKET s) { return std::make_unique<ctl::ctThreadIocp>(s); });

        for (const auto& makeTp : factories)
        {
            // create a UDP socket and bind to loopback ephemeral port
            const SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            Assert::AreNotEqual(INVALID_SOCKET, s);

            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0; // ephemeral
            const int bindResult = ::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            Assert::AreEqual(0, bindResult);

            // get assigned port
            sockaddr_in local{};
            int locallen = sizeof local;
            const int getsock = getsockname(s, reinterpret_cast<sockaddr*>(&local), &locallen);
            Assert::AreEqual(0, getsock);

            // create the iocp implementation with a single thread where applicable
            auto tp = makeTp(s);

            // buffer for receive
            char buf[128] = {};
            WSABUF wbuf{.len = static_cast<ULONG>(sizeof buf - 1), .buf = buf};
            sockaddr_in from{};
            int fromlen = sizeof from;
            DWORD flags = 0;

            // synchronization
            const HANDLE done = CreateEvent(nullptr, TRUE, FALSE, nullptr);
            Assert::IsNotNull(done);

            // callback will capture the event
            const auto callback = [done](OVERLAPPED* ov) noexcept {
                // mark parameter used to avoid unreferenced-parameter warning
                (void)ov;
                // On success, signal the event
                SetEvent(done);
            };

            // allocate overlapped-backed request
            OVERLAPPED* ov = tp->new_request(callback);
            Assert::IsNotNull(ov);

            // post a WSARecvFrom using the OVERLAPPED we provided
            DWORD recvBytes = 0;
            const int wsaRes = WSARecvFrom(s, &wbuf, 1, &recvBytes, &flags, reinterpret_cast<sockaddr*>(&from), &fromlen, ov, nullptr);

            // WSARecvFrom may either complete synchronously (returns 0) or return
            // SOCKET_ERROR with WSAGetLastError() == WSA_IO_PENDING to indicate
            // the operation was queued for asynchronous completion. Handle both.
            if (wsaRes == SOCKET_ERROR)
            {
                const int err = WSAGetLastError();
                Assert::IsTrue(err == WSA_IO_PENDING);
            }
            else
            {
                // Synchronous success (wsaRes == 0): signal the done event now
                // because no completion will be posted to the IOCP for this
                // overlapped operation.
                Assert::AreEqual(0, wsaRes);
                SetEvent(done);
            }

            // send a small UDP packet from a temporary socket to trigger completion
            const SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            Assert::AreNotEqual(INVALID_SOCKET, s2);

            sockaddr_in dest = local;
            const int sent = sendto(s2, "x", 1, 0, reinterpret_cast<sockaddr*>(&dest), static_cast<int>(sizeof dest));
            Assert::AreEqual(1, sent);

            // wait for the callback to run
            const DWORD wait = WaitForSingleObject(done, 5000);
            Assert::AreEqual(static_cast<DWORD>(WAIT_OBJECT_0), wait);

            CloseHandle(done);
            closesocket(s2);
            closesocket(s);
        }
    }

    TEST_METHOD(CancelRequestDeletesRequest)
    {
        using Factory = std::function<std::unique_ptr<ctl::ctThreadIocp_base>(SOCKET)>;

        std::vector<Factory> factories;
        factories.push_back([](SOCKET s) { return std::make_unique<ctl::ctThreadIocp_shard>(s, 1, std::vector<ctl::GroupAffinity>{}, 1); });
        factories.push_back([](SOCKET s) { return std::make_unique<ctl::ctThreadIocp>(s); });

        for (const auto& makeTp : factories)
        {
            // create a UDP socket and attach to tp
            const SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            Assert::AreNotEqual(INVALID_SOCKET, s);

            auto tp = makeTp(s);

            // create an overlapped-backed request with a callback that records if it erroneously runs
            const auto invoked = std::make_shared<std::atomic<bool>>(false);
            OVERLAPPED* ov = tp->new_request([invoked](OVERLAPPED* ov) noexcept {
                (void)ov;
                invoked->store(true, std::memory_order_release);
            });
            Assert::IsNotNull(ov);

            // simulate immediate failure of the API that consumes the overlapped (e.g., send failed)
            // caller must call cancel_request to free the request
            tp->cancel_request(ov);
            tp.reset();

            closesocket(s);
            Assert::IsFalse(invoked->load(std::memory_order_acquire), L"Callback should not be invoked");
        }
    }

    TEST_METHOD(CtThreadIocp_DrainWaitsForCancelledAndInFlightCallbacksWithoutDropping)
    {
        auto bindLoopbackUdp = []() {
            wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!sock, L"fixture: WSASocketW failed");

            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            Assert::AreEqual(0, ::bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr), L"fixture: bind failed");
            return sock;
        };

        // 1. Cancelled overlapped I/O callback must execute to completion before drain() returns (never dropped).
        {
            struct CancelSync
            {
                char m_buf[64]{};
                sockaddr_in m_from{};
                int m_fromLen = sizeof(sockaddr_in);
                DWORD m_flags = 0;
                std::atomic<uint32_t> m_callbackCount{0};
            };

            auto sock = bindLoopbackUdp();
            ctl::ctThreadIocp tp(sock.get());
            const auto sync = std::make_shared<CancelSync>();

            WSABUF wbuf{.len = static_cast<ULONG>(sizeof sync->m_buf), .buf = sync->m_buf};
            OVERLAPPED* ov = tp.new_request([sync](OVERLAPPED*) noexcept {
                sync->m_callbackCount.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::IsNotNull(ov);

            DWORD recvBytes = 0;
            const int wsaRes = WSARecvFrom(
                sock.get(), &wbuf, 1, &recvBytes, &sync->m_flags,
                reinterpret_cast<sockaddr*>(&sync->m_from), &sync->m_fromLen, ov, nullptr);
            if (wsaRes == SOCKET_ERROR)
            {
                Assert::AreEqual(static_cast<int>(WSA_IO_PENDING), WSAGetLastError());
            }

            // Close the underlying socket to abort the pending WSARecvFrom, then immediately drain().
            sock.reset();
            tp.drain();

            Assert::AreEqual(1u, sync->m_callbackCount.load(std::memory_order_acquire),
                L"drain() must wait for the aborted overlapped I/O callback to execute rather than dropping it");
        }

        // 2. An in-flight callback must block drain() (and ~ctThreadIocp()) until the callback actually finishes.
        for (const bool viaDestructor : {false, true})
        {
            struct InFlightSync
            {
                char m_buf[64]{};
                sockaddr_in m_from{};
                int m_fromLen = sizeof(sockaddr_in);
                DWORD m_flags = 0;
                wil::unique_event m_entered{wil::EventOptions::ManualReset};
                wil::unique_event m_allowExit{wil::EventOptions::ManualReset};
                std::atomic<bool> m_callbackCompleted{false};
                std::atomic<bool> m_drainReturned{false};
                std::atomic<bool> m_observedStillBlocked{false};
            };

            auto sock = bindLoopbackUdp();
            auto tp = std::make_unique<ctl::ctThreadIocp>(sock.get());
            const auto sync = std::make_shared<InFlightSync>();

            WSABUF wbuf{.len = static_cast<ULONG>(sizeof sync->m_buf), .buf = sync->m_buf};
            OVERLAPPED* ov = tp->new_request([sync](OVERLAPPED*) noexcept {
                sync->m_entered.SetEvent();
                (void)sync->m_allowExit.wait(5000);
                sync->m_callbackCompleted.store(true, std::memory_order_release);
            });
            Assert::IsNotNull(ov);

            DWORD recvBytes = 0;
            const int wsaRes = WSARecvFrom(
                sock.get(), &wbuf, 1, &recvBytes, &sync->m_flags,
                reinterpret_cast<sockaddr*>(&sync->m_from), &sync->m_fromLen, ov, nullptr);
            if (wsaRes == SOCKET_ERROR)
            {
                Assert::AreEqual(static_cast<int>(WSA_IO_PENDING), WSAGetLastError());
            }

            // Abort the pending receive so the IOCP callback enters and blocks on m_allowExit.
            sock.reset();
            Assert::IsTrue(sync->m_entered.wait(5000), L"in-flight IOCP callback did not enter");

            std::thread releaser([sync]() noexcept {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                sync->m_observedStillBlocked.store(
                    !sync->m_drainReturned.load(std::memory_order_acquire),
                    std::memory_order_release);
                sync->m_allowExit.SetEvent();
            });
            const auto joinReleaser = wil::scope_exit([&releaser, &sync]() noexcept {
                sync->m_allowExit.SetEvent();
                if (releaser.joinable())
                {
                    releaser.join();
                }
            });

            if (viaDestructor)
            {
                tp.reset();
            }
            else
            {
                tp->drain();
            }
            sync->m_drainReturned.store(true, std::memory_order_release);

            releaser.join();

            Assert::IsTrue(sync->m_observedStillBlocked.load(std::memory_order_acquire),
                viaDestructor
                    ? L"~ctThreadIocp() returned before the in-flight callback finished"
                    : L"drain() returned before the in-flight callback finished");
            Assert::IsTrue(sync->m_callbackCompleted.load(std::memory_order_acquire),
                viaDestructor
                    ? L"in-flight callback did not finish before ~ctThreadIocp() returned"
                    : L"in-flight callback did not finish before drain() returned");
        }
    }

    TEST_METHOD(CtThreadIocpShard_SentinelChainWakesIdleWorkersWithoutWaitingForTimeout)
    {
        // A broken chain leaves workers asleep until their 250 ms dequeue timeout, so the median idle
        // shutdown of a many-worker shard (batchSize > workerCount) must be far below that backstop.
        constexpr size_t workerCount = 16;
        constexpr size_t batchSize = 32;
        constexpr size_t roundCount = 9;

        std::vector<std::chrono::milliseconds> durations;
        for (size_t round = 0; round < roundCount; ++round)
        {
            wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!sock, L"fixture: WSASocketW failed");

            auto shard = std::make_unique<ctl::ctThreadIocp_shard>(
                sock.get(), workerCount, std::vector<ctl::GroupAffinity>{}, batchSize);
            // let every worker park in GetQueuedCompletionStatusEx
            std::this_thread::sleep_for(std::chrono::milliseconds(50));

            const auto start = std::chrono::steady_clock::now();
            shard.reset();
            durations.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start));
        }

        std::ranges::sort(durations);
        const auto median = durations[durations.size() / 2];
        Assert::IsTrue(median < std::chrono::milliseconds(150),
            L"ctThreadIocp_shard idle shutdown must wake all workers through the sentinel chain, not the 250ms dequeue timeout");
    }

    TEST_METHOD(CtThreadIocpShard_MultiWorkerShutdownDrainsPendingIoWithoutStarvingWorkers)
    {
        constexpr size_t workerCount = 4;
        constexpr size_t batchSize = 8;
        constexpr uint32_t roundCount = 10;

        auto bindLoopbackUdp = []() {
            wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!sock, L"fixture: WSASocketW failed");

            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            Assert::AreEqual(0, ::bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr), L"fixture: bind failed");

            sockaddr_in local{};
            int localLen = sizeof local;
            Assert::AreEqual(0, getsockname(sock.get(), reinterpret_cast<sockaddr*>(&local), &localLen), L"fixture: getsockname failed");
            return std::pair{std::move(sock), local};
        };

        // 1. Idle multi-worker shutdown where batchSize > workerCount: the sentinel chain must wake every
        //    sibling worker (each exiting worker re-posts exactly one sentinel).
        for (uint32_t round = 0; round < roundCount; ++round)
        {
            auto [sock, local] = bindLoopbackUdp();
            (void)local;
            auto shard = std::make_unique<ctl::ctThreadIocp_shard>(
                sock.get(), workerCount, std::vector<ctl::GroupAffinity>{}, batchSize);
            shard.reset();
            sock.reset();
        }

        // 2. Multi-worker shutdown with pending overlapped I/O and a cancelled request:
        //    ShutdownAndJoin() starts while callbacks are in flight and pending receives remain queued;
        //    all posted completions must execute and all workers must join cleanly without starvation.
        constexpr uint32_t postedCount = 12;
        for (uint32_t round = 0; round < roundCount; ++round)
        {
            struct RecvSlot
            {
                char m_buf[32]{};
                sockaddr_in m_from{};
                int m_fromLen = sizeof(sockaddr_in);
                DWORD m_flags = 0;
            };

            struct ShardSync
            {
                std::vector<RecvSlot> m_slots{postedCount};
                std::atomic<uint32_t> m_completedCount{0};
                std::atomic<bool> m_firstClaimed{false};
                wil::unique_event m_firstEntered{wil::EventOptions::ManualReset};
                wil::unique_event m_allowRelease{wil::EventOptions::ManualReset};
                wil::unique_socket m_sock;
            };

            auto [sock, local] = bindLoopbackUdp();
            const auto sync = std::make_shared<ShardSync>();
            sync->m_sock = std::move(sock);

            auto shard = std::make_unique<ctl::ctThreadIocp_shard>(
                sync->m_sock.get(), workerCount, std::vector<ctl::GroupAffinity>{}, batchSize);

            // Also verify cancel_request() decrements m_pendingRequests properly so shutdown does not hang.
            OVERLAPPED* cancelledOv = shard->new_request([](OVERLAPPED*) noexcept {
                Assert::Fail(L"cancelled request callback must never run");
            });
            Assert::IsNotNull(cancelledOv);
            shard->cancel_request(cancelledOv);

            for (uint32_t i = 0; i < postedCount; ++i)
            {
                auto& slot = sync->m_slots[i];
                WSABUF wbuf{.len = static_cast<ULONG>(sizeof slot.m_buf), .buf = slot.m_buf};
                OVERLAPPED* ov = shard->new_request([sync](OVERLAPPED*) noexcept {
                    bool expected = false;
                    if (sync->m_firstClaimed.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
                    {
                        sync->m_firstEntered.SetEvent();
                        (void)sync->m_allowRelease.wait(5000);
                    }
                    sync->m_completedCount.fetch_add(1, std::memory_order_acq_rel);
                });
                Assert::IsNotNull(ov);

                DWORD recvBytes = 0;
                const int wsaRes = WSARecvFrom(
                    sync->m_sock.get(), &wbuf, 1, &recvBytes, &slot.m_flags,
                    reinterpret_cast<sockaddr*>(&slot.m_from), &slot.m_fromLen, ov, nullptr);
                if (wsaRes == SOCKET_ERROR)
                {
                    Assert::AreEqual(static_cast<int>(WSA_IO_PENDING), WSAGetLastError());
                }
            }

            // Send one UDP packet so one worker enters the gated callback while 11 receives stay pending.
            wil::unique_socket sender(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!sender, L"fixture: sender WSASocketW failed");
            Assert::AreEqual(1, sendto(sender.get(), "z", 1, 0, reinterpret_cast<const sockaddr*>(&local), sizeof local));
            sender.reset();

            Assert::IsTrue(sync->m_firstEntered.wait(5000), L"first shard worker did not enter callback");

            // Release the gated worker and abort the remaining pending receives while shard.reset() is draining.
            std::thread drainer([sync]() noexcept {
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                sync->m_sock.reset();
                sync->m_allowRelease.SetEvent();
            });
            const auto joinDrainer = wil::scope_exit([&drainer, &sync]() noexcept {
                sync->m_sock.reset();
                sync->m_allowRelease.SetEvent();
                if (drainer.joinable())
                {
                    drainer.join();
                }
            });

            shard.reset();
            drainer.join();

            Assert::AreEqual(postedCount, sync->m_completedCount.load(std::memory_order_acquire),
                L"ctThreadIocp_shard shutdown must drain every pending overlapped I/O callback before joining workers");
        }
    }

    TEST_METHOD(ShardNoexceptCallbackCatchingInternalExceptionStillDrainsAndShutsDown)
    {
        constexpr size_t c_workerCount = 2;
        constexpr size_t c_batchSize = 4;
        constexpr auto c_phaseWaitTimeout = std::chrono::seconds(5);
        constexpr auto c_shutdownTimeout = std::chrono::seconds(10);
        constexpr DWORD c_phaseWaitTimeoutMs =
            static_cast<DWORD>(std::chrono::milliseconds(c_phaseWaitTimeout).count());
        constexpr DWORD c_shutdownTimeoutMs =
            static_cast<DWORD>(std::chrono::milliseconds(c_shutdownTimeout).count());

        struct RecvSlot
        {
            char m_buf[32]{};
            sockaddr_in m_from{};
            int m_fromLen = sizeof(sockaddr_in);
            DWORD m_flags = 0;
        };

        struct ScenarioState
        {
            ScenarioState(size_t totalSlots, uint32_t expectedThrowing, uint32_t expectedPhase1Normal, uint32_t expectedPhase2Send)
                : m_slots(totalSlots)
                , m_expectedThrowingCount(expectedThrowing)
                , m_expectedPhase1NormalCount(expectedPhase1Normal)
                , m_expectedPhase2SendCount(expectedPhase2Send)
            {
            }

            // Declaration order guarantees reverse destruction: m_sock closes first to abort
            // pending I/O, m_shard drains and joins workers second, and buffers/sync outlive both.
            std::vector<RecvSlot> m_slots;
            const uint32_t m_expectedThrowingCount;
            const uint32_t m_expectedPhase1NormalCount;
            const uint32_t m_expectedPhase2SendCount;
            std::atomic<uint32_t> m_throwingEntered{0};
            std::atomic<uint32_t> m_internalExceptionsCaught{0};
            std::atomic<uint32_t> m_throwingCapturesDestroyed{0};
            std::atomic<uint32_t> m_phase1NormalCompleted{0};
            std::atomic<uint32_t> m_phase2NormalCompleted{0};
            wil::unique_event m_throwingDestroyedDone{wil::EventOptions::ManualReset};
            wil::unique_event m_phase1NormalDone{wil::EventOptions::ManualReset};
            wil::unique_event m_phase2SendDone{wil::EventOptions::ManualReset};
            wil::unique_event m_shutdownCompleted{wil::EventOptions::ManualReset};
            std::unique_ptr<ctl::ctThreadIocp_shard> m_shard;
            wil::unique_socket m_sock;
        };

        struct CaptureTracker
        {
            explicit CaptureTracker(std::shared_ptr<ScenarioState> state) noexcept
                : m_state(std::move(state))
            {
            }

            CaptureTracker(const CaptureTracker&) = delete;
            CaptureTracker& operator=(const CaptureTracker&) = delete;
            CaptureTracker(CaptureTracker&&) = delete;
            CaptureTracker& operator=(CaptureTracker&&) = delete;

            ~CaptureTracker() noexcept
            {
                if (m_state->m_throwingCapturesDestroyed.fetch_add(1, std::memory_order_acq_rel) + 1 ==
                    m_state->m_expectedThrowingCount)
                {
                    m_state->m_throwingDestroyedDone.SetEvent();
                }
            }

            std::shared_ptr<ScenarioState> m_state;
        };

        const auto bindLoopbackUdp = []() {
            wil::unique_socket sock(
                WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!sock, L"fixture: WSASocketW failed");

            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            Assert::AreEqual(0, ::bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr), L"fixture: bind failed");

            sockaddr_in local{};
            int localLen = sizeof local;
            Assert::AreEqual(0, getsockname(sock.get(), reinterpret_cast<sockaddr*>(&local), &localLen), L"fixture: getsockname failed");
            return std::pair{std::move(sock), local};
        };

        const auto postReceive = [](const std::shared_ptr<ScenarioState>& state, size_t slotIndex, ctl::ctThreadIocpCallback_t callback) {
            auto& slot = state->m_slots[slotIndex];
            WSABUF wbuf{.len = static_cast<ULONG>(sizeof slot.m_buf), .buf = slot.m_buf};
            OVERLAPPED* ov = state->m_shard->new_request(std::move(callback));
            Assert::IsNotNull(ov, L"new_request returned null OVERLAPPED");

            DWORD recvBytes = 0;
            const int wsaRes = WSARecvFrom(
                state->m_sock.get(), &wbuf, 1, &recvBytes, &slot.m_flags,
                reinterpret_cast<sockaddr*>(&slot.m_from), &slot.m_fromLen, ov, nullptr);
            if (wsaRes == SOCKET_ERROR)
            {
                const int lastError = WSAGetLastError();
                if (lastError != WSA_IO_PENDING)
                {
                    state->m_shard->cancel_request(ov);
                    Assert::AreEqual(static_cast<int>(WSA_IO_PENDING), lastError, L"fixture: WSARecvFrom failed");
                }
            }
        };

        const auto sendPackets = [](const sockaddr_in& dest, uint32_t count) {
            wil::unique_socket sender(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
            Assert::IsTrue(!!sender, L"fixture: sender WSASocketW failed");
            for (uint32_t i = 0; i < count; ++i)
            {
                Assert::AreEqual(
                    1,
                    sendto(sender.get(), "t", 1, 0, reinterpret_cast<const sockaddr*>(&dest), sizeof dest),
                    L"fixture: sendto failed");
            }
        };

        const auto runScenario = [&bindLoopbackUdp, &postReceive, &sendPackets, c_workerCount, c_batchSize, c_phaseWaitTimeoutMs, c_shutdownTimeoutMs](
            uint32_t throwingCount,
            uint32_t burstNormalCount,
            uint32_t postThrowSendCount,
            uint32_t postThrowAbortCount) {
            const size_t totalSlots =
                static_cast<size_t>(throwingCount) +
                static_cast<size_t>(burstNormalCount) +
                static_cast<size_t>(postThrowSendCount) +
                static_cast<size_t>(postThrowAbortCount);

            auto [sock, local] = bindLoopbackUdp();
            auto state = std::make_shared<ScenarioState>(totalSlots, throwingCount, burstNormalCount, postThrowSendCount);
            state->m_sock = std::move(sock);
            state->m_shard = std::make_unique<ctl::ctThreadIocp_shard>(
                state->m_sock.get(), c_workerCount, std::vector<ctl::GroupAffinity>{}, c_batchSize);

            size_t slotIndex = 0;

            // Phase 1: post noexcept callbacks that throw and catch an internal exception cleanly
            // ahead of ordinary callbacks so a single GetQueuedCompletionStatusEx batch can contain both.
            for (uint32_t i = 0; i < throwingCount; ++i)
            {
                auto tracker = std::make_shared<CaptureTracker>(state);
                postReceive(state, slotIndex++, [tracker = std::move(tracker)](OVERLAPPED*) noexcept {
                    tracker->m_state->m_throwingEntered.fetch_add(1, std::memory_order_acq_rel);
                    try
                    {
                        throw std::runtime_error("test internal exception caught inside noexcept callback");
                    }
                    catch (const std::runtime_error&)
                    {
                        tracker->m_state->m_internalExceptionsCaught.fetch_add(1, std::memory_order_acq_rel);
                    }
                });
            }

            for (uint32_t i = 0; i < burstNormalCount; ++i)
            {
                postReceive(state, slotIndex++, [state](OVERLAPPED*) noexcept {
                    if (state->m_phase1NormalCompleted.fetch_add(1, std::memory_order_acq_rel) + 1 ==
                        state->m_expectedPhase1NormalCount)
                    {
                        state->m_phase1NormalDone.SetEvent();
                    }
                });
            }

            sendPackets(local, throwingCount + burstNormalCount);

            const bool throwingDestroyed = state->m_throwingDestroyedDone.wait(c_phaseWaitTimeoutMs);
            const bool phase1NormalDone = state->m_phase1NormalDone.wait(c_phaseWaitTimeoutMs);

            // Phase 2: post subsequent completions after the burst to verify workers remained healthy,
            // leaving postThrowAbortCount receives pending to drain on socket close.
            bool phase2SendCompleted = false;
            if (throwingDestroyed && phase1NormalDone)
            {
                for (uint32_t i = 0; i < postThrowSendCount + postThrowAbortCount; ++i)
                {
                    postReceive(state, slotIndex++, [state](OVERLAPPED*) noexcept {
                        if (state->m_phase2NormalCompleted.fetch_add(1, std::memory_order_acq_rel) + 1 ==
                            state->m_expectedPhase2SendCount)
                        {
                            state->m_phase2SendDone.SetEvent();
                        }
                    });
                }

                sendPackets(local, postThrowSendCount);
                phase2SendCompleted = state->m_phase2SendDone.wait(c_phaseWaitTimeoutMs);
            }

            // Close the socket to abort any remaining pending receives, then destroy the shard on a
            // helper thread with a bounded wait so a regression deadlock fails cleanly instead of hanging.
            state->m_sock.reset();

            std::thread shutdownThread([state]() noexcept {
                state->m_shard.reset();
                state->m_shutdownCompleted.SetEvent();
            });
            const bool shutdownCompleted = state->m_shutdownCompleted.wait(c_shutdownTimeoutMs);
            if (shutdownCompleted)
            {
                shutdownThread.join();
            }
            else
            {
                // Detach on timeout to avoid std::terminate() or dangling stack references;
                // shutdownThread owns a shared_ptr to state for the lifetime of the hung call.
                shutdownThread.detach();
            }

            Assert::IsTrue(shutdownCompleted,
                L"ctThreadIocp_shard shutdown deadlocked after noexcept IOCP callback(s) caught internal exceptions");
            Assert::IsTrue(throwingDestroyed,
                L"Callback captures were not destroyed (ctThreadIocpCallbackInfo leaked)");
            Assert::IsTrue(phase1NormalDone,
                L"Non-throwing callbacks in the same completion burst did not drain");
            Assert::IsTrue(phase2SendCompleted,
                L"Subsequent completions did not execute (worker thread(s) did not survive)");
            Assert::AreEqual(throwingCount, state->m_throwingEntered.load(std::memory_order_acquire),
                L"Expected every callback to be invoked");
            Assert::AreEqual(throwingCount, state->m_internalExceptionsCaught.load(std::memory_order_acquire),
                L"Expected every callback to catch its own internal exception");
            Assert::AreEqual(throwingCount, state->m_throwingCapturesDestroyed.load(std::memory_order_acquire),
                L"Expected every callback's captured tracker to be destroyed");
            Assert::AreEqual(burstNormalCount, state->m_phase1NormalCompleted.load(std::memory_order_acquire),
                L"Expected all Phase 1 ordinary callbacks to complete");
            Assert::AreEqual(postThrowSendCount + postThrowAbortCount,
                state->m_phase2NormalCompleted.load(std::memory_order_acquire),
                L"Expected all Phase 2 callbacks (sent and socket-close aborted) to complete");
        };

        runScenario(/*throwingCount=*/1, /*burstNormalCount=*/5, /*postThrowSendCount=*/2, /*postThrowAbortCount=*/2);
        runScenario(/*throwingCount=*/3, /*burstNormalCount=*/3, /*postThrowSendCount=*/2, /*postThrowAbortCount=*/2);
    }

    TEST_METHOD(ThreadIocp_CloseAsyncInlineDrainsImmediatelyRejectsNewRequestsAndAllowsSelfDestruct)
    {
        auto createBoundUdpSocket = []() -> wil::unique_socket {
            wil::unique_socket s(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
            Assert::AreNotEqual(INVALID_SOCKET, s.get());
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            Assert::AreEqual(0, ::bind(s.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)));
            return s;
        };

        // Case 1: 0 pending requests -> close_async fires inline and rejects subsequent new_request().
        {
            auto sock = createBoundUdpSocket();
            auto iocp = std::make_unique<ctl::ctThreadIocp>(sock.get());
            std::atomic<uint32_t> drainCalls{0};

            iocp->close_async([&drainCalls]() noexcept {
                drainCalls.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::AreEqual(1u, drainCalls.load(std::memory_order_acquire),
                L"close_async with 0 pending requests must fire inline before returning");

            bool threwAborted = false;
            try
            {
                (void)iocp->new_request([](OVERLAPPED*) noexcept {});
            }
            catch (const wil::ResultException& ex)
            {
                threwAborted = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED));
            }
            Assert::IsTrue(threwAborted, L"new_request after close_async must throw ERROR_OPERATION_ABORTED");
            iocp.reset();
        }

        // Case 2: Self-destructing ctThreadIocp inside inline close_async continuation.
        {
            auto sock = createBoundUdpSocket();
            auto iocp = std::make_unique<ctl::ctThreadIocp>(sock.get());
            auto* const rawIocp = iocp.get();
            std::atomic<uint32_t> drainCalls{0};

            rawIocp->close_async([&iocp, &drainCalls]() noexcept {
                drainCalls.fetch_add(1, std::memory_order_acq_rel);
                iocp.reset();
            });
            Assert::AreEqual(1u, drainCalls.load(std::memory_order_acquire));
            Assert::IsNull(iocp.get(), L"inline close_async continuation must safely destroy ctThreadIocp");
        }

        // Case 3: Moved-from ctThreadIocp invokes close_async callback inline cleanly.
        {
            auto sock = createBoundUdpSocket();
            ctl::ctThreadIocp source(sock.get());
            ctl::ctThreadIocp movedTo(std::move(source));
            std::atomic<uint32_t> drainCalls{0};

            source.close_async([&drainCalls]() noexcept {
                drainCalls.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::AreEqual(1u, drainCalls.load(std::memory_order_acquire),
                L"close_async on moved-from ctThreadIocp must invoke onDrained inline");
            movedTo.drain();
        }
    }

    TEST_METHOD(ThreadIocp_CloseAsyncDeferredViaIoCompletionCallbackDestroysOnSingleThreadPool)
    {
        // Bind ctThreadIocp to a dedicated 1-thread bounded Win32 threadpool to prove that
        // DisassociateCurrentThreadFromCallback lets onDrained invoke ~ctThreadIocp() directly
        // on the completion thread without deadlocking or fail-fasting.
        wil::unique_any<PTP_POOL, decltype(&::CloseThreadpool), ::CloseThreadpool> pool(CreateThreadpool(nullptr));
        Assert::IsNotNull(pool.get());
        SetThreadpoolThreadMaximum(pool.get(), 1);
        Assert::IsTrue(!!SetThreadpoolThreadMinimum(pool.get(), 1));

        TP_CALLBACK_ENVIRON env{};
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool.get());
        const auto destroyEnv = wil::scope_exit([&env]() noexcept {
            DestroyThreadpoolEnvironment(&env);
        });

        struct DeferredState
        {
            wil::unique_socket m_sock;
            std::unique_ptr<ctl::ctThreadIocp> m_iocp;
            char m_buf[64]{};
            WSABUF m_wsaBuf{};
            sockaddr_in m_from{};
            int m_fromLen = sizeof(sockaddr_in);
            DWORD m_flags = 0;
            std::atomic<uint32_t> m_ioCallbackCompleted{0};
            std::atomic<uint32_t> m_drainedCalls{0};
            std::atomic<bool> m_sawIoCompleteBeforeDrain{false};
            wil::unique_event m_drainedEvent{wil::EventOptions::ManualReset};
        };

        auto state = std::make_shared<DeferredState>();
        state->m_sock.reset(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED));
        Assert::AreNotEqual(INVALID_SOCKET, state->m_sock.get());

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        Assert::AreEqual(0, ::bind(state->m_sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)));

        state->m_iocp = std::make_unique<ctl::ctThreadIocp>(state->m_sock.get(), &env);
        state->m_wsaBuf.buf = state->m_buf;
        state->m_wsaBuf.len = sizeof(state->m_buf);

        OVERLAPPED* const ov = state->m_iocp->new_request([state](OVERLAPPED*) noexcept {
            state->m_ioCallbackCompleted.fetch_add(1, std::memory_order_acq_rel);
        });
        Assert::IsNotNull(ov);

        DWORD bytes = 0;
        const int rc = WSARecvFrom(
            state->m_sock.get(),
            &state->m_wsaBuf,
            1,
            &bytes,
            &state->m_flags,
            reinterpret_cast<sockaddr*>(&state->m_from),
            &state->m_fromLen,
            ov,
            nullptr);
        Assert::AreEqual(SOCKET_ERROR, rc);
        Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());

        // Arm close_async while WSARecvFrom is still pending.
        auto* const rawIocp = state->m_iocp.get();
        rawIocp->close_async([state]() noexcept {
            state->m_sawIoCompleteBeforeDrain.store(
                state->m_ioCallbackCompleted.load(std::memory_order_acquire) == 1u,
                std::memory_order_release);
            // Destroy ctThreadIocp directly inside onDrained on the disassociated 1-thread pool worker.
            state->m_iocp.reset();
            state->m_drainedCalls.fetch_add(1, std::memory_order_acq_rel);
            state->m_drainedEvent.SetEvent();
        });

        Assert::AreEqual(0u, state->m_drainedCalls.load(std::memory_order_acquire),
            L"close_async must not fire onDrained while WSARecvFrom is still pending");

        // Admission must already be closed while pending I/O is in flight, without breaking drain.
        bool rejectedAdmission = false;
        try
        {
            (void)rawIocp->new_request([](OVERLAPPED*) noexcept {});
        }
        catch (const wil::ResultException& ex)
        {
            rejectedAdmission = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED));
        }
        Assert::IsTrue(rejectedAdmission, L"new_request while close_async is pending must fail with ERROR_OPERATION_ABORTED");

        // Closing the socket cancels the pending WSARecvFrom and drives IoCompletionCallback -> onDrained.
        state->m_sock.reset();

        Assert::IsTrue(state->m_drainedEvent.wait(5000),
            L"deferred close_async continuation did not fire and destroy ctThreadIocp on 1-thread pool");
        Assert::AreEqual(1u, state->m_ioCallbackCompleted.load(std::memory_order_acquire));
        Assert::AreEqual(1u, state->m_drainedCalls.load(std::memory_order_acquire));
        Assert::IsTrue(state->m_sawIoCompleteBeforeDrain.load(std::memory_order_acquire),
            L"user IoCompletionCallback must finish before onDrained runs");
        Assert::IsNull(state->m_iocp.get());
    }

    TEST_METHOD(ThreadIocp_CloseAsyncDeferredViaCancelRequestAndPostCloseAdmissionRejection)
    {
        wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED));
        Assert::AreNotEqual(INVALID_SOCKET, sock.get());

        auto iocp = std::make_unique<ctl::ctThreadIocp>(sock.get());
        OVERLAPPED* const ov1 = iocp->new_request([](OVERLAPPED*) noexcept {});
        OVERLAPPED* const ov2 = iocp->new_request([](OVERLAPPED*) noexcept {});
        Assert::IsNotNull(ov1);
        Assert::IsNotNull(ov2);

        std::atomic<uint32_t> drainedCalls{0};
        auto* const rawIocp = iocp.get();
        rawIocp->close_async([&iocp, &drainedCalls]() noexcept {
            drainedCalls.fetch_add(1, std::memory_order_acq_rel);
            iocp.reset();
        });

        Assert::AreEqual(0u, drainedCalls.load(std::memory_order_acquire));

        // Repeated rejected new_request() calls must not leak StartThreadpoolIo or prevent drain.
        for (int i = 0; i < 4; ++i)
        {
            bool threw = false;
            try
            {
                (void)rawIocp->new_request([](OVERLAPPED*) noexcept {});
            }
            catch (const wil::ResultException& ex)
            {
                threw = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED));
            }
            Assert::IsTrue(threw);
        }

        // First cancel_request leaves 1 request outstanding -> onDrained must not fire yet.
        rawIocp->cancel_request(ov1);
        Assert::AreEqual(0u, drainedCalls.load(std::memory_order_acquire));
        Assert::IsNotNull(iocp.get());

        // Final cancel_request drains count to 0 -> fires onDrained inline and destroys ctThreadIocp.
        rawIocp->cancel_request(ov2);
        Assert::AreEqual(1u, drainedCalls.load(std::memory_order_acquire));
        Assert::IsNull(iocp.get());
    }

    TEST_METHOD(ThreadIocp_NestedCrossObjectTeardownInIoCompletionCallbackSucceeds)
    {
        struct CrossTeardownState
        {
            wil::unique_socket m_sockA;
            wil::unique_socket m_sockB;
            std::unique_ptr<ctl::ctThreadIocp> m_iocpA;
            std::unique_ptr<ctl::ctThreadIocp> m_iocpB;
            char m_bufA[32]{};
            char m_bufB[32]{};
            WSABUF m_wsaBufA{};
            WSABUF m_wsaBufB{};
            sockaddr_in m_fromA{};
            sockaddr_in m_fromB{};
            int m_fromLenA = sizeof(sockaddr_in);
            int m_fromLenB = sizeof(sockaddr_in);
            DWORD m_flagsA = 0;
            DWORD m_flagsB = 0;
            std::atomic<uint32_t> m_callbackBCompleted{0};
            std::atomic<bool> m_bDestroyedInsideA{false};
            wil::unique_event m_callbackADone{wil::EventOptions::ManualReset};
        };

        auto state = std::make_shared<CrossTeardownState>();
        auto makeBoundSocket = []() -> wil::unique_socket {
            wil::unique_socket s(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED));
            Assert::AreNotEqual(INVALID_SOCKET, s.get());
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            Assert::AreEqual(0, ::bind(s.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)));
            return s;
        };

        state->m_sockA = makeBoundSocket();
        state->m_sockB = makeBoundSocket();
        state->m_iocpA = std::make_unique<ctl::ctThreadIocp>(state->m_sockA.get());
        state->m_iocpB = std::make_unique<ctl::ctThreadIocp>(state->m_sockB.get());

        state->m_wsaBufA.buf = state->m_bufA;
        state->m_wsaBufA.len = sizeof(state->m_bufA);
        state->m_wsaBufB.buf = state->m_bufB;
        state->m_wsaBufB.len = sizeof(state->m_bufB);

        // Post pending receive on B first.
        OVERLAPPED* const ovB = state->m_iocpB->new_request([state](OVERLAPPED*) noexcept {
            state->m_callbackBCompleted.fetch_add(1, std::memory_order_acq_rel);
        });
        DWORD bytesB = 0;
        const int rcB = WSARecvFrom(
            state->m_sockB.get(), &state->m_wsaBufB, 1, &bytesB, &state->m_flagsB,
            reinterpret_cast<sockaddr*>(&state->m_fromB), &state->m_fromLenB, ovB, nullptr);
        Assert::AreEqual(SOCKET_ERROR, rcB);
        Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());

        // Post pending receive on A whose IoCompletionCallback cancels, drains, and destroys
        // independent IOCP B while A's callback frame is active on this thread.
        OVERLAPPED* const ovA = state->m_iocpA->new_request([state](OVERLAPPED*) noexcept {
            state->m_sockB.reset();
            state->m_iocpB->drain();
            state->m_iocpB.reset();
            state->m_bDestroyedInsideA.store(
                state->m_callbackBCompleted.load(std::memory_order_acquire) == 1u,
                std::memory_order_release);
            state->m_callbackADone.SetEvent();
        });
        DWORD bytesA = 0;
        const int rcA = WSARecvFrom(
            state->m_sockA.get(), &state->m_wsaBufA, 1, &bytesA, &state->m_flagsA,
            reinterpret_cast<sockaddr*>(&state->m_fromA), &state->m_fromLenA, ovA, nullptr);
        Assert::AreEqual(SOCKET_ERROR, rcA);
        Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());

        // Close socket A to fire A's completion callback.
        state->m_sockA.reset();

        Assert::IsTrue(state->m_callbackADone.wait(5000),
            L"IOCP A callback must complete nested cross-object drain/teardown of IOCP B");
        Assert::IsTrue(state->m_bDestroyedInsideA.load(std::memory_order_acquire),
            L"IOCP B callback must have drained before IOCP B destruction returned inside IOCP A's callback");
        Assert::IsNull(state->m_iocpB.get());

        state->m_iocpA->drain();
        state->m_iocpA.reset();
    }

    // Exercises State-owned SRW intrusive callback tracking under concurrent multi-thread
    // callbacks on the same ctThreadIocp, nested cross-object callbacks (A triggers and drains B),
    // and close_async inline + deferred completion (including self-destruction inside onDrained).
    CTS_STRESS_TEST_METHOD(ThreadIocp_StateOwnedCallbackListSupportsConcurrentAndNestedCallbacksAndCloseAsync)
    {
        auto createBoundUdpSocket = [](uint16_t* outPort = nullptr) -> wil::unique_socket {
            wil::unique_socket s(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED));
            Assert::AreNotEqual(INVALID_SOCKET, s.get());
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            Assert::AreEqual(0, ::bind(s.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)));
            if (outPort != nullptr)
            {
                int addrLen = sizeof(addr);
                Assert::AreEqual(0, getsockname(s.get(), reinterpret_cast<sockaddr*>(&addr), &addrLen));
                *outPort = ntohs(addr.sin_port);
            }
            return s;
        };

        // Part 1: Concurrent callbacks across multiple worker threads on the same ctThreadIocp
        // pushing/popping overlapping ActiveCallbackNode entries in State::m_activeCallbackHead,
        // combined with deferred close_async() destroying the ctThreadIocp from onDrained.
        {
            constexpr uint32_t c_concurrentOps = 6;
            struct ConcurrentState
            {
                wil::unique_socket m_sock;
                std::unique_ptr<ctl::ctThreadIocp> m_iocp;
                char m_bufs[c_concurrentOps][32]{};
                WSABUF m_wsaBufs[c_concurrentOps]{};
                sockaddr_in m_froms[c_concurrentOps]{};
                int m_fromLens[c_concurrentOps]{};
                DWORD m_flags[c_concurrentOps]{};
                std::atomic<uint32_t> m_activeNow{0};
                std::atomic<uint32_t> m_peakActive{0};
                std::atomic<uint32_t> m_completed{0};
                std::atomic<uint32_t> m_closeAsyncCalls{0};
                wil::unique_event m_allEntered{wil::EventOptions::ManualReset};
                wil::unique_event m_releaseCallbacks{wil::EventOptions::ManualReset};
                wil::unique_event m_closeAsyncDone{wil::EventOptions::ManualReset};
            };

            auto state = std::make_shared<ConcurrentState>();
            uint16_t recvPort = 0;
            state->m_sock = createBoundUdpSocket(&recvPort);
            state->m_iocp = std::make_unique<ctl::ctThreadIocp>(state->m_sock.get());

            const auto releaseOnExit = wil::scope_exit([state]() noexcept {
                state->m_releaseCallbacks.SetEvent();
            });

            for (uint32_t i = 0; i < c_concurrentOps; ++i)
            {
                state->m_wsaBufs[i].buf = state->m_bufs[i];
                state->m_wsaBufs[i].len = sizeof(state->m_bufs[i]);
                state->m_fromLens[i] = sizeof(sockaddr_in);

                OVERLAPPED* const ov = state->m_iocp->new_request([state](OVERLAPPED*) noexcept {
                    const uint32_t current = state->m_activeNow.fetch_add(1, std::memory_order_acq_rel) + 1;
                    uint32_t peak = state->m_peakActive.load(std::memory_order_acquire);
                    while (current > peak && !state->m_peakActive.compare_exchange_weak(peak, current, std::memory_order_acq_rel))
                    {
                    }
                    if (current >= 2)
                    {
                        state->m_allEntered.SetEvent();
                    }
                    (void)state->m_releaseCallbacks.wait(2000);
                    state->m_activeNow.fetch_sub(1, std::memory_order_acq_rel);
                    state->m_completed.fetch_add(1, std::memory_order_acq_rel);
                });

                DWORD bytes = 0;
                const int rc = WSARecvFrom(
                    state->m_sock.get(), &state->m_wsaBufs[i], 1, &bytes, &state->m_flags[i],
                    reinterpret_cast<sockaddr*>(&state->m_froms[i]), &state->m_fromLens[i], ov, nullptr);
                Assert::AreEqual(SOCKET_ERROR, rc);
                Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());
            }

            // Send datagrams from a peer socket so multiple completions arrive concurrently on distinct TP threads.
            wil::unique_socket sender = createBoundUdpSocket();
            sockaddr_in dest{};
            dest.sin_family = AF_INET;
            dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dest.sin_port = htons(recvPort);
            constexpr char payload[] = "ping";
            for (uint32_t i = 0; i < c_concurrentOps; ++i)
            {
                const int sent = sendto(
                    sender.get(), payload, static_cast<int>(sizeof(payload)), 0,
                    reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
                Assert::AreEqual(static_cast<int>(sizeof(payload)), sent);
            }

            Assert::IsTrue(state->m_allEntered.wait(5000),
                L"Expected at least 2 overlapping IoCompletionCallback executions on the same ctThreadIocp");

            // Arm deferred close_async while callbacks are active; onDrained destroys m_iocp on the
            // disassociated final callback thread.
            state->m_iocp->close_async([state]() noexcept {
                state->m_iocp.reset();
                state->m_closeAsyncCalls.fetch_add(1, std::memory_order_acq_rel);
                state->m_closeAsyncDone.SetEvent();
            });
            Assert::AreEqual(0u, state->m_closeAsyncCalls.load(std::memory_order_acquire),
                L"close_async must defer onDrained while requests are still in flight");

            state->m_releaseCallbacks.SetEvent();
            Assert::IsTrue(state->m_closeAsyncDone.wait(5000),
                L"deferred close_async continuation did not fire after all concurrent callbacks returned");
            Assert::AreEqual(c_concurrentOps, state->m_completed.load(std::memory_order_acquire));
            Assert::AreEqual(1u, state->m_closeAsyncCalls.load(std::memory_order_acquire));
            Assert::IsTrue(state->m_peakActive.load(std::memory_order_acquire) >= 2u);
            Assert::IsNull(state->m_iocp.get());
        }

        // Part 2: Nested callback where A's callback triggers B's completion by sending a datagram,
        // waits for B's callback to complete, and drains + destroys B from inside A's callback.
        {
            struct NestedState
            {
                wil::unique_socket m_sockA;
                wil::unique_socket m_sockB;
                wil::unique_socket m_sender;
                uint16_t m_portB = 0;
                std::unique_ptr<ctl::ctThreadIocp> m_iocpA;
                std::unique_ptr<ctl::ctThreadIocp> m_iocpB;
                char m_bufA[16]{};
                char m_bufB[16]{};
                WSABUF m_wsaBufA{};
                WSABUF m_wsaBufB{};
                sockaddr_in m_fromA{};
                sockaddr_in m_fromB{};
                int m_fromLenA = sizeof(sockaddr_in);
                int m_fromLenB = sizeof(sockaddr_in);
                DWORD m_flagsA = 0;
                DWORD m_flagsB = 0;
                std::atomic<uint32_t> m_bCompleted{0};
                wil::unique_event m_aDone{wil::EventOptions::ManualReset};
            };

            auto state = std::make_shared<NestedState>();
            state->m_sockA = createBoundUdpSocket();
            state->m_sockB = createBoundUdpSocket(&state->m_portB);
            state->m_sender = createBoundUdpSocket();
            state->m_iocpA = std::make_unique<ctl::ctThreadIocp>(state->m_sockA.get());
            state->m_iocpB = std::make_unique<ctl::ctThreadIocp>(state->m_sockB.get());
            state->m_wsaBufA = {.len = sizeof(state->m_bufA), .buf = state->m_bufA};
            state->m_wsaBufB = {.len = sizeof(state->m_bufB), .buf = state->m_bufB};

            OVERLAPPED* const ovB = state->m_iocpB->new_request([state](OVERLAPPED*) noexcept {
                state->m_bCompleted.fetch_add(1, std::memory_order_acq_rel);
            });
            DWORD bytesB = 0;
            Assert::AreEqual(SOCKET_ERROR, WSARecvFrom(
                state->m_sockB.get(), &state->m_wsaBufB, 1, &bytesB, &state->m_flagsB,
                reinterpret_cast<sockaddr*>(&state->m_fromB), &state->m_fromLenB, ovB, nullptr));
            Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());

            OVERLAPPED* const ovA = state->m_iocpA->new_request([state](OVERLAPPED*) noexcept {
                sockaddr_in destB{};
                destB.sin_family = AF_INET;
                destB.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                destB.sin_port = htons(state->m_portB);
                constexpr char msg[] = "go";
                (void)sendto(
                    state->m_sender.get(), msg, static_cast<int>(sizeof(msg)), 0,
                    reinterpret_cast<const sockaddr*>(&destB), sizeof(destB));
                // Drain B from inside A's callback; must not fail-fast because State tracks callbacks per object.
                state->m_iocpB->drain();
                state->m_iocpB.reset();
                state->m_aDone.SetEvent();
            });
            DWORD bytesA = 0;
            Assert::AreEqual(SOCKET_ERROR, WSARecvFrom(
                state->m_sockA.get(), &state->m_wsaBufA, 1, &bytesA, &state->m_flagsA,
                reinterpret_cast<sockaddr*>(&state->m_fromA), &state->m_fromLenA, ovA, nullptr));
            Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());

            state->m_sockA.reset();
            Assert::IsTrue(state->m_aDone.wait(5000), L"Nested callback A->B drain did not complete");
            Assert::AreEqual(1u, state->m_bCompleted.load(std::memory_order_acquire));
            Assert::IsNull(state->m_iocpB.get());

            // Inline close_async when 0 requests remain on A.
            state->m_iocpA->drain();
            std::atomic<uint32_t> inlineCount{0};
            state->m_iocpA->close_async([&inlineCount]() noexcept {
                inlineCount.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::AreEqual(1u, inlineCount.load(std::memory_order_acquire),
                L"close_async with 0 pending requests must invoke onDrained inline");
            state->m_iocpA.reset();
        }
    }

    TEST_METHOD(NoexceptCallbackContracts_RejectThrowingCallables)
    {
        auto throwingIocpCb = [](OVERLAPPED*) {};
        auto noexceptIocpCb = [](OVERLAPPED*) noexcept {};
        static_assert(!std::is_constructible_v<ctl::ctThreadIocpCallback_t, decltype(throwingIocpCb)>);
        static_assert(std::is_constructible_v<ctl::ctThreadIocpCallback_t, decltype(noexceptIocpCb)>);
        static_assert(!std::is_invocable_v<decltype(&ctl::ctThreadIocp_base::new_request), const ctl::ctThreadIocp_base&, decltype(throwingIocpCb)>);
        static_assert(std::is_invocable_v<decltype(&ctl::ctThreadIocp_base::new_request), const ctl::ctThreadIocp_base&, decltype(noexceptIocpCb)>);
        static_assert(!std::is_invocable_v<decltype(&ctl::ctThreadIocp::new_request), const ctl::ctThreadIocp&, decltype(throwingIocpCb)>);
        static_assert(std::is_invocable_v<decltype(&ctl::ctThreadIocp::new_request), const ctl::ctThreadIocp&, decltype(noexceptIocpCb)>);
        static_assert(!std::is_invocable_v<decltype(&ctl::ctThreadIocp_shard::new_request), const ctl::ctThreadIocp_shard&, decltype(throwingIocpCb)>);
        static_assert(std::is_invocable_v<decltype(&ctl::ctThreadIocp_shard::new_request), const ctl::ctThreadIocp_shard&, decltype(noexceptIocpCb)>);

        auto throwingDrainCb = []() {};
        auto noexceptDrainCb = []() noexcept {};
        static_assert(!std::is_constructible_v<ctl::ctThreadIocpDrainCallback_t, decltype(throwingDrainCb)>);
        static_assert(std::is_constructible_v<ctl::ctThreadIocpDrainCallback_t, decltype(noexceptDrainCb)>);
        static_assert(!std::is_invocable_v<decltype(&ctl::ctThreadIocp::close_async), const ctl::ctThreadIocp&, decltype(throwingDrainCb)>);
        static_assert(std::is_invocable_v<decltype(&ctl::ctThreadIocp::close_async), const ctl::ctThreadIocp&, decltype(noexceptDrainCb)>);

        auto throwingPerfCb = [](ctl::details_ctPerformanceCounter::CallbackAction) {};
        auto noexceptPerfCb = [](ctl::details_ctPerformanceCounter::CallbackAction) noexcept {};
        static_assert(!std::is_constructible_v<ctl::details_ctPerformanceCounter::ctPerformanceCounterCallback, decltype(throwingPerfCb)>);
        static_assert(std::is_constructible_v<ctl::details_ctPerformanceCounter::ctPerformanceCounterCallback, decltype(noexceptPerfCb)>);
    }

    TEST_METHOD(ThreadIocp_NewRequestRejectsEmptyCallbackWithoutLeakingRundown)
    {
        auto createBoundUdpSocket = []() -> wil::unique_socket {
            wil::unique_socket s(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED));
            Assert::AreNotEqual(INVALID_SOCKET, s.get());
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            Assert::AreEqual(0, ::bind(s.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)));
            return s;
        };

        // Case A: empty new_request throws ERROR_INVALID_PARAMETER and does not block drain().
        {
            auto sock = createBoundUdpSocket();
            auto iocp = std::make_shared<ctl::ctThreadIocp>(sock.get());

            for (const bool passNullptr : {true, false})
            {
                bool threwInvalidParam = false;
                try
                {
                    (void)iocp->new_request(
                        passNullptr ? ctl::ctThreadIocpCallback_t{nullptr} : ctl::ctThreadIocpCallback_t{});
                }
                catch (const wil::ResultException& ex)
                {
                    threwInvalidParam = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
                }
                Assert::IsTrue(threwInvalidParam, L"ctThreadIocp::new_request with empty callback must throw ERROR_INVALID_PARAMETER");
            }

            const auto drainDone = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
            std::thread drainThread([iocp, drainDone]() noexcept {
                iocp->drain();
                drainDone->SetEvent();
            });
            const bool drained = drainDone->wait(5000);
            if (drained)
            {
                drainThread.join();
            }
            else
            {
                drainThread.detach();
            }
            Assert::IsTrue(drained, L"drain() blocked after rejected empty new_request (rundown ref leaked)");
        }

        // Case B: empty new_request does not leak rundown ref, so close_async() fires inline immediately.
        {
            auto sock = createBoundUdpSocket();
            ctl::ctThreadIocp iocp(sock.get());

            bool threwInvalidParam = false;
            try
            {
                (void)iocp.new_request(nullptr);
            }
            catch (const wil::ResultException& ex)
            {
                threwInvalidParam = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
            }
            Assert::IsTrue(threwInvalidParam, L"ctThreadIocp::new_request(nullptr) must throw ERROR_INVALID_PARAMETER");

            std::atomic<uint32_t> drainCalls{0};
            iocp.close_async([&drainCalls]() noexcept {
                drainCalls.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::AreEqual(1u, drainCalls.load(std::memory_order_acquire),
                L"close_async() must fire inline when only rejected empty new_request calls occurred");
        }
    }

#if defined(_DEBUG)
    // Debug builds track active callbacks so a same-object drain() from inside its own callback fails
    // fast; Release builds omit that tracking (see ctThreadIocp::drain() preconditions).
    TEST_METHOD(ThreadIocp_DebugDrainFromOwnCallbackFailsFast)
    {
        HMODULE module = nullptr;
        Assert::IsTrue(!!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&ctsTestReentrantDrainChild),
            &module));
        wchar_t dllPath[MAX_PATH]{};
        Assert::IsTrue(GetModuleFileNameW(module, dllPath, ARRAYSIZE(dllPath)) > 0);

        wchar_t systemDir[MAX_PATH]{};
        Assert::IsTrue(GetSystemDirectoryW(systemDir, ARRAYSIZE(systemDir)) > 0);

        // rundll32 must resolve this DLL's imports: the C++ unit test framework DLL lives in the VS test
        // platform directory, which only the test host's environment knows about
        const wchar_t* const frameworkNames[] = {
            L"Microsoft.VisualStudio.TestTools.CppUnitTestFramework.x64.dll",
            L"Microsoft.VisualStudio.TestTools.CppUnitTestFramework.dll" };
        std::wstring frameworkDir;
        for (const auto* name : frameworkNames)
        {
            if (const HMODULE framework = GetModuleHandleW(name))
            {
                wchar_t frameworkPath[MAX_PATH]{};
                Assert::IsTrue(GetModuleFileNameW(framework, frameworkPath, ARRAYSIZE(frameworkPath)) > 0);
                frameworkDir = frameworkPath;
                frameworkDir.resize(frameworkDir.find_last_of(L'\\'));
                break;
            }
        }
        Assert::IsFalse(frameworkDir.empty(), L"fixture: C++ unit test framework module not found");

        const DWORD pathLength = GetEnvironmentVariableW(L"PATH", nullptr, 0);
        std::wstring originalPath(pathLength, L'\0');
        if (pathLength > 0)
        {
            originalPath.resize(GetEnvironmentVariableW(L"PATH", originalPath.data(), pathLength));
        }
        const auto restorePath = wil::scope_exit([&originalPath]() noexcept {
            SetEnvironmentVariableW(L"PATH", originalPath.c_str());
        });
        Assert::IsTrue(!!SetEnvironmentVariableW(L"PATH", (frameworkDir + L";" + originalPath).c_str()));

        // a 32-bit test host reaches the 32-bit rundll32 through System32 file-system redirection
        std::wstring commandLine = std::wstring(L"\"") + systemDir + L"\\rundll32.exe\" \"" + dllPath + L"\",ctsTestReentrantDrainChild";
        STARTUPINFOW si{ .cb = sizeof si };
        PROCESS_INFORMATION pi{};
        Assert::IsTrue(!!CreateProcessW(nullptr, commandLine.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
        const wil::unique_handle process(pi.hProcess);
        const wil::unique_handle thread(pi.hThread);

        if (WaitForSingleObject(process.get(), 20000) != WAIT_OBJECT_0)
        {
            TerminateProcess(process.get(), 1);
            Assert::Fail(L"child process did not terminate: drain() from inside its own callback neither failed fast nor returned");
        }

        DWORD exitCode = 0;
        Assert::IsTrue(!!GetExitCodeProcess(process.get(), &exitCode));
        constexpr DWORD c_statusFailFastException = 0xC0000409;
        Assert::AreEqual(c_statusFailFastException, exitCode,
            L"drain() from inside its own IoCompletionCallback must fail fast in Debug builds");
    }
#endif

    TEST_METHOD(Shard_NewRequestRejectsEmptyCallbackWithoutLeakingPendingCount)
    {
        wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED));
        Assert::AreNotEqual(INVALID_SOCKET, sock.get());

        auto shard = std::make_shared<ctl::ctThreadIocp_shard>(sock.get(), 1, std::vector<ctl::GroupAffinity>{}, 1);

        for (const bool passNullptr : {true, false})
        {
            bool threwInvalidParam = false;
            try
            {
                (void)shard->new_request(
                    passNullptr ? ctl::ctThreadIocpCallback_t{nullptr} : ctl::ctThreadIocpCallback_t{});
            }
            catch (const wil::ResultException& ex)
            {
                threwInvalidParam = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));
            }
            Assert::IsTrue(threwInvalidParam, L"ctThreadIocp_shard::new_request with empty callback must throw ERROR_INVALID_PARAMETER");
        }

        // Shutdown must complete promptly without hanging (proves m_pendingRequests remained 0).
        const auto shutdownDone = std::make_shared<wil::unique_event>(wil::EventOptions::ManualReset);
        std::thread shutdownThread([shard = std::move(shard), shutdownDone]() mutable noexcept {
            shard.reset();
            shutdownDone->SetEvent();
        });
        const bool completed = shutdownDone->wait(5000);
        if (completed)
        {
            shutdownThread.join();
        }
        else
        {
            shutdownThread.detach();
        }
        Assert::IsTrue(completed, L"ctThreadIocp_shard shutdown hung after rejected empty new_request (m_pendingRequests leaked)");
    }

    CTS_STRESS_TEST_METHOD(Shard_ExplicitShutdownRejectsNewRequestsDrainsInFlightAndIsSafeConcurrently)
    {
        wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED));
        Assert::AreNotEqual(INVALID_SOCKET, sock.get());
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        Assert::AreEqual(0, ::bind(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)));

        auto shard = std::make_shared<ctl::ctThreadIocp_shard>(sock.get(), 2, std::vector<ctl::GroupAffinity>{}, 2);

        struct InFlightState
        {
            char m_buf[32]{};
            WSABUF m_wsaBuf{};
            sockaddr_in m_from{};
            int m_fromLen = sizeof(sockaddr_in);
            DWORD m_flags = 0;
            wil::unique_event m_callbackEntered{wil::EventOptions::ManualReset};
            wil::unique_event m_releaseCallback{wil::EventOptions::ManualReset};
            std::atomic<uint32_t> m_callbackCompleted{0};
        };

        auto state = std::make_shared<InFlightState>();
        state->m_wsaBuf = {.len = sizeof(state->m_buf), .buf = state->m_buf};
        const auto releaseOnExit = wil::scope_exit([state]() noexcept {
            state->m_releaseCallback.SetEvent();
        });

        OVERLAPPED* const ov = shard->new_request([state](OVERLAPPED*) noexcept {
            state->m_callbackEntered.SetEvent();
            (void)state->m_releaseCallback.wait(5000);
            state->m_callbackCompleted.fetch_add(1, std::memory_order_acq_rel);
        });
        DWORD bytes = 0;
        Assert::AreEqual(SOCKET_ERROR, WSARecvFrom(
            sock.get(), &state->m_wsaBuf, 1, &bytes, &state->m_flags,
            reinterpret_cast<sockaddr*>(&state->m_from), &state->m_fromLen, ov, nullptr));
        Assert::AreEqual<int>(WSA_IO_PENDING, WSAGetLastError());

        // Close socket so the pending WSARecvFrom completes on the shard worker and blocks in the callback.
        sock.reset();
        Assert::IsTrue(state->m_callbackEntered.wait(5000), L"in-flight shard callback did not enter");

        // Launch 3 concurrent shutdown() callers while the callback is still blocked.
        constexpr uint32_t c_shutdownCallers = 3;
        std::atomic<uint32_t> shutdownReturned{0};
        wil::unique_event allShutdownReturned{wil::EventOptions::ManualReset};
        std::vector<std::thread> callers;
        callers.reserve(c_shutdownCallers);
        for (uint32_t i = 0; i < c_shutdownCallers; ++i)
        {
            callers.emplace_back([shard, &shutdownReturned, &allShutdownReturned]() noexcept {
                shard->shutdown();
                if (shutdownReturned.fetch_add(1, std::memory_order_acq_rel) + 1 == c_shutdownCallers)
                {
                    allShutdownReturned.SetEvent();
                }
            });
        }
        const auto joinCallers = wil::scope_exit([&callers, state]() noexcept {
            state->m_releaseCallback.SetEvent();
            for (auto& t : callers)
            {
                if (t.joinable())
                {
                    t.join();
                }
            }
        });

        // Poll until shutdown() closes admission (new_request throws ERROR_OPERATION_ABORTED).
        bool rejectedDuringShutdown = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline)
        {
            try
            {
                OVERLAPPED* const extra = shard->new_request([](OVERLAPPED*) noexcept {});
                shard->cancel_request(extra);
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            catch (const wil::ResultException& ex)
            {
                if (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED))
                {
                    rejectedDuringShutdown = true;
                    break;
                }
                throw;
            }
        }
        Assert::IsTrue(rejectedDuringShutdown,
            L"new_request must throw ERROR_OPERATION_ABORTED once shutdown() closes admission");
        Assert::AreEqual(0u, shutdownReturned.load(std::memory_order_acquire),
            L"No concurrent shutdown() caller may return before the in-flight request finishes");

        // Release in-flight callback -> all concurrent shutdown() callers must return cleanly.
        state->m_releaseCallback.SetEvent();
        Assert::IsTrue(allShutdownReturned.wait(5000),
            L"Concurrent shutdown() callers did not return after in-flight request drained");
        for (auto& t : callers)
        {
            t.join();
        }
        Assert::AreEqual(1u, state->m_callbackCompleted.load(std::memory_order_acquire));

        // Post-shutdown: new_request still throws ERROR_OPERATION_ABORTED and shutdown() is idempotent.
        bool postShutdownRejected = false;
        try
        {
            (void)shard->new_request([](OVERLAPPED*) noexcept {});
        }
        catch (const wil::ResultException& ex)
        {
            postShutdownRejected = (ex.GetErrorCode() == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED));
        }
        Assert::IsTrue(postShutdownRejected, L"Post-shutdown new_request must throw ERROR_OPERATION_ABORTED");
        shard->shutdown();
    }

    TEST_METHOD(EtwRecord_SwapMoveAndEventAssignPreserveOwnedPointerAndNonMovableTraits)
    {
        static_assert(!std::is_copy_constructible_v<ctl::ctEtwRecord>);
        static_assert(!std::is_copy_assignable_v<ctl::ctEtwRecord>);
        static_assert(std::is_nothrow_move_constructible_v<ctl::ctEtwRecord>);
        static_assert(std::is_nothrow_move_assignable_v<ctl::ctEtwRecord>);

        static_assert(!std::is_copy_constructible_v<ctl::ctEtwReader>);
        static_assert(!std::is_copy_assignable_v<ctl::ctEtwReader>);
        static_assert(!std::is_move_constructible_v<ctl::ctEtwReader>);
        static_assert(!std::is_move_assignable_v<ctl::ctEtwReader>);

        static_assert(!std::is_copy_constructible_v<ctl::ctPerformanceCounter>);
        static_assert(!std::is_copy_assignable_v<ctl::ctPerformanceCounter>);
        static_assert(!std::is_move_constructible_v<ctl::ctPerformanceCounter>);
        static_assert(!std::is_move_assignable_v<ctl::ctPerformanceCounter>);

        auto makeStringEvent = [](const wchar_t* text, std::wstring& storage, EVENT_RECORD& ev) {
            storage.assign(text);
            ev = {};
            ev.EventHeader.Flags = EVENT_HEADER_FLAG_STRING_ONLY;
            ev.EventHeader.ThreadId = 42;
            ev.EventHeader.ProcessId = 100;
            ev.UserData = storage.data();
            ev.UserDataLength = static_cast<USHORT>((storage.size() + 1) * sizeof(wchar_t));
        };

        std::wstring storageA;
        std::wstring storageB;
        std::wstring storageC;
        EVENT_RECORD evA{};
        EVENT_RECORD evB{};
        EVENT_RECORD evC{};
        makeStringEvent(L"EtwPayloadAlpha", storageA, evA);
        makeStringEvent(L"EtwPayloadBeta", storageB, evB);
        makeStringEvent(L"EtwPayloadGamma", storageC, evC);

        // 1. Move constructor: destination owns valid m_traceEventInfoPtr, moved-from is null/uninitialized.
        {
            std::unique_ptr<ctl::ctEtwRecord> src = std::make_unique<ctl::ctEtwRecord>(&evA);
            ctl::ctEtwRecord moved(std::move(*src));

            std::wstring value;
            Assert::IsFalse(src->queryEventPropertyStringValue(value),
                L"Moved-from ctEtwRecord must have cleared m_traceEventInfoPtr");
            src.reset(); // destroy source before reading moved destination

            Assert::IsTrue(moved.queryEventPropertyStringValue(value),
                L"Move-constructed ctEtwRecord must keep m_traceEventInfoPtr pointing into its own buffer");
            Assert::AreEqual(std::wstring(L"EtwPayloadAlpha"), value);
        }

        // 2. Move assignment: destination refreshes m_traceEventInfoPtr, moved-from is cleared.
        {
            ctl::ctEtwRecord dst(&evA);
            {
                ctl::ctEtwRecord src(&evB);
                dst = std::move(src);

                std::wstring movedFromValue;
                Assert::IsFalse(src.queryEventPropertyStringValue(movedFromValue),
                    L"Moved-from ctEtwRecord after move-assignment must have cleared m_traceEventInfoPtr");
            }
            std::wstring value;
            Assert::IsTrue(dst.queryEventPropertyStringValue(value),
                L"Move-assigned ctEtwRecord must keep m_traceEventInfoPtr valid after source destruction");
            Assert::AreEqual(std::wstring(L"EtwPayloadBeta"), value);
        }

        // 3. swap(): both objects point into their own swapped buffers (including swap with empty).
        {
            ctl::ctEtwRecord a(&evA);
            ctl::ctEtwRecord b(&evB);
            a.swap(b);

            std::wstring valA;
            std::wstring valB;
            Assert::IsTrue(a.queryEventPropertyStringValue(valA));
            Assert::IsTrue(b.queryEventPropertyStringValue(valB));
            Assert::AreEqual(std::wstring(L"EtwPayloadBeta"), valA);
            Assert::AreEqual(std::wstring(L"EtwPayloadAlpha"), valB);

            ctl::ctEtwRecord empty;
            empty.swap(a);
            Assert::IsFalse(a.queryEventPropertyStringValue(valA),
                L"Record swapped with empty must have null m_traceEventInfoPtr");
            Assert::IsTrue(empty.queryEventPropertyStringValue(valB));
            Assert::AreEqual(std::wstring(L"EtwPayloadBeta"), valB);
        }

        // 4. operator=(const EVENT_RECORD*): refreshes m_traceEventInfoPtr on both empty and populated targets.
        {
            ctl::ctEtwRecord fromEmpty;
            fromEmpty = &evC;
            std::wstring value;
            Assert::IsTrue(fromEmpty.queryEventPropertyStringValue(value),
                L"operator=(const EVENT_RECORD*) on default-constructed ctEtwRecord must set m_traceEventInfoPtr");
            Assert::AreEqual(std::wstring(L"EtwPayloadGamma"), value);

            fromEmpty = &evA;
            Assert::IsTrue(fromEmpty.queryEventPropertyStringValue(value),
                L"operator=(const EVENT_RECORD*) on populated ctEtwRecord must refresh m_traceEventInfoPtr");
            Assert::AreEqual(std::wstring(L"EtwPayloadAlpha"), value);
            Assert::IsTrue(fromEmpty == ctl::ctEtwRecord(&evA));
        }
    }

    CTS_STRESS_TEST_METHOD(ThreadpoolQueue_CancelRacesSubmitAndPostCancelSubmitIsRejected)
    {
        // Part 1: Post-cancel submit() returns false without running the functor or hanging.
        {
            std::atomic<uint32_t> runs{0};
            ctl::ctThreadpoolQueue queue;
            queue.cancel();
            queue.cancel(); // idempotent

            Assert::IsFalse(queue.submit([&runs]() noexcept { runs.fetch_add(1, std::memory_order_acq_rel); }),
                L"Post-cancel submit must be rejected");
            Assert::AreEqual(0u, runs.load(std::memory_order_acquire));
        }

        // Part 2: concurrent cancel() racing submit() never hangs, never runs a functor after cancel() returned,
        // and every submit that returned true either ran or was displaced/discarded (never both).
        for (int round = 0; round < static_cast<int>(ctsUnitTest::StressIterations(10)); ++round)
        {
            wil::unique_event startGate{wil::EventOptions::ManualReset};
            wil::unique_event releaseBlocker{wil::EventOptions::ManualReset};
            std::atomic<uint32_t> runsAfterCancel{0};
            std::atomic<bool> cancelReturned{false};
            std::atomic<uint32_t> acceptedCount{0};
            std::atomic<uint32_t> ranCount{0};

            ctl::ctThreadpoolQueue queue;
            const auto cleanupOnExit = wil::scope_exit([&startGate, &releaseBlocker, &queue]() noexcept {
                startGate.SetEvent();
                releaseBlocker.SetEvent();
                queue.cancel();
            });

            Assert::IsTrue(queue.submit([&releaseBlocker]() noexcept { (void)releaseBlocker.wait(1000); }));

            constexpr size_t c_submitters = 4;
            constexpr size_t c_itemsPerSubmitter = 8;
            std::vector<std::jthread> threads;
            threads.reserve(c_submitters + 2);
            const auto unblockThreadsOnExit = wil::scope_exit([&startGate, &releaseBlocker]() noexcept {
                startGate.SetEvent();
                releaseBlocker.SetEvent();
            });

            for (size_t s = 0; s < c_submitters; ++s)
            {
                threads.emplace_back([&queue, &startGate, &runsAfterCancel, &cancelReturned, &acceptedCount, &ranCount]() {
                    (void)startGate.wait(5000);
                    for (size_t i = 0; i < c_itemsPerSubmitter; ++i)
                    {
                        if (queue.submit([&runsAfterCancel, &cancelReturned, &ranCount]() noexcept {
                                ranCount.fetch_add(1, std::memory_order_acq_rel);
                                if (cancelReturned.load(std::memory_order_acquire))
                                {
                                    runsAfterCancel.fetch_add(1, std::memory_order_acq_rel);
                                }
                            }))
                        {
                            acceptedCount.fetch_add(1, std::memory_order_acq_rel);
                        }
                    }
                });
            }

            // Two concurrent cancel() callers racing the submitters.
            for (int c = 0; c < 2; ++c)
            {
                threads.emplace_back([&queue, &startGate, &releaseBlocker, &cancelReturned]() noexcept {
                    (void)startGate.wait(5000);
                    releaseBlocker.SetEvent();
                    queue.cancel();
                    cancelReturned.store(true, std::memory_order_release);
                });
            }

            startGate.SetEvent();
            for (auto& t : threads)
            {
                t.join();
            }

            Assert::AreEqual(0u, runsAfterCancel.load(std::memory_order_acquire),
                L"No functor may start after cancel() has returned");
            Assert::IsTrue(ranCount.load(std::memory_order_acquire) <= acceptedCount.load(std::memory_order_acquire),
                L"A functor can never run more often than it was accepted");
        }
    }

    TEST_METHOD(SubmitReturnsTrueWhileOpenAndFalseAfterCancel)
    {
        // Part 1: Flat queue returns true while open (idle, queued, and in-place replacement),
        // and returns false after cancel() without executing post-cancel functors.
        {
            struct FlatState
            {
                wil::unique_event m_firstEntered{wil::EventOptions::ManualReset};
                wil::unique_event m_releaseFirst{wil::EventOptions::ManualReset};
                wil::unique_event m_replacementDone{wil::EventOptions::ManualReset};
                std::atomic<uint32_t> m_firstRuns{0};
                std::atomic<uint32_t> m_displacedRuns{0};
                std::atomic<uint32_t> m_replacementRuns{0};
                std::atomic<uint32_t> m_postCancelRuns{0};
            };

            const auto state = std::make_shared<FlatState>();
            ctl::ctThreadpoolQueue queue;
            static_assert(std::is_same_v<decltype(queue.submit([]() noexcept {})), bool>);
            const auto cleanup = wil::scope_exit([state, &queue]() noexcept {
                state->m_releaseFirst.SetEvent();
                queue.cancel();
            });

            // Initial submit onto an idle Flat queue returns true and occupies the single worker.
            const bool acceptedFirst = queue.submit([state]() noexcept {
                state->m_firstRuns.fetch_add(1, std::memory_order_acq_rel);
                state->m_firstEntered.SetEvent();
                (void)state->m_releaseFirst.wait(5000);
            });
            Assert::IsTrue(acceptedFirst, L"Flat submit must return true while open (idle)");
            Assert::IsTrue(state->m_firstEntered.wait(5000), L"First Flat callback did not enter worker");

            // Queuing a pending item while the worker is blocked returns true.
            const bool acceptedPending = queue.submit([state]() noexcept {
                state->m_displacedRuns.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::IsTrue(acceptedPending, L"Flat submit must return true while open (queued)");

            // Replacing the pending item in-place in Flat mode returns true and supersedes the displaced functor.
            const bool acceptedReplacement = queue.submit([state]() noexcept {
                state->m_replacementRuns.fetch_add(1, std::memory_order_acq_rel);
                state->m_replacementDone.SetEvent();
            });
            Assert::IsTrue(acceptedReplacement, L"Flat submit must return true on in-place replacement");

            state->m_releaseFirst.SetEvent();
            Assert::IsTrue(state->m_replacementDone.wait(5000), L"Replacement Flat callback did not run");

            queue.cancel();
            Assert::AreEqual(1u, state->m_firstRuns.load(std::memory_order_acquire));
            Assert::AreEqual(0u, state->m_displacedRuns.load(std::memory_order_acquire));
            Assert::AreEqual(1u, state->m_replacementRuns.load(std::memory_order_acquire));

            // Post-cancel submits return false and never invoke their functors (including after idempotent cancel).
            const bool postCancelFirst = queue.submit([state]() noexcept {
                state->m_postCancelRuns.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::IsFalse(postCancelFirst, L"Flat submit must return false after cancel()");

            queue.cancel();
            const bool postCancelSecond = queue.submit([state]() noexcept {
                state->m_postCancelRuns.fetch_add(1, std::memory_order_acq_rel);
            });
            Assert::IsFalse(postCancelSecond, L"Flat submit must remain false after repeated cancel()");
            Assert::AreEqual(0u, state->m_postCancelRuns.load(std::memory_order_acquire),
                L"Post-cancel Flat functors must never run");
        }
    }
};
}
