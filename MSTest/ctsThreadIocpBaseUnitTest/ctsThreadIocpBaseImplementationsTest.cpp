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

#include <windows.h>
#include "ctThreadIocp_shard.hpp"
#include "ctThreadIocp.hpp"
#include <vector>
#include <memory>
#include <functional>

// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace std;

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

            // callback will capture the event and the buffer content
            const auto callback = [done, &buf](OVERLAPPED* ov) {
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

            // create an overlapped-backed request with a callback that would fail the test if called
            const auto badCallback = [](OVERLAPPED* ov) { (void)ov; Assert::Fail(L"Callback should not be invoked"); };
            OVERLAPPED* ov = tp->new_request(badCallback);
            Assert::IsNotNull(ov);

            // simulate immediate failure of the API that consumes the overlapped (e.g., send failed)
            // caller must call cancel_request to free the request
            tp->cancel_request(ov);

            closesocket(s);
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

        // 1. Idle multi-worker shutdown where batchSize > workerCount: a single worker can dequeue multiple
        //    null sentinels in one GetQueuedCompletionStatusEx call and must re-post extras so siblings exit.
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

    TEST_METHOD(ShardThrowingCallbackStillDrainsAndShutsDown)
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

        const auto postReceive = [](const std::shared_ptr<ScenarioState>& state, size_t slotIndex, std::function<void(OVERLAPPED*)> callback) {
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

            // Phase 1: post throwing callback(s) ahead of non-throwing callbacks so a single
            // GetQueuedCompletionStatusEx batch can contain throwing and non-throwing entries together.
            for (uint32_t i = 0; i < throwingCount; ++i)
            {
                auto tracker = std::make_shared<CaptureTracker>(state);
                postReceive(state, slotIndex++, [tracker = std::move(tracker)](OVERLAPPED*) {
                    tracker->m_state->m_throwingEntered.fetch_add(1, std::memory_order_acq_rel);
                    throw std::runtime_error("test throwing callback");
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

            // Phase 2: post subsequent completions after the throwing burst to verify workers
            // remained alive, leaving postThrowAbortCount receives pending to drain on socket close.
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
                L"ctThreadIocp_shard shutdown deadlocked after throwing IOCP callback(s)");
            Assert::IsTrue(throwingDestroyed,
                L"Throwing callback captures were not destroyed (ctThreadIocpCallbackInfo leaked)");
            Assert::IsTrue(phase1NormalDone,
                L"Non-throwing callbacks in the same completion burst as throwing callback(s) did not drain");
            Assert::IsTrue(phase2SendCompleted,
                L"Subsequent completions after throwing callback(s) did not execute (worker thread(s) did not survive)");
            Assert::AreEqual(throwingCount, state->m_throwingEntered.load(std::memory_order_acquire),
                L"Expected every throwing callback to be invoked");
            Assert::AreEqual(throwingCount, state->m_throwingCapturesDestroyed.load(std::memory_order_acquire),
                L"Expected every throwing callback's captured tracker to be destroyed");
            Assert::AreEqual(burstNormalCount, state->m_phase1NormalCompleted.load(std::memory_order_acquire),
                L"Expected all Phase 1 non-throwing callbacks to complete");
            Assert::AreEqual(postThrowSendCount + postThrowAbortCount,
                state->m_phase2NormalCompleted.load(std::memory_order_acquire),
                L"Expected all Phase 2 non-throwing callbacks (sent and socket-close aborted) to complete");
        };

        // 1. Fewer throwing callbacks than workers (1 throw on 2 workers): prior to BH-01 fix, a leaked
        //    m_pendingRequests count permanently deadlocks the surviving sibling worker in ShutdownAndJoin().
        runScenario(/*throwingCount=*/1, /*burstNormalCount=*/5, /*postThrowSendCount=*/2, /*postThrowAbortCount=*/2);

        // 2. More throwing callbacks than workers (3 throws on 2 workers): proves worker threads themselves
        //    survive throwing callbacks rather than exiting and leaving zero workers for subsequent completions.
        runScenario(/*throwingCount=*/3, /*burstNormalCount=*/3, /*postThrowSendCount=*/2, /*postThrowAbortCount=*/2);
    }
};
}
