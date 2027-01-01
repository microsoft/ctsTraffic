/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include "CppUnitTest.h"

// cpp headers
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>
// os headers
#include <Windows.h>
// ctl headers
#include "ctPendingCounter.hpp"
#include "ctRundownCounter.hpp"
#include "ctThreadIocp.hpp"
// wil headers always included last
#include <wil/resource.h>

#include "..\ctsStressSupport.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace ctsUnitTest
{
namespace
{
constexpr auto c_waitTimeout = std::chrono::seconds(5);
constexpr auto c_negativeCheckDelay = std::chrono::milliseconds(20);
constexpr size_t c_destroyStressIterations = 400;
constexpr size_t c_destroyStressWorkers = 3;

template <typename Predicate>
bool WaitForCondition(Predicate&& predicate, std::chrono::milliseconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!predicate())
    {
        if (std::chrono::steady_clock::now() >= deadline)
        {
            return false;
        }
        std::this_thread::yield();
    }
    return true;
}
} // namespace

TEST_CLASS(ctPendingCounterUnitTest)
{
public:
    TEST_METHOD(TrivialDestructionAndInitialState)
    {
        static_assert(std::is_trivially_destructible_v<ctl::ctPendingCounter>);
        static_assert(!std::is_copy_constructible_v<ctl::ctPendingCounter>);
        static_assert(!std::is_copy_assignable_v<ctl::ctPendingCounter>);
        static_assert(!std::is_move_constructible_v<ctl::ctPendingCounter>);
        static_assert(!std::is_move_assignable_v<ctl::ctPendingCounter>);

        static_assert(!std::is_copy_constructible_v<ctl::ctPendingCounter::ScopedRef>);
        static_assert(!std::is_copy_assignable_v<ctl::ctPendingCounter::ScopedRef>);
        static_assert(std::is_nothrow_move_constructible_v<ctl::ctPendingCounter::ScopedRef>);
        static_assert(std::is_nothrow_move_assignable_v<ctl::ctPendingCounter::ScopedRef>);

        constinit static ctl::ctPendingCounter s_staticCounter;
        Assert::AreEqual<size_t>(0, s_staticCounter.Count());

        ctl::ctPendingCounter counter;
        Assert::AreEqual<size_t>(0, counter.Count());
        counter.WaitUntilZero();
        Assert::AreEqual<size_t>(0, counter.Count());
    }

    TEST_METHOD(SingleThreadedIncrementDecrementAndReusableCycles)
    {
        ctl::ctPendingCounter counter;

        counter.Increment();
        Assert::AreEqual<size_t>(1, counter.Count());
        counter.Increment();
        counter.Increment();
        Assert::AreEqual<size_t>(3, counter.Count());

        counter.Decrement();
        Assert::AreEqual<size_t>(2, counter.Count());
        counter.Decrement();
        Assert::AreEqual<size_t>(1, counter.Count());
        counter.Decrement();
        Assert::AreEqual<size_t>(0, counter.Count());

        counter.WaitUntilZero();
        Assert::AreEqual<size_t>(0, counter.Count());

        // WaitUntilZero() does not close admission: subsequent cycles reuse the counter cleanly.
        {
            auto guard = counter.AcquireScoped();
            Assert::IsTrue(static_cast<bool>(guard));
            Assert::AreEqual<size_t>(1, counter.Count());
        }
        Assert::AreEqual<size_t>(0, counter.Count());
        counter.WaitUntilZero();
        Assert::AreEqual<size_t>(0, counter.Count());
    }

    TEST_METHOD(ScopedRefMoveResetReleaseAndExceptionUnwind)
    {
        ctl::ctPendingCounter counterA;
        ctl::ctPendingCounter counterB;

        // Default-constructed ScopedRef is empty and safe to reset/release.
        ctl::ctPendingCounter::ScopedRef emptyRef;
        Assert::IsFalse(static_cast<bool>(emptyRef));
        emptyRef.reset();
        emptyRef.release();
        Assert::IsFalse(static_cast<bool>(emptyRef));

        // Move construction transfers ownership without changing count.
        auto refA = counterA.AcquireScoped();
        Assert::IsTrue(static_cast<bool>(refA));
        Assert::AreEqual<size_t>(1, counterA.Count());

        ctl::ctPendingCounter::ScopedRef movedRef(std::move(refA));
        Assert::IsFalse(static_cast<bool>(refA));
        Assert::IsTrue(static_cast<bool>(movedRef));
        Assert::AreEqual<size_t>(1, counterA.Count());

        // Move assignment onto an active ScopedRef decrements the previously owned counter.
        auto refB = counterB.AcquireScoped();
        Assert::AreEqual<size_t>(1, counterB.Count());
        movedRef = std::move(refB);
        Assert::IsFalse(static_cast<bool>(refB));
        Assert::IsTrue(static_cast<bool>(movedRef));
        Assert::AreEqual<size_t>(0, counterA.Count());
        Assert::AreEqual<size_t>(1, counterB.Count());

        // Self-move assignment leaves ownership and count intact.
        auto& selfAlias = movedRef;
        movedRef = std::move(selfAlias);
        Assert::IsTrue(static_cast<bool>(movedRef));
        Assert::AreEqual<size_t>(1, counterB.Count());

        // Move assignment from an empty ScopedRef releases the active reference.
        ctl::ctPendingCounter::ScopedRef blankRef;
        movedRef = std::move(blankRef);
        Assert::IsFalse(static_cast<bool>(movedRef));
        Assert::AreEqual<size_t>(0, counterB.Count());

        // Explicit reset() decrements immediately and is idempotent.
        auto resetRef = counterA.AcquireScoped();
        Assert::AreEqual<size_t>(1, counterA.Count());
        resetRef.reset();
        Assert::IsFalse(static_cast<bool>(resetRef));
        Assert::AreEqual<size_t>(0, counterA.Count());
        resetRef.reset();
        Assert::AreEqual<size_t>(0, counterA.Count());

        // release() disarms RAII without decrementing; caller decrements manually.
        {
            auto releasedRef = counterA.AcquireScoped();
            Assert::AreEqual<size_t>(1, counterA.Count());
            releasedRef.release();
            Assert::IsFalse(static_cast<bool>(releasedRef));
        }
        Assert::AreEqual<size_t>(1, counterA.Count());
        counterA.Decrement();
        Assert::AreEqual<size_t>(0, counterA.Count());

        // Exception unwind releases ScopedRef automatically.
        bool caught = false;
        try
        {
            auto unwindGuard = counterA.AcquireScoped();
            Assert::AreEqual<size_t>(1, counterA.Count());
            throw std::runtime_error("forced unwind");
        }
        catch (const std::runtime_error&)
        {
            caught = true;
        }
        Assert::IsTrue(caught);
        Assert::AreEqual<size_t>(0, counterA.Count());
    }

    TEST_METHOD(WaitUntilZeroForTimesOutWhileAReferenceIsHeld)
    {
        ctl::ctPendingCounter counter;
        Assert::IsTrue(counter.WaitUntilZeroFor(0));

        auto ref = counter.AcquireScoped();
        Assert::IsFalse(counter.WaitUntilZeroFor(10));

        std::jthread releaser([held = std::move(ref)]() mutable noexcept {
            Sleep(10);
            held.reset();
        });
        Assert::IsTrue(counter.WaitUntilZeroFor(60000));
    }

    TEST_METHOD(WaitUntilZeroBlocksUntilLastDecrementAndWakesMultipleWaiters)
    {
        struct WaitState
        {
            ctl::ctPendingCounter counter;
            std::atomic<size_t> waitersStarted{0};
            std::atomic<size_t> waitersFinished{0};
            std::atomic<size_t> observedZeroCount{0};
        };

        auto state = std::make_shared<WaitState>();
        auto ref1 = state->counter.AcquireScoped();
        auto ref2 = state->counter.AcquireScoped();
        Assert::AreEqual<size_t>(2, state->counter.Count());

        constexpr size_t c_waiterCount = 2;
        std::vector<std::jthread> waiters;
        waiters.reserve(c_waiterCount);

        // Ensure held references are released before jthreads join even if an Assert throws.
        const auto releaseRefsOnExit = wil::scope_exit([&ref1, &ref2]() noexcept {
            ref1.reset();
            ref2.reset();
        });

        for (size_t i = 0; i < c_waiterCount; ++i)
        {
            waiters.emplace_back([state]() noexcept {
                state->waitersStarted.fetch_add(1, std::memory_order_release);
                state->counter.WaitUntilZero();
                if (0 == state->counter.Count())
                {
                    state->observedZeroCount.fetch_add(1, std::memory_order_relaxed);
                }
                state->waitersFinished.fetch_add(1, std::memory_order_release);
            });
        }

        Assert::IsTrue(WaitForCondition(
            [&state]() noexcept { return state->waitersStarted.load(std::memory_order_acquire) == c_waiterCount; },
            c_waitTimeout));

        std::this_thread::sleep_for(c_negativeCheckDelay);
        Assert::AreEqual<size_t>(0, state->waitersFinished.load(std::memory_order_acquire));

        // Dropping the first of two refs must not unblock either waiter.
        ref1.reset();
        Assert::AreEqual<size_t>(1, state->counter.Count());
        std::this_thread::sleep_for(c_negativeCheckDelay);
        Assert::AreEqual<size_t>(0, state->waitersFinished.load(std::memory_order_acquire));

        // Dropping the final ref wakes all waiters promptly.
        ref2.reset();
        Assert::IsTrue(WaitForCondition(
            [&state]() noexcept { return state->waitersFinished.load(std::memory_order_acquire) == c_waiterCount; },
            c_waitTimeout));

        for (auto& waiter : waiters)
        {
            waiter.join();
        }
        Assert::AreEqual<size_t>(0, state->counter.Count());
        Assert::AreEqual(c_waiterCount, state->observedZeroCount.load(std::memory_order_relaxed));
    }

    TEST_METHOD(MultiThreadedContentionAndRepeatedWaitCycles)
    {
        struct WaveState
        {
            ctl::ctPendingCounter counter;
            std::atomic<size_t> completedOps{0};
        };

        constexpr size_t c_waveCount = 3;
        constexpr size_t c_workerCount = 8;
        constexpr size_t c_iterationsPerWorker = 1000;

        auto state = std::make_shared<WaveState>();

        for (size_t wave = 0; wave < c_waveCount; ++wave)
        {
            state->completedOps.store(0, std::memory_order_relaxed);

            // Hold a wave anchor so concurrent WaitUntilZero() calls block while workers churn.
            auto waveAnchor = state->counter.AcquireScoped();

            std::vector<std::jthread> workers;
            workers.reserve(c_workerCount);

            std::vector<std::jthread> waiters;
            constexpr size_t c_waiterCount = 2;
            waiters.reserve(c_waiterCount);

            const auto releaseAnchorOnExit = wil::scope_exit([&waveAnchor]() noexcept {
                waveAnchor.reset();
            });

            for (size_t w = 0; w < c_workerCount; ++w)
            {
                workers.emplace_back([state, workerIndex = w]() noexcept {
                    for (size_t iter = 0; iter < c_iterationsPerWorker; ++iter)
                    {
                        if ((iter + workerIndex) % 2 == 0)
                        {
                            const auto scoped = state->counter.AcquireScoped();
                            state->completedOps.fetch_add(1, std::memory_order_relaxed);
                        }
                        else
                        {
                            state->counter.Increment();
                            state->completedOps.fetch_add(1, std::memory_order_relaxed);
                            state->counter.Decrement();
                        }
                    }
                });
            }

            for (size_t i = 0; i < c_waiterCount; ++i)
            {
                waiters.emplace_back([state]() noexcept {
                    state->counter.WaitUntilZero();
                });
            }

            for (auto& worker : workers)
            {
                worker.join();
            }

            waveAnchor.reset();
            state->counter.WaitUntilZero();

            for (auto& waiter : waiters)
            {
                waiter.join();
            }

            Assert::AreEqual<size_t>(0, state->counter.Count());
            Assert::AreEqual(c_workerCount * c_iterationsPerWorker, state->completedOps.load(std::memory_order_relaxed));
        }
    }

    CTS_STRESS_TEST_METHOD(DestroyImmediatelyAfterWaitUntilZeroStress)
    {
        struct StressState
        {
            std::mutex mutex;
            std::condition_variable cv;
            std::vector<ctl::ctPendingCounter::ScopedRef> refs{c_destroyStressWorkers};
            size_t epoch = 0;
            size_t completedInEpoch = 0;
            bool stop = false;
        };

        auto state = std::make_shared<StressState>();
        std::vector<std::jthread> workers;
        workers.reserve(c_destroyStressWorkers);

        // Declared after workers so it runs before jthreads join on any exit path.
        const auto stopWorkersOnExit = wil::scope_exit([&state]() {
            {
                std::lock_guard lock(state->mutex);
                state->stop = true;
            }
            state->cv.notify_all();
        });

        for (size_t idx = 0; idx < c_destroyStressWorkers; ++idx)
        {
            workers.emplace_back([state, idx]() {
                size_t seenEpoch = 0;
                for (;;)
                {
                    ctl::ctPendingCounter::ScopedRef localRef;
                    {
                        std::unique_lock lock(state->mutex);
                        state->cv.wait(lock, [&state, seenEpoch]() noexcept {
                            return state->stop || state->epoch != seenEpoch;
                        });
                        if (state->stop)
                        {
                            break;
                        }
                        seenEpoch = state->epoch;
                        localRef = std::move(state->refs[idx]);
                    }

                    // Vary timing so Decrement() frequently wakes a sleeping WaitUntilZero().
                    if (0 == idx && (seenEpoch % 2) == 1)
                    {
                        std::this_thread::yield();
                    }
                    localRef.reset();

                    {
                        std::lock_guard lock(state->mutex);
                        ++state->completedInEpoch;
                        if (state->completedInEpoch == c_destroyStressWorkers)
                        {
                            state->cv.notify_all();
                        }
                    }
                }
            });
        }

        for (size_t iter = 0; iter < ctsUnitTest::StressIterations(c_destroyStressIterations); ++iter)
        {
            auto counter = std::make_unique<ctl::ctPendingCounter>();
            {
                std::lock_guard lock(state->mutex);
                for (size_t i = 0; i < c_destroyStressWorkers; ++i)
                {
                    state->refs[i] = counter->AcquireScoped();
                }
                state->completedInEpoch = 0;
                ++state->epoch;
            }
            state->cv.notify_all();

            // Destroy the heap-allocated counter immediately after WaitUntilZero() returns,
            // before synchronizing with workers, exercising wake-inside-m_lock lifetime safety.
            counter->WaitUntilZero();
            counter.reset();

            {
                std::unique_lock lock(state->mutex);
                state->cv.wait(lock, [&state]() noexcept {
                    return state->completedInEpoch == c_destroyStressWorkers;
                });
            }
        }
    }
};

TEST_CLASS(ctRundownCounterUnitTest)
{
public:
    TEST_METHOD(TrivialDestructionAndInitialState)
    {
        static_assert(std::is_trivially_destructible_v<ctl::ctRundownCounter>);
        static_assert(!std::is_copy_constructible_v<ctl::ctRundownCounter>);
        static_assert(!std::is_copy_assignable_v<ctl::ctRundownCounter>);
        static_assert(!std::is_move_constructible_v<ctl::ctRundownCounter>);
        static_assert(!std::is_move_assignable_v<ctl::ctRundownCounter>);

        static_assert(!std::is_copy_constructible_v<ctl::ctRundownCounter::ScopedRef>);
        static_assert(!std::is_copy_assignable_v<ctl::ctRundownCounter::ScopedRef>);
        static_assert(std::is_nothrow_move_constructible_v<ctl::ctRundownCounter::ScopedRef>);
        static_assert(std::is_nothrow_move_assignable_v<ctl::ctRundownCounter::ScopedRef>);

        constinit static ctl::ctRundownCounter s_staticCounter;
        Assert::AreEqual<size_t>(0, s_staticCounter.Count());
        Assert::IsFalse(s_staticCounter.IsShuttingDown());

        ctl::ctRundownCounter counter;
        Assert::AreEqual<size_t>(0, counter.Count());
        Assert::IsFalse(counter.IsShuttingDown());

        counter.ShutdownAndWait();
        Assert::IsTrue(counter.IsShuttingDown());
        Assert::AreEqual<size_t>(0, counter.Count());
    }

    // Verifies header-only ctl::ctThreadIocp compiles and links cleanly across multiple
    // translation units in the same binary without ODR / duplicate-symbol errors.
    TEST_METHOD(HeaderOnlyThreadIocp_SecondTranslationUnitLinksAndRunsCleanly)
    {
        WSADATA wsa{};
        Assert::AreEqual(0, WSAStartup(WINSOCK_VERSION, &wsa));
        const auto wsaCleanup = wil::scope_exit([]() noexcept {
            WSACleanup();
        });

        wil::unique_socket sock(WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED));
        Assert::AreNotEqual(INVALID_SOCKET, sock.get());

        ctl::ctThreadIocp iocp(sock.get());
        std::atomic<uint32_t> drainedCount{0};
        iocp.close_async([&drainedCount]() noexcept {
            drainedCount.fetch_add(1, std::memory_order_acq_rel);
        });
        Assert::AreEqual(1u, drainedCount.load(std::memory_order_acquire));
    }

    TEST_METHOD(TryAcquireScopedMoveResetReleaseAndExceptionUnwind)
    {
        ctl::ctRundownCounter counterA;
        ctl::ctRundownCounter counterB;

        // Default-constructed ScopedRef is empty and safe to reset/release.
        ctl::ctRundownCounter::ScopedRef emptyRef;
        Assert::IsFalse(static_cast<bool>(emptyRef));
        emptyRef.reset();
        emptyRef.release();
        Assert::IsFalse(static_cast<bool>(emptyRef));

        // Direct TryIncrement / Decrement while open.
        Assert::IsTrue(counterA.TryIncrement());
        Assert::AreEqual<size_t>(1, counterA.Count());
        counterA.Decrement();
        Assert::AreEqual<size_t>(0, counterA.Count());

        // TryAcquireScoped + move constructor.
        auto refA = counterA.TryIncrementScoped();
        Assert::IsTrue(static_cast<bool>(refA));
        Assert::AreEqual<size_t>(1, counterA.Count());

        ctl::ctRundownCounter::ScopedRef movedRef(std::move(refA));
        Assert::IsFalse(static_cast<bool>(refA));
        Assert::IsTrue(static_cast<bool>(movedRef));
        Assert::AreEqual<size_t>(1, counterA.Count());

        // Move assignment onto an active ScopedRef decrements the previously owned counter.
        auto refB = counterB.TryIncrementScoped();
        Assert::IsTrue(static_cast<bool>(refB));
        Assert::AreEqual<size_t>(1, counterB.Count());
        movedRef = std::move(refB);
        Assert::IsFalse(static_cast<bool>(refB));
        Assert::IsTrue(static_cast<bool>(movedRef));
        Assert::AreEqual<size_t>(0, counterA.Count());
        Assert::AreEqual<size_t>(1, counterB.Count());

        // Self-move assignment leaves ownership and count intact.
        auto& selfAlias = movedRef;
        movedRef = std::move(selfAlias);
        Assert::IsTrue(static_cast<bool>(movedRef));
        Assert::AreEqual<size_t>(1, counterB.Count());

        // Move assignment from an empty ScopedRef releases the active reference.
        ctl::ctRundownCounter::ScopedRef blankRef;
        movedRef = std::move(blankRef);
        Assert::IsFalse(static_cast<bool>(movedRef));
        Assert::AreEqual<size_t>(0, counterB.Count());

        // Explicit reset() decrements immediately and is idempotent.
        auto resetRef = counterA.TryIncrementScoped();
        Assert::IsTrue(static_cast<bool>(resetRef));
        Assert::AreEqual<size_t>(1, counterA.Count());
        resetRef.reset();
        Assert::IsFalse(static_cast<bool>(resetRef));
        Assert::AreEqual<size_t>(0, counterA.Count());
        resetRef.reset();
        Assert::AreEqual<size_t>(0, counterA.Count());

        // release() disarms RAII without decrementing; caller decrements manually.
        {
            auto releasedRef = counterA.TryIncrementScoped();
            Assert::IsTrue(static_cast<bool>(releasedRef));
            Assert::AreEqual<size_t>(1, counterA.Count());
            releasedRef.release();
            Assert::IsFalse(static_cast<bool>(releasedRef));
        }
        Assert::AreEqual<size_t>(1, counterA.Count());
        counterA.Decrement();
        Assert::AreEqual<size_t>(0, counterA.Count());

        // Exception unwind releases ScopedRef automatically.
        bool caught = false;
        try
        {
            auto unwindGuard = counterA.TryIncrementScoped();
            Assert::IsTrue(static_cast<bool>(unwindGuard));
            Assert::AreEqual<size_t>(1, counterA.Count());
            throw std::runtime_error("forced unwind");
        }
        catch (const std::runtime_error&)
        {
            caught = true;
        }
        Assert::IsTrue(caught);
        Assert::AreEqual<size_t>(0, counterA.Count());
    }

    TEST_METHOD(RejectsAdmissionAfterShutdownAndWait)
    {
        ctl::ctRundownCounter counter;
        counter.ShutdownAndWait();

        Assert::IsTrue(counter.IsShuttingDown());
        Assert::AreEqual<size_t>(0, counter.Count());
        Assert::IsFalse(counter.TryIncrement());
        Assert::AreEqual<size_t>(0, counter.Count());

        const auto rejected = counter.TryIncrementScoped();
        Assert::IsFalse(static_cast<bool>(rejected));
        Assert::AreEqual<size_t>(0, counter.Count());
        Assert::IsTrue(counter.IsShuttingDown());
    }

    TEST_METHOD(ShutdownAndWaitBlocksActiveRefsAndRejectsNewArrivalsDuringDrain)
    {
        struct DrainState
        {
            ctl::ctRundownCounter counter;
            std::atomic<bool> shutdownReturned{false};
        };

        auto state = std::make_shared<DrainState>();
        auto activeRef = state->counter.TryIncrementScoped();
        Assert::IsTrue(static_cast<bool>(activeRef));
        Assert::AreEqual<size_t>(1, state->counter.Count());

        std::jthread shutdownThread([state]() noexcept {
            state->counter.ShutdownAndWait();
            state->shutdownReturned.store(true, std::memory_order_release);
        });

        const auto releaseOnExit = wil::scope_exit([&activeRef]() noexcept {
            activeRef.reset();
        });

        // Wait until ShutdownAndWait() has closed admission.
        Assert::IsTrue(WaitForCondition(
            [&state]() noexcept { return state->counter.IsShuttingDown(); },
            c_waitTimeout));

        // While activeRef is still held, ShutdownAndWait() must block and new admissions must fail.
        std::this_thread::sleep_for(c_negativeCheckDelay);
        Assert::IsFalse(state->shutdownReturned.load(std::memory_order_acquire));
        Assert::IsFalse(state->counter.TryIncrement());
        const auto deniedRef = state->counter.TryIncrementScoped();
        Assert::IsFalse(static_cast<bool>(deniedRef));
        Assert::AreEqual<size_t>(1, state->counter.Count());

        // Releasing the active reference unblocks ShutdownAndWait().
        activeRef.reset();
        Assert::IsTrue(WaitForCondition(
            [&state]() noexcept { return state->shutdownReturned.load(std::memory_order_acquire); },
            c_waitTimeout));

        shutdownThread.join();
        Assert::AreEqual<size_t>(0, state->counter.Count());
        Assert::IsTrue(state->counter.IsShuttingDown());
    }

    CTS_STRESS_TEST_METHOD(ConcurrentAndRepeatedShutdownAndWaitAreIdempotent)
    {
        struct ConcurrentShutdownState
        {
            ctl::ctRundownCounter counter;
            std::atomic<size_t> started{0};
            std::atomic<size_t> finished{0};
        };

        constexpr size_t c_waiterCount = 4;
        auto state = std::make_shared<ConcurrentShutdownState>();
        auto activeRef = state->counter.TryIncrementScoped();
        Assert::IsTrue(static_cast<bool>(activeRef));

        std::vector<std::jthread> waiters;
        waiters.reserve(c_waiterCount);

        const auto releaseOnExit = wil::scope_exit([&activeRef]() noexcept {
            activeRef.reset();
        });

        for (size_t i = 0; i < c_waiterCount; ++i)
        {
            waiters.emplace_back([state]() noexcept {
                state->started.fetch_add(1, std::memory_order_release);
                state->counter.ShutdownAndWait();
                state->finished.fetch_add(1, std::memory_order_release);
            });
        }

        Assert::IsTrue(WaitForCondition(
            [&state]() noexcept {
                return state->started.load(std::memory_order_acquire) == c_waiterCount &&
                       state->counter.IsShuttingDown();
            },
            c_waitTimeout));

        std::this_thread::sleep_for(c_negativeCheckDelay);
        Assert::AreEqual<size_t>(0, state->finished.load(std::memory_order_acquire));

        activeRef.reset();
        Assert::IsTrue(WaitForCondition(
            [&state]() noexcept { return state->finished.load(std::memory_order_acquire) == c_waiterCount; },
            c_waitTimeout));

        for (auto& waiter : waiters)
        {
            waiter.join();
        }

        // Subsequent ShutdownAndWait() after drain is idempotent and returns immediately.
        state->counter.ShutdownAndWait();
        Assert::IsTrue(state->counter.IsShuttingDown());
        Assert::AreEqual<size_t>(0, state->counter.Count());
    }

    TEST_METHOD(ResetReopensAdmissionAcrossMultipleLifecycleEpochs)
    {
        ctl::ctRundownCounter counter;
        constexpr size_t c_epochCount = 5;

        for (size_t epoch = 0; epoch < c_epochCount; ++epoch)
        {
            Assert::IsFalse(counter.IsShuttingDown());
            Assert::AreEqual<size_t>(0, counter.Count());

            Assert::IsTrue(counter.TryIncrement());
            {
                auto scoped = counter.TryIncrementScoped();
                Assert::IsTrue(static_cast<bool>(scoped));
                Assert::AreEqual<size_t>(2, counter.Count());
            }
            Assert::AreEqual<size_t>(1, counter.Count());
            counter.Decrement();
            Assert::AreEqual<size_t>(0, counter.Count());

            counter.ShutdownAndWait();
            Assert::IsTrue(counter.IsShuttingDown());
            Assert::IsFalse(counter.TryIncrement());
            Assert::IsFalse(static_cast<bool>(counter.TryIncrementScoped()));

            counter.Reset();
            Assert::IsFalse(counter.IsShuttingDown());
            Assert::AreEqual<size_t>(0, counter.Count());
        }

        // Final epoch: admit after Reset(), release, and drain via ShutdownAndWait().
        {
            auto reopened = counter.TryIncrementScoped();
            Assert::IsTrue(static_cast<bool>(reopened));
            Assert::AreEqual<size_t>(1, counter.Count());
        }
        counter.ShutdownAndWait();
        Assert::IsTrue(counter.IsShuttingDown());
        Assert::AreEqual<size_t>(0, counter.Count());
    }

    CTS_STRESS_TEST_METHOD(MultiThreadedAdmissionStormRacingShutdownAndReset)
    {
        struct StormState
        {
            ctl::ctRundownCounter counter;
            std::atomic<bool> stopWorkers{false};
            std::atomic<bool> shutdownCompleted{false};
            std::atomic<size_t> totalAdmissions{0};
            std::atomic<size_t> inFlight{0};
            std::atomic<size_t> postShutdownViolations{0};
        };

        const size_t c_roundCount = ctsUnitTest::StressIterations(10);
        constexpr size_t c_workerCount = 8;

        auto state = std::make_shared<StormState>();

        for (size_t round = 0; round < c_roundCount; ++round)
        {
            state->stopWorkers.store(false, std::memory_order_relaxed);
            state->shutdownCompleted.store(false, std::memory_order_relaxed);
            state->totalAdmissions.store(0, std::memory_order_relaxed);
            state->inFlight.store(0, std::memory_order_relaxed);
            state->postShutdownViolations.store(0, std::memory_order_relaxed);

            std::vector<std::jthread> workers;
            workers.reserve(c_workerCount);

            const auto stopWorkersOnExit = wil::scope_exit([&state]() noexcept {
                state->stopWorkers.store(true, std::memory_order_release);
            });

            for (size_t w = 0; w < c_workerCount; ++w)
            {
                workers.emplace_back([state]() noexcept {
                    while (!state->stopWorkers.load(std::memory_order_acquire))
                    {
                        if (auto guard = state->counter.TryIncrementScoped())
                        {
                            state->inFlight.fetch_add(1, std::memory_order_acq_rel);
                            state->totalAdmissions.fetch_add(1, std::memory_order_release);
                            if (state->shutdownCompleted.load(std::memory_order_acquire))
                            {
                                state->postShutdownViolations.fetch_add(1, std::memory_order_relaxed);
                            }
                            std::this_thread::yield();
                            if (state->shutdownCompleted.load(std::memory_order_acquire))
                            {
                                state->postShutdownViolations.fetch_add(1, std::memory_order_relaxed);
                            }
                            state->inFlight.fetch_sub(1, std::memory_order_acq_rel);
                        }
                        else
                        {
                            std::this_thread::yield();
                        }
                    }
                });
            }

            // Let workers actively admit before initiating shutdown.
            Assert::IsTrue(WaitForCondition(
                [&state]() noexcept { return state->totalAdmissions.load(std::memory_order_acquire) > 0; },
                c_waitTimeout));

            state->counter.ShutdownAndWait();
            state->shutdownCompleted.store(true, std::memory_order_release);

            // Immediately upon ShutdownAndWait() returning, zero workers may be inside an admitted section.
            Assert::AreEqual<size_t>(0, state->inFlight.load(std::memory_order_acquire));
            Assert::AreEqual<size_t>(0, state->counter.Count());
            Assert::IsTrue(state->counter.IsShuttingDown());

            // Give workers a brief window to keep attempting TryAcquireScoped() against the closed counter.
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            Assert::AreEqual<size_t>(0, state->inFlight.load(std::memory_order_acquire));

            state->stopWorkers.store(true, std::memory_order_release);
            for (auto& worker : workers)
            {
                worker.join();
            }

            Assert::AreEqual<size_t>(0, state->postShutdownViolations.load(std::memory_order_relaxed));
            Assert::AreEqual<size_t>(0, state->counter.Count());

            state->counter.Reset();
            Assert::IsFalse(state->counter.IsShuttingDown());
            Assert::AreEqual<size_t>(0, state->counter.Count());
        }
    }

    CTS_STRESS_TEST_METHOD(DestroyImmediatelyAfterShutdownAndWaitStress)
    {
        struct StressState
        {
            std::mutex mutex;
            std::condition_variable cv;
            std::vector<ctl::ctRundownCounter::ScopedRef> refs{c_destroyStressWorkers};
            const ctl::ctRundownCounter* activeCounterForProbe = nullptr;
            size_t epoch = 0;
            size_t completedInEpoch = 0;
            bool stop = false;
        };

        auto state = std::make_shared<StressState>();
        std::vector<std::jthread> workers;
        workers.reserve(c_destroyStressWorkers);

        // Declared after workers so it runs before jthreads join on any exit path.
        const auto stopWorkersOnExit = wil::scope_exit([&state]() {
            {
                std::lock_guard lock(state->mutex);
                state->stop = true;
            }
            state->cv.notify_all();
        });

        for (size_t idx = 0; idx < c_destroyStressWorkers; ++idx)
        {
            workers.emplace_back([state, idx]() {
                size_t seenEpoch = 0;
                for (;;)
                {
                    ctl::ctRundownCounter::ScopedRef localRef;
                    const ctl::ctRundownCounter* probeCounter = nullptr;
                    {
                        std::unique_lock lock(state->mutex);
                        state->cv.wait(lock, [&state, seenEpoch]() noexcept {
                            return state->stop || state->epoch != seenEpoch;
                        });
                        if (state->stop)
                        {
                            break;
                        }
                        seenEpoch = state->epoch;
                        localRef = std::move(state->refs[idx]);
                        probeCounter = state->activeCounterForProbe;
                    }

                    // On odd epochs, worker 0 waits until ShutdownAndWait() has closed admission
                    // while still holding localRef (guaranteeing counter liveness), so Decrement()
                    // wakes an active ShutdownAndWait() right before counter.reset().
                    if (0 == idx && (seenEpoch % 2) == 1 && probeCounter != nullptr)
                    {
                        while (!probeCounter->IsShuttingDown())
                        {
                            std::this_thread::yield();
                        }
                    }
                    // Never dereference probeCounter after localRef.reset().
                    probeCounter = nullptr;
                    localRef.reset();

                    {
                        std::lock_guard lock(state->mutex);
                        ++state->completedInEpoch;
                        if (state->completedInEpoch == c_destroyStressWorkers)
                        {
                            state->cv.notify_all();
                        }
                    }
                }
            });
        }

        for (size_t iter = 0; iter < ctsUnitTest::StressIterations(c_destroyStressIterations); ++iter)
        {
            auto counter = std::make_unique<ctl::ctRundownCounter>();
            std::vector<ctl::ctRundownCounter::ScopedRef> acquiredRefs;
            acquiredRefs.reserve(c_destroyStressWorkers);
            for (size_t i = 0; i < c_destroyStressWorkers; ++i)
            {
                auto acquired = counter->TryIncrementScoped();
                Assert::IsTrue(static_cast<bool>(acquired));
                acquiredRefs.push_back(std::move(acquired));
            }
            {
                std::lock_guard lock(state->mutex);
                state->refs = std::move(acquiredRefs);
                state->activeCounterForProbe = counter.get();
                state->completedInEpoch = 0;
                ++state->epoch;
            }
            state->cv.notify_all();

            // Destroy the heap-allocated counter immediately after ShutdownAndWait() returns,
            // before synchronizing with workers, exercising wake-inside-m_lock lifetime safety.
            counter->ShutdownAndWait();
            counter.reset();

            {
                std::unique_lock lock(state->mutex);
                state->cv.wait(lock, [&state]() noexcept {
                    return state->completedInEpoch == c_destroyStressWorkers;
                });
                state->activeCounterForProbe = nullptr;
            }
        }
    }

    TEST_METHOD(RundownCounterCloseAsyncInlineDrainRunsOutsideLockAndSupportsSelfDestruct)
    {
        static_assert(std::is_trivially_destructible_v<ctl::ctRundownCounter>);
        constinit static ctl::ctRundownCounter s_staticCloseAsyncCounter;
        Assert::AreEqual<size_t>(0, s_staticCloseAsyncCounter.Count());

        // Case 1: Inline drain on count == 0 fires before CloseAsync returns, strictly outside m_lock.
        {
            struct InlineContext
            {
                ctl::ctRundownCounter* m_counter = nullptr;
                std::atomic<uint32_t> m_calls{0};
                size_t m_observedCount = 999;
                bool m_observedShuttingDown = false;
                bool m_resetSucceeded = false;

                static void OnDrained(void* raw) noexcept
                {
                    auto* ctx = static_cast<InlineContext*>(raw);
                    ctx->m_calls.fetch_add(1, std::memory_order_acq_rel);
                    // Acquiring m_lock shared (Count/IsShuttingDown) and exclusive (Reset) inside
                    // onDrained would deadlock if m_lock were still held by CloseAsync().
                    ctx->m_observedCount = ctx->m_counter->Count();
                    ctx->m_observedShuttingDown = ctx->m_counter->IsShuttingDown();
                    ctx->m_counter->Reset();
                    ctx->m_resetSucceeded = !ctx->m_counter->IsShuttingDown();
                }
            };

            ctl::ctRundownCounter counter;
            InlineContext ctx;
            ctx.m_counter = &counter;

            counter.CloseAsync(&InlineContext::OnDrained, &ctx);

            Assert::AreEqual(1u, ctx.m_calls.load(std::memory_order_acquire));
            Assert::AreEqual<size_t>(0, ctx.m_observedCount);
            Assert::IsTrue(ctx.m_observedShuttingDown);
            Assert::IsTrue(ctx.m_resetSucceeded);
            // Reset() inside onDrained reopened admission for a fresh epoch.
            Assert::IsFalse(counter.IsShuttingDown());
            Assert::IsTrue(counter.TryIncrement());
            counter.Decrement();
        }

        // Case 2: Null callback with count == 0 closes admission cleanly without crashing.
        {
            ctl::ctRundownCounter counter;
            counter.CloseAsync(nullptr, nullptr);
            Assert::IsTrue(counter.IsShuttingDown());
            Assert::IsFalse(counter.TryIncrement());
        }

        // Case 3: Destroying a heap-allocated ctRundownCounter inline inside onDrained is safe.
        {
            struct SelfDestructContext
            {
                std::unique_ptr<ctl::ctRundownCounter> m_counter;
                std::atomic<uint32_t> m_calls{0};

                static void OnDrained(void* raw) noexcept
                {
                    auto* ctx = static_cast<SelfDestructContext*>(raw);
                    ctx->m_calls.fetch_add(1, std::memory_order_acq_rel);
                    ctx->m_counter.reset();
                }
            };

            SelfDestructContext ctx;
            ctx.m_counter = std::make_unique<ctl::ctRundownCounter>();
            auto* const rawCounter = ctx.m_counter.get();
            rawCounter->CloseAsync(&SelfDestructContext::OnDrained, &ctx);
            Assert::AreEqual(1u, ctx.m_calls.load(std::memory_order_acquire));
            Assert::IsNull(ctx.m_counter.get());
        }
    }

    TEST_METHOD(RundownCounterCloseAsyncDeferredDrainRunsOnFinalDecrementOutsideLock)
    {
        struct DeferredContext
        {
            ctl::ctRundownCounter* m_counter = nullptr;
            std::atomic<uint32_t> m_calls{0};
            size_t m_observedCount = 999;
            bool m_observedShuttingDown = false;
            bool m_resetInsideCallback = false;

            static void OnDrained(void* raw) noexcept
            {
                auto* ctx = static_cast<DeferredContext*>(raw);
                ctx->m_calls.fetch_add(1, std::memory_order_acq_rel);
                ctx->m_observedCount = ctx->m_counter->Count();
                ctx->m_observedShuttingDown = ctx->m_counter->IsShuttingDown();
                if (ctx->m_resetInsideCallback)
                {
                    ctx->m_counter->Reset();
                }
            }
        };

        // Deferred drain with Reset() inside onDrained proves m_lock is released before callback.
        {
            ctl::ctRundownCounter counter;
            auto ref1 = counter.TryIncrementScoped();
            auto ref2 = counter.TryIncrementScoped();
            Assert::IsTrue(counter.TryIncrement());
            Assert::AreEqual<size_t>(3, counter.Count());

            DeferredContext ctx;
            ctx.m_counter = &counter;
            ctx.m_resetInsideCallback = true;

            counter.CloseAsync(&DeferredContext::OnDrained, &ctx);
            Assert::IsTrue(counter.IsShuttingDown());
            Assert::IsFalse(counter.TryIncrement());
            Assert::AreEqual(0u, ctx.m_calls.load(std::memory_order_acquire));

            ref1.reset();
            Assert::AreEqual<size_t>(2, counter.Count());
            Assert::AreEqual(0u, ctx.m_calls.load(std::memory_order_acquire));

            ref2.reset();
            Assert::AreEqual<size_t>(1, counter.Count());
            Assert::AreEqual(0u, ctx.m_calls.load(std::memory_order_acquire));

            // Final Decrement() must fire onDrained strictly once and outside m_lock.
            counter.Decrement();
            Assert::AreEqual(1u, ctx.m_calls.load(std::memory_order_acquire));
            Assert::AreEqual<size_t>(0, ctx.m_observedCount);
            Assert::IsTrue(ctx.m_observedShuttingDown);
            Assert::IsFalse(counter.IsShuttingDown(), L"Reset() inside onDrained must reopen counter");

            // Fresh lifecycle epoch after Reset() supports a second CloseAsync cycle.
            auto freshRef = counter.TryIncrementScoped();
            Assert::IsTrue(static_cast<bool>(freshRef));
            ctx.m_resetInsideCallback = false;
            counter.CloseAsync(&DeferredContext::OnDrained, &ctx);
            Assert::AreEqual(1u, ctx.m_calls.load(std::memory_order_acquire));
            freshRef.reset();
            Assert::AreEqual(2u, ctx.m_calls.load(std::memory_order_acquire));
            Assert::IsTrue(counter.IsShuttingDown());
        }

        // Deferred self-destruct inside onDrained on the final Decrement().
        {
            struct SelfDestructContext
            {
                std::unique_ptr<ctl::ctRundownCounter> m_counter;
                std::atomic<uint32_t> m_calls{0};

                static void OnDrained(void* raw) noexcept
                {
                    auto* ctx = static_cast<SelfDestructContext*>(raw);
                    ctx->m_calls.fetch_add(1, std::memory_order_acq_rel);
                    ctx->m_counter.reset();
                }
            };

            SelfDestructContext ctx;
            ctx.m_counter = std::make_unique<ctl::ctRundownCounter>();
            Assert::IsTrue(ctx.m_counter->TryIncrement());
            auto* const rawCounter = ctx.m_counter.get();
            rawCounter->CloseAsync(&SelfDestructContext::OnDrained, &ctx);
            Assert::AreEqual(0u, ctx.m_calls.load(std::memory_order_acquire));
            rawCounter->Decrement();
            Assert::AreEqual(1u, ctx.m_calls.load(std::memory_order_acquire));
            Assert::IsNull(ctx.m_counter.get());
        }
    }

    TEST_METHOD(RundownCounterShutdownAndWaitPreservesCloseAsyncContinuation)
    {
        struct InteractionState
        {
            ctl::ctRundownCounter m_counter;
            std::atomic<uint32_t> m_drainedCalls{0};
            wil::unique_event m_drainedEvent{wil::EventOptions::ManualReset};
            wil::unique_event m_waitReturned{wil::EventOptions::ManualReset};

            static void OnDrained(void* raw) noexcept
            {
                auto* st = static_cast<InteractionState*>(raw);
                st->m_drainedCalls.fetch_add(1, std::memory_order_acq_rel);
                st->m_drainedEvent.SetEvent();
            }
        };

        // Case A: CloseAsync armed while count > 0, then concurrent ShutdownAndWait() blocks until
        // final Decrement() and preserves the CloseAsync continuation so both complete cleanly.
        {
            auto state = std::make_shared<InteractionState>();
            auto ref = state->m_counter.TryIncrementScoped();
            Assert::IsTrue(static_cast<bool>(ref));

            state->m_counter.CloseAsync(&InteractionState::OnDrained, state.get());
            Assert::AreEqual(0u, state->m_drainedCalls.load(std::memory_order_acquire));

            std::jthread waiter([state]() noexcept {
                state->m_counter.ShutdownAndWait();
                state->m_waitReturned.SetEvent();
            });

            Assert::IsFalse(state->m_waitReturned.wait(25),
                L"ShutdownAndWait must remain blocked while active reference is held");
            Assert::AreEqual(0u, state->m_drainedCalls.load(std::memory_order_acquire));

            ref.reset();

            Assert::IsTrue(state->m_drainedEvent.wait(5000),
                L"ShutdownAndWait must preserve pending CloseAsync continuation");
            Assert::IsTrue(state->m_waitReturned.wait(5000),
                L"ShutdownAndWait must wake when final Decrement() reaches zero");
            waiter.join();
            Assert::AreEqual(1u, state->m_drainedCalls.load(std::memory_order_acquire));
            Assert::AreEqual<size_t>(0, state->m_counter.Count());
            Assert::IsTrue(state->m_counter.IsShuttingDown());

            // Reset after both have completed allows a fresh epoch.
            state->m_counter.Reset();
            Assert::IsFalse(state->m_counter.IsShuttingDown());
        }

        // Case B: ShutdownAndWait() completes first (count == 0), then CloseAsync invokes inline.
        {
            auto state = std::make_shared<InteractionState>();
            state->m_counter.ShutdownAndWait();
            Assert::IsTrue(state->m_counter.IsShuttingDown());

            state->m_counter.CloseAsync(&InteractionState::OnDrained, state.get());
            Assert::AreEqual(1u, state->m_drainedCalls.load(std::memory_order_acquire));
            Assert::IsTrue(state->m_drainedEvent.wait(0));
        }
    }
};
} // namespace ctsUnitTest
