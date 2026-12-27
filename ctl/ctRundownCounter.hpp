/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstddef>
#include <limits>
#include <type_traits>
#include <utility>
// os headers
#include <Windows.h>
// ctl headers
#include "ctFailfast.hpp"
// wil headers always included last
#include <wil/resource.h>

namespace ctl
{
// Admission-gated rundown reference counter:
// - State model derived from (m_shuttingDown, m_count):
//   - Open:    !m_shuttingDown (m_count >= 0); always starts Open with m_count == 0 on construction
//   - Closing: m_shuttingDown && m_count > 0 (admission closed; draining active references)
//   - Closed:  m_shuttingDown && m_count == 0 (admission closed; all references drained)
// - State transitions:
//   - Open -> Closing:  ShutdownAndWait() or CloseAsync() while m_count > 0
//   - Open -> Closed:   ShutdownAndWait() or CloseAsync() while m_count == 0
//   - Closing -> Closed: final Decrement() bringing m_count to 0 (wakes ShutdownAndWait, runs CloseAsync callback)
//   - Closed -> Open:   Reset() for a new lifecycle epoch (externally serialized)
//
// Constexpr constructible and trivially destructible (safe for static storage duration
// with zero exit-time destructors).
class ctRundownCounter
{
public:
    // Function-pointer drain callback so ctRundownCounter stays constexpr-constructible
    // and trivially destructible (safe for static storage duration).
    using DrainCallback = void (*)(void*) noexcept;

    class ScopedRef
    {
    public:
        constexpr ScopedRef() noexcept = default;
        ~ScopedRef() noexcept
        {
            reset();
        }

        ScopedRef(const ScopedRef&) = delete;
        ScopedRef& operator=(const ScopedRef&) = delete;

        ScopedRef(ScopedRef&& other) noexcept :
            m_counter(std::exchange(other.m_counter, nullptr))
        {
        }

        ScopedRef& operator=(ScopedRef&& other) noexcept
        {
            if (this != &other)
            {
                reset();
                m_counter = std::exchange(other.m_counter, nullptr);
            }
            return *this;
        }

        void reset() noexcept
        {
            if (auto* const counter = std::exchange(m_counter, nullptr))
            {
                counter->Decrement();
            }
        }

        // Disarms RAII release without decrementing; caller assumes responsibility for Decrement().
        void release() noexcept
        {
            m_counter = nullptr;
        }

        [[nodiscard]] explicit operator bool() const noexcept
        {
            return m_counter != nullptr;
        }

    private:
        friend class ctRundownCounter;

        explicit ScopedRef(ctRundownCounter& counter) noexcept :
            m_counter(&counter)
        {
        }

        ctRundownCounter* m_counter = nullptr;
    };

    constexpr ctRundownCounter() noexcept = default;
    ~ctRundownCounter() noexcept = default;

    ctRundownCounter(const ctRundownCounter&) = delete;
    ctRundownCounter& operator=(const ctRundownCounter&) = delete;
    ctRundownCounter(ctRundownCounter&&) = delete;
    ctRundownCounter& operator=(ctRundownCounter&&) = delete;

    // Postconditions:
    // - In Open state: increments m_count (fails fast on size_t overflow) and returns true;
    //   caller MUST pair every true return with exactly one Decrement().
    // - In Closing or Closed state: leaves m_count unchanged and returns false.
    // Locking / Threading: acquires m_lock exclusively; safe for concurrent callers.
    [[nodiscard]] bool TryIncrement() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        if (m_shuttingDown)
        {
            return false;
        }
        CTS_FAIL_FAST_IF_MSG(
            m_count == (std::numeric_limits<size_t>::max)(),
            "ctl::ctRundownCounter::TryIncrement: overflow");
        ++m_count;
        return true;
    }

    [[nodiscard]] ScopedRef TryIncrementScoped() noexcept
    {
        if (!TryIncrement())
        {
            return {};
        }
        return ScopedRef(*this);
    }

    // Preconditions:
    // - Caller must own a live reference previously acquired via TryIncrement()/TryIncrementScoped()
    //   (m_count > 0; fails fast on underflow).
    // State transitions / Postconditions:
    // - Decrements m_count. When Closing -> Closed (m_count reaches 0 while m_shuttingDown):
    //   wakes m_zeroCv under m_lock (preventing UAF if a woken ShutdownAndWait() destroys *this),
    //   extracts any pending CloseAsync callback, and invokes it strictly outside m_lock.
    void Decrement() noexcept
    {
        DrainCallback drainedCallback = nullptr;
        void* drainedCallbackContext = nullptr;
        {
            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
            CTS_FAIL_FAST_IF_MSG(
                0 == m_count,
                "ctl::ctRundownCounter::Decrement: underflow");
            --m_count;
            if (0 == m_count && m_shuttingDown)
            {
                // Wake while holding m_lock so a concurrent ShutdownAndWait() caller cannot observe
                // m_count == 0, return, and destroy this counter before WakeAllConditionVariable runs.
                WakeAllConditionVariable(&m_zeroCv);
                drainedCallback = std::exchange(m_drainedCallback, nullptr);
                drainedCallbackContext = std::exchange(m_drainedCallbackContext, nullptr);
            }
        }
        if (drainedCallback)
        {
            drainedCallback(drainedCallbackContext);
        }
    }

    // Preconditions:
    // - Single-call per lifecycle epoch (until Reset()): a second call fails fast via m_closeAsyncCalled.
    // - Callers must not touch `this` after calling CloseAsync if onDrained may destroy it.
    // State transitions:
    // - Open -> Closed (if m_count == 0) or Open -> Closing (if m_count > 0);
    //   also valid after ShutdownAndWait() in Closing/Closed if CloseAsync has not yet been called.
    // Postconditions:
    // - Admission is closed without blocking. If m_count == 0, invokes onDrained(context) inline
    //   strictly outside m_lock; otherwise the final Decrement() invokes it once outside m_lock.
    void CloseAsync(DrainCallback onDrained, void* context) noexcept
    {
        bool invokeNow = false;
        {
            const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
            CTS_FAIL_FAST_IF_MSG(
                m_closeAsyncCalled,
                "ctl::ctRundownCounter::CloseAsync: called more than once before Reset()");
            m_closeAsyncCalled = true;
            m_shuttingDown = true;
            if (0 == m_count)
            {
                invokeNow = true;
            }
            else
            {
                m_drainedCallback = onDrained;
                m_drainedCallbackContext = context;
            }
        }
        if (invokeNow && onDrained)
        {
            onDrained(context);
        }
    }

    // Preconditions:
    // - Caller must NOT hold an active reference on the calling thread (would self-deadlock).
    // State transitions:
    // - Open -> Closing -> Closed (if m_count > 0) or Open -> Closed (if m_count == 0).
    // Postconditions:
    // - Idempotent and safe for concurrent callers; blocks on m_zeroCv until m_count == 0 (Closed);
    //   preserves any pending CloseAsync continuation.
    void ShutdownAndWait() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        m_shuttingDown = true;
        while (m_count > 0)
        {
            SleepConditionVariableSRW(&m_zeroCv, &m_lock, INFINITE, 0);
        }
    }

    // Preconditions:
    // - Valid ONLY in Closed (or idle Open) state where m_count == 0 and no CloseAsync callback is
    //   pending (fails fast otherwise).
    // - MUST NOT be called while references are active (Closing), while a CloseAsync continuation
    //   is pending, or concurrently with ShutdownAndWait()/CloseAsync()/TryIncrement() — callers
    //   must serialize Reset() externally across lifecycle epochs.
    // State transitions:
    // - Closed -> Open (clears m_shuttingDown, m_closeAsyncCalled, and drain callback fields).
    void Reset() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        CTS_FAIL_FAST_IF_MSG(
            0 != m_count || nullptr != m_drainedCallback,
            "ctl::ctRundownCounter::Reset: active references (%zu) or pending drain callback remain",
            m_count);
        m_shuttingDown = false;
        m_closeAsyncCalled = false;
        m_drainedCallback = nullptr;
        m_drainedCallbackContext = nullptr;
    }

    // Point-in-time snapshot for diagnostics and tests.
    [[nodiscard]] size_t Count() const noexcept
    {
        const auto lock = wil::AcquireSRWLockShared(&m_lock);
        return m_count;
    }

    // Point-in-time snapshot for diagnostics and tests.
    [[nodiscard]] bool IsShuttingDown() const noexcept
    {
        const auto lock = wil::AcquireSRWLockShared(&m_lock);
        return m_shuttingDown;
    }

private:
    mutable SRWLOCK m_lock = SRWLOCK_INIT;
    CONDITION_VARIABLE m_zeroCv = CONDITION_VARIABLE_INIT;
    
    _Guarded_by_(m_lock) DrainCallback m_drainedCallback = nullptr;
    _Guarded_by_(m_lock) void* m_drainedCallbackContext = nullptr;

    _Guarded_by_(m_lock) size_t m_count = 0;
    _Guarded_by_(m_lock) bool m_shuttingDown = false;
    _Guarded_by_(m_lock) bool m_closeAsyncCalled = false;
};

static_assert(std::is_trivially_destructible_v<ctRundownCounter>);
} // namespace ctl
