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
// Admission-gated rundown reference counter: callers admit via TryIncrement()/TryAcquireScoped()
// while open; ShutdownAndWait() atomically closes admission and blocks until all active
// references drain to zero; Reset() reopens admission for a new lifecycle epoch.
// Default-constructed counters start open; pass InitiallyClosed{} for objects whose lifecycle
// begins uninitialized/closed until Reset() opens admission.
// Constexpr constructible and trivially destructible (safe for static storage duration
// with zero exit-time destructors).
class ctRundownCounter
{
public:
    struct InitiallyClosed
    {
    };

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
    constexpr explicit ctRundownCounter(InitiallyClosed) noexcept :
        m_shuttingDown(true)
    {
    }
    ~ctRundownCounter() noexcept = default;

    ctRundownCounter(const ctRundownCounter&) = delete;
    ctRundownCounter& operator=(const ctRundownCounter&) = delete;
    ctRundownCounter(ctRundownCounter&&) = delete;
    ctRundownCounter& operator=(ctRundownCounter&&) = delete;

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

    [[nodiscard]] ScopedRef TryAcquireScoped() noexcept
    {
        if (!TryIncrement())
        {
            return {};
        }
        return ScopedRef(*this);
    }

    void Decrement() noexcept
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
        }
    }

    // Atomically closes admission and blocks until all admitted references drain to zero.
    // Idempotent and safe for concurrent callers. Callers must not hold an active reference
    // on the calling thread.
    void ShutdownAndWait() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        m_shuttingDown = true;
        while (m_count > 0)
        {
            SleepConditionVariableSRW(&m_zeroCv, &m_lock, INFINITE, 0);
        }
    }

    // Reopens admission for a new lifecycle epoch. Callers must serialize Reset() externally
    // against ShutdownAndWait() and ensure no active references remain (fail-fast otherwise).
    void Reset() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        CTS_FAIL_FAST_IF_MSG(
            0 != m_count,
            "ctl::ctRundownCounter::Reset: active references remain (%zu)",
            m_count);
        m_shuttingDown = false;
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
    _Guarded_by_(m_lock) size_t m_count = 0;
    _Guarded_by_(m_lock) bool m_shuttingDown = false;
};

static_assert(std::is_trivially_destructible_v<ctRundownCounter>);
} // namespace ctl
