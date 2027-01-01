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
// Reference counter supporting blocking WaitUntilZero() for pending async work or object rundown.
// Constexpr default-constructible and trivially destructible (safe for static storage duration
// with zero exit-time destructors).
class ctPendingCounter
{
public:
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
        friend class ctPendingCounter;

        explicit ScopedRef(ctPendingCounter& counter) noexcept :
            m_counter(&counter)
        {
        }

        ctPendingCounter* m_counter = nullptr;
    };

    constexpr ctPendingCounter() noexcept = default;
    ~ctPendingCounter() noexcept = default;

    ctPendingCounter(const ctPendingCounter&) = delete;
    ctPendingCounter& operator=(const ctPendingCounter&) = delete;
    ctPendingCounter(ctPendingCounter&&) = delete;
    ctPendingCounter& operator=(ctPendingCounter&&) = delete;

    void Increment() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        CTS_FAIL_FAST_IF_MSG(
            m_count == (std::numeric_limits<size_t>::max)(),
            "ctl::ctPendingCounter::Increment: overflow");
        ++m_count;
    }

    void Decrement() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        CTS_FAIL_FAST_IF_MSG(
            0 == m_count,
            "ctl::ctPendingCounter::Decrement: underflow");
        --m_count;
        if (0 == m_count)
        {
            // Wake while holding m_lock so a concurrent WaitUntilZero() caller cannot observe
            // m_count == 0, return, and destroy this counter before WakeAllConditionVariable runs.
            WakeAllConditionVariable(&m_zeroCv);
        }
    }

    [[nodiscard]] ScopedRef AcquireScoped() noexcept
    {
        Increment();
        return ScopedRef(*this);
    }

    // Blocks until the pending count reaches zero.
    // Note: WaitUntilZero() waits for the count to reach zero without closing admission;
    // callers must ensure no new Increment() occurs concurrently with destruction (whereas
    // ctRundownCounter::ShutdownAndWait() closes admission atomically). Callers must not hold
    // an active reference on the calling thread.
    void WaitUntilZero() noexcept
    {
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        while (m_count > 0)
        {
            SleepConditionVariableSRW(&m_zeroCv, &m_lock, INFINITE, 0);
        }
    }

    // Bounded form of WaitUntilZero(): returns false if the count is still non-zero after timeoutMs.
    [[nodiscard]] bool WaitUntilZeroFor(DWORD timeoutMs) noexcept
    {
        const auto deadline = GetTickCount64() + timeoutMs;
        const auto lock = wil::AcquireSRWLockExclusive(&m_lock);
        while (m_count > 0)
        {
            const auto now = GetTickCount64();
            if (now >= deadline)
            {
                return false;
            }
#pragma warning(suppress: 26472) // cannot truncate: deadline - now <= timeoutMs
            SleepConditionVariableSRW(&m_zeroCv, &m_lock, static_cast<DWORD>(deadline - now), 0);
        }
        return true;
    }

    // Point-in-time snapshot for diagnostics and tests; never a substitute for WaitUntilZero().
    [[nodiscard]] size_t Count() const noexcept
    {
        const auto lock = wil::AcquireSRWLockShared(&m_lock);
        return m_count;
    }

private:
    mutable SRWLOCK m_lock = SRWLOCK_INIT;
    CONDITION_VARIABLE m_zeroCv = CONDITION_VARIABLE_INIT;
    _Guarded_by_(m_lock) size_t m_count = 0;
};

static_assert(std::is_trivially_destructible_v<ctPendingCounter>);
} // namespace ctl
