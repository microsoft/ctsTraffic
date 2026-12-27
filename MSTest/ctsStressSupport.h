/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// Shared support for in-process concurrency / shutdown stress tests.
//
// - CTS_STRESS_TEST_METHOD(name) declares a TEST_METHOD tagged TestCategory "Stress" (visible in Test
//   Explorer). The native vstest adapter does not honor TestCategory in /TestCaseFilter, so the stress
//   suite is run by name through TestScripts\ctsTraffic_InProcStress.ps1, which keeps the list in sync.
// - StressIterations(base) scales a test's round count by the CTS_STRESS_ITERATIONS environment variable
//   (integer 1..1000, default 1), so normal builds stay fast while long-haul/lab runs go deeper.

#include <Windows.h>
#include <cstdint>
#include <cwchar>

namespace ctsUnitTest
{
    // Postconditions: returns the CTS_STRESS_ITERATIONS multiplier clamped to [1, 1000]; 1 when unset or invalid.
    // Read once per process (the inline function-local static is shared across translation units).
    [[nodiscard]] inline uint32_t StressMultiplier() noexcept
    {
        static const uint32_t s_multiplier = []() noexcept -> uint32_t {
            wchar_t value[16]{};
            const DWORD length = GetEnvironmentVariableW(L"CTS_STRESS_ITERATIONS", value, ARRAYSIZE(value));
            if (length == 0 || length >= ARRAYSIZE(value))
            {
                return 1;
            }
            const unsigned long parsed = std::wcstoul(value, nullptr, 10);
            if (parsed < 1)
            {
                return 1;
            }
            return parsed > 1000 ? 1000u : static_cast<uint32_t>(parsed);
        }();
        return s_multiplier;
    }

    [[nodiscard]] inline uint32_t StressIterations(uint32_t baseCount) noexcept
    {
        return baseCount * StressMultiplier();
    }
}

#define CTS_STRESS_TEST_METHOD(methodName)                      \
    BEGIN_TEST_METHOD_ATTRIBUTE(methodName)                     \
        TEST_METHOD_ATTRIBUTE(L"TestCategory", L"Stress")       \
    END_TEST_METHOD_ATTRIBUTE()                                 \
    TEST_METHOD(methodName)
