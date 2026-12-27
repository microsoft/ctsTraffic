/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/
// ReSharper disable CppInconsistentNaming
#pragma once

// cpp headers
#include <cstdint>
// os headers
#include <Windows.h>
#include <wil/win32_helpers.h>

// ctTimer namespace contains useful functions when working with QPC/QPF
namespace ctl::ctTimer
{
// Preconditions:
// - milliseconds >= 0 for a future relative delay (0 produces a zero FILETIME / immediate expiry).
// Postconditions:
// - Returns a negative 100ns-unit FILETIME suitable for Win32 relative timer APIs
//   (e.g., SetThreadpoolTimer).
inline FILETIME convert_ms_to_relative_filetime(int64_t milliseconds) noexcept
{
    return wil::filetime::from_int64(-1 * wil::filetime::convert_msec_to_100ns(milliseconds));
}

// Postconditions / Threading:
// - Thread-safe (backed by process-wide InitOnceExecuteOnce in ctTimer.cpp); returns the
//   OS boot-invariant QueryPerformanceFrequency value in ticks per second.
int64_t snap_qpf() noexcept;

#ifdef CTSTRAFFIC_UNIT_TESTS
// Unit tests drive a simulated clock by setting this value (in milliseconds).
// It defaults to 0 so tests that don't care about time see a fixed clock.
// Threading: not internally synchronized; tests mutating g_unitTestQpcTimeMs must serialize externally.
inline int64_t g_unitTestQpcTimeMs = 0;

// Postconditions: returns the test-controlled simulated clock value g_unitTestQpcTimeMs (ms).
inline int64_t snap_qpc_as_msec() noexcept
{
    return g_unitTestQpcTimeMs;
}
#else
// Postconditions / Threading:
// - Thread-safe; queries QueryPerformanceCounter and converts to milliseconds using snap_qpf().
int64_t snap_qpc_as_msec() noexcept;
#endif
} // namespace ctl::ctTimer
