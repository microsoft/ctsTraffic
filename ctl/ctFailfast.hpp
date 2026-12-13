/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// wil headers always included last
#include <wil/result.h>

// WIL's FAIL_FAST_IF_MSG tests its condition inside a noinline call, so every passing check
// pays for the call and for evaluating its format arguments
// this form keeps the success path to a compare and branch: the format arguments are evaluated
// and FAIL_FAST_MSG (noreturn) is called only when the condition is true
// - the condition is evaluated exactly once
// - wil::verify_bool keeps FAIL_FAST_IF_MSG's compile-time check that the condition is a bool
// - ##__VA_ARGS__ matches WIL's own macros: it compiles with zero format arguments under both preprocessors
//
// WIL records the condition text (#condition) in a fail-fast record only when
// RESULT_DIAGNOSTICS_LEVEL_FAIL_FAST >= 5 (result_macros.h: __RFF_IF_CODE; level 5 is the default only
// with RESULT_DEBUG / RESULT_DEBUG_INFO; WIL sets RESULT_DEBUG for _DEBUG unless NDEBUG or RESULT_NO_DEBUG),
// while FAIL_FAST_MSG passes no condition text
// - those builds forward to WIL's FAIL_FAST_IF_MSG, so they record the condition text, after macro
//   expansion: condition is not an operand of # or ## here, so it is expanded before WIL stringizes it
//   (for example, MAXDWORD is recorded as 0xffffffff)
// - all other builds never record it, so the inline form below loses nothing they recorded
// - WIL's macro returns the condition value; treat CTS_FAIL_FAST_IF_MSG as a statement in all builds
#if RESULT_DIAGNOSTICS_LEVEL_FAIL_FAST >= 5
#define CTS_FAIL_FAST_IF_MSG(condition, fmt, ...) FAIL_FAST_IF_MSG(condition, fmt, ##__VA_ARGS__)
#else
#define CTS_FAIL_FAST_IF_MSG(condition, fmt, ...) \
    __pragma(warning(push)) __pragma(warning(disable : 4127)) do \
    { \
        if (wil::verify_bool(condition)) [[unlikely]] \
        { \
            FAIL_FAST_MSG(fmt, ##__VA_ARGS__); \
        } \
    } \
    __pragma(warning(pop)) while ((void)0, 0)
#endif

// unconditional fail-fast with a formatted message: the project's name for WIL's FAIL_FAST_MSG, so every
// fail-fast in the pattern engine goes through a CTS_ macro
#define CTS_FAIL_FAST_MSG(fmt, ...) FAIL_FAST_MSG(fmt, ##__VA_ARGS__)
