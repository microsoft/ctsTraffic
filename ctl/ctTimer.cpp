/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include "ctTimer.hpp"

namespace
{
// Single process-wide InitOnce state for QueryPerformanceFrequency (invariant after OS boot).
// ReSharper disable once CppZeroConstantCanBeReplacedWithNullptr
INIT_ONCE g_qpfInitOnce = INIT_ONCE_STATIC_INIT;
LARGE_INTEGER g_qpf{};

BOOL CALLBACK QpfInitOnceCallback(_In_ PINIT_ONCE, _In_ PVOID, _In_ PVOID*) noexcept
{
    QueryPerformanceFrequency(&g_qpf);
    return TRUE;
}
} // namespace

namespace ctl::ctTimer
{
int64_t snap_qpf() noexcept
{
    InitOnceExecuteOnce(&g_qpfInitOnce, QpfInitOnceCallback, nullptr, nullptr);
    return g_qpf.QuadPart;
}

#ifndef CTSTRAFFIC_UNIT_TESTS
int64_t snap_qpc_as_msec() noexcept
{
    const int64_t qpf = snap_qpf();
    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    // multiplying by 1000 as (qpc / qpf) == seconds
    return qpc.QuadPart * 1000LL / qpf;
}
#endif
} // namespace ctl::ctTimer
