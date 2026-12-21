#pragma once

#include <Windows.h>

namespace ctsTraffic::udpLegacyTest
{
PTP_TIMER WINAPI CreateTimer(PTP_TIMER_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment) noexcept;
void WINAPI SetTimer(_Inout_ PTP_TIMER timer, _In_opt_ const FILETIME* dueTime, DWORD period, DWORD window) noexcept;
void WINAPI DrainTimer(_Inout_ PTP_TIMER timer, BOOL cancelPendingCallbacks) noexcept;
void WINAPI CloseTimer(_Inout_ PTP_TIMER timer) noexcept;
BOOL WINAPI ReadCounter(_Out_ LARGE_INTEGER* counter) noexcept;
}

#ifdef CTSTRAFFIC_UDP_LEGACY_CLIENT_TU
// Parse the legacy client's complete include set before redirecting its direct calls.
#include <algorithm>
#include <vector>
#include <ctFailfast.hpp>
#include <ctTimer.hpp>
#include "ctsIOPattern.h"
#include "ctsStatistics.hpp"
#include "ctsConfig.h"
#include "ctsIOTask.hpp"
#include "ctsMediaStreamProtocol.hpp"
#include <wil/stl.h>
#include <wil/resource.h>

#define CreateThreadpoolTimer ::ctsTraffic::udpLegacyTest::CreateTimer
#define SetThreadpoolTimer ::ctsTraffic::udpLegacyTest::SetTimer
#define WaitForThreadpoolTimerCallbacks ::ctsTraffic::udpLegacyTest::DrainTimer
#define CloseThreadpoolTimer ::ctsTraffic::udpLegacyTest::CloseTimer
#define QueryPerformanceCounter ::ctsTraffic::udpLegacyTest::ReadCounter
#endif
