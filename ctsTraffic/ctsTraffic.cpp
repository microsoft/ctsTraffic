/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// ReSharper disable once CppUnusedIncludeDirective
#include "targetver.h"

// CRT headers
#include <algorithm>
#include <cstdio>
#include <exception>
// os headers
#include <Windows.h>
// local headers
#include "ctsConfig.h"
#include "ctsIOPatternBufferPolicy.hpp"
#include "ctsSocketBroker.h"
#include "ctsMediaStreamServer.h"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>
#include <wil/resource.h>

using namespace ctsTraffic;
using ctsConfig::g_configSettings;

// global ptr for easing debugging
static ctsSocketBroker* g_socketBroker = nullptr;

int __cdecl wmain(int argc, _In_reads_z_(argc) const wchar_t** argv)
{
	WSADATA wsadata{};
	auto err = WSAStartup(WINSOCK_VERSION, &wsadata);
	if (err != 0)
	{
		wprintf(L"ctsTraffic failed at WSAStartup [%d]\n", err);
		return err;
	}

	// Runs last on every exit path (strictly after broker->Shutdown(), ShutdownFunctors(),
	// and ShutdownIoPatternSharedBuffers()): unregisters Ctrl handler, closes RAII handles,
	// and restores timer resolution.
	const auto cleanupConfig = wil::scope_exit([]() noexcept {
		ctsConfig::Cleanup();
	});

	try
	{
		if (!ctsConfig::Startup(argc, argv))
		{
			ctsConfig::Shutdown(ctsConfig::ExitProcessType::Rude);
			err = ERROR_INVALID_DATA;
		}
	}
	catch (const std::invalid_argument& e)
	{
		ctsConfig::PrintErrorInfoOverride(wil::str_printf<std::wstring>(L"Invalid argument specified: %hs", e.what()).c_str());
		ctsConfig::Shutdown(ctsConfig::ExitProcessType::Rude);
		err = ERROR_INVALID_DATA;
	}
	catch (const std::exception& e)
	{
		ctsConfig::PrintExceptionOverride(e.what());
		ctsConfig::Shutdown(ctsConfig::ExitProcessType::Rude);
		err = ERROR_INVALID_DATA;
	}

	if (err == ERROR_INVALID_DATA)
	{
		wprintf(
			L"\n"
			L"For more information on command line options, specify -Help\n"
			L"ctsTraffic.exe -Help:[tcp] [udp] [logging] [advanced]\n"
			L"   -help:tcp : prints usage for TCP options\n"
			L"   -help:udp : prints usage for UDP options\n"
			L"   -help:logging : prints usage for logging options\n"
			L"   -help:advanced : prints the usage for advanced and experimental options\n"
			L"\n\n");
		return err;
	}

	try
	{
		ctsConfig::RegisterConsoleCtrlHandler();

		ctsConfig::PrintSettings();
		ctsConfig::PrintLegend();
		fflush(stdout);

		// Explicit per-epoch shared IO buffers: initialized after Startup() succeeds and
		// destroyed strictly after shutdownBroker runs broker->Shutdown() and ShutdownFunctors().
		const auto sharedBuffersGuard = ctsIoPatternSharedBuffersGuard::Initialize();

		// set the start timer as close as possible to the start of the engine
		g_configSettings->StartTimeMilliseconds = ctl::ctTimer::snap_qpc_as_msec();
		const auto broker(std::make_shared<ctsSocketBroker>());
		g_socketBroker = broker.get();
		const auto shutdownBroker = wil::scope_exit([&broker]() noexcept {
			broker->Shutdown();
			g_configSettings->ShutdownFunctors();
			g_socketBroker = nullptr;
		});
		if (const auto initError = g_configSettings->InitializeFunctors(); initError != NO_ERROR)
		{
			THROW_WIN32_MSG(initError, "InitializeFunctors");
		}
		broker->Start();

		wil::unique_threadpool_timer rudeExitTimer;
		if (g_configSettings->RudeExit > 0)
		{
			rudeExitTimer.reset(CreateThreadpoolTimer(
				[](PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER) noexcept {
					TerminateProcess(GetCurrentProcess(), ERROR_PROCESS_ABORTED);
				},
				nullptr,
				nullptr));
			THROW_LAST_ERROR_IF(!rudeExitTimer);
			auto dueTime = wil::filetime::from_int64(-static_cast<LONGLONG>(g_configSettings->RudeExit) * 10000LL);
			SetThreadpoolTimer(rudeExitTimer.get(), &dueTime, 0, 0);
		}

		wil::unique_threadpool_timer statusTimer;
		if (g_configSettings->StatusUpdateFrequencyMilliseconds > 0)
		{
			statusTimer.reset(CreateThreadpoolTimer([](PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER) { ctsConfig::PrintStatusUpdate(); }, nullptr, nullptr));
			THROW_LAST_ERROR_IF(!statusTimer);
			FILETIME zeroFiletime{};
			SetThreadpoolTimer(statusTimer.get(), &zeroFiletime, g_configSettings->StatusUpdateFrequencyMilliseconds, 0);
		}

		const auto brokerWaitCompleted = broker->Wait(g_configSettings->TimeLimit > 0 ? g_configSettings->TimeLimit : INFINITE);
		rudeExitTimer.reset();
		if (!brokerWaitCompleted)
		{
			ctsConfig::PrintSummary(L"\n  **** Time-limit of %lu reached ****\n", g_configSettings->TimeLimit);
		}

		if (g_configSettings->PauseAtEnd > 0)
		{
			// stop all status updates being printed to the console and pause before destroying the broker object
			statusTimer.reset();
			ctsConfig::PrintSummary(L"\n  **** Pausing-At-End for %lu milliseconds ****\n", g_configSettings->PauseAtEnd);
			Sleep(g_configSettings->PauseAtEnd);
		}
	}
	catch (const wil::ResultException& e)
	{
		ctsConfig::PrintExceptionOverride(e.what());
		ctsConfig::Shutdown(ctsConfig::ExitProcessType::Rude);
		return e.GetErrorCode();
	}
	catch (const std::bad_alloc&)
	{
		ctsConfig::PrintErrorInfoOverride(L"ctsTraffic failed: Out of Memory");
		ctsConfig::Shutdown(ctsConfig::ExitProcessType::Rude);
		return ERROR_OUTOFMEMORY;
	}
	catch (const std::exception& e)
	{
		ctsConfig::PrintErrorInfoOverride(wil::str_printf<std::wstring>(L"ctsTraffic failed: %hs", e.what()).c_str());
		ctsConfig::Shutdown(ctsConfig::ExitProcessType::Rude);
		return ERROR_CANCELLED;
	}

	const auto totalTimeRun = ctl::ctTimer::snap_qpc_as_msec() - g_configSettings->StartTimeMilliseconds;

	// write out the final status update
	ctsConfig::PrintStatusUpdate();

	ctsConfig::Shutdown(ctsConfig::ExitProcessType::Normal);

	ctsConfig::PrintSummary(
		L"\n\n"
		L"  Historic Connection Statistics (all connections over the complete lifetime)  \n"
		L"-------------------------------------------------------------------------------\n"
		L"  SuccessfulConnections [%lld]   NetworkErrors [%lld]   ProtocolErrors [%lld]\n",
		g_configSettings->ConnectionStatusDetails.m_successfulCompletionCount.GetValue(),
		g_configSettings->ConnectionStatusDetails.m_connectionErrorCount.GetValue(),
		g_configSettings->ConnectionStatusDetails.m_protocolErrorCount.GetValue());

	if (g_configSettings->Protocol == ctsConfig::ProtocolType::TCP)
	{
		ctsConfig::PrintSummary(
			L"\n"
			L"  Total Bytes Recv : %lld\n"
			L"  Total Bytes Sent : %lld\n",
			g_configSettings->TcpStatusDetails.m_bytesRecv.GetValue(),
			g_configSettings->TcpStatusDetails.m_bytesSent.GetValue());
	}
	else
	{
		// currently don't track UDP server stats
		if (!ctsConfig::IsListening())
		{
			const auto successfulFrames = g_configSettings->UdpStatusDetails.m_successfulFrames.GetValue();
			const auto droppedFrames = g_configSettings->UdpStatusDetails.m_droppedFrames.GetValue();
			const auto duplicateFrames = g_configSettings->UdpStatusDetails.m_duplicateFrames.GetValue();
			const auto errorFrames = g_configSettings->UdpStatusDetails.m_errorFrames.GetValue();

			const auto totalFrames =
				successfulFrames +
				droppedFrames +
				duplicateFrames +
				errorFrames;
			ctsConfig::PrintSummary(
				L"\n"
				L"  Total Bytes Recv : %lld\n"
				L"  Total Successful Frames : %lld (%f)\n"
				L"  Total Dropped Frames : %lld (%f)\n"
				L"  Total Duplicate Frames : %lld (%f)\n"
				L"  Total Error Frames : %lld (%f)\n",
				g_configSettings->UdpStatusDetails.m_bitsReceived.GetValue() / 8LL,
				successfulFrames,
				totalFrames > 0 ? static_cast<double>(successfulFrames) / static_cast<double>(totalFrames) * 100.0 : 0.0,
				droppedFrames,
				totalFrames > 0 ? static_cast<double>(droppedFrames) / static_cast<double>(totalFrames) * 100.0 : 0.0,
				duplicateFrames,
				totalFrames > 0 ? static_cast<double>(duplicateFrames) / static_cast<double>(totalFrames) * 100.0 : 0.0,
				errorFrames,
				totalFrames > 0 ? static_cast<double>(errorFrames) / static_cast<double>(totalFrames) * 100.0 : 0.0);
		}
		else if (g_configSettings->EnableRecvSharding)
		{

			// If using the media-stream server, print per-listener connection counts
			const auto listenerInfos = ctsMediaStreamServerImpl::GetListenerInfos();
			if (!listenerInfos.empty())
			{
				ctsConfig::PrintSummary(L"\n  Connections per listener (shard):\n");
				for (size_t i = 0; i < listenerInfos.size(); ++i)
				{
					const auto& info = listenerInfos[i];
					ctsConfig::PrintSummary(
						L"    Listener %zu : %ws : %u\n",
						i,
						info.ListeningAddress.format_complete_address().c_str(),
						info.ConnectionCount);
				}
			}
		}
	}
	ctsConfig::PrintSummary(
		L"  Total Time : %lld ms.\n", totalTimeRun);

	int64_t errorCount =
		g_configSettings->ConnectionStatusDetails.m_connectionErrorCount.GetValue() +
		g_configSettings->ConnectionStatusDetails.m_protocolErrorCount.GetValue();

	errorCount = std::min<int64_t>(errorCount, MAXINT);
	return static_cast<int>(errorCount);
}
