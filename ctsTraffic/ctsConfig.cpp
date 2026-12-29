/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
// ReSharper disable CppClangTidyCppcoreguidelinesInterfacesGlobalInit
// ReSharper disable CppClangTidyClangDiagnosticExitTimeDestructors
#include <atomic>
#include <tuple>
#include <vector>
#include <string>
#include <string_view>
#include <algorithm>
// os headers
#include <Windows.h>
#include <qos2.h>
// multimedia timer
#include <mmsystem.h>
// ctl headers
#include <ctFailfast.hpp>
#include <ctString.hpp>
#include <ctNetAdapterAddresses.hpp>
#include <ctTimer.hpp>
#include <ctRandom.hpp>
#include <ctRundownCounter.hpp>
#include <ctWmiInstance.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsLogger.hpp"
#include "ctsIOPatternInterface.h"
#include "ctsPrintStatus.hpp"
#include "ctsTCPFunctions.h"
#include "ctsMediaStreamClient.h"
#include "ctsMediaStreamServer.h"
#include "ctsWinsockLayer.h"
#include <ctCpuAffinity.hpp>
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>
#include <wil/resource.h>

using namespace std;
using namespace ctl;

namespace ctsTraffic::ctsConfig
{
	ctsConfigSettings* g_configSettings;

	// Resolves a name (or address literal) to the list of matching socket_address results, throwing on failure.
	static std::vector<wil::network::socket_address> ResolveNameToAddresses(_In_ PCWSTR name)
	{
		std::vector<wil::network::socket_address> returnAddresses;
		const auto addrResults = wil::network::resolve_name(name);
		for (const auto& address : wil::network::addr_info_iterator{ addrResults.get() })
		{
			returnAddresses.push_back(address);
		}
		return returnAddresses;
	}

	//
	// Hiding the details of the raw data in an unnamed namespace to make it completely private
	// Free functions below provide proper access to this information
	// This design avoids having to pass a "config" object all over to share this information
	//
	static SRWLOCK g_statusUpdateLock = SRWLOCK_INIT;
	static wil::srwlock g_shutdownLock;

	constexpr WORD c_defaultPort = 4444;

	constexpr uint64_t c_defaultTransfer = 0x40000000; // 1Gbyte

	constexpr uint32_t c_defaultBufferSize = 0x10000; // 64kbyte
	// -PatternEngine:template only: the longest single send delay accepted from -BurstDelay or -RateLimit
	constexpr int64_t c_templateMaxSendDelayMs = 60LL * 60 * 1000; // 1 hour
	// -PatternEngine:template only: the highest -RateLimit (either end of a range) accepted. With it and the send delay
	// ceiling the Throttle policy's int64_t arithmetic cannot overflow (see ctsIOPatternRateLimitPolicy.hpp)
	constexpr int64_t c_templateMaxBytesPerSecond = 1LL << 40; // 1,099,511,627,776 bytes/second
	constexpr uint32_t c_defaultAcceptLimit = 10;
	constexpr uint32_t c_defaultAcceptExLimit = 100;
	constexpr uint32_t c_defaultTcpConnectionLimit = 8;
	constexpr uint32_t c_defaultUdpConnectionLimit = 1;
	constexpr uint32_t c_defaultConnectionThrottleLimit = 1000;
	constexpr uint32_t c_maxIocpBatchSize = 256U;

    static ctsThreadpoolEnvironment* g_ioThreadPoolEnvironment = nullptr;
    static uint32_t g_threadPoolThreadCount = 0;
    static bool g_threadPoolRunsLong = false;

	static const wchar_t* g_createFunctionName = nullptr;
	static const wchar_t* g_connectFunctionName = nullptr;
	static const wchar_t* g_acceptFunctionName = nullptr;
	static const wchar_t* g_ioFunctionName = nullptr;
	// ReadFile/WriteFile cannot pass MSG_WAITALL: -MsgWaitAll:on is rejected with it under -PatternEngine:template
	static bool g_ioFunctionIsReadWrite = false;
	// the template engine turned MsgWaitAll off because the user did not specify it and the IO function is ReadWriteFile (banner note)
	static bool g_msgWaitAllDefaultedOff = false;
	// -MsgWaitAll was given on the command line (the template default is applied only when it was not)
	static bool g_msgWaitAllSpecified = false;

	// connection info + error info
	// Per-epoch range-bound invariant:
	// - Single configured values are stored in g_*Low with g_*High == 0; unsigned buffer/transfer ranges
	//   set g_*High >= g_*Low > 0, while signed g_rateLimitLow/High ranges enforce g_rateLimitLow != 0
	//   and g_rateLimitHigh >= g_rateLimitLow without crossing zero.
	// - Both Startup() and Cleanup() reset all g_*Low/g_*High pairs to epoch defaults so a new Startup()
	//   never inherits a stale non-zero g_*High bound from a prior epoch.
	static uint32_t g_consoleVerbosity = 4;
	static uint32_t g_bufferSizeLow = 0;
	static uint32_t g_bufferSizeHigh = 0;
	static int64_t g_rateLimitLow = 0;
	static int64_t g_rateLimitHigh = 0;
	static uint64_t g_transferSizeLow = c_defaultTransfer;
	static uint64_t g_transferSizeHigh = 0;

	constexpr uint32_t c_defaultPushBytes = 0x100000;
	constexpr uint32_t c_defaultPullBytes = 0x100000;

	constexpr uint32_t c_udpDatagramMaximumSizeBytes = 1400UL;

	static uint32_t g_timePeriodRefCount{};

	static int64_t g_previousPrintTimeSlice{};
	static int64_t g_printTimeSliceCount{};

	static NET_IF_COMPARTMENT_ID g_compartmentId = NET_IF_COMPARTMENT_ID_UNSPECIFIED;

	static MediaStreamSettings g_mediaStreamSettings;
	static wil::srwlock g_randomLock;
	_Guarded_by_(g_randomLock) static ctRandomTwister g_randomTwister;  // NOLINT(bugprone-throwing-static-initialization)

	// Preconditions: lowerInclusiveBound <= upperInclusiveBound.
	// Postconditions: returns a uniformly sampled value in [lowerInclusiveBound, upperInclusiveBound].
	// Locking / Threading: thread-safe — serializes g_randomTwister under exclusive g_randomLock
	// (fails fast if an unexpected exception escapes).
	template <typename IntegerT>
	[[nodiscard]] static IntegerT SampleUniformInt(IntegerT lowerInclusiveBound, IntegerT upperInclusiveBound) noexcept
	{
		try
		{
			const auto lock = g_randomLock.lock_exclusive();
			return g_randomTwister.uniform_int<IntegerT>(lowerInclusiveBound, upperInclusiveBound);
		}
		catch (...)
		{
			FAIL_FAST_CAUGHT_EXCEPTION();
		}
	}

	using unique_qos_handle = wil::unique_any<HANDLE, decltype(&::QOSCloseHandle), ::QOSCloseHandle>;
	static wil::unique_event g_ctrlCEvent;
	static unique_qos_handle g_qosHandle;
	static uint32_t g_qosDscpValue = 0;
	static wil::srwlock g_ctrlHandlerLifecycleLock;
	static ctl::ctRundownCounter g_ctrlHandlerRundown;
	_Guarded_by_(g_ctrlHandlerLifecycleLock) static bool g_ctrlHandlerRegistered = false;

	// default to 5 seconds
	constexpr uint32_t c_defaultStatusUpdateFrequency = 5000;
	constexpr uint32_t c_defaultTcpKeepAliveValue = 60000; // milliseconds
	static shared_ptr<ctsStatusInformation> g_printStatusInformation;
	static shared_ptr<ctsLogger> g_connectionLogger;
	static shared_ptr<ctsLogger> g_statusLogger;
	static shared_ptr<ctsLogger> g_errorLogger;
	static shared_ptr<ctsLogger> g_jitterLogger;
	static shared_ptr<ctsLogger> g_tcpInfoLogger;

	static bool g_isRssEnabledOnAnyProcessor = false;

	static bool g_breakOnError = false;
	static std::atomic<ExitProcessType> g_processStatus{ ExitProcessType::Running };

	static INIT_ONCE g_configInitImpl = INIT_ONCE_STATIC_INIT;
	static BOOL CALLBACK InitOnceConfigImpl(PINIT_ONCE, PVOID, PVOID*)
	{
		g_configSettings = new ctsConfigSettings;
		g_configSettings->Port = c_defaultPort;
		WI_SetAllFlags(g_configSettings->SocketFlags, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
		g_configSettings->Iterations = MAXULONGLONG;
		g_configSettings->ConnectionLimit = 1;
		g_configSettings->AcceptLimit = c_defaultAcceptLimit;
		g_configSettings->ConnectionThrottleLimit = c_defaultConnectionThrottleLimit;
		g_configSettings->ServerExitLimit = MAXULONGLONG;
		g_configSettings->StatusUpdateFrequencyMilliseconds = c_defaultStatusUpdateFrequency;
		// defaulting to verifying - therefore not using a shared buffer
		g_configSettings->ShouldVerifyBuffers = true;
		g_configSettings->UseSharedBuffer = false;

		// sharded receive defaults
		g_configSettings->EnableRecvSharding = false;
		// default shard count to number of logical processors when 0
		g_configSettings->ShardCount = 0;
		g_configSettings->ShardWorkerCount = 1;
		g_configSettings->ShardAffinityPolicy = AffinityPolicy::PerCpu;

		g_previousPrintTimeSlice = 0LL;
		g_printTimeSliceCount = 0LL;
		return TRUE;
	}
	static void ctsConfigInitOnce() noexcept
	{
		FAIL_FAST_IF(!InitOnceExecuteOnce(&g_configInitImpl, InitOnceConfigImpl, nullptr, nullptr));
	}

	//
	// parses the configuration of the local system for options dependent on deployments
	//
	static void CheckReuseUnicastPort() noexcept try
	{
		// Windows 10+ exposes a new socket option: SO_REUSE_UNICASTPORT
		// - this allows for much greater reuse of local ports, but also requires
		//   the system having been deliberately configured to take advantage of it
		// - looking for corresponding the WMI class property, which only exists in Win10+
		for (const auto& instance : ctWmiEnumerateInstance::Query(L"SELECT * FROM MSFT_NetTCPSetting"))
		{
			wil::unique_variant varValue;
			instance.get(L"AutoReusePortRangeNumberOfPorts", varValue.addressof());
			if (V_VT(varValue.addressof()) == VT_I4)
			{
				if (V_I4(varValue.addressof()) != 0)
				{
					g_configSettings->Options |= ReuseUnicastPort;
					break;
				}
			}
		}
	}
	catch (...)
	{
		// will assume is not configured if any exception is thrown
		// - could be the class doesn't exist (Win7)
		//   or the property doesn't exist (Win8 and 8.1)
		PRINT_DEBUG_INFO(
			L"\t\tNot using SO_REUSE_UNICASTPORT as AutoReusePortRangeNumberOfPorts is not supported or not configured\n");
	}

	constexpr auto* EnabledString = L"Enabled";
	constexpr auto* NotEnabledString = L"NOT-ENABLED";
	static std::wstring CheckOffloadRsc(const std::wstring& inputInterfaceDescription) noexcept try
	{
		for (const auto& setting : ctWmiEnumerateInstance::Query(L"SELECT * FROM MSFT_NetAdapterRscSettingData"))
		{
			std::wstring interfaceDescription;
			setting.get(L"InterfaceDescription", &interfaceDescription);
			if (interfaceDescription != inputInterfaceDescription)
			{
				continue;
			}

			bool ipv4Enabled = false;
			setting.get(L"IPv4Enabled", &ipv4Enabled);
			bool ipv6Enabled = false;
			setting.get(L"IPv6Enabled", &ipv6Enabled);
			return wil::str_printf<std::wstring>(
				L"RSC:IPv4 %ws IPv6 %ws",
				ipv4Enabled ? EnabledString : NotEnabledString, ipv6Enabled ? EnabledString : NotEnabledString);
		}

		return wil::str_printf<std::wstring>(L"RSC:IPv4 %ws,IPv6 %ws", NotEnabledString, NotEnabledString);
	}
	catch (...)
	{
		PRINT_DEBUG_INFO(
			L"\t\tQuerying for NetAdapterRsc failed : 0x%lx\n", wil::ResultFromCaughtException());
		return {};
	}

	static std::wstring CheckOffloadLso(const std::wstring& inputInterfaceDescription) noexcept try
	{
		for (const auto& setting : ctWmiEnumerateInstance::Query(L"SELECT * FROM MSFT_NetAdapterLsoSettingData"))
		{
			std::wstring interfaceDescription;
			setting.get(L"InterfaceDescription", &interfaceDescription);
			if (interfaceDescription != inputInterfaceDescription)
			{
				continue;
			}

			bool ipv4Enabled = false;
			setting.get(L"IPv4Enabled", &ipv4Enabled);
			bool ipv6Enabled = false;
			setting.get(L"IPv6Enabled", &ipv6Enabled);
			return wil::str_printf<std::wstring>(
				L"LSO:IPv4 %ws IPv6 %ws",
				ipv4Enabled ? EnabledString : NotEnabledString, ipv6Enabled ? EnabledString : NotEnabledString);
		}

		return wil::str_printf<std::wstring>(L"LSO:IPv4 %ws,IPv6 %ws", NotEnabledString, NotEnabledString);
	}
	catch (...)
	{
		PRINT_DEBUG_INFO(
			L"\t\tQuerying for NetAdapterLso failed : 0x%lx\n", wil::ResultFromCaughtException());
		return {};
	}

	static std::wstring CheckOffloadRss(const std::wstring& inputInterfaceDescription) noexcept try
	{
		for (const auto& setting : ctWmiEnumerateInstance::Query(L"SELECT * FROM MSFT_NetAdapterRssSettingData"))
		{
			std::wstring interfaceDescription;
			setting.get(L"InterfaceDescription", &interfaceDescription);
			if (interfaceDescription != inputInterfaceDescription)
			{
				continue;
			}

			bool enabled = false;
			setting.get(L"Enabled", &enabled);
			if (enabled)
			{
			    g_isRssEnabledOnAnyProcessor = true;
			}
			return wil::str_printf<std::wstring>(
				L"RSS:%ws", enabled ? EnabledString : NotEnabledString);
		}
		return wil::str_printf<std::wstring>(L"RSS:%ws", NotEnabledString);
	}
	catch (...)
	{
		PRINT_DEBUG_INFO(
			L"\t\tQuerying for NetAdapterRss failed : 0x%lx\n", wil::ResultFromCaughtException());
		return {};
	}

	static std::wstring PrintPhysicalAdapter(const std::wstring& inputInterfaceDescription) noexcept try
	{
		std::wstring returnString;

		// the first query is to find the PCI link speed
		for (const auto& setting : ctWmiEnumerateInstance::Query(L"SELECT * FROM MSFT_NetAdapterHardwareInfoSettingData"))
		{
			std::wstring interfaceDescription;
			setting.get(L"InterfaceDescription", &interfaceDescription);
			if (!ctString::iordinal_equals(interfaceDescription, inputInterfaceDescription))
			{
				continue;
			}

			// filter the returned string to just the Bus information - e.g. a return value could look like "PCI bus 8, device 0, function 0"
			std::wstring locationInformationString;
			setting.get(L"LocationInformationString", &locationInformationString);
			const auto foundLocation = locationInformationString.find(L',');
			if (foundLocation != std::wstring::npos)
			{
				locationInformationString.erase(locationInformationString.begin() + foundLocation, locationInformationString.end());
			}

			if (locationInformationString.starts_with(L"PCI"))
			{
				uint32_t pciExpressCurrentLinkSpeedEncoded = 0;
				setting.get(L"PciExpressCurrentLinkSpeedEncoded", &pciExpressCurrentLinkSpeedEncoded);
				std::wstring pciExpressCurrentLinkSpeed;
				if (pciExpressCurrentLinkSpeedEncoded == 1)
				{
					pciExpressCurrentLinkSpeed = L"2.5 Gbps";
				}
				if (pciExpressCurrentLinkSpeedEncoded == 2)
				{
					pciExpressCurrentLinkSpeed = L"5.0 Gbps";
				}

				returnString = wil::str_printf<std::wstring>(L"Bus:%ws [PCI Link Speed %ws]",
					locationInformationString.c_str(), pciExpressCurrentLinkSpeed.c_str());
			}
			else
			{
				returnString = wil::str_printf<std::wstring>(L"Bus:%ws", locationInformationString.c_str());
			}

			break;
		}

		// the second query is to find a custom adapter property describing buffers available on the adapter
		for (const auto& setting : ctWmiEnumerateInstance::Query(L"SELECT * FROM MSFT_NetAdapterAdvancedPropertySettingData"))
		{
			std::wstring interfaceDescription;
			setting.get(L"InterfaceDescription", &interfaceDescription);
			if (interfaceDescription != inputInterfaceDescription)
			{
				continue;
			}

			// convert the 'DisplayName' string from the adapter to lower-case
			// this only works if it's ascii -- i.e., only if it's in English
			std::wstring displayName;
			if (!setting.get(L"DisplayName", &displayName))
			{
				continue;
			}

			for (auto& letter : displayName)
			{
				if (!iswascii(letter))
				{
					continue;
				}

				letter = towlower(letter);
			}

			if (displayName.find(L"buffer") == std::wstring::npos)
			{
				continue;
			}

			std::wstring displayValue;
			if (!setting.get(L"DisplayValue", &displayValue))
			{
				continue;
			}

			if (!returnString.empty())
			{
				returnString += L" ";
			}
			returnString += wil::str_printf<std::wstring>(L"[%ws = %ws]", displayName.c_str(), displayValue.c_str());
		}

		if (returnString.empty())
		{
			returnString = L"(No hardware information available)";
		}

		returnString += L"\n";
		return returnString;
	}
	catch (...)
	{
		PRINT_DEBUG_INFO(
			L"\t\tQuerying for MSFT_NetAdapterHardwareInfo failed : 0x%lx\n", wil::ResultFromCaughtException());
		return {};
	}

	//
	// parses the input argument to determine if it matches the expected parameter
	// if so, it returns a ptr to the corresponding parameter value
	// otherwise, returns nullptr
	//
	// throws invalid_parameter if something is obviously wrong 
	//
	static const wchar_t* ParseArgument(_In_z_ const wchar_t* inputArgument, _In_z_ const wchar_t* expectedParam)
	{
		const wchar_t* paramEnd = inputArgument + wcslen(inputArgument);
		const wchar_t* paramDelimiter = find(inputArgument, paramEnd, L':');
		if (!(paramEnd > paramDelimiter + 1))
		{
			throw invalid_argument(ctString::convert_to_string(inputArgument));
		}
		// temporarily null-terminate it at the delimiter to do a string compare
		*const_cast<wchar_t*>(paramDelimiter) = L'\0';
		const wchar_t* returnValue = nullptr;
		if (ctString::iordinal_equals(expectedParam, inputArgument))
		{
			returnValue = paramDelimiter + 1;
		}
		*const_cast<wchar_t*>(paramDelimiter) = L':';
		return returnValue;
	}

	//
	// ConvertToIntegral(wstring)
	//
	// Directly converts the *entire* contents of the passed in string to a numeric value
	// - the type of that numeric value being the template type specified
	//
	// e.g.
	// auto a = ConvertToIntegral<long>(L"-1");
	// auto b = ConvertToIntegral<uint32_t>(L"0xa");
	// auto a = ConvertToIntegral<int64_t>(L"0x123456789abcdef");
	// auto a = ConvertToIntegral<uint64_t>(L"999999999999999999");
	// 
	// NOTE:
	// - will *only* assume a string starting with "0x" to be converted as hexadecimal
	//   if it does not start with "0x", will assume as base-10
	// - if an unsigned type is specified in the template and a negative number is entered,
	//   will convert that to the "unsigned" version of that set of bits
	//   e.g.
	//       uint64_t test = ConvertToIntegral<uint64_t>(L"-1");
	//       // test == 0xffffffffffffffff
	//
	static int64_t ConvertToIntegralSigned(const wstring& inputString)
	{
		auto returnValue = 0ll;
		size_t firstUnconvertedOffset = 0;
		if (inputString.find(L'x') != wstring::npos || inputString.find(L'X') != wstring::npos)
		{
			returnValue = stoll(inputString, &firstUnconvertedOffset, 16);
		}
		else
		{
			returnValue = stoll(inputString, &firstUnconvertedOffset, 10);
		}

		if (firstUnconvertedOffset != inputString.size())
		{
			throw invalid_argument(ctString::convert_to_string(inputString));
		}
		return returnValue;
	}

	static uint64_t ConvertToIntegralUnsigned(const wstring& inputString)
	{
		auto returnValue = 0ull;
		size_t firstUnconvertedOffset = 0;
		if (inputString.find(L'x') != wstring::npos || inputString.find(L'X') != wstring::npos)
		{
			returnValue = stoull(inputString, &firstUnconvertedOffset, 16);
		}
		else
		{
			returnValue = stoull(inputString, &firstUnconvertedOffset, 10);
		}

		if (firstUnconvertedOffset != inputString.size())
		{
			throw invalid_argument(ctString::convert_to_string(inputString));
		}
		return returnValue;
	}

	template <typename T>
	T ConvertToIntegral(const wstring& inputString);

	template <>
	int16_t ConvertToIntegral<int16_t>(const wstring& inputString)
	{
		const auto returnValue = ConvertToIntegralSigned(inputString);
		if (returnValue > INT16_MAX || returnValue < INT16_MIN)
		{
			throw invalid_argument(ctString::convert_to_string(inputString));
		}
		return static_cast<int16_t>(returnValue);
	}

	template <>
	uint16_t ConvertToIntegral<uint16_t>(const wstring& inputString)
	{
		const auto returnValue = ConvertToIntegralUnsigned(inputString);
		if (returnValue > UINT16_MAX)
		{
			throw invalid_argument(ctString::convert_to_string(inputString));
		}
		return static_cast<uint16_t>(returnValue);
	}

	template <>
	int32_t ConvertToIntegral<int32_t>(const wstring& inputString)
	{
		const auto returnValue = ConvertToIntegralSigned(inputString);
		if (returnValue < INT32_MIN || returnValue > INT32_MAX)
		{
			throw invalid_argument(ctString::convert_to_string(inputString));
		}
		return static_cast<int32_t>(returnValue);
	}

	template <>
	uint32_t ConvertToIntegral<uint32_t>(const wstring& inputString)
	{
		const auto returnValue = ConvertToIntegralUnsigned(inputString);
		if (returnValue > UINT32_MAX)
		{
			throw invalid_argument(ctString::convert_to_string(inputString));
		}
		return static_cast<uint32_t>(returnValue);
	}

	template <>
	int64_t ConvertToIntegral<int64_t>(const wstring& inputString)
	{
		return ConvertToIntegralSigned(inputString);
	}

	// true if lhs * rhs cannot be represented in an int64_t; exact for every input, including INT64_MIN
	static bool Int64MultiplyOverflows(int64_t lhs, int64_t rhs) noexcept
	{
		if (lhs == 0 || rhs == 0)
		{
			return false;
		}
		if (lhs > 0)
		{
			return rhs > 0 ? lhs > INT64_MAX / rhs : rhs < INT64_MIN / lhs;
		}
		return rhs > 0 ? lhs < INT64_MIN / rhs : lhs < INT64_MAX / rhs;
	}

	template <>
	uint64_t ConvertToIntegral<uint64_t>(const wstring& inputString)
	{
		return ConvertToIntegralUnsigned(inputString);
	}

	//
	// Parses for the connect function to use
	//
	static void ParseForCreate(const vector<const wchar_t*>&)
	{
		if (nullptr == g_configSettings->CreateFunction)
		{
			g_configSettings->CreateFunction = ctsWSASocket;
			g_createFunctionName = L"WSASocket";
		}
	}

	//
	// Parses for the connect function to use
	//
	// -conn:connect
	// -conn:ConnectByName
	// -conn:ConnectEx  (*default)
	//
	static void ParseForConnect(vector<const wchar_t*>& args)
	{
		auto connectSpecified = false;
		const auto foundArg = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-conn");
				return value != nullptr;
			});
		if (foundArg != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-conn (only applicable to TCP)");
			}

			const auto* const value = ParseArgument(*foundArg, L"-conn");
			if (ctString::iordinal_equals(L"ConnectEx", value))
			{
				g_configSettings->ConnectFunction = ctsConnectEx;
				g_connectFunctionName = L"ConnectEx";
			}
			else if (ctString::iordinal_equals(L"connect", value))
			{
				g_configSettings->ConnectFunction = ctsSimpleConnect;
				g_connectFunctionName = L"connect";
			}
			else if (ctString::iordinal_equals(L"ConnectByName", value))
			{
				g_configSettings->ConnectFunction = ctsConnectByName;
				g_connectFunctionName = L"WSAConnectByName";
			}
			else
			{
				throw invalid_argument("-conn");
			}
			connectSpecified = true;
			// always remove the arg from our vector
			args.erase(foundArg);
		}
		else
		{
			if (g_configSettings->IoPattern != IoPatternType::MediaStream)
			{
				g_configSettings->ConnectFunction = ctsConnectEx;
				g_connectFunctionName = L"ConnectEx";
			}
			else
			{
				g_configSettings->ConnectFunction = ctsMediaStreamClientConnect;
				g_connectFunctionName = L"MediaStream Client Connect";
			}
		}

		if (IoPatternType::MediaStream == g_configSettings->IoPattern && connectSpecified)
		{
			throw invalid_argument("-conn (MediaStream has its own internal connection handler)");
		}
	}

	//
	// Parses for the accept function to use
	//
	// -acc:accept
	// -acc:acceptex  (*default)
	//
	static void ParseForAccept(vector<const wchar_t*>& args)
	{
		g_configSettings->AcceptLimit = c_defaultAcceptExLimit;

		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-acc");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-acc (only applicable to TCP)");
			}

			const auto* const value = ParseArgument(*foundArgument, L"-acc");
			if (ctString::iordinal_equals(L"accept", value))
			{
				const auto& listeners = g_configSettings->ListenAddresses;
				if (ranges::any_of(listeners, &ListenEndpoint::RequireAck) &&
					ranges::any_of(listeners, [](const auto& endpoint) { return !endpoint.RequireAck; }))
				{
					throw invalid_argument("using both -Listen and -ListenCompat requires -Acc:AcceptEx");
				}
				g_configSettings->AcceptFunction = ctsSocketFunctor(
					ctsSimpleAccept,
					InitializeSimpleAccept,
					ShutdownSimpleAccept);
				g_acceptFunctionName = L"accept";
			}
			else if (ctString::iordinal_equals(L"AcceptEx", value))
			{
				g_configSettings->AcceptFunction = ctsSocketFunctor(
					ctsAcceptEx,
					InitializeAcceptEx,
					ShutdownAcceptEx);
				g_acceptFunctionName = L"AcceptEx";
			}
			else
			{
				throw invalid_argument("-acc");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else if (!g_configSettings->ListenAddresses.empty())
		{
			if (IoPatternType::MediaStream != g_configSettings->IoPattern)
			{
				// only default an Accept function if listening
				g_configSettings->AcceptFunction = ctsSocketFunctor(
					ctsAcceptEx,
					InitializeAcceptEx,
					ShutdownAcceptEx);
				g_acceptFunctionName = L"AcceptEx";
			}
			else
			{
				g_configSettings->AcceptFunction = ctsSocketFunctor(
					ctsMediaStreamServerListener,
					ctsMediaStreamServerImpl::Initialize,
					ctsMediaStreamServerImpl::Shutdown);
				g_acceptFunctionName = L"MediaStream Server Listener";
			}
		}
	}

	//
	// Parses for the IO (read/write) function to use
	// -- only applicable to TCP
	//
	// -io:blocking
	// -io:nonblocking
	// -io:event
	// -io:iocp (*default)
	// -io:wsapoll
	// -io:rioiocp
	//
	static void ParseForIoFunction(vector<const wchar_t*>& args)
	{
		g_ioFunctionIsReadWrite = false;
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-io");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-io (only applicable to TCP)");
			}

			const auto* const value = ParseArgument(*foundArgument, L"-io");
			if (ctString::iordinal_equals(L"iocp", value))
			{
				g_configSettings->IoFunction = ctsSendRecvIocp;
				g_configSettings->Options |= HandleInlineIocp;
				g_ioFunctionName = L"Iocp (WSASend/WSARecv using IOCP)";
			}
			else if (ctString::iordinal_equals(L"ReadWriteFile", value))
			{
				g_configSettings->IoFunction = ctsReadWriteIocp;
				g_ioFunctionIsReadWrite = true;
				g_ioFunctionName = L"ReadWriteFile (ReadFile/WriteFile using IOCP)";
			}
			else if (ctString::iordinal_equals(L"rioiocp", value))
			{
				g_configSettings->IoFunction = ctsSocketFunctor(
					ctsRioIocp,
					InitializeRioIocp,
					ShutdownRioIocp);
				WI_SetFlag(g_configSettings->SocketFlags, WSA_FLAG_REGISTERED_IO);
				g_ioFunctionName = L"RioIocp (RIO using IOCP notifications)";
			}
			else
			{
				throw invalid_argument("-io");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			if (ProtocolType::TCP == g_configSettings->Protocol)
			{
				// Default for TCP is WSASend/WSARecv using IOCP
				g_configSettings->IoFunction = ctsSendRecvIocp;
				g_configSettings->Options |= HandleInlineIocp;
				g_ioFunctionName = L"Iocp (WSASend/WSARecv using IOCP)";
			}
			else
			{
				if (IsListening())
				{
					g_configSettings->IoFunction = ctsMediaStreamServerIo;
					// server also has a closing function to remove the closed socket
					g_configSettings->ClosingFunction = ctsMediaStreamServerClose;
					g_ioFunctionName = L"MediaStream Server";
				}
				else
				{
					constexpr auto udpRecvBuff = 1048576ul; // 1 MB
					g_configSettings->IoFunction = ctsMediaStreamClient;
					g_configSettings->Options |= SetRecvBuf;
					g_configSettings->RecvBufValue = udpRecvBuff;
					g_configSettings->Options |= HandleInlineIocp;
					g_configSettings->Options |= EnableCircularQueueing;
					g_ioFunctionName = L"MediaStream Client";
				}
			}
		}
	}

	//
	// Parses for the InlineCompletions setting to use
	//
	// -InlineCompletions:on
	// -InlineCompletions:off
	//
	static void ParseForInlineCompletions(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-inlinecompletions");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			const auto* const value = ParseArgument(*foundArgument, L"-inlinecompletions");
			if (ctString::iordinal_equals(L"on", value))
			{
				g_configSettings->Options |= HandleInlineIocp;
			}
			else if (ctString::iordinal_equals(L"off", value))
			{
				g_configSettings->Options &= ~HandleInlineIocp;
			}
			else
			{
				throw invalid_argument("-inlinecompletions");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for the MsgWaitAll setting to use
	//
	// -MsgWaitAll:on
	// -MsgWaitAll:off
	//
	static void ParseForMsgWaitAll(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-msgwaitall");
				return value != nullptr;
			});
		auto explicitOn = false;
		auto explicitOff = false;
		g_msgWaitAllDefaultedOff = false;
		if (foundArgument != end(args))
		{
			const auto* const value = ParseArgument(*foundArgument, L"-msgwaitall");
			if (ctString::iordinal_equals(L"on", value))
			{
				g_configSettings->Options |= MsgWaitAll;
				explicitOn = true;
			}
			else if (ctString::iordinal_equals(L"off", value))
			{
				g_configSettings->Options &= ~MsgWaitAll;
				explicitOff = true;
			}
			else
			{
				throw invalid_argument("-msgwaitall");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}

		if (PatternEngineType::Legacy == g_configSettings->PatternEngine)
		{
			// legacy: the flag is always set, even after -MsgWaitAll:off (unchanged)
			g_configSettings->Options |= MsgWaitAll;
			return;
		}

		// -PatternEngine:template honors the option; this runs after the IO function is parsed, so the
		// check does not depend on the order of the arguments
		if (explicitOn && g_ioFunctionIsReadWrite)
		{
			throw invalid_argument(
				"-MsgWaitAll:on cannot be used with -io:ReadWriteFile and -PatternEngine:template: ReadFile cannot pass MSG_WAITALL; "
				"use -io:iocp or -io:rioiocp, remove -MsgWaitAll, or use -PatternEngine:legacy");
		}
		if (!explicitOn && !explicitOff)
		{
			// the default depends on -Verify and -PrePostRecvs, which are parsed later: ApplyMsgWaitAllDefault finishes it
			g_msgWaitAllSpecified = false;
			g_configSettings->Options &= ~MsgWaitAll;
		}
		else
		{
			g_msgWaitAllSpecified = true;
		}
	}

	//
	// -PatternEngine:template, -MsgWaitAll not specified: the default is on only with -Verify:data, -PrePostRecvs > 1 and an IO function
	// that can pass MSG_WAITALL (then the WaitAll verification policy avoids the 2 x -PrePostRecvs receive buffers of the queued
	// policy); otherwise off. Called after -Verify, -io and -PrePostRecvs are parsed, so argument order does not matter.
	//
	static void ApplyMsgWaitAllDefault()
	{
		if (PatternEngineType::Legacy == g_configSettings->PatternEngine ||
			ProtocolType::TCP != g_configSettings->Protocol ||
			g_msgWaitAllSpecified)
		{
			return;
		}

		if (g_configSettings->ShouldVerifyBuffers && g_configSettings->PrePostRecvs > 1)
		{
			if (g_ioFunctionIsReadWrite)
			{
				g_msgWaitAllDefaultedOff = true;
			}
			else
			{
				g_configSettings->Options |= MsgWaitAll;
			}
		}
	}

	//
	// Parses for the L4 Protocol to limit to usage
	//
	// -Protocol:tcp
	// -Protocol:udp
	//
	static void ParseForProtocol(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-Protocol");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			const auto* const value = ParseArgument(*foundArgument, L"-Protocol");
			if (ctString::iordinal_equals(L"tcp", value))
			{
				g_configSettings->Protocol = ProtocolType::TCP;
			}
			else if (ctString::iordinal_equals(L"udp", value))
			{
				g_configSettings->Protocol = ProtocolType::UDP;
			}
			else
			{
				throw invalid_argument("-Protocol");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			// default to TCP
			g_configSettings->Protocol = ProtocolType::TCP;
		}
	}

	//
	// Parses for socket Options
	// - allows for more than one option to be set
	// -Options:<keepalive,tcpfastpath [-Options:<...>] [-Options:<...>]
	//
	static void ParseForOptions(vector<const wchar_t*>& args)
	{
		for (;;)
		{
			// loop until cannot fine -Options
			const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
				{
					const auto* const value = ParseArgument(parameter, L"-Options");
					return value != nullptr;
				});

			if (foundArgument != end(args))
			{
				const auto* const value = ParseArgument(*foundArgument, L"-Options");
				if (ctString::iordinal_equals(L"keepalive", value))
				{
					if (ProtocolType::TCP == g_configSettings->Protocol)
					{
						g_configSettings->Options |= KeepAlive;
					}
					else
					{
						throw invalid_argument("-Options (keepalive only allowed with TCP sockets)");
					}
				}
				else if (ctString::iordinal_equals(L"tcpfastpath", value))
				{
					if (ProtocolType::TCP == g_configSettings->Protocol)
					{
						g_configSettings->Options |= LoopbackFastPath;
					}
					else
					{
						throw invalid_argument("-Options (tcpfastpath only allowed with TCP sockets)");
					}
				}
				else
				{
					throw invalid_argument("-Options");
				}

				// always remove the arg from our vector
				args.erase(foundArgument);
			}
			else
			{
				// didn't find -Options
				break;
			}
		}
	}

	//
	// Parses for opt-in OS bug workarounds
	// - allows comma-separated lists and repeated flags
	// -Workaround:<name>[,<name>...] [-Workaround:<...>]
	//
	static void ParseForWorkarounds(vector<const wchar_t*>& args)
	{
		constexpr auto* invalidWorkaroundMessage = "-Workaround (valid values: AfdRioCloseHang)";
		auto parsedWorkarounds = NoWorkaroundSet;

		for (;;)
		{
			const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
				{
					const auto* const value = ParseArgument(parameter, L"-Workaround");
					return value != nullptr;
				});

			if (foundArgument == end(args))
			{
				break;
			}

			const auto* const value = ParseArgument(*foundArgument, L"-Workaround");
			const wstring_view valueView(value != nullptr ? value : L"");
			if (valueView.empty())
			{
				throw invalid_argument(invalidWorkaroundMessage);
			}

			size_t tokenStart = 0;
			for (;;)
			{
				const size_t comma = valueView.find(L',', tokenStart);
				const size_t tokenEnd = comma != wstring_view::npos ? comma : valueView.size();
				if (tokenEnd == tokenStart)
				{
					throw invalid_argument(invalidWorkaroundMessage);
				}

				const wstring token(valueView.substr(tokenStart, tokenEnd - tokenStart));
				if (ctString::iordinal_equals(L"AfdRioCloseHang", token))
				{
					parsedWorkarounds |= AfdRioCloseHang;
				}
				else
				{
					throw invalid_argument(invalidWorkaroundMessage);
				}

				if (comma == wstring_view::npos)
				{
					break;
				}
				tokenStart = tokenEnd + 1;
			}

			// always remove the arg from our vector
			args.erase(foundArgument);
		}

		g_configSettings->Workarounds = parsedWorkarounds;
	}

	//////////////////////////////////////////////////////////////////////////////////////////
	///
	/// Parses for a specified DSCP value
	/// -QosDscpValue:#### [-Options:<...>]
	///
	//////////////////////////////////////////////////////////////////////////////////////////
	static void ParseForDscpValue(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool {
			const auto* const value = ParseArgument(parameter, L"-QosDscpValue");
			return value != nullptr;
			});

		if (foundArgument != end(args))
		{
			const auto value = ConvertToIntegral<uint32_t>(ParseArgument(*foundArgument, L"-QosDscpValue"));
			if (value > 63)
			{
				throw invalid_argument("Invalid QosDscpValue");
			}

			// verify we can load QoS
			QOS_VERSION QosVersion{.MajorVersion = 1, .MinorVersion = 0 };
			unique_qos_handle newQosHandle;
			THROW_IF_WIN32_BOOL_FALSE_MSG(QOSCreateHandle(&QosVersion, newQosHandle.put()), "QOSCreateHandle failed");

			g_qosHandle = std::move(newQosHandle);
			g_qosDscpValue = value;

			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//////////////////////////////////////////////////////////////////////////////////////////
	///
	/// Parses the optional -KeepAliveValue:<####,off>
	/// - must be called after ParseForOptions: -Options:keepalive (system default timers)
	///   replaces the TCP default, and conflicts with 0/off
	///
	//////////////////////////////////////////////////////////////////////////////////////////
	static void ParseForKeepAlive(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool {
			const auto* const value = ParseArgument(parameter, L"-keepalivevalue");
			return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (ProtocolType::TCP != g_configSettings->Protocol)
			{
				throw invalid_argument("-KeepAliveValue is only allowed with TCP sockets");
			}

			const auto* const value = ParseArgument(*foundArgument, L"-keepalivevalue");
			const auto keepAliveValue = ctString::iordinal_equals(L"off", value) ? uint32_t{ 0 } : ConvertToIntegral<uint32_t>(value);
			if (0 == keepAliveValue && (g_configSettings->Options & KeepAlive))
			{
				throw invalid_argument("-KeepAliveValue:off (or 0) conflicts with -Options:keepalive");
			}
			g_configSettings->KeepAliveValue = keepAliveValue;
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else if (ProtocolType::TCP == g_configSettings->Protocol && !(g_configSettings->Options & KeepAlive))
		{
			g_configSettings->KeepAliveValue = c_defaultTcpKeepAliveValue;
		}
	}

	//
	// Parses for the wire-Protocol to use
	// --- these only apply to TCP
	//
	// -pattern:push
	// -pattern:pull
	// -pattern:pushpull
	// -pattern:duplex
	//
	// -patternengine:legacy
	// -patternengine:template
	//
	static void ParseForPatternEngine(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				return ParseArgument(parameter, L"-patternengine") != nullptr;
			});
		if (foundArgument == end(args))
		{
			g_configSettings->PatternEngine = PatternEngineType::Legacy;
			return;
		}

		const auto* const value = ParseArgument(*foundArgument, L"-patternengine");
		if (ctString::iordinal_equals(L"legacy", value))
		{
			g_configSettings->PatternEngine = PatternEngineType::Legacy;
		}
		else if (ctString::iordinal_equals(L"template", value))
		{
			g_configSettings->PatternEngine = PatternEngineType::Template;
		}
		else
		{
			throw invalid_argument("-PatternEngine (expected legacy or template)");
		}

		// always remove the arg from our vector
		args.erase(foundArgument);
	}

	static void ParseForIoPattern(vector<const wchar_t*>& args)
	{
		auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-pattern");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-pattern (only applicable to TCP)");
			}

			const auto* const value = ParseArgument(*foundArgument, L"-pattern");
			if (ctString::iordinal_equals(L"push", value))
			{
				g_configSettings->IoPattern = IoPatternType::Push;
			}
			else if (ctString::iordinal_equals(L"pull", value))
			{
				g_configSettings->IoPattern = IoPatternType::Pull;
			}
			else if (ctString::iordinal_equals(L"pushpull", value))
			{
				g_configSettings->IoPattern = IoPatternType::PushPull;
			}
			else if (ctString::iordinal_equals(L"flood", value) || ctString::iordinal_equals(L"duplex", value))
			{
				// the old name for this was 'flood'
				g_configSettings->IoPattern = IoPatternType::Duplex;
			}
			else
			{
				throw invalid_argument("-pattern");
			}

			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			if (g_configSettings->Protocol == ProtocolType::UDP)
			{
				g_configSettings->IoPattern = IoPatternType::MediaStream;
			}
			else
			{
				// default the TCP pattern to Push
				g_configSettings->IoPattern = IoPatternType::Push;
			}
		}

		// Now look for options tightly coupled to Protocol
		const auto foundPushbytes = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-pushbytes");
				return value != nullptr;
			});
		if (foundPushbytes != end(args))
		{
			if (g_configSettings->IoPattern != IoPatternType::PushPull)
			{
				throw invalid_argument("-PushBytes can only be set with -Pattern:PushPull");
			}
			g_configSettings->PushBytes = ConvertToIntegral<uint32_t>(ParseArgument(*foundPushbytes, L"-pushbytes"));
			// always remove the arg from our vector
			args.erase(foundPushbytes);
		}
		else
		{
			g_configSettings->PushBytes = c_defaultPushBytes;
		}

		const auto foundPullbytes = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-pullbytes");
				return value != nullptr;
			});
		if (foundPullbytes != end(args))
		{
			if (g_configSettings->IoPattern != IoPatternType::PushPull)
			{
				throw invalid_argument("-PullBytes can only be set with -Pattern:PushPull");
			}
			g_configSettings->PullBytes = ConvertToIntegral<uint32_t>(ParseArgument(*foundPullbytes, L"-pullbytes"));
			// always remove the arg from our vector
			args.erase(foundPullbytes);
		}
		else
		{
			g_configSettings->PullBytes = c_defaultPullBytes;
		}

		const auto foundBurstCount = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-burstcount");
				return value != nullptr;
			});
		if (foundBurstCount != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-BurstCount requires -Protocol:TCP");
			}

			g_configSettings->BurstCount = ConvertToIntegral<uint32_t>(ParseArgument(*foundBurstCount, L"-burstcount"));
			if (g_configSettings->BurstCount == 0ul)
			{
				throw invalid_argument("-BurstCount requires a non-zero value");
			}
			// always remove the arg from our vector
			args.erase(foundBurstCount);
		}

		const auto foundBurstDelay = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-burstdelay");
				return value != nullptr;
			});
		if (foundBurstDelay != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-BurstDelay requires -Protocol:TCP");
			}

			g_configSettings->BurstDelay = ConvertToIntegral<uint32_t>(ParseArgument(*foundBurstDelay, L"-burstdelay"));
			if (g_configSettings->BurstDelay == 0ul)
			{
				throw invalid_argument("-BurstDelay requires a non-zero value");
			}
			// always remove the arg from our vector
			args.erase(foundBurstDelay);
		}

		// ReSharper disable CppRedundantParentheses
		if ((g_configSettings->BurstCount.has_value() && !g_configSettings->BurstDelay.has_value()) ||
			(!g_configSettings->BurstCount.has_value() && g_configSettings->BurstDelay.has_value()))
		{
			throw invalid_argument("-BurstCount and -BurstDelay must both be set if either are set");
		}
		// ReSharper restore CppRedundantParentheses

		//
		// Options for the UDP protocol
		//
		foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-BitsPerSecond");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::UDP)
			{
				throw invalid_argument("-BitsPerSecond requires -Protocol:UDP");
			}
			g_mediaStreamSettings.BitsPerSecond = ConvertToIntegral<int64_t>(
				ParseArgument(*foundArgument, L"-BitsPerSecond"));
			// BitsPerSecond must align on a byte-boundary
			if (g_mediaStreamSettings.BitsPerSecond % 8 != 0)
			{
				g_mediaStreamSettings.BitsPerSecond -= g_mediaStreamSettings.BitsPerSecond % 8;
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}

		foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-FrameRate");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::UDP)
			{
				throw invalid_argument("-FrameRate requires -Protocol:UDP");
			}
			g_mediaStreamSettings.FramesPerSecond = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-FrameRate"));
			// always remove the arg from our vector
			args.erase(foundArgument);
		}

		foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-BufferDepth");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::UDP)
			{
				throw invalid_argument("-BufferDepth requires -Protocol:UDP");
			}
			g_mediaStreamSettings.BufferDepthSeconds = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-BufferDepth"));
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			// default buffer depth to 1
			g_mediaStreamSettings.BufferDepthSeconds = 1;
		}

		foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-StreamLength");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::UDP)
			{
				throw invalid_argument("-StreamLength requires -Protocol:UDP");
			}
			g_mediaStreamSettings.StreamLengthSeconds = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-StreamLength"));
			// always remove the arg from our vector
			args.erase(foundArgument);
		}

		foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-DatagramByteSize");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::UDP)
			{
				throw invalid_argument("-DatagramByteSize requires -Protocol:UDP");
			}
			g_mediaStreamSettings.DatagramMaxSize = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-DatagramByteSize"));
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			// else set the default value
			g_mediaStreamSettings.DatagramMaxSize = c_udpDatagramMaximumSizeBytes;
		}

		// validate and resolve the UDP protocol options
		if (ProtocolType::UDP == g_configSettings->Protocol)
		{
			if (0 == g_mediaStreamSettings.BitsPerSecond)
			{
				throw invalid_argument("-BitsPerSecond is required");
			}
			if (0 == g_mediaStreamSettings.FramesPerSecond)
			{
				throw invalid_argument("-FrameRate is required");
			}
			if (0 == g_mediaStreamSettings.StreamLengthSeconds)
			{
				throw invalid_argument("-StreamLength is required");
			}

			// finally calculate the total stream length after all settings are captured from the user
			g_transferSizeLow = g_mediaStreamSettings.CalculateTransferSize();
			g_transferSizeHigh = 0;
		}
	}

	//
	// Parses for IP address or machine name target to use
	// Can be comma-delimited if more than one
	//
	// Address/name options may be specified multiple times:
	// Supports specifying the parameter multiple times:
	//   e.g. -target:machine-a -target:machine-b
	//
	// -listen: and -listencompat: (address to listen on, optionally with a port)
	//   - specifying * == listen to all addresses
	// -target: (address to connect to)
	// -bind:   (address to bind before connecting)
	//   - specifying * == bind to all addresses (default)
	//
	static void ParseForListen(vector<const wchar_t*>& args, const wchar_t* option, bool requireAck)
	{
		for (auto arg = args.begin(); arg != args.end();)
		{
			const auto* const value = ParseArgument(*arg, option);
			if (!value)
			{
				++arg;
				continue;
			}

			wstring_view host(value);
			uint16_t port = 0;
			auto separator = host.find(L':');
			const bool bracketed = host.starts_with(L'[');
			if (bracketed)
			{
				const auto bracket = host.find(L']');
				if (bracket == wstring_view::npos || bracket == 1 || (bracket + 1 < host.size() && host[bracket + 1] != L':'))
				{
					throw invalid_argument("invalid listener address; use [IPv6]:port, for example [::1]:4444");
				}
				separator = bracket + 1 < host.size() ? bracket + 1 : wstring_view::npos;
			}
			else if (host.find_first_of(L"[]") != wstring_view::npos)
			{
				throw invalid_argument("invalid listener address; use [IPv6]:port, for example [::1]:4444");
			}
			else if (separator != host.rfind(L':'))
			{
				separator = wstring_view::npos;
			}
			if (separator != wstring_view::npos)
			{
				if (separator == 0 || separator + 1 == host.size())
				{
					throw invalid_argument("listener endpoint requires both an address and a port");
				}
				port = ConvertToIntegral<uint16_t>(wstring(host.substr(separator + 1)));
				if (port == 0)
				{
					throw invalid_argument("listener port must be nonzero");
				}
				host = host.substr(0, separator);
			}
			if (bracketed)
			{
				host = host.substr(1, host.size() - 2);
			}

			if (host == L"*")
			{
				for (const auto family : {ADDRESS_FAMILY{AF_INET}, ADDRESS_FAMILY{AF_INET6}})
				{
					wil::network::socket_address address(family);
					address.set_port(port);
					g_configSettings->ListenAddresses.push_back({.Address = address, .RequireAck = requireAck});
				}
			}
			else
			{
				auto addresses = ResolveNameToAddresses(wstring(host).c_str());
				if (addresses.empty())
				{
					throw invalid_argument("listen value did not resolve to an IP address");
				}
				for (auto& address : addresses)
				{
					if (port != 0)
					{
						address.set_port(port);
					}
					g_configSettings->ListenAddresses.push_back({.Address = address, .RequireAck = requireAck});
				}
			}
			arg = args.erase(arg);
		}
	}

	static void ParseForAddress(vector<const wchar_t*>& args)
	{
		ParseForListen(args, L"-Listen", true);
		ParseForListen(args, L"-ListenCompat", false);

		// -target:<addr> 
		auto foundTarget = begin(args);
		while (foundTarget != end(args))
		{
			foundTarget = ranges::find_if(args, [](const wchar_t* parameter) -> bool
				{
					const auto* const value = ParseArgument(parameter, L"-target");
					return value != nullptr;
				});
			if (foundTarget != end(args))
			{
				if (!g_configSettings->ListenAddresses.empty())
				{
					throw invalid_argument("cannot specify -Target with -Listen or -ListenCompat");
				}

				const auto* const value = ParseArgument(*foundTarget, L"-target");
				g_configSettings->TargetAddressStrings.emplace_back(value);

				auto tempAddresses(ResolveNameToAddresses(value));
				if (!tempAddresses.empty())
				{
					g_configSettings->TargetAddresses.insert(end(g_configSettings->TargetAddresses),
						begin(tempAddresses), end(tempAddresses));
				}

				// always remove the arg from our vector
				args.erase(foundTarget);
				// found_target is now invalidated since we just erased what it's pointing to
				// - reset it to begin() since we know it's not end()
				foundTarget = args.begin();
			}
		}

		// -bind:<addr> 
		auto foundBind = begin(args);
		while (foundBind != end(args))
		{
			foundBind = ranges::find_if(args, [](const wchar_t* parameter) -> bool
				{
					const auto* const value = ParseArgument(parameter, L"-bind");
					return value != nullptr;
				});
			if (foundBind != end(args))
			{
				const auto* const value = ParseArgument(*foundBind, L"-bind");
				// check for a comma-delimited list of IP Addresses
				if (ctString::iordinal_equals(L"*", value))
				{
					// add both v4 and v6
					wil::network::socket_address bindAddr(AF_INET);
					g_configSettings->BindAddresses.push_back(bindAddr);
					bindAddr.reset(AF_INET6);
					g_configSettings->BindAddresses.push_back(bindAddr);
				}
				else
				{
					auto tempAddresses(ResolveNameToAddresses(value));
					if (tempAddresses.empty())
					{
						throw invalid_argument("-bind value did not resolve to an IP address");
					}
					g_configSettings->BindAddresses.insert(end(g_configSettings->BindAddresses), begin(tempAddresses),
						end(tempAddresses));
				}
				// always remove the arg from our vector
				args.erase(foundBind);
				// found_bind is now invalidated since we just erased what it's pointing to
				// - reset it to begin() since we know it's not end()
				foundBind = args.begin();
			}
		}

		if (!g_configSettings->ListenAddresses.empty() && !g_configSettings->TargetAddresses.empty())
		{
			throw invalid_argument("cannot specify both -target and -listen");
		}
		if (!g_configSettings->ListenAddresses.empty() && !g_configSettings->BindAddresses.empty())
		{
			throw invalid_argument("cannot specify -Bind with -Listen or -ListenCompat");
		}
		if (g_configSettings->ListenAddresses.empty() && g_configSettings->TargetAddresses.empty())
		{
			throw invalid_argument("must specify either -target or -listen");
		}

		// default bind addresses if not listening and did not exclusively want to bind
		if (g_configSettings->ListenAddresses.empty() && g_configSettings->BindAddresses.empty())
		{
			wil::network::socket_address defaultAddr(AF_INET);
			g_configSettings->BindAddresses.push_back(defaultAddr);
			defaultAddr.reset(AF_INET6);
			g_configSettings->BindAddresses.push_back(defaultAddr);
		}

		if (!g_configSettings->TargetAddresses.empty())
		{
			//
			// guarantee that BindAddresses and TargetAddresses families can match
			// - can't allow a bind address to be chosen if there are no TargetAddresses with the same family
			//
			uint32_t bindV4 = 0;
			uint32_t bindV6 = 0;
			uint32_t targetV4 = 0;
			uint32_t targetV6 = 0;
			for (const auto& addr : g_configSettings->BindAddresses)
			{
				if (addr.family() == AF_INET)
				{
					++bindV4;
				}
				else
				{
					++bindV6;
				}
			}
			for (const auto& addr : g_configSettings->TargetAddresses)
			{
				if (addr.family() == AF_INET)
				{
					++targetV4;
				}
				else
				{
					++targetV6;
				}
			}
			//
			// if either bind or target has zero of either family, remove those addresses from the other vector
			//
			if (0 == bindV4)
			{
				std::erase_if(
					g_configSettings->TargetAddresses,
					[](const wil::network::socket_address& addr) noexcept { return addr.family() == AF_INET; }
				);
			}
			else if (0 == targetV4)
			{
				std::erase_if(
					g_configSettings->BindAddresses,
					[](const wil::network::socket_address& addr) noexcept { return addr.family() == AF_INET; }
				);
			}

			if (0 == bindV6)
			{
				std::erase_if(
					g_configSettings->TargetAddresses,
					[](const wil::network::socket_address& addr) noexcept { return addr.family() == AF_INET6; }
				);
			}
			else if (0 == targetV6)
			{
				std::erase_if(
					g_configSettings->BindAddresses,
					[](const wil::network::socket_address& addr) noexcept { return addr.family() == AF_INET6; }
				);
			}
			//
			// now if either are of size zero, the user specified addresses which didn't align
			//
			if (g_configSettings->BindAddresses.empty() || g_configSettings->TargetAddresses.empty())
			{
				throw invalid_argument("-bind addresses and target addresses must match families");
			}
		}
	}

	//
	// Parses for the Port # to listen to/connect to
	//
	// -Port:##
	//
	static void ParseForPort(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-Port");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			g_configSettings->Port = ConvertToIntegral<uint16_t>(ParseArgument(*foundArgument, L"-Port"));
			if (0 == g_configSettings->Port)
			{
				throw invalid_argument("-Port");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for the Port # to listen to/connect to
	//
	// -PortScalability:<on,off>
	//
	static void ParseForPortScalability(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-PortScalability");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			const auto* const value = ParseArgument(*foundArgument, L"-PortScalability");
			if (ctString::iordinal_equals(L"on", value))
			{
				if (g_configSettings->Options & ReuseUnicastPort)
				{
					// should only set PortScalability if ReuseUnicastPort has not already been set
					// ReuseUnicastPort is the preferred socket option over PortScalability
				}
				else
				{
					g_configSettings->Options |= PortScalability;
				}
			}
			else if (ctString::iordinal_equals(L"off", value))
			{
				// no need to update anything
			}
			else
			{
				throw invalid_argument("-PortScalability");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for the connection limit [max number of connections to maintain]
	//
	// -connections:####
	//
	static void ParseForConnections(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-connections");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (IsListening())
			{
				throw invalid_argument("-Connections is only supported when running as a client");
			}
			g_configSettings->ConnectionLimit = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-connections"));
			if (0 == g_configSettings->ConnectionLimit)
			{
				throw invalid_argument("-connections");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for the server limit [max number of connections before the server exits]
	//
	// -ServerExitLimit:####
	//
	static void ParseForServerExitLimit(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-ServerExitLimit");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (!IsListening())
			{
				throw invalid_argument("-ServerExitLimit is only supported when running as a client");
			}
			g_configSettings->ServerExitLimit = ConvertToIntegral<uint64_t>(
				ParseArgument(*foundArgument, L"-ServerExitLimit"));
			if (0 == g_configSettings->ServerExitLimit)
			{
				// zero indicates no exit
				g_configSettings->ServerExitLimit = MAXULONGLONG;
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for the connection limit [max number of connections to maintain]
	//
	// -ThrottleConnections:####
	//
	static void ParseForThrottleConnections(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-ThrottleConnections");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (IsListening())
			{
				throw invalid_argument("-ThrottleConnections is only supported when running as a client");
			}
			g_configSettings->ConnectionThrottleLimit = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-ThrottleConnections"));
			if (0 == g_configSettings->ConnectionThrottleLimit)
			{
				// zero means no limit
				g_configSettings->ConnectionThrottleLimit = MAXUINT32;
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	template <typename T>
	static void ReadRangeValues(_In_z_ const wchar_t* value, T& outLow, T& outHigh)
	{
		// a range was specified
		// - find the ',', the '[', and the ']'
		const wstring_view valueView(value != nullptr ? value : L"");
		if (valueView.size() < 5 || valueView.front() != L'[' || valueView.back() != L']')
		{
			throw invalid_argument("range value [###,###]");
		}
		const wstring_view innerView = valueView.substr(1, valueView.size() - 2);
		const size_t commaOffset = innerView.find(L',');
		if (commaOffset == wstring_view::npos || commaOffset == 0 || commaOffset + 1 == innerView.size())
		{
			throw invalid_argument("range value [###,###]");
		}

		const wstring lowString(innerView.substr(0, commaOffset));
		const wstring highString(innerView.substr(commaOffset + 1));
		const auto parsedLow = ConvertToIntegral<T>(lowString);
		const auto parsedHigh = ConvertToIntegral<T>(highString);

		// validate range values before writing outputs
		if (parsedHigh < parsedLow)
		{
			throw invalid_argument("range value [###,###]");
		}

		outLow = parsedLow;
		outHigh = parsedHigh;
	}

	//
	// Parses for the buffer size to push down per IO
	//
	// -buffer:####
	//        :[low,high]
	//
	static void ParseForBuffer(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-buffer");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-buffer (only applicable to TCP)");
			}

			const auto* const value = ParseArgument(*foundArgument, L"-buffer");
			if (value[0] == L'[')
			{
				ReadRangeValues(value, g_bufferSizeLow, g_bufferSizeHigh);
			}
			else
			{
				// single values are written to g_bufferSizeLow, with g_bufferSizeHigh set to zero
				g_bufferSizeLow = ConvertToIntegral<uint32_t>(value);
				g_bufferSizeHigh = 0;
			}
			if (0 == g_bufferSizeLow)
			{
				throw invalid_argument("-buffer");
			}

			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			g_bufferSizeLow = c_defaultBufferSize;
			g_bufferSizeHigh = 0;
		}
	}

	//
	// Parses for the total transfer size in bytes per connection
	//
	// -transfer:####
	//          :[low,high]
	//
	static void ParseForTransfer(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-transfer");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-transfer (only applicable to TCP)");
			}

			const auto* const value = ParseArgument(*foundArgument, L"-transfer");
			if (value[0] == L'[')
			{
				ReadRangeValues(value, g_transferSizeLow, g_transferSizeHigh);
			}
			else
			{
				// single values are written to g_transferSizeLow, with g_transferSizeHigh set to zero
				g_transferSizeLow = ConvertToIntegral<uint64_t>(value);
				g_transferSizeHigh = 0;
			}
			if (0 == g_transferSizeLow)
			{
				throw invalid_argument("-transfer");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			if (g_configSettings->Protocol != ProtocolType::UDP)
			{
				g_transferSizeLow = c_defaultTransfer;
			}
			g_transferSizeHigh = 0;
		}
	}

	//
	// Parses for the LocalPort # to bind for local connect
	// 
	// -LocalPort:##
	//
	static void ParseForLocalPort(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-LocalPort");
				return value != nullptr;
			});

		if (foundArgument != end(args))
		{
			const auto* const value = ParseArgument(*foundArgument, L"-LocalPort");
			if (value[0] == L'[')
			{
				ReadRangeValues(value, g_configSettings->LocalPortLow, g_configSettings->LocalPortHigh);
			}
			else
			{
				// single value are written to LocalPortLow with LocalPortHigh left at zero
				g_configSettings->LocalPortHigh = 0;
				g_configSettings->LocalPortLow = ConvertToIntegral<uint16_t>(value);
			}
			if (0 == g_configSettings->LocalPortLow)
			{
				throw invalid_argument("-LocalPort");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for an explicitly specified interface index for outgoing connections
	// 
	// -IfIndex:##
	//
	static void ParseForIfIndex(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-IfIndex");
				return value != nullptr;
			});

		if (foundArgument != end(args))
		{
			const auto* const value = ParseArgument(*foundArgument, L"-IfIndex");
			g_configSettings->OutgoingIfIndex = ConvertToIntegral<uint32_t>(value);

			if (0 == g_configSettings->OutgoingIfIndex)
			{
				throw invalid_argument("-IfIndex");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for Tcp throttling parameters
	//
	// -RateLimit:####
	//           :[low,high]
	// -RateLimitPeriod:####
	//
	static void ParseForRateLimit(vector<const wchar_t*>& args)
	{
		const auto foundRateLimit = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-RateLimit");
				return value != nullptr;
			});
		if (foundRateLimit != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-RateLimit (only applicable to TCP)");
			}

			const auto* const value = ParseArgument(*foundRateLimit, L"-RateLimit");
			if (value[0] == L'[')
			{
				ReadRangeValues(value, g_rateLimitLow, g_rateLimitHigh);
			}
			else
			{
				// single values are written to g_rateLimitLow, with g_rateLimitHigh set to zero
				g_rateLimitLow = ConvertToIntegral<int64_t>(value);
				g_rateLimitHigh = 0;
			}
			if (0LL == g_rateLimitLow)
			{
				throw invalid_argument("-RateLimit");
			}
			// a range spanning zero would pace only the connections that pick a positive rate,
			// while the RateLimit checks that require a positive low value would be skipped
			if (g_rateLimitLow < 0LL && g_rateLimitHigh > 0LL)
			{
				throw invalid_argument("-RateLimit");
			}
			// always remove the arg from our vector
			args.erase(foundRateLimit);
		}
		else
		{
			g_rateLimitLow = 0;
			g_rateLimitHigh = 0;
		}

		const auto foundRateLimitPeriod = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-RateLimitPeriod");
				return value != nullptr;
			});
		if (foundRateLimitPeriod != end(args))
		{
			if (g_configSettings->Protocol != ProtocolType::TCP)
			{
				throw invalid_argument("-RateLimitPeriod (only applicable to TCP)");
			}
			if (0LL == g_rateLimitLow)
			{
				throw invalid_argument("-RateLimitPeriod requires specifying -RateLimit");
			}
			g_configSettings->TcpBytesPerSecondPeriod = ConvertToIntegral<int64_t>(
				ParseArgument(*foundRateLimitPeriod, L"-RateLimitPeriod"));
			// always remove the arg from our vector
			args.erase(foundRateLimitPeriod);
		}
	}

	//
	// Parses for the total # of iterations
	//
	// -Iterations:####
	//
	static void ParseForIterations(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-Iterations");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (IsListening())
			{
				throw invalid_argument("-Iterations is only supported when running as a client");
			}
			g_configSettings->Iterations = ConvertToIntegral<uint64_t>(ParseArgument(*foundArgument, L"-Iterations"));
			if (0 == g_configSettings->Iterations)
			{
				g_configSettings->Iterations = MAXULONGLONG;
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for the verbosity level
	//
	// -ConsoleVerbosity:## <0-6>
	// -StatusUpdate:####
	//
	static void ParseForLogging(vector<const wchar_t*>& args)
	{
		const auto foundVerbosity = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-ConsoleVerbosity");
				return value != nullptr;
			});
		if (foundVerbosity != end(args))
		{
			g_consoleVerbosity = ConvertToIntegral<uint32_t>(ParseArgument(*foundVerbosity, L"-ConsoleVerbosity"));
			if (g_consoleVerbosity > 6)
			{
				throw invalid_argument("-ConsoleVerbosity");
			}
			// always remove the arg from our vector
			args.erase(foundVerbosity);
		}

		const auto foundStatusUpdate = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-StatusUpdate");
				return value != nullptr;
			});
		if (foundStatusUpdate != end(args))
		{
			g_configSettings->StatusUpdateFrequencyMilliseconds = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundStatusUpdate, L"-StatusUpdate"));
			if (0 == g_configSettings->StatusUpdateFrequencyMilliseconds)
			{
				throw invalid_argument("-StatusUpdate");
			}
			// always remove the arg from our vector
			args.erase(foundStatusUpdate);
		}

		wstring connectionFilename;
		wstring errorFilename;
		wstring statusFilename;
		wstring jitterFilename;
		wstring tcpInfoFilename;

		const auto foundConnectionFilename = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-ConnectionFilename");
				return value != nullptr;
			});
		if (foundConnectionFilename != end(args))
		{
			connectionFilename = ParseArgument(*foundConnectionFilename, L"-ConnectionFilename");
			// always remove the arg from our vector
			args.erase(foundConnectionFilename);
		}

		const auto foundErrorFilename = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-ErrorFilename");
				return value != nullptr;
			});
		if (foundErrorFilename != end(args))
		{
			errorFilename = ParseArgument(*foundErrorFilename, L"-ErrorFilename");
			// always remove the arg from our vector
			args.erase(foundErrorFilename);
		}

		const auto foundStatusFilename = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-StatusFilename");
				return value != nullptr;
			});
		if (foundStatusFilename != end(args))
		{
			statusFilename = ParseArgument(*foundStatusFilename, L"-StatusFilename");
			// always remove the arg from our vector
			args.erase(foundStatusFilename);
		}

		const auto foundJitterFilename = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-JitterFilename");
				return value != nullptr;
			});
		if (foundJitterFilename != end(args))
		{
			jitterFilename = ParseArgument(*foundJitterFilename, L"-JitterFilename");
			// always remove the arg from our vector
			args.erase(foundJitterFilename);
		}

		const auto foundTcpInfoFilename = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-TcpInfoFilename");
				return value != nullptr;
			});
		if (foundTcpInfoFilename != end(args))
		{
			tcpInfoFilename = ParseArgument(*foundTcpInfoFilename, L"-TcpInfoFilename");
			// always remove the arg from our vector
			args.erase(foundTcpInfoFilename);
		}

		// since CSV files each have their own header, we cannot allow the same CSV filename to be used
		// for different loggers, as opposed to txt files, which can be shared across different loggers

		if (!connectionFilename.empty())
		{
			if (ctString::iends_with(connectionFilename, L".csv"))
			{
				g_connectionLogger = make_shared<ctsTextLogger>(connectionFilename.c_str(), StatusFormatting::Csv);
			}
			else
			{
				g_connectionLogger = make_shared<
					ctsTextLogger>(connectionFilename.c_str(), StatusFormatting::ClearText);
			}
		}

		if (!errorFilename.empty())
		{
			if (ctString::iordinal_equals(connectionFilename, errorFilename))
			{
				if (g_connectionLogger->IsCsvFormat())
				{
					throw invalid_argument("The error logfile cannot be of csv format");
				}
				g_errorLogger = g_connectionLogger;
			}
			else
			{
				if (ctString::iends_with(errorFilename, L".csv"))
				{
					throw invalid_argument("The error logfile cannot be of csv format");
				}
				g_errorLogger = make_shared<ctsTextLogger>(errorFilename.c_str(), StatusFormatting::ClearText);
			}
		}

		if (!statusFilename.empty())
		{
			if (ctString::iordinal_equals(connectionFilename, statusFilename))
			{
				if (g_connectionLogger->IsCsvFormat())
				{
					throw invalid_argument("The same csv filename cannot be used for different loggers");
				}
				g_statusLogger = g_connectionLogger;
			}
			else if (ctString::iordinal_equals(errorFilename, statusFilename))
			{
				if (g_errorLogger->IsCsvFormat())
				{
					throw invalid_argument("The same csv filename cannot be used for different loggers");
				}
				g_statusLogger = g_errorLogger;
			}
			else
			{
				if (ctString::iends_with(statusFilename, L".csv"))
				{
					g_statusLogger = make_shared<ctsTextLogger>(statusFilename.c_str(), StatusFormatting::Csv);
				}
				else
				{
					g_statusLogger = make_shared<ctsTextLogger>(statusFilename.c_str(), StatusFormatting::ClearText);
				}
			}
		}

		if (!jitterFilename.empty())
		{
			if (ctString::iends_with(jitterFilename, L".csv"))
			{
				if (ctString::iordinal_equals(connectionFilename, jitterFilename) ||
					ctString::iordinal_equals(errorFilename, jitterFilename) ||
					ctString::iordinal_equals(statusFilename, jitterFilename))
				{
					throw invalid_argument("The same csv filename cannot be used for different loggers");
				}
				g_jitterLogger = make_shared<ctsTextLogger>(jitterFilename.c_str(), StatusFormatting::Csv);
			}
			else
			{
				throw invalid_argument("Jitter can only be logged using a csv format");
			}
		}

		if (!tcpInfoFilename.empty())
		{
			if (ctString::iends_with(tcpInfoFilename, L".csv"))
			{
				if (ctString::iordinal_equals(connectionFilename, tcpInfoFilename) ||
					ctString::iordinal_equals(errorFilename, tcpInfoFilename) ||
					ctString::iordinal_equals(statusFilename, tcpInfoFilename) ||
					ctString::iordinal_equals(jitterFilename, tcpInfoFilename))
				{
					throw invalid_argument("The same csv filename cannot be used for different loggers");
				}
				g_tcpInfoLogger = make_shared<ctsTextLogger>(tcpInfoFilename.c_str(), StatusFormatting::Csv);
			}
			else
			{
				throw invalid_argument("TCP Info can only be logged using a csv format");
			}
		}
	}

	//
	// Sets error policy
	//
	// -OnError:<log,break>
	//
	static void ParseForError(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-OnError");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			const auto* const value = ParseArgument(*foundArgument, L"-OnError");
			if (ctString::iordinal_equals(L"log", value))
			{
				g_breakOnError = false;
			}
			else if (ctString::iordinal_equals(L"break", value))
			{
				g_breakOnError = true;
			}
			else
			{
				throw invalid_argument("-OnError");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Sets optional PrePostRecvs value
	//
	// -PrePostRecvs:#####
	//
	static void ParseForPrePostRecvs(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-PrePostRecvs");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			g_configSettings->PrePostRecvs = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-PrePostRecvs"));
			if (0 == g_configSettings->PrePostRecvs)
			{
				throw invalid_argument("-PrePostRecvs");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			g_configSettings->PrePostRecvs = ProtocolType::TCP == g_configSettings->Protocol ? 1 : 2;
		}
	}

	//
	// Sets optional PrePostSends value
	//
	// -PrePostSends:#####
	//
	static void ParseForPrePostSends(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-PrePostSends");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			g_configSettings->PrePostSends = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-PrePostSends"));
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
		else
		{
			g_configSettings->PrePostSends = 1;
			if (WI_IsFlagSet(g_configSettings->SocketFlags, WSA_FLAG_REGISTERED_IO))
			{
				// 0 PrePostSends == rely on ISB
				g_configSettings->PrePostSends = 0;
			}
		}
	}

	//
	// Sets optional SO_RCVBUF value
	//
	// -RecvBufValue:#####
	//
	static void ParseForRecvBufValue(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-RecvBufValue");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			g_configSettings->RecvBufValue = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-RecvBufValue"));
			g_configSettings->Options |= SetRecvBuf;
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Sets optional SO_SNDBUF value
	//
	// -SendBufValue:#####
	//
	static void ParseForSendBufValue(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-SendBufValue");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			g_configSettings->SendBufValue = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundArgument, L"-SendBufValue"));
			g_configSettings->Options |= SetSendBuf;
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	// Parses sharded receive options
	// -EnableRecvSharding[:on|:off]
	// -ShardCount:###
	// -ShardWorkerCount:###
	// -IocpBatchSize:###
	// -AffinityPolicy:<PerCpu|PerGroup|RssAligned|Manual>
	static void ParseForRecvSharding(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-EnableRecvSharding");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			const auto* value = ParseArgument(*foundArgument, L"-EnableRecvSharding");

			if (ctString::iordinal_equals(value, L"on"))
			{
				g_configSettings->EnableRecvSharding = true;
			}
			else if (ctString::iordinal_equals(value, L"off"))
			{
				g_configSettings->EnableRecvSharding = false;
			}
			else
			{
				const auto err = std::string("Invalid -EnableRecvSharding value: ") + ctString::convert_to_string(value);
				throw std::invalid_argument(err);
			}
			args.erase(foundArgument);
		}

		if (!g_configSettings->EnableRecvSharding)
		{
			// no further parsing needed
			return;
		}

		const auto foundShardCount = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-ShardCount");
				return value != nullptr;
			});
		if (foundShardCount != end(args))
		{
			const auto val = ConvertToIntegral<uint32_t>(ParseArgument(*foundShardCount, L"-ShardCount"));
			// 0 is a valid sentinel meaning "default to logical processor count"
			g_configSettings->ShardCount = val;
			args.erase(foundShardCount);
		}

		const auto foundWorker = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-ShardWorkerCount");
				return value != nullptr;
			});
		if (foundWorker != end(args))
		{
			const auto val = ConvertToIntegral<uint32_t>(ParseArgument(*foundWorker, L"-ShardWorkerCount"));
			if (val == 0)
			{
				throw invalid_argument("-ShardWorkerCount");
			}
			g_configSettings->ShardWorkerCount = val;
			args.erase(foundWorker);
		}

		// Parse IOCP batch size for sharded receive (optional)
		const auto foundBatch = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-IocpBatchSize");
				return value != nullptr;
			});
		if (foundBatch != end(args))
		{
			const auto val = ConvertToIntegral<uint32_t>(ParseArgument(*foundBatch, L"-IocpBatchSize"));
			if (val == 0)
			{
				throw invalid_argument("-IocpBatchSize");
			}
			if (val > c_maxIocpBatchSize)
			{
				throw invalid_argument(std::string("-IocpBatchSize : exceeds maximum size of ") + std::to_string(c_maxIocpBatchSize));
			}
			// clamp to a reasonable upper bound to avoid excessive allocations
			g_configSettings->IocpBatchSize = std::min<uint32_t>(val, c_maxIocpBatchSize);
			args.erase(foundBatch);
		}

		const auto foundAffinity = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-AffinityPolicy");
				return value != nullptr;
			});
		if (foundAffinity != end(args))
		{
			const auto* const value = ParseArgument(*foundAffinity, L"-AffinityPolicy");
			if (ctString::iordinal_equals(value, L"PerCpu"))
			{
				g_configSettings->ShardAffinityPolicy = AffinityPolicy::PerCpu;
			}
			else if (ctString::iordinal_equals(value, L"PerGroup"))
			{
				g_configSettings->ShardAffinityPolicy = AffinityPolicy::PerGroup;
			}
			else if (ctString::iordinal_equals(value, L"RssAligned"))
			{
				g_configSettings->ShardAffinityPolicy = AffinityPolicy::RssAligned;
			}
			else if (ctString::iordinal_equals(value, L"Manual"))
			{
				g_configSettings->ShardAffinityPolicy = AffinityPolicy::Manual;
			}
			else
			{
				throw invalid_argument("-AffinityPolicy");
			}
			args.erase(foundAffinity);
		}

		// Post-parse validations
		if (g_configSettings->EnableRecvSharding)
		{
			// Sharded receive mode currently only supported for UDP servers
			if (g_configSettings->Protocol != ProtocolType::UDP)
			{
				throw invalid_argument("-EnableRecvSharding (only valid with -Protocol:udp)");
			}

			// Must be in listening/server mode (at least one -Listen provided)
			if (g_configSettings->ListenAddresses.empty())
			{
				throw invalid_argument("-EnableRecvSharding (requires the server to be listening; specify -Listen:<addr>)");
			}

			// numeric ranges already validated above for zero; additional range checks could be added here
			if (g_configSettings->ShardWorkerCount == 0)
			{
				throw invalid_argument("-ShardWorkerCount");
			}
		}
	}

	//
	// Sets an IP Compartment (routing domain)
	//
	// -Compartment:<ifalias>
	//
	static void ParseForCompartment(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-Compartment");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			// delay-load IPHLPAPI.DLL
			const auto* const value = ParseArgument(*foundArgument, L"-Compartment");
			const ctNetAdapterAddresses netAdapterAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_ALL_COMPARTMENTS);
			const auto foundInterface = ranges::find_if(
				netAdapterAddresses,
				[&value](const IP_ADAPTER_ADDRESSES& adapterAddress)
				{
					return ctString::iordinal_equals(
						value, adapterAddress.FriendlyName);
				});
			THROW_HR_IF_MSG(
				HRESULT_FROM_WIN32(ERROR_NOT_FOUND),
				foundInterface == netAdapterAddresses.end(),
				"GetAdaptersAddresses could not find the interface alias '%ws'",
				value);

			g_compartmentId = foundInterface->CompartmentId;
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

    static uint32_t ComputeThreadPoolThreadCount() noexcept
    {
        SYSTEM_INFO systemInfo{};
        GetSystemInfo(&systemInfo);
        auto threadCount = systemInfo.dwNumberOfProcessors;
        if (threadCount < 48)
        {
            threadCount = (threadCount * 5u) / 4u;
        }
        else if (threadCount > 96)
        {
            threadCount = (threadCount / 5u) * 4u + ((threadCount % 5u) * 4u) / 5u;
        }
        return threadCount > 0 ? threadCount : 1u;
    }

    std::unique_ptr<ctsThreadpoolEnvironment> CreateThreadpoolEnvironment()
    {
        const auto threadCount = g_threadPoolThreadCount > 0 ? g_threadPoolThreadCount : ComputeThreadPoolThreadCount();
        return std::make_unique<ctsThreadpoolEnvironment>(threadCount, g_threadPoolRunsLong);
    }

    //
    // Sets the hot threadpool environment (pTpEnvironment) for TP APIs to consume:
    // IOCP completions, timers, AcceptEx refill work, and non-blocking ctsSocketState
    // transitions (including asynchronous Closing) all share this single bounded pool.
    //
    static void ParseForThreadpool(vector<const wchar_t*>& args)
    {
        auto setRunsLong = false;

        const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
            {
                const auto* const value = ParseArgument(parameter, L"-threadpool");
                return value != nullptr;
            });
        if (foundArgument != end(args))
        {
            const auto* const value = ParseArgument(*foundArgument, L"-threadpool");
            if (ctString::iordinal_equals(L"default", value))
            {
                setRunsLong = false;
            }
            else if (ctString::iordinal_equals(L"runslong", value))
            {
                setRunsLong = true;
            }

            // always remove the arg from our vector
            args.erase(foundArgument);
        }

        g_threadPoolRunsLong = setRunsLong;
        g_threadPoolThreadCount = ComputeThreadPoolThreadCount();

        auto ioEnvironment = CreateThreadpoolEnvironment();

        // Keep the active threadpool environment alive for process lifetime (matching
        // g_configSettings) to avoid exit-time static-destructor ordering hazards.
        // On repeated Startup() calls in unit tests, release superseded instances only
        // after publishing the replacement (CloseThreadpool defers teardown if work remains).
        const std::unique_ptr<ctsThreadpoolEnvironment> previousIoEnvironment(g_ioThreadPoolEnvironment);
        g_ioThreadPoolEnvironment = ioEnvironment.release();
        g_configSettings->pTpEnvironment = g_ioThreadPoolEnvironment->Get();
    }

	//
	// Parses for whether to verify buffer contents on receiver
	//
	// -verify:<connection,data>
	// (the old options were <always,never>)
	//
	// Note this controls if using a SharedBuffer across all IO or unique buffers
	// - if not validating data, won't waste memory creating buffers for every connection
	// - if validating data, must create buffers for every connection
	//
	static void ParseForShouldVerifyBuffers(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-verify");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			const auto* const value = ParseArgument(*foundArgument, L"-verify");
			if (ctString::iordinal_equals(L"always", value) || ctString::iordinal_equals(L"data", value))
			{
				g_configSettings->ShouldVerifyBuffers = true;
				g_configSettings->UseSharedBuffer = false;
			}
			else if (ctString::iordinal_equals(L"never", value) || ctString::iordinal_equals(L"connection", value))
			{
				g_configSettings->ShouldVerifyBuffers = false;
				g_configSettings->UseSharedBuffer = true;
			}
			else
			{
				throw invalid_argument("-verify");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Parses for how the client should close the connection with the server
	//
	// -shutdown:<graceful,rude,random>
	//
	static void ParseForShutdown(vector<const wchar_t*>& args)
	{
		const auto foundArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-shutdown");
				return value != nullptr;
			});
		if (foundArgument != end(args))
		{
			if (IsListening())
			{
				throw invalid_argument("-shutdown is a client-only option");
			}

			const auto* const value = ParseArgument(*foundArgument, L"-shutdown");
			if (ctString::iordinal_equals(L"graceful", value))
			{
				g_configSettings->TcpShutdown = TcpShutdownType::GracefulShutdown;
			}
			else if (ctString::iordinal_equals(L"rude", value))
			{
				g_configSettings->TcpShutdown = TcpShutdownType::HardShutdown;
			}
			else if (ctString::iordinal_equals(L"random", value))
			{
				g_configSettings->TcpShutdown = TcpShutdownType::Random;
			}
			else
			{
				throw invalid_argument("-shutdown");
			}
			// always remove the arg from our vector
			args.erase(foundArgument);
		}
	}

	//
	// Listener modes must not overlap, including an explicit address covered by a wildcard.
	//
	static void ValidateCompatibilityListeners()
	{
		for (const auto& compat : g_configSettings->ListenAddresses)
		{
			if (compat.RequireAck)
			{
				continue;
			}
			if (PatternEngineType::Template != g_configSettings->PatternEngine || ProtocolType::TCP != g_configSettings->Protocol)
			{
				throw invalid_argument("-ListenCompat requires -PatternEngine:template with TCP");
			}
			for (const auto& ack : g_configSettings->ListenAddresses)
			{
				if (ack.RequireAck &&
					compat.Address.family() == ack.Address.family() && compat.Address.port() == ack.Address.port() &&
					(compat.Address == ack.Address || compat.Address.address_type() == NlatUnspecified ||
						ack.Address.address_type() == NlatUnspecified))
				{
					throw invalid_argument("-Listen and -ListenCompat must use distinct endpoints");
				}
			}
		}
	}

	namespace
    {
        struct ParsedDurationMilliseconds
        {
            uint32_t Value = 0;
            uint32_t Low = 0;
            uint32_t High = 0;
        };
    }

	static ParsedDurationMilliseconds ParseDurationMilliseconds(_In_z_ const wchar_t* value, _In_z_ const char* optionName)
	{
		const wstring_view valueView(value != nullptr ? value : L"");
		if (valueView.empty() || valueView.find(L'-') != wstring_view::npos)
		{
			throw invalid_argument(optionName);
		}

		const auto validateBound = [&optionName](uint32_t bound) -> uint32_t
		{
			if (bound == 0 || bound == INFINITE)
			{
				throw invalid_argument(optionName);
			}
			return bound;
		};

		try
		{
			if (valueView.front() == L'[')
			{
				uint32_t parsedLow = 0;
				uint32_t parsedHigh = 0;
				ReadRangeValues(value, parsedLow, parsedHigh);
				const auto low = validateBound(parsedLow);
				const auto high = validateBound(parsedHigh);
				const auto sampled = SampleUniformInt<uint32_t>(low, high);
				return { .Value = sampled, .Low = low, .High = high };
			}

			const auto singleValue = validateBound(ConvertToIntegral<uint32_t>(wstring(valueView)));
			return { .Value = singleValue, .Low = singleValue, .High = 0 };
		}
		catch (const std::out_of_range&)
		{
			throw invalid_argument(optionName);
		}
	}

	//
	// Parses for the optional maximum time to run
	//
	// -TimeLimit:##
	//           :[low,high]
	// -PauseAtEnd:##
	//
	static void ParseForTimeLimit(vector<const wchar_t*>& args)
	{
		const auto foundTimeLimitArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-TimeLimit");
				return value != nullptr;
			});
		if (foundTimeLimitArgument != end(args))
		{
			const auto parsed = ParseDurationMilliseconds(
				ParseArgument(*foundTimeLimitArgument, L"-TimeLimit"),
				"-TimeLimit");
			g_configSettings->TimeLimit = parsed.Value;
			g_configSettings->TimeLimitLow = parsed.Low;
			g_configSettings->TimeLimitHigh = parsed.High;
			// always remove the arg from our vector
			args.erase(foundTimeLimitArgument);
		}
		else
		{
			g_configSettings->TimeLimit = 0;
			g_configSettings->TimeLimitLow = 0;
			g_configSettings->TimeLimitHigh = 0;
		}

		const auto foundPauseAtEndArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-PauseAtEnd");
				return value != nullptr;
			});
		if (foundPauseAtEndArgument != end(args))
		{
			g_configSettings->PauseAtEnd = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundPauseAtEndArgument, L"-PauseAtEnd"));
			if (0 == g_configSettings->PauseAtEnd)
			{
				throw invalid_argument("-PauseAtEnd");
			}
			// always remove the arg from our vector
			args.erase(foundPauseAtEndArgument);
		}
	}

	//
	// Parses for the optional hard process termination timer
	//
	// -RudeExit:##
	//          :[low,high]
	//
	static void ParseForRudeExit(vector<const wchar_t*>& args)
	{
		const auto foundRudeExitArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-RudeExit");
				return value != nullptr;
			});
		if (foundRudeExitArgument != end(args))
		{
			const auto parsed = ParseDurationMilliseconds(
				ParseArgument(*foundRudeExitArgument, L"-RudeExit"),
				"-RudeExit");
			g_configSettings->RudeExit = parsed.Value;
			g_configSettings->RudeExitLow = parsed.Low;
			g_configSettings->RudeExitHigh = parsed.High;
			// always remove the arg from our vector
			args.erase(foundRudeExitArgument);
		}
		else
		{
			g_configSettings->RudeExit = 0;
			g_configSettings->RudeExitLow = 0;
			g_configSettings->RudeExitHigh = 0;
		}
	}

	//
	// Parses for the optional CPU Group ID to set affinity
	//
	// -CpuSetGroupId:##
	//
	static void ParseForCpuSets(vector<const wchar_t*>& args)
	{
		const auto foundCpuGroupIdArgument = ranges::find_if(args, [](const wchar_t* parameter) -> bool
			{
				const auto* const value = ParseArgument(parameter, L"-CpuSetGroupId");
				return value != nullptr;
			});
		if (foundCpuGroupIdArgument != end(args))
		{
			g_configSettings->CpuGroupId = ConvertToIntegral<uint32_t>(
				ParseArgument(*foundCpuGroupIdArgument, L"-CpuSetGroupId"));
			// always remove the arg from our vector
			args.erase(foundCpuGroupIdArgument);
		}
		else
		{
			// default to group zero
			g_configSettings->CpuGroupId = 0;
		}
	}

	//
	// Members within the ctsConfig namespace that can be accessed anywhere within ctsTraffic
	//
	void PrintUsage(PrintUsageOption option)
	{
		ctsConfigInitOnce();

		wstring usage;

		switch (option)
		{
		case PrintUsageOption::Default:
			usage.append(L"\n"
				L"ctsTraffic is a utility to generate and validate the integrity of network traffic. It is a client / server application "
				L"with the ability to send and receive traffic in a variety of protocol patterns, utilizing a variety of API calling patterns.\n"
				L"\n"
				L"Getting started: using the default parameters (ctrl-c or ctrl-break will cleanly shutdown the client or server)\n"
				L"   server:\n"
				L"     ctsTraffic.exe -Listen:*\n"
				L"   client:\n"
				L"     ctsTraffic.exe -Target:<server name or address>\n"
				L"\n"
				L"The above default options do the following:\n"
				L"   - the server will listen on port 4444 on all addresses for any # of inbound client connections\n"
				L"     (controlled with -Port)\n"
				L"   - the server will listen for connections indefinitely\n"
				L"     (controlled with -ServerExitLimit)\n"
				L"   - the client will establish 8 concurrently connected TCP connections to the server\n"
				L"     (controlled with -Connections)\n"
				L"   - the client will indefinitely create new connections as existing connections close\n"
				L"     (controlled with -Iterations)\n"
				L"   - the client and server will default to the 'push' IO pattern - client sends data, server receives data\n"
				L"     (controlled with -Pattern)\n"
				L"   - both client and server send and recv data using 64KB buffers\n"
				L"     (controlled with -Buffer)\n"
				L"   - as data is received by either side, the entire data buffer is checked for data integrity\n"
				L"     (controlled with -Verify)\n"
				L"\n"
				L"The server-side and client-side may have independent settings *except* for the following\n"
				L"   (these *must* match exactly on both the client and the server)\n"
				L"   -Port:######  (defaults to 4444; clients must match the server's actual listening port)\n"
				L"       A port specified on -Listen or -ListenCompat overrides -Port for that endpoint.\n"
				L"   -Protocol:<tcp,udp>  (defaults to TCP)\n"
				L"   -Verify:<data,connection>  (defaults to 'data' - verifies all data transferred)\n"
				L"   -Pattern:<push,pull,pushpull,duplex>  (TCP only - defaults to push)\n"
				L"   -Transfer:######  (TCP only - defaults to 1GB of data)\n"
				L"   -BitsPerSecond:######  (required for UDP)\n"
				L"   -FrameRate:######  (required for UDP)\n"
				L"   -StreamLength:######  (required for UDP)\n"
				L"   -DatagramByteSize:###### (optional for UDP - but must match if supplied)\n"
				L"                    : if set, the client side value must be >= server value\n"
			);
			break;

		case PrintUsageOption::Tcp:
			usage.append(L"\n"
				L"----------------------------------------------------------------------\n"
				L"                    TCP usage options                                 \n"
				L"----------------------------------------------------------------------\n"
				L"-Buffer:#####\n"
				L"   - the # of bytes in the buffer used for each send/recv IO\n"
				L"     <default> == 65536  (each send or recv will post a 64KB buffer)\n"
				L"   - supports range : [low,high]  (each connection will randomly choose a buffer size from within this range)\n"
				L"-Pattern:<push,pull,pushpull,duplex>\n"
				L"   - the protocol pattern to send & recv over the TCP connection\n"
				L"     <default> == push\n"
				L"   - push : client pushes data to the server (client sends, server receives)\n"
				L"   - pull : client pulls data from the server (server sends, client receives)\n"
				L"   - pushpull : client/server alternates sending/receiving data\n"
				L"                PushBytes and PullBytes can further customize this option (see help:advanced)\n"
				L"   - duplex : client/server sends and receives concurrently throughout the entire connection\n"
				L"-PatternEngine:<legacy,template>\n"
				L"   - the engine which implements the -Pattern\n"
				L"     <default> == legacy\n"
				L"   - template : the policy-composed engine\n"
				L"-RateLimit:#####\n"
				L"   - rate limits the number of bytes/sec being sent and received on each individual connection\n"
				L"     <default> == 0 (no rate limits)\n"
				L"   - supports range : [low,high]  (each connection will randomly choose a rate limit setting from within this range)\n"
				L"     note : with -PatternEngine:template the configuration is rejected if the worst-case delay of one send\n"
				L"            (-buffer size at the lowest rate, spread over -RateLimitPeriod) exceeds 3600000 ms (1 hour),\n"
				L"            or if either end of the rate is above 1099511627776 bytes/second (2^40)\n"
				L"-Transfer:#####\n"
				L"   - the total bytes to transfer per TCP connection\n"
				L"     <default> == 1073741824  (each connection will transfer a sum total of 1GB)\n"
				L"   - supports range : [low,high]  (each connection will randomly choose a total transfer size send across)\n"
				L"     note : specifying a range *will* create failures (used to test TCP failures paths)\n"
				L"-Verify:<data,connection>\n"
				L"   - controls if received buffers should be verified for data integrity/data corruption\n"
				L"     <default> == data\n"
				L"   - connection : the integrity of every connection is verified - the expected # of bytes sent and received\n"
				L"   - data : the integrity of every received data buffer is verified against the an expected bit-pattern\n"
				L"     note : data is a super-set of connection for the level of validation provided\n"
				L"     note : -PatternEngine:template with data and -PrePostRecvs > 1 uses more receive memory per connection:\n"
				L"            2 x -PrePostRecvs buffers (-MsgWaitAll:off) or -PrePostRecvs buffers (-MsgWaitAll:on, the template default\n"
				L"            with -Verify:data and -PrePostRecvs > 1 unless -io:ReadWriteFile); see -PrePostRecvs\n"
				L"\n"
				L"----------------------------------------------------------------------\n"
				L"                    TCP client-only usage options                     \n"
				L"----------------------------------------------------------------------\n"
				L"-Connections:#####\n"
				L"   - the # of active concurrent connections a client should maintain to indicated servers\n"
				L"     <default> == 8\n"
				L"     note : this is only applicable to clients - servers accept any # of connections\n"
				L"          : as a connection closes, another is immediately connected to maintain the target count\n"
				L"          : the total # of connections to be made before exit == Iterations * Connections\n"
				L"-Iterations:####\n"
				L"   - the number of times to iterate across the number of '-Connections'\n"
				L"     <default> == 0  (infinite)\n"
				L"     note : the total # of connections to be made before exit == Iterations * Connections\n"
				L"-Shutdown:<graceful,rude>\n"
				L"   - controls how clients terminate the TCP connection\n"
				L"     <default> == graceful\n"
				L"   - graceful : the client sends the first FIN, then waits for the server's FIN\n"
				L"   - rude : the client closes with zero linger to send a TCP RST; it does not wait for FIN\n"
				L"          : legacy closes after validating DONE; template closes after the server confirms ACK!\n"
				L"-Target:<address or name>\n"
				L"   - the IP Address, FQDN, or hostname of the server to connect\n"
				L"     note : given a FQDN or hostname, all resolved addresses (both IPv4 and IPv6) will be used\n"
				L"          : one can specify multiple targets by providing -Target for each address or name\n"
				L"          : one can specify '-Target:localhost' when client and server are both local\n"
				L"----------------------------------------------------------------------\n"
				L"                    TCP server-only usage options                     \n"
				L"----------------------------------------------------------------------\n"
				L"-Listen:<address or *>[:port]\n"
				L"   - listen on the specified address, or '*' for all IP addresses; repeat for multiple endpoints\n"
				L"-ListenCompat:<address or *>[:port]\n"
				L"   - template TCP only: listen for older clients using DONE-only framing\n"
				L"   - use a separate endpoint from -Listen, which requires an ACK with the template engine\n"
				L"   - using both listener modes requires AcceptEx (the default)\n"
				L"     Both options use -Port when no endpoint port is specified. Bracket IPv6 addresses with a port.\n"
				L"     Examples: -Listen:127.0.0.1:12345 -ListenCompat:[::1]:4444\n"
				L"               -Listen:*:12345 -ListenCompat:*:4444\n"
				L"-ServerExitLimit:####\n"
				L"   - the total # of accepted connections before server gracefully exits\n"
				L"     <default> == 0  (infinite)\n"
			);
			break;

		case PrintUsageOption::Udp:
			usage.append(L"\n"
				L"----------------------------------------------------------------------\n"
				L"                        UDP usage options                             \n"
				L"  * requires the -Protocol:UDP option to be specified                 \n"
				L"  * UDP datagrams are streamed in a controlled pattern                \n"
				L"    similar to audio/video streaming solutions                        \n"
				L"  * In all cases, the client-side receives and server-side sends      \n"
				L"    at a fixed bit-rate and frame-size                                \n"
				L"----------------------------------------------------------------------\n"
				L"-BitsPerSecond:####\n"
				L"   - the number of bits per second to stream split across '-FrameRate' # of frames\n"
				L"   - <required>\n"
				L"     note : the resulting frame size (bits per second / 8 / frame rate) must be at least 40 bytes\n"
				L"-FrameRate:####\n"
				L"   - the number of frames per second being streamed\n"
				L"   - <required>\n"
				L"     note : for server-side this is the specific frequency that datagrams are sent\n"
				L"          : for client-side this is the frequency that frames are processed and verified\n"
				L"-StreamLength:####\n"
				L"   - the total number of seconds to run the entire stream\n"
				L"   - <required>\n"
				L"-BufferDepth:####\n"
				L"   - the number of seconds to buffer before processing the stream\n"
				L"     <default> = 1 (second)\n"
				L"     note : this affects the client-side buffering of frames\n"
				L"          : this also affects how far the client-side will peek at frames to resend if missing\n"
				L"          : the client will look ahead at 1/2 the buffer depth to request a resend if missing\n"
				L"----------------------------------------------------------------------\n"
				L"                    UDP client-only usage options                     \n"
				L"----------------------------------------------------------------------\n"
				L"-Connections:#####\n"
				L"   - the # of active concurrent connections a client should maintain to indicated servers\n"
				L"     <default> == 8\n"
				L"     note : this is only applicable to clients - servers accept any # of connections\n"
				L"          : as a connection closes, another is immediately connected to maintain the target count\n"
				L"          : the total # of connections to be made before exit == Iterations * Connections\n"
				L"-Iterations:####\n"
				L"   - the number of times to iterate across the number of '-Connections'\n"
				L"     <default> == 0  (infinite)\n"
				L"     note : the total # of connections to be made before exit == Iterations * Connections\n"
				L"-Target:<address or name>\n"
				L"   - the IP Address, FQDN, or hostname of the server to connect\n"
				L"     note : given a FQDN or hostname, all resolved addresses (both IPv4 and IPv6) will be used\n"
				L"          : one can specify multiple targets by providing -Target for each address or name\n"
				L"          : one can specify '-Target:localhost' when client and server are both local\n"
				L"----------------------------------------------------------------------\n"
				L"                    UDP server-only usage options                     \n"
				L"----------------------------------------------------------------------\n"
				L"-Listen:<address or *>[:port]\n"
				L"   - listen on the specified address, or '*' for all IP addresses; repeat for multiple endpoints\n"
				L"   - uses -Port when no endpoint port is specified; use [IPv6]:port for IPv6 with a port\n"
				L"-DatagramByteSize:####\n"
				L"   - (optional) the maximum size for each datagram to be sent\n"
				L"     <default> = 1400 bytes\n"
				L"     note : this affects how each Frame is split into individual calls to WSASendTo\n"
				L"          : this may need to be made within one MTU for some network deployments\n"
				L"     note : this is an optional parameter, but if specified on the server\n"
				L"          : then the client must have a value set that is equal-to or greater-than that of the server\n"
				L"     note : will generally have a ceiling around 65500 bytes\n"
				L"-ServerExitLimit:####\n"
				L"   - the total # of accepted connections before server gracefully exits\n"
				L"     <default> == 0  (infinite)\n"
				L"\n"
				L"  UDP server-only: Sharded receive options\n"
				L"    (applies to UDP servers only)\n"
				L"-EnableRecvSharding[:on|:off]\n"
				L"   - opt-in receive sharding mode. When enabled, ctsTraffic will create one\n"
				L"     UDP socket and one IOCP per shard and run dedicated worker threads.\n"
				L"     <default> == off\n"
				L"-ShardCount:###\n"
				L"   - number of receive shards to create\n"
				L"     <default> == 0 (defaults to logical processor count)\n"
				/* OutstandingReceives removed: no longer a configurable option */
				L"-ShardWorkerCount:###\n"
				L"   - number of worker threads to run per shard\n"
				L"     <default> == 1\n"
				L"-IocpBatchSize:###\n"
				L"   - number of completions to process per worker loop iteration\n"
				L"     <default> == 64\n"
				L"-AffinityPolicy:<PerCpu|PerGroup|RssAligned|Manual>\n"
				L"   - how to assign CPU affinity to shards when supported\n"
				L"     <default> == PerCpu  (infinite)\n"
			);
			break;

		case PrintUsageOption::Logging:
			usage.append(L"\n"
				L"----------------------------------------------------------------------\n"
				L"                    Logging options                                   \n"
				L"----------------------------------------------------------------------\n"
				L"Logging in ctsTraffic:\n"
				L"Information available to be logged is grouped into 4 basic buckets:\n"
				L"  - Connection information : this will write a data point for every successful connection established\n"
				L"                             -ConnectionFilename specifies the file written with this data\n"
				L"                             the IP address and port tuples for the source and destination will be written\n"
				L"                             this will also write a data point at the point of every connection completion\n"
				L"                             information unique to the protocol that was used will be included on success\n"
				L"  - Error information      : this will write error strings at the point of failure of any connection\n"
				L"                             -ErrorFilename specifies the file written with this data\n"
				L"                             error information will include the specific point of failure (function that failed)\n"
				L"                             as well as which connection the failure occurred (based off of IP address and port)\n"
				L"  - Status information     : this will write out status information as applicable to the protocol being used\n"
				L"                             -StatusFilename specifies the file written with this data\n"
				L"                             the status information will be printed at a frequency set by -StatusUpdate\n"
				L"                             the details printed are aggregate values from all connections for that time slice\n"
				L"  - Jitter information     : for UDP-patterns only, the jitter logging information will write out data per-datagram\n"
				L"                             -JitterFilename specifies the file written with this data\n"
				L"                             this information is formatted specifically to calculate jitter between packets\n"
				L"                             it follows the same format used with the published tool ntttcp.exe:\n"
				L"                             [frame#],[sender.qpc],[sender.qpf],[receiver.qpc],[receiver.qpf]\n"
				L"                             - qpc is the result of QueryPerformanceCounter\n"
				L"                             - qpf is the result of QueryPerformanceFrequency\n"
				L"                             the algorithm to apply to this data can be found on this site under 'Performance Metrics'\n"
				L"                             http://msdn.microsoft.com/en-us/library/windows/hardware/dn247504.aspx \n"
				L"  - TCP_INFO information   : for TCP-patterns only, the TcpInfo logging captures information from TCP_INFO_* structs\n"
				L"                             -TcpInfoFilename specifies the file written with this data\n"
				L"                             this information is captured at the end of each TCP connection and written to csv\n"
				L"                             note this is only available on Windows 10 RS2 and later\n"
				L"\n"
				L"The format in which the above data is logged is based off of the file extension of the filename specified above\n"
				L"  - There are 2 possible file types:\n"
				L"    - txt : plain text format is used with the file extension .txt, or for an unrecognized file extension\n"
				L"            text output is formatted as one would see it printed to the console in UTF8 format\n"
				L"    - csv : comma-separated value format is used with the file extension .csv\n"
				L"            information is separated into columns separated by a comma for easier post-processing\n"
				L"            the column layout of the data is specific to the type of output and protocol being used\n"
				L"            NOTE: csv formatting will only apply to status updates and jitter, not connection or error information\n"
				L"\n"
				L"\n"
				L"-ConsoleVerbosity:<0-5>\n"
				L"    - logging verbosity for all information to be written to the console\n"
				L"      <default> == 4\n"
				L"      0 : off (nothing written to the console)\n"
				L"      1 : status updates\n"
				L"      2 : error information + status updates\n"
				L"      3 : connection information only\n"
				L"      4 : connection information + error information\n"
				L"      5 : connection information + error information + status updates\n"
				// L"      6 : above + debug output\n" // Not exposing debug information to users
				L"-ConnectionFilename:<filename with/without path>\n"
				L"      <default> == not written to a log file\n"
				L"-ErrorFilename:<filename with/without path>\n"
				L"      <default> == not written to a log file\n"
				L"-StatusFilename:<filename with/without path>\n"
				L"      <default> == not written to a log file\n"
				L"-JitterFilename:<filename with/without path>\n"
				L"      <default> == not written to a log file\n"
				L"-TcpInfoFilename:<filename with/without path>\n"
				L"      <default> == not written to a log file\n"
				L"-StatusUpdate:####\n"
				L"    - the millisecond frequency which real-time status updates are written\n"
				L"      <default> == 5000 (milliseconds)\n"
			);
			break;

		case PrintUsageOption::Advanced:
			usage.append(L"\n"
				L"----------------------------------------------------------------------\n"
				L"                        Advanced Options                              \n"
				L"                                                                      \n"
				L"  * these options target specific scenario requirements               \n"
				L"----------------------------------------------------------------------\n"
				L"-Acc:<accept,AcceptEx>\n"
				L"   - specifies the Winsock API to process accepting inbound connections\n"
				L"     the default is appropriate unless deliberately needing to test other APIs\n"
				L"     <default> == AcceptEx\n"
				L"   - AcceptEx : uses OVERLAPPED AcceptEx with IO Completion ports\n"
				L"   - accept : uses blocking calls to accept\n"
				L"            : be careful using this as it will not scale out well as each call blocks a thread\n"
				L"-Bind:<IP-address or *>\n"
				L"   - a client-side option used to control what IP address is used for outgoing connections\n"
				L"     <default> == *  (will implicitly bind to the correct IP to connect to the target IP)\n"
				L"     note : this is typically only necessary when wanting to distribute traffic\n"
				L"            over a specific interface for multi-homed configurations\n"
				L"     note : can specify multiple addresses by providing -Bind for each address\n"
				L"-BurstCount:####\n"
				L"   - optional parameter\n"
				L"   - applies to any TCP IO Pattern\n"
				L"   - the number of sends() to send -buffer:#### in a tight loop before triggering a delay\n"
				L"     note : this is a required field when using BurstDelay\n"
				L"-BurstDelay:####\n"
				L"   - optional parameter\n"
				L"   - applies to any TCP IO Pattern\n"
				L"   - the number of milliseconds to delay a send after -BurstCount sends have been requested\n"
				L"     note : the delay starts when the delayed send is requested, not when the earlier sends complete\n"
				L"     note : with -PatternEngine:legacy the delayed sends are the -BurstCount'th, 2x, 3x ... sends\n"
				L"            (the first burst has one fewer send); with -PatternEngine:template they are the\n"
				L"            sends after each full burst (-BurstCount + 1, 2x + 1 ...)\n"
				L"     note : with -PatternEngine:template the delay may not exceed 3600000 (1 hour)\n"
				L"     note : this is a required field when using BurstCount\n"
				L"-Compartment:<ifAlias>\n"
				L"   - specifies the interface alias of the compartment to use for all sockets\n"
				L"     this is most commonly appropriate for servers configured with IP Compartments\n"
				L"     <default> == using the default IP compartment\n"
				L"     note : all systems use the default compartment unless explicitly configured otherwise\n"
				L"          : the IP addresses specified through -Bind (for clients) and -Listen (for servers)\n"
				L"            will be directly affected by this Compartment value, including specifying '*'\n"
				L"-Conn:<connect,ConnectEx,ConnectByName>\n"
				L"   - specifies the Winsock API to establish outbound connections\n"
				L"     the default is appropriate unless deliberately needing to test other APIs\n"
				L"     <default> == ConnectEx  (appropriate unless explicitly wanting to test other APIs)\n"
				L"   - ConnectEx : uses OVERLAPPED ConnectEx with IO Completion ports\n"
				L"   - connect : uses blocking calls to connect\n"
				L"   - ConnectByName: uses blocking calls to WSAConnectByName to connect\n"
				L"             : be careful using blocking options as it will not scale out as well as each call blocks a thread\n"
				L"-CpuSetGroupId:####\n"
				L"   - specifies the CPU Set Group ID that ctsTraffic should affinitize\n"
				L"     will call GetSystemCpuSetInformation to find the matching Group ID\n"
				L"     and pass that list of CPU IDs to SetProcessDefaultCpuSets\n"
				L"     <default> == (not set)\n"
				L"-IfIndex:####\n"
				L"   - the interface index which to use for outbound connectivity\n"
				L"     assigns the interface with IP_UNICAST_IF / IPV6_UNICAST_IF\n"
				L"     <default> == not set (will not restrict binding to any specific interface)\n"
				L"-InlineCompletions:<on,off>\n"
				L"   - will set the below option on all SOCKETS for OVERLAPPED I/O calls so inline successful\n"
				L"     completions will not be queued to the completion handler\n"
				L"     SetFileCompletionNotificationModes(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)\n"
				L"     <default> == on for TCP -IO:iocp\n"
				L"                  on for UDP clients\n"
				L"                  off for all other TCP -IO options\n"
				L"-IO:<iocp,RioIocp,ReadWriteFile>\n"
				L"   - the API set and usage for processing the protocol pattern\n"
				L"     <default> == iocp\n"
				L"   - iocp : leverages WSARecv/WSASend using IOCP for async completions\n"
				L"   - RioIocp : registered i/o using an overlapped IOCP for completion notification\n"
				L"   - ReadWriteFile : leverages ReadFile/WriteFile using IOCP for async completions\n"
				L"-KeepAliveValue:<####,off>\n"
				L"   - the # of milliseconds a TCP connection is idle before keep-alive probes are sent\n"
				L"     (probes are then sent every 1 second); only for TCP\n"
				L"     <default> == 60000 for TCP\n"
				L"   - 0 or off : disables keep-alive\n"
				L"     note : a live peer answers probes, so idle gaps from -RateLimit or -BurstDelay are not affected;\n"
				L"            only an unresponsive peer is detected (after about this value plus 10 one-second probes)\n"
				L"     note : -Options:keepalive without -KeepAliveValue uses the system default keep-alive timers\n"
				L"            instead of this default; -KeepAliveValue:0 or off cannot be combined with -Options:keepalive\n"
				L"-LocalPort:####\n"
				L"   - the local port to bind to when initiating a connection\n"
				L"     <default> == 0  (an ephemeral port will be chosen when making a connection)\n"
				L"   - supports range : [low,high] each new connection will sequentially choose a port within this range\n"
				L"     note : You must provide a sufficiently large range to support the number of connections\n"
				L"          : Be very careful when using with TCP connections, as port values will not be immediately\n"
				L"            reusable; TCP will hold an closed IP:port in a TIME_WAIT statue for a period of time\n"
				L"            only after which will it be able to be reused (default is 4 minutes)\n"
				L"-MsgWaitAll:<on,off>\n"
				L"   - controls MSG_WAITALL (WSARecv) or RIO_MSG_WAITALL (RIOReceive) for TCP payload receives\n"
				L"     these flags wait for the requested bytes unless the stream ends or an error occurs\n"
				L"     <default> == off for -PatternEngine:template, except on when -Verify:data and -PrePostRecvs > 1 are\n"
				L"                  both in effect and the IO function can pass it (not -io:ReadWriteFile); always on for legacy\n"
				L"     note : template TCP always requests wait-all for the connection ID and fixed-size completion messages on\n"
				L"            IOCP and RIO, regardless of this setting\n"
				L"     note : with -PatternEngine:template, -MsgWaitAll:on cannot be combined with -io:ReadWriteFile (ReadFile cannot\n"
				L"            pass MSG_WAITALL: the option is rejected; with -io:ReadWriteFile it is never on by default),\n"
				L"            and an explicit on or off always controls payload receives. With -Verify:data, -MsgWaitAll:on verifies each\n"
				L"            receive on completion at its own offset (-PrePostRecvs receive buffers); -MsgWaitAll:off holds\n"
				L"            out-of-order receives until verified (2 x -PrePostRecvs receive buffers). With -PatternEngine:legacy\n"
				L"            the flag is always on, even after -MsgWaitAll:off. Specify -MsgWaitAll explicitly when comparing engines.\n"
				L"-OnError:<log,break>\n"
				L"   - policy to control how errors are handled at runtime\n"
				L"     <default> == log \n"
				L"   - log : log error information only\n"
				L"   - break : break into the debugger with error information\n"
				L"             useful when live-troubleshooting difficult failures\n"
				L"-Options:<keepalive,tcpfastpath>  [-Options:<...>] [-Options:<...>]\n"
				L"   - additional socket options and IOCTLS available to be set on connected sockets\n"
				L"     <default> == None\n"
				L"   - keepalive : only for TCP sockets - enables Keep-Alive probes with the system default timers\n"
				L"               : instead of the -KeepAliveValue default; cannot be combined with -KeepAliveValue:0 or off\n"
				L"   - tcpfastpath : a new option for Windows 8, only for TCP sockets over loopback\n"
				L"                 : the firewall must be disabled for the option to take effect\n"
				L"-PauseAtEnd:####\n"
				L"   - specifies the number of milliseconds to pause before finally exiting the process after all work is done\n"
				L"     this is useful for automation when one needs the process to not exit immediately\n"
				L"     <default> == None (will exit once all work is done)\n"
				L"-PortScalability:<on,off>\n"
				L"  - specifies if the socket option SO_PORT_SCALABILITY should be set on each socket created\n"
				L"     <default> == off\n"
				L"     note : SO_REUSE_UNICASTPORT will be set instead of SO_PORT_SCALABILITY if the system is configured for it\n"
				L"            SO_REUSE_UNICASTPORT will be used if AutoReusePortRangeNumberOfPorts is set in any MSFT_NetTCPSetting\n"
				L"            This can be set in Powershell with the Set-NetTCPSetting Powershell command-let\n"
				L"-PrePostRecvs:#####\n"
				L"   - specifies the number of recv requests to issue concurrently within an IO Pattern\n"
				L"   - for example, with the default -pattern:pull, the client will post recv calls \n"
				L"        one after another, immediately posting a recv after the prior completed.\n"
				L"        with -pattern:pull -PrePostRecvs:2, clients will keep 2 recv calls in-flight at all times.\n"
				L"     <default> == 1 for TCP (one recv request at a time)\n"
				L"     <default> == 2 for UDP (two recv requests kept in-flight)\n"
				L"     note : with TCP patterns, -verify:connection must be specified in order to specify\n"
				L"            more than one -PrePostRecvs (UDP can always support any number)\n"
				L"            (this -Verify:data limit applies to the legacy pattern engine only; the template\n"
				L"            pattern engine accepts -Verify:data with more than one -PrePostRecvs)\n"
				L"     note : the template engine with -Verify:data and with MsgWaitAll off allocates 2 x -PrePostRecvs receive\n"
				L"            buffers per connection (a receive that completes out of order keeps its buffer until it is\n"
				L"            verified); e.g. -Buffer:1048576 -PrePostRecvs:8 -Verify:data -MsgWaitAll:off uses 16 MB of\n"
				L"            receive buffers per connection. If all are in use, fewer than -PrePostRecvs receives are\n"
				L"            posted until some are verified. -MsgWaitAll defaults to on for the template engine with -Verify:data\n"
				L"            and -PrePostRecvs > 1 unless -io:ReadWriteFile (it cannot pass MSG_WAITALL, so it defaults to off and\n"
				L"            uses 2 x -PrePostRecvs buffers); with -MsgWaitAll:on or without -Verify:data it allocates\n"
				L"            -PrePostRecvs buffers.\n"
				L"-PrePostSends:#####\n"
				L"   - specifies the number of send requests to issue concurrently within an IO Pattern\n"
				L"   - for example, with the default -pattern:pull, the servers will post send calls \n"
				L"        one after another, immediately posting a send after the prior completed.\n"
				L"        With -pattern:pull -PrePostSends:2, servers will keep 2 send calls in-flight at all times.\n"
				L"   - With RIO, a positive value also sets the number of registered payload send buffers per connection.\n"
				L"   - The value of '0' has special meaning: it indicates for ctsTraffic to keep as many sends\n"
				L"        in flight as indicated by the Ideal Send Backlog (ISB) indicated by TCP. In this\n"
				L"        configuration, ctsTraffic will maintain send calls until the number of bytes being sent\n"
				L"        equals the number of byes indicates by ISB for that TCP connection.\n"
				L"     <default> == 1 for non-RIO TCP (Winsock will adjust automatically according to ISB)\n"
				L"     <default> == 0 (ISB) for RIO TCP (RIO doesn't user send buffers so callers must track ISB)\n"
				L"     <default> == 1 for UDP (one send request on each timer tick)\n"
				L"-PullBytes:#####\n"
				L"   - applied only with -Pattern:PushPull - the number of bytes to 'pull'\n"
				L"     <default> == 1048576 (1MB)\n"
				L"     note : pullbytes are the bytes received on the client and sent from the server\n"
				L"-PushBytes:#####\n"
				L"   - applied only with -Pattern:PushPull - the number of bytes to 'push'\n"
				L"     <default> == 1048576 (1MB)\n"
				L"     note : pushbytes are the bytes sent from the client and received on the server\n"
				L"-QosDscpValue:#####\n"
				L"   - specifies an outgoing DSCP value for all connected sockets\n"
				L"     <default> == no DSCP value\n"
				L"     note: the value must be from 0 to 63 inclusive\n"
				L"-RateLimitPeriod:#####\n"
				L"   - the # of milliseconds describing the granularity by which -RateLimit bytes/second is enforced\n"
				L"        the -RateLimit bytes/second will be evenly split across -RateLimitPeriod milliseconds\n"
				L"        For example, -RateLimit:1000 -RateLimitPeriod:50 will limit send rates to 100 bytes every 20 ms\n"
				L"     <default> == 100 (-RateLimit bytes/second will be split out across 100 ms. time slices)\n"
				L"     note : only applicable to TCP connections\n"
				L"          : only applicable is -RateLimit is set (default is not to rate limit)\n"
				L"-RecvBufValue:#####\n"
				L"   - specifies the value to pass to the SO_RCVBUF socket option\n"
				L"     <default> == <not set>\n"
				L"     note : this is only necessary to specify in carefully considered scenarios\n"
				L"          : the default receive buffering is optimal for the majority of scenarios\n"
				L"-RudeExit:#####\n"
				L"   - hard-terminates the process after the specified number of milliseconds without graceful shutdown\n"
				L"     <default> == <not set>\n"
				L"   - supports range : [low,high] chooses one random duration in [low, high] ms at startup\n"
				L"   - valid values are in [1, 4294967294] ms; terminates via TerminateProcess with exit code 1067\n"
				L"     (ERROR_PROCESS_ABORTED) so the OS closes socket handles directly (sending TCP RST to peers)\n"
				L"   - covers only the traffic window: the timer is canceled once all connections complete,\n"
				L"     so it never fires during -PauseAtEnd or the graceful shutdown that follows\n"
				L"   - cannot be combined with -TimeLimit: -RudeExit bounds a run by abrupt termination,\n"
				L"     -TimeLimit by graceful shutdown; specify only one\n"
				L"-SendBufValue:#####\n"
				L"   - specifies the value to pass to the SO_SNDBUF socket option\n"
				L"     <default> == <not set>\n"
				L"     note : this is only necessary to specify in carefully considered scenarios\n"
				L"          : the default send buffering is optimal for the majority of scenarios\n"
				L"-ThrottleConnections:####\n"
				L"   - gates currently pended connection attempts\n"
				L"     <default> == 1000  (there will be at most 1000 sockets trying to connect at any one time)\n"
				L"     note : zero means no throttling  (will immediately try to connect all '-Connections')\n"
				L"          : this is a client-only option\n"
				L"-Threadpool:<default,runslong>\n"
				L"   - sets options on the NT threadpool used for IO and work items\n"
				L"     <default> == default\n"
				L"   - default : uses the default TP_CALLBACK_ENVIRON from InitializeThreadpoolEnvironment\n"
				L"               this is recommended for must use cases unless we see work not well distributed\n"
				L"               between different CPUs - usually only at very high throughput rates\n"
				L"   - runslong : calls SetThreadpoolCallbackRunsLong on the TP_CALLBACK_ENVIRON\n"
				L"-TimeLimit:#####\n"
				L"   - the maximum number of milliseconds to run before the application is aborted and terminated\n"
				L"     <default> == <no time limit>\n"
				L"   - supports range : [low,high] chooses one random duration in [low, high] ms at startup\n"
				L"   - valid values are in [1, 4294967294] ms\n"
				L"     note : this is to be used only to cap the maximum time to run, as this will log an error\n"
				L"            if this TimeLimit is exceeded; predictable results should have the scenario finish\n"
				L"            before this time limit is hit\n"
				L"   - cannot be combined with -RudeExit: -TimeLimit bounds a run by graceful shutdown,\n"
				L"     -RudeExit by abrupt termination; specify only one\n"
				L"-Workaround:<name>[,<name>...]  [-Workaround:<...>]\n"
				L"   - opt-in workarounds for filed Windows OS bugs that can block stress runs\n"
				L"     <default> == <none> (disabled so OS bugs remain reproducible and OS fixes remain testable)\n"
				L"   - AfdRioCloseHang : on RIO TCP sockets, sets SO_LINGER {1,0} (TCP RST) before closing during\n"
				L"                       ctsSocket::Shutdown() to avoid the afd.sys RIO graceful-close deadlock\n"
			);
			break;
		}

		(void)fwprintf_s(stdout, L"%ws", usage.c_str());
	}

	// forward declare this function called by Startup, but implemented later in this function
	static bool SetProcessDefaultCpuSets();
	// Preconditions: argv[0..argc-1] supplies program name and CLI flags; safe across repeated epochs.
	// Postconditions:
	// - Initializes g_configSettings once, resets g_processStatus to Running, resets QoS handle and
	//   all range bounds (g_bufferSizeLow/High, g_transferSizeLow/High, g_rateLimitLow/High), and
	//   creates/reuses and resets g_ctrlCEvent (rolling back handles allocated this epoch on throw).
	// - Returns false if help/usage was printed; returns true when configuration is ready for use.
	bool Startup(int argc, _In_reads_(argc) const wchar_t** argv)
	{
		ctsConfigInitOnce();

		// Always begin each Startup() epoch in a clean running state (safe across repeated Startup() calls in tests).
		{
			const auto lock = g_shutdownLock.lock_exclusive();
			g_processStatus.store(ExitProcessType::Running, std::memory_order_release);
		}

		if (argc < 2)
		{
			PrintUsage();
			return false;
		}

		const auto com = wil::CoInitializeEx();

		// ignore the first argv... the exe itself
		const wchar_t** argBegin = argv + 1;
		const wchar_t** argEnd = argv + argc;
		vector args(argBegin, argEnd);

		//
		// First:
		// check of they asked for help text
		//
		const auto foundHelp = ranges::find_if(
			args,
			[](const wchar_t* arg) -> bool
			{
				return ctString::istarts_with(arg, L"-Help") ||
					ctString::iordinal_equals(arg, L"-?");
			});
		if (foundHelp != end(args))
		{
			const auto* helpString = *foundHelp;
			if (ctString::iordinal_equals(helpString, L"-Help:Advanced"))
			{
				PrintUsage(PrintUsageOption::Advanced);
				return false;
			}
			if (ctString::iordinal_equals(helpString, L"-Help:Tcp"))
			{
				PrintUsage(PrintUsageOption::Tcp);
				return false;
			}
			if (ctString::iordinal_equals(helpString, L"-Help:Udp"))
			{
				PrintUsage(PrintUsageOption::Udp);
				return false;
			}
			if (ctString::iordinal_equals(helpString, L"-Help:Logging"))
			{
				PrintUsage(PrintUsageOption::Logging);
				return false;
			}

			PrintUsage();
			return false;
		}

		// Clear any QoS handle and range bounds from a prior epoch so a new Startup() never inherits stale state.
		g_qosHandle.reset();
		g_qosDscpValue = 0;
		g_bufferSizeLow = c_defaultBufferSize;
		g_bufferSizeHigh = 0;
		g_transferSizeLow = c_defaultTransfer;
		g_transferSizeHigh = 0;
		g_rateLimitLow = 0;
		g_rateLimitHigh = 0;

		// Create or reuse the manual-reset Ctrl-C event owned by g_ctrlCEvent.
		// Reusing an existing event makes repeated Startup() calls in tests leak-free without requiring Cleanup().
		bool createdCtrlCEvent = false;
		if (!g_ctrlCEvent)
		{
			wil::unique_event newCtrlCEvent;
			newCtrlCEvent.create(wil::EventOptions::ManualReset);
			const auto lock = g_shutdownLock.lock_exclusive();
			g_ctrlCEvent = std::move(newCtrlCEvent);
			g_configSettings->CtrlCHandle = g_ctrlCEvent.get();
			createdCtrlCEvent = true;
		}
		else
		{
			const auto lock = g_shutdownLock.lock_exclusive();
			g_ctrlCEvent.ResetEvent();
			g_configSettings->CtrlCHandle = g_ctrlCEvent.get();
		}

		// Roll back handles allocated during this Startup() epoch if any parsing or setup step throws.
		auto rollbackHandles = wil::scope_exit([createdCtrlCEvent]() noexcept {
			// destroying both variables outside the lock scope to avoid deadlocks on destruction of the handles
			// ReSharper disable once CppTooWideScope
			wil::unique_event localCtrlCEvent;
			// ReSharper disable once CppTooWideScope
			unique_qos_handle localQosHandle;
			{
				const auto lock = g_shutdownLock.lock_exclusive();
				localQosHandle.swap(g_qosHandle);
				g_qosDscpValue = 0;
				if (createdCtrlCEvent)
				{
					if (g_configSettings->CtrlCHandle == g_ctrlCEvent.get())
					{
						g_configSettings->CtrlCHandle = nullptr;
					}
					localCtrlCEvent.swap(g_ctrlCEvent);
				}
			}
		});

		// Many of the below settings must be made in a specified order - comments below help to explain this reasoning
		// note: the IO function definitions must come after *all* other settings
		//       since instantiations of those IO functions might reference global Settings values

		//
		// Next:
		// Establish logging settings including verbosity levels and error policies before any functional settings
		// Create the threadpool before instantiating any other object
		//
		ParseForError(args);
		ParseForLogging(args);

		// right after logging is configured, set process affinity if specified
		ParseForCpuSets(args);
		if (!SetProcessDefaultCpuSets())
		{
			// if we can't set the cpu id, clear it so we won't print it later
			g_configSettings->CpuGroupId.reset();
		}

		//
		// Next: check for static machine configuration
		// - note these are checking system settings, not user arguments
		//
		CheckReuseUnicastPort();

		for (const auto& setting : ctWmiEnumerateInstance::Query(L"SELECT * FROM MSFT_NetAdapter"))
		{
			std::wstring interfaceDescription;
			if (setting.get(L"InterfaceDescription", &interfaceDescription))
			{
				uint32_t operationalStatus{};
				setting.get(L"InterfaceOperationalStatus", &operationalStatus);
				std::wstring adapterInfo =
					wil::str_printf<std::wstring>(L"Adapter %ws (%ws)\n\t", interfaceDescription.c_str(), operationalStatus == 1 ? L"Up" : L"NOT-UP");

				constexpr auto* comma_space{ L", " };
				adapterInfo += CheckOffloadRsc(interfaceDescription) + comma_space;
				adapterInfo += CheckOffloadLso(interfaceDescription) + comma_space;
				adapterInfo += CheckOffloadRss(interfaceDescription) + comma_space;
				adapterInfo += PrintPhysicalAdapter(interfaceDescription) + L"\n";
				PrintSummary(adapterInfo.c_str());
			}
		}

		//
		// Next: establish the address and port # to be used
		//
		ParseForAddress(args);
		ParseForPort(args);
		ParseForPortScalability(args);
		ParseForLocalPort(args);
		ParseForIfIndex(args);

		//
		// ensure a Port is assigned to all listening addresses and target addresses
		//
		for (auto& endpoint : g_configSettings->ListenAddresses)
		{
			if (endpoint.Address.port() == 0x0000)
			{
				endpoint.Address.set_port(g_configSettings->Port);
			}
		}
		for (auto& addr : g_configSettings->TargetAddresses)
		{
			if (addr.port() == 0x0000)
			{
				addr.set_port(g_configSettings->Port);
			}
		}

		if (g_configSettings->OutgoingIfIndex != 0 && !g_configSettings->ListenAddresses.empty())
		{
			throw invalid_argument("-IfIndex can only be used for outgoing connections, not listening sockets");
		}

		//
		// Next: gather the protocol and Pattern to be used
		// - set the threadpool value after identifying the pattern
		ParseForProtocol(args);
		ParseForPatternEngine(args);
		ValidateCompatibilityListeners();

		ParseForIoPattern(args);
		ParseForThreadpool(args);
		// validate protocol & pattern combinations
		if (PatternEngineType::Template == g_configSettings->PatternEngine &&
			IoPatternType::NoIoSet == g_configSettings->IoPattern)
		{
			throw invalid_argument("-PatternEngine:template supports the Push, Pull, PushPull, Duplex and MediaStream IO Patterns; use -PatternEngine:legacy");
		}
		if (ProtocolType::UDP == g_configSettings->Protocol &&
			IoPatternType::MediaStream != g_configSettings->IoPattern)
		{
			throw invalid_argument("UDP only supports the MediaStream IO Pattern");
		}
		if (ProtocolType::TCP == g_configSettings->Protocol &&
			IoPatternType::MediaStream == g_configSettings->IoPattern)
		{
			throw invalid_argument("TCP does not support the MediaStream IO Pattern");
		}
		// set appropriate defaults for # of connections for TCP vs. UDP
		if (ProtocolType::UDP == g_configSettings->Protocol)
		{
			g_configSettings->ConnectionLimit = c_defaultUdpConnectionLimit;
		}
		else
		{
			g_configSettings->ConnectionLimit = c_defaultTcpConnectionLimit;
		}

		//
		// Next, set the ctsStatusInformation to be used to print status updates for this protocol
		// - this must be called after both set_logging and set_protocol
		//
		if (ProtocolType::TCP == g_configSettings->Protocol)
		{
			g_printStatusInformation = make_shared<ctsTcpStatusInformation>();
		}
		else
		{
			g_printStatusInformation = make_shared<ctsUdpStatusInformation>();
		}

		//
		// Next: capture other various settings which do not have explicit dependencies
		//
		ParseForOptions(args);
		ParseForWorkarounds(args);
		ParseForDscpValue(args);
		ParseForKeepAlive(args);
		ParseForCompartment(args);
		ParseForConnections(args);
		ParseForThrottleConnections(args);
		ParseForBuffer(args);
		ParseForTransfer(args);
		ParseForIterations(args);
		ParseForServerExitLimit(args);

		ParseForRateLimit(args);
		ParseForTimeLimit(args);
		ParseForRudeExit(args);

		// -TimeLimit ends the run gracefully; -RudeExit terminates the process without a graceful shutdown.
		// They are alternative ways to bound a run, so only one may be specified.
		if (g_configSettings->TimeLimit > 0 && g_configSettings->RudeExit > 0)
		{
			throw invalid_argument("-TimeLimit and -RudeExit cannot be used concurrently: specify only one");
		}

		if (g_rateLimitLow > 0LL && g_configSettings->BurstDelay.has_value())
		{
			throw invalid_argument("-RateLimit and -BurstDelay cannot be used concurrently");
		}

		// every rate GetTcpBytesPerSecond() can return lies in [low, high], and each is multiplied by the period
		if (Int64MultiplyOverflows(g_rateLimitLow, g_configSettings->TcpBytesPerSecondPeriod) ||
			Int64MultiplyOverflows(g_rateLimitHigh, g_configSettings->TcpBytesPerSecondPeriod))
		{
			throw invalid_argument("RateLimit * RateLimitPeriod overflows a 64-bit integer");
		}

		const auto ratePerPeriod = g_rateLimitLow * g_configSettings->TcpBytesPerSecondPeriod / 1000LL;
		if (g_configSettings->Protocol == ProtocolType::TCP && g_rateLimitLow > 0 && ratePerPeriod < 1)
		{
			throw invalid_argument(
				"RateLimit * RateLimitPeriod / 1000 must be greater than zero - meaning every period should send at least 1 byte");
		}

		// the template engine does not clamp delays at run time, so it rejects a configuration that can exceed the limit
		if (PatternEngineType::Template == g_configSettings->PatternEngine &&
			(g_rateLimitLow > c_templateMaxBytesPerSecond || g_rateLimitHigh > c_templateMaxBytesPerSecond))
		{
			throw invalid_argument(
				"-RateLimit:" + to_string((std::max)(g_rateLimitLow, g_rateLimitHigh)) +
				" exceeds the maximum of " + to_string(c_templateMaxBytesPerSecond) +
				" bytes/second allowed with -PatternEngine:template; use a smaller value or -PatternEngine:legacy");
		}
		// the template engine does not clamp delays at run time, so it rejects a configuration that can exceed the limit
		if (PatternEngineType::Template == g_configSettings->PatternEngine &&
			g_configSettings->BurstDelay.has_value() &&
			g_configSettings->BurstDelay.value() > c_templateMaxSendDelayMs)
		{
			throw invalid_argument(
				"-BurstDelay:" + to_string(g_configSettings->BurstDelay.value()) +
				" exceeds the maximum of " + to_string(c_templateMaxSendDelayMs) +
				" ms (1 hour) allowed with -PatternEngine:template; use a smaller value or -PatternEngine:legacy");
		}
		if (PatternEngineType::Template == g_configSettings->PatternEngine &&
			g_configSettings->Protocol == ProtocolType::TCP && ratePerPeriod > 0)
		{
			// worst case: the largest buffer sent at the lowest rate fills ceil(buffer / budget-per-quantum) quanta
			// (GetMaxBufferSize() is not used: it runs the config init-once, which is still in progress here)
			const int64_t maxBuffer = g_bufferSizeHigh == 0 ? g_bufferSizeLow : g_bufferSizeHigh;
			const int64_t quanta = maxBuffer / ratePerPeriod + (maxBuffer % ratePerPeriod != 0 ? 1 : 0);
			if (Int64MultiplyOverflows(quanta, g_configSettings->TcpBytesPerSecondPeriod) ||
				quanta * g_configSettings->TcpBytesPerSecondPeriod > c_templateMaxSendDelayMs)
			{
				throw invalid_argument(
					"-RateLimit:" + to_string(g_rateLimitLow) +
					" with -RateLimitPeriod:" + to_string(g_configSettings->TcpBytesPerSecondPeriod) +
					" and a -Buffer of " + to_string(maxBuffer) +
					" bytes can delay a single send by more than the maximum of " + to_string(c_templateMaxSendDelayMs) +
					" ms (1 hour) allowed with -PatternEngine:template; "
					"raise the rate limit, reduce the buffer size, or use -PatternEngine:legacy");
			}
		}

		//
		// verify jitter logging requirements
		//
		if (g_jitterLogger && g_configSettings->Protocol != ProtocolType::UDP)
		{
			throw invalid_argument("Jitter can only be logged using UDP");
		}
		if (g_jitterLogger && !g_configSettings->ListenAddresses.empty())
		{
			throw invalid_argument("Jitter can only be logged on the client");
		}
		if (g_jitterLogger && g_configSettings->ConnectionLimit != 1)
		{
			throw invalid_argument("Jitter can only be logged for a single UDP connection");
		}

		if (g_mediaStreamSettings.FrameSizeBytes > 0)
		{
			// the bufferSize is now effectively the frame size
			g_bufferSizeHigh = 0;
			g_bufferSizeLow = g_mediaStreamSettings.FrameSizeBytes;
			if (g_bufferSizeLow < 40)
			{
				throw invalid_argument("The media stream frame size (buffer) must be at least 40 bytes");
			}
		}

		// validate LocalPort usage
		if (!g_configSettings->ListenAddresses.empty() && g_configSettings->LocalPortLow != 0)
		{
			throw invalid_argument(
				"Cannot specify both a listener and -LocalPort. Use -Port:#### or specify a port on the listener endpoint.");
		}
		if (g_configSettings->LocalPortLow != 0)
		{
			const USHORT numberOfPorts =
				g_configSettings->LocalPortHigh == 0
				? 1
				: static_cast<USHORT>(g_configSettings->LocalPortHigh - g_configSettings->LocalPortLow + 1);

			if (numberOfPorts < g_configSettings->ConnectionLimit)
			{
				throw invalid_argument(
					"Cannot specify more connections than specified local ports. "
					"Reduce the number of connections or increase the range of local ports.");
			}
		}

		//
		// Set the default buffer values as these settings are optional
		//
		g_configSettings->ShouldVerifyBuffers = true;
		g_configSettings->UseSharedBuffer = false;
		ParseForShouldVerifyBuffers(args);
		// ParseForShouldVerifyBuffers sets ShouldVerifyBuffers and UseSharedBuffer as opposites, so the combination cannot occur;
		// the engine factory still fail-fasts on it as a guard
		if (ProtocolType::UDP == g_configSettings->Protocol)
		{
			// UDP clients can never recv into the same shared buffer since it uses it for seq. numbers, etc
			if (!IsListening())
			{
				g_configSettings->UseSharedBuffer = false;
			}
		}

		//
		// finally set the functions to use once all other settings are established
		// set_ioFunction changes global options for socket operation for instance WSA_FLAG_REGISTERED_IO flag
		// - hence it is requirement to invoke it prior to any socket operation
		//
		ParseForIoFunction(args);
		ParseForInlineCompletions(args);
		ParseForMsgWaitAll(args);
		ParseForCreate(args);
		ParseForConnect(args);
		ParseForAccept(args);

		if (!g_configSettings->ListenAddresses.empty())
		{
			// servers 'create' connections when they accept them
			g_configSettings->CreateFunction = g_configSettings->AcceptFunction;
			g_configSettings->ConnectFunction = nullptr;
			g_configSettings->TargetAddresses.clear();
			g_configSettings->TargetAddressStrings.clear();
		}
		else if (std::wstring(g_connectFunctionName) == L"WSAConnectByName")
		{
			// in this case, we can only use the string names, not the remote addresses
			g_configSettings->TargetAddresses.clear();
			if (g_configSettings->TargetAddressStrings.empty())
			{
				throw invalid_argument("Must specify a target address");
			}
		}
		else
		{
			// in this case, we can only use the remote addresses, not the string names
			g_configSettings->TargetAddressStrings.clear();
			if (g_configSettings->TargetAddresses.empty())
			{
				throw invalid_argument("Must specify a target address");
			}
		}

		g_configSettings->TcpShutdown = TcpShutdownType::GracefulShutdown;
		ParseForShutdown(args);

		ParseForPrePostRecvs(args);
		ApplyMsgWaitAllDefault();
		// the template engine verifies each receive at its own offset, so only legacy is limited to one pended receive
		if (ProtocolType::TCP == g_configSettings->Protocol &&
			PatternEngineType::Legacy == g_configSettings->PatternEngine &&
			g_configSettings->ShouldVerifyBuffers &&
			g_configSettings->PrePostRecvs > 1)
		{
			throw invalid_argument("-PrePostRecvs > 1 requires -Verify:connection when using TCP");
		}
		ParseForPrePostSends(args);
		ParseForRecvBufValue(args);
		ParseForSendBufValue(args);
		ParseForRecvSharding(args);

		// if sharding is enabled, there must be at least one adapter with RSS enabled
		// else they will get really poor performance since all recv completions will be on one CPU
		if (g_configSettings->EnableRecvSharding && !g_isRssEnabledOnAnyProcessor)
		{
			throw invalid_argument("-EnableRecvSharding requires at least one network adapter to have RSS enabled");
		}

		if (!args.empty())
		{
			wstring errorString;
			for (const auto& argString : args)
			{
				errorString.append(L" ");
				errorString.append(argString);
			}
			errorString.append(L"\n");
			PrintErrorInfoOverride(errorString.c_str());
			throw invalid_argument(ctString::convert_to_string(errorString).c_str());
		}

		if (ProtocolType::UDP == g_configSettings->Protocol)
		{
			if (const auto timerResult = timeBeginPeriod(1); timerResult != TIMERR_NOERROR)
			{
				THROW_WIN32_MSG(timerResult, "timeBeginPeriod");
			}
			const auto lock = g_shutdownLock.lock_exclusive();
			++g_timePeriodRefCount;
		}

		rollbackHandles.release();
		return true;
	}

	// Locking / Threading: admits via g_ctrlHandlerRundown.TryIncrementScoped() so Cleanup() can
	// drain any active handler before releasing g_ctrlCEvent. If rundown is already closed (late
	// OS-dispatched signal during/after Cleanup()), returns TRUE immediately without touching state.
	static BOOL WINAPI CtrlRoutineHandler(DWORD) noexcept
	{
		const auto rundownGuard = g_ctrlHandlerRundown.TryIncrementScoped();
		if (!rundownGuard)
		{
			return TRUE;
		}
		// handle all exit types - notify config that it's time to shut down
		PrintSummary(L"\n  **** ctrl-break hit -- shutting down ****\n");
		Shutdown(ExitProcessType::Rude);
		return TRUE;
	}

	// Preconditions: called after Startup(); idempotent while g_ctrlHandlerRegistered is true.
	// Postconditions:
	// - Under g_ctrlHandlerLifecycleLock, resets g_ctrlHandlerRundown and installs CtrlRoutineHandler
	//   via SetConsoleCtrlHandler(..., TRUE). On failure, shuts down g_ctrlHandlerRundown and throws.
	// Win32 limitation:
	// - SetConsoleCtrlHandler(..., FALSE) in Cleanup() does not synchronously drain a kernel-dispatched
	//   console-control thread poised before TryIncrementScoped(). While rundown stays closed, such a
	//   thread exits harmlessly; in-process re-registration reopens g_ctrlHandlerRundown and cannot
	//   exclude a pre-existing kernel dispatch from a prior epoch.
	void RegisterConsoleCtrlHandler()
	{
		ctsConfigInitOnce();

		const auto lifecycleLock = g_ctrlHandlerLifecycleLock.lock_exclusive();
		if (g_ctrlHandlerRegistered)
		{
			return;
		}

		g_ctrlHandlerRundown.Reset();
		if (!SetConsoleCtrlHandler(CtrlRoutineHandler, TRUE))
		{
			const auto error = GetLastError();
			g_ctrlHandlerRundown.ShutdownAndWait();
			THROW_WIN32_MSG(error, "SetConsoleCtrlHandler");
		}

		g_ctrlHandlerRegistered = true;
	}

	// Signal-only shutdown notification (safe to invoke from CtrlRoutineHandler or worker threads):
	// - Locking: acquires g_shutdownLock exclusively.
	// - Postconditions: updates g_processStatus (never downgrades ExitProcessType::Rude) and signals
	//   g_configSettings->CtrlCHandle if non-null. NEVER closes CtrlCHandle or g_qosHandle.
	void Shutdown(ExitProcessType type) noexcept
	{
		ctsConfigInitOnce();

		const auto lock = g_shutdownLock.lock_exclusive();

		// Signal-only teardown notification: never close CtrlCHandle or g_qosHandle here
		// because wmain, ctsSocketBroker::Wait, and active sockets may still be using them.
		// Never overwrite a rude shutdown status.
		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Rude)
		{
			g_processStatus.store(type, std::memory_order_release);
		}

		if (g_configSettings->CtrlCHandle)
		{
			if (!SetEvent(g_configSettings->CtrlCHandle))
			{
				FAIL_FAST_MSG(
					"SetEvent(%p) failed [%lu] when trying to shutdown",
					g_configSettings->CtrlCHandle, GetLastError());
			}
		}
	}

	// Preconditions:
	// - Caller must invoke Cleanup() only after ctsSocketBroker, all sockets, and all functors have
	//   finished draining (no remaining waiters on CtrlCHandle or sockets using g_qosHandle).
	// Postconditions / Locking order (strict DAG: g_ctrlHandlerLifecycleLock -> g_shutdownLock):
	// - Idempotent. Unregisters CtrlRoutineHandler and drains g_ctrlHandlerRundown strictly outside
	//   g_shutdownLock (preventing deadlock with Shutdown()), then under g_shutdownLock clears
	//   CtrlCHandle, extracts RAII handle owners, resets range bounds / QoS DSCP / timeBeginPeriod(1)
	//   refcount, and closes extracted handles strictly outside both locks.
	void Cleanup() noexcept
	{
		ctsConfigInitOnce();

		// destroying both variables outside the lock scope to avoid deadlocks on destruction of the handles
		// ReSharper disable once CppTooWideScope
		wil::unique_event localCtrlCEvent;
		// ReSharper disable once CppTooWideScope
		unique_qos_handle localQosHandle;
		{
			const auto lifecycleLock = g_ctrlHandlerLifecycleLock.lock_exclusive();

			// 1. Unregister the console control handler and drain any in-flight CtrlRoutineHandler
			//    strictly outside g_shutdownLock so Shutdown() inside an active handler cannot deadlock.
			if (std::exchange(g_ctrlHandlerRegistered, false))
			{
				std::ignore = SetConsoleCtrlHandler(CtrlRoutineHandler, FALSE);
			}
			g_ctrlHandlerRundown.ShutdownAndWait();

			// 2. Clear the non-owning CtrlCHandle alias and extract RAII handle owners under g_shutdownLock.
			{
				const auto lock = g_shutdownLock.lock_exclusive();
				if (g_configSettings->CtrlCHandle == g_ctrlCEvent.get())
				{
					g_configSettings->CtrlCHandle = nullptr;
				}
				localCtrlCEvent.swap(g_ctrlCEvent);
				localQosHandle.swap(g_qosHandle);
				g_qosDscpValue = 0;
				g_bufferSizeLow = 0;
				g_bufferSizeHigh = 0;
				g_transferSizeLow = c_defaultTransfer;
				g_transferSizeHigh = 0;
				g_rateLimitLow = 0;
				g_rateLimitHigh = 0;

				while (g_timePeriodRefCount > 0)
				{
					std::ignore = timeEndPeriod(1);
					--g_timePeriodRefCount;
				}
			}
		}
		// 3. Close handles outside both locks via local RAII destructors (idempotent).
	}

	void CleanupTimerResolution() noexcept
	{
		const auto lock = g_shutdownLock.lock_exclusive();
		while (g_timePeriodRefCount > 0)
		{
			(void)timeEndPeriod(1);
			--g_timePeriodRefCount;
		}
	}

	// the Legend is to explain the fields for status updates
	// - only print if status updates are going to be provided
	void PrintLegend() noexcept
	{
		ctsConfigInitOnce();

		auto writeToConsole = false;
		// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
		switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
		{
			// case 0: // nothing
		case 1: // status updates
		case 2: // error info + status updates
			// case 3: // connection info
			// case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
		{
			writeToConsole = true;
		}
		}

		if (g_printStatusInformation)
		{
			if (writeToConsole)
			{
				if (const auto* legend = g_printStatusInformation->PrintLegend(StatusFormatting::ConsoleOutput))
				{
					(void)fwprintf_s(stdout, L"%ws\n", legend);
				}
				if (const auto* header = g_printStatusInformation->PrintHeader(StatusFormatting::ConsoleOutput))
				{
					(void)fwprintf_s(stdout, L"%ws\n", header);
				}
			}

			if (g_statusLogger)
			{
				g_statusLogger->LogLegend(g_printStatusInformation);
				g_statusLogger->LogHeader(g_printStatusInformation);
			}
		}

		if (g_connectionLogger && g_connectionLogger->IsCsvFormat())
		{
			if (ProtocolType::UDP == g_configSettings->Protocol)
			{
				g_connectionLogger->LogMessage(
					L"TimeSlice,LocalAddress,RemoteAddress,Bits/Sec,Completed,Dropped,Repeated,Errors,Result,ConnectionId\r\n");
			}
			else
			{
				// TCP
				g_connectionLogger->LogMessage(
					L"TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId\r\n");
			}
		}

		if (g_jitterLogger && g_jitterLogger->IsCsvFormat())
		{
			g_jitterLogger->LogMessage(
				L"SequenceNumber,SenderQpc,SenderQpf,ReceiverQpc,ReceiverQpf,RelativeInFlightTimeMs,PrevToCurrentInFlightTimeJitter\r\n");
		}

		if (g_tcpInfoLogger && g_tcpInfoLogger->IsCsvFormat())
		{
			g_tcpInfoLogger->LogMessage(
				L"TimeSlice,LocalAddress,RemoteAddress,ConnectionId,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,BytesReordered,BytesRetransmitted,SynRetransmitted,DupAcksIn,MinRttUs,Mss,TimeoutEpisodes,FastRetransmit,SndLimBytesCwnd,SndLimBytesRwin,SndLimBytesSnd\r\n");
		}
	}

	// Always print to console if override
	void PrintExceptionOverride(_In_ PCSTR exceptionText) noexcept
	{
		ctsConfigInitOnce();

		CTS_FAIL_FAST_IF_MSG(g_breakOnError, "[ctsTraffic] >> exception - %hs\n", exceptionText);

		try
		{
			const auto formattedString(
				wil::str_printf<std::wstring>(
					L"[%.3f] %hs",
					GetStatusTimeStamp(),
					exceptionText));
			(void)fwprintf_s(stderr, L"%ws\n", formattedString.c_str());

			if (g_errorLogger)
			{
				g_errorLogger->LogError(
					wil::str_printf<std::wstring>(L"%ws\r\n", formattedString.c_str()).c_str());
			}
		}
		catch (...)
		{
			(void)fwprintf_s(stderr, L"Error : failed to allocate memory\n");
			if (g_errorLogger)
			{
				g_errorLogger->LogError(L"Error : failed to allocate memory\r\n");
			}
		}
	}

	//
	// Print* functions
	// - tracks what level of -verbose was specified
	//   and prints to console accordingly
	//
	static void PrintException(const wil::ResultException& e) noexcept
	{
		ctsConfigInitOnce();

		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running)
		{
			return;
		}

		WCHAR errorString[1024]{};
		GetFailureLogString(errorString, 1024, e.GetFailureInfo());
		if (g_breakOnError)
		{
			FAIL_FAST_MSG(
				"Fatal exception: %ws", errorString);
		}

		PrintErrorInfo(errorString);
	}

	static void PrintException(const std::exception& e) noexcept
	{
		ctsConfigInitOnce();

		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running)
		{
			return;
		}

		try
		{
			PrintErrorInfo(ctString::convert_to_wstring(e.what()).c_str());
		}
		catch (...)
		{
			const auto hr = wil::ResultFromCaughtException();
			if (g_breakOnError)
			{
				FAIL_FAST_MSG("Fatal exception: 0x%lx", hr);
			}

			// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
			switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
			{
				// case 0: // nothing
				// case 1: // status updates
			case 2: // error info + status updates
				// case 3: // connection info
			case 4: // connection info + error info
			case 5: // connection info + error info + status updates
			case 6: // above + debug info
				(void)fwprintf_s(stderr, L"[%.3f] Exception thrown: %hs\n", GetStatusTimeStamp(), e.what());
			}
		}
	}

	DWORD PrintThrownException() noexcept
	{
		try
		{
			throw;
		}
		catch (const wil::ResultException& e)
		{
			PrintException(e);
			return Win32FromHresult(e.GetErrorCode());
		}
		catch (const std::exception& e)
		{
			PrintException(e);
			return WSAENOBUFS;
		}
		catch (...)
		{
			FAIL_FAST();
		}
	}

	void PrintException(DWORD why, _In_ PCWSTR what, _In_ PCWSTR where) noexcept try
	{
		const auto translation = ctString::format_message(why);
		const auto formattedString = wil::str_printf<std::wstring>(
			L"[exception] %ws%ws%ws%ws [%u / 0x%lx - %ws]",
			what ? L" " : L"",
			what ? what : L"",
			where ? L" at " : L"",
			where ? where : L"",
			why,
			why,
			!translation.empty() ? translation.c_str() : L"unknown error");
		PrintErrorInfo(formattedString.c_str());
	}
	catch (...)
	{
		PrintErrorInfo(L"[exception] out of memory");
	}

	// Always print to console if override
	void PrintErrorInfoOverride(_In_ PCWSTR text) noexcept try
	{
		ctsConfigInitOnce();

		if (g_breakOnError)
		{
			FAIL_FAST_MSG("%ws", text);
		}

		(void)fwprintf_s(stderr, L"%ws\n", text);

		if (g_errorLogger)
		{
			g_errorLogger->LogError(
				wil::str_printf<std::wstring>(
					L"[%.3f] %ws\r\n",
					GetStatusTimeStamp(), text).c_str());
		}
	}
	CATCH_LOG()

	void PrintErrorIfFailed(_In_ PCSTR what, uint32_t why) noexcept try
	{
		ctsConfigInitOnce();

		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running)
		{
			return;
		}

		if (why == 0)
		{
			return;
		}

		if (g_breakOnError)
		{
			FAIL_FAST_MSG("%hs failed (%u)\n", what, why);
		}

		auto writeToConsole = false;
		// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
		switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
		{
			// case 0: // nothing
			// case 1: // status updates
		case 2: // error info + status updates
			// case 3: // connection info
		case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
		{
			writeToConsole = true;
		}
		}

		if (!writeToConsole && !g_errorLogger)
		{
			return;
		}

		wstring errorString;
		if (ctsIoPatternInterface::IsProtocolError(why))
		{
			errorString = wil::str_printf<std::wstring>(
				L"[%.3f] Connection aborted due to the protocol error %ws",
				GetStatusTimeStamp(),
				ctsIoPatternInterface::BuildProtocolErrorString(why));
		}
		else
		{
			errorString = wil::str_printf<std::wstring>(
				L"[%.3f] %hs failed (%u) %ws",
				GetStatusTimeStamp(),
				what,
				why,
				ctString::format_message(why).c_str());
		}

		if (writeToConsole)
		{
			(void)fwprintf_s(stderr, L"%ws\n", errorString.c_str());
		}

		if (g_errorLogger)
		{
			g_errorLogger->LogError(
				wil::str_printf<std::wstring>(L"%ws\r\n", errorString.c_str()).c_str());
		}
	}
	CATCH_LOG()

	void PrintStatusUpdate() noexcept
	{
		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running)
		{
			return;
		}

		if (!g_printStatusInformation)
		{
			return;
		}

		auto writeToConsole = false;
		// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
		switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
		{
			// case 0: // nothing
		case 1: // status updates
		case 2: // error info + status updates
			// case 3: // connection info
			// case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
		{
			writeToConsole = true;
		}
		}

		if (!writeToConsole && !g_statusLogger)
		{
			return;
		}

		if (const auto lock = wil::TryAcquireSRWLockExclusive(&g_statusUpdateLock))
		{
			// capture the timeSlices
			const auto lPreviousTimeSlice = g_previousPrintTimeSlice;
			const auto lCurrentTimeSlice = ctTimer::snap_qpc_as_msec() - g_configSettings->StartTimeMilliseconds;

			if (lCurrentTimeSlice > lPreviousTimeSlice)
			{
				// write out the header to the console every 40 updates 
				if (writeToConsole)
				{
					if (g_printTimeSliceCount != 0 && 0 == g_printTimeSliceCount % 40)
					{
						if (const auto* header = g_printStatusInformation->PrintHeader(
							StatusFormatting::ConsoleOutput))
						{
							(void)fwprintf_s(stdout, L"%ws", header);
						}
					}
				}

				// need to indicate either print_status() or LogStatus() to reset the status info,
				// - the data *must* be reset once and *only once* in this function

				auto statusCount = 0;
				if (writeToConsole)
				{
					++statusCount;
				}
				if (g_statusLogger)
				{
					++statusCount;
				}

				if (writeToConsole)
				{
					--statusCount;
					const bool clearStatus = 0 == statusCount;
					if (const auto* printString = g_printStatusInformation->PrintStatus(
						StatusFormatting::ConsoleOutput, lCurrentTimeSlice, clearStatus))
					{
						(void)fwprintf_s(stdout, L"%ws", printString);
					}
				}

				if (g_statusLogger)
				{
					--statusCount;
					const bool clearStatus = 0 == statusCount;
					g_statusLogger->LogStatus(g_printStatusInformation, lCurrentTimeSlice, clearStatus);
				}

				// update tracking values
				g_previousPrintTimeSlice = lCurrentTimeSlice;
				++g_printTimeSliceCount;
			}
		}
	}

	void PrintJitterUpdate(const JitterFrameEntry& currentFrame, const JitterFrameEntry& previousFrame) noexcept
	{
		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running)
		{
			return;
		}

		if (g_jitterLogger)
		{
			const auto jitter = std::abs(
				previousFrame.m_estimatedTimeInFlightMs - currentFrame.m_estimatedTimeInFlightMs);
			constexpr size_t formattedTextLength = 256;
			wchar_t formattedText[formattedTextLength]{};
			const auto converted = _snwprintf_s(
				formattedText,
				formattedTextLength,
				_TRUNCATE,
				L"%lld,%lld,%lld,%lld,%lld,%.3f,%.3f\r\n",
				currentFrame.m_sequenceNumber, currentFrame.m_senderQpc, currentFrame.m_senderQpf,
				currentFrame.m_receiverQpc, currentFrame.m_receiverQpf, currentFrame.m_estimatedTimeInFlightMs,
				jitter);
			if (converted > 0 || (-1 == converted && formattedText[0] != L'\0'))
			{
				g_jitterLogger->LogMessage(formattedText);
			}
		}
	}

	void PrintNewConnection(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr) noexcept try
	{
		ctsConfigInitOnce();

		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running)
		{
			return;
		}

		// write even after shutdown so can print the final summaries
		auto writeToConsole = false;
		// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
		switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
		{
			// case 0: // nothing
			// case 1: // status updates
			// case 2: // error info + status updates
		case 3: // connection info
		case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
		{
			writeToConsole = true;
		}
		}

		const auto writeToLogFile = g_connectionLogger && !g_connectionLogger->IsCsvFormat();
		if (!writeToConsole && !writeToLogFile)
		{
			return;
		}

		wil::network::socket_address_wstring wsaLocalAddress{};
		localAddr.format_complete_address_nothrow(wsaLocalAddress);
		wil::network::socket_address_wstring wsaRemoteAddress{};
		remoteAddr.format_complete_address_nothrow(wsaRemoteAddress);
		if (writeToConsole)
		{
			constexpr auto* const tcpConnectionString = L"[%.3f] TCP connection established [%ws - %ws]\n";
			constexpr auto* const udpConnectionString = L"[%.3f] UDP connection established [%ws - %ws]\n";
			const auto* const connectionString = ProtocolType::TCP == g_configSettings->Protocol ? tcpConnectionString : udpConnectionString;

			(void)fwprintf_s(
				stdout,
				connectionString,
				GetStatusTimeStamp(),
				wsaLocalAddress,
				wsaRemoteAddress);
		}

		if (writeToLogFile)
		{
			g_connectionLogger->LogMessage(
				wil::str_printf<std::wstring>(
					ProtocolType::TCP == g_configSettings->Protocol
					? L"[%.3f] TCP connection established [%ws - %ws]\r\n"
					: L"[%.3f] UDP connection established [%ws - %ws]\r\n",
					GetStatusTimeStamp(),
					wsaLocalAddress,
					wsaRemoteAddress).c_str());
		}
	}
	CATCH_LOG()

	void PrintConnectionResults(uint32_t error) noexcept try
	{
		ctsConfigInitOnce();

		// write even after shutdown so can print the final summaries
		// except for a rude exit - not printing connection summaries after a rude exit is triggered
		if (g_processStatus.load(std::memory_order_acquire) == ExitProcessType::Rude)
		{
			return;
		}

		auto writeToConsole = false;
		// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
		switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
		{
			// case 0: // nothing
			// case 1: // status updates
			// case 2: // error info + status updates
		case 3: // connection info
		case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
		{
			writeToConsole = true;
		}
		}

		if (!writeToConsole && !g_connectionLogger)
		{
			return;
		}

		enum class ErrorType : std::uint8_t
		{
			Success,
			NetworkError,
			ProtocolError
		} errorType = ErrorType::Success;

		if (0 == error)
		{
			errorType = ErrorType::Success;
		}
		else if (ctsIoPatternInterface::IsProtocolError(error))
		{
			errorType = ErrorType::ProtocolError;
		}
		else
		{
			errorType = ErrorType::NetworkError;
		}


		const float currentTime = GetStatusTimeStamp();

		wstring csvString;
		wstring textString;
		wstring errorString;
		if (ErrorType::ProtocolError != errorType)
		{
			if (0 == error)
			{
				errorString = L"Succeeded";
			}
			else
			{
				errorString = wil::str_printf<std::wstring>(
					L"%lu: %ws",
					error,
					ctString::format_message(error).c_str());
				// remove any commas from the formatted string - since that will mess up csv files
				ctString::replace_all(errorString, L",", L" ");
			}
		}

		if (g_connectionLogger && g_connectionLogger->IsCsvFormat())
		{
			// csv format : L"TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId"
			static const auto* tcpResultCsvFormat = L"%.3f,%ws,%ws,%lld,%lld,%lld,%lld,%lld,%ws,%hs\r\n";
			csvString = wil::str_printf<std::wstring>(
				tcpResultCsvFormat,
				currentTime,
				wil::network::socket_address().format_complete_address().c_str(),
				wil::network::socket_address().format_complete_address().c_str(),
				0LL,
				0LL,
				0LL,
				0LL,
				0LL,
				errorString.c_str(),
				L"");
		}
		// we'll never write csv format to the console, so we'll need a text string in that case
		// - and/or in the case the g_ConnectionLogger isn't writing to csv
		if (writeToConsole || (g_connectionLogger && !g_connectionLogger->IsCsvFormat()))
		{
			static const auto* tcpNetworkFailureResultTextFormat =
				L"[%.3f] TCP connection failed with the error %ws : [%ws - %ws] [%hs] : SendBytes[%lld]  SendBps[%lld]  RecvBytes[%lld]  RecvBps[%lld]  Time[%lld ms]";
			textString = wil::str_printf<std::wstring>(
				tcpNetworkFailureResultTextFormat,
				currentTime,
				errorString.c_str(),
				wil::network::socket_address().format_complete_address().c_str(),
				wil::network::socket_address().format_complete_address().c_str(),
				L"",
				0LL,
				0LL,
				0LL,
				0LL,
				0LL);
		}

		if (writeToConsole)
		{
			// text strings always go to the console
			(void)fwprintf_s(stdout, L"%ws\n", textString.c_str());
		}

		if (g_connectionLogger)
		{
			if (g_connectionLogger->IsCsvFormat())
			{
				g_connectionLogger->LogMessage(csvString.c_str());
			}
			else
			{
				g_connectionLogger->LogMessage(
					wil::str_printf<std::wstring>(L"%ws\r\n", textString.c_str()).c_str());
			}
		}
	}
	CATCH_LOG()

	void PrintConnectionResults(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr, uint32_t error,
		const ctsTcpStatistics& stats) noexcept try
	{
		ctsConfigInitOnce();

		// write even after shutdown so can print the final summaries
		// except for a rude exit - not printing connection summaries after a rude exit is triggered
		if (g_processStatus.load(std::memory_order_acquire) == ExitProcessType::Rude)
		{
			return;
		}

		auto writeToConsole = false;
		// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
		switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
		{
			// case 0: // nothing
			// case 1: // status updates
			// case 2: // error info + status updates
		case 3: // connection info
		case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
		{
			writeToConsole = true;
		}
		}

		if (!writeToConsole && !g_connectionLogger)
		{
			return;
		}

		enum class ErrorType : std::uint8_t
		{
			Success,
			NetworkError,
			ProtocolError
		} errorType = ErrorType::Success;

		if (0 == error)
		{
			errorType = ErrorType::Success;
		}
		else if (ctsIoPatternInterface::IsProtocolError(error))
		{
			errorType = ErrorType::ProtocolError;
		}
		else
		{
			errorType = ErrorType::NetworkError;
		}

		const int64_t totalTime = stats.m_endTime.GetValue() - stats.m_startTime.GetValue();
		CTS_FAIL_FAST_IF_MSG(
			totalTime < 0LL,
			"end_time is less than start_time in this ctsTcpStatistics object (%p)", &stats);
		const float currentTime = GetStatusTimeStamp();

		wstring csvString;
		wstring textString;
		wstring errorString;
		if (ErrorType::ProtocolError != errorType)
		{
			if (0 == error)
			{
				errorString = L"Succeeded";
			}
			else
			{
				errorString = wil::str_printf<std::wstring>(
					L"%lu: %ws",
					error,
					ctString::format_message(error).c_str());
				// remove any commas from the formatted string - since that will mess up csv files
				ctString::replace_all(errorString, L",", L" ");
			}
		}

		if (g_connectionLogger && g_connectionLogger->IsCsvFormat())
		{
			wil::network::socket_address_wstring wsaLocalAddress{};
			localAddr.format_complete_address_nothrow(wsaLocalAddress);
			wil::network::socket_address_wstring wsaRemoteAddress{};
			remoteAddr.format_complete_address_nothrow(wsaRemoteAddress);

			// csv format : L"TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId"
			static const auto* tcpResultCsvFormat = L"%.3f,%ws,%ws,%lld,%lld,%lld,%lld,%lld,%ws,%hs\r\n";
			csvString = wil::str_printf<std::wstring>(
				tcpResultCsvFormat,
				currentTime,
				wsaLocalAddress,
				wsaRemoteAddress,
				stats.m_bytesSent.GetValue(),
				totalTime > 0LL ? stats.m_bytesSent.GetValue() * 1000LL / totalTime : 0LL,
				stats.m_bytesRecv.GetValue(),
				totalTime > 0LL ? stats.m_bytesRecv.GetValue() * 1000LL / totalTime : 0LL,
				totalTime,
				ErrorType::ProtocolError == errorType
				? ctsIoPatternInterface::BuildProtocolErrorString(error)
				: errorString.c_str(),
				stats.m_connectionIdentifier);
		}
		// we'll never write csv format to the console, so we'll need a text string in that case
		// - and/or in the case the g_ConnectionLogger isn't writing to csv
		if (writeToConsole || (g_connectionLogger && !g_connectionLogger->IsCsvFormat()))
		{
			wil::network::socket_address_wstring wsaLocalAddress{};
			localAddr.format_complete_address_nothrow(wsaLocalAddress);
			wil::network::socket_address_wstring wsaRemoteAddress{};
			remoteAddr.format_complete_address_nothrow(wsaRemoteAddress);

			if (0 == error)
			{
				static const auto* tcpSuccessfulResultTextFormat =
					L"[%.3f] TCP connection succeeded : [%ws - %ws] [%hs]: SendBytes[%lld]  SendBps[%lld]  RecvBytes[%lld]  RecvBps[%lld]  Time[%lld ms]";
				textString = wil::str_printf<std::wstring>(
					tcpSuccessfulResultTextFormat,
					currentTime,
					wsaLocalAddress,
					wsaRemoteAddress,
					stats.m_connectionIdentifier,
					stats.m_bytesSent.GetValue(),
					totalTime > 0LL ? stats.m_bytesSent.GetValue() * 1000LL / totalTime : 0LL,
					stats.m_bytesRecv.GetValue(),
					totalTime > 0LL ? stats.m_bytesRecv.GetValue() * 1000LL / totalTime : 0LL,
					totalTime);
			}
			else
			{
				static const auto* tcpProtocolFailureResultTextFormat =
					L"[%.3f] TCP connection failed with the protocol error %ws : [%ws - %ws] [%hs] : SendBytes[%lld]  SendBps[%lld]  RecvBytes[%lld]  RecvBps[%lld]  Time[%lld ms]";
				static const auto* tcpNetworkFailureResultTextFormat =
					L"[%.3f] TCP connection failed with the error %ws : [%ws - %ws] [%hs] : SendBytes[%lld]  SendBps[%lld]  RecvBytes[%lld]  RecvBps[%lld]  Time[%lld ms]";
				textString = wil::str_printf<std::wstring>(
					ErrorType::ProtocolError == errorType
					? tcpProtocolFailureResultTextFormat
					: tcpNetworkFailureResultTextFormat,
					currentTime,
					ErrorType::ProtocolError == errorType
					? ctsIoPatternInterface::BuildProtocolErrorString(error)
					: errorString.c_str(),
					wsaLocalAddress,
					wsaRemoteAddress,
					stats.m_connectionIdentifier,
					stats.m_bytesSent.GetValue(),
					totalTime > 0LL ? stats.m_bytesSent.GetValue() * 1000LL / totalTime : 0LL,
					stats.m_bytesRecv.GetValue(),
					totalTime > 0LL ? stats.m_bytesRecv.GetValue() * 1000LL / totalTime : 0LL,
					totalTime);
			}
		}

		if (writeToConsole)
		{
			// text strings always go to the console
			(void)fwprintf_s(stdout, L"%ws\n", textString.c_str());
		}

		if (g_connectionLogger)
		{
			if (g_connectionLogger->IsCsvFormat())
			{
				g_connectionLogger->LogMessage(csvString.c_str());
			}
			else
			{
				g_connectionLogger->LogMessage(
					wil::str_printf<std::wstring>(L"%ws\r\n", textString.c_str()).c_str());
			}
		}
	}
	CATCH_LOG()

	void PrintConnectionResults(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr, uint32_t error,
		const ctsUdpStatistics& stats) noexcept try
	{
		ctsConfigInitOnce();

		// write even after shutdown so can print the final summaries
		// except for a rude exit - not printing connection summaries after a rude exit is triggered
		if (g_processStatus.load(std::memory_order_acquire) == ExitProcessType::Rude)
		{
			return;
		}

		auto writeToConsole = false;
		// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
		switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
		{
			// case 0: // nothing
			// case 1: // status updates
			// case 2: // error info + status updates
		case 3: // connection info
		case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
		{
			writeToConsole = true;
		}
		}

		if (!writeToConsole && !g_connectionLogger)
		{
			return;
		}

		enum class ErrorType : std::uint8_t
		{
			Success,
			NetworkError,
			ProtocolError
		} errorType{};

		if (0 == error)
		{
			errorType = ErrorType::Success;
		}
		else if (ctsIoPatternInterface::IsProtocolError(error))
		{
			errorType = ErrorType::ProtocolError;
		}
		else
		{
			errorType = ErrorType::NetworkError;
		}

		const float currentTime = GetStatusTimeStamp();
		// the connection has ended - no locks needed
		const int64_t elapsedTime(stats.m_endTime.GetValue() - stats.m_startTime.GetValue());
		const int64_t bitsPerSecond = elapsedTime > 0LL ? stats.m_bitsReceived.GetValue() * 1000LL / elapsedTime : 0LL;

		wstring csvString;
		wstring textString;
		wstring errorString;
		if (ErrorType::ProtocolError != errorType)
		{
			if (0 == error)
			{
				errorString = L"Succeeded";
			}
			else
			{
				errorString = wil::str_printf<std::wstring>(
					L"%lu: %ws",
					error,
					ctString::format_message(error).c_str());
				// remove any commas from the formatted string - since that will mess up csv files
				ctString::replace_all(errorString, L",", L" ");
			}
		}

		if (g_connectionLogger && g_connectionLogger->IsCsvFormat())
		{
			wil::network::socket_address_wstring wsaLocalAddress{};
			localAddr.format_complete_address_nothrow(wsaLocalAddress);
			wil::network::socket_address_wstring wsaRemoteAddress{};
			remoteAddr.format_complete_address_nothrow(wsaRemoteAddress);

			// csv format : "TimeSlice,LocalAddress,RemoteAddress,Bits/Sec,Completed,Dropped,Repeated,Errors,Result,ConnectionId"
			static const auto* udpResultCsvFormat = L"%.3f,%ws,%ws,%llu,%llu,%llu,%llu,%llu,%ws,%.36hs\r\n";
			csvString = wil::str_printf<std::wstring>(
				udpResultCsvFormat,
				currentTime,
				wsaLocalAddress,
				wsaRemoteAddress,
				bitsPerSecond,
				stats.m_successfulFrames.GetValue(),
				stats.m_droppedFrames.GetValue(),
				stats.m_duplicateFrames.GetValue(),
				stats.m_errorFrames.GetValue(),
				ErrorType::ProtocolError == errorType
				? ctsIoPatternInterface::BuildProtocolErrorString(error)
				: errorString.c_str(),
				stats.m_connectionIdentifier);
		}
		// we'll never write csv format to the console, so we'll need a text string in that case
		// - and/or in the case the g_ConnectionLogger isn't writing to csv
		if (writeToConsole || g_connectionLogger && !g_connectionLogger->IsCsvFormat())
		{
			wil::network::socket_address_wstring wsaLocalAddress{};
			localAddr.format_complete_address_nothrow(wsaLocalAddress);
			wil::network::socket_address_wstring wsaRemoteAddress{};
			remoteAddr.format_complete_address_nothrow(wsaRemoteAddress);

			if (0 == error)
			{
				static const auto* udpSuccessfulResultTextFormat =
					L"[%.3f] UDP connection succeeded : [%ws - %ws] [%.36hs] : BitsPerSecond [%llu]  Completed [%llu]  Dropped [%llu]  Repeated [%llu]  Errors [%llu]";
				textString = wil::str_printf<std::wstring>(
					udpSuccessfulResultTextFormat,
					currentTime,
					wsaLocalAddress,
					wsaRemoteAddress,
					stats.m_connectionIdentifier,
					bitsPerSecond,
					stats.m_successfulFrames.GetValue(),
					stats.m_droppedFrames.GetValue(),
					stats.m_duplicateFrames.GetValue(),
					stats.m_errorFrames.GetValue());
			}
			else
			{
				static const auto* udpProtocolFailureResultTextFormat =
					L"[%.3f] UDP connection failed with the protocol error %ws : [%ws - %ws] [%.36hs] : BitsPerSecond [%llu]  Completed [%llu]  Dropped [%llu]  Repeated [%llu]  Errors [%llu]";
				static const auto* udpNetworkFailureResultTextFormat =
					L"[%.3f] UDP connection failed with the error %ws : [%ws - %ws] [%.36hs] : BitsPerSecond [%llu]  Completed [%llu]  Dropped [%llu]  Repeated [%llu]  Errors [%llu]";
				textString = wil::str_printf<std::wstring>(
					ErrorType::ProtocolError == errorType
					? udpProtocolFailureResultTextFormat
					: udpNetworkFailureResultTextFormat,
					currentTime,
					ErrorType::ProtocolError == errorType
					? ctsIoPatternInterface::BuildProtocolErrorString(error)
					: errorString.c_str(),
					wsaLocalAddress,
					wsaRemoteAddress,
					stats.m_connectionIdentifier,
					bitsPerSecond,
					stats.m_successfulFrames.GetValue(),
					stats.m_droppedFrames.GetValue(),
					stats.m_duplicateFrames.GetValue(),
					stats.m_errorFrames.GetValue());
			}
		}

		if (writeToConsole)
		{
			// text strings always go to the console
			(void)fwprintf_s(stdout, L"%ws\n", textString.c_str());
		}

		if (g_connectionLogger)
		{
			if (g_connectionLogger->IsCsvFormat())
			{
				g_connectionLogger->LogMessage(csvString.c_str());
			}
			else
			{
				g_connectionLogger->LogMessage(
					wil::str_printf<std::wstring>(L"%ws\r\n", textString.c_str()).c_str());
			}
		}
	}
	CATCH_LOG()

	void PrintTcpDetails(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr, SOCKET socket,
		const ctsTcpStatistics& stats) noexcept try
	{
		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running)
		{
			return;
		}

		if (g_tcpInfoLogger)
		{
			wil::network::socket_address_wstring wsaLocalAddress{};
			localAddr.format_complete_address_nothrow(wsaLocalAddress);
			wil::network::socket_address_wstring wsaRemoteAddress{};
			remoteAddr.format_complete_address_nothrow(wsaRemoteAddress);

			static const auto* tcpSuccessfulResultTextFormat = L"%.3f, %ws, %ws, %hs, %lld, %lld, %lld, %lld, %lld, ";
			const int64_t totalTime{ stats.m_endTime.GetValue() - stats.m_startTime.GetValue() };
			auto textString = wil::str_printf<std::wstring>(
				tcpSuccessfulResultTextFormat,
				GetStatusTimeStamp(),
				wsaLocalAddress,
				wsaRemoteAddress,
				stats.m_connectionIdentifier,
				stats.m_bytesSent.GetValue(),
				totalTime > 0LL ? stats.m_bytesSent.GetValue() * 1000LL / totalTime : 0LL,
				stats.m_bytesRecv.GetValue(),
				totalTime > 0LL ? stats.m_bytesRecv.GetValue() * 1000LL / totalTime : 0LL,
				totalTime);

			DWORD bytesReturned{};
			TCP_INFO_v1 tcpInfo1{};
			DWORD tcpInfoVersion = 1;
			if (WSAIoctl(
				socket,
				SIO_TCP_INFO,
				&tcpInfoVersion, sizeof(tcpInfoVersion),
				&tcpInfo1, sizeof(tcpInfo1),
				&bytesReturned,
				nullptr,
				nullptr) == 0)
			{
				// the OS supports TCP_INFO_v1 - write those details
				static const auto* tcpInfoVersion1TextFormat =
					L"%lu, %lu, %lu, %lu, %lu, %lu, %lu, %lu, %lu, %lu, %lu\r\n";
				textString += wil::str_printf<std::wstring>(
					tcpInfoVersion1TextFormat,
					tcpInfo1.BytesReordered,
					tcpInfo1.BytesRetrans,
					tcpInfo1.SynRetrans,
					tcpInfo1.DupAcksIn,
					tcpInfo1.MinRttUs,
					tcpInfo1.Mss,
					tcpInfo1.TimeoutEpisodes,
					tcpInfo1.FastRetrans,
					tcpInfo1.SndLimBytesCwnd,
					tcpInfo1.SndLimBytesRwin,
					tcpInfo1.SndLimBytesSnd);
				g_tcpInfoLogger->LogMessage(textString.c_str());
				return;
			}

			TCP_INFO_v0 tcpInfo0{};
			tcpInfoVersion = 0;
			if (WSAIoctl(
				socket,
				SIO_TCP_INFO,
				&tcpInfoVersion, sizeof(tcpInfoVersion),
				&tcpInfo0, sizeof(tcpInfo0),
				&bytesReturned,
				nullptr,
				nullptr) == 0)
			{
				// the OS supports TCP_INFO_v0 - write those details
				static const auto* tcpInfoVersion0TextFormat = L"%lu, %lu, %lu, %lu, %lu, %lu, %lu, %lu";
				textString += wil::str_printf<std::wstring>(
					tcpInfoVersion0TextFormat,
					tcpInfo0.BytesReordered,
					tcpInfo0.BytesRetrans,
					tcpInfo0.SynRetrans,
					tcpInfo0.DupAcksIn,
					tcpInfo0.MinRttUs,
					tcpInfo0.Mss,
					tcpInfo0.TimeoutEpisodes,
					tcpInfo0.FastRetrans);
				g_tcpInfoLogger->LogMessage(textString.c_str());
			}
		}
	}
	CATCH_LOG()

	void __cdecl PrintSummary(_In_ _Printf_format_string_ PCWSTR text, ...) noexcept
	{
		ctsConfigInitOnce();

		// always write the summary, regardless of consoleVerbosity

		va_list argptr;
		va_start(argptr, text);
		try
		{
			wstring formattedString;
			wil::details::str_vprintf_nothrow<std::wstring>(formattedString, text, argptr);
			(void)fwprintf_s(stdout, L"%ws", formattedString.c_str());

			if (g_connectionLogger && !g_connectionLogger->IsCsvFormat())
			{
				if (formattedString.empty())
				{
					wil::details::str_vprintf_nothrow<std::wstring>(formattedString, text, argptr);
				}
				g_connectionLogger->LogMessage(
					ctString::replace_all_copy(formattedString, L"\n", L"\r\n").c_str());
			}
		}
		CATCH_LOG()
		va_end(argptr);
	}

	void PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR text, ...) noexcept
	{
		ctsConfigInitOnce();

		if (g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running)
		{
			return;
		}

		if (g_breakOnError)
		{
			FAIL_FAST_MSG("%ws", text);
		}

		auto writeToConsole = false;
		// ReSharper disable once CppDefaultCaseNotHandledInSwitchStatement
		switch (g_consoleVerbosity) // NOLINT(hicpp-multiway-paths-covered)
		{
			// case 0: // nothing
			// case 1: // status updates
		case 2: // error info + status updates
			// case 3: // connection info
		case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
			writeToConsole = true;
			break;
		}

		va_list argptr;
		va_start(argptr, text);
		try
		{
			std::wstring formattedString;
			if (writeToConsole)
			{
				if (SUCCEEDED(wil::details::str_vprintf_nothrow<std::wstring>(formattedString, text, argptr)))
				{
					(void)fwprintf_s(stdout, L"%ws\n", formattedString.c_str());
				}
			}

			if (g_errorLogger && !g_errorLogger->IsCsvFormat())
			{
				if (formattedString.empty())
				{
					wil::details::str_vprintf_nothrow<std::wstring>(formattedString, text, argptr);
				}

				if (!formattedString.empty())
				{
					g_errorLogger->LogError(
						wil::str_printf<std::wstring>(
							L"[%.3f] %ws\r\n",
							GetStatusTimeStamp(),
							formattedString.c_str()).c_str());
				}
			}
		}
		CATCH_LOG()
		va_end(argptr);
	}

	//
	// Get* 
	// - accessor functions made public to retrieve configuration details
	//
	uint32_t GetBufferSize() noexcept
	{
		ctsConfigInitOnce();

		return 0 == g_bufferSizeHigh ? g_bufferSizeLow : SampleUniformInt(g_bufferSizeLow, g_bufferSizeHigh);
	}

	uint32_t GetMaxBufferSize() noexcept
	{
		ctsConfigInitOnce();

		return g_bufferSizeHigh == 0 ? g_bufferSizeLow : g_bufferSizeHigh;
	}

	uint32_t GetMinBufferSize() noexcept
	{
		ctsConfigInitOnce();

		return g_bufferSizeLow;
	}

	uint64_t GetTransferSize() noexcept
	{
		ctsConfigInitOnce();

		return 0 == g_transferSizeHigh
			? g_transferSizeLow
			: SampleUniformInt(g_transferSizeLow, g_transferSizeHigh);
	}

	int64_t GetTcpBytesPerSecond() noexcept
	{
		ctsConfigInitOnce();

		return 0 == g_rateLimitHigh ? g_rateLimitLow : SampleUniformInt(g_rateLimitLow, g_rateLimitHigh);
	}

	bool IsTcpRateLimited() noexcept
	{
		ctsConfigInitOnce();

		return g_rateLimitLow > 0 || g_rateLimitHigh > 0;
	}

	int GetListenBacklog() noexcept
	{
		ctsConfigInitOnce();

		auto backlog = SOMAXCONN;
		// Starting in Win8 listen() supports a larger backlog
		if (static_cast<bool>(g_configSettings->rioFunctions))
		{
			backlog = SOMAXCONN_HINT(SOMAXCONN);
		}
		return backlog;
	}

	TcpShutdownType GetShutdownType() noexcept
	{
		if (g_configSettings->TcpShutdown != TcpShutdownType::Random)
		{
			return g_configSettings->TcpShutdown;
		}

		const auto randomValue = SampleUniformInt(0, 1);
		return (randomValue == 0) ? TcpShutdownType::GracefulShutdown : TcpShutdownType::HardShutdown;
	}

	const MediaStreamSettings& GetMediaStream() noexcept
	{
		ctsConfigInitOnce();

		CTS_FAIL_FAST_IF_MSG(
			0 == g_mediaStreamSettings.BitsPerSecond,
			"Internally requesting media stream settings when this was not specified by the user");

		return g_mediaStreamSettings;
	}

	bool IsListening() noexcept
	{
		ctsConfigInitOnce();

		return !g_configSettings->ListenAddresses.empty();
	}

	float GetStatusTimeStamp() noexcept
	{
		return static_cast<float>(ctTimer::snap_qpc_as_msec() - g_configSettings->StartTimeMilliseconds) / 1000.0f;
	}

	uint32_t GetShardCount() noexcept
	{
		auto shardCount = static_cast<int>(g_configSettings->ShardCount);
		if (shardCount == 0) {
			const auto info = QueryCpuAffinitySupport();
			const uint32_t logical = info.LogicalProcessorCount ? info.LogicalProcessorCount : 1u;
			shardCount = static_cast<int>(logical);
		}
		return shardCount;
	}

	// Translate from ctsConfig::g_configSettings->ShardAffinityPolicy to ctl::CpuAffinityPolicy
	CpuAffinityPolicy GetCpuAffinityPolicy() noexcept
	{
		CpuAffinityPolicy affinityPolicy = CpuAffinityPolicy::PerCpu;
		switch (g_configSettings->ShardAffinityPolicy)
		{
		case AffinityPolicy::PerCpu:
			affinityPolicy = CpuAffinityPolicy::PerCpu;
			break;
		case AffinityPolicy::PerGroup:
			affinityPolicy = CpuAffinityPolicy::PerGroup;
			break;
		case AffinityPolicy::RssAligned:
			affinityPolicy = CpuAffinityPolicy::RssAligned;
			break;
		case AffinityPolicy::Manual:
			affinityPolicy = CpuAffinityPolicy::Manual;
			break;
		default:
			affinityPolicy = CpuAffinityPolicy::PerCpu;
			break;
		}
		return affinityPolicy;
	}

	//
	// Set*Options
	// - functions capturing any options that need to be set on a socket across different states
	// - currently only implementing pre-bind options
	//
	bool SetProcessDefaultCpuSets()
	{
		// default to CPU set zero
		uint32_t settingsGroupId = 0;
		if (g_configSettings->CpuGroupId.has_value())
		{
			settingsGroupId = g_configSettings->CpuGroupId.value();
		}
		PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: trying to find CPUs on Group %u\n", settingsGroupId);

		using pfn_SetProcessDefaultCpuSets = BOOL(__stdcall*)(
			HANDLE Process,
			_In_reads_(CpuSetIdCount) const DWORD* CpuSetIds,
			DWORD CpuSetIdCount);

		using pfn_GetSystemCpuSetInformation = BOOL(__stdcall*)(
			PSYSTEM_CPU_SET_INFORMATION Info,
			ULONG Length,
			PULONG ReturnLength,
			PVOID SystemInformation,
			ULONG SystemInformationLength);

		// deliberately "leaking" this module handle - we want it loaded the lifetime of the process
		auto* const hMod = LoadLibraryEx(L"kernel32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
		if (!hMod)
		{
			const auto gle = GetLastError();
			PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: LoadLibraryEx failed to load kernel32.dll: %lu\n", gle);
			return false;
		}

		const auto pfnSetProcessDefaultCpuSets = reinterpret_cast<pfn_SetProcessDefaultCpuSets>(
			GetProcAddress(hMod, "SetProcessDefaultCpuSets"));
		const auto pfnGetSystemCpuSetInformation = reinterpret_cast<pfn_GetSystemCpuSetInformation>(
			GetProcAddress(hMod, "GetSystemCpuSetInformation"));
		if (!pfnSetProcessDefaultCpuSets || !pfnGetSystemCpuSetInformation)
		{
			const auto gle = GetLastError();
			PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: GetProcAddress failed to load CpuSet functions: %lu\n", gle);
			return false;
		}

		ULONG returnedLength = 0;
		pfnGetSystemCpuSetInformation(nullptr, 0, &returnedLength, nullptr, 0);
		if (returnedLength == 0)
		{
			// the API should have given us the length - something failed
			const auto gle = GetLastError();
			PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: GetSystemCpuSetInformation failed to get the length required: %lu\n", gle);
			return false;
		}

		const std::unique_ptr<BYTE[]> buffer(new BYTE[returnedLength]);
		if (!pfnGetSystemCpuSetInformation(reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buffer.get()), returnedLength,
			&returnedLength, nullptr, 0))
		{
			const auto gle = GetLastError();
			PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: GetSystemCpuSetInformation failed: %lu\n", gle);
			return false;
		}

		std::vector<DWORD> cpuSetIdsOnCpuGroupZero;

		PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: SYSTEM_CPU_SET_INFORMATION\n");
		PRINT_DEBUG_INFO(
			L"Id\t\tGroup\t\tLogicalProcessorIndex\t\tCoreIndex\tNumaNodeIndex\n");

		void* current_buffer = buffer.get();
		const void* end_of_buffer = buffer.get() + returnedLength;
		while (current_buffer < end_of_buffer)
		{
			const SYSTEM_CPU_SET_INFORMATION* cpu_set_info = static_cast<PSYSTEM_CPU_SET_INFORMATION>(current_buffer);
			PRINT_DEBUG_INFO(
				L"Id: %lu\t\t"
				L"Group: %d\t"
				L"LogicalProcessorIndex: %d\t"
				L"CoreIndex:%d\t"
				L"NumaNodeIndex: %d\n",
				cpu_set_info->CpuSet.Id,
				cpu_set_info->CpuSet.Group,
				cpu_set_info->CpuSet.LogicalProcessorIndex,
				cpu_set_info->CpuSet.CoreIndex,
				cpu_set_info->CpuSet.NumaNodeIndex);

			if (cpu_set_info->CpuSet.Group == settingsGroupId)
			{
				cpuSetIdsOnCpuGroupZero.push_back(cpu_set_info->CpuSet.Id);
			}

			current_buffer = static_cast<BYTE*>(current_buffer) + cpu_set_info->Size;
		}

		if (cpuSetIdsOnCpuGroupZero.empty())
		{
			PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: No CPU IDs found on Group %u\n", settingsGroupId);
			return false;
		}

		if (!pfnSetProcessDefaultCpuSets(
			GetCurrentProcess(),
			cpuSetIdsOnCpuGroupZero.data(),
			static_cast<DWORD>(cpuSetIdsOnCpuGroupZero.size())))
		{
			const auto gle = GetLastError();
			PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: SetProcessDefaultCpuSets failed: %lu\n", gle);
			return false;
		}

		PRINT_DEBUG_INFO(L"\t\tSetProcessDefaultCpuSets: SetProcessDefaultCpuSets set process affinity to all CPU IDs in Group %u\n", settingsGroupId);
		return true;
	}

	//
	// Set*Options
	// - functions capturing any options that need to be set on a socket across different states
	// - currently only implementing pre-bind options
	//
	int SetPreBindOptions(SOCKET socket, const wil::network::socket_address& localAddress) noexcept
	{
		ctsConfigInitOnce();

		if (g_configSettings->OutgoingIfIndex > 0)
		{
			constexpr int optLength{ sizeof(g_configSettings->OutgoingIfIndex) };

			if (localAddress.family() == AF_INET)
			{
				// Interface index is in network byte order for IPPROTO_IP.
				const DWORD optionValue = htonl(g_configSettings->OutgoingIfIndex);
				if (setsockopt(
					socket,
					IPPROTO_IP, // level
					IP_UNICAST_IF,
					reinterpret_cast<const char*>(&optionValue),
					optLength) != 0)
				{
					const auto gle = WSAGetLastError();
					PrintErrorIfFailed("setsockopt(IP_UNICAST_IF)", gle);
					return gle;
				}
			}
			else
			{
				// Interface index is in host byte order for IPPROTO_IPV6.
				if (setsockopt(
					socket,
					IPPROTO_IPV6, // level
					IPV6_UNICAST_IF,
					reinterpret_cast<const char*>(&g_configSettings->OutgoingIfIndex),
					optLength) != 0)
				{
					const auto gle = WSAGetLastError();
					PrintErrorIfFailed("setsockopt(IPV6_UNICAST_IF)", gle);
					return gle;
				}
			}
		}

		//
		// if the user specified bind addresses, enable SO_PORT_SCALABILITY
		// - this will allow each unique IP address the full range of ephemeral ports
		// this option is not available when just binding to INET_ANY (making an ephemeral bind)
		// this option is also not used if the user is binding to an explicit port #
		// - since the port scalability rules no longer apply
		//
		// these only are applicable for outgoing connections
		//
		if (ProtocolType::TCP == g_configSettings->Protocol && !IsListening())
		{
			if (g_configSettings->Options & ReuseUnicastPort)
			{
				// the admin configured the system to use this socket option
				// it is not compatible with SO_PORT_SCALABILITY
				constexpr DWORD optValue{ 1 }; // BOOL
				constexpr int optLength{ sizeof(optValue) };
#ifndef SO_REUSE_UNICASTPORT
#define SO_REUSE_UNICASTPORT (SO_PORT_SCALABILITY + 1)
#endif
				if (setsockopt(
					socket,
					SOL_SOCKET, // level
					SO_REUSE_UNICASTPORT,
					reinterpret_cast<const char*>(&optValue),
					optLength) != 0)
				{
					const auto gle = WSAGetLastError();
					PrintErrorIfFailed("setsockopt(SO_REUSE_UNICASTPORT)", gle);
					return gle;
				}
			}
			else if (localAddress.address_type() != NlatUnspecified && localAddress.port() == 0)
			{
				constexpr DWORD optValue{ 1 }; // BOOL
				constexpr int optLength{ sizeof(optValue) };

				if (setsockopt(
					socket,
					SOL_SOCKET, // level
					SO_PORT_SCALABILITY,
					reinterpret_cast<const char*>(&optValue),
					optLength) != 0)
				{
					const auto gle = WSAGetLastError();
					PrintErrorIfFailed("setsockopt(SO_PORT_SCALABILITY)", gle);
					return gle;
				}
			}
		}

		if (g_configSettings->Options & LoopbackFastPath)
		{
			DWORD inValue{ 1 };
			DWORD bytesReturned{};

			if (WSAIoctl(
				socket,
				SIO_LOOPBACK_FAST_PATH,
				&inValue, sizeof(inValue),
				nullptr, 0,
				&bytesReturned,
				nullptr,
				nullptr) != 0)
			{
				const auto gle = WSAGetLastError();
				PrintErrorIfFailed("WSAIoctl(SIO_LOOPBACK_FAST_PATH)", gle);
				return gle;
			}
		}

		if (g_configSettings->KeepAliveValue > 0)
		{
			tcp_keepalive keepaliveValues{};
			keepaliveValues.onoff = 1;
			keepaliveValues.keepalivetime = g_configSettings->KeepAliveValue;
			keepaliveValues.keepaliveinterval = 1000; // continue to default to 1 second

			DWORD bytesReturned{};
			if (WSAIoctl(
				socket,
				SIO_KEEPALIVE_VALS, // control code
				&keepaliveValues, sizeof(keepaliveValues), // in params
				nullptr, 0, // out params
				&bytesReturned,
				nullptr,
				nullptr) != 0)
			{
				const auto gle = WSAGetLastError();
				PrintErrorIfFailed("WSAIoctl(SIO_KEEPALIVE_VALS)", gle);
				return gle;
			}
		}
		else if (g_configSettings->Options & KeepAlive)
		{
			constexpr DWORD optValue{ 1 };
			constexpr int optLength{ sizeof(optValue) };

			if (setsockopt(
				socket,
				SOL_SOCKET, // level
				SO_KEEPALIVE,
				reinterpret_cast<const char*>(&optValue),
				optLength) != 0)
			{
				const auto gle = WSAGetLastError();
				PrintErrorIfFailed("setsockopt(SO_KEEPALIVE)", gle);
				return gle;
			}
		}

		if (g_configSettings->Options & SetRecvBuf)
		{
			const auto recvBuff = g_configSettings->RecvBufValue;
			if (setsockopt(
				socket,
				SOL_SOCKET,
				SO_RCVBUF,
				reinterpret_cast<const char*>(&recvBuff),
				sizeof(recvBuff)) != 0)
			{
				const auto gle = WSAGetLastError();
				PrintErrorIfFailed("setsockopt(SO_RCVBUF)", gle);
				return gle;
			}
		}

		if (g_configSettings->Options & SetSendBuf)
		{
			const auto sendBuff = g_configSettings->SendBufValue;
			if (setsockopt(
				socket,
				SOL_SOCKET,
				SO_SNDBUF,
				reinterpret_cast<const char*>(&sendBuff),
				sizeof(sendBuff)) != 0)
			{
				const auto gle = WSAGetLastError();
				PrintErrorIfFailed("setsockopt(SO_SNDBUF)", gle);
				return gle;
			}
		}

		if (g_configSettings->Options & NonBlockingIo)
		{
			u_long enableNonBlocking = 1;
			if (ioctlsocket(socket, FIONBIO, &enableNonBlocking) != 0)
			{
				const auto gle = WSAGetLastError();
				PrintErrorIfFailed("ioctlsocket(FIONBIO)", gle);
				return gle;
			}
		}

		if (g_configSettings->Options & EnableCircularQueueing)
		{
			DWORD bytesReturned{};
			const auto error = WSAIoctl(
				socket,
				SIO_ENABLE_CIRCULAR_QUEUEING,
				nullptr, 0, // in buffer
				nullptr, 0, // out buffer
				&bytesReturned,
				nullptr,
				nullptr);
			if (error != 0)
			{
				const auto gle = WSAGetLastError();
				PrintErrorIfFailed("WSAIoctl(SIO_ENABLE_CIRCULAR_QUEUEING)", gle);
				return gle;
			}
		}

		if (g_configSettings->Options & HandleInlineIocp)
		{

			if (!SetFileCompletionNotificationModes(
				reinterpret_cast<HANDLE>(socket), // NOLINT(performance-no-int-to-ptr)
				FILE_SKIP_COMPLETION_PORT_ON_SUCCESS))
			{
				const auto gle = GetLastError();
				PrintErrorIfFailed("SetFileCompletionNotificationModes(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)", gle);
				return static_cast<int>(gle);
			}
		}

		return NO_ERROR;
	}

	////////////////////////////////////////////////////////////////////////////////////////////////////
	///
	/// SetPostConnectOptions
	/// - functions capturing any options that need to be set once connected
	///
	////////////////////////////////////////////////////////////////////////////////////////////////////
	int SetPostConnectOptions(SOCKET socket, const wil::network::socket_address& remoteAddress) noexcept
	{
		ctsConfigInitOnce();

		if (g_qosHandle)
		{
			// attempt to assign the DSCP value to this socket
			auto destinationAddress{ remoteAddress };

			QOS_FLOWID flowID{ 0 };
			if (!QOSAddSocketToFlow(
				g_qosHandle.get(),
				socket,
				destinationAddress.sockaddr(),
				QOSTrafficTypeBestEffort,
				0,
				&flowID))
			{
				const auto gle = GetLastError();
				PrintErrorIfFailed("QOSAddSocketToFlow(QOSTrafficTypeBestEffort)", gle);
			}
			else
			{
				if (!QOSSetFlow(
					g_qosHandle.get(),
					flowID,
					QOSSetOutgoingDSCPValue,
					sizeof(DWORD),
					&g_qosDscpValue,
					0,
					nullptr))
				{
					const auto gle = GetLastError();
					PrintErrorIfFailed("QOSSetFlow(QOSSetOutgoingDSCPValue)", gle);
				}
			}
		}

		return NO_ERROR;
	}

	//
	// PrintSettings
	// - public function to write out to the console applied settings
	//
	void PrintSettings()
	{
		ctsConfigInitOnce();

		wstring settingString(
			L"  Configured Settings  \n"
			L"-----------------------\n");

		settingString.append(L"\tProtocol: ");
		switch (g_configSettings->Protocol)
		{
		case ProtocolType::TCP:
			settingString.append(L"TCP");
			break;
		case ProtocolType::UDP:
			settingString.append(L"UDP");
			break;

		case ProtocolType::NoProtocolSet:
			[[fallthrough]];
		default:
			FAIL_FAST_MSG("Unexpected Settings Protocol");
		}
		settingString.append(L"\n");

		settingString.append(L"\tOptions:");
		if (NoOptionSet == g_configSettings->Options && 0 == g_configSettings->KeepAliveValue)
		{
			settingString.append(L" None");
		}
		else
		{
			if (g_configSettings->Options & LoopbackFastPath)
			{
				settingString.append(L" TCPFastPath");
			}
			if (g_configSettings->KeepAliveValue > 0)
			{
				settingString.append(L" KeepAlive (");
				settingString.append(std::to_wstring(g_configSettings->KeepAliveValue));
				settingString.append(L")");
			}
			else if (g_configSettings->Options & KeepAlive)
			{
				settingString.append(L" KeepAlive");
			}
			if (g_configSettings->Options & NonBlockingIo)
			{
				settingString.append(L" NonBlockingIO");
			}
			if (g_configSettings->Options & HandleInlineIocp)
			{
				settingString.append(L" InlineIOCP");
			}
			if (g_configSettings->Options & ReuseUnicastPort)
			{
				settingString.append(L" ReuseUnicastPort");
			}
			if (g_configSettings->Options & PortScalability)
			{
				settingString.append(L" PortScalability");
			}
			if (g_configSettings->Options & SetRecvBuf)
			{
				settingString.append(wil::str_printf<std::wstring>(L" SO_RCVBUF(%lu)", g_configSettings->RecvBufValue));
			}
			if (g_configSettings->Options & SetSendBuf)
			{
				settingString.append(wil::str_printf<std::wstring>(L" SO_SNDBUF(%lu)", g_configSettings->SendBufValue));
			}
			if (g_configSettings->Options & MsgWaitAll)
			{
				settingString.append(L" MsgWaitAll");
			}
		}
		settingString.append(L"\n");

		if (g_configSettings->Workarounds != NoWorkaroundSet)
		{
			wstring workarounds;
			if (WI_IsFlagSet(g_configSettings->Workarounds, AfdRioCloseHang))
			{
				if (!workarounds.empty())
				{
					workarounds.append(L", ");
				}
				workarounds.append(L"AfdRioCloseHang");
			}
			settingString.append(L"\tWorkarounds: ");
			settingString.append(workarounds);
			settingString.append(L"\n");
		}

		settingString.append(wil::str_printf<std::wstring>(L"\tIO function: %ws\n", g_ioFunctionName));

		settingString.append(L"\tIoPattern: ");
		switch (g_configSettings->IoPattern)
		{
		case IoPatternType::Pull:
			settingString.append(L"Pull <TCP client recv/server send>\n");
			break;
		case IoPatternType::Push:
			settingString.append(L"Push <TCP client send/server recv>\n");
			break;
		case IoPatternType::PushPull:
			settingString.append(L"PushPull <TCP client/server alternate send/recv>\n");
			settingString.append(wil::str_printf<std::wstring>(L"\t\tPushBytes: %lu\n", g_configSettings->PushBytes));
			settingString.append(wil::str_printf<std::wstring>(L"\t\tPullBytes: %lu\n", g_configSettings->PullBytes));
			break;
		case IoPatternType::Duplex:
			settingString.append(L"Duplex <TCP client/server both sending and receiving>\n");
			break;
		case IoPatternType::MediaStream:
			settingString.append(L"MediaStream <UDP controlled stream from server to client>\n");
			break;

		case IoPatternType::NoIoSet:
			[[fallthrough]];
		default:
			FAIL_FAST_MSG("Unexpected Settings IoPattern");
		}

		settingString.append(wil::str_printf<std::wstring>(
			L"\tPatternEngine: %ws\n",
			PatternEngineType::Template == g_configSettings->PatternEngine ? L"template" : L"legacy"));
		if (PatternEngineType::Template == g_configSettings->PatternEngine && ProtocolType::TCP == g_configSettings->Protocol)
		{
			const auto& listeners = g_configSettings->ListenAddresses;
			const bool hasCompatibility = ranges::any_of(listeners, [](const auto& endpoint) { return !endpoint.RequireAck; });
			const bool hasAck = ranges::any_of(listeners, &ListenEndpoint::RequireAck);
			settingString.append(wil::str_printf<std::wstring>(
				L"\tCompletionMode: %ws\n",
				hasCompatibility ? (hasAck ? L"mixed" : L"compatibility") : L"ack"));
		}

		settingString.append(wil::str_printf<std::wstring>(L"\tPrePostRecvs: %u\n", g_configSettings->PrePostRecvs));
		if (ProtocolType::TCP == g_configSettings->Protocol && g_configSettings->PrePostRecvs > 1)
		{
			const uint64_t maxBufferSize = g_bufferSizeHigh > 0 ? g_bufferSizeHigh : g_bufferSizeLow;
			const bool templateEngine = PatternEngineType::Template == g_configSettings->PatternEngine;
			const bool verifyData = g_configSettings->ShouldVerifyBuffers;
			const bool waitAll = (g_configSettings->Options & MsgWaitAll) != 0;
			// queued verification holds out-of-order receives; this is the allocation's own computation (ctsIoPatternReceivePoolSlots)
			const bool holdsReceives = templateEngine && verifyData && !waitAll;
			// the Pattern policy's receive-slot count (ctsIOPatternPatternPolicy.hpp InitialReceiveSlotCount):
			// the stream-sending side (Push client, Pull server) posts no receives, PushPull posts 1
			uint32_t postingSlots = g_configSettings->PrePostRecvs;
			if (templateEngine)
			{
				const bool listening = IsListening();
				if (IoPatternType::PushPull == g_configSettings->IoPattern)
				{
					postingSlots = 1;
				}
				else if ((IoPatternType::Push == g_configSettings->IoPattern && !listening) ||
						 (IoPatternType::Pull == g_configSettings->IoPattern && listening))
				{
					postingSlots = 0;
				}
			}
			const uint64_t receiveBytes =
				maxBufferSize * ctsIoPatternReceivePoolSlots(postingSlots, holdsReceives);
			const wchar_t* formula = L"max buffer size x PrePostRecvs";
			const wchar_t* policy = L"legacy engine (one receive verified at a time)";
			if (templateEngine)
			{
				if (!verifyData)
				{
					policy = L"template engine, no data verification";
				}
				else if (waitAll)
				{
					policy = L"template engine, MsgWaitAll verification (each receive verified at completion)";
				}
				else
				{
					formula = L"max buffer size x PrePostRecvs x 2: -Verify:data with MsgWaitAll off";
					policy = g_msgWaitAllDefaultedOff
						? L"template engine, queued verification (out-of-order receives held until verified) "
						  L"(MsgWaitAll defaulted off: ReadFile cannot pass MSG_WAITALL)"
						: L"template engine, queued verification (out-of-order receives held until verified)";
				}
			}
			settingString.append(wil::str_printf<std::wstring>(
				L"\t\treceive buffers per connection: %llu bytes (= %ws)\n\t\tverification policy: %ws\n",
				receiveBytes, formula, policy));
		}

		if (g_configSettings->PrePostSends > 0)
		{
			settingString.
				append(wil::str_printf<std::wstring>(L"\tPrePostSends: %u\n", g_configSettings->PrePostSends));
		}
		else
		{
			settingString.append(wil::str_printf<std::wstring>(L"\tPrePostSends: Following Ideal Send Backlog\n"));
		}

		settingString.append(
			wil::str_printf<std::wstring>(
				L"\tLevel of verification: %ws\n",
				g_configSettings->ShouldVerifyBuffers ? L"Connections & Data" : L"Connections"));

		settingString.append(wil::str_printf<std::wstring>(L"\tPort: %u\n", g_configSettings->Port));

		if (0 == g_bufferSizeHigh)
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tBuffer used for each IO request: %u [0x%lx] bytes\n",
					g_bufferSizeLow, g_bufferSizeLow));
		}
		else
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tBuffer used for each IO request: [%u, %u] bytes\n",
					g_bufferSizeLow, g_bufferSizeHigh));
		}

		if (0 == g_transferSizeHigh)
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tTotal transfer per connection: %llu bytes\n",
					g_transferSizeLow));
		}
		else
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tTotal transfer per connection: [%llu, %llu] bytes\n",
					g_transferSizeLow, g_transferSizeHigh));
		}

		if (ProtocolType::UDP == g_configSettings->Protocol)
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\t\tUDP Stream BitsPerSecond: %lld bits per second\n",
					g_mediaStreamSettings.BitsPerSecond));
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\t\tUDP Stream FrameRate: %lu frames per second\n",
					g_mediaStreamSettings.FramesPerSecond));

			if (g_mediaStreamSettings.BufferDepthSeconds > 0)
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\t\tUDP Stream BufferDepth: %lu seconds\n",
						g_mediaStreamSettings.BufferDepthSeconds));
			}

			settingString.append(
				wil::str_printf<std::wstring>(
					L"\t\tUDP Stream StreamLength: %lu seconds (%lu frames)\n",
					g_mediaStreamSettings.StreamLengthSeconds,
					g_mediaStreamSettings.StreamLengthFrames));
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\t\tUDP Stream FrameSize: %lu bytes\n",
					g_mediaStreamSettings.FrameSizeBytes));
		}

		if (ProtocolType::TCP == g_configSettings->Protocol && g_rateLimitLow > 0)
		{
			if (0 == g_rateLimitHigh)
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tSending throughput rate limited down to %lld bytes/second\n",
						g_rateLimitLow));
			}
			else
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tSending throughput rate limited down to a range of [%lld, %lld] bytes/second\n",
						g_rateLimitLow, g_rateLimitHigh));
			}
		}

		if (g_compartmentId != NET_IF_COMPARTMENT_ID_UNSPECIFIED)
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tIP Compartment: %u\n", g_compartmentId));
		}

		if (g_qosHandle)
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tSetting QOS DSCP Value: %u\n", g_qosDscpValue));
		}

		if (!g_configSettings->ListenAddresses.empty())
		{
			settingString.append(L"\tAccepting connections on addresses:\n");
			wil::network::socket_address_wstring address{};
			for (const auto& endpoint : g_configSettings->ListenAddresses)
			{
				if (SUCCEEDED(endpoint.Address.format_complete_address_nothrow(address)))
				{
					settingString.append(L"\t\t");
					settingString.append(address);
					if (PatternEngineType::Template == g_configSettings->PatternEngine)
					{
						settingString.append(endpoint.RequireAck ? L" (ack)" : L" (compatibility)");
					}
					settingString.append(L"\n");
				}
			}
		}
		else
		{
			if (g_configSettings->OutgoingIfIndex > 0)
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tInterfaceIndex: %u\n", g_configSettings->OutgoingIfIndex));
			}

			settingString.append(L"\tConnecting out to addresses:\n");
			wil::network::socket_address_wstring address{};
			for (const auto& addr : g_configSettings->TargetAddresses)
			{
				if (SUCCEEDED(addr.format_complete_address_nothrow(address)))
				{
					settingString.append(L"\t\t");
					settingString.append(address);
					settingString.append(L"\n");
				}
			}

			settingString.append(L"\tBinding to local addresses for outgoing connections:\n");
			for (const auto& addr : g_configSettings->BindAddresses)
			{
				if (SUCCEEDED(addr.format_complete_address_nothrow(address)))
				{
					settingString.append(L"\t\t");
					settingString.append(address);
					settingString.append(L"\n");
				}
			}

			if (g_configSettings->LocalPortLow != 0)
			{
				if (0 == g_configSettings->LocalPortHigh)
				{
					settingString.append(
						wil::str_printf<std::wstring>(
							L"\tUsing local port for outgoing connections: %u\n",
							g_configSettings->LocalPortLow));
				}
				else
				{
					settingString.append(
						wil::str_printf<std::wstring>(
							L"\tUsing local port for outgoing connections: [%u, %u]\n",
							g_configSettings->LocalPortLow, g_configSettings->LocalPortHigh));
				}
			}

			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tConnection limit (maximum established connections): %u [0x%lx]\n",
					g_configSettings->ConnectionLimit,
					g_configSettings->ConnectionLimit));
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tConnection throttling rate (maximum pended connection attempts): %u [0x%lx]\n",
					g_configSettings->ConnectionThrottleLimit,
					g_configSettings->ConnectionThrottleLimit));
		}
		// calculate total connections
		if (g_configSettings->AcceptFunction)
		{
			if (g_configSettings->ServerExitLimit > MAXLONG)
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tServer-accepted connections before exit : 0x%llx\n",
						g_configSettings->ServerExitLimit));
			}
			else
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tServer-accepted connections before exit : %llu [0x%llx]\n",
						g_configSettings->ServerExitLimit,
						g_configSettings->ServerExitLimit));
			}
		}
		else
		{
			uint64_t totalConnections{};
			if (g_configSettings->Iterations == MAXULONGLONG)
			{
				totalConnections = MAXULONGLONG;
			}
			else
			{
				totalConnections = g_configSettings->Iterations * g_configSettings->ConnectionLimit;
			}
			if (totalConnections > MAXLONG)
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tTotal outgoing connections before exit (iterations * concurrent connections) : 0x%llx\n",
						totalConnections));
			}
			else
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tTotal outgoing connections before exit (iterations * concurrent connections) : %llu [0x%llx]\n",
						totalConnections,
						totalConnections));
			}
		}

		if (g_configSettings->TimeLimit > 0)
		{
			if (g_configSettings->TimeLimitHigh > 0)
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tTime limit: %u ms (range [%u, %u] ms)\n",
						g_configSettings->TimeLimit,
						g_configSettings->TimeLimitLow,
						g_configSettings->TimeLimitHigh));
			}
			else
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tTime limit: %u ms\n",
						g_configSettings->TimeLimit));
			}
		}

		if (g_configSettings->RudeExit > 0)
		{
			if (g_configSettings->RudeExitHigh > 0)
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tRude exit: %u ms (range [%u, %u] ms)\n",
						g_configSettings->RudeExit,
						g_configSettings->RudeExitLow,
						g_configSettings->RudeExitHigh));
			}
			else
			{
				settingString.append(
					wil::str_printf<std::wstring>(
						L"\tRude exit: %u ms\n",
						g_configSettings->RudeExit));
			}
		}

		if (g_configSettings->CpuGroupId)
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tAffinitized to all CPU IDs on CPU Group %lu\n",
					g_configSettings->CpuGroupId.value()));
		}

		if (g_configSettings->EnableRecvSharding)
		{
			settingString.append(
				wil::str_printf<std::wstring>(
					L"\tReceive sharding is enabled (will affinitize receives to RSS)\n"
					L"\t\tShardCount: %u\n"
					L"\t\tShardWorkerCount: %u\n"
					L"\t\tShardAffinityPolicy: %u\n"
					L"\t\tIocpBatchSize: %u\n",
					g_configSettings->ShardCount,
					g_configSettings->ShardWorkerCount,
					static_cast<uint32_t>(g_configSettings->ShardAffinityPolicy),
					g_configSettings->IocpBatchSize));
		}

		settingString.append(L"\n");

		// immediately print the legend once we know the status info object
		switch (g_consoleVerbosity)
		{
			// case 0: // nothing
		case 1: // status updates
		case 2: // error info + status updates
		case 3: // connection info
		case 4: // connection info + error info
		case 5: // connection info + error info + status updates
		case 6: // above + debug info
		default:
		{
			(void)fwprintf_s(stdout, L"%ws", settingString.c_str());
		}
		}

		// must manually convert all carriage returns to file-friendly carriage return/line feed
		if (g_connectionLogger && !g_connectionLogger->IsCsvFormat())
		{
			g_connectionLogger->LogMessage(
				ctString::replace_all_copy(settingString, L"\n", L"\r\n").c_str());
		}
	}

	SOCKET CreateSocket(int af, int type, int protocol, DWORD dwFlags)
	{
		auto oldCompartmentId = NET_IF_COMPARTMENT_ID_UNSPECIFIED;
		auto bCompartmentIdSet = false;

		// g_compartmentId is resolved during startup when the user specifies -Compartment
		if (g_compartmentId != NET_IF_COMPARTMENT_ID_UNSPECIFIED)
		{
			oldCompartmentId = GetCurrentThreadCompartmentId();
			if (oldCompartmentId != g_compartmentId)
			{
				const auto error = SetCurrentThreadCompartmentId(g_compartmentId);
				if (error != NO_ERROR)
				{
					PrintErrorInfo(wil::str_printf<std::wstring>(
						L"SetCurrentThreadCompartmentId for ID %u failed err %u", g_compartmentId, error).c_str());
				}
				else
				{
					bCompartmentIdSet = true;
				}
			}
		}

		const auto socket = ::WSASocket(af, type, protocol, nullptr, 0, dwFlags);
		const auto wsaError = WSAGetLastError();

		if (bCompartmentIdSet)
		{
			const auto error = SetCurrentThreadCompartmentId(oldCompartmentId);
			if (error != NO_ERROR)
			{
				PrintErrorInfo(wil::str_printf<std::wstring>(
					L"SetCurrentThreadCompartmentId for ID %u failed err %u",
					oldCompartmentId, error).c_str());
			}
		}

		if (INVALID_SOCKET == socket)
		{
			THROW_WIN32_MSG(wsaError, "WSASocket");
		}

		return socket;
	}

	bool ShutdownCalled() noexcept
	{
		return g_processStatus.load(std::memory_order_acquire) != ExitProcessType::Running;
	}

	uint32_t ConsoleVerbosity() noexcept
	{
		return g_consoleVerbosity;
	}
} // namespace ctsTraffic
