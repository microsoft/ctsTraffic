/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/
#pragma once
// ReSharper disable CppInconsistentNaming
// ReSharper disable CppClangTidyCppcoreguidelinesMacroUsage
// ReSharper disable CppClangTidyClangDiagnosticGnuZeroVariadicMacroArguments

// cpp headers
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
#include <ctCpuAffinity.hpp>
#include <ctTimer.hpp>
// wil headers always included last
#include <wil/stl.h>
#include <wil/resource.h>
#include <wil/network.h>
//
// ** NOTE ** cannot include local project cts headers to avoid circular references
// - except for ctsStatistics.hpp
// - this header *can* be included here because it does not include any cts* headers
//

#include "ctsStatistics.hpp"

namespace ctsTraffic
{
    //
    // Forward declaring ctsSocket project headers cannot be included due to circular references
    //
    // In the ctsTraffic namespace, typedef for all function types
    // - function pointers, functors, lambdas, etc.
    //
    class ctsSocket;

    struct ctsSocketFunctor
    {
        using InvokeFn = std::move_only_function<void(std::weak_ptr<ctsSocket>) const noexcept>;
        using InitFn = std::move_only_function<DWORD() const noexcept>;
        using ShutdownFn = std::move_only_function<void() const noexcept>;

        struct Lifecycle // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
        {
            InitFn Initialize;
            ShutdownFn Shutdown;
            bool Started = false;
        };

        ctsSocketFunctor() noexcept = default;
        ctsSocketFunctor(std::nullptr_t) noexcept {}
        ctsSocketFunctor(const ctsSocketFunctor&) noexcept = default;
        ctsSocketFunctor& operator=(const ctsSocketFunctor&) noexcept = default;
        ctsSocketFunctor(ctsSocketFunctor&&) noexcept = default;
        ctsSocketFunctor& operator=(ctsSocketFunctor&&) noexcept = default;
        ~ctsSocketFunctor() noexcept = default;

        ctsSocketFunctor& operator=(std::nullptr_t) noexcept
        {
            m_invoke.reset();
            m_lifecycle.reset();
            return *this;
        }

        template <typename F,
            typename = std::enable_if_t<
                !std::is_same_v<std::decay_t<F>, ctsSocketFunctor> &&
                !std::is_same_v<std::decay_t<F>, std::nullptr_t> &&
                std::is_constructible_v<InvokeFn, F>>>
        ctsSocketFunctor(F&& fn)
        {
            InvokeFn invoke(std::forward<F>(fn));
            if (invoke)
            {
                m_invoke = std::make_shared<const InvokeFn>(std::move(invoke));
            }
        }

        ctsSocketFunctor(InvokeFn invoke, InitFn initialize, ShutdownFn shutdown)
        {
            if (invoke)
            {
                m_invoke = std::make_shared<const InvokeFn>(std::move(invoke));
            }
            if (initialize || shutdown)
            {
                m_lifecycle = std::make_shared<Lifecycle>(Lifecycle{.Initialize = std::move(initialize), .Shutdown = std::move(shutdown), .Started = false});
            }
        }

        [[nodiscard]] DWORD Start() const noexcept
        {
            if (!m_lifecycle || m_lifecycle->Started)
            {
                return NO_ERROR;
            }
            if (m_lifecycle->Initialize)
            {
                const DWORD error = m_lifecycle->Initialize();
                if (error != NO_ERROR)
                {
                    return error;
                }
            }
            m_lifecycle->Started = true;
            return NO_ERROR;
        }

        void Stop() const noexcept
        {
            if (!m_lifecycle || !m_lifecycle->Started)
            {
                return;
            }
            m_lifecycle->Started = false;
            if (m_lifecycle->Shutdown)
            {
                m_lifecycle->Shutdown();
            }
        }

        void operator()(std::weak_ptr<ctsSocket> socket) const noexcept
        {
            CTS_FAIL_FAST_IF_MSG(!m_invoke, "ctsSocketFunctor invoked while empty");
            (*m_invoke)(std::move(socket));
        }

        explicit operator bool() const noexcept
        {
            return static_cast<bool>(m_invoke);
        }

        friend bool operator==(const ctsSocketFunctor& lhs, std::nullptr_t) noexcept
        {
            return !lhs.m_invoke;
        }

        friend bool operator==(std::nullptr_t, const ctsSocketFunctor& rhs) noexcept
        {
            return !rhs.m_invoke;
        }

        friend bool operator!=(const ctsSocketFunctor& lhs, std::nullptr_t) noexcept
        {
            return static_cast<bool>(lhs.m_invoke);
        }

        friend bool operator!=(std::nullptr_t, const ctsSocketFunctor& rhs) noexcept
        {
            return static_cast<bool>(rhs.m_invoke);
        }

    private:
        std::shared_ptr<const InvokeFn> m_invoke;
        std::shared_ptr<Lifecycle> m_lifecycle;
    };

    static_assert(std::is_copy_constructible_v<ctsSocketFunctor>);
    static_assert(std::is_copy_assignable_v<ctsSocketFunctor>);
    static_assert(std::is_nothrow_invocable_r_v<void, const ctsSocketFunctor&, std::weak_ptr<ctsSocket>>);
    static_assert(!std::is_constructible_v<ctsSocketFunctor, void(*)(std::weak_ptr<ctsSocket>)>);
    static_assert(!std::is_constructible_v<ctsSocketFunctor::InvokeFn, void(*)(std::weak_ptr<ctsSocket>)>);
    static_assert(!std::is_constructible_v<ctsSocketFunctor::InitFn, DWORD(*)()>);
    static_assert(!std::is_constructible_v<ctsSocketFunctor::InitFn, void(*)() noexcept>);
    static_assert(!std::is_constructible_v<ctsSocketFunctor::ShutdownFn, void(*)()>);

    using ctsSocketFunction = ctsSocketFunctor;

    namespace ctsConfig
    {
        //
        // Declaring enum types in the ctsConfig namespace
        // - to be referenced by ctsConfig functions
        //
        enum class ExitProcessType : std::uint8_t
        {
            Running,
            Normal,
            Rude
        };

        enum class ProtocolType : std::uint8_t
        {
            NoProtocolSet,
            TCP,
            UDP
        };

        enum class TcpShutdownType : std::uint8_t
        {
            NoShutdownOptionSet,
            GracefulShutdown,
            HardShutdown,
            Random
        };

        enum class IoPatternType : std::uint8_t
        {
            NoIoSet,
            Push,
            Pull,
            PushPull,
            Duplex,
            MediaStream
        };

        // which IO pattern engine implements the IoPatternType (-PatternEngine)
        enum class PatternEngineType : std::uint8_t
        {
            Legacy,
            Template
        };

        struct ListenEndpoint // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
        {
            wil::network::socket_address Address;
            bool RequireAck = true;
        };

        enum class AffinityPolicy : std::uint8_t
        {
            PerCpu,
            PerGroup,
            RssAligned,
            Manual
        };

        enum class StatusFormatting : std::uint8_t
        {
            NoFormattingSet,
            ClearText,
            Csv,
            ConsoleOutput
        };

        // cannot be an enum class and have the below operator overloads work correctly
        enum OptionType : std::uint16_t
        {
            NoOptionSet = 0x0000,
            LoopbackFastPath = 0x0001,
            KeepAlive = 0x0002,
            NonBlockingIo = 0x0004,
            HandleInlineIocp = 0x0008,
            ReuseUnicastPort = 0x0010,
            SetRecvBuf = 0x0020,
            SetSendBuf = 0x0040,
            EnableCircularQueueing = 0x0080,
            MsgWaitAll = 0x0100,
            PortScalability = 0x0200
            // next enum  = 0x0400
        };

        //
        // custom operators for the OptionType enum (since it's to be used as a bitmask)
        //

        // OR
        inline OptionType operator|(const OptionType& lhs, const OptionType& rhs) noexcept
        {
            return static_cast<OptionType>(static_cast<uint32_t>(lhs) | static_cast<uint32_t>(rhs));
        }

        inline OptionType& operator|=(OptionType& lhs, const OptionType& rhs) noexcept
        {
            lhs = lhs | rhs;
            return lhs;
        }

        // AND
        inline OptionType operator&(const OptionType& lhs, const OptionType& rhs) noexcept
        {
            return static_cast<OptionType>(static_cast<uint32_t>(lhs) & static_cast<uint32_t>(rhs));
        }

        inline OptionType& operator&=(OptionType& lhs, const OptionType& rhs) noexcept
        {
            lhs = lhs & rhs;
            return lhs;
        }

        // XOR
        inline OptionType operator^(const OptionType& lhs, const OptionType& rhs) noexcept
        {
            return static_cast<OptionType>(static_cast<uint32_t>(lhs) ^ static_cast<uint32_t>(rhs));
        }

        inline OptionType& operator^=(OptionType& lhs, const OptionType& rhs) noexcept
        {
            lhs = lhs ^ rhs;
            return lhs;
        }

        // NOT
        inline OptionType operator~(const OptionType& lhs) noexcept
        {
            return static_cast<OptionType>(~static_cast<uint32_t>(lhs));
        }

        // cannot be an enum class and have the below operator overloads work correctly
        enum WorkaroundType : std::uint32_t
        {
            NoWorkaroundSet = 0x00000000,
            AfdRioCloseHang = 0x00000001
            // next enum    = 0x00000002
        };

        //
        // custom operators for the WorkaroundType enum (since it's to be used as a bitmask)
        //

        // OR
        inline WorkaroundType operator|(const WorkaroundType& lhs, const WorkaroundType& rhs) noexcept
        {
            return static_cast<WorkaroundType>(static_cast<uint32_t>(lhs) | static_cast<uint32_t>(rhs));
        }

        inline WorkaroundType& operator|=(WorkaroundType& lhs, const WorkaroundType& rhs) noexcept
        {
            lhs = lhs | rhs;
            return lhs;
        }

        // AND
        inline WorkaroundType operator&(const WorkaroundType& lhs, const WorkaroundType& rhs) noexcept
        {
            return static_cast<WorkaroundType>(static_cast<uint32_t>(lhs) & static_cast<uint32_t>(rhs));
        }

        inline WorkaroundType& operator&=(WorkaroundType& lhs, const WorkaroundType& rhs) noexcept
        {
            lhs = lhs & rhs;
            return lhs;
        }

        // XOR
        inline WorkaroundType operator^(const WorkaroundType& lhs, const WorkaroundType& rhs) noexcept
        {
            return static_cast<WorkaroundType>(static_cast<uint32_t>(lhs) ^ static_cast<uint32_t>(rhs));
        }

        inline WorkaroundType& operator^=(WorkaroundType& lhs, const WorkaroundType& rhs) noexcept
        {
            lhs = lhs ^ rhs;
            return lhs;
        }

        // NOT
        inline WorkaroundType operator~(const WorkaroundType& lhs) noexcept
        {
            return static_cast<WorkaroundType>(~static_cast<uint32_t>(lhs));
        }

        //
        // Members within the ctsConfig namespace that can be accessed anywhere within ctsTraffic
        //
        // Preconditions: argv[0..argc-1] contains program name + CLI options; safe across repeated
        // epochs in unit tests.
        // Postconditions: resets g_processStatus to Running, clears prior-epoch QoS and range bounds
        // (g_bufferSizeLow/High, g_transferSizeLow/High, g_rateLimitLow/High) to clean defaults,
        // creates/reuses and resets g_ctrlCEvent (rolling back handles allocated this epoch if any
        // parse/setup step throws), and returns false if usage/help was printed.
        // Epoch model: ctsTraffic.exe runs exactly ONE epoch per process (Startup ... Cleanup, then exit).
        // Repeated Startup()/Cleanup() in one process is a unit-test-only pattern and is NOT a full reset:
        // g_configSettings is created once per process (INIT_ONCE) and only the globals listed above are
        // reset. Fields that parsing appends to or conditionally sets (e.g., ListenAddresses,
        // Accept/Create/ClosingFunction, SocketFlags such as WSA_FLAG_REGISTERED_IO, Options,
        // g_mediaStreamSettings.FrameSizeBytes) carry over; multi-epoch tests must reset them explicitly.
        bool Startup(int argc, _In_reads_(argc) const wchar_t** argv);
        // Preconditions: call after Startup(); idempotent while already registered.
        // Postconditions: resets g_ctrlHandlerRundown and installs CtrlRoutineHandler via
        // SetConsoleCtrlHandler(..., TRUE) (shuts down rundown and throws on Win32 failure).
        // Limitation: Win32 SetConsoleCtrlHandler(..., FALSE) in Cleanup() does not synchronously
        // drain a kernel-dispatched console-control thread that has not yet entered CtrlRoutineHandler;
        // re-registering in-process reopens g_ctrlHandlerRundown and cannot rule out such a late thread.
        void RegisterConsoleCtrlHandler();
        // Signal-only teardown notification (safe from CtrlRoutineHandler):
        // - Postconditions: under g_shutdownLock, updates g_processStatus (never downgrading Rude)
        //   and signals CtrlCHandle via SetEvent. NEVER closes CtrlCHandle or g_qosHandle (active
        //   waiters/sockets may still use them; handle release belongs strictly to Cleanup()).
        void Shutdown(ExitProcessType type) noexcept;
        // Preconditions: call only after ctsSocketBroker, all sockets, and all functors have drained.
        // Postconditions: idempotently unregisters CtrlRoutineHandler and drains g_ctrlHandlerRundown
        // strictly outside g_shutdownLock (preventing deadlock with Shutdown()), clears CtrlCHandle,
        // resets QoS DSCP / range bounds / timeBeginPeriod(1) refcount under g_shutdownLock, and
        // releases RAII handles (g_ctrlCEvent, g_qosHandle) outside all locks.
        void Cleanup() noexcept;
        void CleanupTimerResolution() noexcept;

        enum class PrintUsageOption : std::uint8_t
        {
            Default,
            Tcp,
            Udp,
            Logging,
            Advanced
        };

        void PrintUsage(PrintUsageOption option = PrintUsageOption::Default);
        void PrintSettings();

        void PrintLegend() noexcept;

        struct JitterFrameEntry
        {
            int64_t m_bytesReceived = 0LL;
            int64_t m_sequenceNumber = 0LL;
            int64_t m_senderQpc = 0LL;
            int64_t m_senderQpf = 0LL;
            int64_t m_receiverQpc = 0LL;
            int64_t m_receiverQpf = 0LL;
            double m_estimatedTimeInFlightMs = 0;
        };

        void PrintJitterUpdate(const JitterFrameEntry& currentFrame, const JitterFrameEntry& previousFrame) noexcept;

        void __cdecl PrintSummary(_In_ _Printf_format_string_ PCWSTR text, ...) noexcept;
        void PrintStatusUpdate() noexcept;
        void __cdecl PrintErrorInfo(_In_ _Printf_format_string_ PCWSTR text, ...) noexcept;
        void PrintErrorIfFailed(_In_ PCSTR what, uint32_t why) noexcept;
        // Override will always print to console regardless of settings (important if can't even start)
        void PrintErrorInfoOverride(_In_ PCWSTR text) noexcept;

        // Putting PrintDebugInfo as a macro to avoid running any code for debug printing if not necessary
#define PRINT_DEBUG_INFO(fmt, ...)                                            \
        do                                                                    \
        {                                                                     \
            if (!::ctsTraffic::ctsConfig::ShutdownCalled()) {                 \
                if (6 == ::ctsTraffic::ctsConfig::ConsoleVerbosity()) {       \
                    try { ::wprintf_s(fmt, ##__VA_ARGS__);  }  catch (...) {} \
                }                                                             \
            }                                                                 \
        }                                                                     \
        while ((void)0, 0)

        constexpr DWORD Win32FromHresult(HRESULT hr) noexcept
        {
            if (HRESULT_SEVERITY(hr) == SEVERITY_ERROR && HRESULT_FACILITY(hr) == FACILITY_WIN32)
            {
                return HRESULT_CODE(hr);
            }
            return hr;
        }

        DWORD PrintThrownException() noexcept;
        void PrintException(DWORD why, _In_ PCWSTR what, _In_ PCWSTR where) noexcept;
        // Override will always print to console regardless of settings (important if can't even start)
        void PrintExceptionOverride(_In_ PCSTR exceptionText) noexcept;

        void PrintNewConnection(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr) noexcept;

        void PrintConnectionResults(uint32_t error) noexcept;
        void PrintConnectionResults(
            const wil::network::socket_address& localAddr,
            const wil::network::socket_address& remoteAddr,
            uint32_t error,
            const ctsTcpStatistics& stats) noexcept;
        void PrintConnectionResults(
            const wil::network::socket_address& localAddr,
            const wil::network::socket_address& remoteAddr,
            uint32_t error,
            const ctsUdpStatistics& stats) noexcept;

        void PrintTcpDetails(
            const wil::network::socket_address& localAddr,
            const wil::network::socket_address& remoteAddr,
            SOCKET socket,
            const ctsTcpStatistics& stats) noexcept;
        constexpr void PrintTcpDetails(
            const wil::network::socket_address&,
            const wil::network::socket_address&,
            SOCKET,
            const ctsUdpStatistics&) noexcept
        {
            // must implement ctsUdpStatistics as a no-op for the caller's template to compile
        }

        // Get* functions
        int64_t GetTcpBytesPerSecond() noexcept;
        // true when any rate GetTcpBytesPerSecond() can return is positive; consumes no random sample
        bool IsTcpRateLimited() noexcept;
        uint32_t GetMaxBufferSize() noexcept;
        uint32_t GetMinBufferSize() noexcept;
        uint32_t GetBufferSize() noexcept;
        uint64_t GetTransferSize() noexcept;

        float GetStatusTimeStamp() noexcept;

        int32_t GetListenBacklog() noexcept;
        bool IsListening() noexcept;

        uint32_t GetShardCount() noexcept;
        ctl::CpuAffinityPolicy GetCpuAffinityPolicy() noexcept;

        TcpShutdownType GetShutdownType() noexcept;

        // Set* functions
        int32_t SetPreBindOptions(SOCKET socket, const wil::network::socket_address& localAddress) noexcept;
        int32_t SetPostConnectOptions(SOCKET socket, const wil::network::socket_address& remoteAddress) noexcept;

        // for the MediaStream pattern
        struct MediaStreamSettings // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
        {
            // set by ctsConfig from command-line arguments
            int64_t BitsPerSecond = 0;
            uint32_t FramesPerSecond = 0;
            uint32_t BufferDepthSeconds = 0;
            uint32_t StreamLengthSeconds = 0;
            uint32_t DatagramMaxSize = 0;
            // internally calculated
            uint32_t FrameSizeBytes = 0;
            uint32_t StreamLengthFrames = 0;
            uint32_t BufferedFrames = 0;

            uint64_t CalculateTransferSize()
            {
                CTS_FAIL_FAST_IF_MSG(
                    0LL == BitsPerSecond,
                    "BitsPerSecond cannot be set to zero");
                CTS_FAIL_FAST_IF_MSG(
                    0 == FramesPerSecond,
                    "FramesPerSecond cannot be set to zero");
                CTS_FAIL_FAST_IF_MSG(
                    0 == StreamLengthSeconds,
                    "StreamLengthSeconds cannot be set to zero");
                CTS_FAIL_FAST_IF_MSG(
                    BitsPerSecond % 8LL != 0LL,
                    "The BitsPerSecond value (%lld) must be evenly divisible by 8", BitsPerSecond);

                // number of frames to keep buffered - only relevant on the client
                if (!IsListening())
                {
                    CTS_FAIL_FAST_IF_MSG(
                        0 == BufferDepthSeconds,
                        "BufferDepthSeconds cannot be set to zero");

                    // widen before multiplying: a uint32 product silently wraps
                    const uint64_t totalBufferedFrames = static_cast<uint64_t>(BufferDepthSeconds) * FramesPerSecond;
                    if (totalBufferedFrames > MAXULONG32)
                    {
                        throw std::invalid_argument(
                            "The total buffered frames exceed the maximum allowed : review -BufferDepth and -FrameRate");
                    }
                    BufferedFrames = static_cast<uint32_t>(totalBufferedFrames);
                }

                // widen before multiplying: a uint32 product silently wraps (and could wrap to zero)
                const uint64_t totalStreamLengthFrames = static_cast<uint64_t>(StreamLengthSeconds) * FramesPerSecond;
                if (totalStreamLengthFrames > MAXULONG32)
                {
                    throw std::invalid_argument(
                        "The total stream length in frame-count exceeds the maximum allowed to be streamed (2^32)");
                }

                // convert rate to bytes / second -> calculate the total # of bytes
                auto totalStreamLengthBytes = BitsPerSecond / 8ULL * StreamLengthSeconds;

                // guarantee that the total stream length aligns evenly with total_frames
                if (totalStreamLengthBytes % totalStreamLengthFrames != 0)
                {
                    totalStreamLengthBytes -= totalStreamLengthBytes % totalStreamLengthFrames;
                }

                const auto totalFrameSizeBytes = totalStreamLengthBytes / totalStreamLengthFrames;
                if (totalFrameSizeBytes > MAXULONG32)
                {
                    throw std::invalid_argument(
                        "The frame size in bytes exceeds the maximum allowed to be streamed (2^32)");
                }

                FrameSizeBytes = static_cast<uint32_t>(totalFrameSizeBytes);
                if (FrameSizeBytes < 40)
                {
                    throw std::invalid_argument("The frame size is too small - it must be at least 40 bytes");
                }
                StreamLengthFrames = static_cast<uint32_t>(totalStreamLengthFrames);

                // guarantee frame alignment
                CTS_FAIL_FAST_IF_MSG(
                    static_cast<uint64_t>(FrameSizeBytes) * static_cast<uint64_t>(StreamLengthFrames) !=
                    totalStreamLengthBytes,
                    "FrameSizeBytes (%u) * StreamLengthFrames (%u) != TotalStreamLength (%llx)",
                    FrameSizeBytes, StreamLengthFrames, totalStreamLengthBytes);

                return totalStreamLengthBytes;
            }
        };

        const MediaStreamSettings& GetMediaStream() noexcept;

        // Owns a dedicated Win32 threadpool and its TP_CALLBACK_ENVIRON configured with
        // ctsConfig's threadpool policies. Non-copyable and non-movable so the pointer
        // returned by Get() remains stable for the lifetime of the object.
        struct ctsThreadpoolEnvironment
        {
            using unique_tp_pool = wil::unique_any<PTP_POOL, decltype(&CloseThreadpool), CloseThreadpool>;

            ctsThreadpoolEnvironment(uint32_t maxThreads, bool runsLong)
            {
                m_pool.reset(CreateThreadpool(nullptr));
                if (!m_pool)
                {
                    THROW_WIN32_MSG(GetLastError(), "CreateThreadpool");
                }
                SetThreadpoolThreadMaximum(m_pool.get(), maxThreads > 0 ? maxThreads : 1u);

                InitializeThreadpoolEnvironment(&m_environment);
                if (runsLong)
                {
                    SetThreadpoolCallbackRunsLong(&m_environment);
                }
                SetThreadpoolCallbackPool(&m_environment, m_pool.get());
            }

            ~ctsThreadpoolEnvironment() noexcept
            {
                DestroyThreadpoolEnvironment(&m_environment);
            }

            ctsThreadpoolEnvironment(const ctsThreadpoolEnvironment&) = delete;
            ctsThreadpoolEnvironment& operator=(const ctsThreadpoolEnvironment&) = delete;
            ctsThreadpoolEnvironment(ctsThreadpoolEnvironment&&) = delete;
            ctsThreadpoolEnvironment& operator=(ctsThreadpoolEnvironment&&) = delete;

            [[nodiscard]] PTP_CALLBACK_ENVIRON Get() noexcept
            {
                return &m_environment;
            }

        private:
            // Declared before m_environment so DestroyThreadpoolEnvironment runs before CloseThreadpool.
            unique_tp_pool m_pool;
            TP_CALLBACK_ENVIRON m_environment{};
        };

        // Creates a new, disjoint threadpool and callback environment with all ctsConfig
        // threadpool policies applied (thread-count cap, -threadpool:runslong, etc.).
        [[nodiscard]] std::unique_ptr<ctsThreadpoolEnvironment> CreateThreadpoolEnvironment();

        struct ctsConfigSettings
        {
            // dynamically initialize status details with current qpc
            ctsConfigSettings() noexcept :
                ConnectionStatusDetails(ctl::ctTimer::snap_qpc_as_msec())
            {
            }

            ~ctsConfigSettings() noexcept = default;
            // non-copyable
            ctsConfigSettings(const ctsConfigSettings&) = delete;
            ctsConfigSettings& operator=(const ctsConfigSettings&) = delete;
            ctsConfigSettings(ctsConfigSettings&&) = delete;
            ctsConfigSettings& operator=(ctsConfigSettings&&) = delete;

            HANDLE CtrlCHandle = nullptr;
            PTP_CALLBACK_ENVIRON pTpEnvironment = nullptr;

            wil::network::winsock_extension_function_table winsockFunctions;
            wil::network::rio_extension_function_table rioFunctions;
            ctsSocketFunction CreateFunction;
            ctsSocketFunction ConnectFunction;
            ctsSocketFunction AcceptFunction;
            ctsSocketFunction IoFunction;
            ctsSocketFunction ClosingFunction; // optional

            // Preconditions: after Startup() and ctsIoPatternSharedBuffersGuard::Initialize(), before
            // broker->Start(); must run off pTpEnvironment (rollback drains IOCP synchronously).
            // Postconditions: NO_ERROR => every configured functor started; otherwise all functors are
            // stopped again (ShutdownFunctors() via rollback) and the first failing error is returned.
            [[nodiscard]] DWORD InitializeFunctors() const noexcept
            {
                auto rollback = wil::scope_exit([this]() noexcept {
                    ShutdownFunctors();
                });
                if (const DWORD error = CreateFunction.Start(); error != NO_ERROR)
                {
                    return error;
                }
                if (const DWORD error = ConnectFunction.Start(); error != NO_ERROR)
                {
                    return error;
                }
                if (const DWORD error = AcceptFunction.Start(); error != NO_ERROR)
                {
                    return error;
                }
                if (const DWORD error = IoFunction.Start(); error != NO_ERROR)
                {
                    return error;
                }
                if (const DWORD error = ClosingFunction.Start(); error != NO_ERROR)
                {
                    return error;
                }
                rollback.release();
                return NO_ERROR;
            }

            // Preconditions: broker->Shutdown() has returned, so no ctsSocket can still reference a functor's
            // listener/RIO/IOCP state. Some Stop() implementations (e.g., RIO) wait for, but do not cancel,
            // outstanding per-socket state and hang if this ordering is violated.
            // Postconditions: idempotent for a single owner thread (Started is not atomic); stops
            // functors in reverse start order.
            void ShutdownFunctors() const noexcept
            {
                ClosingFunction.Stop();
                IoFunction.Stop();
                AcceptFunction.Stop();
                ConnectFunction.Stop();
                CreateFunction.Stop();
            }

            // Members from here down are ordered by alignment (8-byte, then 4-byte, then 1-byte) so none pads ahead of another.
            ProtocolType Protocol = ProtocolType::NoProtocolSet;
            TcpShutdownType TcpShutdown = TcpShutdownType::NoShutdownOptionSet;
            IoPatternType IoPattern = IoPatternType::NoIoSet;
            PatternEngineType PatternEngine = PatternEngineType::Legacy;
            WorkaroundType Workarounds = NoWorkaroundSet;
            OptionType Options = NoOptionSet;

            // Sharded UDP receive configuration (ShardCount, ShardWorkerCount, and IocpBatchSize are below)
            bool EnableRecvSharding = false;
            AffinityPolicy ShardAffinityPolicy = AffinityPolicy::PerCpu;

            uint32_t SocketFlags = 0;

            uint64_t Iterations = 0;
            uint64_t ServerExitLimit = 0;
            uint32_t AcceptLimit = 0;
            uint32_t ConnectionLimit = 0;
            uint32_t ConnectionThrottleLimit = 0;
            uint32_t StatusUpdateFrequencyMilliseconds = 0;

            std::vector<ListenEndpoint> ListenAddresses{};
            std::vector<wil::network::socket_address> TargetAddresses{};
            std::vector<wil::network::socket_address> BindAddresses{};
            std::vector<std::wstring> TargetAddressStrings{};

            // stats for status updates and summaries
            ctsConnectionStatistics ConnectionStatusDetails;
            ctsTcpStatistics TcpStatusDetails;
            ctsUdpStatistics UdpStatusDetails;

            int64_t TcpBytesPerSecondPeriod = 100LL;
            int64_t StartTimeMilliseconds = 0;

            uint32_t TimeLimit = 0;
            uint32_t TimeLimitLow = 0;
            uint32_t TimeLimitHigh = 0;
            uint32_t RudeExit = 0;
            uint32_t RudeExitLow = 0;
            uint32_t RudeExitHigh = 0;
            uint32_t PauseAtEnd = 0;
            uint32_t PrePostRecvs = 0;
            uint32_t PrePostSends = 0;
            uint32_t RecvBufValue = 0;
            uint32_t SendBufValue = 0;
            uint32_t KeepAliveValue = 0;

            uint32_t ShardCount = 0; // 0 means default to logical processor count
            uint32_t ShardWorkerCount = 1;
            uint32_t IocpBatchSize = 64;

            uint32_t PushBytes = 0;
            uint32_t PullBytes = 0;

            std::optional<uint32_t> BurstCount;
            std::optional<uint32_t> BurstDelay;
            std::optional<uint32_t> CpuGroupId;

            uint32_t OutgoingIfIndex = 0;

            uint16_t LocalPortLow = 0;
            uint16_t LocalPortHigh = 0;
            uint16_t Port = 0;

            bool UseSharedBuffer = false;
            bool ShouldVerifyBuffers = false;

            static constexpr DWORD c_CriticalSectionSpinlock = 200ul;
        };

        //
        // ctsConfigSettings is defined in ctsConfig.cpp
        // - it's made available to all consumers of ctsConfig.h through extern
        //
        extern ctsConfigSettings* g_configSettings;

        SOCKET CreateSocket(int af, int type, int protocol, DWORD dwFlags);
        bool ShutdownCalled() noexcept;
        uint32_t ConsoleVerbosity() noexcept;
    } // namespace ctsConfig
} // namespace ctsTraffic
