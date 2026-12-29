/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstdint>
#include <functional>
#include <memory>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsIOTask.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

// ** NOTE ** should not include ctsConfig.h or ctsSocket.h - to avoid circular references

namespace ctsTraffic
{
class ctsSocket;

using ctsIoPatternCallback_t = std::move_only_function<void(const ctsTask&) const noexcept>;

// Possible status values returned to the caller upon completing IO
// - on failure, these codes can be reported as errors back to the caller
enum class ctsIoStatus : std::uint8_t
{
    ContinueIo,
    CompletedIo,
    FailedIo
};

// receive slots the template engine allocates (and under RIO registers) per connection for 'postingSlots' concurrent
// receives; 'holdsReceiveSlots' is the verifier's c_holdsReceiveSlots (queued -Verify:data), which doubles the pool
// because a receive that completes ahead of an earlier one keeps its slot until it is verified.
// The engine allocates with it and the configuration banner reports with it.
constexpr uint64_t ctsIoPatternReceivePoolSlots(uint32_t postingSlots, bool holdsReceiveSlots) noexcept
{
    return static_cast<uint64_t>(postingSlots) * (holdsReceiveSlots ? 2 : 1);
}

constexpr int c_statusIoRunning = MAXINT;
constexpr int c_statusErrorNotAllDataTransferred = MAXINT - 1;
constexpr int c_statusErrorTooMuchDataTransferred = MAXINT - 2;
constexpr int c_statusErrorDataDidNotMatchBitPattern = MAXINT - 3;
constexpr int c_statusMinimumValue = MAXINT - 3;

// The template engine's (ctsIoPatternTcp) own protocol error vocabulary, distinct from the legacy MAXINT-based
// codes above. Lives in details::pattern because the legacy headers define ctsIoPatternError in ctsTraffic.
// Defined here, not in the Protocol policy, so the shared IsProtocolError/BuildProtocolErrorString can recognize both ranges.
namespace details::pattern
{
enum class ctsIoPatternError : std::uint8_t
{
    NotProtocolError,
    NoConnectionGuid,
    ZeroByteXfer,
    TooManyBytes,
    TooFewBytes,
    CorruptedXfer
};

constexpr uint32_t c_statusErrorNoConnectionGuid = MAXUINT - 1;
constexpr uint32_t c_statusErrorNoDataTransferred = MAXUINT - 2;
constexpr uint32_t c_statusErrorNotAllDataTransferred = MAXUINT - 3;
constexpr uint32_t c_statusErrorTooMuchDataTransferred = MAXUINT - 4;
constexpr uint32_t c_statusErrorDataDidNotMatchBitPattern = MAXUINT - 5;
constexpr uint32_t c_statusMinimumValue = MAXUINT - 5;

constexpr bool IsTemplateProtocolError(uint32_t status) noexcept
{
    return status >= c_statusMinimumValue && status < MAXUINT;
}

constexpr ctsIoPatternError ctsIoPatternStateCheckProtocolError(uint32_t status) noexcept
{
    switch (status)
    {
        case c_statusErrorNoConnectionGuid:
            return ctsIoPatternError::NoConnectionGuid;

        case c_statusErrorNoDataTransferred:
            return ctsIoPatternError::ZeroByteXfer;

        case c_statusErrorNotAllDataTransferred:
            return ctsIoPatternError::TooFewBytes;

        case c_statusErrorTooMuchDataTransferred:
            return ctsIoPatternError::TooManyBytes;

        case c_statusErrorDataDidNotMatchBitPattern:
            return ctsIoPatternError::CorruptedXfer;

        default:
            return ctsIoPatternError::NotProtocolError;
    }
}

// returns nullptr if the status is not one of the template's protocol errors
constexpr const wchar_t* ctsIoPatternTryBuildProtocolErrorString(uint32_t status) noexcept
{
    switch (status)
    {
        case c_statusErrorNoConnectionGuid:
            return L"Protocol Error: No Connection GUID Transferred";

        case c_statusErrorNoDataTransferred:
            return L"Protocol Error: No Data Transferred";

        case c_statusErrorNotAllDataTransferred:
            return L"Protocol Error: Not All Data Transferred";

        case c_statusErrorTooMuchDataTransferred:
            return L"Protocol Error: Too Much Data Transferred";

        case c_statusErrorDataDidNotMatchBitPattern:
            return L"Protocol Error: Data Did Not Match Bit Pattern";

        default:
            return nullptr;
    }
}
} // namespace details::pattern

// The common runtime interface of every IO pattern engine (legacy ctsIoPattern, ctsIoPatternTcp, and template UDP engines)
// - held by ctsSocket and the IO executors
// - every method requires the caller to hold the parent socket's lock, except DrainShutdown (called strictly outside the lock)
class ctsIoPatternInterface // NOLINT(clang-diagnostic-padded): interface type; the vptr is reported as padding
{
public:
    constexpr static bool IsProtocolError(uint32_t status) noexcept
    {
        // both the legacy (MAXINT-based) and the template engine's (MAXUINT-based) ranges
        return (status >= c_statusMinimumValue && status < c_statusIoRunning) || details::pattern::IsTemplateProtocolError(status);
    }

    constexpr static const wchar_t* BuildProtocolErrorString(uint32_t status) noexcept
    {
        if (const auto* const templateText = details::pattern::ctsIoPatternTryBuildProtocolErrorString(status))
        {
            return templateText;
        }

        switch (status)
        {
            case c_statusErrorNotAllDataTransferred:
                return L"ErrorNotAllDataTransferred";

            case c_statusErrorTooMuchDataTransferred:
                return L"ErrorTooMuchDataTransferred";

            case c_statusErrorDataDidNotMatchBitPattern:
                return L"ErrorDataDidNotMatchBitPattern";

            default:
                CTS_FAIL_FAST_MSG(
                    "ctsIOPattern: internal inconsistency - expecting a protocol error ctsIOProtocolState (%u)", status);
        }
    }

    // Builds the engine selected by -PatternEngine for the current configuration
    // - can throw wil::ResultException on a Win32 error, and on allocation failure
    static std::shared_ptr<ctsIoPatternInterface> MakeIoPattern(bool requireAck = true);

    virtual ~ctsIoPatternInterface() noexcept = default;

    virtual void PrintStatistics(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr) noexcept = 0;
    virtual void PrintTcpInfo(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr, SOCKET socket) noexcept = 0;
    // Preconditions: caller holds parent socket lock.
    // Postconditions: installs out-of-band task callback (used by UDP MediaStream client engines).
    // Returns ERROR_SUCCESS on success, or a Win32 error code (e.g., ERROR_OUTOFMEMORY) if
    // callback storage allocation fails; never throws.
    [[nodiscard]] virtual DWORD RegisterCallback(ctsIoPatternCallback_t callback) noexcept = 0;
    // Preconditions: caller holds parent socket lock.
    // Postconditions: clears any registered OOB callback so no *new* callbacks are dispatched.
    // - NOT a drain barrier: an implementation may have already snapshotted the callback and be
    //   invoking it outside the lock (template UDP) when ClearCallback() returns. Callers that need
    //   "no callback running" must rely on DrainShutdown() / ctsSocket::Shutdown(), not this method.
    // - TCP patterns ignore RegisterCallback()/ClearCallback() (they never dispatch OOB callbacks).
    virtual void ClearCallback() noexcept = 0;
    [[nodiscard]] virtual uint32_t GetLastPatternError() const noexcept = 0;
    // Preconditions: caller holds parent socket lock; invoked once during ctsSocket::SetIoPattern().
    // Postconditions: stores a non-owning weak reference to parentSocket for timer callbacks that
    // must re-acquire the parent socket lock.
    virtual void SetParent(const std::shared_ptr<ctsSocket>& parentSocket) noexcept = 0;
    // Two-phase shutdown protocol called by ctsSocket::Shutdown() / ShutdownAsync():
    //
    // StopUnderLock():
    // - Preconditions: caller holds parent socket lock (ctsSocket::BeginShutdownUnderLock()).
    // - Postconditions: marks pattern stopped and disarms any pending timers; MUST NEVER block
    //   or wait on callbacks (would deadlock callbacks that acquire the parent socket lock).
    virtual void StopUnderLock() noexcept = 0;
    // DrainShutdown():
    // - Preconditions: caller MUST NOT hold parent socket lock and MUST NOT be inside one of this
    //   pattern's own timer callbacks. May run on a bounded pTpEnvironment worker (ShutdownAsync()).
    // - Postconditions: cancels pending timer callbacks (WaitForThreadpoolTimerCallbacks(..., TRUE))
    //   and synchronously waits until in-flight pattern callbacks/timers have exited; idempotent.
    // - Implementations' timer callbacks MUST NOT wait for other threadpool work, so this wait
    //   never needs a second pTpEnvironment thread to make progress.
    virtual void DrainShutdown() noexcept = 0;
    virtual void SetIdealSendBacklog(uint32_t newIsb) noexcept = 0;
    [[nodiscard]] virtual size_t GetRioBufferIdCount() const noexcept = 0;

    // the task returned by InitiateIo is returned through CompleteIo (or a copy of it) exactly once
    [[nodiscard]] virtual ctsTask InitiateIo() noexcept = 0;
    virtual ctsIoStatus CompleteIo(const ctsTask& originalTask, uint32_t currentTransfer, uint32_t statusCode) noexcept = 0;

    ctsIoPatternInterface() = default;
    ctsIoPatternInterface(const ctsIoPatternInterface&) = delete;
    ctsIoPatternInterface& operator=(const ctsIoPatternInterface&) = delete;
    ctsIoPatternInterface(ctsIoPatternInterface&&) = delete;
    ctsIoPatternInterface& operator=(ctsIoPatternInterface&&) = delete;
};
} // namespace ctsTraffic
