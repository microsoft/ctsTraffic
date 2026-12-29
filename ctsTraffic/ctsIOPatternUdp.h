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
#include <utility>
// project headers
#include "ctsIOPatternUdpFramingPolicy.hpp"
#include "ctsIOPatternUdpFrameAccountingPolicy.hpp"
#include "ctsIOPatternUdpStatusPolicy.hpp"
#include "ctsIOPatternUdpTimerPolicy.hpp"
#include "ctsStatistics.hpp"
// wil headers always included last
#include <wil/resource.h>
#include <wil/network.h>

namespace ctsTraffic
{
class ctsSocket;
}

//
// The UDP engine seams (refactor plan, "UDP engine plan"). The production implementations live in
// ctsIOPatternUdpServices.{h,cpp} and are wired through ctsIOPatternFactory.cpp when -PatternEngine:template is selected.
//
namespace ctsTraffic::details::pattern
{
// Move-only RAII guard keeping ctsSocket alive for the duration of its critical-section lock.
// m_socket is declared BEFORE m_lock so reverse-order destruction releases m_lock before dropping m_socket.
class ctsIoPatternUdpSocketLock final // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    ctsIoPatternUdpSocketLock() noexcept = default;
    explicit ctsIoPatternUdpSocketLock(bool lockedWithoutSocket) noexcept :
        m_lockedWithoutSocket(lockedWithoutSocket)
    {
    }
    ctsIoPatternUdpSocketLock(std::shared_ptr<ctsSocket> socket, wil::cs_leave_scope_exit lock) noexcept :
        m_socket(std::move(socket)),
        m_lock(std::move(lock))
    {
    }

    ctsIoPatternUdpSocketLock(const ctsIoPatternUdpSocketLock&) = delete;
    ctsIoPatternUdpSocketLock& operator=(const ctsIoPatternUdpSocketLock&) = delete;
    ctsIoPatternUdpSocketLock(ctsIoPatternUdpSocketLock&&) noexcept = default;
    ctsIoPatternUdpSocketLock& operator=(ctsIoPatternUdpSocketLock&&) = delete;
    ~ctsIoPatternUdpSocketLock() noexcept = default;

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return m_socket != nullptr || m_lockedWithoutSocket;
    }

private:
    std::shared_ptr<ctsSocket> m_socket;
    wil::cs_leave_scope_exit m_lock;
    bool m_lockedWithoutSocket{false};
};

// A one-shot timer owned by a UDP engine (legacy: a threadpool timer created in the client constructor).
// Disarm prevents future callbacks from firing without waiting and is safe under ctsSocket::m_lock.
// CancelAndWait must leave no callback running or pending: after it returns, Arm is a no-op. It is the policy that
// closes legacy's teardown race (P6, Q20). The production implementation wraps a threadpool timer.
class ctsIoPatternUdpTimer // NOLINT(clang-diagnostic-padded): interface type; the vptr is reported as padding
{
public:
    ctsIoPatternUdpTimer() = default;
    virtual ~ctsIoPatternUdpTimer() = default;
    ctsIoPatternUdpTimer(const ctsIoPatternUdpTimer&) = delete;
    ctsIoPatternUdpTimer& operator=(const ctsIoPatternUdpTimer&) = delete;
    ctsIoPatternUdpTimer(ctsIoPatternUdpTimer&&) = delete;
    ctsIoPatternUdpTimer& operator=(ctsIoPatternUdpTimer&&) = delete;

    // arm to fire once after delayMs (a negative delay fires at once)
    virtual void Arm(int64_t delayMs) noexcept = 0;
    virtual void Disarm() noexcept = 0;
    virtual void CancelAndWait() noexcept = 0;
};

// The out-of-band actions the client engine requests from its timers (legacy SendTaskToCallback with a static START
// Send, an Abort task and a FatalAbort task). The hookup phase implements this over ctsIoPatternInterface's
// RegisterCallback.
class ctsIoPatternUdpCallbackSink // NOLINT(clang-diagnostic-padded): interface type; the vptr is reported as padding
{
public:
    ctsIoPatternUdpCallbackSink() = default;
    virtual ~ctsIoPatternUdpCallbackSink() = default;
    ctsIoPatternUdpCallbackSink(const ctsIoPatternUdpCallbackSink&) = delete;
    ctsIoPatternUdpCallbackSink& operator=(const ctsIoPatternUdpCallbackSink&) = delete;
    ctsIoPatternUdpCallbackSink(ctsIoPatternUdpCallbackSink&&) = delete;
    ctsIoPatternUdpCallbackSink& operator=(ctsIoPatternUdpCallbackSink&&) = delete;

    // resend the START message (the stream has not started)
    virtual void SendStart() noexcept = 0;
    // the stream finished: end the connection successfully
    virtual void SendAbort() noexcept = 0;
    // nothing was received: end the connection with c_statusErrorNotAllDataTransferred
    virtual void SendFatalAbort() noexcept = 0;
};

enum class ctsIoPatternUdpFrameCounter : uint8_t
{
    Successful,
    Dropped,
    Duplicate,
    Error
};

// Where the media policies report counters, jitter and error text (legacy: the global ctsConfig::g_configSettings
// UdpStatusDetails counters, ctsConfig::PrintJitterUpdate and ctsConfig::PrintErrorInfo). The engines' own per-connection
// counters are updated by the engine before it forwards to this interface.
class ctsIoPatternUdpFrameObserver // NOLINT(clang-diagnostic-padded): interface type; the vptr is reported as padding
{
public:
    ctsIoPatternUdpFrameObserver() = default;
    virtual ~ctsIoPatternUdpFrameObserver() = default;
    ctsIoPatternUdpFrameObserver(const ctsIoPatternUdpFrameObserver&) = delete;
    ctsIoPatternUdpFrameObserver& operator=(const ctsIoPatternUdpFrameObserver&) = delete;
    ctsIoPatternUdpFrameObserver(ctsIoPatternUdpFrameObserver&&) = delete;
    ctsIoPatternUdpFrameObserver& operator=(ctsIoPatternUdpFrameObserver&&) = delete;

    virtual void AddBitsReceived(int64_t bits) noexcept = 0;
    virtual void IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept = 0;
    // every frame of the stream was lost
    virtual void AddDroppedFrames(int64_t frames) noexcept = 0;
    virtual void PrintJitter(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry& previous) noexcept = 0;
    virtual void PrintError(_In_opt_z_ const wchar_t* text) noexcept = 0;
};

using ctsIoPatternUdpTimerCallback_t = std::move_only_function<void() const noexcept>;

// Everything the UDP engines take from their process: the frame observer, timers, the parent socket's lock and the
// connection results printer. The hookup phase implements it over ctsConfig and the threadpool.
class ctsIoPatternUdpServices : public ctsIoPatternUdpFrameObserver
{
public:
    // creates a one-shot timer that calls timerCallback (on a threadpool thread) each time it fires
    [[nodiscard]] virtual std::unique_ptr<ctsIoPatternUdpTimer> CreateTimer(ctsIoPatternUdpTimerCallback_t timerCallback) = 0;
    // takes the socket lock while keeping ctsSocket alive (the empty guard when the socket has already gone)
    [[nodiscard]] virtual ctsIoPatternUdpSocketLock AcquireSocketLock(const std::weak_ptr<ctsSocket>& parent) noexcept = 0;
    virtual void PrintConnectionResults(
        const wil::network::socket_address& localAddr,
        const wil::network::socket_address& remoteAddr,
        uint32_t error,
        const ctsUdpStatistics& stats) noexcept = 0;
};
} // namespace ctsTraffic::details::pattern
