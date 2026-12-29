/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <concepts>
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

//
// The UDP engine seams are concepts, not virtual interfaces: the engines are templates over a Services type (and the
// media policies over its Timer, a sink and an observer), so none of the per-frame or per-timer calls is virtual.
// Production uses ctsIoPatternUdpProductionServices (ctsIOPatternUdpServices.h); the unit tests supply fakes. A Services
// type is never instantiated (see ctsIoPatternUdpServicesType).
//

using ctsIoPatternUdpTimerCallback_t = std::move_only_function<void() const noexcept>;

// A one-shot timer owned by a UDP engine (legacy: a threadpool timer created in the client constructor).
// DisarmPermanently cancels any pending callback and makes every later Arm a no-op (it cannot be undone), without
// waiting for a running callback: it is safe under ctsSocket::m_lock. It does NOT guarantee that no callback is running.
// CancelAndWait must leave no callback running or pending: after it returns, Arm is a no-op. It is the policy that
// closes legacy's teardown race (P6, Q20). The production implementation wraps a threadpool timer.
// A Timer is constructed in place by its engine from a ctsIoPatternUdpTimerCallback_t alone: it is never moved.
template <typename T>
concept ctsIoPatternUdpTimerType = requires(T& timer, int64_t delayMs) {
    // arm to fire once after delayMs (a negative delay fires at once)
    { timer.Arm(delayMs) } noexcept;
    { timer.DisarmPermanently() } noexcept;
    { timer.CancelAndWait() } noexcept;
};

// The out-of-band actions the client engine requests from its timers (legacy SendTaskToCallback with a static START
// Send, an Abort task and a FatalAbort task).
template <typename T>
concept ctsIoPatternUdpCallbackSinkType = requires(T& sink) {
    // resend the START message (the stream has not started)
    { sink.SendStart() } noexcept;
    // the stream finished: end the connection successfully
    { sink.SendAbort() } noexcept;
    // nothing was received: end the connection with c_statusErrorNotAllDataTransferred
    { sink.SendFatalAbort() } noexcept;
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
// counters are updated by the engine before it forwards to the Services' observer methods.
template <typename T>
concept ctsIoPatternUdpFrameObserverType = requires(
    T& observer, int64_t count, ctsIoPatternUdpFrameCounter counter, const ctsIoPatternUdpFrameEntry& entry, const wchar_t* text) {
    { observer.AddBitsReceived(count) } noexcept;
    { observer.IncrementFrames(counter) } noexcept;
    // every frame of the stream was lost
    { observer.AddDroppedFrames(count) } noexcept;
    { observer.PrintJitter(entry, entry) } noexcept;
    { observer.PrintError(text) } noexcept;
};

// Everything the UDP engines take from their process: the frame observer, the Timer type, the parent socket's lock and
// the connection results printer. Production: ctsConfig and the threadpool.
//
// A Services type is a stateless namespace of STATIC members: the engines never hold or receive an instance, they call
// Services::X(...) and construct Services::Timer from a callback alone. The requires-expression below spells every call
// as T::X(...), which is ill-formed for a non-static member, so a type with instance members does not satisfy it.
// A test fake keeps its recorded state in static members and resets it between tests.
template <typename T>
concept ctsIoPatternUdpServicesType =
    requires(
        const std::weak_ptr<ctsSocket>& parent,
        const wil::network::socket_address& address,
        const ctsIoPatternUdpFrameEntry& entry,
        const ctsUdpStatistics& stats,
        const wchar_t* text,
        ctsIoPatternUdpFrameCounter counter,
        int64_t count,
        uint32_t error) {
        typename T::Timer;
        requires ctsIoPatternUdpTimerType<typename T::Timer>;
        requires std::constructible_from<typename T::Timer, ctsIoPatternUdpTimerCallback_t>;
        { T::AddBitsReceived(count) } noexcept;
        { T::IncrementFrames(counter) } noexcept;
        // every frame of the stream was lost
        { T::AddDroppedFrames(count) } noexcept;
        { T::PrintJitter(entry, entry) } noexcept;
        { T::PrintError(text) } noexcept;
        // takes the socket lock while keeping ctsSocket alive (the empty guard when the socket has already gone)
        { T::AcquireSocketLock(parent) } noexcept -> std::same_as<ctsIoPatternUdpSocketLock>;
        { T::PrintConnectionResults(address, address, error, stats) } noexcept;
    };
} // namespace ctsTraffic::details::pattern
