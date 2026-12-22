/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <memory>
#include <functional>
#include <optional>
#include <type_traits>
#include <utility>
// os headers
#include <Windows.h>
// ctl headers
#include <ctThreadIocp.hpp>
// project headers
#include "ctsIOPatternInterface.h"
#include "ctsIOTask.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

namespace ctsTraffic
{
namespace details::pattern
{
class ctsIoPatternUdpProductionServices;
}

//
// forward declare ctsSocketState
// - can't include ctsSocketState.h in this header to avoid circular declarations
//
class ctsSocketState;

//
// A safe socket container
// - ensures has a lock on the socket while in scope
//
class ctsSocket : public std::enable_shared_from_this<ctsSocket>
{
public:
    class SocketReference
    {
    public:
        SocketReference(SocketReference&&) = default;
        SocketReference& operator=(SocketReference&&) = delete;
        SocketReference(const SocketReference&) = delete;
        SocketReference& operator=(const SocketReference&) = delete;
        ~SocketReference() = default;

        [[nodiscard]] SOCKET GetSocket() const noexcept
        {
            return m_socket;
        }

        [[nodiscard]] std::shared_ptr<ctsIoPatternInterface> GetPattern() const noexcept
        {
            return m_patternWeakRef.lock();
        }

    private:
        friend class ctsSocket;

        SocketReference(wil::cs_leave_scope_exit&& socketLock, SOCKET socket, std::weak_ptr<ctsIoPatternInterface> patternWeakRef) noexcept :
            m_socketLock(std::move(socketLock)), m_socket(socket), m_patternWeakRef(std::move(patternWeakRef))
        {
        }

        const wil::cs_leave_scope_exit m_socketLock;
        const SOCKET m_socket = INVALID_SOCKET;
        const std::weak_ptr<ctsIoPatternInterface> m_patternWeakRef;
    };

    [[nodiscard]] SocketReference AcquireSocketLock() const noexcept;

    //
    // constructor requiring a parent ctsSocketState weak reference
    //
    explicit ctsSocket(std::weak_ptr<ctsSocketState> parent) noexcept;

    _No_competing_thread_ ~ctsSocket() noexcept;

    //
    // Assigns the object a new SOCKET value and fully initializes the object for use
    //
    // Must still be the default initialized SOCKET value
    // - if set_socket() is called twice, will RaiseException
    //
    // Cannot call any method in this object before this method succeeds
    //
    // A no-fail operation
    //
    void SetSocket(SOCKET socket, bool requireAck = true) noexcept;

    //
    // Safely closes the encapsulated socket 
    // - this is not necessary nor recommended for typical usage patterns
    // This is the *only* safe way to close the socket.
    // - calling closesocket() is not allowed for callers to invoke directly
    // - as doing so changes this SOCKET state outside of this container's knowledge
    //
    // It's made available for injectors who may want to close the SOCKET at random times
    // 
    int CloseSocket(uint32_t errorCode = NO_ERROR) noexcept;

    //
    // Provides access to the IOCP ThreadPool associated with the SOCKET
    // - if not already associated with the TP, will associate on the first call
    // - returns nullptr when the socket is closed (INVALID_SOCKET) or Shutdown() has been called
    //
    // This can fail under low-resource conditions
    // - can throw std::bad_alloc or wil::ResultException
    //
    [[nodiscard]] std::shared_ptr<ctl::ctThreadIocp> GetIocpThreadpool();

    //
    // Callers are expected to call this when their 'stage' is complete for this SOCKET
    // The only successful DWORD value is NO_ERROR (0)
    // Any other DWORD indicates error
    //
    void CompleteState(DWORD errorCode) const noexcept;

    //
    // Gets/Sets the local address of the SOCKET
    //
    const wil::network::socket_address& GetLocalSockaddr() const noexcept;
    void SetLocalSockaddr(const wil::network::socket_address& localAddress) noexcept;

    //
    // Gets/Sets the target address of the SOCKET, if there is one
    //
    const wil::network::socket_address& GetRemoteSockaddr() const noexcept;
    void SetRemoteSockaddr(const wil::network::socket_address& targetAddress) noexcept;

    //
    // Creates the ctsIoPattern
    //
    void SetIoPattern();
    [[nodiscard]] bool IsShutdown() const noexcept;

    //
    // methods for functors to use for ref-counting the # of IO they have issued on this socket
    //
    uint32_t IncrementIo() noexcept;
    uint32_t DecrementIo() noexcept;
    uint32_t GetPendedIoCount() const noexcept;

    //
    // method for the parent to instruct the ctsSocket to print the connection data
    // - which it is tracking, including the internal statistics
    //
    void PrintPatternResults(uint32_t lastError) const noexcept;

    //
    // Function to register a task for completion at the future point in time referenced
    // - by ctsTask::m_timeOffsetMilliseconds
    //
    // One task can be pending: the IO pattern returns no further Send while a delayed Send
    // - has not completed, and only Sends are delayed.
    // func is invoked exactly once, with the socket lock held
    // - not before the task's delay has elapsed
    // - or by Shutdown(), after the socket is closed, if the task is still pending then
    // - func should not throw: if it does, the exception is logged
    // func may call SetTimer again: the task is no longer pending once func is invoked
    //
    // func is given a weak_ptr to 'this' ctsSocket object
    // - so that the object lifetime is not maintained just from a scheduled work item
    //
    // Throws under low resource conditions, after Shutdown() (WSAECONNABORTED),
    // - or if a task is already pending (WSAEALREADY: a D1 violation; the pending task is not changed)
    // - if it throws, nothing was scheduled and func is not invoked
    //
    void SetTimer(const ctsTask& task, std::function<void(std::weak_ptr<ctsSocket>, const ctsTask&)>&& func);

    // not copyable or movable
    ctsSocket(const ctsSocket&) = delete;
    ctsSocket& operator=(const ctsSocket&) = delete;
    ctsSocket(ctsSocket&&) = delete;
    ctsSocket& operator=(ctsSocket&&) = delete;

private:
    // ctsSocketState is given friend-access to call shutdown
    friend class ctsSocketState;
    void Shutdown() noexcept;

    // ctsIoPattern and ctsIoPatternUdpProductionServices are given friend-access to acquire the socket lock
    friend class ctsIoPattern;
    friend class details::pattern::ctsIoPatternUdpProductionServices;

    auto AcquireLock() const noexcept
    {
        return m_lock.lock();
    }

    void InitiateIsbNotification() noexcept;

    // private members for this socket instance
    // mutable is required to EnterCriticalSection/LeaveCriticalSection in const methods
    mutable wil::critical_section m_lock;
    _Guarded_by_(m_lock) wil::unique_socket m_socket;

    // maintain a weak-reference to the parent and child
    std::weak_ptr<ctsSocketState> m_parent;
    // maintain a shared_ptr to the pattern
    _Guarded_by_(m_lock) std::shared_ptr<ctsIoPatternInterface> m_pattern;

    _Guarded_by_(m_lock) std::shared_ptr<ctl::ctThreadIocp> m_tpIocp;

    struct TimerTask
    {
        ctsTask m_task;
        std::function<void(std::weak_ptr<ctsSocket>, const ctsTask&)> m_callback;
    };

    // one threadpool timer, armed for the one pending task
    // - no queue or ordering is needed: D1 bounds the depth at one, and SetTimer throws on a second task
    _Guarded_by_(m_lock) wil::unique_threadpool_timer m_tpTimer;
    _Guarded_by_(m_lock) std::optional<TimerTask> m_timerTask;
    _Guarded_by_(m_lock) bool m_shutdown = false;

    wil::network::socket_address m_localSockaddr;
    wil::network::socket_address m_targetSockaddr;

    uint32_t m_ioCount = 0L;
    bool m_requireAck = true;

    // m_lock must be held; closes m_socket if open
    _Requires_lock_held_(m_lock) int CloseSocketUnderLock(uint32_t errorCode) noexcept;

    // m_lock must be held; runs the pending task, if any
    _Requires_lock_held_(m_lock) void RunTimerTask() noexcept;

    static void NTAPI ThreadPoolTimerCallback(PTP_CALLBACK_INSTANCE, PVOID pContext, PTP_TIMER) noexcept;
};
} // namespace
