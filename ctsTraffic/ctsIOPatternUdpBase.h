#pragma once

// cpp headers
#include <cstdint>
#include <functional>
#include <memory>
#include <new>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
#include <ctTimer.hpp>
// project headers
#include "ctsIOPatternBufferPolicy.hpp"
#include "ctsIOPatternInterface.h"
#include "ctsIOPatternUdp.h"
#include "ctsIOTask.hpp"
#include "ctsStatistics.hpp"
// wil headers always included last
#include <wil/network.h>

namespace ctsTraffic::details::pattern
{
//
// The state both UDP engines share (refactor plan, "UDP engine plan"): the per-connection statistics, the completion
// status, the Buffer policy, the parent socket and the callback. The UDP engines are separate classes from the TCP
// engine; this base is not used by it.
//
// Every public method requires the caller to hold the parent socket's lock, except where a timer callback takes it
// through Services::AcquireSocketLock.
//
template <ctsIoPatternUdpServicesType Services>
class ctsIoPatternUdpBase : public ctsIoPatternInterface // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    ~ctsIoPatternUdpBase() noexcept override
    {
        EndStatistics();
    }

    ctsIoPatternUdpBase(const ctsIoPatternUdpBase&) = delete;
    ctsIoPatternUdpBase& operator=(const ctsIoPatternUdpBase&) = delete;
    ctsIoPatternUdpBase(ctsIoPatternUdpBase&&) = delete;
    ctsIoPatternUdpBase& operator=(ctsIoPatternUdpBase&&) = delete;

    // a zero-byte success is rewritten to a failure when the success is recorded (Q24), so this prints the status as it is
    void PrintStatistics(const wil::network::socket_address& localAddr, const wil::network::socket_address& remoteAddr) noexcept override
    {
        m_services.PrintConnectionResults(localAddr, remoteAddr, m_status.LastError(), m_statistics);
    }

    // there is no TCP info for UDP: only guarantee the statistics ended
    void PrintTcpInfo(const wil::network::socket_address&, const wil::network::socket_address&, SOCKET) noexcept override
    {
        EndStatistics();
    }

    [[nodiscard]] DWORD RegisterCallback(ctsIoPatternCallback_t callback) noexcept override
    {
        if (!callback)
        {
            m_callback.reset();
            return ERROR_SUCCESS;
        }

        try
        {
            m_callback = std::make_shared<const ctsIoPatternCallback_t>(std::move(callback));
            return ERROR_SUCCESS;
        }
        catch (const std::bad_alloc&)
        {
            return ERROR_OUTOFMEMORY;
        }
    }

    void ClearCallback() noexcept override
    {
        m_callback.reset();
    }

    [[nodiscard]] uint32_t GetLastPatternError() const noexcept override
    {
        return m_status.LastError();
    }

    // StopUnderLock() and DrainShutdown() are deliberately not defined here: whether an engine owns timers is the
    // engine's decision, so each derived engine states it (a silent default could hide a missing timer teardown)
    void SetParent(const std::shared_ptr<ctsSocket>& parentSocket) noexcept override
    {
        m_parentSocket = parentSocket;
    }

    // the UDP sender is paced by the frame rate, not by the ideal send backlog
    void SetIdealSendBacklog(uint32_t) noexcept override
    {
    }

    // the UDP engines do not use RIO
    [[nodiscard]] size_t GetRioBufferIdCount() const noexcept override
    {
        return 0;
    }

    [[nodiscard]] const ctsUdpStatistics& Statistics() const noexcept
    {
        return m_statistics;
    }

    [[nodiscard]] const ctsIoPatternUdpStatus& Status() const noexcept
    {
        return m_status;
    }

protected:
    ctsIoPatternUdpBase(
        Services& services,
        const ctsIoPatternSharedBuffers& shared,
        uint32_t receiveCount,
        uint64_t maxTransferBytes) :
        m_services(services),
        m_observer(m_statistics, services),
        m_buffer(shared, receiveCount, m_statistics.m_connectionIdentifier),
        m_totals(maxTransferBytes)
    {
    }

    void StartStatistics() noexcept
    {
        if (!m_started)
        {
            m_statistics.m_startTime.SetConditionally(ctl::ctTimer::snap_qpc_as_msec(), 0LL);
            m_started = true;
        }
    }

    void EndStatistics() noexcept
    {
        m_statistics.m_endTime.SetConditionally(ctl::ctTimer::snap_qpc_as_msec(), 0LL);
    }

    [[nodiscard]] ctsIoPatternUdpSocketLock AcquireIoPatternLock() const noexcept
    {
        return m_services.AcquireSocketLock(m_parentSocket);
    }

    // The shared part of legacy CompleteIo. Returns true when the derived engine's own completion step runs for this
    // task (legacy: the task was requested from the pattern, has no error and is not a None task).
    [[nodiscard]] bool BeginCompletion(const ctsTask& task, uint32_t completedBytes, uint32_t statusCode) noexcept
    {
        const bool wasIoRequestedFromPattern = !m_status.Failed();

        if (ctsTask::BufferType::Dynamic == task.m_bufferType && ctsTaskAction::Recv == task.m_ioAction)
        {
            m_buffer.ReturnBuffer(task);
        }

        if (m_status.ApplyActionStatus(task.m_ioAction, statusCode) && !m_status.Failed())
        {
            m_status.UpdateResult(m_totals.TaskCompleted(task, completedBytes), AnyBytesTransferred());
        }

        return ctsTaskAction::None != task.m_ioAction && NO_ERROR == statusCode && wasIoRequestedFromPattern;
    }

    // the server's confirmed bytes are updated before its derived step records the statistics, and the client's receives are
    // untracked, so either source counts
    [[nodiscard]] bool AnyBytesTransferred() const noexcept
    {
        return m_totals.ConfirmedBytes() > 0 || m_statistics.GetBytesTransferred() > 0;
    }

    // legacy GetNextPatternType for UDP: no IO once failed or once the transfer's bytes are all issued
    [[nodiscard]] bool MoreIo() const noexcept
    {
        return ctsIoStatus::ContinueIo == m_status.Current() && m_totals.MoreIo();
    }

    // the end of legacy CompleteIo: a failed pattern ends the statistics; the status is the result
    [[nodiscard]] ctsIoStatus EndCompletion() noexcept
    {
        if (m_status.Failed())
        {
            EndStatistics();
        }
        return m_status.Current();
    }

    // Updates the engine's per-connection counters, then forwards to the process-wide Services observer (legacy updated both)
    class StatsObserver final
    {
    public:
        StatsObserver(ctsUdpStatistics& statistics, Services& forward) noexcept :
            m_statistics(statistics),
            m_forward(forward)
        {
        }

        void AddBitsReceived(int64_t bits) noexcept
        {
            m_statistics.m_bitsReceived.Add(bits);
            m_forward.AddBitsReceived(bits);
        }

        void IncrementFrames(ctsIoPatternUdpFrameCounter counter) noexcept
        {
            switch (counter)
            {
                case ctsIoPatternUdpFrameCounter::Successful:
                    m_statistics.m_successfulFrames.Increment();
                    break;

                case ctsIoPatternUdpFrameCounter::Dropped:
                    m_statistics.m_droppedFrames.Increment();
                    break;

                case ctsIoPatternUdpFrameCounter::Duplicate:
                    m_statistics.m_duplicateFrames.Increment();
                    break;

                case ctsIoPatternUdpFrameCounter::Error:
                    m_statistics.m_errorFrames.Increment();
                    break;
            }
            m_forward.IncrementFrames(counter);
        }

        void AddDroppedFrames(int64_t frames) noexcept
        {
            m_statistics.m_droppedFrames.Add(frames);
            m_forward.AddDroppedFrames(frames);
        }

        void PrintJitter(const ctsIoPatternUdpFrameEntry& current, const ctsIoPatternUdpFrameEntry& previous) noexcept
        {
            m_forward.PrintJitter(current, previous);
        }

        void PrintError(_In_opt_z_ const wchar_t* text) noexcept
        {
            m_forward.PrintError(text);
        }

    private:
        ctsUdpStatistics& m_statistics;
        Services& m_forward;
    };

    static_assert(ctsIoPatternUdpFrameObserverType<StatsObserver>);

    Services& m_services;
    ctsUdpStatistics m_statistics;
    ctsIoPatternUdpStatus m_status;
    StatsObserver m_observer;
    // m_buffer borrows the connection ID in m_statistics: it must be declared after it
    ctsIoPatternBufferPolicy<ctsIoPatternReceivePrivate, ctsIoPatternBuffersHeap> m_buffer;
    ctsIoPatternUdpTransferTotals m_totals;
    std::weak_ptr<ctsSocket> m_parentSocket;
    std::shared_ptr<const ctsIoPatternCallback_t> m_callback;
    bool m_started{false};
};
} // namespace ctsTraffic::details::pattern
