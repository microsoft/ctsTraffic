#pragma once

// cpp headers
#include <cstdint>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsIOPatternInterface.h"
#include "ctsIOTask.hpp"

namespace ctsTraffic::details::pattern
{
//
// UDP completion status and byte accounting (behavior contract section 8, "Completion semantics"). Pure logic with no
// locking: the caller holds the socket lock. It reproduces the legacy ctsIoPattern::CompleteIo status handling for UDP,
// including the legacy int status codes (MAXINT-based), which the UDP engines keep (Q17-Q21).
//

// The result a UDP media policy reports for one completed task (legacy ctsIoPatternError, UDP subset)
enum class ctsIoPatternUdpResult : uint8_t
{
    NoError,
    TooFewBytes,
    CorruptedBytes,
    SuccessfullyCompleted
};

class ctsIoPatternUdpStatus // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
public:
    // legacy m_lastError: running until the first error or the first success
    [[nodiscard]] uint32_t LastError() const noexcept
    {
        return m_lastError;
    }

    [[nodiscard]] bool Failed() const noexcept
    {
        return m_failed;
    }

    [[nodiscard]] ctsIoStatus Current() const noexcept
    {
        if (static_cast<uint32_t>(ctsTraffic::c_statusIoRunning) == m_lastError)
        {
            return ctsIoStatus::ContinueIo;
        }
        if (NO_ERROR == m_lastError)
        {
            return ctsIoStatus::CompletedIo;
        }
        return ctsIoStatus::FailedIo;
    }

    // The first status wins: a nonzero error fails the pattern, zero completes it, and either is ignored once the
    // status is no longer running (legacy UpdateLastError).
    void UpdateError(uint32_t error) noexcept
    {
        if (static_cast<uint32_t>(ctsTraffic::c_statusIoRunning) != m_lastError)
        {
            return;
        }
        m_lastError = error;
        m_failed = error != NO_ERROR;
    }

    // A success with no bytes transferred is recorded as TooFewBytes instead: a connection that moved nothing never
    // reports success (Q24; an intended difference from legacy, whose equivalent check in PrintStatistics never takes
    // effect). An earlier error still wins.
    void UpdateResult(ctsIoPatternUdpResult result, bool anyBytesTransferred) noexcept
    {
        switch (result)
        {
            case ctsIoPatternUdpResult::CorruptedBytes:
                UpdateError(static_cast<uint32_t>(ctsTraffic::c_statusErrorDataDidNotMatchBitPattern));
                break;

            case ctsIoPatternUdpResult::TooFewBytes:
                UpdateError(static_cast<uint32_t>(ctsTraffic::c_statusErrorNotAllDataTransferred));
                break;

            case ctsIoPatternUdpResult::SuccessfullyCompleted:
                UpdateError(anyBytesTransferred ? NO_ERROR : static_cast<uint32_t>(ctsTraffic::c_statusErrorNotAllDataTransferred));
                break;

            case ctsIoPatternUdpResult::NoError:
                break;
        }
    }

    // Legacy's switch on the task action before the derived pattern sees the completion. Returns true when the
    // completion goes on to the byte accounting (legacy verifyIo).
    //   FatalAbort: fails with c_statusErrorNotAllDataTransferred
    //   Abort and None: nothing
    //   Send, Recv and the shutdown actions: a nonzero status fails the pattern (a Recv that fails once the pattern
    //   already failed is ignored)
    [[nodiscard]] bool ApplyActionStatus(ctsTaskAction action, uint32_t statusCode) noexcept
    {
        switch (action)
        {
            case ctsTaskAction::None:
            case ctsTaskAction::Abort:
                return false;

            case ctsTaskAction::FatalAbort:
                UpdateError(static_cast<uint32_t>(ctsTraffic::c_statusErrorNotAllDataTransferred));
                return false;

            case ctsTaskAction::Send:
            case ctsTaskAction::Recv:
            case ctsTaskAction::GracefulShutdown:
            case ctsTaskAction::HardShutdown:
                if (statusCode != NO_ERROR)
                {
                    if (!(ctsTaskAction::Recv == action && m_failed))
                    {
                        UpdateError(statusCode);
                        return false;
                    }
                }
                return true;
        }
        return false;
    }

private:
    uint32_t m_lastError{static_cast<uint32_t>(ctsTraffic::c_statusIoRunning)};
    bool m_failed{false};
};

//
// The UDP byte accounting of the legacy pattern state: tracked tasks add their length in flight when issued and move
// it to confirmed when they complete. UDP has no protocol state machine: the transfer completes when
// confirmed + in flight equals the maximum.
//
class ctsIoPatternUdpTransferTotals
{
public:
    explicit ctsIoPatternUdpTransferTotals(uint64_t maxTransferBytes) noexcept :
        m_maxTransfer(maxTransferBytes)
    {
    }

    [[nodiscard]] uint64_t MaxTransfer() const noexcept
    {
        return m_maxTransfer;
    }

    [[nodiscard]] uint64_t ConfirmedBytes() const noexcept
    {
        return m_confirmedBytes;
    }

    [[nodiscard]] uint64_t InFlightBytes() const noexcept
    {
        return m_inFlightBytes;
    }

    // legacy GetNextPatternType in the MoreIo state: more IO while confirmed + in flight is below the maximum
    [[nodiscard]] bool MoreIo() const noexcept
    {
        return m_confirmedBytes + m_inFlightBytes < m_maxTransfer;
    }

    // legacy NotifyNextTask
    void TaskIssued(const ctsTask& task) noexcept
    {
        if (task.m_trackIo)
        {
            m_inFlightBytes += task.m_bufferLength;
        }
    }

    // legacy CompletedTask for UDP. Fail-fasts on the same inconsistencies as legacy.
    [[nodiscard]] ctsIoPatternUdpResult TaskCompleted(const ctsTask& task, uint32_t transferredBytes) noexcept
    {
        if (task.m_trackIo)
        {
            CTS_FAIL_FAST_IF_MSG(
                transferredBytes > m_inFlightBytes,
                "ctsIoPatternUdpTransferTotals: a task (%p) returned more bytes (%u) than were in flight (%llu)",
                &task, transferredBytes, m_inFlightBytes);
            CTS_FAIL_FAST_IF_MSG(
                task.m_bufferLength > m_inFlightBytes,
                "ctsIoPatternUdpTransferTotals: a task (%p) had requested more bytes (%u) than were in flight (%llu)",
                &task, task.m_bufferLength, m_inFlightBytes);
            CTS_FAIL_FAST_IF_MSG(
                transferredBytes > task.m_bufferLength,
                "ctsIoPatternUdpTransferTotals: a task (%p) returned more bytes (%u) than were posted (%u)",
                &task, transferredBytes, task.m_bufferLength);

            m_inFlightBytes -= task.m_bufferLength;
            m_confirmedBytes += transferredBytes;
        }

        return m_confirmedBytes + m_inFlightBytes == m_maxTransfer
                   ? ctsIoPatternUdpResult::SuccessfullyCompleted
                   : ctsIoPatternUdpResult::NoError;
    }

private:
    uint64_t m_maxTransfer;
    uint64_t m_confirmedBytes{0};
    uint64_t m_inFlightBytes{0};
};
} // namespace ctsTraffic::details::pattern
