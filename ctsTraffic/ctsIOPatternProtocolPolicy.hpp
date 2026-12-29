/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstring>
#include <type_traits>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsIOTask.hpp"
#include "ctsConfig.h"
// shared status codes and the template's own protocol error codes (details::pattern)
#include "ctsIOPatternInterface.h"
// ctsIoPatternError: the CompletedTask outcome type, shared with legacy (the failure status codes are the template's own)
#include "ctsIOPatternState.hpp"

namespace ctsTraffic
{
// Pattern-type vocabulary of the template policy. Kept out of namespace ctsTraffic because legacy
// ctsIOPatternState.hpp defines the same name with different enumerators.
namespace details::pattern
{
enum class ctsIoPatternType : std::uint8_t
{
    NoIo,
    SendConnectionGuid,
    RecvConnectionGuid,
    MoreIo,
    SendCompletion,
    RecvCompletion,
    SendCompletionAck,
    RecvCompletionAck,
    SendAckConfirmation,
    RecvAckConfirmation,
    GracefulShutdown,
    HardShutdown,
    RequestFin
};

inline constexpr char c_completionAck[] = {'A', 'C', 'K', '!'};
}


using ctsIoPatternProtocolTcpClient = struct ctsIOPatternProtocolTcpClient_t;
using ctsIoPatternProtocolTcpServer = struct ctsIOPatternProtocolTcpServer_t;

template <typename Protocol>
class ctsIoPatternProtocolPolicy // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
{
    static_assert(std::is_same_v<Protocol, ctsIoPatternProtocolTcpClient> || std::is_same_v<Protocol, ctsIoPatternProtocolTcpServer>,
        "ctsIoPatternProtocolPolicy supports only ctsIoPatternProtocolTcpClient and ctsIoPatternProtocolTcpServer");

private:
    enum class InternalPatternState : std::uint8_t
    {
        Initialized,
        MoreIo,
        ServerSendConnectionGuid,
        ClientRecvConnectionGuid,
        ServerSendFinalStatus,
        ClientRecvServerStatus,
        ClientSendCompletionAck,
        ServerRecvCompletionAck,
        ServerSendAckConfirmation,
        ClientRecvAckConfirmation,
        ClientRecvAckConfirmationAfterFin,
        GracefulShutdown,
        HardShutdown,
        RequestFin,
        CompletedTransfer,
        ErrorIoFailed
    };

    // tracking current bytes 
    uint64_t m_confirmedBytes = 0;
    // need to know when to stop
    uint64_t m_maxTransfer = 0;
    // need to know in-flight bytes
    uint64_t m_inFlightBytes = 0;
    // tracking the specific error for this connection
    uint32_t m_lastError = c_statusIoRunning;
    uint32_t m_completionReceiveOffset = 0;
    // tracking the pattern state
    InternalPatternState m_internalState = InternalPatternState::Initialized;
    // track if waiting for the prior state to complete
    bool m_pendedState = false;
    const bool m_requireAck;

    ctsIoPatternError ReceiveCompletion(const ctsTask& task, uint32_t bytes, const char* expected) noexcept
    {
        if (0 == bytes || bytes > c_completionMessageSize - m_completionReceiveOffset)
        {
            return ctsIoPatternError::TooFewBytes;
        }
        m_completionReceiveOffset += bytes;
        if (m_completionReceiveOffset < c_completionMessageSize)
        {
            return ctsIoPatternError::NoError;
        }
        m_completionReceiveOffset = 0;
        return memcmp(task.m_buffer, expected, c_completionMessageSize) == 0 ?
            ctsIoPatternError::SuccessfullyCompleted : ctsIoPatternError::TooFewBytes;
    }

public:
    explicit ctsIoPatternProtocolPolicy(bool requireAck = true) noexcept :
        m_maxTransfer(ctsConfig::GetTransferSize()),
        m_requireAck(requireAck)
    {
    }

    [[nodiscard]] uint32_t GetCompletionReceiveOffset() const noexcept
    {
        return m_completionReceiveOffset;
    }

    uint64_t GetRemainingTransfer() const noexcept
    {
        //
        // Guard our internal tracking - all protocol logic assumes these rules
        //
        const auto alreadyTransferred = m_confirmedBytes + m_inFlightBytes;

        CTS_FAIL_FAST_IF_MSG(
            alreadyTransferred < m_confirmedBytes || alreadyTransferred < m_inFlightBytes,
            "ctsIOPatternState internal overflow (already_transferred = m_confirmedBytes + m_inFlightBytes)\n"
            "already_transferred: %llu\n"
            "m_confirmedBytes: %llu\n"
            "m_inFlightBytes: %llu\n",
            alreadyTransferred,
            m_confirmedBytes,
            m_inFlightBytes);
        CTS_FAIL_FAST_IF_MSG(
            alreadyTransferred > m_maxTransfer,
            "ctsIOPatternState internal error: bytes already transferred (%llu) is >= the total we're expected to transfer (%llu)\n",
            alreadyTransferred, m_maxTransfer);

        return m_maxTransfer - alreadyTransferred;
    }

    uint64_t GetMaxTransfer() const noexcept
    {
        return m_maxTransfer;
    }

    void SetMaxTransfer(uint64_t newMaxTransfer) noexcept
    {
        m_maxTransfer = newMaxTransfer;
    }

    bool IsCompleted() const noexcept
    {
        return m_internalState == InternalPatternState::CompletedTransfer ||
               m_internalState == InternalPatternState::ErrorIoFailed;
    }

    // true while payload IO is being scheduled (legacy ctsIoPatternState::IsCurrentStateMoreIo);
    // the engine captures it before a completion changes the state (contract section 1, L3)
    // PP7: see CompleteIo
    bool IsCurrentStateMoreIo() const noexcept
    {
        return m_internalState == InternalPatternState::MoreIo;
    }

    // Records the first error with the legacy rule (ctsIOPattern.h UpdateLastError): only while running
    // (c_statusIoRunning); 0 is stored immediately unless the protocol has failed; a non-zero error is
    // stored only if the protocol treats it as a failure; the protocol may instead record success when the
    // error ends the connection.
    // The one exception is UpdateLastPatternError(CorruptedBytes), which always replaces the recorded value (U8).
    uint32_t UpdateLastError(DWORD errorCode) noexcept
    {
        if (c_statusIoRunning == m_lastError)
        {
            UpdateErrorPerProtocol(errorCode);
            if (NO_ERROR == errorCode)
            {
                if (InternalPatternState::ErrorIoFailed != m_internalState)
                {
                    m_lastError = NO_ERROR;
                }
            }
            else if (InternalPatternState::ErrorIoFailed == m_internalState)
            {
                m_lastError = errorCode;
                m_pendedState = false;
            }
        }
        return m_lastError;
    }

    // Maps a CompletedTask result to the template's status codes (details::pattern::c_statusError*)
    // A pattern failure always ends the transfer, even if a caller already recorded success.
    // TooFewBytes records NotAllDataTransferred, TooFewBytesNoData records NoDataTransferred and
    // NoConnectionGuid records NoConnectionGuid
    void UpdateLastPatternError(ctsIoPatternError patternError) noexcept
    {
        switch (patternError)
        {
            case ctsIoPatternError::CorruptedBytes:
                // corrupted data is the worst possible failure (U8): it always fails the connection
                // immediately and takes precedence over any recorded success or earlier error.
                // Legacy ignores it once any result is recorded.
                PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::UpdateLastPatternError : ErrorIoFailed (CorruptedBytes)\n");
                m_internalState = InternalPatternState::ErrorIoFailed;
                m_pendedState = false;
                m_lastError = details::pattern::c_statusErrorDataDidNotMatchBitPattern;
                break;

            case ctsIoPatternError::TooFewBytes:
                PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::UpdateLastPatternError : ErrorIoFailed (TooFewBytes)\n");
                m_internalState = InternalPatternState::ErrorIoFailed;
                UpdateLastError(details::pattern::c_statusErrorNotAllDataTransferred);
                break;

            case ctsIoPatternError::TooFewBytesNoData:
                PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::UpdateLastPatternError : ErrorIoFailed (TooFewBytesNoData)\n");
                m_internalState = InternalPatternState::ErrorIoFailed;
                UpdateLastError(details::pattern::c_statusErrorNoDataTransferred);
                break;

            case ctsIoPatternError::NoConnectionGuid:
                PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::UpdateLastPatternError : ErrorIoFailed (NoConnectionGuid)\n");
                m_internalState = InternalPatternState::ErrorIoFailed;
                UpdateLastError(details::pattern::c_statusErrorNoConnectionGuid);
                break;

            case ctsIoPatternError::TooManyBytes:
                PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::UpdateLastPatternError : ErrorIoFailed (TooManyBytes)\n");
                m_internalState = InternalPatternState::ErrorIoFailed;
                UpdateLastError(details::pattern::c_statusErrorTooMuchDataTransferred);
                break;

            case ctsIoPatternError::SuccessfullyCompleted:
                UpdateLastError(NO_ERROR);
                break;

            case ctsIoPatternError::NoError:
                [[fallthrough]];
            case ctsIoPatternError::ErrorIoFailed:
                break;
        }
    }

    // c_statusIoRunning while running, 0 on success, otherwise the first error,
    // except that data corruption (CorruptedBytes, U8) always replaces whatever was recorded
    uint32_t GetLastError() const noexcept
    {
        return m_lastError;
    }

    // callers are expected to follow this pattern when working with tasks:
    //
    // AdvanceToNextPatternType() : returns what is expected next in the protocol
    // NotifyNextTask() : updates the state machine with what task is about to be processed
    // CompletedTask() : updates the state machine with the result of the processed task
    //
    // AdvanceToNextPatternType() ADVANCES the state machine (it is not a query): a protocol step it returns is marked
    // pended, so calling it again before that step's CompletedTask() returns NoIo. Call it once per task.

    details::pattern::ctsIoPatternType AdvanceToNextPatternType() noexcept;
    void NotifyNextTask(const ctsTask& nextTask) noexcept;
    // returns the legacy ctsIoPatternState::CompletedTask result and records it with UpdateLastPatternError
    ctsIoPatternError CompletedTask(const ctsTask& completedTask, uint32_t completedTransferredBytes) noexcept;

private:
    //
    // these private methods are specialized by the Protocol specified in the class template
    //
    details::pattern::ctsIoPatternType GetNextPatternTypePerProtocol() noexcept;
    ctsIoPatternError CompletedTaskPerProtocol(const ctsTask& completedTask, uint32_t completedTransferredBytes) noexcept;
    void UpdateErrorPerProtocol(DWORD errorCode) noexcept;
};

template <typename Protocol>
details::pattern::ctsIoPatternType ctsIoPatternProtocolPolicy<Protocol>::AdvanceToNextPatternType() noexcept
{
    //
    // If already indicated the next state, wait for it to complete before giving another task
    //
    if (m_pendedState)
    {
        return details::pattern::ctsIoPatternType::NoIo;
    }
    //
    // All protocols respect max_transfer
    //
    if (InternalPatternState::MoreIo == m_internalState)
    {
        if (m_confirmedBytes + m_inFlightBytes < m_maxTransfer)
        {
            return details::pattern::ctsIoPatternType::MoreIo;
        }
        return details::pattern::ctsIoPatternType::NoIo;
    }
    //
    // If already failed, don't continue processing
    //
    if (InternalPatternState::ErrorIoFailed == m_internalState)
    {
        return details::pattern::ctsIoPatternType::NoIo;
    }

    details::pattern::ctsIoPatternType nextType{};
    switch (m_internalState)
    {
        case InternalPatternState::Initialized:
            // the role is fixed at compile time by the Protocol tag (Q6)
            if constexpr (std::is_same_v<Protocol, ctsIoPatternProtocolTcpServer>)
            {
                PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::AdvanceToNextPatternType : ServerSendConnectionGuid\n");
                m_pendedState = true;
                m_internalState = InternalPatternState::ServerSendConnectionGuid;
                nextType = details::pattern::ctsIoPatternType::SendConnectionGuid;
            }
            else
            {
                PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::AdvanceToNextPatternType : RecvConnectionGuid\n");
                m_pendedState = true;
                m_internalState = InternalPatternState::ClientRecvConnectionGuid;
                nextType = details::pattern::ctsIoPatternType::RecvConnectionGuid;
            }
            break;

        case InternalPatternState::ServerSendConnectionGuid: // both client and server start IO after the connection ID is shared
        case InternalPatternState::ClientRecvConnectionGuid:
            PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::AdvanceToNextPatternType : MoreIo\n");
            m_internalState = InternalPatternState::MoreIo;
            nextType = details::pattern::ctsIoPatternType::MoreIo;
            break;

        default:
            nextType = GetNextPatternTypePerProtocol();
    }

    return nextType;
}

template <typename Protocol>
void ctsIoPatternProtocolPolicy<Protocol>::NotifyNextTask(const ctsTask& nextTask) noexcept
{
    if (nextTask.m_trackIo)
    {
        m_inFlightBytes += nextTask.m_bufferLength;
    }
}

template <typename Protocol>
ctsIoPatternError ctsIoPatternProtocolPolicy<Protocol>::CompletedTask(const ctsTask& completedTask, uint32_t completedTransferredBytes) noexcept
{
    m_pendedState = false;
    //
    // If already failed, don't continue processing
    //
    if (InternalPatternState::ErrorIoFailed == m_internalState)
    {
        return ctsIoPatternError::ErrorIoFailed;
    }
    //
    // if failed to receive our connection id, don't continue processing
    //
    if (InternalPatternState::ServerSendConnectionGuid == m_internalState || InternalPatternState::ClientRecvConnectionGuid == m_internalState)
    {
        // must have received the full id otherwise fail early
        if (completedTransferredBytes != ctsStatistics::ConnectionIdLength)
        {
            PRINT_DEBUG_INFO(
                L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (TooFewBytes) [transferred %u, Expected ConnectionID (%u)]\n",
                completedTransferredBytes, ctsStatistics::ConnectionIdLength);
            UpdateLastPatternError(ctsIoPatternError::NoConnectionGuid);
            return ctsIoPatternError::TooFewBytes;
        }
    }
    //
    // look to validate the IO
    //
    if (completedTask.m_trackIo)
    {
        // 
        // Checking for an inconsistent internal state 
        //
        CTS_FAIL_FAST_IF_MSG(
            completedTransferredBytes > m_inFlightBytes,
            "ctsIOPatternState::completedTask : ctsIOTask (%p) returned more bytes (%u) than were in flight (%llu)",
            &completedTask, completedTransferredBytes, m_inFlightBytes);
        CTS_FAIL_FAST_IF_MSG(
            completedTask.m_bufferLength > m_inFlightBytes,
            "ctsIOPatternState::completedTask : the ctsIOTask (%p) had requested more bytes (%u) than were in-flight (%llu)\n",
            &completedTask, completedTask.m_bufferLength, m_inFlightBytes);
        CTS_FAIL_FAST_IF_MSG(
            completedTransferredBytes > completedTask.m_bufferLength,
            "ctsIOPatternState::completedTask : ctsIOTask (%p) returned more bytes (%u) than were posted (%u)\n",
            &completedTask, completedTransferredBytes, completedTask.m_bufferLength);
        //
        // now update our internal tracking of bytes in-flight / completed
        //
        m_inFlightBytes -= completedTask.m_bufferLength;
        m_confirmedBytes += completedTransferredBytes;
    }
    //
    // notify the protocol of the completed task
    //
    const auto result = CompletedTaskPerProtocol(completedTask, completedTransferredBytes);
    UpdateLastPatternError(result);
    // callers see the legacy outcome: the specific TooFewBytes variants are only for the recorded status
    return ctsIoPatternError::TooFewBytesNoData == result ? ctsIoPatternError::TooFewBytes : result;
}

template <>
inline void ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>::UpdateErrorPerProtocol(DWORD errorCode) noexcept
{
    if (errorCode != 0 && !IsCompleted())
    {
        PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::update_error : ErrorIoFailed\n");
        m_internalState = InternalPatternState::ErrorIoFailed;
    }
}

template <>
inline void ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpServer>::UpdateErrorPerProtocol(DWORD errorCode) noexcept
{
    if (errorCode != 0 && !IsCompleted())
    {
        // The client's RST can race the server's DONE send completion after all payload IO has completed.
        const bool resetAfterPayload = InternalPatternState::ServerSendFinalStatus == m_internalState &&
            m_pendedState && WSAECONNRESET == errorCode;
        if (resetAfterPayload && m_requireAck)
        {
            // Only a valid ACK can establish delivery; the local send status cannot.
            m_internalState = InternalPatternState::ServerRecvCompletionAck;
            m_pendedState = false;
        }
        else if (resetAfterPayload ||
            // A rude client can reset before the returned ACK! send completes.
            // The client's ACK! already proved delivery of DONE.
            (InternalPatternState::ServerSendAckConfirmation == m_internalState && m_pendedState && WSAECONNRESET == errorCode) ||
            (InternalPatternState::RequestFin == m_internalState &&
            (WSAECONNRESET == errorCode || (!m_requireAck && (WSAETIMEDOUT == errorCode || WSAECONNABORTED == errorCode)))))
        {
            // this is actually OK - the client may have just sent an RST instead of a graceful FIN
            m_internalState = InternalPatternState::CompletedTransfer;
            // must update pended since the IO is no longer pended, 
            // - but the class doesn't realize this since we are not moving to a failed internal state
            m_pendedState = false;
            // the transfer succeeded: record it now, so the caller has no IO left to complete
            m_lastError = NO_ERROR;
        }
        else
        {
            PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::update_error : ErrorIoFailed\n");
            m_internalState = InternalPatternState::ErrorIoFailed;
        }
    }
}

template <>
inline details::pattern::ctsIoPatternType ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>::GetNextPatternTypePerProtocol() noexcept
{
    switch (m_internalState)
    {
        case InternalPatternState::ClientRecvServerStatus:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::RecvCompletion;

        case InternalPatternState::ClientSendCompletionAck:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::SendCompletionAck;

        case InternalPatternState::ClientRecvAckConfirmation:
        case InternalPatternState::ClientRecvAckConfirmationAfterFin:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::RecvAckConfirmation;

        case InternalPatternState::GracefulShutdown:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::GracefulShutdown;

        case InternalPatternState::HardShutdown:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::HardShutdown;

        case InternalPatternState::RequestFin:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::RequestFin;

        case InternalPatternState::CompletedTransfer:
            [[fallthrough]];
        case InternalPatternState::ErrorIoFailed:
            return details::pattern::ctsIoPatternType::NoIo;

        default:
            CTS_FAIL_FAST_MSG(
                "ctsIOPatternState::get_next_task was called in an invalid state (%d): dt %p ctsTraffic!ctsTraffic::ctsIOPatternState",
                m_internalState, this);
    }
}

template <>
inline details::pattern::ctsIoPatternType ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpServer>::GetNextPatternTypePerProtocol() noexcept
{
    switch (m_internalState)
    {
        case InternalPatternState::ServerSendFinalStatus:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::SendCompletion;

        case InternalPatternState::ServerRecvCompletionAck:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::RecvCompletionAck;

        case InternalPatternState::ServerSendAckConfirmation:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::SendAckConfirmation;

        case InternalPatternState::RequestFin:
            m_pendedState = true;
            return details::pattern::ctsIoPatternType::RequestFin;

        case InternalPatternState::CompletedTransfer:
            [[fallthrough]];
        case InternalPatternState::ErrorIoFailed:
            return details::pattern::ctsIoPatternType::NoIo;

        default:
            CTS_FAIL_FAST_MSG(
                "ctsIOPatternState::get_next_task was called in an invalid state (%d): dt %p ctsTraffic!ctsTraffic::ctsIOPatternState",
                m_internalState, this);
    }
}

template <>
inline ctsIoPatternError ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpClient>::CompletedTaskPerProtocol(const ctsTask& completedTask, uint32_t completedTransferredBytes) noexcept
{
    const auto alreadyTransferred = m_confirmedBytes + m_inFlightBytes;
    //
    // TCP has a full state machine
    //
    if (alreadyTransferred < m_maxTransfer)
    {
        // guard against the client gracefully exiting before the completion of the transfer
        if (0 == completedTransferredBytes)
        {
            PRINT_DEBUG_INFO(
                L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (TooFewBytes) [transferred %llu, expected transfer %llu]\n",
                alreadyTransferred, m_maxTransfer);
            return 0 == alreadyTransferred ? ctsIoPatternError::TooFewBytesNoData : ctsIoPatternError::TooFewBytes;
        }
    }
    else if (alreadyTransferred == m_maxTransfer)
    {
        // With TCP, if inFlightBytes > 0, we are not yet done
        // - we need to wait for that pended IO to complete
        if (0 == m_inFlightBytes)
        {
            // clients will recv the server status, then process their shutdown sequence
            switch (m_internalState)
            {
                case InternalPatternState::MoreIo:
                    PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : ClientRecvServerStatus\n");
                    m_internalState = InternalPatternState::ClientRecvServerStatus;
                    break;

                case InternalPatternState::ClientRecvServerStatus:
                    if (m_requireAck)
                    {
                        const auto result = ReceiveCompletion(completedTask, completedTransferredBytes, c_completionMessage);
                        if (ctsIoPatternError::SuccessfullyCompleted != result)
                        {
                            return result;
                        }
                        m_internalState = InternalPatternState::ClientSendCompletionAck;
                        break;
                    }
                    // process the server's returned status
                    if (completedTransferredBytes != 4)
                    {
                        PRINT_DEBUG_INFO(
                            L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (Server didn't return a completion - returned %u bytes)\n",
                            completedTransferredBytes);
                        return ctsIoPatternError::TooFewBytes;
                    }
                    else if (memcmp(completedTask.m_buffer, c_completionMessage, c_completionMessageSize) != 0)
                    {
                        PRINT_DEBUG_INFO(
                            L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (Server didn't return a correct completion message - expected DONE)\n");
                        return ctsIoPatternError::TooFewBytes;
                    }
                    else
                    {
                        if (ctsConfig::TcpShutdownType::GracefulShutdown == ctsConfig::GetShutdownType())
                        {
                            PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : GracefulShutdown\n");
                            m_internalState = InternalPatternState::GracefulShutdown;
                        }
                        else
                        {
                            PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : HardShutdown\n");
                            m_internalState = InternalPatternState::HardShutdown;
                        }
                    }
                    break;

                case InternalPatternState::ClientSendCompletionAck:
                    if (completedTransferredBytes != sizeof(details::pattern::c_completionAck))
                    {
                        return ctsIoPatternError::TooFewBytes;
                    }
                    m_internalState = ctsConfig::TcpShutdownType::GracefulShutdown == ctsConfig::GetShutdownType() ?
                        InternalPatternState::GracefulShutdown : InternalPatternState::ClientRecvAckConfirmation;
                    break;

                case InternalPatternState::ClientRecvAckConfirmation:
                case InternalPatternState::ClientRecvAckConfirmationAfterFin:
                    {
                        const auto result = ReceiveCompletion(completedTask, completedTransferredBytes, details::pattern::c_completionAck);
                        if (ctsIoPatternError::SuccessfullyCompleted != result)
                        {
                            return result;
                        }
                        m_internalState = InternalPatternState::ClientRecvAckConfirmationAfterFin == m_internalState ?
                            InternalPatternState::RequestFin : InternalPatternState::HardShutdown;
                        break;
                    }

                case InternalPatternState::GracefulShutdown:
                    m_internalState = m_requireAck ?
                        InternalPatternState::ClientRecvAckConfirmationAfterFin : InternalPatternState::RequestFin;
                    break;

                case InternalPatternState::HardShutdown:
                    PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : CompletedTransfer\n");
                    m_internalState = InternalPatternState::CompletedTransfer;
                    return ctsIoPatternError::SuccessfullyCompleted;

                case InternalPatternState::RequestFin:
                    if (completedTransferredBytes != 0)
                    {
                        PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (TooManyBytes)\n");
                        return ctsIoPatternError::TooManyBytes;
                    }
                    PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : CompletedTransfer\n");
                    m_internalState = InternalPatternState::CompletedTransfer;
                    return ctsIoPatternError::SuccessfullyCompleted;

                default:
                    CTS_FAIL_FAST_MSG(
                        "ctsIOPatternState::completedTask - invalid internal state (%d): dt %p ctsTraffic!ctsTraffic::ctsIOPatternState, dt %p ctsTraffic!ctsTraffic::ctsIOTask",
                        m_internalState, this, &completedTask);
            }
        }
    }
    else
    {
        // if (already_transferred > max_transfer)
        PRINT_DEBUG_INFO(
            L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (TooManyBytes) [transferred %llu, expected transfer %llu]\n",
            alreadyTransferred, m_maxTransfer);
        return ctsIoPatternError::TooManyBytes;
    }

    return ctsIoPatternError::NoError;
}

template <>
inline ctsIoPatternError ctsIoPatternProtocolPolicy<ctsIoPatternProtocolTcpServer>::CompletedTaskPerProtocol(
    const ctsTask& completedTask, uint32_t completedTransferredBytes) noexcept
{
    const auto alreadyTransferred = m_confirmedBytes + m_inFlightBytes;
    //
    // TCP has a full state machine
    //
    if (alreadyTransferred < m_maxTransfer)
    {
        // guard against the client gracefully exiting before the completion of the transfer
        if (0 == completedTransferredBytes)
        {
            PRINT_DEBUG_INFO(
                L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (TooFewBytes) [transferred %llu, expected transfer %llu]\n",
                alreadyTransferred, m_maxTransfer);
            return 0 == alreadyTransferred ? ctsIoPatternError::TooFewBytesNoData : ctsIoPatternError::TooFewBytes;
        }
    }
    else if (alreadyTransferred == m_maxTransfer)
    {
        // With TCP, if inFlightBytes > 0, we are not yet done
        // - we need to wait for that pended IO to complete
        if (0 == m_inFlightBytes)
        {
            // servers will first send their final status before starting their shutdown sequence
            switch (m_internalState)
            {
                case InternalPatternState::MoreIo:
                    PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : ServerSendFinalStatus\n");
                    m_internalState = InternalPatternState::ServerSendFinalStatus;
                    break;

                case InternalPatternState::ServerSendFinalStatus:
                    // a short control send is a failure, consistent with ServerSendAckConfirmation
                    if (completedTransferredBytes != c_completionMessageSize)
                    {
                        PRINT_DEBUG_INFO(
                            L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (TooFewBytes) [sent %u bytes of the final status]\n",
                            completedTransferredBytes);
                        return ctsIoPatternError::TooFewBytes;
                    }
                    m_internalState = m_requireAck ? InternalPatternState::ServerRecvCompletionAck : InternalPatternState::RequestFin;
                    break;

                case InternalPatternState::ServerRecvCompletionAck:
                    {
                        const auto result = ReceiveCompletion(completedTask, completedTransferredBytes, details::pattern::c_completionAck);
                        if (ctsIoPatternError::SuccessfullyCompleted != result)
                        {
                            return result;
                        }
                        m_internalState = InternalPatternState::ServerSendAckConfirmation;
                        break;
                    }

                case InternalPatternState::ServerSendAckConfirmation:
                    if (completedTransferredBytes != sizeof(details::pattern::c_completionAck))
                    {
                        return ctsIoPatternError::TooFewBytes;
                    }
                    m_internalState = InternalPatternState::RequestFin;
                    break;

                case InternalPatternState::RequestFin:
                    if (completedTransferredBytes != 0)
                    {
                        PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (TooManyBytes)\n");
                        return ctsIoPatternError::TooManyBytes;
                    }
                    PRINT_DEBUG_INFO(L"\t\tctsIOPatternState::completedTask : CompletedTransfer\n");
                    m_internalState = InternalPatternState::CompletedTransfer;
                    return ctsIoPatternError::SuccessfullyCompleted;

                default:
                    CTS_FAIL_FAST_MSG(
                        "ctsIOPatternState::completedTask - invalid internal state (%d): dt %p ctsTraffic!ctsTraffic::ctsIOPatternState",
                        m_internalState, this);
            }
        }
    }
    else
    {
        // if (already_transferred > max_transfer)
        PRINT_DEBUG_INFO(
            L"\t\tctsIOPatternState::completedTask : ErrorIoFailed (TooManyBytes) [transferred %llu, expected transfer %llu]\n",
            alreadyTransferred, m_maxTransfer);
        return ctsIoPatternError::TooManyBytes;
    }

    return ctsIoPatternError::NoError;
}
}
