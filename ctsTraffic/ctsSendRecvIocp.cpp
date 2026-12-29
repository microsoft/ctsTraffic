/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// cpp headers
#include <memory>
// os headers
#include <Windows.h>
// ctl headers
#include <ctThreadIocp.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsSocket.h"
#include "ctsIOTask.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

using ctsTraffic::ctsConfig::g_configSettings;

namespace ctsTraffic
{
    static uint32_t ctsSendRecvInitiateIo(
        const std::shared_ptr<ctsSocket>& sharedSocket,
        const ctsSocket::SocketReference& lockedSocket) noexcept;

    namespace
    {
        struct ctsSendRecvStatus // NOLINT(clang-diagnostic-padded): tail padding is the minimum for this layout
        {
            // Winsock error code
            uint32_t m_ioErrorCode = NO_ERROR;
            // flag if to request another ctsIOTask
            bool m_ioDone = false;
            // returns if IO was started (since can return !io_done, but I/O wasn't started yet)
            bool m_ioStarted = false;
        };
    }

    static ctsSendRecvStatus ctsSendRecvCompleteTask(
        ctsIoPatternInterface& pattern, const ctsTask& task, uint32_t transferred, uint32_t error) noexcept
    {
        switch (const auto status = pattern.CompleteIo(task, transferred, error))
        {
        case ctsIoStatus::ContinueIo:
            return {};
        case ctsIoStatus::CompletedIo:
            return {.m_ioDone = true};
        case ctsIoStatus::FailedIo:
            return {.m_ioErrorCode = pattern.GetLastPatternError(), .m_ioDone = true};
        default:
            FAIL_FAST_MSG("ctsSendRecvIocp: unknown ctsSocket::IOStatus - %d\n", status);
        }
    }

    // IO Threadpool completion callback 
    static void ctsSendRecvCompletionCallback(
        _In_ OVERLAPPED* pOverlapped,
        const std::weak_ptr<ctsSocket>& weakSocket,
        const ctsTask& task) noexcept
    {
        const auto sharedSocket(weakSocket.lock());
        if (!sharedSocket)
        {
            return;
        }

        uint32_t gle = NO_ERROR;

        // hold a reference on the socket
        const auto lockedSocket = sharedSocket->AcquireSocketLock();
        const auto lockedPattern = lockedSocket.GetPattern();
        if (!lockedPattern)
        {
            gle = WSAECONNABORTED;
        }

        const auto socket = lockedSocket.GetSocket();
        DWORD transferred = 0;
        if (gle == NO_ERROR)
        {
            // try to get the success/error code and bytes transferred (under the socket lock)
            // if we no longer have a valid socket or the pattern was destroyed, return early
            if (INVALID_SOCKET == socket)
            {
                gle = WSAECONNABORTED;
            }
            else
            {
                DWORD flags{};
                if (!WSAGetOverlappedResult(socket, pOverlapped, &transferred, FALSE, &flags))
                {
                    gle = WSAGetLastError();
                }
            }
        }

        // write to PrintError if the IO failed
        const char* functionName = ctsTaskAction::Send == task.m_ioAction ? "WSASend" : "WSARecv";
        if (gle != NO_ERROR)
        {
            PRINT_DEBUG_INFO(L"\t\tIO Failed: %hs (%u) [ctsSendRecvIocp]\n", functionName, gle);
        }

        if (lockedPattern)
        {
            // see if complete_io requests more IO
            switch (const ctsIoStatus protocolStatus = lockedPattern->CompleteIo(task, transferred, gle))
            {
            case ctsIoStatus::ContinueIo:
                // more IO is requested from the protocol : invoke the new IO call while holding a ref-count to the prior IO
                gle = ctsSendRecvInitiateIo(sharedSocket, lockedSocket);
                break;

            case ctsIoStatus::CompletedIo:
                // no more IO is requested from the protocol : indicate success
                gle = NO_ERROR;
                break;

            case ctsIoStatus::FailedIo:
                // write out the error to the error log since the protocol sees this as a hard error
                ctsConfig::PrintErrorIfFailed(functionName, gle);
                // protocol sees this as a failure : capture the error the protocol recorded
                gle = lockedPattern->GetLastPatternError();
                break;

            default:
                FAIL_FAST_MSG("ctsSendRecvIocp : unknown ctsSocket::IOStatus %d", protocolStatus);
            }
        }

        // always decrement *after* attempting new IO : the prior IO is now formally "done"
        if (sharedSocket->DecrementIo() == 0)
        {
            // if we have no more IO pended, complete the state
            sharedSocket->CompleteState(gle);
        }
    }

    //
    // Attempts the IO specified in the ctsIOTask on the ctsSocket
    //
    // ** ctsSocket::increment_io must have been called before this function was invoked
    //
    static ctsSendRecvStatus ctsSendRecvProcessTask(SOCKET socket, const std::shared_ptr<ctsSocket>& sharedSocket, const std::shared_ptr<ctsIoPatternInterface>& sharedPattern, const ctsTask& nextIo) noexcept
    {
        ctsSendRecvStatus returnStatus;

        // if we no longer have a valid socket return early
        if (INVALID_SOCKET == socket)
        {
            const auto status = ctsSendRecvCompleteTask(*sharedPattern, nextIo, 0, WSAECONNABORTED);
            return status.m_ioDone ? status : ctsSendRecvStatus{.m_ioErrorCode = WSAECONNABORTED, .m_ioDone = true};
        }

        if (ctsTaskAction::GracefulShutdown == nextIo.m_ioAction)
        {
            if (shutdown(socket, SD_SEND) != 0)
            {
                returnStatus.m_ioErrorCode = WSAGetLastError();
                PRINT_DEBUG_INFO(L"\t\tIO Failed: shutdown(SD_SEND) (%d) [ctsSendRecvIocp]\n", returnStatus.m_ioErrorCode);
            }
            else
            {
                PRINT_DEBUG_INFO(L"\t\tIO successfully called shutdown(SD_SEND) (%d) [ctsSendRecvIocp]\n", returnStatus.m_ioErrorCode);
            }
            return ctsSendRecvCompleteTask(*sharedPattern, nextIo, 0, returnStatus.m_ioErrorCode);
        }
        else if (ctsTaskAction::HardShutdown == nextIo.m_ioAction)
        {
            // pass through -1 to force an RST with the closesocket
            const auto error = sharedSocket->CloseSocket(static_cast<uint32_t>(SOCKET_ERROR));
            const auto status = ctsSendRecvCompleteTask(*sharedPattern, nextIo, 0, error);
            return status.m_ioDone ? status : ctsSendRecvStatus{.m_ioErrorCode = WSAECONNABORTED, .m_ioDone = true};
        }
        else
        {
            try
            {
                // attempt to allocate an IO thread-pool object
                const auto ioThreadPool = sharedSocket->GetIocpThreadpool();
                if (!ioThreadPool)
                {
                    const auto status = ctsSendRecvCompleteTask(*sharedPattern, nextIo, 0, WSAECONNABORTED);
                    return status.m_ioDone ? status : ctsSendRecvStatus{.m_ioErrorCode = WSAECONNABORTED, .m_ioDone = true};
                }

                OVERLAPPED* const pOverlapped = ioThreadPool->new_request(
                    [weak_reference = std::weak_ptr(sharedSocket), nextIo](OVERLAPPED* pCallbackOverlapped) noexcept {
                        ctsSendRecvCompletionCallback(pCallbackOverlapped, weak_reference, nextIo);
                    });

                WSABUF wsaBuffer{};
                wsaBuffer.buf = nextIo.m_buffer + nextIo.m_bufferOffset;
                wsaBuffer.len = nextIo.m_bufferLength;

                PCSTR functionName{};
                if (ctsTaskAction::Send == nextIo.m_ioAction)
                {
                    if (nextIo.m_bufferLength == 0)
                    {
                        PRINT_DEBUG_INFO(L"\t\tIO sending zero bytes! [ctsSendRecvIocp]\n");
                    }

                    functionName = "WSASend";
                    if (WSASend(socket, &wsaBuffer, 1, nullptr, 0, pOverlapped, nullptr) != 0)
                    {
                        returnStatus.m_ioErrorCode = WSAGetLastError();
                    }
                }
                else
                {
                    functionName = "WSARecv";
                    const bool waitAll = nextIo.m_waitAll || (g_configSettings->Options & ctsConfig::OptionType::MsgWaitAll);
                    DWORD flags = waitAll ? MSG_WAITALL : 0;
                    if (WSARecv(socket, &wsaBuffer, 1, nullptr, &flags, pOverlapped, nullptr) != 0)
                    {
                        returnStatus.m_ioErrorCode = WSAGetLastError();
                    }
                }
                //
                // not calling complete_io if returned IO pended 
                // not calling complete_io if returned success but not handling inline completions
                //
                if (WSA_IO_PENDING == returnStatus.m_ioErrorCode ||
                    // ReSharper disable once CppRedundantParentheses
                    (NO_ERROR == returnStatus.m_ioErrorCode && !(g_configSettings->Options & ctsConfig::OptionType::HandleInlineIocp)))
                {
                    returnStatus.m_ioErrorCode = NO_ERROR;
                    returnStatus.m_ioStarted = true;
                    returnStatus.m_ioDone = false;
                }
                else
                {
                    // process the completion if the API call failed, or if it succeeded, and we're handling the completion inline, 
                    // determine # of bytes transferred, if any
                    DWORD bytesTransferred = 0;
                    if (NO_ERROR == returnStatus.m_ioErrorCode)
                    {
                        DWORD flags{};
                        if (!WSAGetOverlappedResult(socket, pOverlapped, &bytesTransferred, FALSE, &flags))
                        {
                            FAIL_FAST_MSG(
                                "WSAGetOverlappedResult failed (%d) after the IO request (%hs) succeeded", WSAGetLastError(), functionName);
                        }
                    }
                    else
                    {
                        PRINT_DEBUG_INFO(L"\t\tIO Failed: %hs (%d) [ctsSendRecvIocp]\n", functionName, returnStatus.m_ioErrorCode);
                    }

                    // must cancel the IOCP TP since IO is not pended
                    ioThreadPool->cancel_request(pOverlapped);
                    returnStatus = ctsSendRecvCompleteTask(*sharedPattern, nextIo, bytesTransferred, returnStatus.m_ioErrorCode);
                    ctsConfig::PrintErrorIfFailed(functionName, returnStatus.m_ioErrorCode);
                }
            }
            catch (...)
            {
                return ctsSendRecvCompleteTask(*sharedPattern, nextIo, 0, ctsConfig::PrintThrownException());
            }
        }

        return returnStatus;
    }

    static void ctsSendRecvTimerCallback(const std::weak_ptr<ctsSocket>& weakSocket, const ctsTask& nextIo) noexcept
    {
        // attempt to get a reference to the socket
        const auto sharedSocket(weakSocket.lock());
        if (!sharedSocket)
        {
            return;
        }

        // hold a reference on the socket
        const auto lockedSocket = sharedSocket->AcquireSocketLock();
        const auto lockedPattern = lockedSocket.GetPattern();
        if (!lockedPattern)
        {
            if (sharedSocket->DecrementIo() == 0)
            {
                sharedSocket->CompleteState(WSAECONNABORTED);
            }
            return;
        }
        // if lockedSocket has an INVALID_SOCKET, continue below to ctsSendRecvProcessTask
        // where it's handled appropriately

        // increment IO for this IO request
        sharedSocket->IncrementIo();

        // run the ctsIOTask (next_io) that was scheduled through the TP timer
        const auto status = ctsSendRecvProcessTask(lockedSocket.GetSocket(), sharedSocket, lockedPattern, nextIo);
        // if no IO was started, decrement the IO counter
        if (!status.m_ioStarted)
        {
            if (0 == sharedSocket->DecrementIo())
            {
                // this should never be zero since we should be holding a ref-count for this callback
                FAIL_FAST_MSG(
                    "The ref-count of the ctsSocket object (%p) fell to zero during a scheduled callback", sharedSocket.get());
            }
        }
        const auto ioError = status.m_ioDone ? status.m_ioErrorCode : ctsSendRecvInitiateIo(sharedSocket, lockedSocket);
        // Release the reference taken when the task was scheduled.
        if (sharedSocket->DecrementIo() == 0)
        {
            // if we have no more IO pended, complete the state
            sharedSocket->CompleteState(ioError);
        }
    }

    // Issues IO under the caller's socket lock; the caller owns finalization.
    static uint32_t ctsSendRecvInitiateIo(
        const std::shared_ptr<ctsSocket>& sharedSocket,
        const ctsSocket::SocketReference& lockedSocket) noexcept
    {
        const auto lockedPattern = lockedSocket.GetPattern();
        const auto socket = lockedSocket.GetSocket();
        if (!lockedPattern || INVALID_SOCKET == socket)
        {
            return WSAECONNABORTED;
        }

        ctsSendRecvStatus status{};
        while (!status.m_ioDone)
        {
            const ctsTask nextIo = lockedPattern->InitiateIo();
            if (ctsTaskAction::None == nextIo.m_ioAction)
            {
                // nothing failed, just no more IO right now
                break;
            }

            // increment IO for each individual request
            sharedSocket->IncrementIo();

            if (nextIo.m_timeOffsetMilliseconds > 0)
            {
                // set_timer can throw
                try
                {
                    sharedSocket->SetTimer(nextIo, ctsSendRecvTimerCallback);
                    status = {.m_ioDone = true, .m_ioStarted = true};
                }
                catch (...)
                {
                    // the task was not scheduled: return it to the pattern, as ctsSendRecvProcessTask does
                    status = ctsSendRecvCompleteTask(*lockedPattern, nextIo, 0, ctsConfig::PrintThrownException());
                }
            }
            else
            {
                status = ctsSendRecvProcessTask(socket, sharedSocket, lockedPattern, nextIo);
            }

            // if no IO was started, decrement the IO counter
            if (!status.m_ioStarted)
            {
                sharedSocket->DecrementIo();
            }
        }
        return status.m_ioErrorCode;
    }

    // The function registered with ctsConfig
    // ReSharper disable once CppUseInternalLinkage
    void ctsSendRecvIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept
    {
        const auto sharedSocket = weakSocket.lock();
        if (!sharedSocket)
        {
            return;
        }

        const auto lockedSocket = sharedSocket->AcquireSocketLock();
        const auto ioError = ctsSendRecvInitiateIo(sharedSocket, lockedSocket);
        if (sharedSocket->GetPendedIoCount() == 0)
        {
            sharedSocket->CompleteState(ioError);
        }
    }
} // namespace
