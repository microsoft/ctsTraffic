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

namespace ctsTraffic
{
// A synchronous ReadFile/WriteFile failure reports a Win32 code through GetLastError(), and records no
// NTSTATUS in the OVERLAPPED (WSAGetOverlappedResult returns WSA_IO_INCOMPLETE). Translate the codes a
// socket produces into the Winsock status WSAGetOverlappedResult reports for the same failure on the
// overlapped completion path; the IO pattern recognizes only the Winsock form (e.g. WSAECONNRESET).
// Any other code is returned unchanged.
static DWORD ctsReadWriteIocpWin32ToWinsockError(DWORD win32Error) noexcept
{
    switch (win32Error)
    {
        case ERROR_NETNAME_DELETED:
            return WSAECONNRESET;
        case ERROR_CONNECTION_ABORTED:
            return WSAECONNABORTED;
        case ERROR_CONNECTION_REFUSED:
            return WSAECONNREFUSED;
        case ERROR_NETWORK_UNREACHABLE:
            return WSAENETUNREACH;
        case ERROR_HOST_UNREACHABLE:
            return WSAEHOSTUNREACH;
        case ERROR_SEM_TIMEOUT:
            return WSAETIMEDOUT;
        default:
            return win32Error;
    }
}

static uint32_t ctsReadWriteIocpInitiateIo(
    const std::shared_ptr<ctsSocket>& sharedSocket,
    const ctsSocket::SocketReference& lockedSocket,
    _In_opt_ const ctsTask* pResumedTask = nullptr) noexcept;

// IO Threadpool completion callback 
static void ctsReadWriteIocpIoCompletionCallback(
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

    DWORD transferred = 0;
    const auto socket = lockedSocket.GetSocket();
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

    const char* functionName = ctsTaskAction::Send == task.m_ioAction ? "WriteFile" : "ReadFile";
    if (gle != NO_ERROR)
    {
        PRINT_DEBUG_INFO(L"\t\tIO Failed: %hs (%u) [ctsReadWriteIocp]\n", functionName, gle);
    }

    if (lockedPattern)
    {
        // see if complete_io requests more IO
        DWORD readwriteStatus = NO_ERROR;
        switch (const ctsIoStatus protocolStatus = lockedPattern->CompleteIo(task, transferred, gle))
        {
            case ctsIoStatus::ContinueIo:
                // more IO is requested from the protocol
                // - invoke the new IO call while holding a ref-count to the prior IO
                readwriteStatus = ctsReadWriteIocpInitiateIo(sharedSocket, lockedSocket);
                break;

            case ctsIoStatus::CompletedIo:
                // protocol didn't fail this IO: no more IO is requested from the protocol
                readwriteStatus = NO_ERROR;
                break;

            case ctsIoStatus::FailedIo:
                // write out the error
                ctsConfig::PrintErrorIfFailed(functionName, gle);
                // protocol sees this as a failure - capture the error the protocol recorded
                readwriteStatus = lockedPattern->GetLastPatternError();
                break;

            default:
                FAIL_FAST_MSG("ctsReadWriteIocp: unknown ctsSocket::IOStatus - %d\n", protocolStatus);
        }

        gle = readwriteStatus;
    }

    // always decrement *after* attempting new IO - the prior IO is now formally "done"
    if (sharedSocket->DecrementIo() == 0)
    {
        // if we have no more IO pended, complete the state
        sharedSocket->CompleteState(gle);
    }
}

static void ctsReadWriteIocpTimerCallback(const std::weak_ptr<ctsSocket>& weakSocket, const ctsTask& task) noexcept;

// Issues IO under the caller's socket lock and returns an error status, never an IO count.
// - pResumedTask: a delayed task whose delay has elapsed; it is issued first, as is (it is never delayed again)
static uint32_t ctsReadWriteIocpInitiateIo(
    const std::shared_ptr<ctsSocket>& sharedSocket,
    const ctsSocket::SocketReference& lockedSocket,
    const ctsTask* pResumedTask) noexcept
{
    const auto lockedPattern = lockedSocket.GetPattern();
    if (!lockedPattern)
    {
        return WSAECONNABORTED;
    }

    uint32_t ioError = NO_ERROR;

    const auto socket = lockedSocket.GetSocket();
    if (socket != INVALID_SOCKET)
    {
        auto ioDone = false;
        const auto completeInline = [&](const ctsTask& task, uint32_t transferredBytes = 0, const char* functionName = nullptr) noexcept {
            switch (const auto status = lockedPattern->CompleteIo(task, transferredBytes, ioError))
            {
                case ctsIoStatus::ContinueIo:
                    ioError = NO_ERROR;
                    break;

                case ctsIoStatus::CompletedIo:
                    ioError = NO_ERROR;
                    ioDone = true;
                    break;

                case ctsIoStatus::FailedIo:
                    if (functionName)
                    {
                        ctsConfig::PrintErrorIfFailed(functionName, ioError);
                    }
                    ioError = lockedPattern->GetLastPatternError();
                    ioDone = true;
                    break;

                default:
                    FAIL_FAST_MSG("ctsReadWriteIocp: unknown ctsSocket::IOStatus - %d\n", status);
            }
        };

        // loop until failure or initiate_io returns None
        while (!ioDone)
        {
            // each loop requests the next task, after the resumed task (if any) is issued
            const bool resumed = pResumedTask != nullptr;
            ctsTask nextIo = resumed ? *pResumedTask : lockedPattern->InitiateIo();
            pResumedTask = nullptr;
            if (ctsTaskAction::None == nextIo.m_ioAction)
            {
                break;
            }

            if (ctsTaskAction::GracefulShutdown == nextIo.m_ioAction)
            {
                if (0 != shutdown(socket, SD_SEND))
                {
                    ioError = WSAGetLastError();
                    PRINT_DEBUG_INFO(L"\t\tIO Failed: shutdown(SD_SEND) (%u) [ctsReadWriteIocp]\n", ioError);
                }
                else
                {
                    PRINT_DEBUG_INFO(L"\t\tIO successfully called shutdown(SD_SEND) [ctsReadWriteIocp]\n");
                }

                completeInline(nextIo);
                continue;
            }

            if (ctsTaskAction::HardShutdown == nextIo.m_ioAction)
            {
                // pass through -1 to force an RST with the closesocket
                ioError = sharedSocket->CloseSocket(static_cast<uint32_t>(SOCKET_ERROR));
                completeInline(nextIo);
                return ioDone ? ioError : WSAECONNABORTED;
            }

            // else we need to initiate another IO
            // add-ref the IO about to start
            sharedSocket->IncrementIo();

            if (!resumed && nextIo.m_timeOffsetMilliseconds > 0)
            {
                // the IO count is held until the timer callback issues the task
                try
                {
                    sharedSocket->SetTimer(nextIo, ctsReadWriteIocpTimerCallback);
                    // the timer callback continues requesting IO, as ctsSendRecvIocp
                    ioDone = true;
                }
                catch (...)
                {
                    // the task was not scheduled: return it to the pattern
                    ioError = ctsConfig::PrintThrownException();
                    sharedSocket->DecrementIo();
                    completeInline(nextIo);
                }
                continue;
            }

            std::shared_ptr<ctl::ctThreadIocp> ioThreadPool;
            OVERLAPPED* pOverlapped = nullptr;
            try
            {
                // these are the only calls which can throw in this function
                ioThreadPool = sharedSocket->GetIocpThreadpool();
                if (ioThreadPool)
                {
                    pOverlapped = ioThreadPool->new_request(
                        [weakSocket = std::weak_ptr(sharedSocket), nextIo](OVERLAPPED* pCallbackOverlapped) noexcept {
                            ctsReadWriteIocpIoCompletionCallback(pCallbackOverlapped, weakSocket, nextIo);
                        });
                }
            }
            catch (...)
            {
                ioError = ctsConfig::PrintThrownException();
            }

            if (ioError == NO_ERROR && (!ioThreadPool || !pOverlapped))
            {
                ioError = WSAECONNABORTED;
                sharedSocket->DecrementIo();
                completeInline(nextIo);
                return ioDone ? ioError : WSAECONNABORTED;
            }

            // if an exception prevented this IO from initiating,
            if (ioError != NO_ERROR)
            {
                sharedSocket->DecrementIo();
                completeInline(nextIo);
                continue;
            }

            char* ioBuffer = nextIo.m_buffer + nextIo.m_bufferOffset;
            const char* functionName = ctsTaskAction::Send == nextIo.m_ioAction ? "WriteFile" : "ReadFile";
            if (ctsTaskAction::Send == nextIo.m_ioAction)
            {
                if (!WriteFile(reinterpret_cast<HANDLE>(socket), ioBuffer, nextIo.m_bufferLength, nullptr, pOverlapped)) // NOLINT(performance-no-int-to-ptr)
                {
                    ioError = GetLastError();
                }
            }
            else
            {
                if (!ReadFile(reinterpret_cast<HANDLE>(socket), ioBuffer, nextIo.m_bufferLength, nullptr, pOverlapped)) // NOLINT(performance-no-int-to-ptr)
                {
                    ioError = GetLastError();
                }
            }
            //
            // not calling complete_io if IO pended, or if it succeeded without inline IOCP completions enabled
            //
            if (ERROR_IO_PENDING == ioError ||
                (NO_ERROR == ioError && !(ctsConfig::g_configSettings->Options & ctsConfig::OptionType::HandleInlineIocp)))
            {
                ioError = NO_ERROR;
            }
            else
            {
                DWORD bytesTransferred = 0;
                if (NO_ERROR == ioError)
                {
                    DWORD flags = 0;
                    if (!WSAGetOverlappedResult(socket, pOverlapped, &bytesTransferred, FALSE, &flags))
                    {
                        ioError = WSAGetLastError();
                    }
                }
                else
                {
                    ioError = ctsReadWriteIocpWin32ToWinsockError(ioError);
                }

                // must cancel the IOCP TP since IO is not pended
                ioThreadPool->cancel_request(pOverlapped);
                // decrement the IO count since it was not pended
                sharedSocket->DecrementIo();

                if (ioError != NO_ERROR)
                {
                    PRINT_DEBUG_INFO(L"\t\tIO Failed: %hs (%u) [ctsReadWriteIocp]\n", functionName, ioError);
                }

                completeInline(nextIo, bytesTransferred, functionName);
            }
        }
    }
    else
    {
        ioError = WSAECONNABORTED;
        if (pResumedTask)
        {
            // the socket was closed while the task was delayed: return it to the pattern
            lockedPattern->CompleteIo(*pResumedTask, 0, ioError);
        }
    }

    return ioError;
}

// the threadpool timer callback for a delayed task
static void ctsReadWriteIocpTimerCallback(const std::weak_ptr<ctsSocket>& weakSocket, const ctsTask& task) noexcept
{
    const auto sharedSocket(weakSocket.lock());
    if (!sharedSocket)
    {
        return;
    }

    const auto lockedSocket = sharedSocket->AcquireSocketLock();
    const auto ioError = ctsReadWriteIocpInitiateIo(sharedSocket, lockedSocket, &task);

    // release the IO count taken when the task was scheduled
    if (sharedSocket->DecrementIo() == 0)
    {
        sharedSocket->CompleteState(ioError);
    }
}

// The registered function with ctsConfig
// ReSharper disable once CppUseInternalLinkage
void ctsReadWriteIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept
{
    const auto sharedSocket = weakSocket.lock();
    if (!sharedSocket)
    {
        return;
    }

    const auto lockedSocket = sharedSocket->AcquireSocketLock();
    const auto ioError = ctsReadWriteIocpInitiateIo(sharedSocket, lockedSocket);
    if (sharedSocket->GetPendedIoCount() == 0)
    {
        sharedSocket->CompleteState(ioError);
    }
}
} // namespace
