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
// os headers
#include <Windows.h>
// project headers
#include "ctsSocket.h"

namespace ctsTraffic
{
//
// Common contract for every per-socket functor below (ctsXxx(weak_ptr<ctsSocket>)):
// - Invoked by ctsSocketState from its threadpool worker for exactly one stage
//   (Create / Connect / Accept / Io).
// - Must eventually call ctsSocket::CompleteState() exactly once for that stage, either inline
//   or from a later completion. Extra calls after the socket starts Closing are ignored, but
//   are a contract violation for the functor.
// - Must tolerate weakSocket.lock() == nullptr and INVALID_SOCKET (the socket may be shutting
//   down); in that case complete with an error (typically WSAECONNABORTED) if a reference was obtained.
// - Every pended IO must be bracketed by ctsSocket::IncrementIo()/DecrementIo() and every
//   ctThreadIocp::new_request() balanced by exactly one completion callback or cancel_request().
//
// Blocking connectors (ctsSimpleConnect, ctsConnectByName) hold the ctsSocket lock across the
// blocking connect call, so ctsSocket::Shutdown() for that socket blocks until connect returns
// (bounded only by the OS connect timeout).
//
// Init/Shutdown pairs (InitializeXxx / ShutdownXxx) are driven only via
// ctsConfigSettings::InitializeFunctors()/ShutdownFunctors():
// - InitializeXxx: call after ctsIoPatternSharedBuffersGuard::Initialize() and before broker->Start().
// - ShutdownXxx: call only after broker->Shutdown() has returned (every ctsSocket shut down).
//   ShutdownRioIocp() in particular cancels nothing: it waits until the count of outstanding RIO socket
//   contexts reaches zero, and will hang while any context's requests have not completed.
//

// ReSharper disable once CppInconsistentNaming
void ctsWSASocket(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;

void ctsConnectByName(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;

void ctsSimpleConnect(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;
[[nodiscard]] DWORD InitializeSimpleAccept() noexcept;
void ctsSimpleAccept(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;
void ShutdownSimpleAccept() noexcept;

// Must be invoked off g_configSettings->pTpEnvironment (for example, from wmain via
// InitializeFunctors()), because failure rollback synchronously drains ctThreadIocp.
// Fails only if no listener can be bound; AcceptEx post failures after binding are
// reported and retried with backoff, never returned. See ctsAcceptEx.cpp for the
// replenishment design.
[[nodiscard]] DWORD InitializeAcceptEx() noexcept;
void ctsAcceptEx(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;
void ShutdownAcceptEx() noexcept;
void ctsConnectEx(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;

void ctsReadWriteIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;
void ctsSendRecvIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;
[[nodiscard]] DWORD InitializeRioIocp() noexcept;
void ctsRioIocp(const std::weak_ptr<ctsSocket>& weakSocket) noexcept;
void ShutdownRioIocp() noexcept;
}
