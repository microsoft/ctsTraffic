#Requires -Version 5.1
<#
Purpose:
    Dot-sourced, internal offline library for Step 3 transport authentication,
    per-guardian independent secret provisioning, direction-bound atomic mutual
    challenge-response handshakes, monotonic authenticated framing, guest-issued
    single-use lease renewal challenges with locally anchored deadlines,
    overflow-safe conservative lease bound calculation, and Step 3 enrollment
    manifest contract validation. Defines functions only on import; performs no
    network, Hyper-V, VM, process, registry, or filesystem I/O.

Preconditions:
    Windows PowerShell 5.1 / .NET Framework 4.8 or PowerShell 7+ on Windows
    with Add-Type available. Types compile lazily on first invocation. Callers
    must supply independent 32+ byte per-guardian secrets bound to distinct
    (VmId, GuardianPin) pairs and explicit monotonic Stopwatch tick counts for
    guest lease renewal checks.

Post-conditions:
    Dot-sourcing defines functions only and does not modify module exports or
    live refusal boundaries. Session and secret objects implement IDisposable
    and zero internal secret/key byte buffers on Dispose(). Renewal challenges
    and frames enforce strict one-shot consumption and monotonic sequences;
    manifest validation always requires LiveActivationAuthorized -eq $false and
    never authorizes live execution.
#>


function Initialize-CtsPilotTransportAuthType {
    [CmdletBinding()]
    param()

    $family = @(
        'TransportAuthError',
        'TransportAuthException',
        'PeerAuthState',
        'GuardianSecret',
        'PeerAuthSession',
        'Engine'
    )
    $loaded = @($family | Where-Object { $null -ne (("Cts.Pilot.TransportAuth.$_") -as [type]) })
    if ($loaded.Count -eq $family.Count) { return }
    if ($loaded.Count -ne 0 -or $PSVersionTable.PSVersion -lt [version]'5.1' -or
        [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        $record = New-Object System.Management.Automation.ErrorRecord(
            (New-Object System.InvalidOperationException('Unsupported host or incomplete transport-auth type family.')),
            'PilotTransportAuthInteropUnavailable',
            [System.Management.Automation.ErrorCategory]::NotImplemented,
            $null
        )
        $PSCmdlet.ThrowTerminatingError($record)
    }

    $source = @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Cts.Pilot.TransportAuth
{
    public enum TransportAuthError
    {
        InvalidInput,
        InvalidSecret,
        SessionDisposed,
        SessionFaulted,
        InvalidState,
        NotAuthenticated,
        RoleMismatch,
        BindingMismatch,
        VerificationFailed,
        ReplayDetected,
        OutOfOrderFrame,
        RenewalPending,
        NoPendingRenewal,
        RenewalRejected,
        LeaseExpired,
        LeaseLost,
        ClockRegression,
        LeaseOverflow,
        UnsafeLeaseBound,
        InvalidManifest,
        LiveActivationDenied
    }

    public sealed class TransportAuthException : InvalidOperationException
    {
        public string Code { get; private set; }
        public TransportAuthError Error { get; private set; }

        public TransportAuthException(TransportAuthError error, string code, string message)
            : base(message)
        {
            Error = error;
            Code = code;
        }
    }

    public enum PeerAuthState
    {
        Initialized,
        Challenged,
        Responded,
        Authenticated,
        Faulted,
        Disposed
    }

    public sealed class GuardianSecret : IDisposable
    {
        private readonly object gate = new object();
        private byte[] secretBytes;
        private bool disposed;

        public int Version { get { return 1; } }
        public Guid VmId { get; private set; }
        public Guid GuardianPin { get; private set; }
        public string SecretSha256 { get; private set; }
        public string BindingScope { get { return "PerGuardian"; } }
        public string AuthorityModel { get { return Engine.AuthorityModel; } }

        public bool IsDisposed
        {
            get { lock (gate) { return disposed; } }
        }

        public byte[] Secret
        {
            get
            {
                lock (gate)
                {
                    if (disposed)
                    {
                        throw new TransportAuthException(
                            TransportAuthError.SessionDisposed,
                            "PilotTransportAuthSessionDisposed",
                            "Guardian secret has been disposed.");
                    }
                    byte[] copy = new byte[secretBytes.Length];
                    Buffer.BlockCopy(secretBytes, 0, copy, 0, secretBytes.Length);
                    return copy;
                }
            }
        }

        internal GuardianSecret(Guid vmId, Guid guardianPin, byte[] secretBytes, string secretSha256)
        {
            VmId = vmId;
            GuardianPin = guardianPin;
            this.secretBytes = secretBytes;
            SecretSha256 = secretSha256;
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed) return;
                disposed = true;
                if (secretBytes != null)
                {
                    Array.Clear(secretBytes, 0, secretBytes.Length);
                    secretBytes = null;
                }
            }
        }
    }

    internal sealed class PendingGuestRenewal
    {
        internal Guid RenewalId;
        internal long LocalNowTicks;
        internal bool IsBridged;
        internal bool HasCurrentDeadline;
        internal long CurrentDeadlineTicks;
        internal long CandidateDeadlineTicks;
    }

    public sealed class PeerAuthSession : IDisposable
    {
        private readonly object gate = new object();
        private byte[] secretBuffer;
        private byte[] sessionKey;
        private PeerAuthState state;
        private string localNonceHex;
        private string peerNonceHex;
        private long sendSeq;
        private long recvSeq;
        private bool hasOldLastTicks;
        private long oldLastTicks;
        private bool hasCurrentDeadline;
        private long currentDeadlineTicks;
        private bool leaseLost;
        private PendingGuestRenewal pendingRenewal;
        private readonly HashSet<Guid> seenRenewalIds = new HashSet<Guid>();

        public int Version { get { return 1; } }
        public string Role { get; private set; }
        public string Direction { get; private set; }
        public Guid RunId { get; private set; }
        public Guid AttemptId { get; private set; }
        public long Epoch { get; private set; }
        public Guid VmId { get; private set; }
        public Guid BootId { get; private set; }
        public Guid GuardianPin { get; private set; }
        public string AuthorityModel { get { return Engine.AuthorityModel; } }

        public PeerAuthState State
        {
            get { lock (gate) { return state; } }
        }

        public bool Authenticated
        {
            get { lock (gate) { return state == PeerAuthState.Authenticated; } }
        }

        public bool IsDisposed
        {
            get { lock (gate) { return state == PeerAuthState.Disposed; } }
        }

        public long SendSeq
        {
            get { lock (gate) { return sendSeq; } }
        }

        public long RecvSeq
        {
            get { lock (gate) { return recvSeq; } }
        }

        public bool HasCurrentDeadline
        {
            get { lock (gate) { return hasCurrentDeadline; } }
        }

        public long CurrentDeadlineTicks
        {
            get { lock (gate) { return currentDeadlineTicks; } }
        }

        public bool LeaseLost
        {
            get { lock (gate) { return leaseLost; } }
        }

        internal PeerAuthSession(
            byte[] sharedSecret,
            string role,
            string direction,
            Guid runId,
            Guid attemptId,
            long epoch,
            Guid vmId,
            Guid bootId,
            Guid guardianPin,
            bool hasInitialDeadline,
            long initialDeadlineTicks)
        {
            Engine.Require(sharedSecret != null && sharedSecret.Length >= 32,
                TransportAuthError.InvalidSecret, "PilotTransportAuthInvalidSecret",
                "SharedSecret must be at least 32 bytes.");
            Engine.Require(!Engine.IsAllZero(sharedSecret),
                TransportAuthError.InvalidSecret, "PilotTransportAuthInvalidSecret",
                "SharedSecret must not be all zero bytes.");
            Engine.Require(role == "Host" || role == "Guest",
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Role must be Host or Guest.");
            Engine.Require(direction == "Server" || direction == "Client",
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Direction must be Server or Client.");
            Engine.Require(runId != Guid.Empty && attemptId != Guid.Empty &&
                vmId != Guid.Empty && bootId != Guid.Empty && guardianPin != Guid.Empty,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "RunId, AttemptId, VmId, BootId, and GuardianPin must be non-empty GUIDs.");
            Engine.Require(epoch > 0,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Epoch must be positive.");
            if (hasInitialDeadline)
            {
                Engine.Require(initialDeadlineTicks > 0,
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "InitialDeadlineTicks must be positive when specified.");
                Engine.Require(role == "Guest",
                    TransportAuthError.RoleMismatch, "PilotTransportAuthRoleMismatch",
                    "InitialDeadlineTicks applies only to Guest sessions.");
            }

            byte[] copied = new byte[sharedSecret.Length];
            Buffer.BlockCopy(sharedSecret, 0, copied, 0, sharedSecret.Length);
            secretBuffer = copied;

            string kdfLabel = String.Format(
                CultureInfo.InvariantCulture,
                "CTSP1|KEY|{0}|{1}|{2}|{3}|{4}|{5}|{6}",
                direction,
                runId.ToString("N"),
                attemptId.ToString("N"),
                epoch.ToString(CultureInfo.InvariantCulture),
                vmId.ToString("N"),
                bootId.ToString("N"),
                guardianPin.ToString("N"));

            using (HMACSHA256 hmac = new HMACSHA256(secretBuffer))
            {
                sessionKey = hmac.ComputeHash(Encoding.ASCII.GetBytes(kdfLabel));
            }

            Role = role;
            Direction = direction;
            RunId = runId;
            AttemptId = attemptId;
            Epoch = epoch;
            VmId = vmId;
            BootId = bootId;
            GuardianPin = guardianPin;
            state = PeerAuthState.Initialized;
            if (hasInitialDeadline)
            {
                hasCurrentDeadline = true;
                currentDeadlineTicks = initialDeadlineTicks;
            }
        }

        private void EnsureAliveAndNotFaulted()
        {
            if (state == PeerAuthState.Disposed)
            {
                throw new TransportAuthException(
                    TransportAuthError.SessionDisposed,
                    "PilotTransportAuthSessionDisposed",
                    "Peer authentication session has been disposed.");
            }
            if (state == PeerAuthState.Faulted)
            {
                throw new TransportAuthException(
                    TransportAuthError.SessionFaulted,
                    "PilotTransportAuthSessionFaulted",
                    "Peer authentication session is faulted and cannot continue.");
            }
        }

        private string OppositeRole()
        {
            return Role == "Host" ? "Guest" : "Host";
        }

        private string ComputeHmacHex(string canonicalAscii)
        {
            byte[] input = Encoding.ASCII.GetBytes(canonicalAscii);
            using (HMACSHA256 hmac = new HMACSHA256(sessionKey))
            {
                return Engine.ToLowerHex(hmac.ComputeHash(input));
            }
        }

        internal Hashtable CreateChallenge()
        {
            lock (gate)
            {
                EnsureAliveAndNotFaulted();
                Engine.Require(state == PeerAuthState.Initialized,
                    TransportAuthError.InvalidState, "PilotTransportAuthInvalidState",
                    "Challenge can only be created once from Initialized state.");

                byte[] nonce = Engine.GenerateNonZeroRandomBytes(32);
                localNonceHex = Engine.ToLowerHex(nonce);
                state = PeerAuthState.Challenged;

                return Engine.Map(
                    "Version", 1,
                    "Role", Role,
                    "Direction", Direction,
                    "RunId", RunId,
                    "AttemptId", AttemptId,
                    "Epoch", Epoch,
                    "VmId", VmId,
                    "BootId", BootId,
                    "GuardianPin", GuardianPin,
                    "NonceHex", localNonceHex
                );
            }
        }

        internal Hashtable CreateResponse(object peerChallengeObj)
        {
            lock (gate)
            {
                EnsureAliveAndNotFaulted();
                Engine.Require(state == PeerAuthState.Challenged,
                    TransportAuthError.InvalidState, "PilotTransportAuthInvalidState",
                    "Peer response requires session to be in Challenged state.");

                IDictionary peerChallenge = Engine.RequireDictionary(peerChallengeObj,
                    "Version,Role,Direction,RunId,AttemptId,Epoch,VmId,BootId,GuardianPin,NonceHex",
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "Invalid PeerChallenge structure.");

                int version = Engine.RequireInt32(peerChallenge["Version"],
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput");
                Engine.Require(version == 1,
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "Unsupported PeerChallenge version.");

                string peerRole = Engine.RequireString(peerChallenge["Role"], 16,
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput");
                Engine.Require(peerRole == OppositeRole(),
                    TransportAuthError.RoleMismatch, "PilotTransportAuthRoleMismatch",
                    "PeerChallenge Role must be the opposite peer role.");

                ValidateBindings(peerChallenge, TransportAuthError.BindingMismatch, "PilotTransportAuthBindingMismatch");

                string challengeNonceHex = Engine.RequireLowerHex64(peerChallenge["NonceHex"],
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput");
                Engine.Require(!Engine.IsAllZeroHex(challengeNonceHex),
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "PeerChallenge NonceHex must not be all zeros.");
                Engine.Require(!String.Equals(challengeNonceHex, localNonceHex, StringComparison.Ordinal),
                    TransportAuthError.BindingMismatch, "PilotTransportAuthBindingMismatch",
                    "PeerChallenge NonceHex must not collide with LocalNonceHex.");

                peerNonceHex = challengeNonceHex;
                state = PeerAuthState.Responded;

                string canonical = String.Format(
                    CultureInfo.InvariantCulture,
                    "CTSP1|RESPONSE|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}",
                    Role,
                    Direction,
                    RunId.ToString("N"),
                    AttemptId.ToString("N"),
                    Epoch.ToString(CultureInfo.InvariantCulture),
                    VmId.ToString("N"),
                    BootId.ToString("N"),
                    GuardianPin.ToString("N"),
                    localNonceHex,
                    peerNonceHex);

                string macHex = ComputeHmacHex(canonical);

                return Engine.Map(
                    "Version", 1,
                    "ResponderRole", Role,
                    "Direction", Direction,
                    "RunId", RunId,
                    "AttemptId", AttemptId,
                    "Epoch", Epoch,
                    "VmId", VmId,
                    "BootId", BootId,
                    "GuardianPin", GuardianPin,
                    "ResponderNonceHex", localNonceHex,
                    "PeerNonceHex", peerNonceHex,
                    "MacHex", macHex
                );
            }
        }

        internal Hashtable CompleteAuthentication(object peerResponseObj)
        {
            lock (gate)
            {
                EnsureAliveAndNotFaulted();
                Engine.Require(state == PeerAuthState.Responded,
                    TransportAuthError.InvalidState, "PilotTransportAuthInvalidState",
                    "CompleteAuthentication requires session to be in Responded state.");

                try
                {
                    IDictionary peerResponse = Engine.RequireDictionary(peerResponseObj,
                        "Version,ResponderRole,Direction,RunId,AttemptId,Epoch,VmId,BootId,GuardianPin,ResponderNonceHex,PeerNonceHex,MacHex",
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Invalid PeerResponse structure.");

                    int version = Engine.RequireInt32(peerResponse["Version"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    Engine.Require(version == 1,
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Unsupported PeerResponse version.");

                    string responderRole = Engine.RequireString(peerResponse["ResponderRole"], 16,
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    Engine.Require(responderRole == OppositeRole(),
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "PeerResponse ResponderRole does not match expected peer role.");

                    ValidateBindings(peerResponse, TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");

                    string responderNonce = Engine.RequireLowerHex64(peerResponse["ResponderNonceHex"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    string echoedLocalNonce = Engine.RequireLowerHex64(peerResponse["PeerNonceHex"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    string actualMac = Engine.RequireLowerHex64(peerResponse["MacHex"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");

                    Engine.Require(String.Equals(echoedLocalNonce, localNonceHex, StringComparison.Ordinal),
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "PeerResponse PeerNonceHex does not match LocalNonceHex.");
                    Engine.Require(String.Equals(responderNonce, peerNonceHex, StringComparison.Ordinal),
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "PeerResponse ResponderNonceHex does not match PeerNonceHex.");

                    string canonical = String.Format(
                        CultureInfo.InvariantCulture,
                        "CTSP1|RESPONSE|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}",
                        responderRole,
                        Direction,
                        RunId.ToString("N"),
                        AttemptId.ToString("N"),
                        Epoch.ToString(CultureInfo.InvariantCulture),
                        VmId.ToString("N"),
                        BootId.ToString("N"),
                        GuardianPin.ToString("N"),
                        peerNonceHex,
                        localNonceHex);

                    string expectedMac = ComputeHmacHex(canonical);
                    Engine.Require(Engine.ConstantTimeHexEquals(expectedMac, actualMac),
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "PeerResponse MAC verification failed.");

                    state = PeerAuthState.Authenticated;
                    sendSeq = 0;
                    recvSeq = 0;

                    return Engine.Map(
                        "Authenticated", true,
                        "State", "Authenticated",
                        "Role", Role,
                        "Direction", Direction,
                        "RunId", RunId,
                        "AttemptId", AttemptId,
                        "Epoch", Epoch,
                        "VmId", VmId,
                        "BootId", BootId,
                        "GuardianPin", GuardianPin,
                        "SendSeq", 0L,
                        "RecvSeq", 0L,
                        "AuthorityModel", Engine.AuthorityModel
                    );
                }
                catch
                {
                    state = PeerAuthState.Faulted;
                    throw;
                }
            }
        }

        internal Hashtable ProtectFrame(string frameType, byte[] payload)
        {
            lock (gate)
            {
                return ProtectFrameLocked(frameType, payload);
            }
        }

        private Hashtable ProtectFrameLocked(string frameType, byte[] payload)
        {
            EnsureAliveAndNotFaulted();
            Engine.Require(state == PeerAuthState.Authenticated,
                TransportAuthError.NotAuthenticated, "PilotTransportAuthNotAuthenticated",
                "Session must be Authenticated before protecting frames.");
            Engine.Require(Engine.IsValidFrameType(frameType),
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "FrameType must be 1-64 ASCII [A-Za-z0-9._-] characters.");
            Engine.Require(payload != null && payload.Length <= 16777216,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Payload must be non-null and at most 16 MiB.");

            long nextSeq = checked(sendSeq + 1L);
            string payloadBase64 = Convert.ToBase64String(payload);

            string canonical = String.Format(
                CultureInfo.InvariantCulture,
                "CTSP1|FRAME|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}|{11}|{12}",
                Role,
                Direction,
                RunId.ToString("N"),
                AttemptId.ToString("N"),
                Epoch.ToString(CultureInfo.InvariantCulture),
                VmId.ToString("N"),
                BootId.ToString("N"),
                GuardianPin.ToString("N"),
                localNonceHex,
                peerNonceHex,
                nextSeq.ToString(CultureInfo.InvariantCulture),
                frameType,
                payloadBase64);

            string macHex = ComputeHmacHex(canonical);
            sendSeq = nextSeq;

            return Engine.Map(
                "Version", 1,
                "FromRole", Role,
                "Direction", Direction,
                "RunId", RunId,
                "AttemptId", AttemptId,
                "Epoch", Epoch,
                "VmId", VmId,
                "BootId", BootId,
                "GuardianPin", GuardianPin,
                "SenderNonceHex", localNonceHex,
                "ReceiverNonceHex", peerNonceHex,
                "Seq", nextSeq,
                "FrameType", frameType,
                "PayloadBase64", payloadBase64,
                "MacHex", macHex
            );
        }

        internal Hashtable UnprotectFrame(object frameObj)
        {
            lock (gate)
            {
                return UnprotectFrameLocked(frameObj, null);
            }
        }

        private Hashtable UnprotectFrameLocked(object frameObj, string[] allowedExtraKeys)
        {
            EnsureAliveAndNotFaulted();
            Engine.Require(state == PeerAuthState.Authenticated,
                TransportAuthError.NotAuthenticated, "PilotTransportAuthNotAuthenticated",
                "Session must be Authenticated before verifying frames.");

            IDictionary frame = Engine.RequireFrameDictionary(frameObj, allowedExtraKeys);

            int version = Engine.RequireInt32(frame["Version"],
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
            Engine.Require(version == 1,
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                "Unsupported frame version.");

            string fromRole = Engine.RequireString(frame["FromRole"], 16,
                TransportAuthError.RoleMismatch, "PilotTransportAuthRoleMismatch");
            Engine.Require(fromRole == OppositeRole(),
                TransportAuthError.RoleMismatch, "PilotTransportAuthRoleMismatch",
                "Frame FromRole does not match expected peer role.");

            ValidateBindings(frame, TransportAuthError.BindingMismatch, "PilotTransportAuthBindingMismatch");

            string senderNonce = Engine.RequireLowerHex64(frame["SenderNonceHex"],
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
            string receiverNonce = Engine.RequireLowerHex64(frame["ReceiverNonceHex"],
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
            Engine.Require(String.Equals(senderNonce, peerNonceHex, StringComparison.Ordinal) &&
                String.Equals(receiverNonce, localNonceHex, StringComparison.Ordinal),
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                "Frame nonces do not match authenticated session direction.");

            long seq = Engine.RequireInt64(frame["Seq"],
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
            Engine.Require(seq >= 1,
                TransportAuthError.OutOfOrderFrame, "PilotTransportAuthOutOfOrderFrame",
                "Frame sequence must be positive.");

            string frameType = Engine.RequireString(frame["FrameType"], 64,
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
            Engine.Require(Engine.IsValidFrameType(frameType),
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                "FrameType is invalid.");

            string payloadBase64 = Engine.RequireBase64String(frame["PayloadBase64"],
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
            byte[] decodedPayload;
            try
            {
                decodedPayload = Convert.FromBase64String(payloadBase64);
            }
            catch (FormatException)
            {
                throw new TransportAuthException(
                    TransportAuthError.VerificationFailed,
                    "PilotTransportAuthVerificationFailed",
                    "Frame PayloadBase64 is malformed.");
            }
            Engine.Require(String.Equals(Convert.ToBase64String(decodedPayload), payloadBase64, StringComparison.Ordinal),
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                "Frame PayloadBase64 is not canonical.");
            Engine.Require(decodedPayload.Length <= 16777216,
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                "Frame payload exceeds 16 MiB limit.");

            string actualMac = Engine.RequireLowerHex64(frame["MacHex"],
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");

            string canonical = String.Format(
                CultureInfo.InvariantCulture,
                "CTSP1|FRAME|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}|{11}|{12}",
                fromRole,
                Direction,
                RunId.ToString("N"),
                AttemptId.ToString("N"),
                Epoch.ToString(CultureInfo.InvariantCulture),
                VmId.ToString("N"),
                BootId.ToString("N"),
                GuardianPin.ToString("N"),
                peerNonceHex,
                localNonceHex,
                seq.ToString(CultureInfo.InvariantCulture),
                frameType,
                payloadBase64);

            string expectedMac = ComputeHmacHex(canonical);
            Engine.Require(Engine.ConstantTimeHexEquals(expectedMac, actualMac),
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                "Frame MAC verification failed.");

            long expectedSeq = checked(recvSeq + 1L);
            if (seq <= recvSeq)
            {
                throw new TransportAuthException(
                    TransportAuthError.ReplayDetected,
                    "PilotTransportAuthReplayDetected",
                    "Frame sequence is a replay of an already accepted sequence.");
            }
            if (seq != expectedSeq)
            {
                throw new TransportAuthException(
                    TransportAuthError.OutOfOrderFrame,
                    "PilotTransportAuthOutOfOrderFrame",
                    "Frame sequence is out of order.");
            }

            recvSeq = seq;

            return Engine.Map(
                "Verified", true,
                "FromRole", fromRole,
                "Direction", Direction,
                "RunId", RunId,
                "AttemptId", AttemptId,
                "Epoch", Epoch,
                "VmId", VmId,
                "BootId", BootId,
                "GuardianPin", GuardianPin,
                "Seq", seq,
                "FrameType", frameType,
                "Payload", decodedPayload
            );
        }

        internal Hashtable IssueGuestRenewalChallenge(
            long localNowTicks,
            long leaseDurationTicks,
            bool hasDeadlineOverride,
            long deadlineOverrideTicks)
        {
            lock (gate)
            {
                EnsureAliveAndNotFaulted();
                Engine.Require(state == PeerAuthState.Authenticated,
                    TransportAuthError.NotAuthenticated, "PilotTransportAuthNotAuthenticated",
                    "Session must be Authenticated before issuing lease renewal challenges.");
                Engine.Require(Role == "Guest",
                    TransportAuthError.RoleMismatch, "PilotTransportAuthRoleMismatch",
                    "Only Guest sessions can issue guest lease renewal challenges.");
                Engine.Require(!leaseLost,
                    TransportAuthError.LeaseLost, "PilotTransportAuthLeaseLost",
                    "Guest lease is already lost.");
                Engine.Require(pendingRenewal == null,
                    TransportAuthError.RenewalPending, "PilotTransportAuthRenewalPending",
                    "A single-use guest lease renewal challenge is already pending.");
                Engine.Require(localNowTicks >= 0 && leaseDurationTicks > 0,
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "LocalNowTicks must be >= 0 and LeaseDurationTicks must be > 0.");
                Engine.Require(localNowTicks <= Int64.MaxValue - leaseDurationTicks,
                    TransportAuthError.LeaseOverflow, "PilotTransportAuthLeaseOverflow",
                    "LocalNowTicks + LeaseDurationTicks overflows Int64.");

                if (hasOldLastTicks && localNowTicks < oldLastTicks)
                {
                    leaseLost = true;
                    throw new TransportAuthException(
                        TransportAuthError.ClockRegression,
                        "PilotTransportAuthClockRegression",
                        "Guest local monotonic clock regressed.");
                }

                long candidateDeadlineTicks = localNowTicks + leaseDurationTicks;

                if (hasCurrentDeadline)
                {
                    if (hasDeadlineOverride)
                    {
                        Engine.Require(deadlineOverrideTicks == currentDeadlineTicks,
                            TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                            "Cannot override an already established CurrentDeadlineTicks.");
                    }
                    if (localNowTicks >= currentDeadlineTicks)
                    {
                        leaseLost = true;
                        throw new TransportAuthException(
                            TransportAuthError.LeaseExpired,
                            "PilotTransportAuthLeaseExpired",
                            "Guest lease has already expired.");
                    }
                    Engine.Require(candidateDeadlineTicks > currentDeadlineTicks,
                        TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                        "CandidateDeadlineTicks must strictly advance past CurrentDeadlineTicks.");
                }
                else if (hasDeadlineOverride)
                {
                    Engine.Require(deadlineOverrideTicks > localNowTicks,
                        TransportAuthError.LeaseExpired, "PilotTransportAuthLeaseExpired",
                        "CurrentDeadlineTicks must be strictly greater than LocalNowTicks.");
                    Engine.Require(candidateDeadlineTicks > deadlineOverrideTicks,
                        TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                        "CandidateDeadlineTicks must strictly advance past CurrentDeadlineTicks.");
                    hasCurrentDeadline = true;
                    currentDeadlineTicks = deadlineOverrideTicks;
                }

                Guid renewalId = Guid.NewGuid();
                hasOldLastTicks = true;
                oldLastTicks = localNowTicks;
                pendingRenewal = new PendingGuestRenewal
                {
                    RenewalId = renewalId,
                    LocalNowTicks = localNowTicks,
                    CandidateDeadlineTicks = candidateDeadlineTicks
                };

                string payloadText = String.Format(
                    CultureInfo.InvariantCulture,
                    "CTSP1|RENEW-CHALLENGE|{0}|{1}|{2}",
                    renewalId.ToString("N"),
                    localNowTicks.ToString(CultureInfo.InvariantCulture),
                    candidateDeadlineTicks.ToString(CultureInfo.InvariantCulture));

                Hashtable frame = ProtectFrameLocked("LeaseRenewalChallenge", Encoding.ASCII.GetBytes(payloadText));
                frame.Add("RenewalId", renewalId);
                frame.Add("LocalNowTicks", localNowTicks);
                frame.Add("CandidateDeadlineTicks", candidateDeadlineTicks);
                return frame;
            }
        }

        internal Hashtable IssueBridgedRenewalChallenge(
            Guid renewalId,
            long localNowTicks,
            long currentDeadlineTicks,
            long candidateDeadlineTicks)
        {
            lock (gate)
            {
                EnsureAliveAndNotFaulted();
                Engine.Require(state == PeerAuthState.Authenticated,
                    TransportAuthError.NotAuthenticated, "PilotTransportAuthNotAuthenticated",
                    "Session must be Authenticated before issuing lease renewal challenges.");
                Engine.Require(Role == "Guest",
                    TransportAuthError.RoleMismatch, "PilotTransportAuthRoleMismatch",
                    "Only Guest sessions can issue guest lease renewal challenges.");
                Engine.Require(!leaseLost,
                    TransportAuthError.LeaseLost, "PilotTransportAuthLeaseLost",
                    "Guest lease is already lost.");
                Engine.Require(pendingRenewal == null,
                    TransportAuthError.RenewalPending, "PilotTransportAuthRenewalPending",
                    "A single-use guest lease renewal challenge is already pending.");
                Engine.Require(renewalId != Guid.Empty,
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "RenewalId must not be empty.");
                Engine.Require(localNowTicks >= 0 && currentDeadlineTicks > 0,
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "LocalNowTicks must be >= 0 and CurrentDeadlineTicks must be > 0.");

                if (hasCurrentDeadline)
                {
                    Engine.Require(currentDeadlineTicks == this.currentDeadlineTicks,
                        TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                        "CurrentDeadlineTicks does not match established session CurrentDeadlineTicks.");
                }

                if (hasOldLastTicks && localNowTicks < oldLastTicks)
                {
                    leaseLost = true;
                    throw new TransportAuthException(
                        TransportAuthError.ClockRegression,
                        "PilotTransportAuthClockRegression",
                        "Guest local monotonic clock regressed.");
                }

                if (localNowTicks >= currentDeadlineTicks)
                {
                    leaseLost = true;
                    throw new TransportAuthException(
                        TransportAuthError.LeaseExpired,
                        "PilotTransportAuthLeaseExpired",
                        "Guest lease has already expired.");
                }

                Engine.Require(candidateDeadlineTicks > currentDeadlineTicks,
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "CandidateDeadlineTicks must strictly advance past CurrentDeadlineTicks.");

                string payloadText = String.Format(
                    CultureInfo.InvariantCulture,
                    "CTSP1|RENEW_CHALLENGE|{0}|{1}|{2}|{3}",
                    renewalId.ToString("N"),
                    localNowTicks.ToString(CultureInfo.InvariantCulture),
                    currentDeadlineTicks.ToString(CultureInfo.InvariantCulture),
                    candidateDeadlineTicks.ToString(CultureInfo.InvariantCulture));

                Hashtable frame = ProtectFrameLocked("LeaseRenewalChallenge", Encoding.ASCII.GetBytes(payloadText));
                hasCurrentDeadline = true;
                this.currentDeadlineTicks = currentDeadlineTicks;
                hasOldLastTicks = true;
                oldLastTicks = localNowTicks;
                pendingRenewal = new PendingGuestRenewal
                {
                    RenewalId = renewalId,
                    LocalNowTicks = localNowTicks,
                    IsBridged = true,
                    HasCurrentDeadline = true,
                    CurrentDeadlineTicks = currentDeadlineTicks,
                    CandidateDeadlineTicks = candidateDeadlineTicks
                };
                frame.Add("RenewalId", renewalId);
                frame.Add("LocalNowTicks", localNowTicks);
                frame.Add("CurrentDeadlineTicks", currentDeadlineTicks);
                frame.Add("CandidateDeadlineTicks", candidateDeadlineTicks);
                return frame;
            }
        }

        internal Hashtable ApproveGuestRenewalChallenge(object guestChallengeFrameObj)
        {
            lock (gate)
            {
                EnsureAliveAndNotFaulted();
                Engine.Require(state == PeerAuthState.Authenticated,
                    TransportAuthError.NotAuthenticated, "PilotTransportAuthNotAuthenticated",
                    "Host session must be Authenticated.");
                Engine.Require(Role == "Host",
                    TransportAuthError.RoleMismatch, "PilotTransportAuthRoleMismatch",
                    "Only Host sessions can approve guest lease renewal challenges.");

                Hashtable verified = UnprotectFrameLocked(
                    guestChallengeFrameObj,
                    new string[] { "RenewalId", "LocalNowTicks", "CurrentDeadlineTicks", "CandidateDeadlineTicks" });

                Engine.Require((string)verified["FrameType"] == "LeaseRenewalChallenge",
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "FrameType must be LeaseRenewalChallenge.");

                string payloadText = Encoding.ASCII.GetString((byte[])verified["Payload"]);
                string[] parts = payloadText.Split('|');
                bool isBridged = (parts.Length == 6 && parts[0] == "CTSP1" && parts[1] == "RENEW_CHALLENGE");
                bool isLegacy = (parts.Length == 5 && parts[0] == "CTSP1" && parts[1] == "RENEW-CHALLENGE");
                Engine.Require(isBridged || isLegacy,
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "Malformed guest renewal challenge payload.");

                Guid renewalId;
                long challengeLocalNow;
                long challengeCurrentDeadline = 0;
                long candidateDeadline;
                Engine.Require(Guid.TryParseExact(parts[2], "N", out renewalId) && renewalId != Guid.Empty,
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "Invalid RenewalId in challenge payload.");
                Engine.Require(Engine.TryParseCanonicalInt64(parts[3], out challengeLocalNow) && challengeLocalNow >= 0,
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "Invalid LocalNowTicks in challenge payload.");
                if (isBridged)
                {
                    Engine.Require(Engine.TryParseCanonicalInt64(parts[4], out challengeCurrentDeadline) &&
                        challengeCurrentDeadline > 0 && challengeLocalNow < challengeCurrentDeadline,
                        TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                        "Invalid CurrentDeadlineTicks in challenge payload.");
                    Engine.Require(Engine.TryParseCanonicalInt64(parts[5], out candidateDeadline) &&
                        candidateDeadline > challengeCurrentDeadline,
                        TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                        "Invalid CandidateDeadlineTicks in challenge payload.");
                }
                else
                {
                    Engine.Require(Engine.TryParseCanonicalInt64(parts[4], out candidateDeadline) &&
                        candidateDeadline > challengeLocalNow,
                        TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                        "Invalid CandidateDeadlineTicks in challenge payload.");
                }

                IDictionary rawFrame = (IDictionary)((guestChallengeFrameObj is PSObject)
                    ? ((PSObject)guestChallengeFrameObj).BaseObject : guestChallengeFrameObj);
                if (rawFrame.Contains("RenewalId"))
                {
                    Guid topRenewal = Engine.RequireGuid(rawFrame["RenewalId"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    Engine.Require(topRenewal == renewalId,
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Top-level RenewalId does not match authenticated payload.");
                }
                if (rawFrame.Contains("LocalNowTicks"))
                {
                    long topNow = Engine.RequireInt64(rawFrame["LocalNowTicks"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    Engine.Require(topNow == challengeLocalNow,
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Top-level LocalNowTicks does not match authenticated payload.");
                }
                if (isBridged)
                {
                    if (rawFrame.Contains("CurrentDeadlineTicks"))
                    {
                        long topCurrent = Engine.RequireInt64(rawFrame["CurrentDeadlineTicks"],
                            TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                        Engine.Require(topCurrent == challengeCurrentDeadline,
                            TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                            "Top-level CurrentDeadlineTicks does not match authenticated payload.");
                    }
                }
                else
                {
                    Engine.Require(!rawFrame.Contains("CurrentDeadlineTicks"),
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Unexpected CurrentDeadlineTicks on non-bridged renewal challenge.");
                }
                if (rawFrame.Contains("CandidateDeadlineTicks"))
                {
                    long topDeadline = Engine.RequireInt64(rawFrame["CandidateDeadlineTicks"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    Engine.Require(topDeadline == candidateDeadline,
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Top-level CandidateDeadlineTicks does not match authenticated payload.");
                }

                Engine.Require(seenRenewalIds.Add(renewalId),
                    TransportAuthError.ReplayDetected, "PilotTransportAuthReplayDetected",
                    "RenewalId has already been processed by host.");

                if (isBridged)
                {
                    string grantPayload = String.Format(
                        CultureInfo.InvariantCulture,
                        "CTSP1|RENEW_GRANT|{0}|{1}|{2}|{3}",
                        renewalId.ToString("N"),
                        challengeLocalNow.ToString(CultureInfo.InvariantCulture),
                        challengeCurrentDeadline.ToString(CultureInfo.InvariantCulture),
                        candidateDeadline.ToString(CultureInfo.InvariantCulture));

                    Hashtable grantFrame = ProtectFrameLocked("LeaseRenewalGrant", Encoding.ASCII.GetBytes(grantPayload));
                    grantFrame.Add("RenewalId", renewalId);
                    grantFrame.Add("LocalNowTicks", challengeLocalNow);
                    grantFrame.Add("CurrentDeadlineTicks", challengeCurrentDeadline);
                    grantFrame.Add("CandidateDeadlineTicks", candidateDeadline);
                    grantFrame.Add("Granted", true);
                    return grantFrame;
                }
                else
                {
                    string grantPayload = String.Format(
                        CultureInfo.InvariantCulture,
                        "CTSP1|RENEW-GRANT|{0}|{1}|{2}",
                        renewalId.ToString("N"),
                        challengeLocalNow.ToString(CultureInfo.InvariantCulture),
                        candidateDeadline.ToString(CultureInfo.InvariantCulture));

                    Hashtable grantFrame = ProtectFrameLocked("LeaseRenewalGrant", Encoding.ASCII.GetBytes(grantPayload));
                    grantFrame.Add("RenewalId", renewalId);
                    grantFrame.Add("LocalNowTicks", challengeLocalNow);
                    grantFrame.Add("CandidateDeadlineTicks", candidateDeadline);
                    grantFrame.Add("Granted", true);
                    return grantFrame;
                }
            }
        }

        internal Hashtable CompleteGuestRenewal(object hostGrantFrameObj, long localNowTicks)
        {
            lock (gate)
            {
                EnsureAliveAndNotFaulted();
                Engine.Require(state == PeerAuthState.Authenticated,
                    TransportAuthError.NotAuthenticated, "PilotTransportAuthNotAuthenticated",
                    "Guest session must be Authenticated.");
                Engine.Require(Role == "Guest",
                    TransportAuthError.RoleMismatch, "PilotTransportAuthRoleMismatch",
                    "Only Guest sessions can complete guest lease renewals.");
                Engine.Require(!leaseLost,
                    TransportAuthError.LeaseLost, "PilotTransportAuthLeaseLost",
                    "Guest lease is already lost.");
                Engine.Require(pendingRenewal != null,
                    TransportAuthError.NoPendingRenewal, "PilotTransportAuthNoPendingRenewal",
                    "No pending guest renewal challenge exists.");
                Engine.Require(localNowTicks >= 0,
                    TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                    "LocalNowTicks must be non-negative.");

                Hashtable verified = UnprotectFrameLocked(
                    hostGrantFrameObj,
                    new string[] { "RenewalId", "LocalNowTicks", "CurrentDeadlineTicks", "CandidateDeadlineTicks", "Granted" });

                PendingGuestRenewal expected = pendingRenewal;
                pendingRenewal = null;

                Engine.Require((string)verified["FrameType"] == "LeaseRenewalGrant",
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "FrameType must be LeaseRenewalGrant.");

                string payloadText = Encoding.ASCII.GetString((byte[])verified["Payload"]);
                string[] parts = payloadText.Split('|');
                bool isBridgedGrant = (parts.Length == 6 && parts[0] == "CTSP1" && parts[1] == "RENEW_GRANT");
                bool isLegacyGrant = (parts.Length == 5 && parts[0] == "CTSP1" && parts[1] == "RENEW-GRANT");
                Engine.Require(isBridgedGrant || isLegacyGrant,
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "Malformed host renewal grant payload.");
                Engine.Require(isBridgedGrant == expected.IsBridged,
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "Host renewal grant format does not match pending guest renewal challenge.");

                Guid grantRenewalId;
                long grantChallengeNow;
                long grantCurrentDeadline = 0;
                long grantCandidateDeadline;
                Engine.Require(Guid.TryParseExact(parts[2], "N", out grantRenewalId) && grantRenewalId != Guid.Empty,
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "Invalid RenewalId in grant payload.");
                Engine.Require(Engine.TryParseCanonicalInt64(parts[3], out grantChallengeNow),
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "Invalid LocalNowTicks in grant payload.");
                if (isBridgedGrant)
                {
                    Engine.Require(Engine.TryParseCanonicalInt64(parts[4], out grantCurrentDeadline),
                        TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                        "Invalid CurrentDeadlineTicks in grant payload.");
                    Engine.Require(Engine.TryParseCanonicalInt64(parts[5], out grantCandidateDeadline),
                        TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                        "Invalid CandidateDeadlineTicks in grant payload.");
                }
                else
                {
                    Engine.Require(Engine.TryParseCanonicalInt64(parts[4], out grantCandidateDeadline),
                        TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                        "Invalid CandidateDeadlineTicks in grant payload.");
                }

                IDictionary rawFrame = (IDictionary)((hostGrantFrameObj is PSObject)
                    ? ((PSObject)hostGrantFrameObj).BaseObject : hostGrantFrameObj);
                if (rawFrame.Contains("RenewalId"))
                {
                    Guid topRenewal = Engine.RequireGuid(rawFrame["RenewalId"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    Engine.Require(topRenewal == grantRenewalId,
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Top-level RenewalId does not match authenticated grant payload.");
                }
                if (rawFrame.Contains("LocalNowTicks"))
                {
                    long topNow = Engine.RequireInt64(rawFrame["LocalNowTicks"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    Engine.Require(topNow == grantChallengeNow,
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Top-level LocalNowTicks does not match authenticated grant payload.");
                }
                if (isBridgedGrant)
                {
                    if (rawFrame.Contains("CurrentDeadlineTicks"))
                    {
                        long topCurrent = Engine.RequireInt64(rawFrame["CurrentDeadlineTicks"],
                            TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                        Engine.Require(topCurrent == grantCurrentDeadline,
                            TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                            "Top-level CurrentDeadlineTicks does not match authenticated grant payload.");
                    }
                }
                else
                {
                    Engine.Require(!rawFrame.Contains("CurrentDeadlineTicks"),
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Unexpected CurrentDeadlineTicks on non-bridged renewal grant.");
                }
                if (rawFrame.Contains("CandidateDeadlineTicks"))
                {
                    long topDeadline = Engine.RequireInt64(rawFrame["CandidateDeadlineTicks"],
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed");
                    Engine.Require(topDeadline == grantCandidateDeadline,
                        TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                        "Top-level CandidateDeadlineTicks does not match authenticated grant payload.");
                }
                if (rawFrame.Contains("Granted"))
                {
                    Engine.Require(rawFrame["Granted"] is bool && (bool)rawFrame["Granted"],
                        TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                        "Top-level Granted flag must be true.");
                }

                Engine.Require(grantRenewalId == expected.RenewalId &&
                    grantChallengeNow == expected.LocalNowTicks &&
                    grantCandidateDeadline == expected.CandidateDeadlineTicks &&
                    (!expected.IsBridged || (grantCurrentDeadline == expected.CurrentDeadlineTicks &&
                        (!hasCurrentDeadline || grantCurrentDeadline == currentDeadlineTicks))),
                    TransportAuthError.RenewalRejected, "PilotTransportAuthRenewalRejected",
                    "Host grant does not match pending guest renewal challenge.");

                if (hasOldLastTicks && localNowTicks < oldLastTicks)
                {
                    leaseLost = true;
                    throw new TransportAuthException(
                        TransportAuthError.ClockRegression,
                        "PilotTransportAuthClockRegression",
                        "Guest local monotonic clock regressed before renewal completion.");
                }

                if ((hasCurrentDeadline && localNowTicks >= currentDeadlineTicks) ||
                    (expected.IsBridged && localNowTicks >= expected.CurrentDeadlineTicks) ||
                    localNowTicks >= expected.CandidateDeadlineTicks)
                {
                    leaseLost = true;
                    throw new TransportAuthException(
                        TransportAuthError.LeaseExpired,
                        "PilotTransportAuthLeaseExpired",
                        "Guest lease expired before renewal completion.");
                }

                if ((hasCurrentDeadline && expected.CandidateDeadlineTicks <= currentDeadlineTicks) ||
                    (expected.IsBridged && expected.CandidateDeadlineTicks <= expected.CurrentDeadlineTicks))
                {
                    throw new TransportAuthException(
                        TransportAuthError.RenewalRejected,
                        "PilotTransportAuthRenewalRejected",
                        "CandidateDeadlineTicks does not strictly advance past CurrentDeadlineTicks.");
                }

                long previousDeadline = hasCurrentDeadline ? currentDeadlineTicks : 0L;
                hasCurrentDeadline = true;
                currentDeadlineTicks = expected.CandidateDeadlineTicks;
                hasOldLastTicks = true;
                oldLastTicks = localNowTicks;

                return Engine.Map(
                    "Renewed", true,
                    "RenewalId", expected.RenewalId,
                    "NewDeadlineTicks", expected.CandidateDeadlineTicks,
                    "PreviousDeadlineTicks", previousDeadline,
                    "LocalNowTicks", localNowTicks,
                    "AuthorityModel", Engine.AuthorityModel
                );
            }
        }

        private void ValidateBindings(IDictionary dictionary, TransportAuthError error, string code)
        {
            string direction = Engine.RequireString(dictionary["Direction"], 16, error, code);
            Engine.Require(direction == Direction, error, code, "Direction mismatch.");

            Guid runId = Engine.RequireGuid(dictionary["RunId"], error, code);
            Guid attemptId = Engine.RequireGuid(dictionary["AttemptId"], error, code);
            long epoch = Engine.RequireInt64(dictionary["Epoch"], error, code);
            Guid vmId = Engine.RequireGuid(dictionary["VmId"], error, code);
            Guid bootId = Engine.RequireGuid(dictionary["BootId"], error, code);
            Guid guardianPin = Engine.RequireGuid(dictionary["GuardianPin"], error, code);

            Engine.Require(
                runId == RunId &&
                attemptId == AttemptId &&
                epoch == Epoch &&
                vmId == VmId &&
                bootId == BootId &&
                guardianPin == GuardianPin,
                error, code, "Session binding tuple mismatch.");
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (state == PeerAuthState.Disposed) return;
                state = PeerAuthState.Disposed;
                if (secretBuffer != null)
                {
                    Array.Clear(secretBuffer, 0, secretBuffer.Length);
                    secretBuffer = null;
                }
                if (sessionKey != null)
                {
                    Array.Clear(sessionKey, 0, sessionKey.Length);
                    sessionKey = null;
                }
                localNonceHex = null;
                peerNonceHex = null;
                pendingRenewal = null;
                seenRenewalIds.Clear();
            }
        }
    }

    public static class Engine
    {
        public const string AuthorityModel = "CallerSuppliedOfflineContract";

        private static readonly string[] FrameBaseKeys = new string[]
        {
            "Version", "FromRole", "Direction", "RunId", "AttemptId", "Epoch",
            "VmId", "BootId", "GuardianPin", "SenderNonceHex", "ReceiverNonceHex",
            "Seq", "FrameType", "PayloadBase64", "MacHex"
        };

        private static readonly string[] ManifestKeys = new string[]
        {
            "Version", "TrustedRoot", "RequireAdminOwner", "StoreId", "HostInstallation",
            "SupervisorPin", "AuthorityPublicKeySha256", "AnchorRegistryPath",
            "ServerVmId", "ClientVmId", "ServerGuardianPin", "ClientGuardianPin",
            "ServerSecretSha256", "ClientSecretSha256", "ExecutableReceipt",
            "LeaseBound", "LiveActivationAuthorized"
        };

        private static readonly string[] ReceiptKeys = new string[]
        {
            "VolumeGuid", "DirectoryFileId", "FileId", "ByteLength", "Sha256"
        };

        private static readonly string[] LeaseBoundKeys = new string[]
        {
            "Valid", "MinimumSafeLeaseMs", "RequestedLeaseMs", "MaxListenerAgeMs",
            "HeartbeatIntervalMs", "TransportRoundTripMs", "ProcessingSlackMs",
            "SchedulerJitterMs", "SuspendMarginMs", "TicksPerMillisecond",
            "MinimumSafeLeaseTicks", "RequestedLeaseTicks", "MaxListenerAgeTicks",
            "HeartbeatIntervalTicks", "AuthorityModel"
        };

        internal static void Require(bool condition, TransportAuthError error, string code, string message)
        {
            if (!condition) throw new TransportAuthException(error, code, message);
        }

        internal static Hashtable Map(params object[] entries)
        {
            Hashtable map = new Hashtable(StringComparer.Ordinal);
            for (int i = 0; i < entries.Length; i += 2)
            {
                map.Add((string)entries[i], entries[i + 1]);
            }
            return map;
        }

        internal static object Unwrap(object value)
        {
            PSObject wrapped = value as PSObject;
            return wrapped != null ? wrapped.BaseObject : value;
        }

        internal static IDictionary RequireDictionary(object value, string requiredCsv,
            TransportAuthError error, string code, string message)
        {
            object raw = Unwrap(value);
            IDictionary dict = raw as IDictionary;
            Require(dict != null, error, code, message);
            string[] keys = requiredCsv.Split(',');
            Require(dict.Count == keys.Length, error, code, message);
            foreach (string key in keys)
            {
                bool found = false;
                foreach (object k in dict.Keys)
                {
                    if (k is string && String.Equals((string)k, key, StringComparison.Ordinal))
                    {
                        found = true;
                        break;
                    }
                }
                Require(found, error, code, message);
            }
            return dict;
        }

        internal static IDictionary RequireFrameDictionary(object value, string[] allowedExtraKeys)
        {
            object raw = Unwrap(value);
            IDictionary dict = raw as IDictionary;
            Require(dict != null,
                TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                "Frame must be a dictionary.");

            foreach (string key in FrameBaseKeys)
            {
                Require(ContainsOrdinalKey(dict, key),
                    TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                    "Frame is missing required key: " + key);
            }

            foreach (object k in dict.Keys)
            {
                string ks = k as string;
                Require(ks != null,
                    TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                    "Frame contains non-string key.");
                bool allowed = Array.IndexOf(FrameBaseKeys, ks) >= 0 ||
                    (allowedExtraKeys != null && Array.IndexOf(allowedExtraKeys, ks) >= 0);
                Require(allowed,
                    TransportAuthError.VerificationFailed, "PilotTransportAuthVerificationFailed",
                    "Frame contains unexpected key: " + ks);
            }

            return dict;
        }

        private static bool ContainsOrdinalKey(IDictionary dict, string key)
        {
            foreach (object k in dict.Keys)
            {
                if (k is string && String.Equals((string)k, key, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            return false;
        }

        internal static string RequireString(object value, int maxLen, TransportAuthError error, string code)
        {
            Require(value is string, error, code, "Expected string value.");
            string text = (string)value;
            Require(text.Length > 0 && text.Length <= maxLen, error, code, "String length out of bounds.");
            foreach (char c in text)
            {
                Require(c >= 32 && c != 127 && !Char.IsSurrogate(c), error, code, "Invalid control or surrogate character.");
            }
            return text;
        }

        internal static string RequireBase64String(object value, TransportAuthError error, string code)
        {
            Require(value is string, error, code, "Expected Base64 string.");
            string text = (string)value;
            Require(text.Length <= 22369624, error, code, "PayloadBase64 length exceeds limit.");
            foreach (char c in text)
            {
                Require(c >= 33 && c <= 126, error, code, "Invalid Base64 character.");
            }
            return text;
        }

        internal static int RequireInt32(object value, TransportAuthError error, string code)
        {
            Require(value is int || value is long || value is short || value is byte,
                error, code, "Expected integer value.");
            long n = Convert.ToInt64(value, CultureInfo.InvariantCulture);
            Require(n >= Int32.MinValue && n <= Int32.MaxValue, error, code, "Int32 out of range.");
            return (int)n;
        }

        internal static long RequireInt64(object value, TransportAuthError error, string code)
        {
            Require(value is long || value is int || value is short || value is byte,
                error, code, "Expected Int64 value.");
            return Convert.ToInt64(value, CultureInfo.InvariantCulture);
        }

        internal static Guid RequireGuid(object value, TransportAuthError error, string code)
        {
            if (value is Guid)
            {
                Guid g = (Guid)value;
                Require(g != Guid.Empty, error, code, "GUID must not be empty.");
                return g;
            }
            if (value is string)
            {
                Guid g;
                Require(Guid.TryParseExact((string)value, "D", out g) && g != Guid.Empty,
                    error, code, "GUID string must be canonical D format and non-empty.");
                return g;
            }
            throw new TransportAuthException(error, code, "Expected GUID value.");
        }

        internal static bool RequireBoolean(object value, TransportAuthError error, string code)
        {
            Require(value is bool, error, code, "Expected boolean value.");
            return (bool)value;
        }

        internal static string RequireLowerHex64(object value, TransportAuthError error, string code)
        {
            string s = RequireString(value, 64, error, code);
            Require(s.Length == 64 && Regex.IsMatch(s, @"\A[0-9a-f]{64}\z"),
                error, code, "Expected 64 lowercase hexadecimal characters.");
            return s;
        }

        internal static string RequireUpperSha256(object value, TransportAuthError error, string code)
        {
            string s = RequireString(value, 64, error, code);
            Require(s.Length == 64 && Regex.IsMatch(s, @"\A[0-9A-F]{64}\z") && !IsAllZeroHex(s),
                error, code, "Expected non-zero 64 uppercase hexadecimal SHA-256 characters.");
            return s;
        }

        internal static bool IsValidFrameType(string frameType)
        {
            return frameType != null && Regex.IsMatch(frameType, @"\A[A-Za-z0-9._-]{1,64}\z");
        }

        internal static bool TryParseCanonicalInt64(string text, out long value)
        {
            value = 0;
            if (String.IsNullOrEmpty(text)) return false;
            if (!Int64.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value)) return false;
            return String.Equals(value.ToString(CultureInfo.InvariantCulture), text, StringComparison.Ordinal);
        }

        internal static bool IsAllZero(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return true;
            byte acc = 0;
            for (int i = 0; i < bytes.Length; i++) acc |= bytes[i];
            return acc == 0;
        }

        internal static bool IsAllZeroHex(string hex)
        {
            for (int i = 0; i < hex.Length; i++)
            {
                if (hex[i] != '0') return false;
            }
            return true;
        }

        internal static byte[] GenerateNonZeroRandomBytes(int length)
        {
            byte[] bytes = new byte[length];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                for (int attempt = 0; attempt < 8; attempt++)
                {
                    rng.GetBytes(bytes);
                    if (!IsAllZero(bytes)) return bytes;
                }
            }
            throw new InvalidOperationException("CSPRNG failed to produce non-zero bytes.");
        }

        internal static string ToLowerHex(byte[] bytes)
        {
            char[] chars = new char[bytes.Length * 2];
            const string hex = "0123456789abcdef";
            for (int i = 0; i < bytes.Length; i++)
            {
                chars[i * 2] = hex[(bytes[i] >> 4) & 0xF];
                chars[i * 2 + 1] = hex[bytes[i] & 0xF];
            }
            return new string(chars);
        }

        internal static string ToUpperHex(byte[] bytes)
        {
            char[] chars = new char[bytes.Length * 2];
            const string hex = "0123456789ABCDEF";
            for (int i = 0; i < bytes.Length; i++)
            {
                chars[i * 2] = hex[(bytes[i] >> 4) & 0xF];
                chars[i * 2 + 1] = hex[bytes[i] & 0xF];
            }
            return new string(chars);
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal static bool ConstantTimeHexEquals(string expectedLowerHex, string actualLowerHex)
        {
            if (expectedLowerHex == null || actualLowerHex == null) return false;
            if (expectedLowerHex.Length != 64 || actualLowerHex.Length != 64) return false;
            byte[] a = ParseLowerHex32(expectedLowerHex);
            byte[] b = ParseLowerHex32(actualLowerHex);
            if (a == null || b == null) return false;
            int diff = 0;
            for (int i = 0; i < 32; i++)
            {
                diff |= (a[i] ^ b[i]);
            }
            return diff == 0;
        }

        private static byte[] ParseLowerHex32(string hex)
        {
            byte[] bytes = new byte[32];
            for (int i = 0; i < 32; i++)
            {
                int hi = HexNibble(hex[i * 2]);
                int lo = HexNibble(hex[i * 2 + 1]);
                if (hi < 0 || lo < 0) return null;
                bytes[i] = (byte)((hi << 4) | lo);
            }
            return bytes;
        }

        private static int HexNibble(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            return -1;
        }

        public static GuardianSecret NewGuardianSecret(Guid vmId, Guid guardianPin)
        {
            Require(vmId != Guid.Empty && guardianPin != Guid.Empty,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "VmId and GuardianPin must be non-empty GUIDs.");

            byte[] secret = GenerateNonZeroRandomBytes(32);
            string sha256;
            using (SHA256 hash = SHA256.Create())
            {
                sha256 = ToUpperHex(hash.ComputeHash(secret));
            }
            return new GuardianSecret(vmId, guardianPin, secret, sha256);
        }

        public static PeerAuthSession NewPeerAuthSession(
            byte[] sharedSecret,
            string role,
            string direction,
            Guid runId,
            Guid attemptId,
            long epoch,
            Guid vmId,
            Guid bootId,
            Guid guardianPin,
            bool hasInitialDeadline,
            long initialDeadlineTicks)
        {
            return new PeerAuthSession(sharedSecret, role, direction, runId, attemptId,
                epoch, vmId, bootId, guardianPin, hasInitialDeadline, initialDeadlineTicks);
        }

        public static Hashtable NewPeerChallenge(PeerAuthSession session)
        {
            Require(session != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Session is required.");
            return session.CreateChallenge();
        }

        public static Hashtable NewPeerResponse(PeerAuthSession session, object peerChallenge)
        {
            Require(session != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Session is required.");
            return session.CreateResponse(peerChallenge);
        }

        public static Hashtable CompletePeerAuthentication(PeerAuthSession session, object peerResponse)
        {
            Require(session != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Session is required.");
            return session.CompleteAuthentication(peerResponse);
        }

        public static Hashtable ProtectAuthenticatedFrame(PeerAuthSession session, string frameType, byte[] payload)
        {
            Require(session != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Session is required.");
            return session.ProtectFrame(frameType, payload);
        }

        public static Hashtable UnprotectAuthenticatedFrame(PeerAuthSession session, object frame)
        {
            Require(session != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Session is required.");
            return session.UnprotectFrame(frame);
        }

        public static Hashtable NewGuestRenewalChallenge(
            PeerAuthSession session,
            long localNowTicks,
            long leaseDurationTicks,
            bool hasDeadlineOverride,
            long deadlineOverrideTicks)
        {
            Require(session != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Session is required.");
            return session.IssueGuestRenewalChallenge(
                localNowTicks, leaseDurationTicks, hasDeadlineOverride, deadlineOverrideTicks);
        }

        public static Hashtable CreateBridgedRenewalChallenge(
            PeerAuthSession session,
            Guid renewalId,
            long localNowTicks,
            long currentDeadlineTicks,
            long candidateDeadlineTicks)
        {
            Require(session != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "Session is required.");
            return session.IssueBridgedRenewalChallenge(
                renewalId, localNowTicks, currentDeadlineTicks, candidateDeadlineTicks);
        }

        public static Hashtable ApproveGuestRenewalChallenge(PeerAuthSession hostSession, object guestChallengeFrame)
        {
            Require(hostSession != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "HostSession is required.");
            return hostSession.ApproveGuestRenewalChallenge(guestChallengeFrame);
        }

        public static Hashtable CompleteGuestRenewal(PeerAuthSession guestSession, object hostGrantFrame, long localNowTicks)
        {
            Require(guestSession != null,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "GuestSession is required.");
            return guestSession.CompleteGuestRenewal(hostGrantFrame, localNowTicks);
        }

        public static Hashtable ComputeLeaseBound(
            long transportRoundTripMs,
            long processingSlackMs,
            long schedulerJitterMs,
            long suspendMarginMs,
            long heartbeatIntervalMs,
            long maxListenerAgeMs,
            long requestedLeaseMs,
            long ticksPerMillisecond)
        {
            Require(
                transportRoundTripMs > 0 &&
                processingSlackMs > 0 &&
                schedulerJitterMs > 0 &&
                suspendMarginMs > 0 &&
                heartbeatIntervalMs > 0 &&
                maxListenerAgeMs > 0 &&
                requestedLeaseMs > 0 &&
                ticksPerMillisecond > 0,
                TransportAuthError.InvalidInput, "PilotTransportAuthInvalidInput",
                "All lease bound parameters must be strictly positive.");

            long twoRtt;
            long minimumSafeLeaseMs;
            long twoHeartbeat;
            long minListenerAgeMs;
            long minimumSafeLeaseTicks;
            long requestedLeaseTicks;
            long maxListenerAgeTicks;
            long heartbeatIntervalTicks;

            try
            {
                checked
                {
                    twoRtt = 2L * transportRoundTripMs;
                    minimumSafeLeaseMs = twoRtt + processingSlackMs + schedulerJitterMs + suspendMarginMs;
                    twoHeartbeat = 2L * heartbeatIntervalMs;
                    minListenerAgeMs = transportRoundTripMs + processingSlackMs;
                    minimumSafeLeaseTicks = minimumSafeLeaseMs * ticksPerMillisecond;
                    requestedLeaseTicks = requestedLeaseMs * ticksPerMillisecond;
                    maxListenerAgeTicks = maxListenerAgeMs * ticksPerMillisecond;
                    heartbeatIntervalTicks = heartbeatIntervalMs * ticksPerMillisecond;
                }
            }
            catch (OverflowException)
            {
                throw new TransportAuthException(
                    TransportAuthError.LeaseOverflow,
                    "PilotTransportAuthLeaseOverflow",
                    "Lease bound arithmetic overflowed Int64.");
            }

            Require(requestedLeaseMs >= minimumSafeLeaseMs,
                TransportAuthError.UnsafeLeaseBound, "PilotTransportAuthUnsafeLeaseBound",
                "RequestedLeaseMs must be >= MinimumSafeLeaseMs.");
            Require(twoHeartbeat <= minimumSafeLeaseMs,
                TransportAuthError.UnsafeLeaseBound, "PilotTransportAuthUnsafeLeaseBound",
                "2 * HeartbeatIntervalMs must be <= MinimumSafeLeaseMs.");
            Require(maxListenerAgeMs >= minListenerAgeMs,
                TransportAuthError.UnsafeLeaseBound, "PilotTransportAuthUnsafeLeaseBound",
                "MaxListenerAgeMs must be >= TransportRoundTripMs + ProcessingSlackMs.");
            Require(maxListenerAgeMs <= requestedLeaseMs,
                TransportAuthError.UnsafeLeaseBound, "PilotTransportAuthUnsafeLeaseBound",
                "MaxListenerAgeMs must be <= RequestedLeaseMs.");

            return Map(
                "Valid", true,
                "MinimumSafeLeaseMs", minimumSafeLeaseMs,
                "RequestedLeaseMs", requestedLeaseMs,
                "MaxListenerAgeMs", maxListenerAgeMs,
                "HeartbeatIntervalMs", heartbeatIntervalMs,
                "TransportRoundTripMs", transportRoundTripMs,
                "ProcessingSlackMs", processingSlackMs,
                "SchedulerJitterMs", schedulerJitterMs,
                "SuspendMarginMs", suspendMarginMs,
                "TicksPerMillisecond", ticksPerMillisecond,
                "MinimumSafeLeaseTicks", minimumSafeLeaseTicks,
                "RequestedLeaseTicks", requestedLeaseTicks,
                "MaxListenerAgeTicks", maxListenerAgeTicks,
                "HeartbeatIntervalTicks", heartbeatIntervalTicks,
                "AuthorityModel", AuthorityModel
            );
        }

        private static string ValidateTrustedRoot(object value)
        {
            string path = RequireString(value, 1024,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(Regex.IsMatch(path, @"\A[A-Za-z]:\\"),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "TrustedRoot must be an absolute direct-drive DOS path.");
            string full;
            try
            {
                full = Path.GetFullPath(path).TrimEnd('\\');
            }
            catch (Exception)
            {
                throw new TransportAuthException(
                    TransportAuthError.InvalidManifest,
                    "PilotTransportAuthInvalidManifest",
                    "TrustedRoot is not a valid filesystem path.");
            }
            Require(String.Equals(full, path, StringComparison.Ordinal),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "TrustedRoot must be canonical without trailing slash or relative segments.");
            return path;
        }

        private static string ValidateAnchorRegistryPath(object value)
        {
            string path = RequireString(value, 512,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(Regex.IsMatch(path, @"\A(?:HKLM:\\|HKEY_LOCAL_MACHINE\\|HKCU:\\|HKEY_CURRENT_USER\\).+\z"),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "AnchorRegistryPath must be a rooted HKLM or HKCU registry key path.");
            Require(!path.EndsWith("\\", StringComparison.Ordinal) &&
                !path.Contains("..\\") && !path.Contains("\\.."),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "AnchorRegistryPath must not have a trailing backslash or dot traversal.");
            return path;
        }

        private static Hashtable ValidateExecutableReceipt(object value)
        {
            object raw = Unwrap(value);
            Require(raw != null,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "ExecutableReceipt is required.");

            string volumeGuid;
            string directoryFileId;
            string fileId;
            long byteLength;
            string sha256;

            IDictionary dict = raw as IDictionary;
            if (dict != null)
            {
                RequireDictionary(dict, String.Join(",", ReceiptKeys),
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                    "ExecutableReceipt must contain exact 5 fields: VolumeGuid, DirectoryFileId, FileId, ByteLength, Sha256.");
                volumeGuid = RequireString(dict["VolumeGuid"], 64,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
                directoryFileId = RequireString(dict["DirectoryFileId"], 64,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
                fileId = RequireString(dict["FileId"], 64,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
                byteLength = RequireInt64(dict["ByteLength"],
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
                sha256 = RequireUpperSha256(dict["Sha256"],
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            }
            else
            {
                PSObject pso = PSObject.AsPSObject(raw);
                int propCount = 0;
                foreach (PSPropertyInfo p in pso.Properties)
                {
                    if (p.IsGettable) propCount++;
                }
                Require(propCount == 5,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                    "ExecutableReceipt object must expose exactly 5 fields.");
                foreach (string key in ReceiptKeys)
                {
                    Require(pso.Properties[key] != null,
                        TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                        "ExecutableReceipt is missing field: " + key);
                }
                volumeGuid = RequireString(pso.Properties["VolumeGuid"].Value, 64,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
                directoryFileId = RequireString(pso.Properties["DirectoryFileId"].Value, 64,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
                fileId = RequireString(pso.Properties["FileId"].Value, 64,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
                byteLength = RequireInt64(pso.Properties["ByteLength"].Value,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
                sha256 = RequireUpperSha256(pso.Properties["Sha256"].Value,
                    TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            }

            Guid volGuid;
            Require(Regex.IsMatch(volumeGuid, @"\A\\\\\?\\Volume\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}\\\z") &&
                Guid.TryParseExact(volumeGuid.Substring(11, 36), "D", out volGuid) &&
                volGuid != Guid.Empty,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "ExecutableReceipt VolumeGuid is invalid.");
            Require(Regex.IsMatch(directoryFileId, @"\A[0-9A-F]{32}\z") && !IsAllZeroHex(directoryFileId),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "ExecutableReceipt DirectoryFileId is invalid.");
            Require(Regex.IsMatch(fileId, @"\A[0-9A-F]{32}\z") && !IsAllZeroHex(fileId),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "ExecutableReceipt FileId is invalid.");
            Require(byteLength > 0,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "ExecutableReceipt ByteLength must be > 0.");

            return Map(
                "VolumeGuid", volumeGuid,
                "DirectoryFileId", directoryFileId,
                "FileId", fileId,
                "ByteLength", byteLength,
                "Sha256", sha256
            );
        }

        private static Hashtable ValidateLeaseBoundObject(object value)
        {
            IDictionary dict = RequireDictionary(value, String.Join(",", LeaseBoundKeys),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "LeaseBound must be a complete validated lease-bound contract.");

            bool validFlag = RequireBoolean(dict["Valid"],
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(validFlag,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "LeaseBound.Valid must be true.");

            string authority = RequireString(dict["AuthorityModel"], 64,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(authority == AuthorityModel,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "LeaseBound.AuthorityModel mismatch.");

            long rtt = RequireInt64(dict["TransportRoundTripMs"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            long slack = RequireInt64(dict["ProcessingSlackMs"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            long jitter = RequireInt64(dict["SchedulerJitterMs"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            long suspend = RequireInt64(dict["SuspendMarginMs"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            long hb = RequireInt64(dict["HeartbeatIntervalMs"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            long maxListener = RequireInt64(dict["MaxListenerAgeMs"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            long requested = RequireInt64(dict["RequestedLeaseMs"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            long tpm = RequireInt64(dict["TicksPerMillisecond"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");

            Hashtable recomputed = ComputeLeaseBound(rtt, slack, jitter, suspend, hb, maxListener, requested, tpm);

            Require(
                RequireInt64(dict["MinimumSafeLeaseMs"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest") == (long)recomputed["MinimumSafeLeaseMs"] &&
                RequireInt64(dict["MinimumSafeLeaseTicks"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest") == (long)recomputed["MinimumSafeLeaseTicks"] &&
                RequireInt64(dict["RequestedLeaseTicks"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest") == (long)recomputed["RequestedLeaseTicks"] &&
                RequireInt64(dict["MaxListenerAgeTicks"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest") == (long)recomputed["MaxListenerAgeTicks"] &&
                RequireInt64(dict["HeartbeatIntervalTicks"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest") == (long)recomputed["HeartbeatIntervalTicks"],
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "LeaseBound computed fields do not match inputs.");

            return recomputed;
        }

        public static Hashtable NewEnrollmentManifest(
            string trustedRoot,
            bool requireAdminOwner,
            Guid storeId,
            Guid hostInstallation,
            Guid supervisorPin,
            string authorityPublicKeySha256,
            string anchorRegistryPath,
            Guid serverVmId,
            Guid clientVmId,
            Guid serverGuardianPin,
            Guid clientGuardianPin,
            string serverSecretSha256,
            string clientSecretSha256,
            object executableReceipt,
            object leaseBound)
        {
            Hashtable candidate = Map(
                "Version", 1,
                "TrustedRoot", trustedRoot,
                "RequireAdminOwner", requireAdminOwner,
                "StoreId", storeId,
                "HostInstallation", hostInstallation,
                "SupervisorPin", supervisorPin,
                "AuthorityPublicKeySha256", authorityPublicKeySha256,
                "AnchorRegistryPath", anchorRegistryPath,
                "ServerVmId", serverVmId,
                "ClientVmId", clientVmId,
                "ServerGuardianPin", serverGuardianPin,
                "ClientGuardianPin", clientGuardianPin,
                "ServerSecretSha256", serverSecretSha256,
                "ClientSecretSha256", clientSecretSha256,
                "ExecutableReceipt", executableReceipt,
                "LeaseBound", leaseBound,
                "LiveActivationAuthorized", false
            );

            Hashtable validated = ValidateEnrollmentManifest(candidate);
            return (Hashtable)validated["Manifest"];
        }

        public static Hashtable ValidateEnrollmentManifest(object manifestObj)
        {
            IDictionary m = RequireDictionary(manifestObj, String.Join(",", ManifestKeys),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "Enrollment manifest must contain exact schema fields.");

            int version = RequireInt32(m["Version"],
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(version == 1,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "Manifest Version must be 1.");

            string trustedRoot = ValidateTrustedRoot(m["TrustedRoot"]);
            bool requireAdminOwner = RequireBoolean(m["RequireAdminOwner"],
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");

            Guid storeId = RequireGuid(m["StoreId"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Guid hostInstallation = RequireGuid(m["HostInstallation"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Guid supervisorPin = RequireGuid(m["SupervisorPin"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");

            string authorityPublicKeySha256 = RequireUpperSha256(m["AuthorityPublicKeySha256"],
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            string anchorRegistryPath = ValidateAnchorRegistryPath(m["AnchorRegistryPath"]);

            Guid serverVmId = RequireGuid(m["ServerVmId"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Guid clientVmId = RequireGuid(m["ClientVmId"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(serverVmId != clientVmId,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "ServerVmId and ClientVmId must be distinct.");

            Guid serverGuardianPin = RequireGuid(m["ServerGuardianPin"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Guid clientGuardianPin = RequireGuid(m["ClientGuardianPin"], TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(serverGuardianPin != clientGuardianPin,
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "ServerGuardianPin and ClientGuardianPin must be distinct.");

            string serverSecretSha256 = RequireUpperSha256(m["ServerSecretSha256"],
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            string clientSecretSha256 = RequireUpperSha256(m["ClientSecretSha256"],
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(!String.Equals(serverSecretSha256, clientSecretSha256, StringComparison.Ordinal),
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest",
                "ServerSecretSha256 and ClientSecretSha256 must be distinct (per-guardian independent secrets).");

            Hashtable validatedReceipt = ValidateExecutableReceipt(m["ExecutableReceipt"]);
            Hashtable validatedLeaseBound = ValidateLeaseBoundObject(m["LeaseBound"]);

            bool liveAuthorized = RequireBoolean(m["LiveActivationAuthorized"],
                TransportAuthError.InvalidManifest, "PilotTransportAuthInvalidManifest");
            Require(!liveAuthorized,
                TransportAuthError.LiveActivationDenied, "PilotTransportAuthLiveActivationDenied",
                "LiveActivationAuthorized must always be false.");

            Hashtable normalized = Map(
                "Version", 1,
                "TrustedRoot", trustedRoot,
                "RequireAdminOwner", requireAdminOwner,
                "StoreId", storeId,
                "HostInstallation", hostInstallation,
                "SupervisorPin", supervisorPin,
                "AuthorityPublicKeySha256", authorityPublicKeySha256,
                "AnchorRegistryPath", anchorRegistryPath,
                "ServerVmId", serverVmId,
                "ClientVmId", clientVmId,
                "ServerGuardianPin", serverGuardianPin,
                "ClientGuardianPin", clientGuardianPin,
                "ServerSecretSha256", serverSecretSha256,
                "ClientSecretSha256", clientSecretSha256,
                "ExecutableReceipt", validatedReceipt,
                "LeaseBound", validatedLeaseBound,
                "LiveActivationAuthorized", false
            );

            string canonical = String.Format(
                CultureInfo.InvariantCulture,
                "CTSP1|MANIFEST|1|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}|{11}|{12}|{13}|{14}|{15}|{16}|{17}|{18}|{19}|{20}|false",
                trustedRoot,
                requireAdminOwner ? "1" : "0",
                storeId.ToString("D"),
                hostInstallation.ToString("D"),
                supervisorPin.ToString("D"),
                authorityPublicKeySha256,
                anchorRegistryPath,
                serverVmId.ToString("D"),
                clientVmId.ToString("D"),
                serverGuardianPin.ToString("D"),
                clientGuardianPin.ToString("D"),
                serverSecretSha256,
                clientSecretSha256,
                (string)validatedReceipt["VolumeGuid"],
                (string)validatedReceipt["DirectoryFileId"],
                (string)validatedReceipt["FileId"],
                Convert.ToString(validatedReceipt["ByteLength"], CultureInfo.InvariantCulture),
                (string)validatedReceipt["Sha256"],
                Convert.ToString(validatedLeaseBound["RequestedLeaseMs"], CultureInfo.InvariantCulture),
                Convert.ToString(validatedLeaseBound["MaxListenerAgeMs"], CultureInfo.InvariantCulture),
                Convert.ToString(validatedLeaseBound["TicksPerMillisecond"], CultureInfo.InvariantCulture));

            string manifestSha256;
            using (SHA256 hash = SHA256.Create())
            {
                manifestSha256 = ToUpperHex(hash.ComputeHash(Encoding.UTF8.GetBytes(canonical)));
            }

            return Map(
                "Valid", true,
                "Version", 1,
                "LiveActivationAuthorized", false,
                "ManifestSha256", manifestSha256,
                "Manifest", normalized,
                "AuthorityModel", AuthorityModel
            );
        }
    }
}
'@

    Add-Type -TypeDefinition $source -ErrorAction Stop
}

function New-CtsPilotTransportAuthError {
    param(
        [Parameter(Mandatory)][string]$Code,
        [string]$Message,
        [System.Management.Automation.ErrorCategory]$Category = [System.Management.Automation.ErrorCategory]::InvalidOperation
    )
    if ([string]::IsNullOrWhiteSpace($Message)) { $Message = $Code }
    [System.Management.Automation.ErrorRecord]::new(
        [System.InvalidOperationException]::new($Message),
        $Code,
        $Category,
        $null
    )
}

function Invoke-CtsPilotTransportAuthCall {
    param(
        [Parameter(Mandatory)][System.Management.Automation.PSCmdlet]$Cmdlet,
        [Parameter(Mandatory)][scriptblock]$Action
    )
    try {
        Initialize-CtsPilotTransportAuthType
        return (& $Action)
    }
    catch {
        $ex = $_.Exception
        while ($null -ne $ex -and $ex -isnot [Cts.Pilot.TransportAuth.TransportAuthException]) {
            $ex = $ex.InnerException
        }
        if ($ex -is [Cts.Pilot.TransportAuth.TransportAuthException]) {
            $category = switch ($ex.Error) {
                'InvalidInput' { [System.Management.Automation.ErrorCategory]::InvalidArgument; break }
                'InvalidSecret' { [System.Management.Automation.ErrorCategory]::InvalidArgument; break }
                'InvalidManifest' { [System.Management.Automation.ErrorCategory]::InvalidData; break }
                'LiveActivationDenied' { [System.Management.Automation.ErrorCategory]::PermissionDenied; break }
                'VerificationFailed' { [System.Management.Automation.ErrorCategory]::AuthenticationError; break }
                'ReplayDetected' { [System.Management.Automation.ErrorCategory]::SecurityError; break }
                'OutOfOrderFrame' { [System.Management.Automation.ErrorCategory]::InvalidData; break }
                'LeaseOverflow' { [System.Management.Automation.ErrorCategory]::LimitsExceeded; break }
                'UnsafeLeaseBound' { [System.Management.Automation.ErrorCategory]::InvalidArgument; break }
                default { [System.Management.Automation.ErrorCategory]::InvalidOperation; break }
            }
            $Cmdlet.ThrowTerminatingError((New-CtsPilotTransportAuthError -Code $ex.Code -Message $ex.Message -Category $category))
        }
        if ($_.FullyQualifiedErrorId -like 'PilotTransportAuth*') {
            $Cmdlet.ThrowTerminatingError($_)
        }
        $Cmdlet.ThrowTerminatingError((New-CtsPilotTransportAuthError -Code 'PilotTransportAuthInvalidInput' -Message $_.Exception.Message -Category ([System.Management.Automation.ErrorCategory]::InvalidArgument)))
    }
}

function New-CtsPilotGuardianSecret {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][guid]$VmId,
        [Parameter(Mandatory)][guid]$GuardianPin
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        [Cts.Pilot.TransportAuth.Engine]::NewGuardianSecret($VmId, $GuardianPin)
    }
}

function New-CtsPilotPeerAuthSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$SharedSecret,
        [Parameter(Mandatory)][ValidateSet('Host', 'Guest')][string]$Role,
        [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Direction,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][guid]$AttemptId,
        [Parameter(Mandatory)][long]$Epoch,
        [Parameter(Mandatory)][guid]$VmId,
        [Parameter(Mandatory)][guid]$BootId,
        [Parameter(Mandatory)][guid]$GuardianPin,
        [long]$InitialDeadlineTicks = 0
    )
    $hasInitialDeadline = $PSBoundParameters.ContainsKey('InitialDeadlineTicks')
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        [Cts.Pilot.TransportAuth.Engine]::NewPeerAuthSession(
            $SharedSecret, $Role, $Direction, $RunId, $AttemptId,
            $Epoch, $VmId, $BootId, $GuardianPin, $hasInitialDeadline, $InitialDeadlineTicks)
    }
}

function New-CtsPilotPeerChallenge {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Session
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($Session -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'Session must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::NewPeerChallenge($Session)
    }
}

function New-CtsPilotPeerResponse {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Session,
        [Parameter(Mandatory)][object]$PeerChallenge
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($Session -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'Session must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::NewPeerResponse($Session, $PeerChallenge)
    }
}

function Complete-CtsPilotPeerAuthentication {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Session,
        [Parameter(Mandatory)][object]$PeerResponse
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($Session -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'Session must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::CompletePeerAuthentication($Session, $PeerResponse)
    }
}

function Protect-CtsPilotAuthenticatedFrame {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Session,
        [Parameter(Mandatory)][string]$FrameType,
        [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Payload
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($Session -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'Session must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::ProtectAuthenticatedFrame($Session, $FrameType, $Payload)
    }
}

function Unprotect-CtsPilotAuthenticatedFrame {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Session,
        [Parameter(Mandatory)][object]$Frame
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($Session -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'Session must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::UnprotectAuthenticatedFrame($Session, $Frame)
    }
}

function New-CtsPilotGuestRenewalChallenge {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Session,
        [Parameter(Mandatory)][long]$LocalNowTicks,
        [Parameter(Mandatory)][long]$LeaseDurationTicks,
        [long]$CurrentDeadlineTicks = 0
    )
    $hasDeadlineOverride = $PSBoundParameters.ContainsKey('CurrentDeadlineTicks')
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($Session -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'Session must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::NewGuestRenewalChallenge(
            $Session, $LocalNowTicks, $LeaseDurationTicks, $hasDeadlineOverride, $CurrentDeadlineTicks)
    }
}

function New-CtsPilotBridgedRenewalChallenge {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Session,
        [Parameter(Mandatory)][guid]$RenewalId,
        [Parameter(Mandatory)][long]$LocalNowTicks,
        [Parameter(Mandatory)][long]$CurrentDeadlineTicks,
        [Parameter(Mandatory)][long]$CandidateDeadlineTicks
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($Session -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'Session must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::CreateBridgedRenewalChallenge(
            $Session, $RenewalId, $LocalNowTicks, $CurrentDeadlineTicks, $CandidateDeadlineTicks)
    }
}

function Approve-CtsPilotGuestRenewalChallenge {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$HostSession,
        [Parameter(Mandatory)][object]$GuestChallengeFrame
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($HostSession -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'HostSession must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::ApproveGuestRenewalChallenge($HostSession, $GuestChallengeFrame)
    }
}

function Complete-CtsPilotGuestRenewal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$GuestSession,
        [Parameter(Mandatory)][object]$HostGrantFrame,
        [Parameter(Mandatory)][long]$LocalNowTicks
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        if ($GuestSession -isnot [Cts.Pilot.TransportAuth.PeerAuthSession]) {
            throw [Cts.Pilot.TransportAuth.TransportAuthException]::new(
                [Cts.Pilot.TransportAuth.TransportAuthError]::InvalidInput,
                'PilotTransportAuthInvalidInput',
                'GuestSession must be a PeerAuthSession instance.')
        }
        [Cts.Pilot.TransportAuth.Engine]::CompleteGuestRenewal($GuestSession, $HostGrantFrame, $LocalNowTicks)
    }
}

function Get-CtsPilotLeaseBound {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][long]$TransportRoundTripMs,
        [Parameter(Mandatory)][long]$ProcessingSlackMs,
        [Parameter(Mandatory)][long]$SchedulerJitterMs,
        [Parameter(Mandatory)][long]$SuspendMarginMs,
        [Parameter(Mandatory)][long]$HeartbeatIntervalMs,
        [Parameter(Mandatory)][long]$MaxListenerAgeMs,
        [Parameter(Mandatory)][long]$RequestedLeaseMs,
        [Parameter(Mandatory)][long]$TicksPerMillisecond
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        [Cts.Pilot.TransportAuth.Engine]::ComputeLeaseBound(
            $TransportRoundTripMs, $ProcessingSlackMs, $SchedulerJitterMs, $SuspendMarginMs,
            $HeartbeatIntervalMs, $MaxListenerAgeMs, $RequestedLeaseMs, $TicksPerMillisecond)
    }
}

function New-CtsPilotEnrollmentManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrustedRoot,
        [bool]$RequireAdminOwner = $true,
        [Parameter(Mandatory)][guid]$StoreId,
        [Parameter(Mandatory)][guid]$HostInstallation,
        [Parameter(Mandatory)][guid]$SupervisorPin,
        [Parameter(Mandatory)][string]$AuthorityPublicKeySha256,
        [Parameter(Mandatory)][string]$AnchorRegistryPath,
        [Parameter(Mandatory)][guid]$ServerVmId,
        [Parameter(Mandatory)][guid]$ClientVmId,
        [Parameter(Mandatory)][guid]$ServerGuardianPin,
        [Parameter(Mandatory)][guid]$ClientGuardianPin,
        [Parameter(Mandatory)][string]$ServerSecretSha256,
        [Parameter(Mandatory)][string]$ClientSecretSha256,
        [Parameter(Mandatory)][object]$ExecutableReceipt,
        [Parameter(Mandatory)][object]$LeaseBound
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        [Cts.Pilot.TransportAuth.Engine]::NewEnrollmentManifest(
            $TrustedRoot, $RequireAdminOwner, $StoreId, $HostInstallation, $SupervisorPin,
            $AuthorityPublicKeySha256, $AnchorRegistryPath, $ServerVmId, $ClientVmId,
            $ServerGuardianPin, $ClientGuardianPin, $ServerSecretSha256, $ClientSecretSha256,
            $ExecutableReceipt, $LeaseBound)
    }
}

function Test-CtsPilotEnrollmentManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Manifest
    )
    Invoke-CtsPilotTransportAuthCall -Cmdlet $PSCmdlet -Action {
        [Cts.Pilot.TransportAuth.Engine]::ValidateEnrollmentManifest($Manifest)
    }
}
