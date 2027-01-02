#Requires -Version 5.1
<#
Purpose:
    Internal connected guardian and host-supervisor library for Slice 3B-2.
    Provides:
    - Host-wide singleton enrollment pointer management
      (HKLM:\SOFTWARE\ctsReliability\HostEnrollment for machine scope, or
      explicit HKCU:\Software\ctsReliability-Test\... for offline/user test scope)
      with DPAPI protection, protected registry ACLs, symlink checks, and
      single-owner named mutexes (Register/Get/Unregister/Reset/Reconcile).
    - Pure-CLR 50 ms PilotConnectedDeadlineMonitor wrapping [Threading.Timer] and
      monotonic [Diagnostics.Stopwatch]::GetTimestamp() checks before triggering
      ResumeArbitrator or host watchdog loss.
    - Stage-bound ECDSA P-256 signed execution approvals
      (New-CtsPilotConnectedExecutionApproval / Test-CtsPilotConnectedExecutionApproval)
      restricted strictly to -Channel Direct without bypass switches.
    - Tamper-checked guest bundle staging (SHA-256 verified PilotSelfJob.cs,
      src\Pilot*.ps1 scripts, src\SafePath.ps1 and src\CtsTrafficArguments.ps1) and ACL-protected guardian-secret.bin delivery via
      New-CtsPilotProtectedMutableFile (never on command lines).
    - LaunchSpec arguments are the ConvertTo-CtsWindowsCommandLine join of the
      approved argument arrays. For ctsTraffic.exe only, the join applies the
      ctsTraffic registry gate and the guardian spec carries argumentPolicy
      'ctsTraffic', a new process group and stdout/stderr files in the guest run
      directory.
    - -ManagementProbe (optional) fails with ProbeFailed before Client Use unless
      every listed test port (at most 16 entries) times out from the host while TCP 5985 connects.
    - ClientProbePort equal to ServerPort is refused when the server arguments have -ServerExitLimit.
    - Request-nonce-bound Server listener and Client pre-spend readiness probes
      (ProbePort > 0 TcpConnect; ProbePort == 0 Route + ICMP Echo + Neighbor)
      with host-domain Stopwatch timestamping after authenticated Server probe.
    - Connected host supervisor (Invoke-CtsPilotConnectedLaunch) coordinating
      anchored admission, mutual PeerAuthSession authentication, bridged lease
      renewals, bounded PowerShell Direct RPCs decoupled from an independent
      host watchdog, durable Loss/PositiveExit/CleanCompletion observations, and
      bounded local closeout. A failed CleanCompletion observation is listed in
      the result's Notes and does not change Outcome.

Preconditions:
    - Windows PowerShell 5.1 (.NET Framework 4.8) or PowerShell 7+ on Windows.
    - Sibling libraries PilotCustodyNative.ps1, PilotOriginalProcessHandle.ps1,
      PilotFiniteFence.ps1, PilotHostAdmissionStore.ps1,
      PilotHostAdmissionWrapper.ps1, PilotGuestReservation.ps1,
      PilotSuspendedLaunch.ps1, PilotTransportAuth.ps1, and support\PilotSelfJob.cs
      plus support\PilotConnectedGuardian.ps1 must be present.
    - Machine-scoped enrollment (RequireMachineScope = $true) requires elevation
      for HKLM:\SOFTWARE\ctsReliability\HostEnrollment and MachineKey CNG keys.
    - Live VM execution requires Hyper-V Direct sessions and pre-provisioned
      ctsTraffic.exe / guest directories; no legacy CtsReliability.psm1 export
      or refusal boundary is altered.

Post-conditions:
    - Dot-sourcing defines functions only and performs no compilation, I/O,
      registry writes, VM calls, or process creation.
    - C# 5.0 helper types compile lazily on first invocation.
    - Any un-exited child, watchdog expiry, clock regression, auth mismatch, or
      hung Direct call latches durable Loss (Blocked state) in the anchored
      host admission store and refuses restart until positive exit evidence and
      signed reconciliation restore Idle state.
#>


function Initialize-CtsPilotConnectedLaunchType {
    [CmdletBinding()]
    param()

    $family = @(
        'ConnectedLaunchError',
        'ConnectedLaunchException',
        'PilotConnectedDeadlineMonitor',
        'SingletonPointerEngine',
        'ConnectedApprovalEngine'
    )
    $loaded = @($family | Where-Object { $null -ne (("CtsReliability.PilotConnected.$_") -as [type]) })
    if ($loaded.Count -eq $family.Count) { return }
    if ($loaded.Count -ne 0 -or $PSVersionTable.PSVersion -lt [version]'5.1' -or
        [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        $record = New-Object System.Management.Automation.ErrorRecord(
            (New-Object System.InvalidOperationException('Unsupported host or incomplete connected-launch type family.')),
            'PilotConnectedLaunchInteropUnavailable',
            [System.Management.Automation.ErrorCategory]::NotImplemented,
            $null
        )
        $PSCmdlet.ThrowTerminatingError($record)
    }

    $source = @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability.PilotConnected
{
    public enum ConnectedLaunchError
    {
        InvalidInput,
        AlreadyEnrolled,
        NotEnrolled,
        SingletonViolation,
        UnresolvedBlock,
        UnsafeAcl,
        LockTimeout,
        MutexAbandoned,
        CorruptPointer,
        ApprovalInvalid,
        SignatureInvalid,
        ChannelRejected,
        WatchdogLost,
        LeaseExpired,
        ProbeFailed,
        TransportFailed,
        LaunchFailed,
        NativeFailure
    }

    public sealed class ConnectedLaunchException : InvalidOperationException
    {
        public ConnectedLaunchError Error { get; private set; }
        public string Code { get; private set; }

        public ConnectedLaunchException(ConnectedLaunchError error, string code, string message)
            : base(message)
        {
            Error = error;
            Code = code;
        }
    }

    public sealed class PilotConnectedDeadlineMonitor : IDisposable
    {
        private readonly object sync = new object();
        private readonly object arbitrator;
        private readonly MethodInfo triggerLossMethod;
        private readonly Action<string> lossCallback;
        private readonly CancellationTokenSource lossCts;
        private readonly bool ownsLossCts;
        private readonly Timer timer;
        private readonly ManualResetEventSlim lossEvent = new ManualResetEventSlim(false);
        private long deadlineTicks;
        private long lastObservedTicks;
        private int fired;
        private int disposed;
        private string lossReason;

        public bool IsLost { get { return Volatile.Read(ref fired) != 0; } }
        public string LossReason { get { return Interlocked.CompareExchange(ref lossReason, null, null); } }
        public WaitHandle LossWaitHandle { get { return lossEvent.WaitHandle; } }
        public CancellationToken LossCancellationToken { get { return lossCts.Token; } }
        public long DeadlineTicks { get { return Volatile.Read(ref deadlineTicks); } }

        public PilotConnectedDeadlineMonitor(
            object resumeArbitrator,
            long initialDeadlineTicks,
            int pollMilliseconds)
            : this(resumeArbitrator, initialDeadlineTicks, pollMilliseconds, null, null)
        {
        }

        public PilotConnectedDeadlineMonitor(
            object resumeArbitrator,
            long initialDeadlineTicks,
            int pollMilliseconds,
            Action<string> onLoss)
            : this(resumeArbitrator, initialDeadlineTicks, pollMilliseconds, onLoss, null)
        {
        }

        public PilotConnectedDeadlineMonitor(
            object resumeArbitrator,
            long initialDeadlineTicks,
            int pollMilliseconds,
            Action<string> onLoss,
            CancellationTokenSource cancellationSource)
        {
            if (initialDeadlineTicks <= 0)
            {
                throw new ArgumentOutOfRangeException("initialDeadlineTicks", "Initial deadline ticks must be positive.");
            }
            if (pollMilliseconds < 10 || pollMilliseconds > 250)
            {
                throw new ArgumentOutOfRangeException("pollMilliseconds", "Poll interval must be between 10 and 250 ms.");
            }

            MethodInfo method = null;
            if (resumeArbitrator != null)
            {
                method = resumeArbitrator.GetType().GetMethod(
                    "TryTriggerWatchdogLoss",
                    BindingFlags.Public | BindingFlags.Instance,
                    null,
                    new Type[] { typeof(string) },
                    null);
                if (method == null)
                {
                    throw new ArgumentException("ResumeArbitrator must expose TryTriggerWatchdogLoss(string).", "resumeArbitrator");
                }
            }

            long now = Stopwatch.GetTimestamp();
            if (now < 0)
            {
                throw new InvalidOperationException("Monotonic stopwatch returned a negative timestamp.");
            }

            arbitrator = resumeArbitrator;
            triggerLossMethod = method;
            lossCallback = onLoss;
            lossCts = cancellationSource ?? new CancellationTokenSource();
            ownsLossCts = (cancellationSource == null);
            deadlineTicks = initialDeadlineTicks;
            lastObservedTicks = now;

            if (now >= initialDeadlineTicks)
            {
                TriggerLoss("LeaseExpired");
            }
            else
            {
                timer = new Timer(OnTick, null, pollMilliseconds, pollMilliseconds);
            }
        }

        private void OnTick(object state)
        {
            if (Volatile.Read(ref disposed) != 0 || Volatile.Read(ref fired) != 0) return;
            CheckNow();
        }

        public bool CheckNow()
        {
            if (Volatile.Read(ref fired) != 0) return false;
            long prev = Interlocked.Read(ref lastObservedTicks);
            long now = Stopwatch.GetTimestamp();
            if (now < 0 || now < prev)
            {
                TriggerLoss("ClockRegression");
                return false;
            }
            Interlocked.CompareExchange(ref lastObservedTicks, now, prev);
            long deadline = Volatile.Read(ref deadlineTicks);
            if (now >= deadline)
            {
                TriggerLoss("LeaseExpired");
                return false;
            }
            return true;
        }

        public void UpdateDeadline(long newDeadlineTicks)
        {
            if (newDeadlineTicks <= 0)
            {
                throw new ArgumentOutOfRangeException("newDeadlineTicks");
            }
            lock (sync)
            {
                if (Volatile.Read(ref disposed) != 0)
                {
                    throw new ObjectDisposedException("PilotConnectedDeadlineMonitor");
                }
                if (Volatile.Read(ref fired) != 0)
                {
                    throw new InvalidOperationException("Cannot update deadline after loss has fired.");
                }
                long now = Stopwatch.GetTimestamp();
                long current = Volatile.Read(ref deadlineTicks);
                if (now < 0 || now >= current)
                {
                    TriggerLoss("LeaseExpired");
                    throw new InvalidOperationException("Deadline already expired before update.");
                }
                if (newDeadlineTicks <= current)
                {
                    throw new ArgumentOutOfRangeException("newDeadlineTicks", "New deadline must strictly advance.");
                }
                Interlocked.Exchange(ref deadlineTicks, newDeadlineTicks);
            }
        }

        public bool TriggerLoss(string reason)
        {
            string resolved = String.IsNullOrEmpty(reason) ? "WatchdogLost" : reason;
            if (Interlocked.CompareExchange(ref fired, 1, 0) != 0)
            {
                return false;
            }
            Interlocked.CompareExchange(ref lossReason, resolved, null);
            try { lossEvent.Set(); } catch { }
            try { lossCts.Cancel(); } catch { }
            if (triggerLossMethod != null && arbitrator != null)
            {
                try { triggerLossMethod.Invoke(arbitrator, new object[] { resolved }); } catch { }
            }
            if (lossCallback != null)
            {
                try { lossCallback(resolved); } catch { }
            }
            Timer t = timer;
            if (t != null)
            {
                try { t.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
            }
            return true;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            if (timer != null)
            {
                try { timer.Dispose(); } catch { }
            }
            try { lossEvent.Dispose(); } catch { }
            if (ownsLossCts)
            {
                try { lossCts.Dispose(); } catch { }
            }
        }
    }

    internal static class NativeWin32
    {
        internal const uint RegOptionNonVolatile = 0x00000000U;
        internal const uint RegOptionOpenLink = 0x00000008U;
        internal const uint RegCreatedNewKey = 1U;
        internal const uint RegBinary = 3U;

        internal const uint KeyQueryValue = 0x0001U;
        internal const uint KeySetValue = 0x0002U;
        internal const uint KeyCreateSubKey = 0x0004U;
        internal const uint KeyEnumerateSubKeys = 0x0008U;
        internal const uint KeyNotify = 0x0010U;
        internal const uint KeyCreateLink = 0x0020U;
        internal const uint KeyWow6464Key = 0x0100U;
        internal const uint DeleteRight = 0x00010000U;
        internal const uint ReadControl = 0x00020000U;
        internal const uint WriteDac = 0x00040000U;
        internal const uint WriteOwner = 0x00080000U;
        internal const uint AccessSystemSecurity = 0x01000000U;
        internal const uint GenericAll = 0x10000000U;
        internal const uint GenericWrite = 0x40000000U;

        internal const uint KeyRead64 = ReadControl | KeyQueryValue | KeyEnumerateSubKeys | KeyNotify | KeyWow6464Key;
        internal const uint KeyReadWrite64 = KeyRead64 | KeySetValue | KeyCreateSubKey | DeleteRight;

        internal const uint UnsafeRegistryWriteMask =
            KeySetValue | KeyCreateSubKey | KeyCreateLink |
            DeleteRight | WriteDac | WriteOwner |
            AccessSystemSecurity | GenericAll | GenericWrite;

        internal const int SeRegistryKey = 4;
        internal const int SeKernelObject = 6;
        internal const uint OwnerSecurityInformation = 1U;
        internal const uint DaclSecurityInformation = 4U;

        internal const int ErrorSuccess = 0;
        internal const int ErrorFileNotFound = 2;
        internal const int ErrorAlreadyExists = 183;
        internal const int ErrorMoreData = 234;

        internal const uint CryptProtectUiForbidden = 0x01U;
        internal const uint CryptProtectLocalMachine = 0x04U;

        internal static readonly IntPtr HkeyCurrentUser = new IntPtr(unchecked((int)0x80000001));
        internal static readonly IntPtr HkeyLocalMachine = new IntPtr(unchecked((int)0x80000002));

        [StructLayout(LayoutKind.Sequential)]
        internal struct SecurityAttributes
        {
            internal int nLength;
            internal IntPtr lpSecurityDescriptor;
            internal int bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct DataBlob
        {
            internal int cbData;
            internal IntPtr pbData;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        internal static extern int RegCreateKeyExW(
            IntPtr hKey,
            string lpSubKey,
            int reserved,
            string lpClass,
            uint dwOptions,
            uint samDesired,
            ref SecurityAttributes lpSecurityAttributes,
            out SafeRegistryHandle phkResult,
            out uint lpdwDisposition);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        internal static extern int RegOpenKeyExW(
            IntPtr hKey,
            string lpSubKey,
            uint ulOptions,
            uint samDesired,
            out SafeRegistryHandle phkResult);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        internal static extern int RegQueryValueExW(
            SafeRegistryHandle hKey,
            string lpValueName,
            IntPtr lpReserved,
            out uint lpType,
            [Out] byte[] lpData,
            ref uint lpcbData);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        internal static extern int RegSetValueExW(
            SafeRegistryHandle hKey,
            string lpValueName,
            int reserved,
            uint dwType,
            byte[] lpData,
            int cbData);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        internal static extern int RegDeleteValueW(SafeRegistryHandle hKey, string lpValueName);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        internal static extern int RegDeleteKeyExW(IntPtr hKey, string lpSubKey, uint samDesired, int reserved);

        [DllImport("advapi32.dll", SetLastError = false)]
        internal static extern int RegFlushKey(SafeRegistryHandle hKey);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern uint GetSecurityInfo(
            SafeHandle handle,
            int objectType,
            uint securityInfo,
            out IntPtr owner,
            out IntPtr group,
            out IntPtr dacl,
            out IntPtr sacl,
            out IntPtr securityDescriptor);

        [DllImport("advapi32.dll")]
        internal static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out SafeFileHandle tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetTokenInformation(
            SafeFileHandle tokenHandle,
            int tokenInformationClass,
            IntPtr tokenInformation,
            uint tokenInformationLength,
            out uint returnLength);

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CryptProtectData(
            ref DataBlob pDataIn,
            string szDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            out DataBlob pDataOut);

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CryptUnprotectData(
            ref DataBlob pDataIn,
            IntPtr ppszDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            out DataBlob pDataOut);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeWaitHandle CreateMutexW(
            ref SecurityAttributes lpMutexAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInitialOwner,
            string lpName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CreateDirectoryW(
            string lpPathName,
            ref SecurityAttributes lpSecurityAttributes);
    }

    public static class SingletonPointerEngine
    {
        public const string MachineSingletonPath = @"HKLM:\SOFTWARE\ctsReliability\HostEnrollment";
        private const string ValueName = "HostEnrollmentBlob";
        private const int MaxBlobBytes = 262144;
        private const string SystemSid = "S-1-5-18";
        private const string AdminSid = "S-1-5-32-544";
        private const string CreatorOwnerSid = "S-1-3-0";
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        private static ConnectedLaunchException Fail(ConnectedLaunchError err, string msg)
        {
            return new ConnectedLaunchException(err, "PilotConnectedHost" + err.ToString(), msg);
        }

        public static string ValidateSingletonPath(string path, bool requireMachineScope, out string subKeyPath)
        {
            if (requireMachineScope)
            {
                if (!String.Equals(path, MachineSingletonPath, StringComparison.Ordinal))
                {
                    throw Fail(ConnectedLaunchError.SingletonViolation,
                        "Machine-scoped singleton pointer must be fixed at HKLM:\\SOFTWARE\\ctsReliability\\HostEnrollment.");
                }
                subKeyPath = MachineSingletonPath.Substring(6);
                return MachineSingletonPath;
            }
            if (String.IsNullOrEmpty(path) ||
                !Regex.IsMatch(path, @"\AHKCU:\\Software\\ctsReliability-Test\\[A-Za-z0-9_.-]+(?:\\[A-Za-z0-9_.-]+){0,2}\z", RegexOptions.CultureInvariant) ||
                path.Contains("..\\") || path.Contains("\\..") || path.EndsWith("\\", StringComparison.Ordinal))
            {
                throw Fail(ConnectedLaunchError.InvalidInput,
                    "User-scoped test singleton pointer must be strictly under HKCU:\\Software\\ctsReliability-Test\\...");
            }
            subKeyPath = path.Substring(6);
            return path;
        }

        private static string Sha256UpperHex(byte[] bytes)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToUpperInvariant();
            }
        }

        public static string GetMutexName(string path, bool requireMachineScope)
        {
            string subKey;
            string canonical = ValidateSingletonPath(path, requireMachineScope, out subKey);
            string hash = Sha256UpperHex(Utf8.GetBytes(canonical)).ToLowerInvariant();
            return (requireMachineScope ? "Global\\ctsPilotHostSingleton-" : "Local\\ctsPilotHostSingleton-") + hash;
        }

        private static void GetCurrentUserAndLogonSids(out string userSid, out string logonSid)
        {
            SafeFileHandle token;
            if (!NativeWin32.OpenProcessToken(NativeWin32.GetCurrentProcess(), 8U, out token))
            {
                int err = Marshal.GetLastWin32Error();
                if (token != null) token.Dispose();
                throw Fail(ConnectedLaunchError.NativeFailure, "OpenProcessToken failed: " + new Win32Exception(err).Message);
            }
            using (token)
            {
                using (WindowsIdentity id = new WindowsIdentity(token.DangerousGetHandle()))
                {
                    if (id.User == null) throw Fail(ConnectedLaunchError.UnsafeAcl, "Process user SID unavailable.");
                    userSid = id.User.Value;
                }
                logonSid = null;
                uint needed = 0;
                NativeWin32.GetTokenInformation(token, 28, IntPtr.Zero, 0, out needed);
                if (needed > 0 && needed <= 4096)
                {
                    IntPtr buf = Marshal.AllocHGlobal((int)needed);
                    try
                    {
                        uint actual = 0;
                        if (NativeWin32.GetTokenInformation(token, 28, buf, needed, out actual) && actual >= (uint)(IntPtr.Size * 2))
                        {
                            int count = Marshal.ReadInt32(buf);
                            if (count >= 1)
                            {
                                IntPtr sidPtr = Marshal.ReadIntPtr(buf, IntPtr.Size);
                                if (sidPtr != IntPtr.Zero) logonSid = new SecurityIdentifier(sidPtr).Value;
                            }
                        }
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
            }
        }

        private static bool IsTrustedTrustee(string sid, bool requireMachineScope, string userSid)
        {
            if (sid == SystemSid || sid == AdminSid) return true;
            if (!requireMachineScope && sid == userSid) return true;
            return false;
        }

        private static RawSecurityDescriptor ReadSecurityDescriptor(SafeHandle handle, int objectType)
        {
            IntPtr owner, group, dacl, sacl, sdPtr;
            uint err = NativeWin32.GetSecurityInfo(
                handle, objectType,
                NativeWin32.OwnerSecurityInformation | NativeWin32.DaclSecurityInformation,
                out owner, out group, out dacl, out sacl, out sdPtr);
            if (err != 0) throw Fail(ConnectedLaunchError.NativeFailure, "GetSecurityInfo failed: " + err);
            try
            {
                uint length = NativeWin32.GetSecurityDescriptorLength(sdPtr);
                if (length == 0 || length > 1048576) throw Fail(ConnectedLaunchError.UnsafeAcl, "Invalid security descriptor length.");
                byte[] bytes = new byte[(int)length];
                Marshal.Copy(sdPtr, bytes, 0, bytes.Length);
                return new RawSecurityDescriptor(bytes, 0);
            }
            finally { if (sdPtr != IntPtr.Zero) NativeWin32.LocalFree(sdPtr); }
        }

        public static void CreateProtectedDirectory(string dirPath, bool requireAdminOwner)
        {
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);
            DirectorySecurity sec = new DirectorySecurity();
            SecurityIdentifier sys = new SecurityIdentifier(SystemSid);
            SecurityIdentifier adm = new SecurityIdentifier(AdminSid);
            SecurityIdentifier usr = new SecurityIdentifier(userSid);
            sec.SetOwner(requireAdminOwner ? adm : usr);
            sec.SetAccessRuleProtection(true, false);
            InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(sys, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(adm, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            if (!requireAdminOwner && userSid != SystemSid && userSid != AdminSid)
            {
                sec.AddAccessRule(new FileSystemAccessRule(usr, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            }
            byte[] sdBytes = sec.GetSecurityDescriptorBinaryForm();
            GCHandle pin = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
            try
            {
                NativeWin32.SecurityAttributes sa = new NativeWin32.SecurityAttributes();
                sa.nLength = Marshal.SizeOf(typeof(NativeWin32.SecurityAttributes));
                sa.lpSecurityDescriptor = pin.AddrOfPinnedObject();
                sa.bInheritHandle = 0;
                if (!NativeWin32.CreateDirectoryW(dirPath, ref sa))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err != NativeWin32.ErrorAlreadyExists)
                    {
                        throw Fail(ConnectedLaunchError.NativeFailure, "CreateDirectoryW failed for '" + dirPath + "': " + new Win32Exception(err).Message);
                    }
                }
            }
            finally { pin.Free(); }
        }

        public static Mutex AcquireSingletonMutex(string path, bool requireMachineScope, int timeoutMs)
        {
            string mutexName = GetMutexName(path, requireMachineScope);
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);

            MutexSecurity sec = new MutexSecurity();
            SecurityIdentifier admin = new SecurityIdentifier(AdminSid);
            SecurityIdentifier system = new SecurityIdentifier(SystemSid);
            sec.SetOwner(requireMachineScope ? admin : new SecurityIdentifier(userSid));
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new MutexAccessRule(system, MutexRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new MutexAccessRule(admin, MutexRights.FullControl, AccessControlType.Allow));
            if (!requireMachineScope)
            {
                sec.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(userSid), MutexRights.FullControl, AccessControlType.Allow));
            }

            byte[] sdBytes = sec.GetSecurityDescriptorBinaryForm();
            GCHandle pin = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
            Mutex mutex = null;
            bool ownsMutex = false;
            try
            {
                NativeWin32.SecurityAttributes sa = new NativeWin32.SecurityAttributes();
                sa.nLength = Marshal.SizeOf(typeof(NativeWin32.SecurityAttributes));
                sa.lpSecurityDescriptor = pin.AddrOfPinnedObject();
                sa.bInheritHandle = 0;

                SafeWaitHandle handle = NativeWin32.CreateMutexW(ref sa, false, mutexName);
                int lastErr = Marshal.GetLastWin32Error();
                if (handle == null || handle.IsInvalid)
                {
                    if (handle != null) handle.Dispose();
                    throw Fail(ConnectedLaunchError.NativeFailure, "CreateMutexW failed: " + new Win32Exception(lastErr).Message);
                }
                if (lastErr == NativeWin32.ErrorAlreadyExists)
                {
                    try
                    {
                        RawSecurityDescriptor sd = ReadSecurityDescriptor(handle, NativeWin32.SeKernelObject);
                        if (sd.Owner == null || !IsTrustedTrustee(sd.Owner.Value, requireMachineScope, userSid) ||
                            sd.DiscretionaryAcl == null || sd.DiscretionaryAcl.Count == 0)
                        {
                            throw Fail(ConnectedLaunchError.UnsafeAcl, "Singleton mutex security descriptor is untrusted.");
                        }
                        foreach (GenericAce ace in sd.DiscretionaryAcl)
                        {
                            CommonAce common = ace as CommonAce;
                            if (common == null || common.IsCallback || common.AceType != AceType.AccessAllowed)
                            {
                                throw Fail(ConnectedLaunchError.UnsafeAcl, "Unsupported singleton mutex ACE.");
                            }
                            string sid = common.SecurityIdentifier.Value;
                            if (IsTrustedTrustee(sid, requireMachineScope, userSid)) continue;
                            if (!requireMachineScope && !String.IsNullOrEmpty(logonSid) && sid == logonSid) continue;
                            throw Fail(ConnectedLaunchError.UnsafeAcl, "Untrusted trustee on singleton mutex: " + sid);
                        }
                    }
                    catch
                    {
                        handle.Dispose();
                        throw;
                    }
                }
                mutex = new Mutex(false);
                mutex.SafeWaitHandle.Dispose();
                mutex.SafeWaitHandle = handle;

                try
                {
                    if (!mutex.WaitOne(timeoutMs))
                    {
                        throw Fail(ConnectedLaunchError.LockTimeout, "Timed out waiting for singleton enrollment mutex.");
                    }
                    ownsMutex = true;
                    Mutex owned = mutex;
                    mutex = null;
                    return owned;
                }
                catch (AbandonedMutexException)
                {
                    try { mutex.ReleaseMutex(); } catch { }
                    throw Fail(ConnectedLaunchError.MutexAbandoned, "Singleton enrollment mutex was abandoned.");
                }
            }
            finally
            {
                pin.Free();
                if (mutex != null)
                {
                    if (ownsMutex) { try { mutex.ReleaseMutex(); } catch { } }
                    mutex.Dispose();
                }
            }
        }

        private static RegistrySecurity BuildProtectedRegistrySecurity(bool requireMachineScope, string userSid)
        {
            RegistrySecurity sec = new RegistrySecurity();
            SecurityIdentifier admin = new SecurityIdentifier(AdminSid);
            SecurityIdentifier system = new SecurityIdentifier(SystemSid);
            sec.SetOwner(requireMachineScope ? admin : new SecurityIdentifier(userSid));
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new RegistryAccessRule(system, RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new RegistryAccessRule(admin, RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            if (!requireMachineScope)
            {
                sec.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier(userSid), RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            }
            return sec;
        }

        private static void VerifyNotSymlink(SafeRegistryHandle handle, string label)
        {
            uint regType = 0, dataLen = 0;
            int rc = NativeWin32.RegQueryValueExW(handle, "SymbolicLinkValue", IntPtr.Zero, out regType, null, ref dataLen);
            if (rc == NativeWin32.ErrorSuccess || rc == NativeWin32.ErrorMoreData)
            {
                throw Fail(ConnectedLaunchError.UnsafeAcl, "Registry symbolic link is disallowed: " + label);
            }
            if (rc != NativeWin32.ErrorFileNotFound)
            {
                throw Fail(ConnectedLaunchError.NativeFailure, "RegQueryValueExW(SymbolicLinkValue) failed on " + label + ": " + rc);
            }
        }

        private static void VerifyRegistryKeySecurity(SafeRegistryHandle handle, string label, bool requireProtected,
            bool isRootContainer, bool requireMachineScope, string userSid)
        {
            RawSecurityDescriptor sd = ReadSecurityDescriptor(handle, NativeWin32.SeRegistryKey);
            if (sd.Owner == null || !IsTrustedTrustee(sd.Owner.Value, requireMachineScope, userSid) ||
                (sd.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                sd.DiscretionaryAcl == null || sd.DiscretionaryAcl.Count == 0)
            {
                throw Fail(ConnectedLaunchError.UnsafeAcl, "Untrusted registry security descriptor on " + label);
            }
            if (requireProtected && (sd.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0)
            {
                throw Fail(ConnectedLaunchError.UnsafeAcl, "Registry key lacks DACL inheritance protection: " + label);
            }
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                CommonAce common = ace as CommonAce;
                if (common == null || common.IsCallback || common.AceType != AceType.AccessAllowed)
                {
                    throw Fail(ConnectedLaunchError.UnsafeAcl, "Unsupported registry ACE on " + label);
                }
                string sid = common.SecurityIdentifier.Value;
                if (IsTrustedTrustee(sid, requireMachineScope, userSid)) continue;
                if (isRootContainer && sid == CreatorOwnerSid) continue;
                if ((unchecked((uint)common.AccessMask) & NativeWin32.UnsafeRegistryWriteMask) != 0)
                {
                    throw Fail(ConnectedLaunchError.UnsafeAcl, "Untrusted write access on registry key " + label + " (" + sid + ")");
                }
            }
        }

        private static SafeRegistryHandle OpenAndVerifyKey(IntPtr hive, string subKey, uint samDesired,
            bool requireProtected, bool isRootContainer, bool requireMachineScope, string userSid, bool throwIfMissing)
        {
            SafeRegistryHandle handle;
            int rc = NativeWin32.RegOpenKeyExW(hive, subKey, NativeWin32.RegOptionOpenLink, samDesired, out handle);
            if (rc != NativeWin32.ErrorSuccess)
            {
                if (handle != null) handle.Dispose();
                if (rc == NativeWin32.ErrorFileNotFound && !throwIfMissing) return null;
                if (rc == NativeWin32.ErrorFileNotFound)
                {
                    throw Fail(ConnectedLaunchError.NotEnrolled, "Singleton enrollment pointer not found: " + subKey);
                }
                throw Fail(ConnectedLaunchError.NativeFailure, "RegOpenKeyExW failed on " + subKey + ": " + rc);
            }
            try
            {
                VerifyNotSymlink(handle, subKey);
                VerifyRegistryKeySecurity(handle, subKey, requireProtected, isRootContainer, requireMachineScope, userSid);
                SafeRegistryHandle owned = handle;
                handle = null;
                return owned;
            }
            finally { if (handle != null) handle.Dispose(); }
        }

        private static void EnsureProtectedContainer(IntPtr hive, string subKey, bool requireProtected,
            bool requireMachineScope, string userSid)
        {
            RegistrySecurity sec = BuildProtectedRegistrySecurity(requireMachineScope, userSid);
            byte[] sdBytes = sec.GetSecurityDescriptorBinaryForm();
            GCHandle pin = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
            try
            {
                NativeWin32.SecurityAttributes sa = new NativeWin32.SecurityAttributes();
                sa.nLength = Marshal.SizeOf(typeof(NativeWin32.SecurityAttributes));
                sa.lpSecurityDescriptor = pin.AddrOfPinnedObject();
                sa.bInheritHandle = 0;

                SafeRegistryHandle created;
                uint disp;
                int rc = NativeWin32.RegCreateKeyExW(hive, subKey, 0, null, NativeWin32.RegOptionNonVolatile,
                    NativeWin32.KeyRead64, ref sa, out created, out disp);
                if (rc != NativeWin32.ErrorSuccess)
                {
                    if (created != null) created.Dispose();
                    throw Fail(ConnectedLaunchError.NativeFailure, "RegCreateKeyExW failed on " + subKey + ": " + rc);
                }
                created.Dispose();
            }
            finally { pin.Free(); }
            using (OpenAndVerifyKey(hive, subKey, NativeWin32.KeyRead64, requireProtected, false, requireMachineScope, userSid, true)) { }
        }

        private static byte[] DpapiProtect(byte[] plain, bool requireMachineScope)
        {
            GCHandle pin = GCHandle.Alloc(plain, GCHandleType.Pinned);
            NativeWin32.DataBlob outBlob = new NativeWin32.DataBlob();
            try
            {
                NativeWin32.DataBlob inBlob = new NativeWin32.DataBlob();
                inBlob.cbData = plain.Length;
                inBlob.pbData = pin.AddrOfPinnedObject();
                uint flags = NativeWin32.CryptProtectUiForbidden | (requireMachineScope ? NativeWin32.CryptProtectLocalMachine : 0U);
                if (!NativeWin32.CryptProtectData(ref inBlob, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, flags, out outBlob))
                {
                    throw Fail(ConnectedLaunchError.NativeFailure, "CryptProtectData failed: " + Marshal.GetLastWin32Error());
                }
                byte[] res = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, res, 0, outBlob.cbData);
                return res;
            }
            finally
            {
                pin.Free();
                if (outBlob.pbData != IntPtr.Zero) NativeWin32.LocalFree(outBlob.pbData);
            }
        }

        private static byte[] DpapiUnprotect(byte[] cipher)
        {
            GCHandle pin = GCHandle.Alloc(cipher, GCHandleType.Pinned);
            NativeWin32.DataBlob outBlob = new NativeWin32.DataBlob();
            try
            {
                NativeWin32.DataBlob inBlob = new NativeWin32.DataBlob();
                inBlob.cbData = cipher.Length;
                inBlob.pbData = pin.AddrOfPinnedObject();
                if (!NativeWin32.CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, NativeWin32.CryptProtectUiForbidden, out outBlob))
                {
                    throw Fail(ConnectedLaunchError.CorruptPointer, "DPAPI unprotect failed for singleton pointer.");
                }
                byte[] res = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, res, 0, outBlob.cbData);
                return res;
            }
            finally
            {
                pin.Free();
                if (outBlob.pbData != IntPtr.Zero) NativeWin32.LocalFree(outBlob.pbData);
            }
        }

        private static string[] GetChain(string subKeyPath)
        {
            string[] parts = subKeyPath.Split('\\');
            List<string> chain = new List<string>();
            string cur = parts[0];
            chain.Add(cur);
            for (int i = 1; i < parts.Length; i++)
            {
                cur = cur + "\\" + parts[i];
                chain.Add(cur);
            }
            return chain.ToArray();
        }

        public static void CreateSingletonExclusive(string path, bool requireMachineScope, string payloadJson)
        {
            string subKey;
            ValidateSingletonPath(path, requireMachineScope, out subKey);
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);

            IntPtr hive = requireMachineScope ? NativeWin32.HkeyLocalMachine : NativeWin32.HkeyCurrentUser;
            string[] chain = GetChain(subKey);

            // Root container (SOFTWARE / Software)
            using (OpenAndVerifyKey(hive, chain[0], NativeWin32.KeyRead64, false, true, requireMachineScope, userSid, true)) { }
            for (int i = 1; i < chain.Length - 1; i++)
            {
                EnsureProtectedContainer(hive, chain[i], i >= 2 || !requireMachineScope, requireMachineScope, userSid);
            }

            // Refuse if leaf already exists
            using (SafeRegistryHandle existing = OpenAndVerifyKey(hive, subKey, NativeWin32.KeyRead64, true, false, requireMachineScope, userSid, false))
            {
                if (existing != null)
                {
                    throw Fail(ConnectedLaunchError.AlreadyEnrolled,
                        "Host singleton enrollment pointer already exists at " + path + "; unregister idle enrollment first.");
                }
            }

            byte[] cipher = DpapiProtect(Utf8.GetBytes(payloadJson), requireMachineScope);
            RegistrySecurity sec = BuildProtectedRegistrySecurity(requireMachineScope, userSid);
            byte[] sdBytes = sec.GetSecurityDescriptorBinaryForm();
            GCHandle pin = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
            try
            {
                NativeWin32.SecurityAttributes sa = new NativeWin32.SecurityAttributes();
                sa.nLength = Marshal.SizeOf(typeof(NativeWin32.SecurityAttributes));
                sa.lpSecurityDescriptor = pin.AddrOfPinnedObject();
                sa.bInheritHandle = 0;

                SafeRegistryHandle leaf;
                uint disp;
                int rc = NativeWin32.RegCreateKeyExW(hive, subKey, 0, null, NativeWin32.RegOptionNonVolatile,
                    NativeWin32.KeyReadWrite64, ref sa, out leaf, out disp);
                if (rc != NativeWin32.ErrorSuccess)
                {
                    if (leaf != null) leaf.Dispose();
                    throw Fail(ConnectedLaunchError.NativeFailure, "RegCreateKeyExW failed for singleton leaf: " + rc);
                }
                using (leaf)
                {
                    if (disp != NativeWin32.RegCreatedNewKey)
                    {
                        throw Fail(ConnectedLaunchError.AlreadyEnrolled, "Host singleton enrollment pointer already exists.");
                    }
                    VerifyNotSymlink(leaf, subKey);
                    VerifyRegistryKeySecurity(leaf, subKey, true, false, requireMachineScope, userSid);
                    int setRc = NativeWin32.RegSetValueExW(leaf, ValueName, 0, NativeWin32.RegBinary, cipher, cipher.Length);
                    if (setRc != NativeWin32.ErrorSuccess)
                    {
                        throw Fail(ConnectedLaunchError.NativeFailure, "RegSetValueExW failed for singleton pointer: " + setRc);
                    }
                    int flushRc = NativeWin32.RegFlushKey(leaf);
                    if (flushRc != NativeWin32.ErrorSuccess)
                    {
                        throw Fail(ConnectedLaunchError.NativeFailure, "RegFlushKey failed for singleton pointer: " + flushRc);
                    }
                }
            }
            finally { pin.Free(); }
        }

        public static string ReadSingletonJson(string path, bool requireMachineScope)
        {
            string subKey;
            ValidateSingletonPath(path, requireMachineScope, out subKey);
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);
            IntPtr hive = requireMachineScope ? NativeWin32.HkeyLocalMachine : NativeWin32.HkeyCurrentUser;
            string[] chain = GetChain(subKey);

            using (OpenAndVerifyKey(hive, chain[0], NativeWin32.KeyRead64, false, true, requireMachineScope, userSid, true)) { }
            for (int i = 1; i < chain.Length - 1; i++)
            {
                using (OpenAndVerifyKey(hive, chain[i], NativeWin32.KeyRead64, i >= 2 || !requireMachineScope, false, requireMachineScope, userSid, true)) { }
            }

            using (SafeRegistryHandle leaf = OpenAndVerifyKey(hive, subKey, NativeWin32.KeyRead64, true, false, requireMachineScope, userSid, true))
            {
                uint regType = 0, dataLen = 0;
                int rc = NativeWin32.RegQueryValueExW(leaf, ValueName, IntPtr.Zero, out regType, null, ref dataLen);
                if (rc == NativeWin32.ErrorFileNotFound) throw Fail(ConnectedLaunchError.NotEnrolled, "Singleton pointer value is missing.");
                if (rc != NativeWin32.ErrorSuccess && rc != NativeWin32.ErrorMoreData)
                {
                    throw Fail(ConnectedLaunchError.NativeFailure, "RegQueryValueExW failed: " + rc);
                }
                if (regType != NativeWin32.RegBinary || dataLen == 0 || dataLen > MaxBlobBytes)
                {
                    throw Fail(ConnectedLaunchError.CorruptPointer, "Singleton pointer value type or size is invalid.");
                }
                byte[] cipher = new byte[(int)dataLen];
                rc = NativeWin32.RegQueryValueExW(leaf, ValueName, IntPtr.Zero, out regType, cipher, ref dataLen);
                if (rc != NativeWin32.ErrorSuccess || regType != NativeWin32.RegBinary || dataLen != cipher.Length)
                {
                    throw Fail(ConnectedLaunchError.CorruptPointer, "Singleton pointer readback failed.");
                }
                return Utf8.GetString(DpapiUnprotect(cipher));
            }
        }

        public static void DeleteSingleton(string path, bool requireMachineScope)
        {
            string subKey;
            ValidateSingletonPath(path, requireMachineScope, out subKey);
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);
            IntPtr hive = requireMachineScope ? NativeWin32.HkeyLocalMachine : NativeWin32.HkeyCurrentUser;
            using (SafeRegistryHandle leaf = OpenAndVerifyKey(hive, subKey, NativeWin32.KeyReadWrite64, true, false, requireMachineScope, userSid, true))
            {
                int vrc = NativeWin32.RegDeleteValueW(leaf, ValueName);
                if (vrc != NativeWin32.ErrorSuccess && vrc != NativeWin32.ErrorFileNotFound)
                {
                    throw Fail(ConnectedLaunchError.NativeFailure, "RegDeleteValueW failed: " + vrc);
                }
            }
            int krc = NativeWin32.RegDeleteKeyExW(hive, subKey, NativeWin32.KeyWow6464Key, 0);
            if (krc != NativeWin32.ErrorSuccess && krc != NativeWin32.ErrorFileNotFound)
            {
                throw Fail(ConnectedLaunchError.NativeFailure, "RegDeleteKeyExW failed: " + krc);
            }
        }
    }

    public static class ConnectedApprovalEngine
    {
        private static readonly string[] ValidStages = new string[] {
            "Benign", "BinaryNatural", "BinaryCutoff", "SetupRehearsal", "FinitePilot"
        };

        private static void ValidateAsciiApprovalText(string value, string fieldName, bool allowEmpty)
        {
            if (value == null)
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                    fieldName + " cannot be null.");
            }
            if (!allowEmpty && value.Length == 0)
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                    fieldName + " cannot be empty.");
            }
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c < '\u0020' || c > '\u007E' || c == '|')
                {
                    throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                        fieldName + " must contain only printable ASCII characters (0x20..0x7E) without '|'.");
                }
            }
        }

        public static string BuildCanonicalApproval(
            string stage,
            string channel,
            Guid runId,
            Guid attemptId,
            long epoch,
            string serverVmName,
            string clientVmName,
            string serverAddress,
            string clientAddress,
            string executable,
            string expectedSha256,
            string[] serverArguments,
            string[] clientArguments,
            string hostRunDirectory,
            string guestRunDirectory)
        {
            if (Array.IndexOf(ValidStages, stage) < 0)
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                    "Invalid Stage: " + stage);
            }
            if (!String.Equals(channel, "Direct", StringComparison.Ordinal))
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ChannelRejected, "PilotConnectedLaunchChannelRejected",
                    "Connected execution strictly requires Channel = Direct.");
            }
            if (runId == Guid.Empty || attemptId == Guid.Empty || epoch < 1)
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                    "RunId, AttemptId, and positive Epoch are required.");
            }
            if (String.IsNullOrWhiteSpace(serverVmName) || String.IsNullOrWhiteSpace(clientVmName) ||
                String.Equals(serverVmName, clientVmName, StringComparison.OrdinalIgnoreCase))
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                    "ServerVMName and ClientVMName must be non-empty and distinct.");
            }
            if (String.IsNullOrWhiteSpace(serverAddress) || String.IsNullOrWhiteSpace(clientAddress) ||
                String.Equals(serverAddress, clientAddress, StringComparison.OrdinalIgnoreCase))
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                    "ServerAddress and ClientAddress must be non-empty and distinct.");
            }
            if (String.IsNullOrWhiteSpace(executable) || String.IsNullOrWhiteSpace(hostRunDirectory) || String.IsNullOrWhiteSpace(guestRunDirectory))
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                    "Executable, HostRunDirectory, and GuestRunDirectory are required.");
            }
            if (expectedSha256 == null || !Regex.IsMatch(expectedSha256, @"\A[0-9A-F]{64}\z"))
            {
                throw new ConnectedLaunchException(ConnectedLaunchError.ApprovalInvalid, "PilotConnectedLaunchApprovalInvalid",
                    "ExpectedSha256 must be 64 uppercase hex characters.");
            }
            ValidateAsciiApprovalText(stage, "Stage", false);
            ValidateAsciiApprovalText(channel, "Channel", false);
            ValidateAsciiApprovalText(serverVmName, "ServerVMName", false);
            ValidateAsciiApprovalText(clientVmName, "ClientVMName", false);
            ValidateAsciiApprovalText(serverAddress, "ServerAddress", false);
            ValidateAsciiApprovalText(clientAddress, "ClientAddress", false);
            ValidateAsciiApprovalText(executable, "Executable", false);
            ValidateAsciiApprovalText(expectedSha256, "ExpectedSha256", false);
            ValidateAsciiApprovalText(hostRunDirectory, "HostRunDirectory", false);
            ValidateAsciiApprovalText(guestRunDirectory, "GuestRunDirectory", false);

            foreach (string arg in (serverArguments ?? new string[0]))
            {
                ValidateAsciiApprovalText(arg, "ServerArguments token", false);
            }
            foreach (string arg in (clientArguments ?? new string[0]))
            {
                ValidateAsciiApprovalText(arg, "ClientArguments token", false);
            }
            string srvArgs = serverArguments == null ? "" : String.Join("\u001F", serverArguments);
            string cliArgs = clientArguments == null ? "" : String.Join("\u001F", clientArguments);
            return String.Format(
                CultureInfo.InvariantCulture,
                "CTSA1|ConnectedExecutionApproval|1|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}|{11}|{12}|{13}|{14}",
                stage,
                channel,
                runId.ToString("N"),
                attemptId.ToString("N"),
                epoch.ToString(CultureInfo.InvariantCulture),
                serverVmName,
                clientVmName,
                serverAddress,
                clientAddress,
                executable,
                expectedSha256,
                srvArgs,
                cliArgs,
                hostRunDirectory,
                guestRunDirectory);
        }
    }
}
'@

    Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
}

function ConvertFrom-CtsConnectedJson {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [bool] -or $Value -is [int] -or $Value -is [long]) {
        return $Value
    }
    if ($Value -is [decimal]) {
        if ($Value -eq [Math]::Truncate($Value) -and $Value -ge [long]::MinValue -and $Value -le [long]::MaxValue) {
            return [long]$Value
        }
        return [double]$Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $map = @{}
        foreach ($k in $Value.Keys) { $map[[string]$k] = ConvertFrom-CtsConnectedJson -Value $Value[$k] }
        return $map
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Value) { $list.Add((ConvertFrom-CtsConnectedJson -Value $item)) }
        return ,$list.ToArray()
    }
    if ($Value -is [psobject]) {
        $map = @{}
        foreach ($p in $Value.PSObject.Properties) {
            if ($p.IsGettable) { $map[[string]$p.Name] = ConvertFrom-CtsConnectedJson -Value $p.Value }
        }
        return $map
    }
    return $Value
}

function Get-CtsPilotConnectedSha256Hex {
    param([Parameter(Mandatory)][string]$FilePath)
    $stream = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToUpperInvariant()
        }
        finally { $sha.Dispose() }
    }
    finally { $stream.Dispose() }
}

function New-CtsPilotConnectedProtectedDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [bool]$RequireAdminOwner = $true,
        [switch]$StrictVolumeRootAcl,
        [switch]$MustBeEmpty
    )
    Initialize-CtsPilotConnectedLaunchType
    Initialize-CtsPilotCustodyNative
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if (-not [System.IO.Directory]::Exists($full)) {
        $parent = Split-Path -Parent $full
        if (-not [System.IO.Directory]::Exists($parent)) {
            $null = [System.IO.Directory]::CreateDirectory($parent)
        }
        [CtsReliability.PilotConnected.SingletonPointerEngine]::CreateProtectedDirectory($full, $RequireAdminOwner)
    }
    $custody = Open-CtsPilotProtectedDirectory -TrustedRoot $full -DirectoryPath $full `
        -RequireAdminOwner:$RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl.IsPresent
    try {
        if ($MustBeEmpty -and [System.IO.Directory]::GetFileSystemEntries($full).Length -ne 0) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::AlreadyEnrolled,
                'PilotConnectedHostStoreNotEmpty',
                "Protected directory '$full' must be empty.")
        }
    }
    catch {
        $custody.Dispose()
        throw
    }
    return $custody
}

function Get-CtsPilotConnectedSingletonPath {
    [CmdletBinding()]
    param(
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = ''
    )
    Initialize-CtsPilotConnectedLaunchType
    if ($RequireMachineScope) {
        if (-not [string]::IsNullOrWhiteSpace($EnrollmentRegistryPath)) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::SingletonViolation,
                'PilotConnectedHostSingletonOverrideForbidden',
                'RequireMachineScope=$true forbids overriding the host singleton registry path.')
        }
        return [CtsReliability.PilotConnected.SingletonPointerEngine]::MachineSingletonPath
    }
    $subKey = $null
    return [CtsReliability.PilotConnected.SingletonPointerEngine]::ValidateSingletonPath($EnrollmentRegistryPath, $false, [ref]$subKey)
}

function Invoke-CtsPilotWithSingletonMutex {
    param(
        [Parameter(Mandatory)][string]$SingletonPath,
        [Parameter(Mandatory)][bool]$RequireMachineScope,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock
    )
    $mutex = [CtsReliability.PilotConnected.SingletonPointerEngine]::AcquireSingletonMutex($SingletonPath, $RequireMachineScope, 10000)
    try {
        & $ScriptBlock
    }
    finally {
        try { $mutex.ReleaseMutex() } finally { $mutex.Dispose() }
    }
}

function Register-CtsPilotConnectedHost {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$HostStoreDirectory,
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = '',
        [guid]$HostInstallation = ([guid]::NewGuid()),
        [guid]$SupervisorPin = ([guid]::NewGuid()),
        [string]$AuthorityKeyName = '',
        [object]$Signer = $null,
        [string]$RegistryAnchorPath = '',
        [switch]$StrictVolumeRootAcl
    )
    Initialize-CtsPilotConnectedLaunchType
    Initialize-CtsPilotHostAdmissionAuthority
    Initialize-CtsPilotHostAdmissionEngine

    $singletonPath = Get-CtsPilotConnectedSingletonPath -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
    $requireAdmin = $RequireMachineScope
    $fullStoreDir = [System.IO.Path]::GetFullPath($HostStoreDirectory).TrimEnd('\')

    return Invoke-CtsPilotWithSingletonMutex -SingletonPath $singletonPath -RequireMachineScope $RequireMachineScope -ScriptBlock {
        # Fail closed immediately if singleton pointer already exists before touching filesystem/keys.
        $alreadyPresent = $false
        try {
            $null = [CtsReliability.PilotConnected.SingletonPointerEngine]::ReadSingletonJson($singletonPath, $RequireMachineScope)
            $alreadyPresent = $true
        }
        catch [CtsReliability.PilotConnected.ConnectedLaunchException] {
            if ($_.Exception.Error -ne [CtsReliability.PilotConnected.ConnectedLaunchError]::NotEnrolled) {
                throw
            }
        }
        if ($alreadyPresent) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::AlreadyEnrolled,
                'PilotConnectedHostAlreadyEnrolled',
                "Host singleton enrollment already exists at '$singletonPath'.")
        }

        $createdSigner = $null
        $dirCustody = $null
        try {
            $dirCustody = New-CtsPilotConnectedProtectedDirectory -Path $fullStoreDir `
                -RequireAdminOwner $requireAdmin -StrictVolumeRootAcl:$StrictVolumeRootAcl.IsPresent -MustBeEmpty
            $dirCustody.Dispose()
            $dirCustody = $null

            $storeProvision = New-CtsPilotHostAdmissionStoreOffline `
                -TrustedRootPath $fullStoreDir `
                -HostInstallation $HostInstallation `
                -SupervisorPin $SupervisorPin `
                -RequireAdminOwner $requireAdmin `
                -StrictVolumeRootAcl:$StrictVolumeRootAcl.IsPresent
            $enrollment = $storeProvision.Enrollment

            $activeSigner = $Signer
            $resolvedKeyName = $null
            if ($null -eq $activeSigner) {
                $resolvedKeyName = if ([string]::IsNullOrWhiteSpace($AuthorityKeyName)) {
                    'ctsPilotAuth-' + ([guid]::NewGuid().ToString('N'))
                } else {
                    $AuthorityKeyName
                }
                $createdSigner = New-CtsPilotPersistedAuthoritySigner -KeyName $resolvedKeyName -RequireMachineScope $RequireMachineScope
                $activeSigner = $createdSigner
            }
            else {
                $resolvedKeyName = $activeSigner.KeyName
            }

            $bindArgs = @{
                StoreEnrollment = $enrollment
                AuthorityPublicKeySha256 = $activeSigner.PublicKeySha256
                RequireMachineScope = $RequireMachineScope
                StrictVolumeRootAcl = $StrictVolumeRootAcl.IsPresent
            }
            if (-not [string]::IsNullOrWhiteSpace($RegistryAnchorPath)) {
                $bindArgs.RegistryAnchorPath = $RegistryAnchorPath
            }
            if (-not [string]::IsNullOrWhiteSpace($resolvedKeyName)) {
                $bindArgs.AuthorityKeyName = $resolvedKeyName
            }
            $authorityBinding = New-CtsPilotHostAuthorityBinding @bindArgs

            $pointerMap = @{
                Version = 1
                StoreId = [string]$enrollment.StoreId
                HostInstallation = [string]$enrollment.HostInstallation
                SupervisorPin = [string]$enrollment.SupervisorPin
                HostStoreDirectory = $fullStoreDir
                RegistryAnchorPath = [string]$authorityBinding.RegistryAnchorPath
                AuthorityPublicKeySha256 = [string]$authorityBinding.AuthorityPublicKeySha256
                AuthorityBindingSha256 = [string]$authorityBinding.AuthorityBindingSha256
                EnrollmentReceiptSha256 = [string]$authorityBinding.EnrollmentReceiptSha256
                AuthorityKeyName = $(if ($null -eq $resolvedKeyName) { '' } else { [string]$resolvedKeyName })
                RequireMachineScope = [bool]$RequireMachineScope
                RequireAdminOwner = [bool]$requireAdmin
                StrictVolumeRootAcl = [bool]$StrictVolumeRootAcl.IsPresent
            }
            $canonicalInner = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::CanonicalJson($pointerMap)
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $pointerHash = ([BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($canonicalInner)))).Replace('-', '').ToUpperInvariant()
            }
            finally { $sha.Dispose() }
            $pointerMap['BlobSha256'] = $pointerHash
            $pointerJson = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::CanonicalJson($pointerMap)

            [CtsReliability.PilotConnected.SingletonPointerEngine]::CreateSingletonExclusive($singletonPath, $RequireMachineScope, $pointerJson)

            return @{
                SingletonPath = $singletonPath
                StoreId = [string]$enrollment.StoreId
                HostInstallation = [string]$enrollment.HostInstallation
                SupervisorPin = [string]$enrollment.SupervisorPin
                HostStoreDirectory = $fullStoreDir
                RegistryAnchorPath = [string]$authorityBinding.RegistryAnchorPath
                AuthorityPublicKeySha256 = [string]$authorityBinding.AuthorityPublicKeySha256
                AuthorityKeyName = $resolvedKeyName
                AuthorityBinding = $authorityBinding
                Signer = $createdSigner
            }
        }
        catch {
            if ($null -ne $createdSigner) {
                try { $createdSigner.Dispose() } catch {}
                if (-not [string]::IsNullOrWhiteSpace($resolvedKeyName)) {
                    try { Remove-CtsPilotPersistedAuthoritySigner -KeyName $resolvedKeyName -RequireMachineScope $RequireMachineScope } catch {}
                }
            }
            if ($null -ne $dirCustody) { $dirCustody.Dispose() }
            throw
        }
    }
}

function Read-CtsPilotConnectedPointer {
    param(
        [Parameter(Mandatory)][string]$SingletonPath,
        [Parameter(Mandatory)][bool]$RequireMachineScope
    )
    Initialize-CtsPilotHostAdmissionAuthority
    $json = [CtsReliability.PilotConnected.SingletonPointerEngine]::ReadSingletonJson($SingletonPath, $RequireMachineScope)
    $map = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject $json -ErrorAction Stop)
    if ($map -isnot [hashtable] -or -not $map.ContainsKey('BlobSha256')) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::CorruptPointer,
            'PilotConnectedHostCorruptPointer',
            'Singleton pointer blob is malformed.')
    }
    $expectedPointerKeys = @(
        'Version', 'StoreId', 'HostInstallation', 'SupervisorPin', 'HostStoreDirectory',
        'RegistryAnchorPath', 'AuthorityPublicKeySha256', 'AuthorityBindingSha256',
        'EnrollmentReceiptSha256', 'AuthorityKeyName', 'RequireMachineScope',
        'RequireAdminOwner', 'StrictVolumeRootAcl'
    )
    if ($map.Count -ne ($expectedPointerKeys.Count + 1)) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::CorruptPointer,
            'PilotConnectedHostCorruptPointer',
            'Singleton pointer blob has unexpected fields.')
    }
    foreach ($ek in $expectedPointerKeys) {
        if (-not $map.ContainsKey($ek)) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::CorruptPointer,
                'PilotConnectedHostCorruptPointer',
                "Singleton pointer blob is missing '$ek'.")
        }
    }
    $storedHash = [string]$map['BlobSha256']
    try {
        $verifyMap = @{
            Version = [int]$map['Version']
            StoreId = [string]$map['StoreId']
            HostInstallation = [string]$map['HostInstallation']
            SupervisorPin = [string]$map['SupervisorPin']
            HostStoreDirectory = [string]$map['HostStoreDirectory']
            RegistryAnchorPath = [string]$map['RegistryAnchorPath']
            AuthorityPublicKeySha256 = [string]$map['AuthorityPublicKeySha256']
            AuthorityBindingSha256 = [string]$map['AuthorityBindingSha256']
            EnrollmentReceiptSha256 = [string]$map['EnrollmentReceiptSha256']
            AuthorityKeyName = [string]$map['AuthorityKeyName']
            RequireMachineScope = [bool]$map['RequireMachineScope']
            RequireAdminOwner = [bool]$map['RequireAdminOwner']
            StrictVolumeRootAcl = [bool]$map['StrictVolumeRootAcl']
        }
    }
    catch {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::CorruptPointer,
            'PilotConnectedHostCorruptPointer',
            'Singleton pointer blob contains invalid field types.')
    }
    $canonicalInner = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::CanonicalJson($verifyMap)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $actualHash = ([BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($canonicalInner)))).Replace('-', '').ToUpperInvariant()
    }
    finally { $sha.Dispose() }
    if ($actualHash -cne $storedHash) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::CorruptPointer,
            'PilotConnectedHostCorruptPointer',
            'Singleton pointer SHA-256 verification failed.')
    }
    if ([bool]$verifyMap['RequireMachineScope'] -ne $RequireMachineScope) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::SingletonViolation,
            'PilotConnectedHostSingletonViolation',
            'Singleton pointer RequireMachineScope mismatch.')
    }
    return $verifyMap
}

function Get-CtsPilotConnectedHostState {
    [CmdletBinding()]
    param(
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = '',
        [guid]$ExpectedStoreId = [guid]::Empty,
        [string]$ExpectedHostStoreDirectory = ''
    )
    Initialize-CtsPilotConnectedLaunchType
    Initialize-CtsPilotHostAdmissionAuthority
    Initialize-CtsPilotHostAdmissionEngine

    $singletonPath = Get-CtsPilotConnectedSingletonPath -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
    return Invoke-CtsPilotWithSingletonMutex -SingletonPath $singletonPath -RequireMachineScope $RequireMachineScope -ScriptBlock {
        $ptr = Read-CtsPilotConnectedPointer -SingletonPath $singletonPath -RequireMachineScope $RequireMachineScope
        if ($ExpectedStoreId -ne [guid]::Empty -and ([guid]$ptr.StoreId) -ne $ExpectedStoreId) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::SingletonViolation,
                'PilotConnectedHostSingletonViolation',
                "Requested StoreId '$ExpectedStoreId' does not match host singleton '$($ptr.StoreId)'.")
        }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedHostStoreDirectory)) {
            $expDir = [System.IO.Path]::GetFullPath($ExpectedHostStoreDirectory).TrimEnd('\')
            if ($expDir -ine $ptr.HostStoreDirectory) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::SingletonViolation,
                    'PilotConnectedHostSingletonViolation',
                    "Requested HostStoreDirectory '$expDir' does not match host singleton '$($ptr.HostStoreDirectory)'.")
            }
        }

        $binding = Open-CtsPilotHostAuthorityBinding `
            -RegistryAnchorPath $ptr.RegistryAnchorPath `
            -RequireMachineScope $RequireMachineScope `
            -ExpectedAuthorityPublicKeySha256 $ptr.AuthorityPublicKeySha256

        if ([string]$binding.StoreEnrollment.StoreId -cne $ptr.StoreId -or
            [string]$binding.StoreEnrollment.TrustedRootPath -ine $ptr.HostStoreDirectory -or
            [string]$binding.AuthorityBindingSha256 -cne $ptr.AuthorityBindingSha256) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::SingletonViolation,
                'PilotConnectedHostSingletonViolation',
                'Singleton pointer disagrees with opened authority binding.')
        }

        $openState = $null
        $preview = $null
        $hasPending = $false
        try {
            $openState = Invoke-CtsPilotAnchoredAdmission -Binding $binding -Operation Open
            if ($openState.Disposition -cne 'Idle') {
                $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $binding
            }
        }
        catch {
            $errId = ($_.FullyQualifiedErrorId -split ',')[0]
            if ($errId -ceq 'PilotHostAdmissionAuthorityPendingUncertain') {
                $hasPending = $true
                try { $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $binding } catch {}
            }
            else {
                throw
            }
        }

        return @{
            Enrolled = $true
            SingletonPath = $singletonPath
            Disposition = $(if ($hasPending) { 'PendingUncertain' } else { [string]$openState.Disposition })
            Reason = $(if ($hasPending) { 'PendingIntentRequiresReconciliation' } else { [string]$openState.Reason })
            HasPendingIntent = $hasPending
            AuthorityBinding = $binding
            OpenState = $openState
            ReconciliationPreview = $preview
            Pointer = $ptr
        }
    }
}

function Unregister-CtsPilotConnectedHost {
    [CmdletBinding()]
    param(
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = '',
        [switch]$DeleteAuthorityKey
    )
    Initialize-CtsPilotConnectedLaunchType
    Initialize-CtsPilotHostAdmissionAuthority

    $singletonPath = Get-CtsPilotConnectedSingletonPath -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
    return Invoke-CtsPilotWithSingletonMutex -SingletonPath $singletonPath -RequireMachineScope $RequireMachineScope -ScriptBlock {
        $ptr = Read-CtsPilotConnectedPointer -SingletonPath $singletonPath -RequireMachineScope $RequireMachineScope
        $binding = Open-CtsPilotHostAuthorityBinding `
            -RegistryAnchorPath $ptr.RegistryAnchorPath `
            -RequireMachineScope $RequireMachineScope `
            -ExpectedAuthorityPublicKeySha256 $ptr.AuthorityPublicKeySha256

        $openState = $null
        try {
            $openState = Invoke-CtsPilotAnchoredAdmission -Binding $binding -Operation Open
        }
        catch {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::UnresolvedBlock,
                'PilotConnectedHostUnresolvedBlock',
                "Cannot unregister host singleton while anchor/store has unresolved state: $($_.Exception.Message)")
        }

        if ($openState.Disposition -cne 'Idle') {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::UnresolvedBlock,
                'PilotConnectedHostUnresolvedBlock',
                "Cannot unregister host singleton while store disposition is '$($openState.Disposition)' ($($openState.Reason)); reconciliation is required.")
        }

        [CtsReliability.PilotConnected.SingletonPointerEngine]::DeleteSingleton($singletonPath, $RequireMachineScope)
        if ($DeleteAuthorityKey -and -not [string]::IsNullOrWhiteSpace($ptr.AuthorityKeyName)) {
            Remove-CtsPilotPersistedAuthoritySigner -KeyName $ptr.AuthorityKeyName -RequireMachineScope $RequireMachineScope
        }

        return @{
            Unregistered = $true
            SingletonPath = $singletonPath
            StoreId = $ptr.StoreId
        }
    }
}

function Reset-CtsPilotConnectedEnrollment {
    [CmdletBinding()]
    param(
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = '',
        [switch]$DeleteAuthorityKey
    )
    return Unregister-CtsPilotConnectedHost @PSBoundParameters
}

function Invoke-CtsPilotConnectedReconciliation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Signer,
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = ''
    )
    $state = Get-CtsPilotConnectedHostState -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
    if ($state.Disposition -ceq 'Idle') {
        return @{
            Status = 'AlreadyIdle'
            StoreId = $state.Pointer.StoreId
        }
    }
    $preview = $state.ReconciliationPreview
    if ($null -eq $preview) {
        $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $state.AuthorityBinding
    }
    if (-not [bool]$preview.EligibleForReconciliation) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::UnresolvedBlock,
            'PilotConnectedHostUnresolvedBlock',
            'Store has un-exited launches and is not eligible for reconciliation until PositiveExit is observed.')
    }

    $authId = if ($preview.ContainsKey('TargetAuthorizationId') -and -not [string]::IsNullOrWhiteSpace([string]$preview.TargetAuthorizationId)) {
        [guid]$preview.TargetAuthorizationId
    } else {
        [guid]::NewGuid()
    }
    $signed = New-CtsPilotSignedReconciliation `
        -Signer $Signer `
        -AuthorizationId $authId `
        -StoreId ([guid]$preview.StoreId) `
        -HostInstallation ([guid]$preview.HostInstallation) `
        -SupervisorPin ([guid]$preview.SupervisorPin) `
        -Run ([guid]$preview.Run) `
        -Attempt ([guid]$preview.Attempt) `
        -Epoch ([long]$preview.Epoch) `
        -FrozenSequence ([long]$preview.FrozenSequence) `
        -FrozenTailHash ([string]$preview.FrozenTailHash) `
        -EvidenceDigest ([string]$preview.EvidenceDigest)

    return Resolve-CtsPilotAuthorizedReconciliation -Binding $state.AuthorityBinding -Authorization $signed
}

function New-CtsPilotConnectedDeadlineMonitor {
    [CmdletBinding(DefaultParameterSetName = 'Host')]
    param(
        [Parameter(Mandatory)][long]$DeadlineTicks,
        [ValidateRange(10, 250)][int]$PollMilliseconds = 50,
        [Parameter(Mandatory, ParameterSetName = 'Arbitrator')][object]$Arbitrator,
        [Parameter(ParameterSetName = 'Host')][AllowNull()][Action[string]]$OnLossAction = $null,
        [AllowNull()][System.Threading.CancellationTokenSource]$CancellationTokenSource = $null
    )
    Initialize-CtsPilotConnectedLaunchType
    $arbObj = if ($PSCmdlet.ParameterSetName -eq 'Arbitrator') { $Arbitrator } else { $null }
    return [CtsReliability.PilotConnected.PilotConnectedDeadlineMonitor]::new(
        $arbObj, $DeadlineTicks, $PollMilliseconds, $OnLossAction, $CancellationTokenSource)
}

function New-CtsPilotConnectedExecutionApproval {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Signer,
        [Parameter(Mandatory)][ValidateSet('Benign', 'BinaryNatural', 'BinaryCutoff', 'SetupRehearsal', 'FinitePilot')][string]$Stage,
        [Parameter(Mandatory)][ValidateSet('Direct')][string]$Channel,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][guid]$AttemptId,
        [Parameter(Mandatory)][ValidateRange(1, [long]::MaxValue)][long]$Epoch,
        [Parameter(Mandatory)][string]$ServerVMName,
        [Parameter(Mandatory)][string]$ClientVMName,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][string]$ClientAddress,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [AllowEmptyCollection()][string[]]$ServerArguments = @(),
        [AllowEmptyCollection()][string[]]$ClientArguments = @(),
        [Parameter(Mandatory)][string]$HostRunDirectory,
        [Parameter(Mandatory)][string]$GuestRunDirectory
    )
    Initialize-CtsPilotConnectedLaunchType
    Initialize-CtsPilotHostAdmissionAuthority

    $signerType = [Cts.Pilot.HostAdmission.Authority.CtsPilotAuthoritySigner]
    if ($null -eq $Signer -or $Signer -isnot $signerType) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::InvalidInput,
            'PilotConnectedLaunchInvalidInput',
            'Signer must be a CtsPilotAuthoritySigner instance.')
    }
    $expSha = $ExpectedSha256.ToUpperInvariant()
    $canonical = [CtsReliability.PilotConnected.ConnectedApprovalEngine]::BuildCanonicalApproval(
        $Stage, $Channel, $RunId, $AttemptId, $Epoch,
        $ServerVMName, $ClientVMName, $ServerAddress, $ClientAddress,
        $Executable, $expSha, @($ServerArguments), @($ClientArguments),
        $HostRunDirectory, $GuestRunDirectory)
    $sigBase64 = $Signer.SignCanonicalAscii($canonical)

    return @{
        Purpose = 'ConnectedExecutionApproval'
        Version = 1
        CanonicalFormat = 'CTSA1'
        Stage = $Stage
        Channel = $Channel
        RunId = $RunId.ToString('D')
        AttemptId = $AttemptId.ToString('D')
        Epoch = [long]$Epoch
        ServerVMName = $ServerVMName
        ClientVMName = $ClientVMName
        ServerAddress = $ServerAddress
        ClientAddress = $ClientAddress
        Executable = $Executable
        ExpectedSha256 = $expSha
        ServerArguments = @($ServerArguments)
        ClientArguments = @($ClientArguments)
        HostRunDirectory = $HostRunDirectory
        GuestRunDirectory = $GuestRunDirectory
        PublicKeyHex = $Signer.PublicKeyHex
        PublicKeySha256 = $Signer.PublicKeySha256
        Algorithm = $Signer.Algorithm
        SignatureBase64 = $sigBase64
    }
}

function Test-CtsPilotConnectedExecutionApproval {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Approval,
        [Parameter(Mandatory)][string]$ExpectedPublicKeySha256,
        [string]$ExpectedStage = '',
        [guid]$ExpectedRunId = [guid]::Empty,
        [guid]$ExpectedAttemptId = [guid]::Empty
    )
    Initialize-CtsPilotConnectedLaunchType
    Initialize-CtsPilotHostAdmissionAuthority

    $requiredKeys = @(
        'Purpose', 'Version', 'CanonicalFormat', 'Stage', 'Channel',
        'RunId', 'AttemptId', 'Epoch', 'ServerVMName', 'ClientVMName',
        'ServerAddress', 'ClientAddress', 'Executable', 'ExpectedSha256',
        'ServerArguments', 'ClientArguments', 'HostRunDirectory', 'GuestRunDirectory',
        'PublicKeyHex', 'PublicKeySha256', 'Algorithm', 'SignatureBase64'
    )
    if ($Approval.Count -ne $requiredKeys.Count) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::ApprovalInvalid,
            'PilotConnectedLaunchApprovalInvalid',
            'Approval must contain exact schema fields without extra keys.')
    }
    foreach ($k in $requiredKeys) {
        if (-not $Approval.ContainsKey($k)) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::ApprovalInvalid,
                'PilotConnectedLaunchApprovalInvalid',
                "Approval is missing required field '$k'.")
        }
    }
    if ([string]$Approval.Purpose -cne 'ConnectedExecutionApproval' -or
        [int]$Approval.Version -ne 1 -or
        [string]$Approval.CanonicalFormat -cne 'CTSA1' -or
        [string]$Approval.Algorithm -cne 'ECDSA_P256_SHA256') {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::ApprovalInvalid,
            'PilotConnectedLaunchApprovalInvalid',
            'Approval header fields are invalid.')
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedStage) -and [string]$Approval.Stage -cne $ExpectedStage) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::ApprovalInvalid,
            'PilotConnectedLaunchApprovalInvalid',
            "Approval Stage '$($Approval.Stage)' does not match expected '$ExpectedStage'.")
    }
    $runId = [guid]$Approval.RunId
    $attemptId = [guid]$Approval.AttemptId
    if ($ExpectedRunId -ne [guid]::Empty -and $runId -ne $ExpectedRunId) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::ApprovalInvalid,
            'PilotConnectedLaunchApprovalInvalid',
            'Approval RunId does not match ExpectedRunId.')
    }
    if ($ExpectedAttemptId -ne [guid]::Empty -and $attemptId -ne $ExpectedAttemptId) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::ApprovalInvalid,
            'PilotConnectedLaunchApprovalInvalid',
            'Approval AttemptId does not match ExpectedAttemptId.')
    }

    $canonical = [CtsReliability.PilotConnected.ConnectedApprovalEngine]::BuildCanonicalApproval(
        [string]$Approval.Stage,
        [string]$Approval.Channel,
        $runId,
        $attemptId,
        [long]$Approval.Epoch,
        [string]$Approval.ServerVMName,
        [string]$Approval.ClientVMName,
        [string]$Approval.ServerAddress,
        [string]$Approval.ClientAddress,
        [string]$Approval.Executable,
        [string]$Approval.ExpectedSha256,
        [string[]]@($Approval.ServerArguments),
        [string[]]@($Approval.ClientArguments),
        [string]$Approval.HostRunDirectory,
        [string]$Approval.GuestRunDirectory)

    $expKeyHash = $ExpectedPublicKeySha256.ToUpperInvariant()
    if ([string]$Approval.PublicKeySha256 -cne $expKeyHash) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::SignatureInvalid,
            'PilotConnectedLaunchSignatureInvalid',
            'Approval PublicKeySha256 does not match enrolled authority public key.')
    }

    $verified = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::VerifySignedReconciliation(
        $canonical,
        [string]$Approval.PublicKeyHex,
        $expKeyHash,
        [string]$Approval.SignatureBase64)

    return [bool]$verified
}

function Get-CtsPilotConnectedDependencyManifest {
    [CmdletBinding()]
    param()
    $root = Split-Path -Parent $PSScriptRoot
    $files = @(
        @{ Rel = 'PilotConnectedGuardian.ps1'; Full = (Join-Path $root 'support\PilotConnectedGuardian.ps1') },
        @{ Rel = 'PilotSelfJob.cs'; Full = (Join-Path $root 'support\PilotSelfJob.cs') },
        @{ Rel = 'src\PilotCustodyNative.ps1'; Full = (Join-Path $root 'src\PilotCustodyNative.ps1') },
        @{ Rel = 'src\PilotOriginalProcessHandle.ps1'; Full = (Join-Path $root 'src\PilotOriginalProcessHandle.ps1') },
        @{ Rel = 'src\PilotFiniteFence.ps1'; Full = (Join-Path $root 'src\PilotFiniteFence.ps1') },
        @{ Rel = 'src\PilotGuestReservation.ps1'; Full = (Join-Path $root 'src\PilotGuestReservation.ps1') },
        @{ Rel = 'src\PilotSuspendedLaunch.ps1'; Full = (Join-Path $root 'src\PilotSuspendedLaunch.ps1') },
        @{ Rel = 'src\PilotTransportAuth.ps1'; Full = (Join-Path $root 'src\PilotTransportAuth.ps1') },
        @{ Rel = 'src\SafePath.ps1'; Full = (Join-Path $root 'src\SafePath.ps1') },
        @{ Rel = 'src\CtsTrafficArguments.ps1'; Full = (Join-Path $root 'src\CtsTrafficArguments.ps1') }
    )
    $hashes = @{}
    $bytesMap = @{}
    foreach ($f in $files) {
        if (-not [System.IO.File]::Exists($f.Full)) {
            throw "Required connected guardian dependency not found: $($f.Full)"
        }
        $bytes = [System.IO.File]::ReadAllBytes($f.Full)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hashes[$f.Rel] = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToUpperInvariant()
        }
        finally { $sha.Dispose() }
        $bytesMap[$f.Rel] = [Convert]::ToBase64String($bytes)
    }
    return @{
        Hashes = $hashes
        Base64Files = $bytesMap
    }
}

$script:CtsPilotConnectedGuestStageScript = {
    param(
        $GuestRunDirectory,
        $BundleFilesBase64,
        $ScriptHashes,
        $SecretBytesBase64,
        $ExpectedSecretSha256,
        $SpecTemplate,
        $RoleBinding,
        $RequireAdminOwner,
        $StrictVolumeRootAcl,
        $ExecutablePath,
        $ExpectedExeSha256
    )
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest

    if (-not ('CtsReliability.PilotConnectedGuestNative' -as [type])) {
        Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability
{
    internal enum StagingAclMode
    {
        None = 0,
        IntermediateAncestor = 1,
        ProtectedStrict = 2
    }

    internal sealed class PinnedStagingNode : IDisposable
    {
        public SafeFileHandle Handle;
        public string ExpectedCanonicalPath;
        public string SerialHex;
        public string FileIdHex;
        public StagingAclMode AclMode;
        public string AclSddl;

        public void Dispose()
        {
            if (Handle != null)
            {
                Handle.Dispose();
                Handle = null;
            }
        }
    }

    public sealed class PinnedStagingDirectories : IDisposable
    {
        private readonly List<PinnedStagingNode> nodes = new List<PinnedStagingNode>();
        private readonly string runDirPath;
        private readonly string drive;
        private readonly string device;
        private readonly string volumeGuid;
        private readonly uint rootVolumeSerial;
        private readonly string rootSerialHex;
        private readonly bool requireAdminOwner;
        private readonly string userSid;
        private bool disposed;

        internal PinnedStagingDirectories(
            string runDirPath,
            string drive,
            string device,
            string volumeGuid,
            uint rootVolumeSerial,
            string rootSerialHex,
            bool requireAdminOwner,
            string userSid,
            List<PinnedStagingNode> initialNodes)
        {
            this.runDirPath = runDirPath;
            this.drive = drive;
            this.device = device;
            this.volumeGuid = volumeGuid;
            this.rootVolumeSerial = rootVolumeSerial;
            this.rootSerialHex = rootSerialHex;
            this.requireAdminOwner = requireAdminOwner;
            this.userSid = userSid;
            this.nodes.AddRange(initialNodes);
        }

        public void VerifyPinned()
        {
            if (disposed)
            {
                throw new ObjectDisposedException("PinnedStagingDirectories");
            }
            string currentDevice;
            string currentVolume = PilotConnectedGuestNative.ResolveDirectFixedVolume(drive, out currentDevice);
            if (!String.Equals(currentVolume, volumeGuid, StringComparison.Ordinal) ||
                !String.Equals(currentDevice, device, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Guest staging drive mapping changed during staging.");
            }
            for (int i = 0; i < nodes.Count; i++)
            {
                PilotConnectedGuestNative.VerifyPinnedDirectoryNode(nodes[i], rootVolumeSerial, rootSerialHex, requireAdminOwner, userSid);
            }
        }

        public void CreateAndPinChildDirectory(string dirPath)
        {
            if (disposed)
            {
                throw new ObjectDisposedException("PinnedStagingDirectories");
            }
            PilotConnectedGuestNative.ValidateAbsoluteDosPath(dirPath);
            string runPrefix = runDirPath + "\\";
            if (!dirPath.StartsWith(runPrefix, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Staging child directory must reside under GuestRunDirectory: " + dirPath);
            }
            VerifyPinned();
            if (Directory.Exists(dirPath) || File.Exists(dirPath))
            {
                throw new InvalidOperationException("Protected staging directory must not pre-exist: " + dirPath);
            }
            PilotConnectedGuestNative.CreateDirectoryWithProtectedAcl(dirPath, requireAdminOwner, userSid, true);
            string expectedCanonical = volumeGuid + dirPath.Substring(3);
            PinnedStagingNode node = PilotConnectedGuestNative.OpenAndValidateDirectoryNode(
                dirPath,
                expectedCanonical,
                StagingAclMode.ProtectedStrict,
                requireAdminOwner,
                userSid,
                rootVolumeSerial,
                rootSerialHex);
            try
            {
                nodes.Add(node);
                node = null;
            }
            finally
            {
                if (node != null) node.Dispose();
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            for (int i = nodes.Count - 1; i >= 0; i--)
            {
                nodes[i].Dispose();
            }
            nodes.Clear();
        }
    }

    public static class PilotConnectedGuestNative
    {
        private const uint FileListDirectory = 0x00000001U;
        private const uint GenericRead = 0x80000000U;
        private const uint ReadControl = 0x00020000U;
        private const uint FileReadAttributes = 0x00000080U;
        private const uint FileShareRead = 0x00000001U;
        private const uint FileShareWrite = 0x00000002U;
        private const uint OpenExisting = 3U;
        private const uint FileFlagOpenReparsePoint = 0x00200000U;
        private const uint FileFlagBackupSemantics = 0x02000000U;
        private const uint FileAttributeDirectory = 0x00000010U;
        private const uint FileAttributeDevice = 0x00000040U;
        private const uint FileAttributeReparsePoint = 0x00000400U;
        private const uint DriveFixed = 3U;
        private const int ErrorFileNotFound = 2;
        private const int ErrorPathNotFound = 3;
        private const int ErrorAlreadyExists = 183;
        private const int SeFileObject = 1;
        private const uint OwnerAndDaclInfo = 5U;
        private const string SystemSid = "S-1-5-18";
        private const string AdminSid = "S-1-5-32-544";
        private const string InstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        // FileWriteData|FileAppendData|FileWriteEa|FileDeleteChild|FileWriteAttributes|Delete|WriteDac|WriteOwner|GenericWrite|GenericAll|MaximumAllowed
        private const uint UntrustedWriteOrAdminMask = 0x000D0156U | 0x50000000U | 0x02000000U;

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ByHandleFileInformation
        {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateDirectoryW(string lpPathName, ref SecurityAttributes lpSecurityAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetFileType(SafeFileHandle hFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, [Out] byte[] info, uint size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, int ucchMax);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveTypeW(string lpRootPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint GetSecurityInfo(
            SafeFileHandle handle,
            int objectType,
            uint securityInfo,
            out IntPtr owner,
            out IntPtr group,
            out IntPtr dacl,
            out IntPtr sacl,
            out IntPtr securityDescriptor);

        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out SafeFileHandle tokenHandle);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr hMem);

        private static string GetProcessUserSid()
        {
            SafeFileHandle token;
            if (!OpenProcessToken(GetCurrentProcess(), 8U, out token))
            {
                int err = Marshal.GetLastWin32Error();
                if (token != null) token.Dispose();
                throw new Win32Exception(err, "OpenProcessToken failed.");
            }
            using (token)
            {
                using (WindowsIdentity id = new WindowsIdentity(token.DangerousGetHandle()))
                {
                    if (id.User == null)
                    {
                        throw new UnauthorizedAccessException("Process user SID is unavailable.");
                    }
                    return id.User.Value;
                }
            }
        }

        private static bool IsTrustedSid(string sid, bool requireAdminOwner, string userSid)
        {
            return sid == SystemSid || sid == AdminSid || sid == InstallerSid || (!requireAdminOwner && sid == userSid);
        }

        internal static void ValidateAbsoluteDosPath(string path)
        {
            if (String.IsNullOrEmpty(path) || path.Length < 3 || path.Length > 240 ||
                !Regex.IsMatch(path, @"\A[A-Za-z]:\\"))
            {
                throw new InvalidOperationException("Guest staging path must be an absolute direct-drive DOS path.");
            }
            if (path.Length == 3) return;
            if (path.EndsWith("\\", StringComparison.Ordinal) ||
                path.IndexOf(@"\\", 3, StringComparison.Ordinal) >= 0 ||
                path.IndexOf(':', 2) >= 0)
            {
                throw new InvalidOperationException("Guest staging path contains invalid separators or stream syntax.");
            }
            string[] segments = path.Substring(3).Split('\\');
            for (int i = 0; i < segments.Length; i++)
            {
                string seg = segments[i];
                if (String.IsNullOrEmpty(seg) || seg == "." || seg == ".." ||
                    seg.EndsWith(".", StringComparison.Ordinal) ||
                    seg.EndsWith(" ", StringComparison.Ordinal) ||
                    Regex.IsMatch(seg, @"\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|\z)",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                {
                    throw new InvalidOperationException("Guest staging path contains an unsafe component.");
                }
            }
        }

        private static string CanonicalVolume(string path)
        {
            if (String.IsNullOrEmpty(path) || path.Length < 49 ||
                !path.StartsWith(@"\\?\Volume{", StringComparison.Ordinal) ||
                path[47] != '}' || path[48] != '\\')
            {
                throw new InvalidOperationException("A volume-GUID path is required for guest staging.");
            }
            Guid id;
            if (!Guid.TryParse(path.Substring(11, 36), out id) || id == Guid.Empty)
            {
                throw new InvalidOperationException("Invalid volume-GUID identity for guest staging.");
            }
            return @"\\?\Volume{" + id.ToString("D") + "}" + path.Substring(48);
        }

        internal static string ResolveDirectFixedVolume(string drive, out string device)
        {
            char[] targets = new char[32768];
            uint len = QueryDosDeviceW(drive.Substring(0, 2), targets, targets.Length);
            if (len == 0)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryDosDeviceW failed for staging drive: " + drive);
            }
            int nulIdx = Array.IndexOf(targets, '\0');
            if (nulIdx < 0) nulIdx = (int)len;
            device = new string(targets, 0, nulIdx);
            if (!Regex.IsMatch(device, @"\A\\Device\\HarddiskVolume[0-9]+\z") || GetDriveTypeW(drive) != DriveFixed)
            {
                throw new InvalidOperationException("Guest staging path must reside on a direct local fixed volume: " + drive);
            }
            StringBuilder volBuf = new StringBuilder(128);
            if (!GetVolumeNameForVolumeMountPointW(drive, volBuf, (uint)volBuf.Capacity))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetVolumeNameForVolumeMountPointW failed for: " + drive);
            }
            return CanonicalVolume(volBuf.ToString());
        }

        private static string GetCanonicalFinalPath(SafeFileHandle handle, string contextPath)
        {
            StringBuilder finalBuf = new StringBuilder(32768);
            uint finalLen = GetFinalPathNameByHandleW(handle, finalBuf, (uint)finalBuf.Capacity, 1U);
            if (finalLen == 0 || finalLen >= finalBuf.Capacity)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW failed: " + contextPath);
            }
            return CanonicalVolume(finalBuf.ToString());
        }

        private static void ReadFileIdInfo(SafeFileHandle handle, out string serialHex, out string fileIdHex)
        {
            byte[] buf = new byte[24];
            if (!GetFileInformationByHandleEx(handle, 18, buf, 24U))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandleEx(FileIdInfo) failed.");
            }
            serialHex = BitConverter.ToString(buf, 0, 8).Replace("-", "").ToUpperInvariant();
            fileIdHex = BitConverter.ToString(buf, 8, 16).Replace("-", "").ToUpperInvariant();
            if (fileIdHex == new string('0', 32))
            {
                throw new InvalidOperationException("Unavailable file identity for staged object.");
            }
        }

        private static string ValidateHandleAcl(
            SafeFileHandle handle,
            string pathLabel,
            bool requireProtectedDacl,
            bool allowReadOnlyUntrusted,
            bool requireAdminOwner,
            string userSid)
        {
            IntPtr owner, grp, dacl, sacl, sdPtr;
            uint secErr = GetSecurityInfo(handle, SeFileObject, OwnerAndDaclInfo, out owner, out grp, out dacl, out sacl, out sdPtr);
            if (secErr != 0)
            {
                throw new Win32Exception((int)secErr, "GetSecurityInfo failed: " + pathLabel);
            }
            try
            {
                uint sdLen = GetSecurityDescriptorLength(sdPtr);
                if (sdLen == 0 || sdLen > 1048576U)
                {
                    throw new InvalidOperationException("Invalid security descriptor length on staging object: " + pathLabel);
                }
                byte[] sdBytes = new byte[(int)sdLen];
                Marshal.Copy(sdPtr, sdBytes, 0, sdBytes.Length);
                RawSecurityDescriptor sd = new RawSecurityDescriptor(sdBytes, 0);
                if (sd.Owner == null || !IsTrustedSid(sd.Owner.Value, requireAdminOwner, userSid) ||
                    (sd.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                    (requireProtectedDacl && (sd.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0) ||
                    sd.DiscretionaryAcl == null || sd.DiscretionaryAcl.Count == 0)
                {
                    throw new UnauthorizedAccessException("Unsafe owner or unprotected DACL on staging object: " + pathLabel);
                }
                foreach (GenericAce ace in sd.DiscretionaryAcl)
                {
                    CommonAce common = ace as CommonAce;
                    if (common == null || common.IsCallback || common.AceType != AceType.AccessAllowed ||
                        common.AceQualifier != AceQualifier.AccessAllowed)
                    {
                        throw new UnauthorizedAccessException("Unsupported ACE on staging object: " + pathLabel);
                    }
                    string sid = common.SecurityIdentifier.Value;
                    if (!IsTrustedSid(sid, requireAdminOwner, userSid))
                    {
                        if (!allowReadOnlyUntrusted)
                        {
                            throw new UnauthorizedAccessException("Untrusted trustee on staging object: " + sid);
                        }
                        if ((unchecked((uint)common.AccessMask) & UntrustedWriteOrAdminMask) != 0U)
                        {
                            throw new UnauthorizedAccessException("Untrusted trustee with write or administrative access on staging ancestor: " + sid);
                        }
                    }
                }
                return sd.GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
            }
            finally
            {
                if (sdPtr != IntPtr.Zero) LocalFree(sdPtr);
            }
        }

        internal static void CreateDirectoryWithProtectedAcl(string dirPath, bool requireAdminOwner, string userSid, bool throwPreExistOnAlreadyExists)
        {
            SecurityIdentifier sys = new SecurityIdentifier(SystemSid);
            SecurityIdentifier adm = new SecurityIdentifier(AdminSid);
            SecurityIdentifier usr = new SecurityIdentifier(userSid);
            SecurityIdentifier owner = requireAdminOwner ? adm : usr;

            DirectorySecurity sec = new DirectorySecurity();
            sec.SetOwner(owner);
            sec.SetAccessRuleProtection(true, false);
            InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(sys, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(adm, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            if (!requireAdminOwner && userSid != SystemSid && userSid != AdminSid)
            {
                sec.AddAccessRule(new FileSystemAccessRule(usr, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            }

            byte[] sdBytes = sec.GetSecurityDescriptorBinaryForm();
            GCHandle pin = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
            try
            {
                SecurityAttributes sa = new SecurityAttributes();
                sa.nLength = Marshal.SizeOf(typeof(SecurityAttributes));
                sa.lpSecurityDescriptor = pin.AddrOfPinnedObject();
                sa.bInheritHandle = 0;
                if (!CreateDirectoryW(dirPath, ref sa))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (throwPreExistOnAlreadyExists && err == ErrorAlreadyExists)
                    {
                        throw new InvalidOperationException("Protected staging directory must not pre-exist: " + dirPath);
                    }
                    throw new Win32Exception(err, "CreateDirectoryW failed for protected staging directory: " + dirPath);
                }
            }
            finally
            {
                pin.Free();
            }
        }

        internal static PinnedStagingNode OpenAndValidateDirectoryNode(
            string dirPath,
            string expectedCanonical,
            StagingAclMode aclMode,
            bool requireAdminOwner,
            string userSid,
            uint expectedVolumeSerial,
            string expectedSerialHex)
        {
            SafeFileHandle handle = CreateFileW(
                dirPath,
                FileListDirectory | FileReadAttributes | ReadControl,
                FileShareRead | FileShareWrite,
                IntPtr.Zero,
                OpenExisting,
                FileFlagBackupSemantics | FileFlagOpenReparsePoint,
                IntPtr.Zero);
            if (handle == null || handle.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                if (handle != null) handle.Dispose();
                throw new Win32Exception(err, "Failed to open staging directory component: " + dirPath);
            }
            try
            {
                PinnedStagingNode node = new PinnedStagingNode();
                node.Handle = handle;
                node.ExpectedCanonicalPath = expectedCanonical;
                node.AclMode = aclMode;

                if (GetFileType(handle) != 1U)
                {
                    throw new InvalidOperationException("Staging directory component is not a disk object: " + dirPath);
                }
                ByHandleFileInformation info;
                if (!GetFileInformationByHandle(handle, out info))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandle failed: " + dirPath);
                }
                if ((info.FileAttributes & (FileAttributeReparsePoint | FileAttributeDevice)) != 0 ||
                    (info.FileAttributes & FileAttributeDirectory) == 0)
                {
                    throw new InvalidOperationException("Staging directory component is a reparse point or non-directory: " + dirPath);
                }
                string serialHex, fileIdHex;
                ReadFileIdInfo(handle, out serialHex, out fileIdHex);
                if (expectedVolumeSerial != 0 &&
                    (info.VolumeSerialNumber != expectedVolumeSerial || !String.Equals(serialHex, expectedSerialHex, StringComparison.Ordinal)))
                {
                    throw new InvalidOperationException("Cross-volume staging directory component: " + dirPath);
                }
                string actualCanonical = GetCanonicalFinalPath(handle, dirPath);
                if (!String.Equals(actualCanonical, expectedCanonical, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Staging directory final path mismatch: " + dirPath);
                }
                node.SerialHex = serialHex;
                node.FileIdHex = fileIdHex;
                if (aclMode == StagingAclMode.ProtectedStrict)
                {
                    node.AclSddl = ValidateHandleAcl(handle, dirPath, true, false, requireAdminOwner, userSid);
                }
                else if (aclMode == StagingAclMode.IntermediateAncestor)
                {
                    node.AclSddl = ValidateHandleAcl(handle, dirPath, false, true, requireAdminOwner, userSid);
                }
                handle = null;
                return node;
            }
            finally
            {
                if (handle != null) handle.Dispose();
            }
        }

        internal static void VerifyPinnedDirectoryNode(
            PinnedStagingNode node,
            uint rootVolumeSerial,
            string rootSerialHex,
            bool requireAdminOwner,
            string userSid)
        {
            if (GetFileType(node.Handle) != 1U)
            {
                throw new InvalidOperationException("Pinned staging directory is no longer a disk object: " + node.ExpectedCanonicalPath);
            }
            ByHandleFileInformation info;
            if (!GetFileInformationByHandle(node.Handle, out info))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandle failed on pinned directory.");
            }
            if ((info.FileAttributes & (FileAttributeReparsePoint | FileAttributeDevice)) != 0 ||
                (info.FileAttributes & FileAttributeDirectory) == 0 ||
                info.VolumeSerialNumber != rootVolumeSerial)
            {
                throw new InvalidOperationException("Pinned staging directory attributes or volume changed: " + node.ExpectedCanonicalPath);
            }
            string serialHex, fileIdHex;
            ReadFileIdInfo(node.Handle, out serialHex, out fileIdHex);
            if (!String.Equals(serialHex, rootSerialHex, StringComparison.Ordinal) ||
                !String.Equals(serialHex, node.SerialHex, StringComparison.Ordinal) ||
                !String.Equals(fileIdHex, node.FileIdHex, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Pinned staging directory file identity changed: " + node.ExpectedCanonicalPath);
            }
            string actualCanonical = GetCanonicalFinalPath(node.Handle, node.ExpectedCanonicalPath);
            if (!String.Equals(actualCanonical, node.ExpectedCanonicalPath, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Pinned staging directory final path changed: " + node.ExpectedCanonicalPath);
            }
            if (node.AclMode == StagingAclMode.ProtectedStrict)
            {
                string currentAcl = ValidateHandleAcl(node.Handle, node.ExpectedCanonicalPath, true, false, requireAdminOwner, userSid);
                if (!String.Equals(currentAcl, node.AclSddl, StringComparison.Ordinal))
                {
                    throw new UnauthorizedAccessException("Pinned staging directory owner or DACL changed: " + node.ExpectedCanonicalPath);
                }
            }
            else if (node.AclMode == StagingAclMode.IntermediateAncestor)
            {
                string currentAcl = ValidateHandleAcl(node.Handle, node.ExpectedCanonicalPath, false, true, requireAdminOwner, userSid);
                if (!String.Equals(currentAcl, node.AclSddl, StringComparison.Ordinal))
                {
                    throw new UnauthorizedAccessException("Pinned staging ancestor owner or DACL changed: " + node.ExpectedCanonicalPath);
                }
            }
        }

        public static PinnedStagingDirectories PrepareAndPinGuestRunDirectory(
            string dirPath,
            bool requireAdminOwner,
            bool strictVolumeRootAcl)
        {
            ValidateAbsoluteDosPath(dirPath);
            if (dirPath.Length == 3)
            {
                throw new InvalidOperationException("Guest staging directory must not be a drive root.");
            }

            string userSid = GetProcessUserSid();
            string drive = dirPath.Substring(0, 3);
            string device;
            string volumeGuid = ResolveDirectFixedVolume(drive, out device);

            List<string> parts = new List<string>();
            parts.Add(drive);
            int offset = 3;
            while (true)
            {
                int next = dirPath.IndexOf('\\', offset);
                if (next < 0)
                {
                    parts.Add(dirPath);
                    break;
                }
                parts.Add(dirPath.Substring(0, next));
                offset = next + 1;
            }

            List<PinnedStagingNode> opened = new List<PinnedStagingNode>(parts.Count);
            PinnedStagingDirectories session = null;
            uint rootVolumeSerial = 0;
            string rootSerialHex = null;
            try
            {
                for (int i = 0; i < parts.Count; i++)
                {
                    string part = parts[i];
                    bool isLeaf = (i == parts.Count - 1);
                    StagingAclMode aclMode = (isLeaf || strictVolumeRootAcl)
                        ? StagingAclMode.ProtectedStrict
                        : (i > 0 ? StagingAclMode.IntermediateAncestor : StagingAclMode.None);
                    string expectedCanonical = volumeGuid + part.Substring(3);

                    SafeFileHandle probe = CreateFileW(
                        part,
                        FileListDirectory | FileReadAttributes | ReadControl,
                        FileShareRead | FileShareWrite,
                        IntPtr.Zero,
                        OpenExisting,
                        FileFlagBackupSemantics | FileFlagOpenReparsePoint,
                        IntPtr.Zero);
                    if (probe == null || probe.IsInvalid)
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (probe != null) probe.Dispose();
                        if (i == 0 || (err != ErrorFileNotFound && err != ErrorPathNotFound))
                        {
                            throw new Win32Exception(err, "Failed to open staging directory component: " + part);
                        }
                        // Parent (parts[i - 1]) is already validated, non-reparse, and pinned without delete share.
                        CreateDirectoryWithProtectedAcl(part, requireAdminOwner, userSid, false);
                        aclMode = StagingAclMode.ProtectedStrict;
                    }
                    else
                    {
                        probe.Dispose();
                    }

                    PinnedStagingNode node = OpenAndValidateDirectoryNode(
                        part,
                        expectedCanonical,
                        aclMode,
                        requireAdminOwner,
                        userSid,
                        i == 0 ? 0U : rootVolumeSerial,
                        rootSerialHex);
                    opened.Add(node);
                    if (i == 0)
                    {
                        ByHandleFileInformation rootInfo;
                        if (!GetFileInformationByHandle(node.Handle, out rootInfo))
                        {
                            throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandle failed on drive root.");
                        }
                        rootVolumeSerial = rootInfo.VolumeSerialNumber;
                        rootSerialHex = node.SerialHex;
                    }
                }

                session = new PinnedStagingDirectories(
                    dirPath,
                    drive,
                    device,
                    volumeGuid,
                    rootVolumeSerial,
                    rootSerialHex,
                    requireAdminOwner,
                    userSid,
                    opened);
                session.VerifyPinned();
                opened.Clear();
                return session;
            }
            catch
            {
                if (session != null)
                {
                    session.Dispose();
                }
                for (int i = opened.Count - 1; i >= 0; i--)
                {
                    opened[i].Dispose();
                }
                throw;
            }
        }

        public static void CreateProtectedDirectory(string dirPath, bool requireAdminOwner)
        {
            ValidateAbsoluteDosPath(dirPath);
            if (Directory.Exists(dirPath) || File.Exists(dirPath))
            {
                throw new InvalidOperationException("Protected staging directory must not pre-exist: " + dirPath);
            }
            string userSid = GetProcessUserSid();
            CreateDirectoryWithProtectedAcl(dirPath, requireAdminOwner, userSid, true);
            VerifyDirectorySecurityAndNoReparse(dirPath, requireAdminOwner);
        }

        public static void VerifyDirectorySecurityAndNoReparse(string dirPath, bool requireAdminOwner)
        {
            using (PinnedStagingDirectories pinned = PrepareAndPinGuestRunDirectory(dirPath, requireAdminOwner, false))
            {
                pinned.VerifyPinned();
            }
        }

        public static FileStream VerifyAndLockFileForRead(string filePath, string expectedSha256)
        {
            return VerifyAndLockFileForRead(filePath, expectedSha256, false);
        }

        public static FileStream VerifyAndLockFileForRead(string filePath, string expectedSha256, bool requireAdminOwner)
        {
            ValidateAbsoluteDosPath(filePath);
            string userSid = GetProcessUserSid();
            string drive = filePath.Substring(0, 3);
            string device;
            string volumeGuid = ResolveDirectFixedVolume(drive, out device);
            string expectedCanonical = volumeGuid + filePath.Substring(3);

            SafeFileHandle handle = CreateFileW(
                filePath,
                GenericRead,
                FileShareRead,
                IntPtr.Zero,
                OpenExisting,
                FileFlagOpenReparsePoint,
                IntPtr.Zero);
            if (handle == null || handle.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                if (handle != null) handle.Dispose();
                throw new Win32Exception(err, "Failed to open staged file for locked verification: " + filePath);
            }
            FileStream stream = null;
            try
            {
                if (GetFileType(handle) != 1U)
                {
                    throw new InvalidOperationException("Staged file is not a disk file: " + filePath);
                }
                ByHandleFileInformation info;
                if (!GetFileInformationByHandle(handle, out info))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandle failed: " + filePath);
                }
                if ((info.FileAttributes & (FileAttributeReparsePoint | FileAttributeDevice | FileAttributeDirectory)) != 0 ||
                    info.NumberOfLinks != 1U)
                {
                    throw new InvalidOperationException("Staged file is a reparse point, directory, or hard-linked file: " + filePath);
                }
                string actualCanonical = GetCanonicalFinalPath(handle, filePath);
                if (!String.Equals(actualCanonical, expectedCanonical, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Staged file final path mismatch: " + filePath);
                }
                ValidateHandleAcl(handle, filePath, false, false, requireAdminOwner, userSid);

                stream = new FileStream(handle, FileAccess.Read, 4096, false);
                handle = null;
                using (SHA256 sha = SHA256.Create())
                {
                    string actual = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToUpperInvariant();
                    if (!String.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException("Locked staged file SHA-256 mismatch for: " + filePath);
                    }
                }
                stream.Position = 0;
                FileStream result = stream;
                stream = null;
                return result;
            }
            finally
            {
                if (stream != null) stream.Dispose();
                if (handle != null) handle.Dispose();
            }
        }

        public static string ReadFileIdHex(SafeFileHandle handle)
        {
            byte[] buf = new byte[24];
            if (!GetFileInformationByHandleEx(handle, 18, buf, 24U))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandleEx failed.");
            }
            return BitConverter.ToString(buf, 8, 16).Replace("-", "").ToUpperInvariant();
        }
    }
}
'@
    }

    $runDir = [IO.Path]::GetFullPath($GuestRunDirectory).TrimEnd('\')
    # Validate entire ancestor chain from drive root to $GuestRunDirectory (no reparse/device, fixed local volume),
    # atomically create $GuestRunDirectory with protected ACL if absent or validate existing owner/protected DACL,
    # and hold open no-delete handles across creation and staging.
    $pinnedStage = [CtsReliability.PilotConnectedGuestNative]::PrepareAndPinGuestRunDirectory(
        $runDir, [bool]$RequireAdminOwner, [bool]$StrictVolumeRootAcl)
    try {
        $bundleDir = Join-Path $runDir 'bundle'
        $bundleSrcDir = Join-Path $bundleDir 'src'
        $reservationDir = Join-Path $runDir 'reservation'

        # Fail closed if bundle, bundle\src, or reservation already exists; verify owner, protected DACL, and no reparse points.
        $pinnedStage.CreateAndPinChildDirectory($bundleDir)
        $pinnedStage.CreateAndPinChildDirectory($bundleSrcDir)
        $pinnedStage.CreateAndPinChildDirectory($reservationDir)
        $pinnedStage.VerifyPinned()

        # Write staged scripts (CreateNew + FileShare.None) after checking relative path bounds & SHA-256 digests.
        $bundlePrefix = $bundleDir + '\'
        foreach ($rel in $BundleFilesBase64.Keys) {
            if (-not $ScriptHashes.ContainsKey($rel)) {
                throw "Missing expected SHA-256 for staged payload '$rel'."
            }
            if ([string]::IsNullOrWhiteSpace($rel) -or $rel -match '\.\.' -or $rel -match ':' -or $rel.StartsWith('\')) {
                throw "Invalid staged payload relative path '$rel'."
            }
            $targetPath = [IO.Path]::GetFullPath((Join-Path $bundleDir $rel))
            if (-not $targetPath.StartsWith($bundlePrefix, [StringComparison]::Ordinal)) {
                throw "Staged payload path escapes bundle directory: '$rel'."
            }
            $rawBytes = [Convert]::FromBase64String([string]$BundleFilesBase64[$rel])
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $actual = ([BitConverter]::ToString($sha.ComputeHash($rawBytes))).Replace('-', '').ToUpperInvariant()
            }
            finally { $sha.Dispose() }
            if ($actual -cne ([string]$ScriptHashes[$rel]).ToUpperInvariant()) {
                throw "Staged payload hash mismatch for '$rel'."
            }
            $fs = [IO.File]::Open($targetPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $fs.Write($rawBytes, 0, $rawBytes.Length); $fs.Flush($true) }
            finally { $fs.Dispose() }
        }
        $pinnedStage.VerifyPinned()

        # Read locked staged script bytes directly from the open FileShare.Read FileStream,
        # re-verify SHA-256 over the in-memory bytes, decode strict UTF-8, and dot-source
        # via [ScriptBlock]::Create($scriptText) so path resolution can never race.
        $readVerifiedScriptText = {
            param([string]$RelPath, [string]$FullPath, [string]$ExpectedHash)
            $lockStream = [CtsReliability.PilotConnectedGuestNative]::VerifyAndLockFileForRead(
                $FullPath, $ExpectedHash, [bool]$RequireAdminOwner)
            try {
                $pinnedStage.VerifyPinned()
                $len = [long]$lockStream.Length
                if ($len -le 0 -or $len -gt 16777216) {
                    throw "Staged script length out of bounds for '$RelPath': $len"
                }
                $scriptBytes = New-Object byte[] ([int]$len)
                $offset = 0
                while ($offset -lt $scriptBytes.Length) {
                    $read = $lockStream.Read($scriptBytes, $offset, $scriptBytes.Length - $offset)
                    if ($read -le 0) {
                        throw "Unexpected EOF reading locked staged script '$RelPath'."
                    }
                    $offset += $read
                }
                if ($lockStream.ReadByte() -ne -1) {
                    throw "Unexpected trailing bytes in locked staged script '$RelPath'."
                }
                $memSha = [Security.Cryptography.SHA256]::Create()
                try {
                    $memHash = ([BitConverter]::ToString($memSha.ComputeHash($scriptBytes))).Replace('-', '').ToUpperInvariant()
                }
                finally { $memSha.Dispose() }
                if ($memHash -cne $ExpectedHash.ToUpperInvariant()) {
                    throw "In-memory SHA-256 mismatch for locked staged script '$RelPath'."
                }
                $utf8Strict = [Text.UTF8Encoding]::new($false, $true)
                $text = $utf8Strict.GetString($scriptBytes)
                if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) {
                    $text = $text.Substring(1)
                }
                return $text
            }
            finally {
                $lockStream.Dispose()
            }
        }

        $custodyRel = 'src\PilotCustodyNative.ps1'
        $custodyText = & $readVerifiedScriptText $custodyRel (Join-Path $bundleDir $custodyRel) ([string]$ScriptHashes[$custodyRel])
        . ([ScriptBlock]::Create($custodyText))
        $pinnedStage.VerifyPinned()
        Initialize-CtsPilotCustodyNative

        $bundleCustody = Open-CtsPilotProtectedDirectory -TrustedRoot $bundleDir -DirectoryPath $bundleDir `
            -RequireAdminOwner:$RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl
        $bundleSrcCustody = $null
        try {
            $bundleSrcCustody = Open-CtsPilotProtectedDirectory -TrustedRoot $bundleDir -DirectoryPath $bundleSrcDir `
                -RequireAdminOwner:$RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl
            $bundleCustody.VerifyStillPinned()
            $bundleSrcCustody.VerifyStillPinned()
            $pinnedStage.VerifyPinned()

            foreach ($srcRel in @(
                'src\PilotOriginalProcessHandle.ps1',
                'src\PilotFiniteFence.ps1',
                'src\PilotGuestReservation.ps1'
            )) {
                $depText = & $readVerifiedScriptText $srcRel (Join-Path $bundleDir $srcRel) ([string]$ScriptHashes[$srcRel])
                . ([ScriptBlock]::Create($depText))
                $bundleCustody.VerifyStillPinned()
                $bundleSrcCustody.VerifyStillPinned()
                $pinnedStage.VerifyPinned()
            }
        }
        finally {
            if ($null -ne $bundleSrcCustody) { $bundleSrcCustody.Dispose() }
            $bundleCustody.Dispose()
        }
        Initialize-CtsPilotGuestReservationType

        # Pin bundle directory & create ACL-protected guardian-secret.bin (never passed via CLI)
        $secretPath = Join-Path $bundleDir 'guardian-secret.bin'
        $secretRaw = [Convert]::FromBase64String($SecretBytesBase64)
        $secretClaim = New-CtsPilotProtectedMutableFile -TrustedRoot $bundleDir -FilePath $secretPath `
            -RequireAdminOwner:$RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl
        try {
            $s = $secretClaim.BorrowStream()
            $s.Write($secretRaw, 0, $secretRaw.Length)
            $s.Flush($true)
            $secretReceipt = @{
                VolumeGuid = [string]$secretClaim.IdentityReceipt.VolumeGuid
                DirectoryFileId = [string]$secretClaim.IdentityReceipt.DirectoryFileId
                FileId = [string]$secretClaim.IdentityReceipt.FileId
            }
        }
        finally {
            [Array]::Clear($secretRaw, 0, $secretRaw.Length)
            $secretClaim.Dispose()
        }

        # Verify executable custody and capture ProvisionReceipt
        $exeRoot = Split-Path -Parent $ExecutablePath
        $exeCustody = Open-CtsPilotProtectedDirectory -TrustedRoot $exeRoot -DirectoryPath $exeRoot `
            -RequireAdminOwner:$RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl
        $exeCustody.Dispose()
        $exeStream = [IO.File]::Open($ExecutablePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $exeHash = ([BitConverter]::ToString($sha.ComputeHash($exeStream))).Replace('-', '').ToUpperInvariant()
            }
            finally { $sha.Dispose() }
            if ($exeHash -cne $ExpectedExeSha256.ToUpperInvariant()) {
                throw "Guest executable SHA-256 mismatch: expected $ExpectedExeSha256, got $exeHash."
            }
            $exeDirCustody = Open-CtsPilotProtectedDirectory -TrustedRoot $exeRoot -DirectoryPath $exeRoot `
                -RequireAdminOwner:$RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl
            try {
                $exeLen = [long]$exeStream.Length
                $exeFileId = [CtsReliability.PilotConnectedGuestNative]::ReadFileIdHex($exeStream.SafeFileHandle)
                $exeReceipt = @{
                    VolumeGuid = [string]$exeDirCustody.VolumeGuid
                    DirectoryFileId = [string]$exeDirCustody.DirectoryFileId
                    FileId = $exeFileId
                    ByteLength = $exeLen
                    Sha256 = $exeHash
                }
            }
            finally { $exeDirCustody.Dispose() }
        }
        finally { $exeStream.Dispose() }

        # Initialize reservation.pilot-lock in the empty protected reservation directory
        $resTicket = New-CtsPilotGuestReservationConnected -TrustedRootPath $reservationDir `
            -Binding $RoleBinding -RequireAdminOwner:$RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl

        $specObj = @{}
        foreach ($k in $SpecTemplate.Keys) { $specObj[$k] = $SpecTemplate[$k] }
        $specObj['reservationDirectory'] = $reservationDir
        $specObj['reservationFileReceipt'] = $resTicket.FileReceipt
        $specObj['secretFilePath'] = $secretPath
        $specObj['secretFileReceipt'] = $secretReceipt
        $specObj['secretSha256'] = $ExpectedSecretSha256
        $specObj['executableTrustedRoot'] = $exeRoot
        $specObj['executableReceipt'] = $exeReceipt

        $specPath = Join-Path $bundleDir 'guardian-spec.json'
        $specBytes = [Text.UTF8Encoding]::new($false).GetBytes(($specObj | ConvertTo-Json -Depth 12))
        $specClaim = New-CtsPilotProtectedMutableFile -TrustedRoot $bundleDir -FilePath $specPath `
            -RequireAdminOwner:$RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl
        try {
            $ss = $specClaim.BorrowStream()
            $ss.Write($specBytes, 0, $specBytes.Length)
            $ss.Flush($true)
        }
        finally { $specClaim.Dispose() }

        $pinnedStage.VerifyPinned()

        return [pscustomobject]@{
            BundleDirectory = $bundleDir
            SpecPath = $specPath
            GuardianScriptPath = (Join-Path $bundleDir 'PilotConnectedGuardian.ps1')
            ReservationDirectory = $reservationDir
            ReservationFileReceipt = $resTicket.FileReceipt
            ReservationEnrollmentSha256 = $resTicket.EnrollmentSha256
            ExecutableReceipt = $exeReceipt
        }
    }
    finally {
        if ($null -ne $pinnedStage) { $pinnedStage.Dispose() }
    }
}

function Invoke-CtsPilotConnectedHostWaitJob {
    param(
        [Parameter(Mandatory)]$Job,
        [Parameter(Mandatory)][int]$TimeoutSeconds,
        [AllowNull()][object]$HostMonitor = $null
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $timeoutMs = [long]$TimeoutSeconds * 1000L
    while ($true) {
        if ($null -ne $HostMonitor -and $HostMonitor.IsLost) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::WatchdogLost,
                'PilotConnectedLaunchWatchdogLost',
                "Host watchdog latched loss while awaiting guest job: $($HostMonitor.LossReason)")
        }
        $remainingMs = [int]([Math]::Max(0, $timeoutMs - $sw.ElapsedMilliseconds))
        if ($remainingMs -le 0) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
                'PilotConnectedLaunchTransportTimeout',
                "Guest operation timed out after $TimeoutSeconds seconds.")
        }
        $sliceMs = [Math]::Min(250, $remainingMs)
        $finishedProp = $Job.PSObject.Properties['Finished']
        if ($null -ne $HostMonitor -and $null -ne $finishedProp -and $finishedProp.Value -is [System.Threading.WaitHandle]) {
            $idx = [System.Threading.WaitHandle]::WaitAny(
                [System.Threading.WaitHandle[]]@($finishedProp.Value, $HostMonitor.LossWaitHandle),
                $sliceMs)
            if ($idx -eq 1) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::WatchdogLost,
                    'PilotConnectedLaunchWatchdogLost',
                    "Host watchdog fired while awaiting guest job: $($HostMonitor.LossReason)")
            }
            if ($idx -eq 0) { break }
        }
        else {
            $done = Wait-Job -Job $Job -Timeout 1 -ErrorAction SilentlyContinue
            if ($null -ne $done) { break }
        }
    }
    if ($Job.State -ne 'Completed') {
        $reason = if ($Job.ChildJobs.Count -gt 0 -and $null -ne $Job.ChildJobs[0].JobStateInfo.Reason) {
            $Job.ChildJobs[0].JobStateInfo.Reason.Message
        } else { "Job state $($Job.State)" }
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
            'PilotConnectedLaunchTransportFailed',
            "Guest operation did not complete: $reason")
    }
    return , @(Receive-Job -Job $Job -ErrorAction Stop)
}

function Start-CtsPilotConnectedGuestGuardian {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$GuardianScriptPath,
        [Parameter(Mandatory)][string]$SpecPath,
        [Parameter(Mandatory)][string]$PipeName,
        [Parameter(Mandatory)][string]$PowerShellPath,
        [Parameter(Mandatory)][int]$TimeoutSeconds,
        [AllowNull()][object]$HostMonitor = $null
    )
    $startScript = {
        param($GuardianScriptPath, $SpecPath, $PipeName, $PowerShellPath, $Token)
        $ErrorActionPreference = 'Stop'
        $bundleDir = Split-Path -Parent $SpecPath
        $stdoutPath = Join-Path $bundleDir 'guardian-stdout.txt'
        $stderrPath = Join-Path $bundleDir 'guardian-stderr.txt'

        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $PowerShellPath
        $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$GuardianScriptPath`" -SpecPath `"$SpecPath`""
        $psi.WorkingDirectory = $bundleDir
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true

        $stdoutStream = $null
        $stderrStream = $null
        $proc = $null
        $client = $null
        $registered = $false
        try {
            $stdoutStream = [IO.File]::Open($stdoutPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
            $stderrStream = [IO.File]::Open($stderrPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
            $proc = [System.Diagnostics.Process]::Start($psi)
            $stdoutTask = $proc.StandardOutput.BaseStream.CopyToAsync($stdoutStream)
            $stderrTask = $proc.StandardError.BaseStream.CopyToAsync($stderrStream)

            $client = [System.IO.Pipes.NamedPipeClientStream]::new('.', $PipeName, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None)
            $client.Connect(15000)

            $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
            $writer = [System.IO.StreamWriter]::new($client, $utf8NoBom, 65536, $true)
            $reader = [System.IO.StreamReader]::new($client, $utf8NoBom, $false, 65536, $true)

            if (-not (Get-Variable -Name CtsConnectedGuardians -Scope Global -ErrorAction SilentlyContinue)) {
                Set-Variable -Name CtsConnectedGuardians -Scope Global -Value @{}
            }
            $global:CtsConnectedGuardians[$Token] = @{
                Process = $proc
                Client = $client
                Reader = $reader
                Writer = $writer
                StdoutStream = $stdoutStream
                StderrStream = $stderrStream
                StdoutTask = $stdoutTask
                StderrTask = $stderrTask
                BundleDir = $bundleDir
            }
            $registered = $true
        }
        finally {
            # Until registration nothing else can reach the process or streams.
            if (-not $registered) {
                if ($null -ne $proc) {
                    try { if (-not $proc.HasExited) { $proc.Kill(); $null = $proc.WaitForExit(5000) } } catch {}
                    try { $proc.Dispose() } catch {}
                }
                foreach ($resource in @($client, $stderrStream, $stdoutStream)) {
                    if ($null -ne $resource) { try { $resource.Dispose() } catch {} }
                }
            }
        }
        return [pscustomobject]@{
            Token = $Token
            GuardianPid = $proc.Id
            PipeName = $PipeName
        }
    }

    $token = [guid]::NewGuid().ToString('N')
    $job = $null
    $started = $false
    try {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $startScript `
            -ArgumentList @($GuardianScriptPath, $SpecPath, $PipeName, $PowerShellPath, $token) -AsJob -ErrorAction Stop
        $res = Invoke-CtsPilotConnectedHostWaitJob -Job $job -TimeoutSeconds $TimeoutSeconds -HostMonitor $HostMonitor
        if ($null -eq $res) { $res = @() } elseif ($res -isnot [array]) { $res = @($res) }
        if ($res.Count -ne 1) { throw 'Failed to start connected guest guardian.' }
        $started = $true
        return $res[0]
    }
    finally {
        if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
        # The guest may have registered the guardian although the host saw a failure; the caller has no token.
        if ($null -ne $job -and -not $started) {
            try { $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $GuestSession -Token $token } catch {}
        }
    }
}

function Invoke-CtsPilotConnectedGuardianRpc {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][hashtable]$RequestMessage,
        [Parameter(Mandatory)][int]$TimeoutSeconds,
        [AllowNull()][object]$GuestSession = $null,
        [AllowNull()][object]$LocalConnection = $null,
        [AllowNull()][object]$HostMonitor = $null
    )
    $reqJson = ConvertTo-Json -InputObject $RequestMessage -Compress -Depth 20
    if ($null -ne $LocalConnection) {
        if ($null -ne $HostMonitor -and $HostMonitor.IsLost) {
            throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                [CtsReliability.PilotConnected.ConnectedLaunchError]::WatchdogLost,
                'PilotConnectedLaunchWatchdogLost',
                "Host watchdog latched loss before local guardian RPC: $($HostMonitor.LossReason)")
        }
        $LocalConnection.Writer.WriteLine($reqJson)
        $LocalConnection.Writer.Flush()
        $line = $LocalConnection.Reader.ReadLine()
        if ($null -eq $line) { throw 'Local guardian pipe closed unexpectedly.' }
        return ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject $line -ErrorAction Stop)
    }

    $rpcScript = {
        param($Token, $ReqJson)
        $ErrorActionPreference = 'Stop'
        $reg = Get-Variable -Name CtsConnectedGuardians -Scope Global -ValueOnly -ErrorAction Stop
        if (-not $reg.ContainsKey($Token)) { throw "Unknown connected guardian token '$Token'." }
        $entry = $reg[$Token]
        $entry.Writer.WriteLine($ReqJson)
        $entry.Writer.Flush()
        $line = $entry.Reader.ReadLine()
        if ($null -eq $line) { throw 'Connected guardian pipe closed unexpectedly.' }
        return $line
    }

    $job = $null
    try {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $rpcScript `
            -ArgumentList @($Token, $reqJson) -AsJob -ErrorAction Stop
        $res = Invoke-CtsPilotConnectedHostWaitJob -Job $job -TimeoutSeconds $TimeoutSeconds -HostMonitor $HostMonitor
        if ($null -eq $res) { $res = @() } elseif ($res -isnot [array]) { $res = @($res) }
        if ($res.Count -ne 1 -or $res[0] -isnot [string]) { throw 'Connected guardian RPC returned invalid output.' }
        return ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject $res[0] -ErrorAction Stop)
    }
    finally {
        if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}

function Stop-CtsPilotConnectedGuestGuardian {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$Token,
        [int]$TimeoutSeconds = 15
    )
    $cleanupScript = {
        param($Token)
        $ErrorActionPreference = 'Stop'
        $reg = Get-Variable -Name CtsConnectedGuardians -Scope Global -ValueOnly -ErrorAction SilentlyContinue
        if ($null -eq $reg -or -not $reg.ContainsKey($Token)) { return $null }
        $entry = $reg[$Token]
        $reg.Remove($Token)
        $exitCode = $null
        try {
            try { $entry.Writer.Dispose() } catch {}
            try { $entry.Reader.Dispose() } catch {}
            try { $entry.Client.Dispose() } catch {}
            if (-not $entry.Process.WaitForExit(10000)) {
                try { $entry.Process.Kill() } catch {}
                $null = $entry.Process.WaitForExit(5000)
            }
            if ($entry.Process.HasExited) { $exitCode = $entry.Process.ExitCode }
            $tasks = [Threading.Tasks.Task[]]@(@($entry.StdoutTask, $entry.StderrTask) | Where-Object { $null -ne $_ })
            if ($tasks.Count -gt 0) {
                $null = [Threading.Tasks.Task]::WaitAll($tasks, 5000)
            }
        }
        finally {
            try { $entry.StdoutStream.Dispose() } catch {}
            try { $entry.StderrStream.Dispose() } catch {}
            try { $entry.Process.Dispose() } catch {}
        }
        return [pscustomobject]@{ Token = $Token; GuardianExitCode = $exitCode }
    }
    $job = $null
    try {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $cleanupScript -ArgumentList $Token -AsJob -ErrorAction Stop
        $null = Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction SilentlyContinue
        if ($job.State -eq 'Completed') {
            $res = @(Receive-Job -Job $job -ErrorAction SilentlyContinue)
            return , $res
        }
        return $null
    }
    finally {
        if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}

function Send-CtsPilotConnectedAuthFrameRpc {
    param(
        [Parameter(Mandatory)][object]$HostAuthSession,
        [Parameter(Mandatory)][string]$FrameType,
        [Parameter(Mandatory)][hashtable]$Body,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][int]$TimeoutSeconds,
        [AllowNull()][object]$GuestSession = $null,
        [AllowNull()][object]$LocalConnection = $null,
        [AllowNull()][object]$HostMonitor = $null
    )
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Compress -Depth 15))
    $frame = Protect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -FrameType $FrameType -Payload $payloadBytes
    $respMsg = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{ type = 'AuthFrame'; frame = $frame } `
        -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor

    if (-not ($respMsg -is [hashtable]) -or $respMsg['type'] -cne 'AuthFrame' -or -not $respMsg.ContainsKey('frame')) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::TransportFailed,
            'PilotConnectedLaunchAuthFailed',
            'Guardian returned unauthenticated or malformed response.')
    }
    $rawFrame = $respMsg['frame']
    if ($rawFrame.ContainsKey('FrameType') -and [string]$rawFrame['FrameType'] -ceq 'LeaseRenewalChallenge') {
        return @{
            FrameType = 'LeaseRenewalChallenge'
            RawFrame = $rawFrame
        }
    }
    $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $rawFrame
    $respBody = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([System.Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
    return @{
        FrameType = [string]$unprotected['FrameType']
        Seq = [long]$unprotected['Seq']
        Body = $respBody
    }
}

function Invoke-CtsPilotConnectedServerProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$HostAuthSession,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$ServerPort,
        [Parameter(Mandatory)][int]$ChildProcessId,
        [int]$TimeoutSeconds = 15,
        [AllowNull()][object]$GuestSession = $null,
        [AllowNull()][object]$LocalConnection = $null,
        [AllowNull()][object]$HostMonitor = $null
    )
    $nonce = [guid]::NewGuid().ToString('N')
    $resp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $HostAuthSession -FrameType 'ProbeReadiness' `
        -Body @{ probeNonce = $nonce; serverAddress = $ServerAddress; serverPort = $ServerPort } `
        -Token $Token -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor

    if ($resp.FrameType -cne 'ProbeReadinessResponse' -or
        [string]$resp.Body['probeNonce'] -cne $nonce -or
        [string]$resp.Body['role'] -cne 'Server' -or
        [int]$resp.Body['childProcessId'] -ne $ChildProcessId -or
        [int]$resp.Body['port'] -ne $ServerPort -or
        [string]$resp.Body['address'] -cne $ServerAddress -or
        -not [bool]$resp.Body['listening']) {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed,
            'PilotConnectedLaunchServerProbeFailed',
            'Server readiness probe failed nonce/identity/listening verification.')
    }
    # Catch #3: Record HostObservedTicks ONLY AFTER receiving the authenticated ProbeNonce-verified listening response!
    $hostObservedTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
    return @{
        ProbeNonce = $nonce
        Listening = $true
        ServerObservedTicks = [long]$resp.Body['observedTicks']
        HostObservedTicks = $hostObservedTicks
    }
}

function Invoke-CtsPilotConnectedClientProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$HostAuthSession,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][string]$ServerAddress,
        [string]$ClientAddress = '',
        [ValidateRange(0, 65535)][int]$ProbePort = 0,
        [int]$ProbeTimeoutMs = 3000,
        [int]$TimeoutSeconds = 15,
        [AllowNull()][object]$GuestSession = $null,
        [AllowNull()][object]$LocalConnection = $null,
        [AllowNull()][object]$HostMonitor = $null
    )
    $nonce = [guid]::NewGuid().ToString('N')
    $resp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $HostAuthSession -FrameType 'ProbeReadiness' `
        -Body @{
            probeNonce = $nonce
            serverAddress = $ServerAddress
            clientAddress = $ClientAddress
            probePort = $ProbePort
            probeTimeoutMs = $ProbeTimeoutMs
        } `
        -Token $Token -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor

    if ($resp.FrameType -cne 'ProbeReadinessResponse' -or
        [string]$resp.Body['probeNonce'] -cne $nonce -or
        [string]$resp.Body['role'] -cne 'Client' -or
        -not [bool]$resp.Body['ready']) {
        $det = if ($resp.Body.ContainsKey('detail')) { $resp.Body['detail'] } else { 'unknown' }
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed,
            'PilotConnectedLaunchClientProbeFailed',
            "Client pre-spend readiness probe failed ($det).")
    }
    return @{
        ProbeNonce = $nonce
        Ready = $true
        ProbeMode = [string]$resp.Body['probeMode']
        ClientObservedTicks = [long]$resp.Body['observedTicks']
        Detail = [string]$resp.Body['detail']
    }
}

function Get-CtsPilotConnectedTcpConnectOutcome {
    # One bounded TCP connect from the host: 'Connected', 'Refused', 'TimedOut' or 'Error'.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$Port,
        [ValidateRange(100, 30000)][int]$TimeoutMs = 5000
    )
    $ip = [System.Net.IPAddress]::Parse($Address)
    $client = [System.Net.Sockets.TcpClient]::new($ip.AddressFamily)
    try {
        if (-not $client.ConnectAsync($ip, $Port).Wait($TimeoutMs)) { return 'TimedOut' }
        if ($client.Connected) { return 'Connected' }
        return 'Error'
    }
    catch {
        $socketError = $_.Exception.GetBaseException() -as [System.Net.Sockets.SocketException]
        if ($null -ne $socketError) {
            if ($socketError.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) { return 'Refused' }
            if ($socketError.SocketErrorCode -eq [System.Net.Sockets.SocketError]::TimedOut) { return 'TimedOut' }
        }
        return 'Error'
    }
    finally {
        $client.Close()
    }
}

function Invoke-CtsPilotConnectedAuthHandshake {
    param(
        [Parameter(Mandatory)][object]$HostAuthSession,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][int]$TimeoutSeconds,
        [AllowNull()][object]$GuestSession = $null,
        [AllowNull()][object]$LocalConnection = $null,
        [AllowNull()][object]$HostMonitor = $null
    )
    $hostChal = New-CtsPilotPeerChallenge -Session $HostAuthSession
    $resp1 = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{
        type = 'AuthChallenge'
        challenge = $hostChal
    } -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
    if ($resp1['type'] -cne 'AuthChallengeResponse' -or -not $resp1.ContainsKey('challenge') -or -not $resp1.ContainsKey('response')) {
        throw 'Guardian did not return AuthChallengeResponse.'
    }
    $hostResp = New-CtsPilotPeerResponse -Session $HostAuthSession -PeerChallenge $resp1['challenge']
    $null = Complete-CtsPilotPeerAuthentication -Session $HostAuthSession -PeerResponse $resp1['response']

    $resp2 = Invoke-CtsPilotConnectedGuardianRpc -Token $Token -RequestMessage @{
        type = 'AuthComplete'
        response = $hostResp
    } -TimeoutSeconds $TimeoutSeconds -GuestSession $GuestSession -LocalConnection $LocalConnection -HostMonitor $HostMonitor
    if ($resp2['type'] -cne 'AuthFrame' -or -not $resp2.ContainsKey('frame')) {
        throw 'Guardian did not return authenticated AuthReady frame.'
    }
    $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $HostAuthSession -Frame $resp2['frame']
    if ($unprotected['FrameType'] -cne 'AuthReady') {
        throw "Expected AuthReady frame, got '$($unprotected['FrameType'])'."
    }
    return ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject ([System.Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])) -ErrorAction Stop)
}

function Invoke-CtsPilotConnectedLaunch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Approval,
        [Parameter(Mandatory)][pscredential]$Credential,
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = '',
        [ValidateRange(1, 65535)][int]$ServerPort = 4444,
        [ValidateRange(0, 65535)][int]$ClientProbePort = 0,
        [ValidateRange(5000, 300000)][int]$LeaseDurationMs = 30000,
        [ValidateRange(5000, 300000)][int]$MaxLeaseMs = 60000,
        [ValidateRange(1000, 60000)][int]$MaxListenerAgeMs = 15000,
        [ValidateRange(1000, 600000)][int]$MonitorTimeoutMs = 120000,
        [ValidateRange(100, 5000)][int]$PollIntervalMs = 500,
        [ValidateRange(100, 30000)][int]$GracefulStopTimeoutMs = 3000,
        [string]$PowerShellPath = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
        [object]$ReconcileSigner = $null,
        # { Address; Port } pairs (management address x test port). Each test port must time out, with TCP 5985 reachable.
        [object[]]$ManagementProbe
    )

    Initialize-CtsPilotConnectedLaunchType
    Initialize-CtsPilotHostAdmissionAuthority
    $managementTargets = @()
    if ($PSBoundParameters.ContainsKey('ManagementProbe')) {
        $managementTargets = @($ManagementProbe)
        if ($managementTargets.Count -eq 0) { throw [System.ArgumentException]::new('ManagementProbe must not be empty.') }
        if ($managementTargets.Count -gt 16) { throw [System.ArgumentException]::new('ManagementProbe accepts at most 16 entries.') }
        foreach ($target in $managementTargets) {
            if ($null -eq $target -or $target.Address -isnot [string] -or -not (Test-CtsTrafficIpLiteral $target.Address) -or
                ($target.Port -isnot [int] -and $target.Port -isnot [long]) -or $target.Port -lt 1 -or $target.Port -gt 65535) {
                throw [System.ArgumentException]::new('Every ManagementProbe entry needs an IP literal Address and an integer Port (1-65535).')
            }
        }
    }
    # A TCP readiness probe on the listening port would take one of the server's -ServerExitLimit slots.
    if ($ClientProbePort -eq $ServerPort -and
        @(@($Approval['ServerArguments']) | Where-Object { $_ -match '\A[-/]ServerExitLimit(:|\z)' }).Count -gt 0) {
        throw [System.ArgumentException]::new('ClientProbePort must differ from ServerPort when the server arguments have -ServerExitLimit.')
    }
    Initialize-CtsPilotHostAdmissionEngine
    Initialize-CtsPilotGuestReservationType
    Initialize-CtsPilotSuspendedLaunchType
    Initialize-CtsPilotTransportAuthType

    # 1. Verify host singleton enrollment & require clean Idle disposition
    $hostState = Get-CtsPilotConnectedHostState -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
    if ($hostState.Disposition -cne 'Idle') {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::UnresolvedBlock,
            'PilotConnectedHostUnresolvedBlock',
            "Host admission store is '$($hostState.Disposition)' ($($hostState.Reason)); reconciliation is required before launch.")
    }
    $authorityBinding = $hostState.AuthorityBinding
    $enrollment = $authorityBinding.StoreEnrollment
    $hostInstallId = [guid]$enrollment.HostInstallation

    # 2. Verify stage-bound signed approval (Channel = Direct strictly)
    $null = Test-CtsPilotConnectedExecutionApproval -Approval $Approval -ExpectedPublicKeySha256 $authorityBinding.AuthorityPublicKeySha256

    $runId = [guid]$Approval.RunId
    $attemptId = [guid]$Approval.AttemptId
    $epoch = [long]$Approval.Epoch
    $serverVmName = [string]$Approval.ServerVMName
    $clientVmName = [string]$Approval.ClientVMName
    $serverAddress = [string]$Approval.ServerAddress
    $clientAddress = [string]$Approval.ClientAddress
    $exePath = [string]$Approval.Executable
    $exeSha256 = [string]$Approval.ExpectedSha256
    $hostRunDir = [System.IO.Path]::GetFullPath([string]$Approval.HostRunDirectory).TrimEnd('\')
    $guestRunDir = [System.IO.Path]::GetFullPath([string]$Approval.GuestRunDirectory).TrimEnd('\')
    $serverArgs = [string[]]@($Approval.ServerArguments)
    $clientArgs = [string[]]@($Approval.ClientArguments)

    $hostRunDirCustody = $null
    try {
        $hostRunDirCustody = New-CtsPilotConnectedProtectedDirectory -Path $hostRunDir -RequireAdminOwner $RequireMachineScope

        $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
        $childEnv['SystemRoot'] = 'C:\Windows'
        $childEnv['WINDIR'] = 'C:\Windows'
        $childEnv['SystemDrive'] = 'C:'
        $childEnv['PATH'] = 'C:\Windows\System32;C:\Windows'

        # Compute LaunchSpec hashes identically to PilotSuspendedLaunch
        $isCtsTraffic = [string]::Equals([System.IO.Path]::GetFileName($exePath), 'ctsTraffic.exe', [System.StringComparison]::OrdinalIgnoreCase)
        $srvArgStr = ConvertTo-CtsWindowsCommandLine -Argv $serverArgs -CtsTrafficRegistry:$isCtsTraffic -ApplicationPath $exePath
        $cliArgStr = ConvertTo-CtsWindowsCommandLine -Argv $clientArgs -CtsTrafficRegistry:$isCtsTraffic -ApplicationPath $exePath
        $srvSpecObj = [CtsReliability.PilotSuspended.LaunchSpec]::Create($exePath, $srvArgStr, $guestRunDir, $childEnv)
        $cliSpecObj = [CtsReliability.PilotSuspended.LaunchSpec]::Create($exePath, $cliArgStr, $guestRunDir, $childEnv)

        # Validate conservative lease bounds
        $freq = [long][System.Diagnostics.Stopwatch]::Frequency
        $ticksPerMs = [long][Math]::Floor($freq / 1000)
        if ($ticksPerMs -le 0) { $ticksPerMs = 1 }
        $null = Get-CtsPilotLeaseBound -TransportRoundTripMs 2000 -ProcessingSlackMs 1000 -SchedulerJitterMs 500 `
            -SuspendMarginMs 1000 -HeartbeatIntervalMs 1000 -MaxListenerAgeMs $MaxListenerAgeMs `
            -RequestedLeaseMs $LeaseDurationMs -TicksPerMillisecond $ticksPerMs

        $sessions = @{}
        $secrets = @{}
        $stagedBundles = @{}
        $hostAuth = @{}
        $guardians = @{}
        $launched = @{ Server = $null; Client = $null }
        $useObserved = @{ Server = $false; Client = $false }
        $childBoundObserved = @{ Server = $false; Client = $false }
        $exitEvidence = @{ Server = $null; Client = $null }
        $preLaunchAbortedEvidence = @{ Server = $false; Client = $false }
        $preLaunchEvidenceDigest = @{ Server = $null; Client = $null }
        $hostMonitor = $null
        $lossLatched = $false
        $lossReason = $null
        $notes = @()
        $attemptStarted = $false

        try {
        # 3. Bind Hyper-V VM identities and open PowerShell Direct sessions
        foreach ($pair in @(
            @{ Role = 'Server'; Name = $serverVmName },
            @{ Role = 'Client'; Name = $clientVmName }
        )) {
            $vm = Get-VM -Name $pair.Name -ErrorAction Stop
            if ($vm.Id -isnot [guid] -or $vm.Id -eq [guid]::Empty) {
                throw "Failed to resolve Hyper-V VM ID for '$($pair.Name)'."
            }
            $gs = New-CtsGuestSession -VMName $pair.Name -Channel Direct -Credential $Credential `
                -LogPath (Join-Path $hostRunDir "transport-$($pair.Role.ToLowerInvariant()).jsonl")
            try {
                $bootSample = Invoke-CtsGuestCommand -GuestSession $gs -Operation 'ProbeBootIdentity' -ScriptBlock {
                    $machineGuid = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -ErrorAction Stop).MachineGuid
                    $bootTime = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
                    [pscustomobject]@{
                        ComputerName = $env:COMPUTERNAME
                        MachineGuid = [string]$machineGuid
                        BootUtc = $bootTime
                    }
                }
                $bootSeed = [System.Text.Encoding]::UTF8.GetBytes("$($vm.Id.ToString('D'))|$($bootSample.MachineGuid)|$($bootSample.BootUtc)")
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try { $bootHash = $sha.ComputeHash($bootSeed) } finally { $sha.Dispose() }
                $b16 = New-Object byte[] 16
                [Array]::Copy($bootHash, 0, $b16, 0, 16)
                $bootGuid = [guid]::new($b16)

                $sessions[$pair.Role] = @{
                    Session = $gs
                    VmId = $vm.Id
                    BootId = $bootGuid
                    GuestInstallId = [guid]$bootSample.MachineGuid
                    GuardianPin = [guid]::NewGuid()
                    ReservationId = [guid]::NewGuid()
                    StartId = [guid]::NewGuid()
                    ChildPin = [guid]::NewGuid()
                }
            }
            finally {
                # The outer cleanup only removes sessions recorded in $sessions.
                if (-not $sessions.ContainsKey($pair.Role)) {
                    try { Remove-PSSession -Session $gs.Session -ErrorAction SilentlyContinue } catch {}
                }
            }
        }
        if ($sessions.Server.VmId -eq $sessions.Client.VmId) {
            throw 'Server and Client Hyper-V VM identities must be distinct.'
        }

        # 4. Start independent HostDeadlineMonitor (Catch #4)
        $hostDeadlineTicks = [long]([System.Diagnostics.Stopwatch]::GetTimestamp() + ([long]$MonitorTimeoutMs * $ticksPerMs))
        $hostMonitor = New-CtsPilotConnectedDeadlineMonitor -DeadlineTicks $hostDeadlineTicks -PollMilliseconds 50

        # 5. Start anchored admission attempt and reserve both roles
        $expectedRoles = @(
            @{
                Role = 'Server'; Vm = $sessions.Server.VmId.ToString('D'); Boot = $sessions.Server.BootId.ToString('D')
                GuestInstallation = $sessions.Server.GuestInstallId.ToString('D'); SpecHash = $srvSpecObj.SpecSha256
                ExecutableHash = $exeSha256; GuardianPin = $sessions.Server.GuardianPin.ToString('D')
            },
            @{
                Role = 'Client'; Vm = $sessions.Client.VmId.ToString('D'); Boot = $sessions.Client.BootId.ToString('D')
                GuestInstallation = $sessions.Client.GuestInstallId.ToString('D'); SpecHash = $cliSpecObj.SpecSha256
                ExecutableHash = $exeSha256; GuardianPin = $sessions.Client.GuardianPin.ToString('D')
            }
        )
        $startAdmission = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Start -Data @{
            Run = $runId; Attempt = $attemptId; Epoch = $epoch; ExpectedRoles = $expectedRoles
        }
        $attemptSession = $startAdmission.AttemptSession
        $attemptStarted = $true

        $roleBindings = @{}
        $hostUseReceipts = @{}
        foreach ($role in @('Server', 'Client')) {
            $s = $sessions[$role]
            $specHash = if ($role -eq 'Server') { $srvSpecObj.SpecSha256 } else { $cliSpecObj.SpecSha256 }
            $roleBindings[$role] = @{
                HostInstallation = $hostInstallId.ToString('D')
                GuestInstallation = $s.GuestInstallId.ToString('D')
                Run = $runId.ToString('D')
                Attempt = $attemptId.ToString('D')
                Epoch = $epoch
                Role = $role
                Vm = $s.VmId.ToString('D')
                Boot = $s.BootId.ToString('D')
                SpecHash = $specHash
                ExecutableHash = $exeSha256
                GuardianPin = $s.GuardianPin.ToString('D')
                Reservation = $s.ReservationId.ToString('D')
            }
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Reserve `
                -Data $roleBindings[$role] -AttemptSession $attemptSession
        }

        # 6. Stage tamper-checked bundles + ACL-protected secrets & start both guardians
        $depManifest = Get-CtsPilotConnectedDependencyManifest
        foreach ($role in @('Server', 'Client')) {
            $s = $sessions[$role]
            $secObj = New-CtsPilotGuardianSecret -VmId $s.VmId -GuardianPin $s.GuardianPin
            $secrets[$role] = $secObj
            $secretBytes = $secObj.Secret
            try {
                $secretBase64 = [Convert]::ToBase64String($secretBytes)
            }
            finally {
                [Array]::Clear($secretBytes, 0, $secretBytes.Length)
            }

            $pipeName = 'ctsPilotGuardian-' + ([guid]::NewGuid().ToString('N'))
            $specTemplate = @{
                version = 1
                role = $role
                runId = $runId.ToString('D')
                attemptId = $attemptId.ToString('D')
                epoch = $epoch
                vmId = $s.VmId.ToString('D')
                bootId = $s.BootId.ToString('D')
                guardianPin = $s.GuardianPin.ToString('D')
                reservationId = $s.ReservationId.ToString('D')
                hostInstallation = $hostInstallId.ToString('D')
                guestInstallation = $s.GuestInstallId.ToString('D')
                specHash = $roleBindings[$role].SpecHash
                executableHash = $exeSha256
                executablePath = $exePath
                workingDirectory = $guestRunDir
                arguments = $(if ($role -eq 'Server') { @($serverArgs) } else { @($clientArgs) })
                environmentVariables = $childEnv
                scriptHashes = $depManifest.Hashes
                requireAdminOwner = [bool]$RequireMachineScope
                strictVolumeRootAcl = $false
                pipeMode = 'NamedPipe'
                pipeName = $pipeName
                minimumFreeMemoryBytes = 104857600L
                minimumFreeDiskBytes = 1073741824L
                gracefulStopTimeoutMs = [int]$GracefulStopTimeoutMs
                maxLeaseMs = [long]$MaxLeaseMs
                maxListenerAgeMs = [long]$MaxListenerAgeMs
            }
            if ($isCtsTraffic) {
                # The guardian requires the registry policy for this image; its own process group and captured output serve the evidence.
                $specTemplate['argumentPolicy'] = 'ctsTraffic'
                $specTemplate['createNewProcessGroup'] = $true
                $specTemplate['stdoutPath'] = [System.IO.Path]::Combine($guestRunDir, "ctsTraffic.$role.stdout.log")
                $specTemplate['stderrPath'] = [System.IO.Path]::Combine($guestRunDir, "ctsTraffic.$role.stderr.log")
            }

            $stageJob = $null
            try {
                $stageJob = Invoke-Command -Session $s.Session.Session -ScriptBlock $script:CtsPilotConnectedGuestStageScript `
                    -ArgumentList @(
                        $guestRunDir, $depManifest.Base64Files, $depManifest.Hashes,
                        $secretBase64, $secObj.SecretSha256, $specTemplate, $roleBindings[$role],
                        [bool]$RequireMachineScope, $false, $exePath, $exeSha256
                    ) -AsJob -ErrorAction Stop
                $stageRes = Invoke-CtsPilotConnectedHostWaitJob -Job $stageJob -TimeoutSeconds 30 -HostMonitor $hostMonitor
                if ($null -eq $stageRes) { $stageRes = @() } elseif ($stageRes -isnot [array]) { $stageRes = @($stageRes) }
                if ($stageRes.Count -ne 1) { throw 'Failed to stage connected guest guardian bundle.' }
                $staged = $stageRes[0]
                $stagedBundles[$role] = $staged
            }
            finally {
                if ($null -ne $stageJob) { Remove-Job -Job $stageJob -Force -ErrorAction SilentlyContinue }
            }

            $hostSecret = $secObj.Secret
            try {
                $hostAuth[$role] = New-CtsPilotPeerAuthSession -SharedSecret $hostSecret -Role 'Host' -Direction $role `
                    -RunId $runId -AttemptId $attemptId -Epoch $epoch -VmId $s.VmId -BootId $s.BootId -GuardianPin $s.GuardianPin
            }
            finally {
                [Array]::Clear($hostSecret, 0, $hostSecret.Length)
            }

            $gStart = Start-CtsPilotConnectedGuestGuardian -GuestSession $s.Session `
                -GuardianScriptPath $staged.GuardianScriptPath -SpecPath $staged.SpecPath `
                -PipeName $pipeName -PowerShellPath $PowerShellPath -TimeoutSeconds 20 -HostMonitor $hostMonitor
            $guardians[$role] = $gStart
            $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $hostAuth[$role] `
                -Token $gStart.Token -TimeoutSeconds 15 -GuestSession $s.Session -HostMonitor $hostMonitor
        }

        $renewIntervalMs = [Math]::Max(1000, [int]($LeaseDurationMs / 2))
        $serverRenewTimer = $null
        $clientRenewTimer = $null
        $invokeBridgedRenewal = {
            param([Parameter(Mandatory)][string]$TargetRole, [Parameter(Mandatory)][System.Diagnostics.Stopwatch]$Timer)
            $chalResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth[$TargetRole] `
                -FrameType 'RenewStart' -Body @{} -Token $guardians[$TargetRole].Token `
                -TimeoutSeconds 15 -GuestSession $sessions[$TargetRole].Session -HostMonitor $hostMonitor
            if ($chalResp.FrameType -cne 'LeaseRenewalChallenge') {
                throw "Unexpected response to RenewStart on $TargetRole."
            }
            $grantFrame = Approve-CtsPilotGuestRenewalChallenge -HostSession $hostAuth[$TargetRole] -GuestChallengeFrame $chalResp.RawFrame
            $compResp = Invoke-CtsPilotConnectedGuardianRpc -Token $guardians[$TargetRole].Token `
                -RequestMessage @{ type = 'AuthFrame'; frame = $grantFrame } `
                -TimeoutSeconds 15 -GuestSession $sessions[$TargetRole].Session -HostMonitor $hostMonitor
            $unp = Unprotect-CtsPilotAuthenticatedFrame -Session $hostAuth[$TargetRole] -Frame $compResp['frame']
            if ($unp['FrameType'] -cne 'RenewCompleted') {
                throw "Unexpected response to LeaseRenewalGrant on $TargetRole."
            }
            $Timer.Restart()
        }

        # 7. Server Use -> Claim -> SpendAndLaunch -> ChildBound -> Server Readiness Probe
        $srvUse = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Use -Data @{
            Binding = $roleBindings.Server; Start = $sessions.Server.StartId
        } -AttemptSession $attemptSession
        $useObserved.Server = $true
        $hostUseReceipts['Server'] = ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $srvUse

        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth.Server -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $hostUseReceipts.Server; leaseDurationMs = $LeaseDurationMs } `
            -Token $guardians.Server.Token -TimeoutSeconds 15 -GuestSession $sessions.Server.Session -HostMonitor $hostMonitor
        $serverRenewTimer = [System.Diagnostics.Stopwatch]::StartNew()

        $srvLaunchResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth.Server -FrameType 'SpendAndLaunch' `
            -Body @{
                startId = $sessions.Server.StartId.ToString('D')
                childPin = $sessions.Server.ChildPin.ToString('D')
                hostUseReceipt = $hostUseReceipts.Server
            } `
            -Token $guardians.Server.Token -TimeoutSeconds 20 -GuestSession $sessions.Server.Session -HostMonitor $hostMonitor
        $launched.Server = $srvLaunchResp.Body

        $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Observe -Data @{
            Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = $epoch
            Reservation = $sessions.Server.ReservationId; Start = $sessions.Server.StartId; ChildPin = $sessions.Server.ChildPin
            Created = [long]$launched.Server.startedBinding.Created; ExitCode = $null; PositiveExitProof = $false
            EvidenceDigest = ([string]$launched.Server.startedBinding.Binding.SpecHash)
        }
        $childBoundObserved.Server = $true

        # Wait briefly/poll Server readiness probe (bounded) while keeping Server lease renewed
        $waitServerListener = {
            $probe = $null
            $probeClock = [System.Diagnostics.Stopwatch]::StartNew()
            while ($probeClock.ElapsedMilliseconds -lt $MaxListenerAgeMs) {
                if ($serverRenewTimer.ElapsedMilliseconds -ge $renewIntervalMs) {
                    & $invokeBridgedRenewal -TargetRole 'Server' -Timer $serverRenewTimer
                }
                try {
                    $probe = Invoke-CtsPilotConnectedServerProbe -HostAuthSession $hostAuth.Server `
                        -Token $guardians.Server.Token -ServerAddress $serverAddress -ServerPort $ServerPort `
                        -ChildProcessId ([int]$launched.Server.childProcessId) -TimeoutSeconds 10 `
                        -GuestSession $sessions.Server.Session -HostMonitor $hostMonitor
                    break
                }
                catch [CtsReliability.PilotConnected.ConnectedLaunchException] {
                    if ($_.Exception.Error -ne [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed) { throw }
                    if ($serverRenewTimer.ElapsedMilliseconds -ge $renewIntervalMs) {
                        & $invokeBridgedRenewal -TargetRole 'Server' -Timer $serverRenewTimer
                    }
                    [System.Threading.Thread]::Sleep(250)
                }
            }
            if ($null -eq $probe) {
                throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                    [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed,
                    'PilotConnectedLaunchServerProbeTimeout',
                    'Server listener did not become ready within MaxListenerAgeMs.')
            }
            return $probe
        }
        $srvProbe = & $waitServerListener
        if ($serverRenewTimer.ElapsedMilliseconds -ge $renewIntervalMs) {
            & $invokeBridgedRenewal -TargetRole 'Server' -Timer $serverRenewTimer
        }

        # 7b. Management-plane isolation: no test port may be reachable from the host on a management address.
        if ($managementTargets.Count -gt 0) {
            $controlledAddresses = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            # Renew before every connect, and keep one connect wait inside even the smallest lease. The 3 s floor stays
            # above the about 2 s Windows needs to report a refused connect, so 'Refused' cannot pass as 'TimedOut'.
            $connectTimeoutMs = [Math]::Max(3000, [Math]::Min(5000, [int]($LeaseDurationMs / 2)))
            foreach ($target in $managementTargets) {
                if ($controlledAddresses.Add($target.Address)) {
                    & $invokeBridgedRenewal -TargetRole 'Server' -Timer $serverRenewTimer
                    $control = Get-CtsPilotConnectedTcpConnectOutcome -Address $target.Address -Port 5985 -TimeoutMs $connectTimeoutMs
                    if ($control -cne 'Connected') {
                        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                            [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed,
                            'PilotConnectedLaunchManagementProbeControlFailed',
                            "Management probe positive control to $($target.Address):5985 did not connect ($control).")
                    }
                }
                & $invokeBridgedRenewal -TargetRole 'Server' -Timer $serverRenewTimer
                $outcome = Get-CtsPilotConnectedTcpConnectOutcome -Address $target.Address -Port $target.Port -TimeoutMs $connectTimeoutMs
                if ($outcome -cne 'TimedOut') {
                    throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
                        [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed,
                        'PilotConnectedLaunchManagementProbeReachable',
                        "Management probe to $($target.Address):$($target.Port) must time out but was '$outcome'.")
                }
            }
            & $invokeBridgedRenewal -TargetRole 'Server' -Timer $serverRenewTimer
            # The management probes can outlast MaxListenerAgeMs, so observe the listener again.
            $srvProbe = & $waitServerListener
        }

        # Host-domain listener freshness fence before Client Use/Dispatch
        $srvSb = $launched.Server.startedBinding
        $srvFiniteBinding = [CtsFiniteBinding]::new()
        $srvFiniteBinding.Run = [guid]$srvSb.Binding.Run
        $srvFiniteBinding.Attempt = [guid]$srvSb.Binding.Attempt
        $srvFiniteBinding.Epoch = [long]$srvSb.Binding.Epoch
        $srvFiniteBinding.Role = [CtsFiniteRole]::Server
        $srvFiniteBinding.Vm = [guid]$srvSb.Binding.Vm
        $srvFiniteBinding.Boot = [guid]$srvSb.Binding.Boot
        $srvFiniteBinding.SpecHash = [string]$srvSb.Binding.SpecHash
        $srvFiniteBinding.ExecutableHash = [string]$srvSb.Binding.ExecutableHash
        $srvFiniteBinding.GuardianPin = [guid]$srvSb.Binding.GuardianPin
        $srvFiniteBinding.Reservation = [guid]$srvSb.Binding.Reservation

        $srvStartedFinite = [CtsFiniteStartedBinding]::new()
        $srvStartedFinite.Binding = $srvFiniteBinding
        $srvStartedFinite.Start = [guid]$srvSb.Start
        $srvStartedFinite.ChildPin = [guid]$srvSb.ChildPin
        $srvStartedFinite.Created = [long]$srvSb.Created

        $cliFiniteBinding = [CtsFiniteBinding]::new()
        $cliFiniteBinding.Run = $runId
        $cliFiniteBinding.Attempt = $attemptId
        $cliFiniteBinding.Epoch = $epoch
        $cliFiniteBinding.Role = [CtsFiniteRole]::Client
        $cliFiniteBinding.Vm = $sessions.Client.VmId
        $cliFiniteBinding.Boot = $sessions.Client.BootId
        $cliFiniteBinding.SpecHash = $cliSpecObj.SpecSha256
        $cliFiniteBinding.ExecutableHash = $exeSha256
        $cliFiniteBinding.GuardianPin = $sessions.Client.GuardianPin
        $cliFiniteBinding.Reservation = $sessions.Client.ReservationId

        $hostNow = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
        $hostDispatchFence = [CtsFiniteFence]::new(
            [CtsFiniteSite]::HostDispatch, $cliFiniteBinding, $srvStartedFinite,
            $hostNow, [long]($hostNow + ($LeaseDurationMs * $ticksPerMs)),
            [long]($MaxLeaseMs * $ticksPerMs), [long]($MaxListenerAgeMs * $ticksPerMs))
        $fenceResult = Use-CtsPilotGuestReservationHostDispatchFence -Fence $hostDispatchFence `
            -Binding $roleBindings.Client -OfflineContract -OriginalServer $srvStartedFinite `
            -Listener $srvStartedFinite -ListenerObservedTimestamp $srvProbe.HostObservedTicks
        if ($fenceResult.Outcome -ne [PilotGuestReservationOutcome]::LeaseValid) {
            throw "Host dispatch fence rejected Client dispatch ($($fenceResult.Reason))."
        }

        # 8. Client Use -> Claim -> Client Readiness Probe -> SpendAndLaunch -> ChildBound
        $cliUse = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Use -Data @{
            Binding = $roleBindings.Client; Start = $sessions.Client.StartId
        } -AttemptSession $attemptSession
        $useObserved.Client = $true
        $hostUseReceipts['Client'] = ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $cliUse

        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth.Client -FrameType 'Claim' `
            -Body @{
                hostUseReceipt = $hostUseReceipts.Client
                leaseDurationMs = $LeaseDurationMs
                originalServer = $launched.Server.startedBinding
            } `
            -Token $guardians.Client.Token -TimeoutSeconds 15 -GuestSession $sessions.Client.Session -HostMonitor $hostMonitor
        $clientRenewTimer = [System.Diagnostics.Stopwatch]::StartNew()

        if ($serverRenewTimer.ElapsedMilliseconds -ge $renewIntervalMs) {
            & $invokeBridgedRenewal -TargetRole 'Server' -Timer $serverRenewTimer
        }

        $null = Invoke-CtsPilotConnectedClientProbe -HostAuthSession $hostAuth.Client `
            -Token $guardians.Client.Token -ServerAddress $serverAddress -ClientAddress $clientAddress `
            -ProbePort $ClientProbePort -TimeoutSeconds 15 -GuestSession $sessions.Client.Session -HostMonitor $hostMonitor

        if ($serverRenewTimer.ElapsedMilliseconds -ge $renewIntervalMs) {
            & $invokeBridgedRenewal -TargetRole 'Server' -Timer $serverRenewTimer
        }
        if ($clientRenewTimer.ElapsedMilliseconds -ge $renewIntervalMs) {
            & $invokeBridgedRenewal -TargetRole 'Client' -Timer $clientRenewTimer
        }

        $cliLaunchResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth.Client -FrameType 'SpendAndLaunch' `
            -Body @{
                startId = $sessions.Client.StartId.ToString('D')
                childPin = $sessions.Client.ChildPin.ToString('D')
                hostUseReceipt = $hostUseReceipts.Client
            } `
            -Token $guardians.Client.Token -TimeoutSeconds 20 -GuestSession $sessions.Client.Session -HostMonitor $hostMonitor
        $launched.Client = $cliLaunchResp.Body

        $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Observe -Data @{
            Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = $epoch
            Reservation = $sessions.Client.ReservationId; Start = $sessions.Client.StartId; ChildPin = $sessions.Client.ChildPin
            Created = [long]$launched.Client.startedBinding.Created; ExitCode = $null; PositiveExitProof = $false
            EvidenceDigest = ([string]$launched.Client.startedBinding.Binding.SpecHash)
        }
        $childBoundObserved.Client = $true

        # 9. Monitor both guardians with periodic bridged lease renewals until exit or loss
        $lastRenew = @{ Server = $serverRenewTimer; Client = $clientRenewTimer }
        $doneRoles = @{ Server = $false; Client = $false }

        while (-not ($doneRoles.Server -and $doneRoles.Client)) {
            if ($hostMonitor.IsLost) {
                $lossLatched = $true
                $lossReason = $hostMonitor.LossReason
                break
            }
            foreach ($role in @('Client', 'Server')) {
                if ($doneRoles[$role]) { continue }
                if ($lastRenew[$role].ElapsedMilliseconds -ge $renewIntervalMs) {
                    & $invokeBridgedRenewal -TargetRole $role -Timer $lastRenew[$role]
                }

                $statusResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth[$role] `
                    -FrameType 'PollStatus' -Body @{} -Token $guardians[$role].Token `
                    -TimeoutSeconds 15 -GuestSession $sessions[$role].Session -HostMonitor $hostMonitor
                $st = $statusResp.Body
                if ([bool]$st['lost']) {
                    $lossLatched = $true
                    $lossReason = [string]$st['reason']
                }
                if ([bool]$st['exited']) {
                    $doneRoles[$role] = $true
                    $exitEvidence[$role] = $st
                }
            }
            if ($lossLatched) { break }
            if (-not ($doneRoles.Server -and $doneRoles.Client)) {
                [System.Threading.Thread]::Sleep($PollIntervalMs)
            }
        }
    }
    catch {
        $lossLatched = $true
        $lossReason = $_.Exception.Message
    }
    finally {
        # 10. Bounded closeout: stop any still-running guardians/children & collect positive exit evidence
        $allowedPreLaunchReasons = @('WatchdogLost', 'LeaseExpired', 'StopRequested', 'MonitorLost', 'ProbeFailed', 'ReservationDenied')
        $testStartedBindingMatch = {
            param($CandidateSb, [string]$TargetRole)
            if ($null -eq $CandidateSb -or $CandidateSb -isnot [System.Collections.IDictionary]) { return $false }
            if (-not $sessions.ContainsKey($TargetRole) -or -not $roleBindings.ContainsKey($TargetRole)) { return $false }
            $expRun = $runId.ToString('D')
            $expAttempt = $attemptId.ToString('D')
            $expSpec = [string]$roleBindings[$TargetRole].SpecHash
            $expRes = $sessions[$TargetRole].ReservationId.ToString('D')
            $expStart = $sessions[$TargetRole].StartId.ToString('D')
            $expChildPin = $sessions[$TargetRole].ChildPin.ToString('D')
            $expVm = $sessions[$TargetRole].VmId.ToString('D')
            $expBoot = $sessions[$TargetRole].BootId.ToString('D')
            $expGPin = $sessions[$TargetRole].GuardianPin.ToString('D')
            if (-not ($CandidateSb.Contains('Binding') -and ($CandidateSb['Binding'] -is [System.Collections.IDictionary]) -and
                $CandidateSb.Contains('Start') -and ($CandidateSb['Start'] -is [string]) -and ($CandidateSb['Start'] -ceq $expStart) -and
                $CandidateSb.Contains('ChildPin') -and ($CandidateSb['ChildPin'] -is [string]) -and ($CandidateSb['ChildPin'] -ceq $expChildPin) -and
                $CandidateSb.Contains('Created') -and $null -ne $CandidateSb['Created'] -and
                ($CandidateSb['Created'] -is [int] -or $CandidateSb['Created'] -is [long]) -and ([long]$CandidateSb['Created'] -gt 0))) {
                return $false
            }
            $b = $CandidateSb['Binding']
            return (
                $b.Contains('Run') -and ($b['Run'] -is [string]) -and ($b['Run'] -ceq $expRun) -and
                $b.Contains('Attempt') -and ($b['Attempt'] -is [string]) -and ($b['Attempt'] -ceq $expAttempt) -and
                $b.Contains('Epoch') -and $null -ne $b['Epoch'] -and ($b['Epoch'] -is [int] -or $b['Epoch'] -is [long]) -and ([long]$b['Epoch'] -eq $epoch) -and
                $b.Contains('Role') -and ($b['Role'] -is [string]) -and ($b['Role'] -ceq $TargetRole) -and
                $b.Contains('SpecHash') -and ($b['SpecHash'] -is [string]) -and ($b['SpecHash'] -ceq $expSpec) -and
                $b.Contains('ExecutableHash') -and ($b['ExecutableHash'] -is [string]) -and ($b['ExecutableHash'] -ceq $exeSha256) -and
                $b.Contains('GuardianPin') -and ($b['GuardianPin'] -is [string]) -and ($b['GuardianPin'] -ceq $expGPin) -and
                $b.Contains('Reservation') -and ($b['Reservation'] -is [string]) -and ($b['Reservation'] -ceq $expRes) -and
                $b.Contains('Vm') -and ($b['Vm'] -is [string]) -and ($b['Vm'] -ceq $expVm) -and
                $b.Contains('Boot') -and ($b['Boot'] -is [string]) -and ($b['Boot'] -ceq $expBoot)
            )
        }
        $getCanonicalSha256 = {
            param([byte[]]$CanonicalBytes)
            $shaCanon = [System.Security.Cryptography.SHA256]::Create()
            try {
                return ([BitConverter]::ToString($shaCanon.ComputeHash($CanonicalBytes))).Replace('-', '').ToUpperInvariant()
            }
            finally {
                $shaCanon.Dispose()
            }
        }

        foreach ($role in @('Client', 'Server')) {
            if ($guardians.ContainsKey($role) -and $hostAuth.ContainsKey($role) -and $hostAuth[$role].Authenticated) {
                try {
                    $stopResp = $null
                    if ($null -eq $exitEvidence[$role]) {
                        $stopResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth[$role] `
                            -FrameType 'StopChild' -Body @{ mode = 'Graceful'; reason = $(if ($lossLatched) { 'WatchdogLost' } else { 'StopRequested' }) } `
                            -Token $guardians[$role].Token -TimeoutSeconds 20 -GuestSession $sessions[$role].Session
                    }
                    try {
                        $finalResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $hostAuth[$role] `
                            -FrameType 'Shutdown' -Body @{} -Token $guardians[$role].Token `
                            -TimeoutSeconds 20 -GuestSession $sessions[$role].Session
                        if ($null -eq $exitEvidence[$role]) { $exitEvidence[$role] = $finalResp.Body }
                    }
                    catch {
                        if ($null -eq $exitEvidence[$role] -and $null -ne $stopResp) {
                            $exitEvidence[$role] = $stopResp.Body
                        }
                        throw
                    }
                }
                catch {
                    $lossLatched = $true
                    if ([string]::IsNullOrWhiteSpace($lossReason)) { $lossReason = $_.Exception.Message }
                }
            }
            if ($null -ne $exitEvidence[$role]) {
                $evPipe = $exitEvidence[$role]
                $pipeValid = $false
                $pipeIsPreLaunch = $false
                $pipeDigest = $null
                if (($evPipe -is [System.Collections.IDictionary]) -and $sessions.ContainsKey($role)) {
                    $pPid = if ($evPipe.Contains('ChildProcessId')) { $evPipe['ChildProcessId'] } elseif ($evPipe.Contains('childProcessId')) { $evPipe['childProcessId'] } else { $null }
                    $pStartFt = if ($evPipe.Contains('ChildStartFileTime')) { $evPipe['ChildStartFileTime'] } elseif ($evPipe.Contains('childStartFileTime')) { $evPipe['childStartFileTime'] } else { $null }
                    $pExitCode = if ($evPipe.Contains('ChildExitCode')) { $evPipe['ChildExitCode'] } elseif ($evPipe.Contains('childExitCode')) { $evPipe['childExitCode'] } else { $null }
                    $pReason = if ($evPipe.Contains('Reason')) { $evPipe['Reason'] } elseif ($evPipe.Contains('reason')) { $evPipe['reason'] } else { $null }
                    $pStartId = if ($evPipe.Contains('StartId')) { $evPipe['StartId'] } elseif ($evPipe.Contains('startId')) { $evPipe['startId'] } else { $null }
                    $pChildPin = if ($evPipe.Contains('ChildPin')) { $evPipe['ChildPin'] } elseif ($evPipe.Contains('childPin')) { $evPipe['childPin'] } else { $null }
                    $pSb = if ($evPipe.Contains('StartedBinding') -and $null -ne $evPipe['StartedBinding']) {
                        $evPipe['StartedBinding']
                    }
                    elseif ($evPipe.Contains('startedBinding') -and $null -ne $evPipe['startedBinding']) {
                        $evPipe['startedBinding']
                    }
                    elseif ($null -ne $launched[$role] -and ($launched[$role] -is [System.Collections.IDictionary]) -and
                        $launched[$role].Contains('startedBinding') -and $null -ne $launched[$role]['startedBinding']) {
                        $launched[$role]['startedBinding']
                    }
                    else { $null }

                    $isPipeChildLaunched =
                        ($null -eq $pPid -or $pPid -is [int] -or $pPid -is [long]) -and
                        ($null -eq $pStartFt -or $pStartFt -is [string]) -and
                        ($null -ne $pExitCode -and ($pExitCode -is [int] -or $pExitCode -is [long]) -and
                            [long]$pExitCode -ge [int]::MinValue -and [long]$pExitCode -le [int]::MaxValue) -and
                        ($null -eq $pStartId -or ($pStartId -is [string] -and $pStartId -ceq $sessions[$role].StartId.ToString('D'))) -and
                        ($null -eq $pChildPin -or ($pChildPin -is [string] -and $pChildPin -ceq $sessions[$role].ChildPin.ToString('D'))) -and
                        (& $testStartedBindingMatch $pSb $role)

                    $isPipePreLaunchAborted =
                        (-not $isPipeChildLaunched) -and
                        ($evPipe -is [hashtable]) -and
                        $evPipe.ContainsKey('ChildProcessId') -and ($null -eq $evPipe['ChildProcessId']) -and
                        $evPipe.ContainsKey('ChildStartFileTime') -and ($null -eq $evPipe['ChildStartFileTime']) -and
                        $evPipe.ContainsKey('ChildExitCode') -and ($null -eq $evPipe['ChildExitCode']) -and
                        $evPipe.ContainsKey('StartedBinding') -and ($null -eq $evPipe['StartedBinding']) -and
                        $evPipe.ContainsKey('StartId') -and ($null -eq $evPipe['StartId']) -and
                        $evPipe.ContainsKey('ChildPin') -and ($null -eq $evPipe['ChildPin']) -and
                        ($null -eq $pSb) -and
                        ($pReason -is [string]) -and
                        ($pReason -cin $allowedPreLaunchReasons)

                    if ($isPipeChildLaunched) {
                        $pipeValid = $true
                    }
                    elseif ($isPipePreLaunchAborted) {
                        $inv = [System.Globalization.CultureInfo]::InvariantCulture
                        $canonPipe = "CTS-FINAL-RESULT/1|$($runId.ToString('D'))|$($attemptId.ToString('D'))|$($epoch.ToString($inv))|$role||||||$pReason||"
                        $pipeDigest = & $getCanonicalSha256 ([System.Text.Encoding]::UTF8.GetBytes($canonPipe))
                        $pipeValid = $true
                        $pipeIsPreLaunch = $true
                    }
                }
                if (-not $pipeValid) {
                    $exitEvidence[$role] = $null
                    $preLaunchAbortedEvidence[$role] = $false
                    $preLaunchEvidenceDigest[$role] = $null
                    $lossLatched = $true
                    if ([string]::IsNullOrWhiteSpace($lossReason)) {
                        $lossReason = "Connected guardian closeout result for $role failed shape validation."
                    }
                }
                elseif ($pipeIsPreLaunch) {
                    $preLaunchAbortedEvidence[$role] = $true
                    $preLaunchEvidenceDigest[$role] = $pipeDigest
                }
            }
            $guardianExited = $false
            if ($guardians.ContainsKey($role) -and $sessions.ContainsKey($role)) {
                try {
                    $stopGuardianRes = Stop-CtsPilotConnectedGuestGuardian -GuestSession $sessions[$role].Session -Token $guardians[$role].Token
                    if ($null -ne $stopGuardianRes) {
                        foreach ($sgItem in @($stopGuardianRes)) {
                            if ($null -ne $sgItem -and $sgItem.PSObject.Properties['GuardianExitCode'] -and $null -ne $sgItem.GuardianExitCode) {
                                $guardianExited = $true
                                break
                            }
                        }
                    }
                }
                catch {}
            }
            if ($guardianExited -and $null -eq $exitEvidence[$role] -and $stagedBundles.ContainsKey($role) -and $sessions.ContainsKey($role)) {
                $readJob = $null
                try {
                    $bundleDirGuest = [string]$stagedBundles[$role].BundleDirectory
                    if (-not [string]::IsNullOrWhiteSpace($bundleDirGuest)) {
                        $resultPathGuest = [IO.Path]::Combine($bundleDirGuest, 'guardian-result.json')
                        $readResultScript = {
                            param([string]$BundleDir, [string]$ResultPath)
                            $ErrorActionPreference = 'Stop'
                            if ([string]::IsNullOrWhiteSpace($BundleDir) -or [string]::IsNullOrWhiteSpace($ResultPath)) { return $null }
                            if (-not [IO.Directory]::Exists($BundleDir) -or -not [IO.File]::Exists($ResultPath)) { return $null }
                            $dirAttr = [IO.File]::GetAttributes($BundleDir)
                            if (($dirAttr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
                            $fileAttr = [IO.File]::GetAttributes($ResultPath)
                            if (($fileAttr -band [IO.FileAttributes]::Directory) -ne 0 -or
                                ($fileAttr -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                                return $null
                            }
                            $fs = [IO.File]::Open($ResultPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                            try {
                                if ($fs.Length -le 0 -or $fs.Length -gt 1048576) { return $null }
                                $bytes = New-Object byte[] ([int]$fs.Length)
                                $read = 0
                                while ($read -lt $bytes.Length) {
                                    $n = $fs.Read($bytes, $read, $bytes.Length - $read)
                                    if ($n -le 0) { break }
                                    $read += $n
                                }
                                return [System.Text.Encoding]::UTF8.GetString($bytes, 0, $read)
                            }
                            finally {
                                $fs.Dispose()
                            }
                        }
                        $readJob = Invoke-Command -Session $sessions[$role].Session.Session -ScriptBlock $readResultScript `
                            -ArgumentList @($bundleDirGuest, $resultPathGuest) -AsJob -ErrorAction Stop
                        $null = Wait-Job -Job $readJob -Timeout 10 -ErrorAction SilentlyContinue
                        if ($readJob.State -eq 'Completed') {
                            $readOut = @(Receive-Job -Job $readJob -ErrorAction SilentlyContinue)
                            if ($readOut.Count -eq 1 -and $readOut[0] -is [string] -and -not [string]::IsNullOrWhiteSpace($readOut[0])) {
                                $parsed = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject $readOut[0] -ErrorAction Stop)
                                if ($parsed -is [System.Collections.IDictionary]) {
                                    $expectedRunStr = $runId.ToString('D')
                                    $expectedAttemptStr = $attemptId.ToString('D')
                                    $expectedStartStr = $sessions[$role].StartId.ToString('D')
                                    $expectedChildPinStr = $sessions[$role].ChildPin.ToString('D')

                                    $hasCommonHeader =
                                        $parsed.Contains('RunId') -and ($parsed['RunId'] -is [string]) -and ($parsed['RunId'] -ceq $expectedRunStr) -and
                                        $parsed.Contains('AttemptId') -and ($parsed['AttemptId'] -is [string]) -and ($parsed['AttemptId'] -ceq $expectedAttemptStr) -and
                                        $parsed.Contains('Epoch') -and $null -ne $parsed['Epoch'] -and ($parsed['Epoch'] -is [int] -or $parsed['Epoch'] -is [long]) -and ([long]$parsed['Epoch'] -eq $epoch) -and
                                        $parsed.Contains('Role') -and ($parsed['Role'] -is [string]) -and ($parsed['Role'] -ceq $role) -and
                                        $parsed.Contains('Reason') -and ($parsed['Reason'] -is [string]) -and
                                        $parsed.Contains('ResultHmacSha256') -and ($parsed['ResultHmacSha256'] -is [string]) -and ($parsed['ResultHmacSha256'] -cmatch '\A[0-9A-F]{64}\z')

                                    $isChildLaunchedResult = $false
                                    $isPreLaunchAbortedResult = $false
                                    $sbParsed = $null
                                    $bParsed = $null

                                    if ($hasCommonHeader) {
                                        $isChildLaunchedResult =
                                            ($parsed -is [hashtable]) -and
                                            $parsed.ContainsKey('StartId') -and ($parsed['StartId'] -is [string]) -and ($parsed['StartId'] -ceq $expectedStartStr) -and
                                            $parsed.ContainsKey('ChildPin') -and ($parsed['ChildPin'] -is [string]) -and ($parsed['ChildPin'] -ceq $expectedChildPinStr) -and
                                            $parsed.ContainsKey('ChildProcessId') -and ($null -eq $parsed['ChildProcessId'] -or $parsed['ChildProcessId'] -is [int] -or $parsed['ChildProcessId'] -is [long]) -and
                                            $parsed.ContainsKey('ChildStartFileTime') -and ($null -eq $parsed['ChildStartFileTime'] -or $parsed['ChildStartFileTime'] -is [string]) -and
                                            $parsed.ContainsKey('ChildExitCode') -and $null -ne $parsed['ChildExitCode'] -and ($parsed['ChildExitCode'] -is [int] -or $parsed['ChildExitCode'] -is [long]) -and
                                            ([long]$parsed['ChildExitCode'] -ge [int]::MinValue) -and ([long]$parsed['ChildExitCode'] -le [int]::MaxValue) -and
                                            $parsed.ContainsKey('StartedBinding') -and (& $testStartedBindingMatch $parsed['StartedBinding'] $role)

                                        if ($isChildLaunchedResult) {
                                            $sbParsed = $parsed['StartedBinding']
                                            $bParsed = $sbParsed['Binding']
                                        }
                                        else {
                                            $isPreLaunchAbortedResult =
                                                ($parsed -is [hashtable]) -and
                                                $parsed.ContainsKey('ChildProcessId') -and ($null -eq $parsed['ChildProcessId']) -and
                                                $parsed.ContainsKey('ChildStartFileTime') -and ($null -eq $parsed['ChildStartFileTime']) -and
                                                $parsed.ContainsKey('ChildExitCode') -and ($null -eq $parsed['ChildExitCode']) -and
                                                $parsed.ContainsKey('StartedBinding') -and ($null -eq $parsed['StartedBinding']) -and
                                                $parsed.ContainsKey('StartId') -and ($null -eq $parsed['StartId']) -and
                                                $parsed.ContainsKey('ChildPin') -and ($null -eq $parsed['ChildPin']) -and
                                                ($parsed['Reason'] -cin $allowedPreLaunchReasons)
                                        }
                                    }

                                    $isValidResult = $false
                                    $canonicalDigest = $null
                                    if ($isChildLaunchedResult -or $isPreLaunchAbortedResult) {
                                        if ($secrets.ContainsKey($role) -and $null -ne $secrets[$role] -and -not $secrets[$role].IsDisposed) {
                                            $inv = [System.Globalization.CultureInfo]::InvariantCulture
                                            if ($isChildLaunchedResult) {
                                                $canonStartId = $expectedStartStr
                                                $canonChildPin = $expectedChildPinStr
                                                $canonPid = if ($parsed.Contains('ChildProcessId') -and $null -ne $parsed['ChildProcessId']) { ([long]$parsed['ChildProcessId']).ToString($inv) } else { '' }
                                                $canonStartFt = if ($parsed.Contains('ChildStartFileTime') -and $null -ne $parsed['ChildStartFileTime']) { [string]$parsed['ChildStartFileTime'] } else { '' }
                                                $canonExitCode = ([long]$parsed['ChildExitCode']).ToString($inv)
                                                $canonReason = [string]$parsed['Reason']
                                                $canonCreated = ([long]$sbParsed['Created']).ToString($inv)
                                                $canonSpecHash = [string]$bParsed['SpecHash']
                                            }
                                            else {
                                                $canonStartId = ''
                                                $canonChildPin = ''
                                                $canonPid = ''
                                                $canonStartFt = ''
                                                $canonExitCode = ''
                                                $canonReason = [string]$parsed['Reason']
                                                $canonCreated = ''
                                                $canonSpecHash = ''
                                            }
                                            $canonicalResult = "CTS-FINAL-RESULT/1|$expectedRunStr|$expectedAttemptStr|$($epoch.ToString($inv))|$role|$canonStartId|$canonChildPin|$canonPid|$canonStartFt|$canonExitCode|$canonReason|$canonCreated|$canonSpecHash"
                                            $canonicalBytes = [System.Text.Encoding]::UTF8.GetBytes($canonicalResult)
                                            $canonicalDigest = & $getCanonicalSha256 $canonicalBytes

                                            $actualMacHex = [string]$parsed['ResultHmacSha256']
                                            $actualMacBytes = New-Object byte[] 32
                                            for ($mi = 0; $mi -lt 32; $mi++) {
                                                $actualMacBytes[$mi] = [Convert]::ToByte($actualMacHex.Substring($mi * 2, 2), 16)
                                            }

                                            $hostSecretBytes = $secrets[$role].Secret
                                            $hmac = $null
                                            try {
                                                $hmac = [System.Security.Cryptography.HMACSHA256]::new($hostSecretBytes)
                                                $expectedMacBytes = $hmac.ComputeHash($canonicalBytes)
                                                if ($expectedMacBytes.Length -eq 32) {
                                                    $diff = 0
                                                    for ($mi = 0; $mi -lt 32; $mi++) {
                                                        $diff = $diff -bor ($expectedMacBytes[$mi] -bxor $actualMacBytes[$mi])
                                                    }
                                                    if ($diff -eq 0) {
                                                        $isValidResult = $true
                                                    }
                                                }
                                            }
                                            finally {
                                                if ($null -ne $hmac) { $hmac.Dispose() }
                                                if ($null -ne $hostSecretBytes) { [Array]::Clear($hostSecretBytes, 0, $hostSecretBytes.Length) }
                                            }
                                        }
                                    }

                                    if ($isValidResult) {
                                        $exitEvidence[$role] = $parsed
                                        if ($isPreLaunchAbortedResult) {
                                            $preLaunchAbortedEvidence[$role] = $true
                                            $preLaunchEvidenceDigest[$role] = $canonicalDigest
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                catch {}
                finally {
                    if ($null -ne $readJob) { Remove-Job -Job $readJob -Force -ErrorAction SilentlyContinue }
                }
                if ($null -eq $exitEvidence[$role]) {
                    $lossLatched = $true
                    if ([string]::IsNullOrWhiteSpace($lossReason)) {
                        $lossReason = "Connected guardian fallback result for $role was missing or failed verification."
                    }
                }
            }
        }

        if ($attemptStarted) {
            foreach ($role in @('Server', 'Client')) {
                if ($guardians.ContainsKey($role) -and $null -eq $exitEvidence[$role]) {
                    $lossLatched = $true
                    if ([string]::IsNullOrWhiteSpace($lossReason)) {
                        $lossReason = "Missing verified exit evidence for $role."
                    }
                }
                $ev = $exitEvidence[$role]
                $sb = $null
                if ($null -ne $launched[$role] -and ($launched[$role] -is [System.Collections.IDictionary]) -and
                    $launched[$role].Contains('startedBinding') -and $null -ne $launched[$role]['startedBinding']) {
                    $sb = $launched[$role]['startedBinding']
                }
                elseif ($null -ne $ev -and ($ev -is [System.Collections.IDictionary])) {
                    if ($ev.Contains('StartedBinding') -and $null -ne $ev['StartedBinding']) {
                        $sb = $ev['StartedBinding']
                    }
                    elseif ($ev.Contains('startedBinding') -and $null -ne $ev['startedBinding']) {
                        $sb = $ev['startedBinding']
                    }
                }

                $codeVal = $null
                if ($null -ne $ev -and ($ev -is [System.Collections.IDictionary])) {
                    if ($ev.Contains('ChildExitCode') -and $null -ne $ev['ChildExitCode']) {
                        $codeVal = [int]$ev['ChildExitCode']
                    }
                    elseif ($ev.Contains('childExitCode') -and $null -ne $ev['childExitCode']) {
                        $codeVal = [int]$ev['childExitCode']
                    }
                }

                if ($null -ne $sb -and $null -ne $codeVal) {
                    try {
                        $childPinGuid = [guid]$sb.ChildPin
                        $createdVal = [long]$sb.Created
                        $digest = [string]$sb.Binding.SpecHash
                        if (-not $childBoundObserved[$role]) {
                            if ($childPinGuid -eq $sessions[$role].ChildPin -and $createdVal -gt 0) {
                                $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Observe -Data @{
                                    Kind = 'ChildBound'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = $epoch
                                    Reservation = $sessions[$role].ReservationId; Start = $sessions[$role].StartId; ChildPin = $childPinGuid
                                    Created = $createdVal; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $digest
                                }
                                $childBoundObserved[$role] = $true
                            }
                            else {
                                $lossLatched = $true
                            }
                        }
                        if ($childBoundObserved[$role]) {
                            if ($childPinGuid -ne $sessions[$role].ChildPin) {
                                $lossLatched = $true
                            }
                            else {
                                $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Observe -Data @{
                                    Kind = 'PositiveExit'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = $epoch
                                    Reservation = $sessions[$role].ReservationId; Start = $sessions[$role].StartId; ChildPin = $childPinGuid
                                    Created = $createdVal; ExitCode = $codeVal; PositiveExitProof = $true; EvidenceDigest = $digest
                                }
                            }
                        }
                    }
                    catch {
                        $lossLatched = $true
                    }
                }
                elseif ($useObserved[$role] -and -not $childBoundObserved[$role] -and $null -ne $ev -and
                    $preLaunchAbortedEvidence[$role] -and -not [string]::IsNullOrWhiteSpace($preLaunchEvidenceDigest[$role])) {
                    $lossLatched = $true
                    if ([string]::IsNullOrWhiteSpace($lossReason)) {
                        $evReasonVal = if ($ev.Contains('Reason')) { [string]$ev['Reason'] } elseif ($ev.Contains('reason')) { [string]$ev['reason'] } else { 'PreLaunchAborted' }
                        $lossReason = "Pre-launch abort for $role ($evReasonVal)."
                    }
                    try {
                        $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Observe -Data @{
                            Kind = 'PreLaunchAborted'
                            ObservationId = [guid]::NewGuid()
                            Run = $runId
                            Attempt = $attemptId
                            Epoch = $epoch
                            Reservation = $sessions[$role].ReservationId
                            Start = $sessions[$role].StartId
                            ChildPin = [guid]::Empty
                            Created = 0L
                            ExitCode = $null
                            PositiveExitProof = $false
                            EvidenceDigest = $preLaunchEvidenceDigest[$role]
                        }
                    }
                    catch {
                        $lossLatched = $true
                    }
                }
            }

            if ($lossLatched) {
                try {
                    $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Observe -Data @{
                        Kind = 'Loss'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = $epoch
                        Reservation = [guid]::Empty; Start = [guid]::Empty; ChildPin = [guid]::Empty
                        Created = 0L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $exeSha256
                    }
                }
                catch {}
            }
            elseif ($null -ne $exitEvidence.Server -and $null -ne $exitEvidence.Client) {
                try {
                    $null = Invoke-CtsPilotAnchoredAdmission -Binding $authorityBinding -Operation Observe -Data @{
                        Kind = 'CleanCompletionObserved'; ObservationId = [guid]::NewGuid(); Run = $runId; Attempt = $attemptId; Epoch = $epoch
                        Reservation = [guid]::Empty; Start = [guid]::Empty; ChildPin = [guid]::Empty
                        Created = 0L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $exeSha256
                    }
                }
                catch {
                    $notes += "CleanCompletionObserved observation was not recorded: $($_.Exception.Message)"
                }
            }
        }

        if ($null -ne $hostMonitor) { try { $hostMonitor.Dispose() } catch {} }
        foreach ($k in @($hostAuth.Keys)) { try { $hostAuth[$k].Dispose() } catch {} }
        foreach ($k in @($secrets.Keys)) { try { $secrets[$k].Dispose() } catch {} }
        foreach ($k in @($sessions.Keys)) { try { Remove-PSSession -Session $sessions[$k].Session.Session -ErrorAction SilentlyContinue } catch {} }
    }

    $reconcileResult = $null
    if ($null -ne $ReconcileSigner -and -not $lossLatched) {
        try {
            $reconcileResult = Invoke-CtsPilotConnectedReconciliation -Signer $ReconcileSigner `
                -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
        }
        catch {
            $lossLatched = $true
            $lossReason = $_.Exception.Message
        }
    }

    $result = [pscustomobject]@{
        Outcome = $(if (-not $lossLatched) { 'Completed' } else { 'Blocked' })
        RunId = $runId.ToString('D')
        AttemptId = $attemptId.ToString('D')
        Epoch = $epoch
        Stage = $Approval.Stage
        LossLatched = $lossLatched
        LossReason = $lossReason
        Server = $exitEvidence.Server
        Client = $exitEvidence.Client
        Reconciliation = $reconcileResult
        Notes = [string[]]$notes
    }
    try {
        $outPath = Join-Path $hostRunDir 'connected-run-result.json'
        $outBytes = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $result -Depth 15))
        [System.IO.File]::WriteAllBytes($outPath, $outBytes)
    }
    catch {}
    return $result
    }
    finally {
        if ($null -ne $hostRunDirCustody) {
            try { $hostRunDirCustody.Dispose() } catch {}
        }
    }
}
