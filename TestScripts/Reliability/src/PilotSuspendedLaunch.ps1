#Requires -Version 5.1
<#
Purpose:
    Dot-sourced internal Windows suspended-launch verification library for Step 3A
    Slice 3A-2 and Step 3B Slice 3B-1. Builds immutable SHA-256 launch
    specifications, snapshots finite role bindings, creates suspended child
    processes with explicit custody/spec matching, verifies the kernel-mapped
    image section, paths, bitness, and RTL_USER_PROCESS_PARAMETERS before
    ResumeThread, retains an original process handle via
    PilotOriginalProcessHandle before resume, coordinates watchdog-loss
    arbitration and synchronous pre-resume gating via ResumeArbitrator, supports
    opt-in CREATE_NEW_PROCESS_GROUP and inheritable stdout/stderr file redirection
    strictly inside WorkingDirectory without altering LaunchSpec.SpecSha256, and
    fails closed on any mismatch, watchdog loss, or uncertain resume/termination
    state. Also defines ConvertTo-CtsWindowsCommandLine, the single argv-to-command-line
    join (MSVCRT / CommandLineToArgvW quoting, control-character rejection, optional
    ctsTraffic registry gate) that the live adapter, the connected launch and the
    guardian use to build LaunchSpec arguments. Defines functions only on import.
Preconditions:
    Windows PowerShell 5.1 / .NET Framework 4.8 or PowerShell 7+ on Windows, with
    Add-Type available. PilotCustodyNative.ps1, PilotFiniteFence.ps1, and
    PilotOriginalProcessHandle.ps1 must be dot-sourced before invoking functions.
    ConvertTo-CtsWindowsCommandLine -CtsTrafficRegistry additionally requires
    CtsTrafficArguments.ps1 to be loaded (it fails closed when it is not).
    Callers must supply an active executable FileCustody, a valid CtsFiniteBinding
    whose SpecHash and ExecutableHash match the LaunchSpec and FileCustody, and
    non-empty StartId/ChildPin GUIDs. ApplicationPath and WorkingDirectory must be
    direct local fixed-drive DOS paths free of reparse points. No network, VM,
    service, or elevation is required for user-owned protected roots.
Post-conditions:
    Dot-sourcing performs no compilation, I/O, or process creation. Types compile
    lazily via Add-Type. Start-CtsPilotSuspendedSession takes exclusive in-process
    control of the FileCustody for the session lifetime without disposing the
    borrowed stream. Complete-CtsPilotSuspendedLaunch performs one-shot pre-resume
    verification and original-handle retention before ResumeThread, optionally
    publishing the retained handle to ResumeArbitrator and gating ResumeThread on
    watchdog loss and PreResumeGate; any failure before resume or non-1
    ResumeThread return triggers fail-closed TerminateProcess plus
    WaitForSingleObject(5000). When termination cannot be confirmed, the last
    PilotOriginalProcessHandle is retained (never disposed by Session.Dispose or
    ResumeArbitrator) on both Session.RetainedOriginalHandle and the thrown
    ErrorRecord.TargetObject. ResumeArbitrator makes one post-resume RequestStop
    attempt (PostResumeStopIssued) and records its result or exception in
    StopOutcome; TryTriggerWatchdogLoss and the watchdog callback do not rethrow
    it, PublishRetainedHandle does.
#>

function Initialize-CtsPilotSuspendedLaunchType {
    [CmdletBinding()]
    param()

    if (Get-Command -Name 'Initialize-CtsPilotOriginalProcessHandleType' -ErrorAction SilentlyContinue) {
        Initialize-CtsPilotOriginalProcessHandleType
    }

    $typeNames = @(
        'SuspendedLaunchErrorCode', 'SuspendedLaunchException', 'SuspendedSessionState',
        'LaunchSpec', 'BindingSnapshot', 'ResumeArbitrator', 'SuspendedSession',
        'VerifiedLaunchResult', 'SuspendedLaunchHelpers'
    )
    $loaded = @($typeNames | Where-Object { $null -ne (("CtsReliability.PilotSuspended.$_") -as [type]) })
    if ($loaded.Count -gt 0 -and $loaded.Count -ne $typeNames.Count) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [TypeLoadException]::new('Partial suspended-launch type contract is already loaded.'),
            'PilotSuspendedLaunchTypeLoadFailed', [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
    }
    if ($loaded.Count -eq 0) {
        if ($PSVersionTable.PSVersion -lt [version]'5.1' -or
            [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
                [PlatformNotSupportedException]::new('Windows PowerShell 5.1+ or PowerShell 7+ on Windows is required.'),
                'PilotSuspendedLaunchTypeLoadFailed', [Management.Automation.ErrorCategory]::NotImplemented, $null))
        }

        $source = @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability.PilotSuspended
{
    public enum SuspendedLaunchErrorCode
    {
        InvalidArgument,
        InvalidSpec,
        InvalidBinding,
        SpecMismatch,
        CustodyInvalid,
        CustodyDisposed,
        CustodyFaulted,
        CustodyLocked,
        CreateProcessFailed,
        UnsupportedBitness,
        PathMismatch,
        WorkingDirectoryMismatch,
        CommandLineMismatch,
        OriginalHandleFailed,
        ExecutionUnknown,
        ResumeFailed,
        DuplicateComplete,
        InvalidState,
        TerminationUnconfirmed,
        WatchdogLost,
        NativeFailure
    }

    public enum SuspendedSessionState
    {
        Created,
        SuspendedVerified,
        Resumed,
        Terminated,
        TerminationUnconfirmed,
        Faulted,
        Disposed
    }

    public sealed class SuspendedLaunchException : Exception
    {
        public SuspendedLaunchErrorCode Code { get; private set; }
        public int NativeErrorCode { get; private set; }
        public uint? WaitStatus { get; private set; }
        public bool ExecutionUnknown { get; private set; }

        public SuspendedLaunchException(SuspendedLaunchErrorCode code, string message)
            : this(code, message, 0, null, false) { }

        public SuspendedLaunchException(SuspendedLaunchErrorCode code, string message, int nativeError)
            : this(code, message, nativeError, null, false) { }

        public SuspendedLaunchException(SuspendedLaunchErrorCode code, string message,
            int nativeError, uint? waitStatus, bool executionUnknown)
            : base(message)
        {
            Code = code;
            NativeErrorCode = nativeError;
            WaitStatus = waitStatus;
            ExecutionUnknown = executionUnknown;
        }
    }

    public sealed class LaunchSpec
    {
        private readonly byte[] environmentBlock;

        public string ApplicationPath { get; private set; }
        public string Arguments { get; private set; }
        public string CommandLine { get; private set; }
        public string WorkingDirectory { get; private set; }
        public IReadOnlyDictionary<string, string> EnvironmentVariables { get; private set; }
        public string SortedEnvDigest { get; private set; }
        public string SpecSha256 { get; private set; }

        private LaunchSpec(string applicationPath, string arguments, string commandLine,
            string workingDirectory, IReadOnlyDictionary<string, string> environmentVariables,
            byte[] environmentBlock, string sortedEnvDigest, string specSha256)
        {
            ApplicationPath = applicationPath;
            Arguments = arguments;
            CommandLine = commandLine;
            WorkingDirectory = workingDirectory;
            EnvironmentVariables = environmentVariables;
            this.environmentBlock = environmentBlock;
            SortedEnvDigest = sortedEnvDigest;
            SpecSha256 = specSha256;
        }

        internal byte[] GetEnvironmentBlockCopy()
        {
            byte[] copy = new byte[environmentBlock.Length];
            Buffer.BlockCopy(environmentBlock, 0, copy, 0, environmentBlock.Length);
            return copy;
        }

        public static LaunchSpec Create(string applicationPath, string arguments,
            string workingDirectory, IDictionary environmentVariables)
        {
            if (applicationPath == null)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, "ApplicationPath is required.");
            if (workingDirectory == null)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, "WorkingDirectory is required.");
            if (arguments == null) arguments = "";
            if (arguments.IndexOf('\0') >= 0)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, "Arguments must not contain NUL characters.");

            string normalizedApp = SuspendedLaunchHelpers.ValidateAndNormalizeSpecPath(applicationPath, false, "ApplicationPath");
            string normalizedDir = SuspendedLaunchHelpers.ValidateAndNormalizeSpecPath(workingDirectory, true, "WorkingDirectory");

            string commandLine = arguments.Length > 0
                ? String.Format(CultureInfo.InvariantCulture, "\"{0}\" {1}", normalizedApp, arguments)
                : String.Format(CultureInfo.InvariantCulture, "\"{0}\"", normalizedApp);
            if (commandLine.Length >= 32767)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                    "CommandLine length must be strictly less than 32767 characters.");
            }

            SortedDictionary<string, string> sortedEnv =
                new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (environmentVariables != null)
            {
                foreach (DictionaryEntry entry in environmentVariables)
                {
                    string key = entry.Key as string;
                    string value = entry.Value as string;
                    if (String.IsNullOrEmpty(key) || value == null)
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                            "Environment variable keys must be nonempty strings and values must be strings.");
                    }
                    if (key.IndexOf('\0') >= 0 || key.IndexOf('=') >= 0 || value.IndexOf('\0') >= 0)
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                            "Environment variables must not contain NUL characters or '=' in keys.");
                    }
                    if (sortedEnv.ContainsKey(key))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                            "Duplicate environment variable key (case-insensitive): " + key);
                    }
                    sortedEnv.Add(key, value);
                }
            }

            StringBuilder envText = new StringBuilder();
            foreach (KeyValuePair<string, string> pair in sortedEnv)
            {
                envText.Append(pair.Key);
                envText.Append('=');
                envText.Append(pair.Value);
                envText.Append('\0');
            }

            byte[] envBlock;
            if (envText.Length == 0)
            {
                envBlock = new byte[] { 0, 0, 0, 0 };
            }
            else
            {
                envText.Append('\0');
                envBlock = Encoding.Unicode.GetBytes(envText.ToString());
            }

            string envDigestPayload = envText.Length == 0 ? "" : envText.ToString(0, envText.Length - 1);
            string sortedEnvDigest = SuspendedLaunchHelpers.Sha256HexUpper(Encoding.UTF8.GetBytes(envDigestPayload));
            string canonicalSpec = String.Join("|", new string[] {
                "CTSS1", normalizedApp, commandLine, normalizedDir, sortedEnvDigest
            });
            string specSha256 = SuspendedLaunchHelpers.Sha256HexUpper(Encoding.UTF8.GetBytes(canonicalSpec));

            return new LaunchSpec(
                normalizedApp,
                arguments,
                commandLine,
                normalizedDir,
                new ReadOnlyDictionary<string, string>(sortedEnv),
                envBlock,
                sortedEnvDigest,
                specSha256);
        }
    }

    public sealed class BindingSnapshot
    {
        public Guid Run { get; private set; }
        public Guid Attempt { get; private set; }
        public long Epoch { get; private set; }
        public string Role { get; private set; }
        public Guid Vm { get; private set; }
        public Guid Boot { get; private set; }
        public string SpecHash { get; private set; }
        public string ExecutableHash { get; private set; }
        public Guid GuardianPin { get; private set; }
        public Guid Reservation { get; private set; }
        public string Key { get; private set; }

        public BindingSnapshot(Guid run, Guid attempt, long epoch, string role,
            Guid vm, Guid boot, string specHash, string executableHash,
            Guid guardianPin, Guid reservation, string key)
        {
            if (run == Guid.Empty || attempt == Guid.Empty || vm == Guid.Empty || boot == Guid.Empty ||
                guardianPin == Guid.Empty || reservation == Guid.Empty)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidBinding, "Binding GUIDs must be nonempty.");
            if (epoch <= 0)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidBinding, "Binding Epoch must be positive.");
            if (role != "Server" && role != "Client")
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidBinding, "Binding Role must be Server or Client.");
            if (specHash == null || executableHash == null ||
                !Regex.IsMatch(specHash, @"\A[0-9A-F]{64}\z") ||
                !Regex.IsMatch(executableHash, @"\A[0-9A-F]{64}\z"))
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidBinding, "Binding hashes must be 64 uppercase hex characters.");
            if (String.IsNullOrEmpty(key))
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidBinding, "Binding Key must be nonempty.");

            string expectedKey = String.Join("|", new string[] {
                run.ToString("D"), attempt.ToString("D"), epoch.ToString(CultureInfo.InvariantCulture),
                role, vm.ToString("D"), boot.ToString("D"), specHash, executableHash,
                guardianPin.ToString("D"), reservation.ToString("D")
            });
            if (!String.Equals(key, expectedKey, StringComparison.Ordinal))
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidBinding, "Binding Key does not match snapshot fields.");

            Run = run;
            Attempt = attempt;
            Epoch = epoch;
            Role = role;
            Vm = vm;
            Boot = boot;
            SpecHash = specHash;
            ExecutableHash = executableHash;
            GuardianPin = guardianPin;
            Reservation = reservation;
            Key = key;
        }
    }

    public sealed class VerifiedLaunchResult
    {
        public object OriginalProcessHandle { get; private set; }
        public object StartedBinding { get; private set; }
        public BindingSnapshot BindingSnapshot { get; private set; }
        public LaunchSpec LaunchSpec { get; private set; }
        public uint ProcessId { get; private set; }
        public uint ThreadId { get; private set; }
        public long CreationFileTimeUtc { get; private set; }
        public string VerifiedNtPath { get; private set; }
        public string VerifiedDosPath { get; private set; }
        public bool ChildIsWow64 { get; private set; }
        public bool ExecutionUnknown { get; private set; }

        internal VerifiedLaunchResult(object originalProcessHandle, object startedBinding,
            BindingSnapshot bindingSnapshot, LaunchSpec launchSpec, uint processId, uint threadId,
            long creationFileTimeUtc, string verifiedNtPath, string verifiedDosPath,
            bool childIsWow64, bool executionUnknown)
        {
            OriginalProcessHandle = originalProcessHandle;
            StartedBinding = startedBinding;
            BindingSnapshot = bindingSnapshot;
            LaunchSpec = launchSpec;
            ProcessId = processId;
            ThreadId = threadId;
            CreationFileTimeUtc = creationFileTimeUtc;
            VerifiedNtPath = verifiedNtPath;
            VerifiedDosPath = verifiedDosPath;
            ChildIsWow64 = childIsWow64;
            ExecutionUnknown = executionUnknown;
        }
    }

    public sealed class NativeOwnedHandle : SafeHandle
    {
        public NativeOwnedHandle() : base(IntPtr.Zero, true) { }
        internal NativeOwnedHandle(IntPtr existingHandle) : base(IntPtr.Zero, true) { SetHandle(existingHandle); }
        public override bool IsInvalid { get { return handle == IntPtr.Zero || handle == new IntPtr(-1); } }
        protected override bool ReleaseHandle() { return NativeInterop.CloseHandle(handle); }
    }

    internal static class NativeInterop
    {
        internal const uint CREATE_SUSPENDED = 0x00000004;
        internal const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
        internal const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        internal const int STARTF_USESTDHANDLES = 0x00000100;
        internal const uint GENERIC_WRITE = 0x40000000;
        internal const uint CREATE_NEW = 1;
        internal const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        internal const uint VOLUME_NAME_DOS = 0x00000000;
        internal const uint VOLUME_NAME_NT = 0x00000002;
        internal const uint DRIVE_FIXED = 3;
        internal const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        internal const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
        internal const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF;
        internal const uint FILE_LIST_DIRECTORY = 0x00000001;
        internal const uint FILE_READ_ATTRIBUTES = 0x00000080;
        internal const uint FILE_SHARE_READ = 0x00000001;
        internal const uint FILE_SHARE_WRITE = 0x00000002;
        internal const uint FILE_SHARE_DELETE = 0x00000004;
        internal const uint OPEN_EXISTING = 3;
        internal const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        internal const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        internal const uint PROCESS_DUP_HANDLE_RIGHTS = 0x00101001; // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE
        internal const uint WAIT_OBJECT_0 = 0x00000000;
        internal const uint WAIT_FAILED = 0xFFFFFFFF;
        internal const uint ABORT_WAIT_TIMEOUT_MS = 5000;
        internal const uint RTL_USER_PROC_PARAMS_NORMALIZED = 0x00000001;
        internal const int ProcessBasicInformation = 0;
        internal const int ProcessWow64Information = 26;
        internal const int MemoryMappedFilenameInformation = 2;
        internal const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);
        internal const int STATUS_BUFFER_OVERFLOW = unchecked((int)0x80000005);

        [StructLayout(LayoutKind.Sequential)]
        internal struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct STARTUPINFOW
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct PROCESS_BASIC_INFORMATION
        {
            public IntPtr ExitStatus;
            public IntPtr PebBaseAddress;
            public IntPtr AffinityMask;
            public IntPtr BasePriority;
            public IntPtr UniqueProcessId;
            public IntPtr InheritedFromUniqueProcessId;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct NativeFileTime
        {
            public uint Low;
            public uint High;
            public long Value { get { return unchecked((long)(((ulong)High << 32) | Low)); } }
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal delegate bool IsWow64Process2Delegate(IntPtr hProcess, out ushort pProcessMachine, out ushort pNativeMachine);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            byte[] lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOW lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint ResumeThread(NativeOwnedHandle hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool TerminateProcess(NativeOwnedHandle hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint WaitForSingleObject(NativeOwnedHandle hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DuplicateHandle(
            IntPtr hSourceProcessHandle,
            NativeOwnedHandle hSourceHandle,
            IntPtr hTargetProcessHandle,
            out NativeOwnedHandle lpTargetHandle,
            uint dwDesiredAccess,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
            uint dwOptions);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetProcessTimes(
            NativeOwnedHandle hProcess,
            out NativeFileTime lpCreationTime,
            out NativeFileTime lpExitTime,
            out NativeFileTime lpKernelTime,
            out NativeFileTime lpUserTime);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern NativeOwnedHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern NativeOwnedHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            ref SECURITY_ATTRIBUTES lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        internal static extern uint GetDriveTypeW(string lpRootPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, int ucchMax);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetFinalPathNameByHandleW(
            SafeHandle hFile,
            StringBuilder lpszFilePath,
            uint cchFilePath,
            uint dwFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryFullProcessImageNameW(
            NativeOwnedHandle hProcess,
            uint dwFlags,
            StringBuilder lpExeName,
            ref uint lpdwSize);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true, ExactSpelling = true)]
        internal static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsWow64Process(
            NativeOwnedHandle hProcess,
            [MarshalAs(UnmanagedType.Bool)] out bool Wow64Process);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsWow64Process(
            IntPtr hProcess,
            [MarshalAs(UnmanagedType.Bool)] out bool Wow64Process);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ReadProcessMemory(
            NativeOwnedHandle hProcess,
            IntPtr lpBaseAddress,
            [Out] byte[] lpBuffer,
            IntPtr nSize,
            out IntPtr lpNumberOfBytesRead);

        [DllImport("ntdll.dll")]
        internal static extern int NtQueryInformationProcess(
            NativeOwnedHandle ProcessHandle,
            int ProcessInformationClass,
            IntPtr ProcessInformation,
            int ProcessInformationLength,
            out int ReturnLength);

        [DllImport("ntdll.dll")]
        internal static extern int NtQueryVirtualMemory(
            NativeOwnedHandle ProcessHandle,
            IntPtr BaseAddress,
            int MemoryInformationClass,
            IntPtr MemoryInformation,
            IntPtr MemoryInformationLength,
            out IntPtr ReturnLength);
    }

    public static class SuspendedLaunchHelpers
    {
        public static string Sha256HexUpper(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                return BitConverter.ToString(hash).Replace("-", "");
            }
        }

        public static string NormalizeWin32Path(string path, bool stripTrailingBackslash)
        {
            if (path == null)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch, "Path is null.");

            string normalized = path;
            if (normalized.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                normalized = @"\\" + normalized.Substring(8);
            }
            else if (normalized.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
            {
                normalized = normalized.Substring(4);
            }

            if (stripTrailingBackslash)
            {
                while (normalized.Length > 3 && normalized.EndsWith("\\", StringComparison.Ordinal))
                {
                    normalized = normalized.Substring(0, normalized.Length - 1);
                }
            }
            return normalized;
        }

        public static string ValidateAndNormalizeSpecPath(string path, bool isDirectory, string parameterName)
        {
            if (String.IsNullOrEmpty(path))
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, parameterName + " must be nonempty.");
            if (path.IndexOf('\0') >= 0)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, parameterName + " must not contain NUL characters.");
            if (path.IndexOf('/') >= 0)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, parameterName + " must use backslashes only.");
            if (!Regex.IsMatch(path, @"\A[A-Za-z]:\\"))
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, parameterName + " must be a rooted local drive DOS path.");
            if (path.IndexOf(@"\\", 2, StringComparison.Ordinal) >= 0)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, parameterName + " must not contain empty path segments.");

            string trimmedForSegmentCheck = isDirectory && path.Length > 3 && path.EndsWith("\\", StringComparison.Ordinal)
                ? path.Substring(0, path.Length - 1)
                : path;

            if (!isDirectory && trimmedForSegmentCheck.EndsWith("\\", StringComparison.Ordinal))
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, parameterName + " must be a file path, not a directory path.");
            if (isDirectory && path.Length > 3 && trimmedForSegmentCheck.EndsWith("\\", StringComparison.Ordinal))
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, parameterName + " must not end with multiple backslashes.");

            if (trimmedForSegmentCheck.Length > 3)
            {
                string[] segments = trimmedForSegmentCheck.Substring(3).Split('\\');
                for (int i = 0; i < segments.Length; i++)
                {
                    string seg = segments[i];
                    if (seg.Length == 0 || seg == "." || seg == ".." ||
                        seg.EndsWith(".", StringComparison.Ordinal) || seg.EndsWith(" ", StringComparison.Ordinal) ||
                        seg.IndexOfAny(new char[] { '<', '>', ':', '"', '/', '\\', '|', '?', '*' }) >= 0)
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                            parameterName + " contains an invalid or relative path segment.");
                    }
                    for (int c = 0; c < seg.Length; c++)
                    {
                        if (seg[c] < 0x20)
                        {
                            throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                                parameterName + " contains control characters.");
                        }
                    }
                    if (Regex.IsMatch(seg, @"\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|\z)",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                            parameterName + " contains a reserved DOS device name.");
                    }
                }
            }

            string fullPath;
            try { fullPath = Path.GetFullPath(path); }
            catch (Exception ex)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                    parameterName + " failed canonical path normalization: " + ex.Message);
            }

            string normalized = NormalizeWin32Path(fullPath, isDirectory);
            string expectedCompare = isDirectory ? trimmedForSegmentCheck : path;
            if (!String.Equals(normalized, expectedCompare, StringComparison.Ordinal))
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                    parameterName + " must already be in canonical normalized form without relative segments.");
            }

            // Reject reparse points on any existing component from drive root down.
            RejectExistingReparsePoints(normalized);
            return normalized;
        }

        private static void RejectExistingReparsePoints(string path)
        {
            string driveRoot = path.Substring(0, 3);
            uint rootAttrs = NativeInterop.GetFileAttributesW(driveRoot);
            if (rootAttrs != NativeInterop.INVALID_FILE_ATTRIBUTES &&
                (rootAttrs & NativeInterop.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                    "Drive root contains a reparse point: " + driveRoot);
            }
            if (path.Length == 3) return;

            int index = 3;
            while (index <= path.Length)
            {
                int nextSlash = path.IndexOf('\\', index);
                string prefix = nextSlash < 0 ? path : path.Substring(0, nextSlash);
                uint attrs = NativeInterop.GetFileAttributesW(prefix);
                if (attrs == NativeInterop.INVALID_FILE_ATTRIBUTES) break;
                if ((attrs & NativeInterop.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                {
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec,
                        "Path component is a reparse point: " + prefix);
                }
                if (nextSlash < 0) break;
                index = nextSlash + 1;
            }
        }

        public static void ValidateWorkingDirectoryForLaunch(string workingDirectory)
        {
            string driveRoot = workingDirectory.Substring(0, 3);
            if (NativeInterop.GetDriveTypeW(driveRoot) != NativeInterop.DRIVE_FIXED)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyInvalid,
                    "WorkingDirectory must reside on a local fixed drive.");
            }
            char[] dosTarget = new char[32768];
            uint dosLen = NativeInterop.QueryDosDeviceW(workingDirectory.Substring(0, 2), dosTarget, dosTarget.Length);
            if (dosLen == 0)
            {
                int err = Marshal.GetLastWin32Error();
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyInvalid,
                    "QueryDosDeviceW failed for WorkingDirectory drive.", err);
            }
            int nulIdx = Array.IndexOf(dosTarget, '\0');
            string device = nulIdx >= 0 ? new string(dosTarget, 0, nulIdx) : "";
            if (!Regex.IsMatch(device, @"\A\\Device\\HarddiskVolume[0-9]+\z"))
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyInvalid,
                    "WorkingDirectory drive is not a direct local fixed volume.");
            }

            RejectExistingReparsePoints(workingDirectory);

            uint attrs = NativeInterop.GetFileAttributesW(workingDirectory);
            if (attrs == NativeInterop.INVALID_FILE_ATTRIBUTES ||
                (attrs & NativeInterop.FILE_ATTRIBUTE_DIRECTORY) == 0 ||
                (attrs & NativeInterop.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyInvalid,
                    "WorkingDirectory must be an existing non-reparse directory.");
            }

            using (NativeOwnedHandle dirHandle = NativeInterop.CreateFileW(
                workingDirectory,
                NativeInterop.FILE_LIST_DIRECTORY | NativeInterop.FILE_READ_ATTRIBUTES,
                NativeInterop.FILE_SHARE_READ | NativeInterop.FILE_SHARE_WRITE | NativeInterop.FILE_SHARE_DELETE,
                IntPtr.Zero,
                NativeInterop.OPEN_EXISTING,
                NativeInterop.FILE_FLAG_BACKUP_SEMANTICS | NativeInterop.FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero))
            {
                if (dirHandle.IsInvalid)
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyInvalid,
                        "Failed to open WorkingDirectory for final-path verification.", err);
                }
                string finalDos = GetFinalPath(dirHandle, NativeInterop.VOLUME_NAME_DOS);
                string normalizedFinal = NormalizeWin32Path(finalDos, true);
                if (!String.Equals(normalizedFinal, workingDirectory, StringComparison.OrdinalIgnoreCase))
                {
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyInvalid,
                        "WorkingDirectory final path does not match LaunchSpec.");
                }
            }
        }

        internal static string GetFinalPath(SafeHandle handle, uint flags)
        {
            StringBuilder buffer = new StringBuilder(32768);
            uint count = NativeInterop.GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, flags);
            if (count == 0)
            {
                int err = Marshal.GetLastWin32Error();
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                    "GetFinalPathNameByHandleW failed.", err);
            }
            if (count >= buffer.Capacity)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                    "Final path length exceeds buffer capacity.");
            }
            return buffer.ToString();
        }

        internal static string QueryProcessImageName(NativeOwnedHandle hProcess)
        {
            StringBuilder buffer = new StringBuilder(32768);
            uint size = (uint)buffer.Capacity;
            if (!NativeInterop.QueryFullProcessImageNameW(hProcess, 0, buffer, ref size))
            {
                int err = Marshal.GetLastWin32Error();
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                    "QueryFullProcessImageNameW failed.", err);
            }
            return buffer.ToString(0, (int)size);
        }

        internal static bool DetermineChildIsWow64(NativeOwnedHandle hProcess)
        {
            bool parentIs32Bit = IntPtr.Size == 4;
            bool detectedChildWow64;
            bool detectedChildIs64Bit;

            IntPtr kernel32 = NativeInterop.GetModuleHandleW("kernel32.dll");
            IntPtr proc2 = kernel32 != IntPtr.Zero ? NativeInterop.GetProcAddress(kernel32, "IsWow64Process2") : IntPtr.Zero;
            if (proc2 != IntPtr.Zero)
            {
                NativeInterop.IsWow64Process2Delegate isWow64Process2 =
                    (NativeInterop.IsWow64Process2Delegate)Marshal.GetDelegateForFunctionPointer(
                        proc2, typeof(NativeInterop.IsWow64Process2Delegate));
                ushort childMachine;
                ushort nativeMachine;
                if (!isWow64Process2(hProcess.DangerousGetHandle(), out childMachine, out nativeMachine))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.UnsupportedBitness,
                        "IsWow64Process2 failed.", err);
                }
                bool osIs64 = (nativeMachine == 0x8664 || nativeMachine == 0xAA64 || nativeMachine == 0x0200);
                detectedChildWow64 = (childMachine != 0);
                detectedChildIs64Bit = osIs64 && !detectedChildWow64;
            }
            else
            {
                bool isWow64;
                if (!NativeInterop.IsWow64Process(hProcess, out isWow64))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.UnsupportedBitness,
                        "IsWow64Process failed.", err);
                }
                detectedChildWow64 = isWow64;
                detectedChildIs64Bit = Environment.Is64BitOperatingSystem && !isWow64;
            }

            if (parentIs32Bit && detectedChildIs64Bit)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.UnsupportedBitness,
                    "32-bit parent cannot verify a 64-bit child process.");
            }

            IntPtr wow64Peb = QueryWow64Peb(hProcess);
            bool wow64InfoSaysWow64 = wow64Peb != IntPtr.Zero;
            if (wow64InfoSaysWow64 != detectedChildWow64)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.UnsupportedBitness,
                    "Process WOW64 bitness queries returned conflicting results.");
            }

            return detectedChildWow64;
        }

        internal static IntPtr QueryWow64Peb(NativeOwnedHandle hProcess)
        {
            IntPtr buf = Marshal.AllocHGlobal(IntPtr.Size);
            try
            {
                int retLen;
                int status = NativeInterop.NtQueryInformationProcess(
                    hProcess, NativeInterop.ProcessWow64Information, buf, IntPtr.Size, out retLen);
                if (status != 0)
                {
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.UnsupportedBitness,
                        String.Format(CultureInfo.InvariantCulture,
                            "NtQueryInformationProcess(ProcessWow64Information) failed with NTSTATUS 0x{0:X8}.", status));
                }
                return Marshal.ReadIntPtr(buf);
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        internal static IntPtr QueryNativePeb(NativeOwnedHandle hProcess)
        {
            int size = Marshal.SizeOf(typeof(NativeInterop.PROCESS_BASIC_INFORMATION));
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                int retLen;
                int status = NativeInterop.NtQueryInformationProcess(
                    hProcess, NativeInterop.ProcessBasicInformation, buf, size, out retLen);
                if (status != 0)
                {
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.NativeFailure,
                        String.Format(CultureInfo.InvariantCulture,
                            "NtQueryInformationProcess(ProcessBasicInformation) failed with NTSTATUS 0x{0:X8}.", status));
                }
                NativeInterop.PROCESS_BASIC_INFORMATION pbi =
                    (NativeInterop.PROCESS_BASIC_INFORMATION)Marshal.PtrToStructure(
                        buf, typeof(NativeInterop.PROCESS_BASIC_INFORMATION));
                if (pbi.PebBaseAddress == IntPtr.Zero)
                {
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.NativeFailure,
                        "Child PEB base address is null.");
                }
                return pbi.PebBaseAddress;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        internal static byte[] ReadProcessBytes(NativeOwnedHandle hProcess, IntPtr address, int length,
            SuspendedLaunchErrorCode errorCode, string label)
        {
            if (address == IntPtr.Zero || length <= 0 || length > 131072)
                throw new SuspendedLaunchException(errorCode, "Invalid remote read bounds for " + label + ".");
            byte[] buffer = new byte[length];
            IntPtr bytesRead;
            if (!NativeInterop.ReadProcessMemory(hProcess, address, buffer, (IntPtr)length, out bytesRead) ||
                bytesRead.ToInt64() != length)
            {
                int err = Marshal.GetLastWin32Error();
                throw new SuspendedLaunchException(errorCode, "ReadProcessMemory failed for " + label + ".", err);
            }
            return buffer;
        }

        internal static string ReadRemoteUnicodeString(NativeOwnedHandle hProcess, bool is32BitTarget,
            IntPtr procParamsBase, uint procParamsFlags, byte[] procParamsBytes, int unicodeStringOffset,
            SuspendedLaunchErrorCode errorCode, string label)
        {
            ushort byteLength = BitConverter.ToUInt16(procParamsBytes, unicodeStringOffset);
            ushort maxByteLength = BitConverter.ToUInt16(procParamsBytes, unicodeStringOffset + 2);
            if ((byteLength % 2) != 0 || byteLength > maxByteLength || byteLength > 65534)
            {
                throw new SuspendedLaunchException(errorCode, "Invalid remote UNICODE_STRING length for " + label + ".");
            }
            if (byteLength == 0) return "";

            long bufferAddress;
            if (!is32BitTarget)
            {
                bufferAddress = BitConverter.ToInt64(procParamsBytes, unicodeStringOffset + 8);
            }
            else
            {
                bufferAddress = unchecked((long)(ulong)BitConverter.ToUInt32(procParamsBytes, unicodeStringOffset + 4));
            }
            if (bufferAddress == 0)
            {
                throw new SuspendedLaunchException(errorCode, "Remote UNICODE_STRING buffer is null for " + label + ".");
            }
            if ((procParamsFlags & NativeInterop.RTL_USER_PROC_PARAMS_NORMALIZED) == 0)
            {
                bufferAddress = checked(procParamsBase.ToInt64() + bufferAddress);
            }

            byte[] strBytes = ReadProcessBytes(hProcess, new IntPtr(bufferAddress), byteLength, errorCode, label);
            return Encoding.Unicode.GetString(strBytes);
        }

        internal static string QueryMappedImageNtPath(NativeOwnedHandle hProcess, IntPtr imageBaseAddress)
        {
            if (imageBaseAddress == IntPtr.Zero)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch, "Child ImageBaseAddress is null.");

            int bufferSize = 4096;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
                try
                {
                    IntPtr returnLength;
                    int status = NativeInterop.NtQueryVirtualMemory(
                        hProcess, imageBaseAddress, NativeInterop.MemoryMappedFilenameInformation,
                        buffer, (IntPtr)bufferSize, out returnLength);
                    if ((status == NativeInterop.STATUS_INFO_LENGTH_MISMATCH ||
                         status == NativeInterop.STATUS_BUFFER_OVERFLOW) && attempt == 0)
                    {
                        long needed = returnLength.ToInt64();
                        if (needed > bufferSize && needed <= 65536)
                        {
                            bufferSize = (int)needed;
                            continue;
                        }
                    }
                    if (status != 0)
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                            String.Format(CultureInfo.InvariantCulture,
                                "NtQueryVirtualMemory(MemoryMappedFilenameInformation) failed with NTSTATUS 0x{0:X8}.", status));
                    }

                    ushort len = (ushort)Marshal.ReadInt16(buffer, 0);
                    IntPtr strPtr = Marshal.ReadIntPtr(buffer, IntPtr.Size == 8 ? 8 : 4);
                    long baseAddr = buffer.ToInt64();
                    long strAddr = strPtr.ToInt64();
                    if (len == 0 || (len % 2) != 0 || strAddr < baseAddr || checked(strAddr + len) > checked(baseAddr + bufferSize))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                            "Malformed UNICODE_STRING returned by NtQueryVirtualMemory.");
                    }
                    return Marshal.PtrToStringUni(strPtr, len / 2);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                "NtQueryVirtualMemory did not return a valid mapped filename.");
        }
    }

    public sealed class ResumeArbitrator
    {
        private readonly object sync = new object();
        private int atomicPhase;
        private int atomicStopTriggered;
        private string atomicLossReason;
        private bool watchdogLost;
        private bool resumed;
        private bool postResumeStopIssued;
        private string lossReason;
        private object retainedHandle;
        private object retainedIdentity;
        private MethodInfo requestStopMethod;
        private object stopOutcome;

        internal object SyncRoot { get { return sync; } }

        public bool IsAtomicWatchdogLost { get { return Volatile.Read(ref atomicPhase) == 2; } }
        public string AtomicLossReason { get { return Interlocked.CompareExchange(ref atomicLossReason, null, null); } }
        public bool IsWatchdogLost { get { lock (sync) { return watchdogLost; } } }
        public bool IsResumed { get { lock (sync) { return resumed; } } }
        public bool PostResumeStopIssued { get { lock (sync) { return postResumeStopIssued; } } }
        // What the single RequestStop attempt returned, or the exception it threw.
        public object StopOutcome { get { lock (sync) { return stopOutcome; } } }
        public string LossReason { get { lock (sync) { return lossReason; } } }
        public object RetainedOriginalHandle { get { lock (sync) { return retainedHandle; } } }

        internal bool IsWatchdogLostLocked { get { return watchdogLost; } }
        internal string LossReasonLocked { get { return lossReason; } }

        internal bool TryBeginResumeLocked()
        {
            if (watchdogLost || Interlocked.CompareExchange(ref atomicPhase, 1, 0) != 0)
            {
                return false;
            }
            return true;
        }

        internal void MarkResumedLocked()
        {
            resumed = true;
        }

        public void PublishRetainedHandle(object handle)
        {
            if (handle == null)
            {
                throw new ArgumentNullException("handle");
            }

            Type handleType = handle.GetType();
            if (!String.Equals(handleType.FullName, "CtsReliability.PilotOriginalProcessHandle", StringComparison.Ordinal))
            {
                throw new ArgumentException("A CtsReliability.PilotOriginalProcessHandle instance is required.", "handle");
            }

            PropertyInfo identityProp = handleType.GetProperty("Identity", BindingFlags.Public | BindingFlags.Instance);
            object identity = identityProp != null ? identityProp.GetValue(handle, null) : null;
            if (identity == null ||
                !String.Equals(identity.GetType().FullName, "CtsReliability.PilotOriginalProcessIdentity", StringComparison.Ordinal))
            {
                throw new ArgumentException("Original process handle does not expose a valid Identity.", "handle");
            }

            MethodInfo stopMethod = handleType.GetMethod(
                "RequestStop",
                BindingFlags.Public | BindingFlags.Instance,
                null,
                new Type[] { identity.GetType(), typeof(uint) },
                null);
            if (stopMethod == null)
            {
                throw new ArgumentException("Original process handle does not expose RequestStop(Identity, uint).", "handle");
            }

            lock (sync)
            {
                if (retainedHandle != null)
                {
                    throw new InvalidOperationException("Retained original process handle has already been published.");
                }
                retainedHandle = handle;
                retainedIdentity = identity;
                requestStopMethod = stopMethod;

                if ((watchdogLost || Volatile.Read(ref atomicPhase) == 2 || Interlocked.CompareExchange(ref atomicStopTriggered, 0, 0) != 0) && !postResumeStopIssued)
                {
                    IssueStopLocked();
                }
            }
        }

        public bool TryTriggerWatchdogLoss(string reason)
        {
            string resolvedReason = String.IsNullOrEmpty(reason) ? "Watchdog lost." : reason;
            Interlocked.CompareExchange(ref atomicLossReason, resolvedReason, null);
            bool firstTrigger = Interlocked.CompareExchange(ref atomicStopTriggered, 1, 0) == 0;
            Interlocked.CompareExchange(ref atomicPhase, 2, 0);

            lock (sync)
            {
                watchdogLost = true;
                if (String.IsNullOrEmpty(lossReason))
                {
                    lossReason = AtomicLossReason ?? resolvedReason;
                }

                if (retainedHandle != null && !postResumeStopIssued)
                {
                    // This runs on watchdog timer threads; the error is kept in StopOutcome.
                    try { IssueStopLocked(); }
                    catch (Exception) { }
                }

                return firstTrigger;
            }
        }

        public void OnWatchdogTimer(object state)
        {
            TryTriggerWatchdogLoss(state as string);
        }

        public TimerCallback CreateWatchdogTimerCallback()
        {
            return new TimerCallback(OnWatchdogTimer);
        }

        private void IssueStopLocked()
        {
            postResumeStopIssued = true;
            try
            {
                stopOutcome = requestStopMethod.Invoke(retainedHandle, new object[] { retainedIdentity, 1u });
            }
            catch (Exception ex)
            {
                stopOutcome = ex is TargetInvocationException && ex.InnerException != null ? ex.InnerException : ex;
                throw;
            }
        }
    }

    public sealed class SuspendedSession : IDisposable
    {
        private static readonly object custodyRegistryGate = new object();
        private static readonly HashSet<object> activeCustodies = new HashSet<object>();

        private readonly object gate = new object();
        private readonly object custodyOwner;
        private NativeOwnedHandle hProcess;
        private NativeOwnedHandle hThread;
        private bool custodyHeld;
        private SuspendedSessionState state;

        public object Custody { get { return custodyOwner; } }
        public LaunchSpec LaunchSpec { get; private set; }
        public BindingSnapshot BindingSnapshot { get; private set; }
        public Guid StartId { get; private set; }
        public Guid ChildPin { get; private set; }
        public uint ProcessId { get; private set; }
        public uint ThreadId { get; private set; }
        public long CreationFileTimeUtc { get; private set; }
        public string VerifiedNtPath { get; private set; }
        public string VerifiedDosPath { get; private set; }
        public bool? ChildIsWow64 { get; private set; }
        public object RetainedOriginalHandle { get; private set; }

        public SuspendedSessionState State { get { lock (gate) { return state; } } }
        public bool Terminated { get { lock (gate) { return state == SuspendedSessionState.Terminated; } } }
        public bool TerminationUnconfirmed { get { lock (gate) { return state == SuspendedSessionState.TerminationUnconfirmed; } } }
        public bool ExecutionUnknown { get; private set; }
        public bool IsDisposed { get { lock (gate) { return state == SuspendedSessionState.Disposed; } } }

        private SuspendedSession(object custodyOwner, LaunchSpec launchSpec, BindingSnapshot bindingSnapshot,
            Guid startId, Guid childPin, NativeOwnedHandle hProcess, NativeOwnedHandle hThread,
            uint processId, uint threadId, long creationFileTimeUtc)
        {
            this.custodyOwner = custodyOwner;
            custodyHeld = true;
            LaunchSpec = launchSpec;
            BindingSnapshot = bindingSnapshot;
            StartId = startId;
            ChildPin = childPin;
            this.hProcess = hProcess;
            this.hThread = hThread;
            ProcessId = processId;
            ThreadId = threadId;
            CreationFileTimeUtc = creationFileTimeUtc;
            state = SuspendedSessionState.Created;
        }

        private static void AcquireCustodySlot(object custodyOwner)
        {
            lock (custodyRegistryGate)
            {
                if (activeCustodies.Contains(custodyOwner))
                {
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyLocked,
                        "FileCustody is already controlled by an active suspended-launch session.");
                }
                activeCustodies.Add(custodyOwner);
            }
        }

        private void ReleaseCustodySlot()
        {
            if (!custodyHeld) return;
            custodyHeld = false;
            lock (custodyRegistryGate)
            {
                activeCustodies.Remove(custodyOwner);
            }
        }

        private static string ValidateAndNormalizeStdOutputPath(string path, string workingDirectory, string parameterName)
        {
            string normalizedPath = SuspendedLaunchHelpers.ValidateAndNormalizeSpecPath(path, false, parameterName);
            string wdPrefix = workingDirectory.EndsWith("\\", StringComparison.Ordinal)
                ? workingDirectory
                : workingDirectory + "\\";
            if (!normalizedPath.StartsWith(wdPrefix, StringComparison.OrdinalIgnoreCase))
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidArgument,
                    parameterName + " must reside strictly inside LaunchSpec.WorkingDirectory.");
            }
            string parentDir = Path.GetDirectoryName(normalizedPath);
            if (String.IsNullOrEmpty(parentDir))
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidArgument,
                    parameterName + " must have a valid parent directory.");
            }
            uint parentAttrs = NativeInterop.GetFileAttributesW(parentDir);
            if (parentAttrs == NativeInterop.INVALID_FILE_ATTRIBUTES ||
                (parentAttrs & NativeInterop.FILE_ATTRIBUTE_DIRECTORY) == 0 ||
                (parentAttrs & NativeInterop.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidArgument,
                    parameterName + " parent must be an existing non-reparse directory.");
            }
            return normalizedPath;
        }

        private static NativeOwnedHandle CreateInheritableStdOutputFile(string normalizedPath, string parameterName, out bool createdFile)
        {
            createdFile = false;
            NativeInterop.SECURITY_ATTRIBUTES sa = new NativeInterop.SECURITY_ATTRIBUTES();
            sa.nLength = Marshal.SizeOf(typeof(NativeInterop.SECURITY_ATTRIBUTES));
            sa.lpSecurityDescriptor = IntPtr.Zero;
            sa.bInheritHandle = 1;

            NativeOwnedHandle handle = NativeInterop.CreateFileW(
                normalizedPath,
                NativeInterop.GENERIC_WRITE,
                NativeInterop.FILE_SHARE_READ,
                ref sa,
                NativeInterop.CREATE_NEW,
                NativeInterop.FILE_ATTRIBUTE_NORMAL,
                IntPtr.Zero);
            if (handle == null || handle.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                if (handle != null) handle.Dispose();
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CreateProcessFailed,
                    "CreateFileW failed for " + parameterName + ".", err);
            }
            createdFile = true;
            try
            {
                string finalDos = SuspendedLaunchHelpers.GetFinalPath(handle, NativeInterop.VOLUME_NAME_DOS);
                string normalizedFinal = SuspendedLaunchHelpers.NormalizeWin32Path(finalDos, false);
                if (!String.Equals(normalizedFinal, normalizedPath, StringComparison.OrdinalIgnoreCase))
                {
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                        parameterName + " final path does not match normalized path.");
                }
                NativeOwnedHandle owned = handle;
                handle = null;
                return owned;
            }
            finally
            {
                if (handle != null) handle.Dispose();
            }
        }

        private static void TryDeleteEmptyCreatedFile(string path)
        {
            try
            {
                if (!String.IsNullOrEmpty(path) && File.Exists(path))
                {
                    FileInfo fi = new FileInfo(path);
                    if (fi.Length == 0)
                    {
                        File.Delete(path);
                    }
                }
            }
            catch { }
        }

        public static SuspendedSession CreateSuspended(object custodyOwner, LaunchSpec launchSpec,
            BindingSnapshot bindingSnapshot, Guid startId, Guid childPin,
            string applicationPath, Action preCreateCustodyCheck)
        {
            return CreateSuspended(custodyOwner, launchSpec, bindingSnapshot, startId, childPin,
                applicationPath, preCreateCustodyCheck, false, null, null);
        }

        public static SuspendedSession CreateSuspended(object custodyOwner, LaunchSpec launchSpec,
            BindingSnapshot bindingSnapshot, Guid startId, Guid childPin,
            string applicationPath, Action preCreateCustodyCheck,
            bool createNewProcessGroup, string stdoutPath, string stderrPath)
        {
            if (custodyOwner == null)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyInvalid, "Custody is required.");
            if (launchSpec == null)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidSpec, "LaunchSpec is required.");
            if (bindingSnapshot == null)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidBinding, "BindingSnapshot is required.");
            if (startId == Guid.Empty || childPin == Guid.Empty)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidBinding, "StartId and ChildPin must be nonempty.");
            bool hasStdout = !String.IsNullOrEmpty(stdoutPath);
            bool hasStderr = !String.IsNullOrEmpty(stderrPath);
            if (hasStdout != hasStderr)
                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidArgument, "StdoutPath and StderrPath must both be provided or both be empty.");

            AcquireCustodySlot(custodyOwner);
            bool ownershipTransferred = false;
            NativeOwnedHandle procHandle = null;
            NativeOwnedHandle threadHandle = null;
            NativeOwnedHandle outHandle = null;
            NativeOwnedHandle errHandle = null;
            bool outRefAdded = false;
            bool errRefAdded = false;
            string normOut = null;
            string normErr = null;
            bool createdOut = false;
            bool createdErr = false;
            try
            {
                preCreateCustodyCheck();
                SuspendedLaunchHelpers.ValidateWorkingDirectoryForLaunch(launchSpec.WorkingDirectory);

                NativeInterop.STARTUPINFOW si = new NativeInterop.STARTUPINFOW();
                si.cb = Marshal.SizeOf(typeof(NativeInterop.STARTUPINFOW));
                bool inheritHandles = false;
                if (hasStdout)
                {
                    normOut = ValidateAndNormalizeStdOutputPath(stdoutPath, launchSpec.WorkingDirectory, "StdoutPath");
                    normErr = ValidateAndNormalizeStdOutputPath(stderrPath, launchSpec.WorkingDirectory, "StderrPath");
                    if (StringComparer.OrdinalIgnoreCase.Equals(normOut, normErr))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidArgument,
                            "StdoutPath and StderrPath must be distinct files.");
                    }

                    outHandle = CreateInheritableStdOutputFile(normOut, "StdoutPath", out createdOut);
                    errHandle = CreateInheritableStdOutputFile(normErr, "StderrPath", out createdErr);
                    outHandle.DangerousAddRef(ref outRefAdded);
                    errHandle.DangerousAddRef(ref errRefAdded);
                    si.dwFlags = NativeInterop.STARTF_USESTDHANDLES;
                    si.hStdInput = IntPtr.Zero;
                    si.hStdOutput = outHandle.DangerousGetHandle();
                    si.hStdError = errHandle.DangerousGetHandle();
                    inheritHandles = true;
                }

                NativeInterop.PROCESS_INFORMATION pi;
                StringBuilder cmdLine = new StringBuilder(launchSpec.CommandLine, Math.Max(launchSpec.CommandLine.Length + 1, 1));
                byte[] envBlock = launchSpec.GetEnvironmentBlockCopy();
                uint creationFlags = NativeInterop.CREATE_SUSPENDED | NativeInterop.CREATE_UNICODE_ENVIRONMENT;
                if (createNewProcessGroup)
                {
                    creationFlags |= NativeInterop.CREATE_NEW_PROCESS_GROUP;
                }

                preCreateCustodyCheck();

                if (!NativeInterop.CreateProcessW(
                    applicationPath,
                    cmdLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    inheritHandles,
                    creationFlags,
                    envBlock,
                    launchSpec.WorkingDirectory,
                    ref si,
                    out pi))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CreateProcessFailed,
                        "CreateProcessW(CREATE_SUSPENDED) failed.", err);
                }

                procHandle = new NativeOwnedHandle(pi.hProcess);
                threadHandle = new NativeOwnedHandle(pi.hThread);

                NativeInterop.NativeFileTime creation, exit, kernel, user;
                if (!NativeInterop.GetProcessTimes(procHandle, out creation, out exit, out kernel, out user) ||
                    creation.Value <= 0)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (!NativeInterop.TerminateProcess(procHandle, 1) ||
                        NativeInterop.WaitForSingleObject(procHandle, NativeInterop.ABORT_WAIT_TIMEOUT_MS) != NativeInterop.WAIT_OBJECT_0)
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CreateProcessFailed,
                            "GetProcessTimes failed after CreateProcessW and fail-closed termination did not confirm exit.", err);
                    }
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CreateProcessFailed,
                        "GetProcessTimes failed after CreateProcessW.", err);
                }

                SuspendedSession session = new SuspendedSession(
                    custodyOwner, launchSpec, bindingSnapshot, startId, childPin,
                    procHandle, threadHandle, pi.dwProcessId, pi.dwThreadId, creation.Value);
                procHandle = null;
                threadHandle = null;
                ownershipTransferred = true;
                return session;
            }
            finally
            {
                if (errRefAdded && errHandle != null) errHandle.DangerousRelease();
                if (outRefAdded && outHandle != null) outHandle.DangerousRelease();
                if (errHandle != null) errHandle.Dispose();
                if (outHandle != null) outHandle.Dispose();
                if (threadHandle != null) threadHandle.Dispose();
                if (procHandle != null) procHandle.Dispose();
                if (!ownershipTransferred)
                {
                    if (createdOut) TryDeleteEmptyCreatedFile(normOut);
                    if (createdErr) TryDeleteEmptyCreatedFile(normErr);
                    lock (custodyRegistryGate) { activeCustodies.Remove(custodyOwner); }
                }
            }
        }

        public NativeOwnedHandle VerifyBeforeResume(object expectedCustody, Func<SafeHandle> custodyVerifyAndBorrow)
        {
            lock (gate)
            {
                if (state != SuspendedSessionState.Created)
                {
                    if (state == SuspendedSessionState.SuspendedVerified && hProcess != null && !hProcess.IsClosed && !hProcess.IsInvalid)
                    {
                        AbortLocked(false);
                    }
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.DuplicateComplete,
                        "Complete-CtsPilotSuspendedLaunch cannot run in session state " + state + ".");
                }
                if (!Object.ReferenceEquals(expectedCustody, custodyOwner))
                {
                    AbortLocked(false);
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyInvalid,
                        "Custody instance does not match session owner.");
                }

                try
                {
                    SafeHandle leasedFileHandle = custodyVerifyAndBorrow();
                    if (leasedFileHandle == null || leasedFileHandle.IsClosed || leasedFileHandle.IsInvalid)
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CustodyDisposed,
                            "Leased executable handle is closed or invalid.");
                    }

                    bool isWow64 = SuspendedLaunchHelpers.DetermineChildIsWow64(hProcess);
                    ChildIsWow64 = isWow64;

                    string leaseNtPath = SuspendedLaunchHelpers.GetFinalPath(leasedFileHandle, NativeInterop.VOLUME_NAME_NT);
                    string leaseDosRaw = SuspendedLaunchHelpers.GetFinalPath(leasedFileHandle, NativeInterop.VOLUME_NAME_DOS);
                    if (leaseDosRaw.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                            "Leased executable has no DOS drive path mapping.");
                    }
                    string leaseDosPath = SuspendedLaunchHelpers.NormalizeWin32Path(leaseDosRaw, false);
                    if (!String.Equals(leaseDosPath, LaunchSpec.ApplicationPath, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                            "Leased final DOS path differs from LaunchSpec.ApplicationPath.");
                    }

                    bool targetIs32Bit = isWow64 || (IntPtr.Size == 4);
                    IntPtr pebAddress = isWow64
                        ? SuspendedLaunchHelpers.QueryWow64Peb(hProcess)
                        : SuspendedLaunchHelpers.QueryNativePeb(hProcess);

                    IntPtr imageBaseAddress;
                    IntPtr procParamsAddress;
                    if (!targetIs32Bit)
                    {
                        byte[] pebBytes = SuspendedLaunchHelpers.ReadProcessBytes(
                            hProcess, pebAddress, 0x28, SuspendedLaunchErrorCode.PathMismatch, "PEB64");
                        imageBaseAddress = new IntPtr(BitConverter.ToInt64(pebBytes, 0x10));
                        procParamsAddress = new IntPtr(BitConverter.ToInt64(pebBytes, 0x20));
                    }
                    else
                    {
                        byte[] pebBytes = SuspendedLaunchHelpers.ReadProcessBytes(
                            hProcess, pebAddress, 0x18, SuspendedLaunchErrorCode.PathMismatch, "PEB32");
                        imageBaseAddress = new IntPtr(unchecked((long)(ulong)BitConverter.ToUInt32(pebBytes, 0x08)));
                        procParamsAddress = new IntPtr(unchecked((long)(ulong)BitConverter.ToUInt32(pebBytes, 0x10)));
                    }

                    string mappedNtPath = SuspendedLaunchHelpers.QueryMappedImageNtPath(hProcess, imageBaseAddress);
                    if (!String.Equals(mappedNtPath, leaseNtPath, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                            "Suspended child mapped section NT path differs from leased executable handle.");
                    }

                    string childDosRaw = SuspendedLaunchHelpers.QueryProcessImageName(hProcess);
                    string childDosPath = SuspendedLaunchHelpers.NormalizeWin32Path(childDosRaw, false);
                    if (!String.Equals(childDosPath, leaseDosPath, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.PathMismatch,
                            "QueryFullProcessImageNameW differs from leased executable DOS path.");
                    }

                    string observedCwdRaw;
                    string observedCommandLine;
                    if (!targetIs32Bit)
                    {
                        byte[] pp = SuspendedLaunchHelpers.ReadProcessBytes(
                            hProcess, procParamsAddress, 0x80, SuspendedLaunchErrorCode.WorkingDirectoryMismatch, "RTL_USER_PROCESS_PARAMETERS64");
                        uint flags = BitConverter.ToUInt32(pp, 0x08);
                        observedCwdRaw = SuspendedLaunchHelpers.ReadRemoteUnicodeString(
                            hProcess, false, procParamsAddress, flags, pp, 0x38,
                            SuspendedLaunchErrorCode.WorkingDirectoryMismatch, "CurrentDirectory.DosPath");
                        observedCommandLine = SuspendedLaunchHelpers.ReadRemoteUnicodeString(
                            hProcess, false, procParamsAddress, flags, pp, 0x70,
                            SuspendedLaunchErrorCode.CommandLineMismatch, "CommandLine");
                    }
                    else
                    {
                        byte[] pp = SuspendedLaunchHelpers.ReadProcessBytes(
                            hProcess, procParamsAddress, 0x48, SuspendedLaunchErrorCode.WorkingDirectoryMismatch, "RTL_USER_PROCESS_PARAMETERS32");
                        uint flags = BitConverter.ToUInt32(pp, 0x08);
                        observedCwdRaw = SuspendedLaunchHelpers.ReadRemoteUnicodeString(
                            hProcess, true, procParamsAddress, flags, pp, 0x24,
                            SuspendedLaunchErrorCode.WorkingDirectoryMismatch, "CurrentDirectory.DosPath");
                        observedCommandLine = SuspendedLaunchHelpers.ReadRemoteUnicodeString(
                            hProcess, true, procParamsAddress, flags, pp, 0x40,
                            SuspendedLaunchErrorCode.CommandLineMismatch, "CommandLine");
                    }

                    string observedCwd = SuspendedLaunchHelpers.NormalizeWin32Path(observedCwdRaw, true);
                    if (!String.Equals(observedCwd, LaunchSpec.WorkingDirectory, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.WorkingDirectoryMismatch,
                            "Suspended child CurrentDirectory differs from LaunchSpec.WorkingDirectory.");
                    }
                    if (!String.Equals(observedCommandLine, LaunchSpec.CommandLine, StringComparison.Ordinal))
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.CommandLineMismatch,
                            "Suspended child CommandLine differs from LaunchSpec.CommandLine.");
                    }

                    NativeInterop.NativeFileTime creation, exit, kernel, user;
                    if (!NativeInterop.GetProcessTimes(hProcess, out creation, out exit, out kernel, out user) ||
                        creation.Value != CreationFileTimeUtc)
                    {
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.OriginalHandleFailed,
                            "Child process creation FILETIME verification failed.");
                    }

                    NativeOwnedHandle dupHandle;
                    IntPtr current = NativeInterop.GetCurrentProcess();
                    if (!NativeInterop.DuplicateHandle(
                        current, hProcess, current, out dupHandle,
                        NativeInterop.PROCESS_DUP_HANDLE_RIGHTS, false, 0))
                    {
                        int err = Marshal.GetLastWin32Error();
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.OriginalHandleFailed,
                            "DuplicateHandle for PilotOriginalProcessHandle failed.", err);
                    }

                    VerifiedNtPath = mappedNtPath;
                    VerifiedDosPath = childDosPath;
                    state = SuspendedSessionState.SuspendedVerified;
                    return dupHandle;
                }
                catch
                {
                    AbortLocked(false);
                    throw;
                }
            }
        }

        public NativeOwnedHandle DuplicateForUnconfirmedRetention()
        {
            lock (gate)
            {
                if (hProcess == null || hProcess.IsClosed || hProcess.IsInvalid) return null;
                NativeOwnedHandle dupHandle;
                IntPtr current = NativeInterop.GetCurrentProcess();
                if (!NativeInterop.DuplicateHandle(
                    current, hProcess, current, out dupHandle,
                    NativeInterop.PROCESS_DUP_HANDLE_RIGHTS, false, 0))
                {
                    return null;
                }
                return dupHandle;
            }
        }

        public void AttachRetainedOriginalHandle(object originalHandle)
        {
            lock (gate)
            {
                RetainedOriginalHandle = originalHandle;
                if (state == SuspendedSessionState.TerminationUnconfirmed)
                {
                    CloseNativeHandlesLocked();
                }
            }
        }

        public void AbortBeforeResume()
        {
            lock (gate)
            {
                AbortLocked(false);
            }
        }

        public VerifiedLaunchResult ResumeVerified(Action checkCustodyBeforeResume, object retainedCandidateHandle, object startedBinding)
        {
            return ResumeVerified(checkCustodyBeforeResume, retainedCandidateHandle, startedBinding, null, null);
        }

        public VerifiedLaunchResult ResumeVerified(Action checkCustodyBeforeResume, object retainedCandidateHandle,
            object startedBinding, ResumeArbitrator arbitrator, Action preResumeGate)
        {
            lock (gate)
            {
                if (state != SuspendedSessionState.SuspendedVerified)
                {
                    if (state == SuspendedSessionState.Created)
                    {
                        AbortLocked(false);
                    }
                    throw new SuspendedLaunchException(SuspendedLaunchErrorCode.InvalidState,
                        "Session is not in SuspendedVerified state: " + state + ".");
                }

                uint priorSuspendCount;
                int resumeError;
                try
                {
                    if (arbitrator != null && (arbitrator.IsAtomicWatchdogLost || arbitrator.IsWatchdogLost))
                    {
                        string reason = arbitrator.AtomicLossReason ?? arbitrator.LossReason;
                        throw new SuspendedLaunchException(SuspendedLaunchErrorCode.WatchdogLost,
                            "Watchdog loss was triggered before ResumeThread: " + reason);
                    }

                    if (checkCustodyBeforeResume != null)
                    {
                        checkCustodyBeforeResume();
                    }

                    if (preResumeGate != null)
                    {
                        preResumeGate();
                    }

                    if (arbitrator != null)
                    {
                        lock (arbitrator.SyncRoot)
                        {
                            if (!arbitrator.TryBeginResumeLocked())
                            {
                                string reason = arbitrator.AtomicLossReason ?? arbitrator.LossReasonLocked;
                                throw new SuspendedLaunchException(SuspendedLaunchErrorCode.WatchdogLost,
                                    "Watchdog loss was triggered during pre-resume gate: " + reason);
                            }

                            priorSuspendCount = NativeInterop.ResumeThread(hThread);
                            resumeError = priorSuspendCount == unchecked((uint)-1) ? Marshal.GetLastWin32Error() : 0;
                            if (priorSuspendCount == 1)
                            {
                                arbitrator.MarkResumedLocked();
                            }
                        }
                    }
                    else
                    {
                        priorSuspendCount = NativeInterop.ResumeThread(hThread);
                        resumeError = priorSuspendCount == unchecked((uint)-1) ? Marshal.GetLastWin32Error() : 0;
                    }
                }
                catch
                {
                    AbortLocked(false);
                    if (state == SuspendedSessionState.TerminationUnconfirmed && retainedCandidateHandle != null)
                    {
                        RetainedOriginalHandle = retainedCandidateHandle;
                        CloseNativeHandlesLocked();
                    }
                    throw;
                }

                if (priorSuspendCount == 1)
                {
                    ExecutionUnknown = false;
                    state = SuspendedSessionState.Resumed;
                    CloseNativeHandlesLocked();
                    ReleaseCustodySlot();
                    return new VerifiedLaunchResult(
                        retainedCandidateHandle,
                        startedBinding,
                        BindingSnapshot,
                        LaunchSpec,
                        ProcessId,
                        ThreadId,
                        CreationFileTimeUtc,
                        VerifiedNtPath,
                        VerifiedDosPath,
                        ChildIsWow64.HasValue && ChildIsWow64.Value,
                        false);
                }

                bool execUnknown = (priorSuspendCount == 0);
                ExecutionUnknown = execUnknown;

                AbortLocked(execUnknown);
                if (state == SuspendedSessionState.TerminationUnconfirmed && retainedCandidateHandle != null)
                {
                    RetainedOriginalHandle = retainedCandidateHandle;
                    CloseNativeHandlesLocked();
                    throw new SuspendedLaunchException(
                        SuspendedLaunchErrorCode.TerminationUnconfirmed,
                        execUnknown
                            ? "ResumeThread returned 0 (execution state unknown) and fail-closed termination could not be confirmed."
                            : "ResumeThread failed and fail-closed termination could not be confirmed.",
                        resumeError, null, execUnknown);
                }

                if (execUnknown)
                {
                    throw new SuspendedLaunchException(
                        SuspendedLaunchErrorCode.ExecutionUnknown,
                        "ResumeThread returned 0 indicating the child thread was already running; execution state is unknown. Child terminated.",
                        0, NativeInterop.WAIT_OBJECT_0, true);
                }

                throw new SuspendedLaunchException(
                    SuspendedLaunchErrorCode.ResumeFailed,
                    String.Format(CultureInfo.InvariantCulture,
                        "ResumeThread returned unexpected suspend count {0}. Child terminated.", priorSuspendCount),
                    resumeError, NativeInterop.WAIT_OBJECT_0, false);
            }
        }

        private void AbortLocked(bool executionUnknown)
        {
            if (state == SuspendedSessionState.Resumed ||
                state == SuspendedSessionState.Terminated ||
                state == SuspendedSessionState.TerminationUnconfirmed ||
                state == SuspendedSessionState.Disposed)
            {
                return;
            }

            ExecutionUnknown = ExecutionUnknown || executionUnknown;

            if (hProcess == null || hProcess.IsClosed || hProcess.IsInvalid)
            {
                state = SuspendedSessionState.Faulted;
                ReleaseCustodySlot();
                return;
            }

            bool termOk = NativeInterop.TerminateProcess(hProcess, 1);
            int termErr = termOk ? 0 : Marshal.GetLastWin32Error();
            if (!termOk)
            {
                uint alreadyExitedWait = NativeInterop.WaitForSingleObject(hProcess, NativeInterop.ABORT_WAIT_TIMEOUT_MS);
                if (alreadyExitedWait == NativeInterop.WAIT_OBJECT_0)
                {
                    state = SuspendedSessionState.Terminated;
                    CloseNativeHandlesLocked();
                    ReleaseCustodySlot();
                    return;
                }
                state = SuspendedSessionState.TerminationUnconfirmed;
                ReleaseCustodySlot();
                return;
            }

            uint waitStatus = NativeInterop.WaitForSingleObject(hProcess, NativeInterop.ABORT_WAIT_TIMEOUT_MS);
            if (waitStatus == NativeInterop.WAIT_OBJECT_0)
            {
                state = SuspendedSessionState.Terminated;
                CloseNativeHandlesLocked();
                ReleaseCustodySlot();
                return;
            }

            state = SuspendedSessionState.TerminationUnconfirmed;
            ReleaseCustodySlot();
        }

        private void CloseNativeHandlesLocked()
        {
            if (hThread != null)
            {
                hThread.Dispose();
                hThread = null;
            }
            if (hProcess != null)
            {
                hProcess.Dispose();
                hProcess = null;
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (state == SuspendedSessionState.Disposed) return;

                if (state == SuspendedSessionState.Created || state == SuspendedSessionState.SuspendedVerified)
                {
                    AbortLocked(false);
                }

                if (state == SuspendedSessionState.TerminationUnconfirmed)
                {
                    // Never dispose RetainedOriginalHandle when termination is unconfirmed.
                    if (RetainedOriginalHandle != null)
                    {
                        CloseNativeHandlesLocked();
                    }
                    else if (hThread != null)
                    {
                        hThread.Dispose();
                        hThread = null;
                    }
                    ReleaseCustodySlot();
                    return;
                }

                CloseNativeHandlesLocked();
                ReleaseCustodySlot();
                state = SuspendedSessionState.Disposed;
            }
        }
    }
}
'@

        try {
            Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
        }
        catch {
            $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
                $_.Exception, 'PilotSuspendedLaunchTypeLoadFailed',
                [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
        }
    }

    $assembly = ('CtsReliability.PilotSuspended.SuspendedSession' -as [type]).Assembly
    foreach ($name in $typeNames) {
        $t = "CtsReliability.PilotSuspended.$name" -as [type]
        if ($null -eq $t -or -not $t.IsPublic -or $t.Assembly -ne $assembly) {
            $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
                [TypeLoadException]::new("Incompatible suspended-launch type: $name"),
                'PilotSuspendedLaunchTypeLoadFailed', [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
        }
    }
}

function Assert-CtsPilotSuspendedLaunchPrerequisites {
    [CmdletBinding()]
    param()

    Initialize-CtsPilotSuspendedLaunchType
    if ($null -eq ('CtsFiniteBinding' -as [type]) -or $null -eq ('CtsFiniteStartedBinding' -as [type])) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [InvalidOperationException]::new('PilotFiniteFence.ps1 must be loaded first.'),
            'PilotSuspendedLaunchPrerequisiteUnavailable', [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
    }
    if (-not (Get-Command -Name 'Initialize-CtsPilotCustodyNative' -ErrorAction SilentlyContinue)) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [InvalidOperationException]::new('PilotCustodyNative.ps1 must be loaded first.'),
            'PilotSuspendedLaunchPrerequisiteUnavailable', [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
    }
    if (-not (Get-Command -Name 'New-CtsPilotOriginalProcessHandle' -ErrorAction SilentlyContinue)) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [InvalidOperationException]::new('PilotOriginalProcessHandle.ps1 must be loaded first.'),
            'PilotSuspendedLaunchPrerequisiteUnavailable', [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
    }
}

function ConvertTo-CtsPilotSuspendedErrorRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Exception]$Exception,
        [AllowNull()][object]$TargetObject = $null
    )

    $ex = $Exception
    while ($null -ne $ex.InnerException -and $ex -isnot [CtsReliability.PilotSuspended.SuspendedLaunchException] -and
           $ex -isnot [CtsReliability.PilotCustody.CustodyException]) {
        $ex = $ex.InnerException
    }

    if ($ex -is [CtsReliability.PilotCustody.CustodyException]) {
        $custodyCode = $ex.Code
        if ($custodyCode -eq [CtsReliability.PilotCustody.CustodyError]::Disposed) {
            return [Management.Automation.ErrorRecord]::new(
                $ex, 'PilotSuspendedLaunchCustodyDisposed', [Management.Automation.ErrorCategory]::ObjectNotFound, $TargetObject)
        }
        return [Management.Automation.ErrorRecord]::new(
            $ex, 'PilotSuspendedLaunchCustodyFaulted', [Management.Automation.ErrorCategory]::SecurityError, $TargetObject)
    }

    if ($ex -is [CtsReliability.PilotSuspended.SuspendedLaunchException]) {
        $code = $ex.Code.ToString()
        $id = "PilotSuspendedLaunch$code"
        $category = switch ($ex.Code) {
            'InvalidArgument'          { [Management.Automation.ErrorCategory]::InvalidArgument; break }
            'InvalidSpec'              { [Management.Automation.ErrorCategory]::InvalidArgument; break }
            'InvalidBinding'           { [Management.Automation.ErrorCategory]::InvalidArgument; break }
            'SpecMismatch'             { [Management.Automation.ErrorCategory]::InvalidData; break }
            'CustodyInvalid'           { [Management.Automation.ErrorCategory]::InvalidArgument; break }
            'CustodyDisposed'          { [Management.Automation.ErrorCategory]::ObjectNotFound; break }
            'CustodyFaulted'           { [Management.Automation.ErrorCategory]::SecurityError; break }
            'CustodyLocked'            { [Management.Automation.ErrorCategory]::ResourceBusy; break }
            'CreateProcessFailed'      { [Management.Automation.ErrorCategory]::OpenError; break }
            'UnsupportedBitness'       { [Management.Automation.ErrorCategory]::NotImplemented; break }
            'PathMismatch'             { [Management.Automation.ErrorCategory]::SecurityError; break }
            'WorkingDirectoryMismatch' { [Management.Automation.ErrorCategory]::SecurityError; break }
            'CommandLineMismatch'      { [Management.Automation.ErrorCategory]::SecurityError; break }
            'OriginalHandleFailed'     { [Management.Automation.ErrorCategory]::OpenError; break }
            'ExecutionUnknown'         { [Management.Automation.ErrorCategory]::InvalidOperation; break }
            'ResumeFailed'             { [Management.Automation.ErrorCategory]::InvalidOperation; break }
            'DuplicateComplete'        { [Management.Automation.ErrorCategory]::InvalidOperation; break }
            'InvalidState'             { [Management.Automation.ErrorCategory]::InvalidOperation; break }
            'TerminationUnconfirmed'   { [Management.Automation.ErrorCategory]::ResourceUnavailable; break }
            'WatchdogLost'             { [Management.Automation.ErrorCategory]::OperationStopped; break }
            default                    { [Management.Automation.ErrorCategory]::OperationStopped }
        }
        return [Management.Automation.ErrorRecord]::new($ex, $id, $category, $TargetObject)
    }

    return [Management.Automation.ErrorRecord]::new(
        $ex, 'PilotSuspendedLaunchNativeFailure', [Management.Automation.ErrorCategory]::OperationStopped, $TargetObject)
}

function New-CtsPilotSuspendedResumeArbitrator {
    [CmdletBinding()]
    param()

    Initialize-CtsPilotSuspendedLaunchType
    return [CtsReliability.PilotSuspended.ResumeArbitrator]::new()
}

function ConvertTo-CtsWindowsCommandLine {
    <#
    .SYNOPSIS
    Joins an approved argv array into the argument part of a Windows command line (the only join used at launch).
    .DESCRIPTION
    Quoting follows the MSVCRT / CommandLineToArgvW rules so that parsing the result yields exactly the input array: an
    empty token becomes "", a token with a space or a double quote is wrapped in double quotes, every run of backslashes
    that precedes a double quote (or the closing quote) is doubled and each embedded double quote gets one more backslash;
    all other tokens are copied unchanged. The result excludes the program name: LaunchSpec.Create adds the quoted
    ApplicationPath. Rejected with ArgumentException (the message never contains the token): a null or non-array Argv, a
    non-string token, a control character (U+0000-U+001F, U+007F-U+009F, so NUL, CR, LF and TAB), and an unpaired
    surrogate. With -CtsTrafficRegistry the argv must also pass Test-CtsTrafficLaunchArgv (CtsTrafficArguments.ps1, which
    must be loaded); a missing registry function is a failure, never a skip. With -ApplicationPath the command line that
    LaunchSpec.Create will build ("<ApplicationPath>" <result>) must be strictly shorter than 32767 characters, else
    ArgumentException; LaunchSpec.Create still enforces the same limit on the normalized path, so this is an early,
    caller-visible check and not a replacement.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][object]$Argv,
        [switch]$CtsTrafficRegistry,
        [AllowNull()][AllowEmptyString()][string]$ApplicationPath = $null
    )

    if ($Argv -isnot [array]) { throw [System.ArgumentException]::new('The argument vector must be an array of strings.') }
    $tokens = @($Argv)
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        if ($tokens[$i] -isnot [string]) { throw [System.ArgumentException]::new("argv[$i] is not a string.") }
        if ([regex]::IsMatch($tokens[$i], '[\x00-\x1f\x7f-\x9f]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]')) {
            throw [System.ArgumentException]::new("argv[$i] contains a control character or an unpaired surrogate.")
        }
    }
    if ($CtsTrafficRegistry) {
        if ($null -eq (Get-Command -Name 'Test-CtsTrafficLaunchArgv' -CommandType Function -ErrorAction SilentlyContinue)) {
            throw [System.ArgumentException]::new('The ctsTraffic argument registry is not loaded; the argument vector cannot be approved.')
        }
        $verdict = Test-CtsTrafficLaunchArgv -Argv $tokens
        if (-not $verdict.Ok) { throw [System.ArgumentException]::new("$($verdict.Code): $($verdict.Message)") }
    }

    $backslash = [char]92
    $quote = [char]34
    $sb = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        if ($i -gt 0) { [void]$sb.Append(' ') }
        $token = [string]$tokens[$i]
        if ($token.Length -gt 0 -and $token.IndexOfAny([char[]]@(' ', $quote)) -lt 0) { [void]$sb.Append($token); continue }
        [void]$sb.Append($quote)
        $slashes = 0
        foreach ($c in $token.ToCharArray()) {
            if ($c -ceq $backslash) { $slashes++; continue }
            if ($c -ceq $quote) { [void]$sb.Append($backslash, (2 * $slashes) + 1) }
            elseif ($slashes -gt 0) { [void]$sb.Append($backslash, $slashes) }
            [void]$sb.Append($c)
            $slashes = 0
        }
        if ($slashes -gt 0) { [void]$sb.Append($backslash, 2 * $slashes) }
        [void]$sb.Append($quote)
    }
    $line = $sb.ToString()
    if ($PSBoundParameters.ContainsKey('ApplicationPath')) {
        $total = 2 + $ApplicationPath.Length + $(if ($line.Length -gt 0) { 1 + $line.Length } else { 0 })
        if ($total -ge 32767) { throw [System.ArgumentException]::new('The command line must be strictly less than 32767 characters.') }
    }
    return $line
}

function New-CtsPilotLaunchSpec {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$ApplicationPath,
        [AllowEmptyString()][string]$Arguments = '',
        [Parameter(Mandatory)][AllowEmptyString()][string]$WorkingDirectory,
        [AllowNull()][hashtable]$EnvironmentVariables = $null
    )

    Initialize-CtsPilotSuspendedLaunchType
    try {
        return [CtsReliability.PilotSuspended.LaunchSpec]::Create(
            $ApplicationPath, $Arguments, $WorkingDirectory, $EnvironmentVariables)
    }
    catch {
        $PSCmdlet.ThrowTerminatingError((ConvertTo-CtsPilotSuspendedErrorRecord -Exception $_.Exception))
    }
}

function Start-CtsPilotSuspendedSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()][object]$Custody,
        [Parameter(Mandatory)][AllowNull()][object]$LaunchSpec,
        [Parameter(Mandatory)][AllowNull()][object]$RoleBinding,
        [Parameter(Mandatory)][guid]$StartId,
        [Parameter(Mandatory)][guid]$ChildPin,
        [switch]$CreateNewProcessGroup,
        [string]$StdoutPath = '',
        [string]$StderrPath = ''
    )

    Assert-CtsPilotSuspendedLaunchPrerequisites
    Initialize-CtsPilotCustodyNative

    # Snapshot RoleBinding immediately before any I/O.
    $finiteType = 'CtsFiniteBinding' -as [type]
    if ($null -eq $RoleBinding -or $RoleBinding.GetType() -ne $finiteType) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::InvalidBinding,
                'A valid CtsFiniteBinding is required.'),
            'PilotSuspendedLaunchInvalidBinding', [Management.Automation.ErrorCategory]::InvalidArgument, $RoleBinding))
    }
    $roleKey = $RoleBinding.Key()
    if (-not $roleKey) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::InvalidBinding,
                'CtsFiniteBinding.Key() must be nonempty.'),
            'PilotSuspendedLaunchInvalidBinding', [Management.Automation.ErrorCategory]::InvalidArgument, $RoleBinding))
    }
    try {
        $snapshot = [CtsReliability.PilotSuspended.BindingSnapshot]::new(
            $RoleBinding.Run, $RoleBinding.Attempt, $RoleBinding.Epoch, $RoleBinding.Role.ToString(),
            $RoleBinding.Vm, $RoleBinding.Boot, $RoleBinding.SpecHash, $RoleBinding.ExecutableHash,
            $RoleBinding.GuardianPin, $RoleBinding.Reservation, $roleKey)
    }
    catch {
        $PSCmdlet.ThrowTerminatingError((ConvertTo-CtsPilotSuspendedErrorRecord -Exception $_.Exception -TargetObject $RoleBinding))
    }

    if ($StartId -eq [guid]::Empty -or $ChildPin -eq [guid]::Empty) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::InvalidBinding,
                'StartId and ChildPin must be nonempty GUIDs.'),
            'PilotSuspendedLaunchInvalidBinding', [Management.Automation.ErrorCategory]::InvalidArgument, $null))
    }

    $specType = 'CtsReliability.PilotSuspended.LaunchSpec' -as [type]
    if ($null -eq $LaunchSpec -or $LaunchSpec.GetType() -ne $specType) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::InvalidSpec,
                'A LaunchSpec created by New-CtsPilotLaunchSpec is required.'),
            'PilotSuspendedLaunchInvalidSpec', [Management.Automation.ErrorCategory]::InvalidArgument, $LaunchSpec))
    }

    $custodyType = 'CtsReliability.PilotCustody.FileCustody' -as [type]
    if ($null -eq $Custody -or $Custody.GetType() -ne $custodyType) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyInvalid,
                'An active CtsReliability.PilotCustody.FileCustody is required.'),
            'PilotSuspendedLaunchCustodyInvalid', [Management.Automation.ErrorCategory]::InvalidArgument, $Custody))
    }
    if ($Custody.IsDisposed) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyDisposed,
                'FileCustody is disposed.'),
            'PilotSuspendedLaunchCustodyDisposed', [Management.Automation.ErrorCategory]::ObjectNotFound, $Custody))
    }
    if ($Custody.IsFaulted) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyFaulted,
                'FileCustody is faulted.'),
            'PilotSuspendedLaunchCustodyFaulted', [Management.Automation.ErrorCategory]::SecurityError, $Custody))
    }
    if (-not $Custody.IsExecutable -or $null -eq $Custody.ContentReceipt) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyInvalid,
                'Executable FileCustody is required.'),
            'PilotSuspendedLaunchCustodyInvalid', [Management.Automation.ErrorCategory]::InvalidArgument, $Custody))
    }

    if ($snapshot.ExecutableHash -cne $Custody.ContentReceipt.Sha256 -or
        $snapshot.SpecHash -cne $LaunchSpec.SpecSha256 -or
        $Custody.FilePath -ine $LaunchSpec.ApplicationPath) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::SpecMismatch,
                'RoleBinding snapshot, FileCustody receipt/path, and LaunchSpec do not match.'),
            'PilotSuspendedLaunchSpecMismatch', [Management.Automation.ErrorCategory]::InvalidData, $snapshot))
    }

    $preCreateCheck = [Action]{
        if ($Custody.IsDisposed) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyDisposed,
                'FileCustody was disposed before CreateProcessW.')
        }
        if ($Custody.IsFaulted) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyFaulted,
                'FileCustody faulted before CreateProcessW.')
        }
        $Custody.RecheckBeforeNativeCreate()
        if ($Custody.IsDisposed) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyDisposed,
                'FileCustody was disposed during pre-create check.')
        }
        if ($Custody.IsFaulted) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyFaulted,
                'FileCustody faulted during pre-create check.')
        }
    }

    try {
        return [CtsReliability.PilotSuspended.SuspendedSession]::CreateSuspended(
            $Custody, $LaunchSpec, $snapshot, $StartId, $ChildPin, $Custody.FilePath, $preCreateCheck,
            $CreateNewProcessGroup.IsPresent, $StdoutPath, $StderrPath)
    }
    catch {
        $PSCmdlet.ThrowTerminatingError((ConvertTo-CtsPilotSuspendedErrorRecord -Exception $_.Exception))
    }
}

function New-CtsPilotStartedBindingFromSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][CtsReliability.PilotSuspended.BindingSnapshot]$Snapshot,
        [Parameter(Mandatory)][guid]$StartId,
        [Parameter(Mandatory)][guid]$ChildPin,
        [Parameter(Mandatory)][long]$CreationFileTimeUtc
    )

    $roleBinding = [CtsFiniteBinding]::new()
    $roleBinding.Run = $Snapshot.Run
    $roleBinding.Attempt = $Snapshot.Attempt
    $roleBinding.Epoch = $Snapshot.Epoch
    $roleBinding.Role = [CtsFiniteRole]$Snapshot.Role
    $roleBinding.Vm = $Snapshot.Vm
    $roleBinding.Boot = $Snapshot.Boot
    $roleBinding.SpecHash = $Snapshot.SpecHash
    $roleBinding.ExecutableHash = $Snapshot.ExecutableHash
    $roleBinding.GuardianPin = $Snapshot.GuardianPin
    $roleBinding.Reservation = $Snapshot.Reservation

    $startedBinding = [CtsFiniteStartedBinding]::new()
    $startedBinding.Binding = $roleBinding
    $startedBinding.Start = $StartId
    $startedBinding.ChildPin = $ChildPin
    $startedBinding.Created = $CreationFileTimeUtc
    return $startedBinding
}

function Complete-CtsPilotSuspendedLaunch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()][object]$Session,
        [AllowNull()][object]$Arbitrator = $null,
        [AllowNull()][scriptblock]$PreResumeGate = $null
    )

    Assert-CtsPilotSuspendedLaunchPrerequisites
    Initialize-CtsPilotCustodyNative

    $sessionType = 'CtsReliability.PilotSuspended.SuspendedSession' -as [type]
    if ($null -eq $Session -or $Session.GetType() -ne $sessionType) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::InvalidArgument,
                'A valid SuspendedSession is required.'),
            'PilotSuspendedLaunchInvalidSession', [Management.Automation.ErrorCategory]::InvalidArgument, $Session))
    }

    $arbitratorType = 'CtsReliability.PilotSuspended.ResumeArbitrator' -as [type]
    if ($null -ne $Arbitrator -and $Arbitrator.GetType() -ne $arbitratorType) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::InvalidArgument,
                'A valid CtsReliability.PilotSuspended.ResumeArbitrator is required.'),
            'PilotSuspendedLaunchInvalidArgument', [Management.Automation.ErrorCategory]::InvalidArgument, $Arbitrator))
    }

    $custody = $Session.Custody

    $custodyVerifyAndBorrow = [Func[Runtime.InteropServices.SafeHandle]]{
        if ($null -eq $custody -or $custody.IsDisposed) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyDisposed,
                'FileCustody was disposed before pre-resume verification.')
        }
        if ($custody.IsFaulted) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyFaulted,
                'FileCustody faulted before pre-resume verification.')
        }
        $custody.RecheckBeforeNativeCreate()
        if ($custody.IsDisposed) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyDisposed,
                'FileCustody was disposed during pre-resume recheck.')
        }
        if ($custody.IsFaulted) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyFaulted,
                'FileCustody faulted during pre-resume recheck.')
        }
        $stream = $custody.BorrowStream()
        return $stream.SafeFileHandle
    }

    $checkCustodyBeforeResume = [Action]{
        if ($null -eq $custody -or $custody.IsDisposed) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyDisposed,
                'FileCustody was disposed immediately before ResumeThread.')
        }
        if ($custody.IsFaulted) {
            throw [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::CustodyFaulted,
                'FileCustody faulted immediately before ResumeThread.')
        }
    }

    $dupHandle = $null
    $originalHandle = $null
    $startedBinding = $null
    try {
        $dupHandle = $Session.VerifyBeforeResume($custody, $custodyVerifyAndBorrow)

        $startedBinding = New-CtsPilotStartedBindingFromSnapshot `
            -Snapshot $Session.BindingSnapshot `
            -StartId $Session.StartId `
            -ChildPin $Session.ChildPin `
            -CreationFileTimeUtc $Session.CreationFileTimeUtc

        $originalHandle = New-CtsPilotOriginalProcessHandle `
            -OriginalHandle $dupHandle `
            -Binding $startedBinding `
            -OfflineContract

        if ($null -ne $Arbitrator) {
            $Arbitrator.PublishRetainedHandle($originalHandle)
        }
    }
    catch {
        $failure = $_.Exception
        if ($null -ne $dupHandle) {
            $dupHandle.Dispose()
            $dupHandle = $null
        }
        $Session.AbortBeforeResume()

        if ($Session.TerminationUnconfirmed) {
            if ($null -eq $originalHandle) {
                $retainDup = $Session.DuplicateForUnconfirmedRetention()
                if ($null -ne $retainDup) {
                    try {
                        $retainBinding = New-CtsPilotStartedBindingFromSnapshot `
                            -Snapshot $Session.BindingSnapshot `
                            -StartId $Session.StartId `
                            -ChildPin $Session.ChildPin `
                            -CreationFileTimeUtc $Session.CreationFileTimeUtc
                        $originalHandle = New-CtsPilotOriginalProcessHandle `
                            -OriginalHandle $retainDup `
                            -Binding $retainBinding `
                            -OfflineContract
                    }
                    catch {
                        $originalHandle = $null
                    }
                    finally {
                        $retainDup.Dispose()
                    }
                }
            }
            if ($null -ne $originalHandle) {
                $Session.AttachRetainedOriginalHandle($originalHandle)
                if ($null -ne $Arbitrator -and $null -eq $Arbitrator.RetainedOriginalHandle) {
                    try { $Arbitrator.PublishRetainedHandle($originalHandle) } catch {}
                }
            }
            $target = [pscustomobject]@{
                Session                = $Session
                Terminated             = $false
                TerminationUnconfirmed = $true
                ExecutionUnknown       = $Session.ExecutionUnknown
                RetainedOriginalHandle = $Session.RetainedOriginalHandle
                Reason                 = $failure
            }
            $termEx = [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::TerminationUnconfirmed,
                "Verification failed ($($failure.Message)) and fail-closed termination could not be confirmed; retaining OriginalProcessHandle.",
                0, $null, $Session.ExecutionUnknown)
            $PSCmdlet.ThrowTerminatingError((ConvertTo-CtsPilotSuspendedErrorRecord -Exception $termEx -TargetObject $target))
        }

        if ($null -ne $originalHandle) {
            $originalHandle.Dispose()
            $originalHandle = $null
        }
        $target = [pscustomobject]@{
            Session                = $Session
            Terminated             = $Session.Terminated
            TerminationUnconfirmed = $false
            ExecutionUnknown       = $Session.ExecutionUnknown
            RetainedOriginalHandle = $null
            Reason                 = $failure
        }
        $PSCmdlet.ThrowTerminatingError((ConvertTo-CtsPilotSuspendedErrorRecord -Exception $failure -TargetObject $target))
    }
    finally {
        if ($null -ne $dupHandle) {
            $dupHandle.Dispose()
            $dupHandle = $null
        }
    }

    $preResumeAction = $null
    if ($null -ne $PreResumeGate) {
        $gateBlock = $PreResumeGate
        $preResumeAction = [Action]{ & $gateBlock }
    }

    try {
        return $Session.ResumeVerified($checkCustodyBeforeResume, $originalHandle, $startedBinding, $Arbitrator, $preResumeAction)
    }
    catch {
        $failure = $_.Exception
        if ($Session.TerminationUnconfirmed) {
            if ($null -ne $originalHandle -and $null -eq $Session.RetainedOriginalHandle) {
                $Session.AttachRetainedOriginalHandle($originalHandle)
            }
            $target = [pscustomobject]@{
                Session                = $Session
                Terminated             = $false
                TerminationUnconfirmed = $true
                ExecutionUnknown       = $Session.ExecutionUnknown
                RetainedOriginalHandle = $Session.RetainedOriginalHandle
                Reason                 = $failure
            }
            $PSCmdlet.ThrowTerminatingError((ConvertTo-CtsPilotSuspendedErrorRecord -Exception $failure -TargetObject $target))
        }

        if ($null -ne $originalHandle) {
            $originalHandle.Dispose()
            $originalHandle = $null
        }
        $target = [pscustomobject]@{
            Session                = $Session
            Terminated             = $Session.Terminated
            TerminationUnconfirmed = $false
            ExecutionUnknown       = $Session.ExecutionUnknown
            RetainedOriginalHandle = $null
            Reason                 = $failure
        }
        $PSCmdlet.ThrowTerminatingError((ConvertTo-CtsPilotSuspendedErrorRecord -Exception $failure -TargetObject $target))
    }
}

function Invoke-CtsPilotSuspendedVerifiedLaunch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()][object]$Custody,
        [Parameter(Mandatory)][AllowNull()][object]$LaunchSpec,
        [Parameter(Mandatory)][AllowNull()][object]$RoleBinding,
        [Parameter(Mandatory)][guid]$StartId,
        [Parameter(Mandatory)][guid]$ChildPin,
        [AllowNull()][object]$Arbitrator = $null,
        [AllowNull()][scriptblock]$PreResumeGate = $null
    )

    Assert-CtsPilotSuspendedLaunchPrerequisites
    $arbitratorType = 'CtsReliability.PilotSuspended.ResumeArbitrator' -as [type]
    if ($null -ne $Arbitrator -and $Arbitrator.GetType() -ne $arbitratorType) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [CtsReliability.PilotSuspended.SuspendedLaunchException]::new(
                [CtsReliability.PilotSuspended.SuspendedLaunchErrorCode]::InvalidArgument,
                'A valid CtsReliability.PilotSuspended.ResumeArbitrator is required.'),
            'PilotSuspendedLaunchInvalidArgument', [Management.Automation.ErrorCategory]::InvalidArgument, $Arbitrator))
    }

    $session = $null
    try {
        $session = Start-CtsPilotSuspendedSession `
            -Custody $Custody `
            -LaunchSpec $LaunchSpec `
            -RoleBinding $RoleBinding `
            -StartId $StartId `
            -ChildPin $ChildPin
        return Complete-CtsPilotSuspendedLaunch `
            -Session $session `
            -Arbitrator $Arbitrator `
            -PreResumeGate $PreResumeGate
    }
    finally {
        if ($null -ne $session) {
            $session.Dispose()
        }
    }
}
