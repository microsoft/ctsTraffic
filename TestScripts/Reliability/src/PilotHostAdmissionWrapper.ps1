#Requires -Version 5.1
<#
Purpose:
    Dot-sourced, internal offline authority wrapper for PilotHostAdmissionStore.ps1.
    Provides ephemeral in-memory and persisted CNG KSP ECDSA P-256 authority
    signing with protected key security descriptors, boolean-or-throw
    reconciliation verification, atomic Win32 RegCreateKeyExW registry anchor
    creation with full ancestor-to-leaf RegistrySecurity verification, cross-session
    or session-scoped named mutex locking with fail-closed abandoned-mutex handling,
    DPAPI-protected anchor state with complete StoreEnrollment persistence,
    existing-only restart binding recovery, pre-mutation Pending intent tracking,
    mandatory signed reconciliation recovery, and exact 11-key HostUseReceipt
    projection for PilotGuestReservation.ps1. Defines functions only on import;
    performs no VM, Hyper-V, network, or process operations.

Preconditions:
    - Windows PowerShell 5.1 (.NET Framework 4.8) or PowerShell 7+ on Windows
      with Add-Type available.
    - PilotCustodyNative.ps1 and PilotHostAdmissionStore.ps1 must be loaded before
      invoking store-backed authority operations.
    - Machine scope (-RequireMachineScope:$true, default) requires elevation
      (SYSTEM/Administrators) for HKLM:\SOFTWARE\ctsReliability\Anchor\<32hex>,
      LocalMachine DPAPI scope, Global\ctsPilotAnchor-<sha256> mutexes, and
      MachineKey-scoped CNG KSP keys.
    - User test scope (-RequireMachineScope:$false) uses
      HKCU:\Software\ctsReliability-Test\Anchor\<32hex>, CurrentUser DPAPI scope,
      Local\ctsPilotAnchor-<sha256> mutexes (session-scoped because unelevated
      tokens lack SeCreateGlobalPrivilege for Global\), and user-scoped CNG KSP
      keys.
    - Live debt documented by design:
      1. Ephemeral CtsPilotAuthoritySigner uses in-memory CNG keys only
         (EphemeralInMemoryCngOnly); persisted CNG KSP keys use
         MicrosoftSoftwareKeyStorageProvider with protected key ACLs and
         ExportPolicy = None (PersistedCngKeyStorageProvider).
      2. DPAPI + internal SHA-256 protect against casual tampering, NOT against an
         administrator controlling both filesystem and registry hives
         (PrivilegeSeparatedAdminRollback remains live debt).

Post-conditions:
    - Dot-sourcing defines functions only and does not create registry keys,
      CNG keys, files, mutexes, processes, or jobs.
    - CtsPilotAuthoritySigner implements IDisposable and disposes the underlying
      ECDsaCng and CngKey handles without deleting persisted CNG keys or ever
      exporting private scalar D.
    - Remove-CtsPilotPersistedAuthoritySigner explicitly deletes a persisted
      CNG key by validated name and scope.
    - Every mutating store operation writes and flushes Pending to the DPAPI
      registry anchor before touching the filesystem journal and clears Pending
      only after advancing and readback-verifying the anchor.
    - Interrupted Pending states, ahead-of-anchor journals with cleared Pending,
      abandoned mutexes, ACL regressions (on registry anchors or persisted CNG
      keys), and invalid signatures all fail closed with
      PilotHostAdmissionAuthority* terminating errors.
#>

function Initialize-CtsPilotHostAdmissionAuthority {
    [CmdletBinding()]
    param()

    $family = @(
        'AuthorityError',
        'AuthorityException',
        'CtsPilotAuthoritySigner',
        'AuthorityEngine'
    )
    $loaded = @($family | Where-Object { $null -ne (("Cts.Pilot.HostAdmission.Authority.$_") -as [type]) })
    if ($loaded.Count -eq $family.Count) { return }
    if ($loaded.Count -ne 0 -or $PSVersionTable.PSVersion -lt [version]'5.1' -or
        [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        $record = New-Object System.Management.Automation.ErrorRecord(
            (New-Object System.InvalidOperationException('Unsupported host or incomplete authority wrapper type family.')),
            'PilotHostAdmissionAuthorityInteropUnavailable',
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
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Cts.Pilot.HostAdmission.Authority
{
    public enum AuthorityError
    {
        InvalidInput,
        Disposed,
        SignatureInvalid,
        KeyExists,
        KeyMissing,
        UnsafeAcl,
        LockTimeout,
        MutexAbandoned,
        CorruptAnchor,
        BindingMismatch,
        PendingUncertain,
        AnchorMismatch,
        ReconciliationDenied,
        NativeFailure
    }

    public sealed class AuthorityException : InvalidOperationException
    {
        public string Code { get; private set; }
        public AuthorityError Error { get; private set; }

        public AuthorityException(AuthorityError error, string code, string message)
            : base(message)
        {
            Error = error;
            Code = code;
        }
    }

    public sealed class CtsPilotAuthoritySigner : IDisposable
    {
        private readonly object gate = new object();
        private ECDsaCng key;
        private CngKey persistedKey;
        private bool disposed;

        public string PublicKeyHex { get; private set; }
        public string PublicKeySha256 { get; private set; }
        public string Algorithm { get { return "ECDSA_P256_SHA256"; } }
        public string KeyCustodyBoundary { get; private set; }
        public string KeyName { get; private set; }
        public bool RequireMachineScope { get; private set; }

        public bool IsDisposed
        {
            get { lock (gate) { return disposed; } }
        }

        private void InitPublicKey(ECDsaCng ecdsa)
        {
            ECParameters pub = ecdsa.ExportParameters(false);
            if (pub.Q.X == null || pub.Q.X.Length != 32 || pub.Q.Y == null || pub.Q.Y.Length != 32)
            {
                throw AuthorityEngine.Fail(AuthorityError.NativeFailure, "Unexpected P-256 public key parameters.");
            }
            byte[] uncompressed = new byte[65];
            uncompressed[0] = 0x04;
            Buffer.BlockCopy(pub.Q.X, 0, uncompressed, 1, 32);
            Buffer.BlockCopy(pub.Q.Y, 0, uncompressed, 33, 32);
            PublicKeyHex = AuthorityEngine.ToUpperHex(uncompressed);
            PublicKeySha256 = AuthorityEngine.Sha256UpperHex(uncompressed);
        }

        internal CtsPilotAuthoritySigner()
        {
            ECDsaCng generated = new ECDsaCng(256);
            try
            {
                InitPublicKey(generated);
                KeyCustodyBoundary = "EphemeralInMemoryCngOnly";
                KeyName = null;
                RequireMachineScope = false;
                key = generated;
                generated = null;
            }
            finally
            {
                if (generated != null) generated.Dispose();
            }
        }

        internal CtsPilotAuthoritySigner(CngKey cngKey, string keyName, bool requireMachineScope)
        {
            if (cngKey == null)
            {
                throw AuthorityEngine.Fail(AuthorityError.InvalidInput, "Persisted CNG key handle cannot be null.");
            }
            ECDsaCng wrapped = new ECDsaCng(cngKey);
            try
            {
                InitPublicKey(wrapped);
                KeyCustodyBoundary = "PersistedCngKeyStorageProvider";
                KeyName = keyName;
                RequireMachineScope = requireMachineScope;
                key = wrapped;
                persistedKey = cngKey;
                wrapped = null;
            }
            finally
            {
                if (wrapped != null) wrapped.Dispose();
            }
        }

        public string SignCanonicalAscii(string canonical)
        {
            if (string.IsNullOrEmpty(canonical))
            {
                throw AuthorityEngine.Fail(AuthorityError.InvalidInput, "Canonical signing payload cannot be empty.");
            }
            byte[] payload = Encoding.ASCII.GetBytes(canonical);
            lock (gate)
            {
                if (disposed || key == null)
                {
                    throw AuthorityEngine.Fail(AuthorityError.Disposed, "Authority signer has been disposed.");
                }
                byte[] signature = key.SignData(payload, HashAlgorithmName.SHA256);
                if (signature == null || signature.Length != 64)
                {
                    throw AuthorityEngine.Fail(AuthorityError.NativeFailure, "Unexpected ECDSA P-256 signature length.");
                }
                return Convert.ToBase64String(signature);
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed) return;
                disposed = true;
                if (key != null)
                {
                    key.Dispose();
                    key = null;
                }
                if (persistedKey != null)
                {
                    persistedKey.Dispose();
                    persistedKey = null;
                }
            }
        }
    }

    internal static class NativeWin32
    {
        internal const uint RegOptionNonVolatile = 0x00000000U;
        internal const uint RegOptionOpenLink = 0x00000008U;
        internal const uint RegCreatedNewKey = 1U;
        internal const uint RegOpenedExistingKey = 2U;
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
        internal const uint KeyReadWrite64 = KeyRead64 | KeySetValue | KeyCreateSubKey;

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
        internal const int ErrorMoreData = 234;
        internal const int ErrorAlreadyExists = 183;

        internal static readonly IntPtr HkeyCurrentUser = new IntPtr(unchecked((int)0x80000001));
        internal static readonly IntPtr HkeyLocalMachine = new IntPtr(unchecked((int)0x80000002));

        [StructLayout(LayoutKind.Sequential)]
        internal struct SecurityAttributes
        {
            internal int nLength;
            internal IntPtr lpSecurityDescriptor;
            internal int bInheritHandle;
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

        internal const uint CryptProtectUiForbidden = 0x1U;
        internal const uint CryptProtectLocalMachine = 0x4U;

        [StructLayout(LayoutKind.Sequential)]
        internal struct DataBlob
        {
            internal int cbData;
            internal IntPtr pbData;
        }

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern bool CryptProtectData(
            ref DataBlob pDataIn,
            string szDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            out DataBlob pDataOut);

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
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
            bool bInitialOwner,
            string lpName);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out SafeFileHandle tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool GetTokenInformation(
            SafeFileHandle tokenHandle,
            int tokenInformationClass,
            IntPtr tokenInformation,
            uint tokenInformationLength,
            out uint returnLength);
    }

    public static class AuthorityEngine
    {
        internal const string SystemSid = "S-1-5-18";
        internal const string AdminSid = "S-1-5-32-544";
        internal const string CreatorOwnerSid = "S-1-3-0";
        private const string AnchorValueName = "AnchorBlob";
        private const int MaxBlobBytes = 262144;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        internal static AuthorityException Fail(AuthorityError error, string message)
        {
            string code = "PilotHostAdmissionAuthority" + error.ToString();
            return new AuthorityException(error, code, message);
        }

        internal static string ToUpperHex(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace("-", "").ToUpperInvariant();
        }

        internal static byte[] FromHex(string hex, int expectedByteLength, AuthorityError errorKind)
        {
            if (hex == null || hex.Length != expectedByteLength * 2)
            {
                throw Fail(errorKind, "Invalid hexadecimal length.");
            }
            for (int i = 0; i < hex.Length; i++)
            {
                char c = hex[i];
                bool upperHex = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
                if (!upperHex)
                {
                    throw Fail(errorKind, "Uppercase hexadecimal is required.");
                }
            }
            byte[] result = new byte[expectedByteLength];
            for (int i = 0; i < result.Length; i++)
            {
                result[i] = byte.Parse(hex.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            }
            return result;
        }

        internal static string Sha256UpperHex(byte[] bytes)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return ToUpperHex(sha.ComputeHash(bytes));
            }
        }

        internal static string Sha256LowerHex(byte[] bytes)
        {
            return Sha256UpperHex(bytes).ToLowerInvariant();
        }

        public static CtsPilotAuthoritySigner CreateSigner()
        {
            return new CtsPilotAuthoritySigner();
        }

        public static string ValidateAuthorityKeyName(string keyName)
        {
            if (string.IsNullOrEmpty(keyName) ||
                !Regex.IsMatch(keyName, @"\ActsPilotAuth-[A-Za-z0-9_-]{8,96}\z", RegexOptions.CultureInvariant))
            {
                throw Fail(AuthorityError.InvalidInput, "Authority KeyName must match ^ctsPilotAuth-[A-Za-z0-9_-]{8,96}$.");
            }
            return keyName;
        }

        private static byte[] BuildPersistedKeySecurityDescriptorBytes(bool requireMachineScope, string userSid)
        {
            SecurityIdentifier sys = new SecurityIdentifier(SystemSid);
            SecurityIdentifier adm = new SecurityIdentifier(AdminSid);
            SecurityIdentifier usr = new SecurityIdentifier(userSid);
            SecurityIdentifier owner = requireMachineScope ? adm : usr;

            bool addUserAce = !requireMachineScope && userSid != SystemSid && userSid != AdminSid;
            RawAcl dacl = new RawAcl(2, addUserAce ? 3 : 2);
            int idx = 0;
            dacl.InsertAce(idx++, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)NativeWin32.GenericAll), sys, false, null));
            dacl.InsertAce(idx++, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)NativeWin32.GenericAll), adm, false, null));
            if (addUserAce)
            {
                dacl.InsertAce(idx++, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)NativeWin32.GenericAll), usr, false, null));
            }

            RawSecurityDescriptor sd = new RawSecurityDescriptor(
                ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected,
                owner,
                null,
                null,
                dacl);
            byte[] sdBytes = new byte[sd.BinaryLength];
            sd.GetBinaryForm(sdBytes, 0);
            return sdBytes;
        }

        private static void VerifyPersistedKeySecurity(CngKey cngKey, bool requireMachineScope, string userSid)
        {
            if (cngKey.ExportPolicy != CngExportPolicies.None)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Persisted authority key must enforce ExportPolicy = None.");
            }
            CngProperty prop;
            try
            {
                prop = cngKey.GetProperty("Security Descr", (CngPropertyOptions)(NativeWin32.OwnerSecurityInformation | NativeWin32.DaclSecurityInformation));
            }
            catch (CryptographicException ex)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Failed to read persisted authority key security descriptor: " + ex.Message);
            }
            byte[] sdBytes = prop.GetValue();
            if (sdBytes == null || sdBytes.Length == 0)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Persisted authority key security descriptor is missing.");
            }
            RawSecurityDescriptor sd;
            try
            {
                sd = new RawSecurityDescriptor(sdBytes, 0);
            }
            catch (ArgumentException)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Persisted authority key security descriptor is malformed.");
            }
            if (sd.Owner == null || !IsTrustedTrustee(sd.Owner.Value, requireMachineScope, userSid))
            {
                throw Fail(AuthorityError.UnsafeAcl, "Untrusted owner on persisted authority key.");
            }
            if ((sd.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                sd.DiscretionaryAcl == null || sd.DiscretionaryAcl.Count == 0)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Missing or empty DACL on persisted authority key.");
            }
            if ((sd.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Persisted authority key DACL must have inheritance protection enabled.");
            }
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                CommonAce common = ace as CommonAce;
                if (common == null || common.IsCallback || common.AceType != AceType.AccessAllowed)
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Unsupported or non-allow ACE on persisted authority key.");
                }
                string sid = common.SecurityIdentifier.Value;
                if (!IsTrustedTrustee(sid, requireMachineScope, userSid))
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Untrusted trustee in persisted authority key DACL (" + sid + ").");
                }
            }
        }

        public static CtsPilotAuthoritySigner CreatePersistedSigner(string keyName, bool requireMachineScope)
        {
            ValidateAuthorityKeyName(keyName);
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);

            CngKeyOpenOptions openOptions = requireMachineScope ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
            if (CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions))
            {
                throw Fail(AuthorityError.KeyExists, "Persisted authority key already exists: " + keyName);
            }

            byte[] sdBytes = BuildPersistedKeySecurityDescriptorBytes(requireMachineScope, userSid);
            CngKeyCreationParameters creationParams = new CngKeyCreationParameters();
            creationParams.Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
            creationParams.ExportPolicy = CngExportPolicies.None;
            creationParams.KeyCreationOptions = requireMachineScope ? CngKeyCreationOptions.MachineKey : CngKeyCreationOptions.None;
            creationParams.Parameters.Add(new CngProperty("Security Descr", sdBytes, unchecked((CngPropertyOptions)0x80000005)));

            CngKey created = null;
            try
            {
                created = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, creationParams);
            }
            catch (CryptographicException ex)
            {
                if (ex.HResult == unchecked((int)0x8009000F))
                {
                    throw Fail(AuthorityError.KeyExists, "Persisted authority key already exists: " + keyName);
                }
                throw Fail(AuthorityError.NativeFailure, "CngKey.Create failed for persisted authority key: " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw Fail(AuthorityError.NativeFailure, "Access denied creating persisted authority key: " + ex.Message);
            }

            try
            {
                CtsPilotAuthoritySigner signer = new CtsPilotAuthoritySigner(created, keyName, requireMachineScope);
                created = null;
                return signer;
            }
            finally
            {
                if (created != null)
                {
                    try { created.Delete(); } catch { }
                    created.Dispose();
                }
            }
        }

        public static CtsPilotAuthoritySigner OpenPersistedSigner(string keyName, bool requireMachineScope)
        {
            ValidateAuthorityKeyName(keyName);
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);

            CngKeyOpenOptions openOptions = requireMachineScope ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
            if (!CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions))
            {
                throw Fail(AuthorityError.KeyMissing, "Persisted authority key not found: " + keyName);
            }

            CngKey opened = null;
            try
            {
                opened = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions);
            }
            catch (CryptographicException ex)
            {
                if (ex.HResult == unchecked((int)0x80090016) || ex.HResult == unchecked((int)0x80090011))
                {
                    throw Fail(AuthorityError.KeyMissing, "Persisted authority key not found: " + keyName);
                }
                throw Fail(AuthorityError.NativeFailure, "CngKey.Open failed for persisted authority key: " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw Fail(AuthorityError.NativeFailure, "Access denied opening persisted authority key: " + ex.Message);
            }

            try
            {
                if (opened.Algorithm != CngAlgorithm.ECDsaP256 || opened.KeySize != 256)
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Persisted authority key must use ECDSA P-256.");
                }
                VerifyPersistedKeySecurity(opened, requireMachineScope, userSid);
                CtsPilotAuthoritySigner signer = new CtsPilotAuthoritySigner(opened, keyName, requireMachineScope);
                opened = null;
                return signer;
            }
            finally
            {
                if (opened != null) opened.Dispose();
            }
        }

        public static void DeletePersistedSigner(string keyName, bool requireMachineScope)
        {
            ValidateAuthorityKeyName(keyName);
            CngKeyOpenOptions openOptions = requireMachineScope ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
            if (!CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions))
            {
                throw Fail(AuthorityError.KeyMissing, "Persisted authority key not found: " + keyName);
            }

            CngKey opened = null;
            try
            {
                opened = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions);
            }
            catch (CryptographicException ex)
            {
                if (ex.HResult == unchecked((int)0x80090016) || ex.HResult == unchecked((int)0x80090011))
                {
                    throw Fail(AuthorityError.KeyMissing, "Persisted authority key not found: " + keyName);
                }
                throw Fail(AuthorityError.NativeFailure, "CngKey.Open failed for persisted authority key deletion: " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw Fail(AuthorityError.NativeFailure, "Access denied opening persisted authority key for deletion: " + ex.Message);
            }

            try
            {
                opened.Delete();
            }
            finally
            {
                opened.Dispose();
            }
        }

        private static void ValidateCanonicalFieldText(string value, string name)
        {
            if (string.IsNullOrEmpty(value))
            {
                throw Fail(AuthorityError.InvalidInput, "Canonical field is empty: " + name);
            }
            foreach (char c in value)
            {
                if (c == '\n' || c == '\r' || c == '|' || c < 32 || c > 126)
                {
                    throw Fail(AuthorityError.InvalidInput, "Canonical field contains disallowed characters: " + name);
                }
            }
        }

        public static string ValidateUpperHex64(string value, string fieldName)
        {
            ValidateCanonicalFieldText(value, fieldName);
            if (!Regex.IsMatch(value, @"\A[0-9A-F]{64}\z"))
            {
                throw Fail(AuthorityError.InvalidInput, "Field must be 64 uppercase hexadecimal characters: " + fieldName);
            }
            return value;
        }

        public static string BuildCanonicalReconciliation(
            Guid authorizationId,
            Guid storeId,
            Guid hostInstallation,
            Guid supervisorPin,
            Guid run,
            Guid attempt,
            long epoch,
            long frozenSequence,
            string frozenTailHash,
            string evidenceDigest)
        {
            if (authorizationId == Guid.Empty || storeId == Guid.Empty || hostInstallation == Guid.Empty ||
                supervisorPin == Guid.Empty || run == Guid.Empty || attempt == Guid.Empty)
            {
                throw Fail(AuthorityError.InvalidInput, "All reconciliation GUIDs must be non-empty.");
            }
            if (epoch < 1 || frozenSequence < 0)
            {
                throw Fail(AuthorityError.InvalidInput, "Epoch must be >= 1 and FrozenSequence must be >= 0.");
            }
            string tail = ValidateUpperHex64(frozenTailHash, "FrozenTailHash");
            string digest = ValidateUpperHex64(evidenceDigest, "EvidenceDigest");
            string canonical = string.Format(
                CultureInfo.InvariantCulture,
                "CTSR1|ReconcileHostAdmission|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}",
                authorizationId.ToString("N"),
                storeId.ToString("N"),
                hostInstallation.ToString("N"),
                supervisorPin.ToString("N"),
                run.ToString("N"),
                attempt.ToString("N"),
                epoch,
                frozenSequence,
                tail,
                digest);
            return canonical;
        }

        public static bool VerifySignedReconciliation(
            string canonical,
            string publicKeyHex,
            string expectedPublicKeySha256,
            string signatureBase64)
        {
            string expectedKeyHash = ValidateUpperHex64(expectedPublicKeySha256, "ExpectedPublicKeySha256");
            if (string.IsNullOrEmpty(publicKeyHex) || !Regex.IsMatch(publicKeyHex, @"\A04[0-9A-F]{128}\z"))
            {
                throw Fail(AuthorityError.SignatureInvalid, "Authority PublicKeyHex must be 130 uppercase hex characters starting with 04.");
            }
            if (string.IsNullOrEmpty(signatureBase64))
            {
                throw Fail(AuthorityError.SignatureInvalid, "SignatureBase64 is required.");
            }
            byte[] pubBytes = FromHex(publicKeyHex, 65, AuthorityError.SignatureInvalid);
            if (pubBytes[0] != 0x04)
            {
                throw Fail(AuthorityError.SignatureInvalid, "Uncompressed EC point prefix 0x04 is required.");
            }
            string actualKeyHash = Sha256UpperHex(pubBytes);
            if (!StringComparer.Ordinal.Equals(actualKeyHash, expectedKeyHash))
            {
                throw Fail(AuthorityError.SignatureInvalid, "Authority PublicKeyHex SHA-256 does not match ExpectedPublicKeySha256.");
            }

            byte[] sigBytes;
            try
            {
                sigBytes = Convert.FromBase64String(signatureBase64);
            }
            catch (FormatException)
            {
                throw Fail(AuthorityError.SignatureInvalid, "SignatureBase64 is not valid Base64.");
            }
            if (sigBytes.Length != 64)
            {
                throw Fail(AuthorityError.SignatureInvalid, "Signature must be 64 bytes (IEEE P1363 P-256).");
            }

            byte[] x = new byte[32];
            byte[] y = new byte[32];
            Buffer.BlockCopy(pubBytes, 1, x, 0, 32);
            Buffer.BlockCopy(pubBytes, 33, y, 0, 32);

            ECParameters ecParams = new ECParameters();
            ecParams.Curve = ECCurve.NamedCurves.nistP256;
            ecParams.Q = new ECPoint { X = x, Y = y };

            byte[] payload = Encoding.ASCII.GetBytes(canonical);
            try
            {
                using (ECDsa verifier = ECDsa.Create(ecParams))
                {
                    if (!verifier.VerifyData(payload, sigBytes, HashAlgorithmName.SHA256))
                    {
                        throw Fail(AuthorityError.SignatureInvalid, "Reconciliation ECDSA signature verification failed.");
                    }
                }
            }
            catch (AuthorityException)
            {
                throw;
            }
            catch (CryptographicException)
            {
                throw Fail(AuthorityError.SignatureInvalid, "Invalid ECDSA public key or signature.");
            }
            return true;
        }

        private static void GetCurrentUserAndLogonSids(out string userSid, out string logonSid)
        {
            SafeFileHandle token;
            if (!NativeWin32.OpenProcessToken(NativeWin32.GetCurrentProcess(), 8U, out token))
            {
                int err = Marshal.GetLastWin32Error();
                if (token != null) token.Dispose();
                throw Fail(AuthorityError.NativeFailure, "OpenProcessToken failed: " + new Win32Exception(err).Message);
            }
            using (token)
            {
                using (WindowsIdentity identity = new WindowsIdentity(token.DangerousGetHandle()))
                {
                    if (identity.User == null)
                    {
                        throw Fail(AuthorityError.UnsafeAcl, "Current process user SID is unavailable.");
                    }
                    userSid = identity.User.Value;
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
                                if (sidPtr != IntPtr.Zero)
                                {
                                    logonSid = new SecurityIdentifier(sidPtr).Value;
                                }
                            }
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(buf);
                    }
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
                handle,
                objectType,
                NativeWin32.OwnerSecurityInformation | NativeWin32.DaclSecurityInformation,
                out owner,
                out group,
                out dacl,
                out sacl,
                out sdPtr);
            if (err != 0)
            {
                throw Fail(AuthorityError.NativeFailure, "GetSecurityInfo failed with Win32 error " + err + ".");
            }
            try
            {
                uint length = NativeWin32.GetSecurityDescriptorLength(sdPtr);
                if (length == 0 || length > 1048576)
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Invalid security descriptor length.");
                }
                byte[] bytes = new byte[(int)length];
                Marshal.Copy(sdPtr, bytes, 0, bytes.Length);
                try
                {
                    return new RawSecurityDescriptor(bytes, 0);
                }
                catch (ArgumentException)
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Malformed security descriptor.");
                }
            }
            finally
            {
                if (sdPtr != IntPtr.Zero) NativeWin32.LocalFree(sdPtr);
            }
        }

        private static void VerifyRegistryKeySecurity(
            SafeRegistryHandle handle,
            string keyLabel,
            bool requireProtected,
            bool isRootContainer,
            bool requireMachineScope,
            string userSid)
        {
            RawSecurityDescriptor sd = ReadSecurityDescriptor(handle, NativeWin32.SeRegistryKey);
            if (sd.Owner == null || !IsTrustedTrustee(sd.Owner.Value, requireMachineScope, userSid))
            {
                throw Fail(AuthorityError.UnsafeAcl, "Untrusted registry key owner on " + keyLabel + ".");
            }
            if ((sd.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                sd.DiscretionaryAcl == null || sd.DiscretionaryAcl.Count == 0)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Missing or empty DACL on " + keyLabel + ".");
            }
            if (requireProtected && (sd.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Registry key DACL must have inheritance protection enabled: " + keyLabel + ".");
            }
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                CommonAce common = ace as CommonAce;
                if (common == null || common.IsCallback)
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Unsupported registry ACE on " + keyLabel + ".");
                }
                if (common.AceType != AceType.AccessAllowed)
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Non-allow registry ACE detected on " + keyLabel + ".");
                }
                string sid = common.SecurityIdentifier.Value;
                if (IsTrustedTrustee(sid, requireMachineScope, userSid)) continue;
                if (isRootContainer && sid == CreatorOwnerSid) continue;

                uint mask = unchecked((uint)common.AccessMask);
                if ((mask & NativeWin32.UnsafeRegistryWriteMask) != 0)
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Untrusted trustee has write/control access on " + keyLabel + " (" + sid + ").");
                }
            }
        }

        private static void VerifyNotSymlink(SafeRegistryHandle handle, string keyLabel)
        {
            uint regType = 0;
            uint dataLen = 0;
            int rc = NativeWin32.RegQueryValueExW(handle, "SymbolicLinkValue", IntPtr.Zero, out regType, null, ref dataLen);
            if (rc == NativeWin32.ErrorSuccess || rc == NativeWin32.ErrorMoreData)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Registry symbolic link is not allowed on " + keyLabel + ".");
            }
            if (rc != NativeWin32.ErrorFileNotFound)
            {
                throw Fail(AuthorityError.NativeFailure, "RegQueryValueExW(SymbolicLinkValue) failed on " + keyLabel + ": " + rc);
            }
        }

        private static RegistrySecurity BuildProtectedRegistrySecurity(bool requireMachineScope, string userSid)
        {
            RegistrySecurity sec = new RegistrySecurity();
            SecurityIdentifier admin = new SecurityIdentifier(AdminSid);
            SecurityIdentifier system = new SecurityIdentifier(SystemSid);
            SecurityIdentifier owner = requireMachineScope ? admin : new SecurityIdentifier(userSid);
            sec.SetOwner(owner);
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new RegistryAccessRule(
                system,
                RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            sec.AddAccessRule(new RegistryAccessRule(
                admin,
                RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            if (!requireMachineScope)
            {
                sec.AddAccessRule(new RegistryAccessRule(
                    new SecurityIdentifier(userSid),
                    RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }
            return sec;
        }

        private static MutexSecurity BuildProtectedMutexSecurity(bool requireMachineScope, string userSid)
        {
            MutexSecurity sec = new MutexSecurity();
            SecurityIdentifier admin = new SecurityIdentifier(AdminSid);
            SecurityIdentifier system = new SecurityIdentifier(SystemSid);
            SecurityIdentifier owner = requireMachineScope ? admin : new SecurityIdentifier(userSid);
            sec.SetOwner(owner);
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new MutexAccessRule(system, MutexRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new MutexAccessRule(admin, MutexRights.FullControl, AccessControlType.Allow));
            if (!requireMachineScope)
            {
                sec.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(userSid), MutexRights.FullControl, AccessControlType.Allow));
            }
            return sec;
        }

        private static void VerifyMutexSecurity(SafeWaitHandle handle, bool requireMachineScope, string userSid, string logonSid)
        {
            RawSecurityDescriptor sd = ReadSecurityDescriptor(handle, NativeWin32.SeKernelObject);
            if (sd.Owner == null || !IsTrustedTrustee(sd.Owner.Value, requireMachineScope, userSid))
            {
                throw Fail(AuthorityError.UnsafeAcl, "Untrusted named mutex owner.");
            }
            if ((sd.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                sd.DiscretionaryAcl == null || sd.DiscretionaryAcl.Count == 0)
            {
                throw Fail(AuthorityError.UnsafeAcl, "Missing or empty named mutex DACL.");
            }
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                CommonAce common = ace as CommonAce;
                if (common == null || common.IsCallback || common.AceType != AceType.AccessAllowed)
                {
                    throw Fail(AuthorityError.UnsafeAcl, "Unsupported named mutex ACE.");
                }
                string sid = common.SecurityIdentifier.Value;
                if (IsTrustedTrustee(sid, requireMachineScope, userSid)) continue;
                if (!requireMachineScope && !string.IsNullOrEmpty(logonSid) && sid == logonSid) continue;
                throw Fail(AuthorityError.UnsafeAcl, "Untrusted trustee in named mutex DACL (" + sid + ").");
            }
        }

        public static string ValidateAnchorPath(string anchorPath, bool requireMachineScope, out string subKeyPath)
        {
            if (string.IsNullOrEmpty(anchorPath))
            {
                throw Fail(AuthorityError.InvalidInput, "RegistryAnchorPath is required.");
            }
            string pattern = requireMachineScope
                ? @"\AHKLM:\\SOFTWARE\\ctsReliability\\Anchor\\[0-9a-f]{32}\z"
                : @"\AHKCU:\\Software\\ctsReliability-Test\\Anchor\\[0-9a-f]{32}\z";
            if (!Regex.IsMatch(anchorPath, pattern, RegexOptions.CultureInvariant))
            {
                throw Fail(AuthorityError.InvalidInput, "RegistryAnchorPath does not match required scope pattern.");
            }
            subKeyPath = anchorPath.Substring(6);
            return anchorPath;
        }

        public static string GetMutexName(string anchorPath, bool requireMachineScope)
        {
            string subKey;
            ValidateAnchorPath(anchorPath, requireMachineScope, out subKey);
            string hash = Sha256LowerHex(Utf8.GetBytes(anchorPath));
            return (requireMachineScope ? "Global\\ctsPilotAnchor-" : "Local\\ctsPilotAnchor-") + hash;
        }

        private static string[] GetAncestorPaths(string subKeyPath)
        {
            string[] parts = subKeyPath.Split('\\');
            if (parts.Length != 4)
            {
                throw Fail(AuthorityError.InvalidInput, "Unexpected anchor subkey depth.");
            }
            return new string[]
            {
                parts[0],
                parts[0] + "\\" + parts[1],
                parts[0] + "\\" + parts[1] + "\\" + parts[2],
                subKeyPath
            };
        }

        private static SafeRegistryHandle OpenAndVerifyKey(
            IntPtr hiveHandle,
            string subKey,
            uint samDesired,
            bool requireProtected,
            bool isRootContainer,
            bool requireMachineScope,
            string userSid)
        {
            SafeRegistryHandle handle;
            int rc = NativeWin32.RegOpenKeyExW(hiveHandle, subKey, NativeWin32.RegOptionOpenLink, samDesired, out handle);
            if (rc != NativeWin32.ErrorSuccess)
            {
                if (handle != null) handle.Dispose();
                if (rc == NativeWin32.ErrorFileNotFound)
                {
                    throw Fail(AuthorityError.KeyMissing, "Registry key not found: " + subKey);
                }
                throw Fail(AuthorityError.NativeFailure, "RegOpenKeyExW failed on " + subKey + ": " + rc);
            }
            try
            {
                VerifyNotSymlink(handle, subKey);
                VerifyRegistryKeySecurity(handle, subKey, requireProtected, isRootContainer, requireMachineScope, userSid);
                SafeRegistryHandle result = handle;
                handle = null;
                return result;
            }
            finally
            {
                if (handle != null) handle.Dispose();
            }
        }

        private static void EnsureProtectedContainer(
            IntPtr hiveHandle,
            string subKey,
            bool requireProtected,
            bool requireMachineScope,
            string userSid)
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
                uint disposition;
                int rc = NativeWin32.RegCreateKeyExW(
                    hiveHandle,
                    subKey,
                    0,
                    null,
                    NativeWin32.RegOptionNonVolatile,
                    NativeWin32.KeyRead64,
                    ref sa,
                    out created,
                    out disposition);
                if (rc != NativeWin32.ErrorSuccess)
                {
                    if (created != null) created.Dispose();
                    throw Fail(AuthorityError.NativeFailure, "RegCreateKeyExW failed on container " + subKey + ": " + rc);
                }
                created.Dispose();
            }
            finally
            {
                pin.Free();
            }
            using (SafeRegistryHandle verified = OpenAndVerifyKey(
                hiveHandle, subKey, NativeWin32.KeyRead64, requireProtected, false, requireMachineScope, userSid))
            {
            }
        }

        private static void VerifyAncestorChain(
            IntPtr hiveHandle,
            string[] chain,
            bool includeLeaf,
            bool requireMachineScope,
            string userSid)
        {
            for (int i = 0; i < (includeLeaf ? 4 : 3); i++)
            {
                bool isRoot = (i == 0);
                bool requireProtected = (i >= 2);
                using (SafeRegistryHandle h = OpenAndVerifyKey(
                    hiveHandle, chain[i], NativeWin32.KeyRead64, requireProtected, isRoot, requireMachineScope, userSid))
                {
                }
            }
        }

        private static byte[] DpapiProtect(byte[] plainBytes, bool requireMachineScope)
        {
            GCHandle pin = GCHandle.Alloc(plainBytes, GCHandleType.Pinned);
            NativeWin32.DataBlob outBlob = new NativeWin32.DataBlob();
            try
            {
                NativeWin32.DataBlob inBlob = new NativeWin32.DataBlob();
                inBlob.cbData = plainBytes.Length;
                inBlob.pbData = pin.AddrOfPinnedObject();
                uint flags = NativeWin32.CryptProtectUiForbidden | (requireMachineScope ? NativeWin32.CryptProtectLocalMachine : 0U);
                if (!NativeWin32.CryptProtectData(ref inBlob, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, flags, out outBlob))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw Fail(AuthorityError.NativeFailure, "CryptProtectData failed: " + new Win32Exception(err).Message);
                }
                byte[] result = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
                return result;
            }
            finally
            {
                pin.Free();
                if (outBlob.pbData != IntPtr.Zero) NativeWin32.LocalFree(outBlob.pbData);
            }
        }

        private static byte[] DpapiUnprotect(byte[] cipherBytes)
        {
            GCHandle pin = GCHandle.Alloc(cipherBytes, GCHandleType.Pinned);
            NativeWin32.DataBlob outBlob = new NativeWin32.DataBlob();
            try
            {
                NativeWin32.DataBlob inBlob = new NativeWin32.DataBlob();
                inBlob.cbData = cipherBytes.Length;
                inBlob.pbData = pin.AddrOfPinnedObject();
                if (!NativeWin32.CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, NativeWin32.CryptProtectUiForbidden, out outBlob))
                {
                    throw Fail(AuthorityError.CorruptAnchor, "DPAPI unprotect failed for registry anchor blob.");
                }
                byte[] result = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
                return result;
            }
            finally
            {
                pin.Free();
                if (outBlob.pbData != IntPtr.Zero) NativeWin32.LocalFree(outBlob.pbData);
            }
        }

        private static byte[] ProtectAnchorPayload(Hashtable blob, bool requireMachineScope)
        {
            Hashtable envelope = CopyMap(blob);
            envelope.Remove("BlobSha256");
            string innerJson = Json(envelope);
            envelope["BlobSha256"] = Sha256UpperHex(Utf8.GetBytes(innerJson));
            byte[] plainBytes = Utf8.GetBytes(Json(envelope));
            return DpapiProtect(plainBytes, requireMachineScope);
        }

        private static Hashtable UnprotectAnchorPayload(byte[] cipherBytes, bool requireMachineScope)
        {
            if (cipherBytes == null || cipherBytes.Length == 0 || cipherBytes.Length > MaxBlobBytes)
            {
                throw Fail(AuthorityError.CorruptAnchor, "Anchor blob is missing or exceeds size bounds.");
            }
            byte[] plainBytes = DpapiUnprotect(cipherBytes);
            Hashtable parsed;
            try
            {
                string jsonText = Utf8.GetString(plainBytes);
                parsed = ReadJson(jsonText) as Hashtable;
                if (parsed == null || Json(parsed) != jsonText)
                {
                    throw Fail(AuthorityError.CorruptAnchor, "Anchor blob JSON is non-canonical.");
                }
            }
            catch (AuthorityException)
            {
                throw;
            }
            catch
            {
                throw Fail(AuthorityError.CorruptAnchor, "Anchor blob JSON could not be parsed.");
            }
            string storedHash = parsed["BlobSha256"] as string;
            if (string.IsNullOrEmpty(storedHash) || !Regex.IsMatch(storedHash, @"\A[0-9A-F]{64}\z"))
            {
                throw Fail(AuthorityError.CorruptAnchor, "Anchor blob digest is missing or malformed.");
            }
            Hashtable check = CopyMap(parsed);
            check.Remove("BlobSha256");
            string expectedHash = Sha256UpperHex(Utf8.GetBytes(Json(check)));
            if (!StringComparer.Ordinal.Equals(storedHash, expectedHash))
            {
                throw Fail(AuthorityError.CorruptAnchor, "Anchor blob internal SHA-256 verification failed.");
            }
            return parsed;
        }

        private static byte[] ReadAnchorValueBytes(SafeRegistryHandle leafHandle)
        {
            uint regType = 0;
            uint dataLen = 0;
            int rc = NativeWin32.RegQueryValueExW(leafHandle, AnchorValueName, IntPtr.Zero, out regType, null, ref dataLen);
            if (rc == NativeWin32.ErrorFileNotFound)
            {
                throw Fail(AuthorityError.KeyMissing, "Registry anchor value is missing.");
            }
            if (rc != NativeWin32.ErrorSuccess && rc != NativeWin32.ErrorMoreData)
            {
                throw Fail(AuthorityError.NativeFailure, "RegQueryValueExW length query failed: " + rc);
            }
            if (regType != NativeWin32.RegBinary || dataLen == 0 || dataLen > MaxBlobBytes)
            {
                throw Fail(AuthorityError.CorruptAnchor, "Registry anchor value has invalid type or size.");
            }
            byte[] data = new byte[(int)dataLen];
            uint actualLen = dataLen;
            rc = NativeWin32.RegQueryValueExW(leafHandle, AnchorValueName, IntPtr.Zero, out regType, data, ref actualLen);
            if (rc != NativeWin32.ErrorSuccess || regType != NativeWin32.RegBinary || actualLen != dataLen)
            {
                throw Fail(AuthorityError.CorruptAnchor, "Registry anchor value read failed.");
            }
            return data;
        }

        private static void WriteAndVerifyAnchorValue(SafeRegistryHandle leafHandle, Hashtable blob, bool requireMachineScope)
        {
            byte[] protectedBytes = ProtectAnchorPayload(blob, requireMachineScope);
            int rc = NativeWin32.RegSetValueExW(leafHandle, AnchorValueName, 0, NativeWin32.RegBinary, protectedBytes, protectedBytes.Length);
            if (rc != NativeWin32.ErrorSuccess)
            {
                throw Fail(AuthorityError.NativeFailure, "RegSetValueExW failed: " + rc);
            }
            rc = NativeWin32.RegFlushKey(leafHandle);
            if (rc != NativeWin32.ErrorSuccess)
            {
                throw Fail(AuthorityError.NativeFailure, "RegFlushKey failed: " + rc);
            }
            byte[] readBackBytes = ReadAnchorValueBytes(leafHandle);
            if (readBackBytes.Length != protectedBytes.Length)
            {
                throw Fail(AuthorityError.CorruptAnchor, "Registry anchor readback length mismatch.");
            }
            for (int i = 0; i < protectedBytes.Length; i++)
            {
                if (readBackBytes[i] != protectedBytes[i])
                {
                    throw Fail(AuthorityError.CorruptAnchor, "Registry anchor readback byte mismatch.");
                }
            }
            Hashtable readBackBlob = UnprotectAnchorPayload(readBackBytes, requireMachineScope);
            string expectedJson = Json(blob);
            Hashtable check = CopyMap(readBackBlob);
            check.Remove("BlobSha256");
            Hashtable expectedNoHash = CopyMap(blob);
            expectedNoHash.Remove("BlobSha256");
            if (Json(check) != Json(expectedNoHash))
            {
                throw Fail(AuthorityError.CorruptAnchor, "Registry anchor readback content mismatch.");
            }
        }

        public static void CreateAnchorExclusive(string anchorPath, bool requireMachineScope, Hashtable initialBlob)
        {
            string subKey;
            ValidateAnchorPath(anchorPath, requireMachineScope, out subKey);
            string[] chain = GetAncestorPaths(subKey);
            IntPtr hive = requireMachineScope ? NativeWin32.HkeyLocalMachine : NativeWin32.HkeyCurrentUser;
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);

            using (SafeRegistryHandle rootHandle = OpenAndVerifyKey(
                hive, chain[0], NativeWin32.KeyRead64, false, true, requireMachineScope, userSid))
            {
            }
            EnsureProtectedContainer(hive, chain[1], false, requireMachineScope, userSid);
            EnsureProtectedContainer(hive, chain[2], true, requireMachineScope, userSid);
            VerifyAncestorChain(hive, chain, false, requireMachineScope, userSid);

            RegistrySecurity leafSec = BuildProtectedRegistrySecurity(requireMachineScope, userSid);
            byte[] sdBytes = leafSec.GetSecurityDescriptorBinaryForm();
            GCHandle pin = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
            try
            {
                NativeWin32.SecurityAttributes sa = new NativeWin32.SecurityAttributes();
                sa.nLength = Marshal.SizeOf(typeof(NativeWin32.SecurityAttributes));
                sa.lpSecurityDescriptor = pin.AddrOfPinnedObject();
                sa.bInheritHandle = 0;

                SafeRegistryHandle leafHandle;
                uint disposition;
                int rc = NativeWin32.RegCreateKeyExW(
                    hive,
                    chain[3],
                    0,
                    null,
                    NativeWin32.RegOptionNonVolatile,
                    NativeWin32.KeyReadWrite64,
                    ref sa,
                    out leafHandle,
                    out disposition);
                if (rc != NativeWin32.ErrorSuccess)
                {
                    if (leafHandle != null) leafHandle.Dispose();
                    throw Fail(AuthorityError.NativeFailure, "RegCreateKeyExW failed on anchor leaf: " + rc);
                }
                using (leafHandle)
                {
                    if (disposition != NativeWin32.RegCreatedNewKey)
                    {
                        throw Fail(AuthorityError.KeyExists, "Registry anchor key already exists and was not modified.");
                    }
                    VerifyNotSymlink(leafHandle, chain[3]);
                    VerifyRegistryKeySecurity(leafHandle, chain[3], true, false, requireMachineScope, userSid);
                    WriteAndVerifyAnchorValue(leafHandle, initialBlob, requireMachineScope);
                }
            }
            finally
            {
                pin.Free();
            }
        }

        public static Hashtable ReadAnchor(string anchorPath, bool requireMachineScope)
        {
            string subKey;
            ValidateAnchorPath(anchorPath, requireMachineScope, out subKey);
            string[] chain = GetAncestorPaths(subKey);
            IntPtr hive = requireMachineScope ? NativeWin32.HkeyLocalMachine : NativeWin32.HkeyCurrentUser;
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);

            VerifyAncestorChain(hive, chain, false, requireMachineScope, userSid);
            using (SafeRegistryHandle leafHandle = OpenAndVerifyKey(
                hive, chain[3], NativeWin32.KeyRead64, true, false, requireMachineScope, userSid))
            {
                byte[] bytes = ReadAnchorValueBytes(leafHandle);
                return UnprotectAnchorPayload(bytes, requireMachineScope);
            }
        }

        public static void WriteAnchor(string anchorPath, bool requireMachineScope, Hashtable blob)
        {
            string subKey;
            ValidateAnchorPath(anchorPath, requireMachineScope, out subKey);
            string[] chain = GetAncestorPaths(subKey);
            IntPtr hive = requireMachineScope ? NativeWin32.HkeyLocalMachine : NativeWin32.HkeyCurrentUser;
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);

            VerifyAncestorChain(hive, chain, false, requireMachineScope, userSid);
            using (SafeRegistryHandle leafHandle = OpenAndVerifyKey(
                hive, chain[3], NativeWin32.KeyReadWrite64, true, false, requireMachineScope, userSid))
            {
                WriteAndVerifyAnchorValue(leafHandle, blob, requireMachineScope);
            }
        }

        public static Mutex AcquireAnchorMutex(string anchorPath, bool requireMachineScope, int timeoutMs)
        {
            string mutexName = GetMutexName(anchorPath, requireMachineScope);
            string userSid, logonSid;
            GetCurrentUserAndLogonSids(out userSid, out logonSid);
            MutexSecurity sec = BuildProtectedMutexSecurity(requireMachineScope, userSid);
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
                    throw Fail(AuthorityError.NativeFailure, "CreateMutexW failed: " + new Win32Exception(lastErr).Message);
                }
                if (lastErr == NativeWin32.ErrorAlreadyExists)
                {
                    try
                    {
                        VerifyMutexSecurity(handle, requireMachineScope, userSid, logonSid);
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
                        throw Fail(AuthorityError.LockTimeout, "Timed out waiting for authority anchor mutex.");
                    }
                    ownsMutex = true;
                }
                catch (AbandonedMutexException)
                {
                    try
                    {
                        mutex.ReleaseMutex();
                    }
                    catch
                    {
                    }
                    throw Fail(AuthorityError.MutexAbandoned, "Authority anchor mutex was abandoned; anchor state is uncertain.");
                }
                Mutex acquired = mutex;
                mutex = null;
                ownsMutex = false;
                return acquired;
            }
            finally
            {
                pin.Free();
                if (mutex != null)
                {
                    if (ownsMutex)
                    {
                        try { mutex.ReleaseMutex(); } catch { }
                    }
                    mutex.Dispose();
                }
            }
        }

        public static string CanonicalJson(object value)
        {
            return Json(value);
        }

        private static Hashtable CopyMap(Hashtable h)
        {
            return (Hashtable)ReadJson(Json(h));
        }

        private static string Json(object value)
        {
            StringBuilder b = new StringBuilder();
            Encode(b, value, 0);
            return b.ToString();
        }

        private static void Quoted(StringBuilder b, string value)
        {
            b.Append('"');
            foreach (char c in value)
            {
                if (c == '"' || c == '\\') { b.Append('\\'); b.Append(c); }
                else if (c < 32 || c > 126) { b.Append("\\u"); b.Append(((int)c).ToString("X4", CultureInfo.InvariantCulture)); }
                else b.Append(c);
            }
            b.Append('"');
        }

        private static void Encode(StringBuilder b, object value, int depth)
        {
            if (depth > 16) throw Fail(AuthorityError.InvalidInput, "JSON nesting depth exceeded.");
            if (value == null) b.Append("null");
            else if (value is string) Quoted(b, (string)value);
            else if (value is bool) b.Append((bool)value ? "true" : "false");
            else if (value is long || value is int) b.Append(Convert.ToString(value, CultureInfo.InvariantCulture));
            else if (value is Hashtable)
            {
                Hashtable h = (Hashtable)value;
                List<string> keys = new List<string>();
                foreach (object k in h.Keys)
                {
                    string s = k as string;
                    if (s == null) throw Fail(AuthorityError.InvalidInput, "Hashtable keys must be strings.");
                    keys.Add(s);
                }
                keys.Sort(StringComparer.Ordinal);
                b.Append('{');
                bool first = true;
                foreach (string k in keys)
                {
                    if (!first) b.Append(',');
                    first = false;
                    Quoted(b, k);
                    b.Append(':');
                    Encode(b, h[k], depth + 1);
                }
                b.Append('}');
            }
            else if (value is IList)
            {
                b.Append('[');
                bool first = true;
                foreach (object item in (IList)value)
                {
                    if (!first) b.Append(',');
                    first = false;
                    Encode(b, item, depth + 1);
                }
                b.Append(']');
            }
            else
            {
                throw Fail(AuthorityError.InvalidInput, "Unsupported type in canonical JSON.");
            }
        }

        private static object ReadJson(string text)
        {
            Parser p = new Parser(text);
            object result = p.Value(0);
            if (p.At != text.Length) throw Fail(AuthorityError.CorruptAnchor, "Trailing data in JSON.");
            return result;
        }

        private sealed class Parser
        {
            private readonly string Text;
            internal int At;
            internal Parser(string text) { Text = text; }
            private char Take()
            {
                if (At >= Text.Length) throw Fail(AuthorityError.CorruptAnchor, "Unexpected end of JSON.");
                return Text[At++];
            }
            internal object Value(int depth)
            {
                if (depth > 16 || At >= Text.Length) throw Fail(AuthorityError.CorruptAnchor, "Invalid JSON.");
                char c = Text[At];
                if (c == '"') return String();
                if (c == '{')
                {
                    At++;
                    Hashtable h = new Hashtable(StringComparer.Ordinal);
                    if (At < Text.Length && Text[At] == '}') { At++; return h; }
                    while (true)
                    {
                        string key = String();
                        if (h.ContainsKey(key) || Take() != ':') throw Fail(AuthorityError.CorruptAnchor, "Malformed JSON object.");
                        h.Add(key, Value(depth + 1));
                        c = Take();
                        if (c == '}') return h;
                        if (c != ',') throw Fail(AuthorityError.CorruptAnchor, "Expected comma in JSON object.");
                    }
                }
                if (c == '[')
                {
                    At++;
                    List<object> a = new List<object>();
                    if (At < Text.Length && Text[At] == ']') { At++; return a.ToArray(); }
                    while (true)
                    {
                        if (a.Count >= 256) throw Fail(AuthorityError.CorruptAnchor, "JSON array too large.");
                        a.Add(Value(depth + 1));
                        c = Take();
                        if (c == ']') return a.ToArray();
                        if (c != ',') throw Fail(AuthorityError.CorruptAnchor, "Expected comma in JSON array.");
                    }
                }
                string[] literals = new string[] { "true", "false", "null" };
                foreach (string literal in literals)
                {
                    if (At + literal.Length <= Text.Length &&
                        string.CompareOrdinal(Text, At, literal, 0, literal.Length) == 0)
                    {
                        At += literal.Length;
                        return literal == "null" ? null : (object)(literal == "true");
                    }
                }
                int start = At;
                if (c == '-') At++;
                while (At < Text.Length && Text[At] >= '0' && Text[At] <= '9') At++;
                long number;
                if (At <= start || !long.TryParse(Text.Substring(start, At - start), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number))
                {
                    throw Fail(AuthorityError.CorruptAnchor, "Invalid JSON number.");
                }
                return number;
            }
            private string String()
            {
                if (Take() != '"') throw Fail(AuthorityError.CorruptAnchor, "Expected quote.");
                StringBuilder b = new StringBuilder();
                while (true)
                {
                    char c = Take();
                    if (c == '"') return b.ToString();
                    if (c < 32) throw Fail(AuthorityError.CorruptAnchor, "Control char in JSON string.");
                    if (c == '\\')
                    {
                        c = Take();
                        if (c == 'u')
                        {
                            if (At + 4 > Text.Length) throw Fail(AuthorityError.CorruptAnchor, "Truncated unicode escape.");
                            ushort n;
                            if (!ushort.TryParse(Text.Substring(At, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out n))
                            {
                                throw Fail(AuthorityError.CorruptAnchor, "Invalid unicode escape.");
                            }
                            At += 4;
                            c = (char)n;
                        }
                        else if (c != '"' && c != '\\')
                        {
                            throw Fail(AuthorityError.CorruptAnchor, "Unsupported JSON escape.");
                        }
                    }
                    b.Append(c);
                    if (b.Length > 65536) throw Fail(AuthorityError.CorruptAnchor, "JSON string too long.");
                }
            }
        }
    }
}
'@

    try {
        Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
    }
    catch {
        $record = New-Object System.Management.Automation.ErrorRecord(
            $_.Exception,
            'PilotHostAdmissionAuthorityInteropUnavailable',
            [System.Management.Automation.ErrorCategory]::NotImplemented,
            $null
        )
        $PSCmdlet.ThrowTerminatingError($record)
    }
}

function New-CtsPilotHostAdmissionAuthorityError {
    param(
        [Parameter(Mandatory)][string]$Code,
        [string]$Message
    )
    $msg = if ([string]::IsNullOrEmpty($Message)) { $Code } else { "$Code`: $Message" }
    [System.Management.Automation.ErrorRecord]::new(
        [System.InvalidOperationException]::new($msg),
        $Code,
        [System.Management.Automation.ErrorCategory]::InvalidOperation,
        $null
    )
}

function Get-CtsPilotHostAdmissionAuthorityFailure {
    param([System.Exception]$Exception)
    $current = $Exception
    while ($null -ne $current) {
        if ($current.GetType().FullName -eq 'Cts.Pilot.HostAdmission.Authority.AuthorityException') {
            return @{ Code = $current.Code; Message = $current.Message }
        }
        if ($current.GetType().FullName -eq 'Cts.Pilot.HostAdmission.AdmissionException') {
            $code = $current.Code
            if ($code -ceq 'PilotHostAdmissionAnchorMismatch') {
                $code = 'PilotHostAdmissionAuthorityAnchorMismatch'
            }
            return @{ Code = $code; Message = $current.Message }
        }
        $current = $current.InnerException
    }
    return @{ Code = 'PilotHostAdmissionAuthorityNativeFailure'; Message = $Exception.Message }
}

function Throw-CtsPilotHostAdmissionAuthorityException {
    param(
        [Parameter(Mandatory)][System.Management.Automation.PSCmdlet]$Cmdlet,
        [Parameter(Mandatory)]$ErrorRecordOrException
    )
    if ($ErrorRecordOrException -is [System.Management.Automation.ErrorRecord]) {
        $fqid = ($ErrorRecordOrException.FullyQualifiedErrorId -split ',')[0]
        if ($fqid -like 'PilotHostAdmissionAuthority*') {
            $Cmdlet.ThrowTerminatingError((New-CtsPilotHostAdmissionAuthorityError $fqid $ErrorRecordOrException.Exception.Message))
        }
        if ($fqid -ceq 'PilotHostAdmissionAnchorMismatch') {
            $Cmdlet.ThrowTerminatingError((New-CtsPilotHostAdmissionAuthorityError 'PilotHostAdmissionAuthorityAnchorMismatch' $ErrorRecordOrException.Exception.Message))
        }
        if ($fqid -like 'PilotHostAdmission*') {
            $Cmdlet.ThrowTerminatingError((New-CtsPilotHostAdmissionAuthorityError $fqid $ErrorRecordOrException.Exception.Message))
        }
        $info = Get-CtsPilotHostAdmissionAuthorityFailure $ErrorRecordOrException.Exception
        $Cmdlet.ThrowTerminatingError((New-CtsPilotHostAdmissionAuthorityError $info.Code $info.Message))
    }
    $info = Get-CtsPilotHostAdmissionAuthorityFailure $ErrorRecordOrException
    $Cmdlet.ThrowTerminatingError((New-CtsPilotHostAdmissionAuthorityError $info.Code $info.Message))
}

function Assert-CtsPilotStoreFunctionsLoaded {
    foreach ($fn in @(
        'Initialize-CtsPilotHostAdmissionEngine',
        'Open-CtsPilotHostAdmissionStore',
        'Start-CtsPilotHostAdmissionAttempt',
        'New-CtsPilotHostLaunchReservation',
        'Use-CtsPilotHostLaunchReservation',
        'Add-CtsPilotHostAdmissionObservation',
        'Get-CtsPilotHostAdmissionReconciliation',
        'Resolve-CtsPilotHostAdmissionReconciliation'
    )) {
        if (-not (Get-Command -Name $fn -CommandType Function -ErrorAction SilentlyContinue)) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::InvalidInput,
                'PilotHostAdmissionAuthorityInvalidInput',
                "Required store function '$fn' is not loaded."
            )
        }
    }
}

function ConvertTo-CtsPilotNormalizedGuid {
    param(
        [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][string]$FieldName,
        [Cts.Pilot.HostAdmission.Authority.AuthorityError]$ErrorKind = [Cts.Pilot.HostAdmission.Authority.AuthorityError]::InvalidInput
    )
    $code = 'PilotHostAdmissionAuthority' + $ErrorKind.ToString()
    if ($Value -is [guid]) {
        $g = [guid]$Value
        if ($g -eq [guid]::Empty) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new($ErrorKind, $code, "$FieldName cannot be empty.")
        }
        return $g
    }
    if ($Value -is [string]) {
        $parsed = [guid]::Empty
        if (([guid]::TryParseExact($Value, 'D', [ref]$parsed) -or [guid]::TryParseExact($Value, 'N', [ref]$parsed)) -and $parsed -ne [guid]::Empty) {
            return $parsed
        }
    }
    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new($ErrorKind, $code, "$FieldName must be a valid non-empty GUID.")
}

function ConvertTo-CtsPilotEnrollmentReceiptSha256 {
    param([Parameter(Mandatory)][hashtable]$ValidatedEnrollment)

    $e = $ValidatedEnrollment
    $payload = @{
        Version             = [long]$e.Version
        StoreId             = [string]$e.StoreId
        HostInstallation    = [string]$e.HostInstallation
        SupervisorPin       = [string]$e.SupervisorPin
        TrustedRootPath     = [string]$e.TrustedRootPath
        RequireAdminOwner   = [bool]$e.RequireAdminOwner
        StrictVolumeRootAcl = [bool]$e.StrictVolumeRootAcl
        RootReceipt         = @{
            VolumeGuid      = [string]$e.RootReceipt.VolumeGuid
            DirectoryFileId = [string]$e.RootReceipt.DirectoryFileId
        }
        EnrollmentReceipt   = @{
            VolumeGuid      = [string]$e.EnrollmentReceipt.VolumeGuid
            DirectoryFileId = [string]$e.EnrollmentReceipt.DirectoryFileId
            FileId          = [string]$e.EnrollmentReceipt.FileId
        }
        JournalReceipt      = @{
            VolumeGuid      = [string]$e.JournalReceipt.VolumeGuid
            DirectoryFileId = [string]$e.JournalReceipt.DirectoryFileId
            FileId          = [string]$e.JournalReceipt.FileId
        }
        WitnessReceipt      = @{
            VolumeGuid      = [string]$e.WitnessReceipt.VolumeGuid
            DirectoryFileId = [string]$e.WitnessReceipt.DirectoryFileId
            FileId          = [string]$e.WitnessReceipt.FileId
        }
        EnrollmentSha256    = [string]$e.EnrollmentSha256
    }
    $canonical = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::CanonicalJson($payload)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($canonical)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToUpperInvariant())
    } finally {
        $sha.Dispose()
    }
}

function ConvertTo-CtsPilotAuthorityBindingSha256 {
    param(
        [Parameter(Mandatory)][hashtable]$ValidatedEnrollment,
        [Parameter(Mandatory)][string]$EnrollmentReceiptSha256,
        [Parameter(Mandatory)][string]$RegistryAnchorPath,
        [Parameter(Mandatory)][string]$AuthorityPublicKeySha256,
        [Parameter(Mandatory)][bool]$RequireMachineScope,
        [Parameter(Mandatory)][bool]$StrictVolumeRootAcl
    )
    $payload = @{
        Version                  = 1L
        StoreId                  = [string]$ValidatedEnrollment.StoreId
        HostInstallation         = [string]$ValidatedEnrollment.HostInstallation
        SupervisorPin            = [string]$ValidatedEnrollment.SupervisorPin
        EnrollmentSha256         = [string]$ValidatedEnrollment.EnrollmentSha256
        EnrollmentReceiptSha256  = $EnrollmentReceiptSha256
        RegistryAnchorPath       = $RegistryAnchorPath
        AuthorityPublicKeySha256 = $AuthorityPublicKeySha256
        RequireMachineScope      = $RequireMachineScope
        StrictVolumeRootAcl      = $StrictVolumeRootAcl
    }
    $canonical = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::CanonicalJson($payload)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($canonical)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToUpperInvariant())
    } finally {
        $sha.Dispose()
    }
}

function Test-CtsPilotAuthorityBindingStructure {
    param([Parameter(Mandatory)][hashtable]$Binding)

    $requiredKeys = @(
        'Version', 'StoreEnrollment', 'EnrollmentReceiptSha256',
        'RegistryAnchorPath', 'AuthorityPublicKeySha256',
        'RequireMachineScope', 'StrictVolumeRootAcl', 'AuthorityBindingSha256'
    )
    foreach ($k in $requiredKeys) {
        if (-not $Binding.ContainsKey($k)) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                'PilotHostAdmissionAuthorityBindingMismatch',
                "Binding is missing required field '$k'."
            )
        }
    }
    if ($Binding.Version -isnot [long] -and $Binding.Version -isnot [int]) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
            'PilotHostAdmissionAuthorityBindingMismatch',
            'Binding Version must be 1.'
        )
    }
    if ([long]$Binding.Version -ne 1L -or
        $Binding.StoreEnrollment -isnot [hashtable] -or
        $Binding.RequireMachineScope -isnot [bool] -or
        $Binding.StrictVolumeRootAcl -isnot [bool] -or
        $Binding.RegistryAnchorPath -isnot [string] -or
        $Binding.AuthorityPublicKeySha256 -isnot [string] -or
        $Binding.EnrollmentReceiptSha256 -isnot [string] -or
        $Binding.AuthorityBindingSha256 -isnot [string]) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
            'PilotHostAdmissionAuthorityBindingMismatch',
            'Binding contains invalid field types.'
        )
    }

    $e = [Cts.Pilot.HostAdmission.Engine]::Enrollment($Binding.StoreEnrollment)
    $reqMachine = [bool]$Binding.RequireMachineScope
    $strictAcl = [bool]$Binding.StrictVolumeRootAcl
    if ($reqMachine -and -not [bool]$e.RequireAdminOwner) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
            'PilotHostAdmissionAuthorityBindingMismatch',
            'Machine-scoped authority anchor requires RequireAdminOwner on the store enrollment.'
        )
    }
    if ([bool]$e.StrictVolumeRootAcl -and -not $strictAcl) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
            'PilotHostAdmissionAuthorityBindingMismatch',
            'StrictVolumeRootAcl cannot be downgraded from the store enrollment.'
        )
    }

    $subKey = $null
    $null = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateAnchorPath($Binding.RegistryAnchorPath, $reqMachine, [ref]$subKey)
    $pubHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($Binding.AuthorityPublicKeySha256, 'AuthorityPublicKeySha256')
    $receiptHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($Binding.EnrollmentReceiptSha256, 'EnrollmentReceiptSha256')
    $bindingHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($Binding.AuthorityBindingSha256, 'AuthorityBindingSha256')

    $actualReceiptHash = ConvertTo-CtsPilotEnrollmentReceiptSha256 -ValidatedEnrollment $e
    if ($actualReceiptHash -cne $receiptHash) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
            'PilotHostAdmissionAuthorityBindingMismatch',
            'StoreEnrollment receipts do not match EnrollmentReceiptSha256.'
        )
    }
    $actualBindingHash = ConvertTo-CtsPilotAuthorityBindingSha256 `
        -ValidatedEnrollment $e `
        -EnrollmentReceiptSha256 $actualReceiptHash `
        -RegistryAnchorPath $Binding.RegistryAnchorPath `
        -AuthorityPublicKeySha256 $pubHash `
        -RequireMachineScope $reqMachine `
        -StrictVolumeRootAcl $strictAcl
    if ($actualBindingHash -cne $bindingHash) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
            'PilotHostAdmissionAuthorityBindingMismatch',
            'Binding fields do not match AuthorityBindingSha256.'
        )
    }

    $bindingKeyName = $null
    if ($Binding.ContainsKey('AuthorityKeyName') -and $null -ne $Binding.AuthorityKeyName) {
        if ($Binding.AuthorityKeyName -isnot [string]) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                'PilotHostAdmissionAuthorityBindingMismatch',
                'Binding AuthorityKeyName must be a string.'
            )
        }
        if (-not [string]::IsNullOrEmpty($Binding.AuthorityKeyName)) {
            $bindingKeyName = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateAuthorityKeyName($Binding.AuthorityKeyName)
        }
    }

    return @{
        Enrollment               = $e
        EnrollmentReceiptSha256  = $actualReceiptHash
        AuthorityBindingSha256   = $actualBindingHash
        RegistryAnchorPath       = [string]$Binding.RegistryAnchorPath
        AuthorityPublicKeySha256 = $pubHash
        RequireMachineScope      = $reqMachine
        StrictVolumeRootAcl      = $strictAcl
        RequireAdminOwner        = [bool]$e.RequireAdminOwner
        AuthorityKeyName         = $bindingKeyName
    }
}

function Assert-CtsPilotAnchorMatchesBinding {
    param(
        [Parameter(Mandatory)][hashtable]$AnchorBlob,
        [Parameter(Mandatory)][hashtable]$VerifiedBinding
    )
    foreach ($req in @(
        'Version', 'StoreId', 'HostInstallation', 'SupervisorPin',
        'AuthorityPublicKeySha256', 'EnrollmentReceiptSha256', 'AuthorityBindingSha256',
        'RequireMachineScope', 'StrictVolumeRootAcl', 'Sequence', 'TailHash', 'Pending'
    )) {
        if (-not $AnchorBlob.ContainsKey($req)) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                'PilotHostAdmissionAuthorityCorruptAnchor',
                "Registry anchor blob is missing field '$req'."
            )
        }
    }

    if ($AnchorBlob.Version -isnot [long] -or [long]$AnchorBlob.Version -ne 1L -or
        $AnchorBlob.Sequence -isnot [long] -or [long]$AnchorBlob.Sequence -lt 0L -or
        $AnchorBlob.TailHash -isnot [string] -or $AnchorBlob.TailHash -cnotmatch '\A[0-9A-F]{64}\z' -or
        $AnchorBlob.RequireMachineScope -isnot [bool] -or
        $AnchorBlob.StrictVolumeRootAcl -isnot [bool]) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
            'PilotHostAdmissionAuthorityCorruptAnchor',
            'Registry anchor blob contains malformed header fields.'
        )
    }

    $e = $VerifiedBinding.Enrollment
    if ($AnchorBlob.StoreId -cne $e.StoreId -or
        $AnchorBlob.HostInstallation -cne $e.HostInstallation -or
        $AnchorBlob.SupervisorPin -cne $e.SupervisorPin -or
        $AnchorBlob.AuthorityPublicKeySha256 -cne $VerifiedBinding.AuthorityPublicKeySha256 -or
        $AnchorBlob.EnrollmentReceiptSha256 -cne $VerifiedBinding.EnrollmentReceiptSha256 -or
        $AnchorBlob.AuthorityBindingSha256 -cne $VerifiedBinding.AuthorityBindingSha256 -or
        [bool]$AnchorBlob.RequireMachineScope -ne [bool]$VerifiedBinding.RequireMachineScope -or
        [bool]$AnchorBlob.StrictVolumeRootAcl -ne [bool]$VerifiedBinding.StrictVolumeRootAcl) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
            'PilotHostAdmissionAuthorityBindingMismatch',
            'Registry anchor state does not match the caller StoreEnrollment binding.'
        )
    }

    $anchorKeyName = if ($AnchorBlob.ContainsKey('AuthorityKeyName') -and $null -ne $AnchorBlob.AuthorityKeyName) { [string]$AnchorBlob.AuthorityKeyName } else { '' }
    $bindingKeyName = if ($VerifiedBinding.ContainsKey('AuthorityKeyName') -and $null -ne $VerifiedBinding.AuthorityKeyName) { [string]$VerifiedBinding.AuthorityKeyName } else { '' }
    if ($anchorKeyName -cne $bindingKeyName) {
        throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
            [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
            'PilotHostAdmissionAuthorityBindingMismatch',
            'Registry anchor AuthorityKeyName does not match the caller binding.'
        )
    }

    if ($null -ne $AnchorBlob.Pending) {
        if ($AnchorBlob.Pending -isnot [hashtable]) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                'PilotHostAdmissionAuthorityCorruptAnchor',
                'Registry anchor Pending field is malformed.'
            )
        }
        $p = $AnchorBlob.Pending
        if (-not $p.ContainsKey('Operation') -or $p.Operation -isnot [string] -or
            -not $p.ContainsKey('ExpectedFromSequence') -or $p.ExpectedFromSequence -isnot [long] -or
            [long]$p.ExpectedFromSequence -lt 0L -or
            -not $p.ContainsKey('ExpectedFromHash') -or $p.ExpectedFromHash -isnot [string] -or
            -not $p.ContainsKey('StartedUtc') -or $p.StartedUtc -isnot [string] -or
            $p.ExpectedFromHash -cnotmatch '\A[0-9A-F]{64}\z') {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                'PilotHostAdmissionAuthorityCorruptAnchor',
                'Registry anchor Pending intent object is malformed.'
            )
        }
        if ($p.Operation -ceq 'Reconcile') {
            foreach ($targetGuidKey in @('TargetAuthorizationId', 'TargetRun', 'TargetAttempt')) {
                if (-not $p.ContainsKey($targetGuidKey) -or $p[$targetGuidKey] -isnot [string]) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                        'PilotHostAdmissionAuthorityCorruptAnchor',
                        "Registry anchor Pending Reconcile intent is missing or has invalid '$targetGuidKey'."
                    )
                }
                $null = ConvertTo-CtsPilotNormalizedGuid `
                    -Value $p[$targetGuidKey] `
                    -FieldName $targetGuidKey `
                    -ErrorKind ([Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor)
            }
            if (-not $p.ContainsKey('TargetEpoch') -or $p.TargetEpoch -isnot [long] -or [long]$p.TargetEpoch -lt 1L -or
                -not $p.ContainsKey('TargetFrozenSequence') -or $p.TargetFrozenSequence -isnot [long] -or
                [long]$p.TargetFrozenSequence -lt 0L -or [long]$p.TargetFrozenSequence -lt [long]$p.ExpectedFromSequence -or
                -not $p.ContainsKey('TargetFrozenTailHash') -or $p.TargetFrozenTailHash -isnot [string] -or
                $p.TargetFrozenTailHash -cnotmatch '\A[0-9A-F]{64}\z' -or
                -not $p.ContainsKey('TargetEvidenceDigest') -or $p.TargetEvidenceDigest -isnot [string] -or
                $p.TargetEvidenceDigest -cnotmatch '\A[0-9A-F]{64}\z') {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                    'PilotHostAdmissionAuthorityCorruptAnchor',
                    'Registry anchor Pending Reconcile target fields are malformed.'
                )
            }
        }
    }
}

function Invoke-CtsPilotWithAnchorMutex {
    param(
        [Parameter(Mandatory)][string]$RegistryAnchorPath,
        [Parameter(Mandatory)][bool]$RequireMachineScope,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock
    )
    $mutex = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::AcquireAnchorMutex(
        $RegistryAnchorPath,
        $RequireMachineScope,
        10000
    )
    try {
        & $ScriptBlock
    }
    finally {
        try { $mutex.ReleaseMutex() } finally { $mutex.Dispose() }
    }
}

function New-CtsPilotAuthoritySigner {
    [CmdletBinding()]
    param()
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        return [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::CreateSigner()
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function New-CtsPilotPersistedAuthoritySigner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$KeyName,
        [bool]$RequireMachineScope = $true
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        return [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::CreatePersistedSigner($KeyName, $RequireMachineScope)
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function Open-CtsPilotPersistedAuthoritySigner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$KeyName,
        [bool]$RequireMachineScope = $true
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        return [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::OpenPersistedSigner($KeyName, $RequireMachineScope)
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function Remove-CtsPilotPersistedAuthoritySigner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$KeyName,
        [bool]$RequireMachineScope = $true
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::DeletePersistedSigner($KeyName, $RequireMachineScope)
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function New-CtsPilotSignedReconciliation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Signer,
        [Parameter(Mandatory)][guid]$AuthorizationId,
        [Parameter(Mandatory)][guid]$StoreId,
        [Parameter(Mandatory)][guid]$HostInstallation,
        [Parameter(Mandatory)][guid]$SupervisorPin,
        [Parameter(Mandatory)][guid]$Run,
        [Parameter(Mandatory)][guid]$Attempt,
        [Parameter(Mandatory)][long]$Epoch,
        [Parameter(Mandatory)][long]$FrozenSequence,
        [Parameter(Mandatory)][string]$FrozenTailHash,
        [Parameter(Mandatory)][string]$EvidenceDigest
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        $signerType = [Cts.Pilot.HostAdmission.Authority.CtsPilotAuthoritySigner]
        if ($null -eq $Signer -or $Signer -isnot $signerType) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::InvalidInput,
                'PilotHostAdmissionAuthorityInvalidInput',
                'Signer must be a CtsPilotAuthoritySigner instance.'
            )
        }
        $canonical = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::BuildCanonicalReconciliation(
            $AuthorizationId, $StoreId, $HostInstallation, $SupervisorPin,
            $Run, $Attempt, $Epoch, $FrozenSequence, $FrozenTailHash, $EvidenceDigest
        )
        $sigBase64 = $Signer.SignCanonicalAscii($canonical)
        return @{
            Purpose                  = 'ReconcileHostAdmission'
            AuthorizationId          = $AuthorizationId.ToString('D')
            StoreId                  = $StoreId.ToString('D')
            HostInstallation         = $HostInstallation.ToString('D')
            SupervisorPin            = $SupervisorPin.ToString('D')
            Run                      = $Run.ToString('D')
            Attempt                  = $Attempt.ToString('D')
            Epoch                    = [long]$Epoch
            FrozenSequence           = [long]$FrozenSequence
            FrozenTailHash           = $FrozenTailHash
            EvidenceDigest           = $EvidenceDigest
            PublicKeyHex             = $Signer.PublicKeyHex
            PublicKeySha256          = $Signer.PublicKeySha256
            SignatureBase64          = $sigBase64
            Algorithm                = $Signer.Algorithm
            CanonicalFormat          = 'CTSR1'
            AuthorityCustodyBoundary = $Signer.KeyCustodyBoundary
        }
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function Test-CtsPilotSignedReconciliation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Authorization,
        [Parameter(Mandatory)][string]$ExpectedPublicKeySha256,
        [Parameter(Mandatory)][guid]$ExpectedStoreId,
        [Parameter(Mandatory)][guid]$ExpectedHostInstallation,
        [Parameter(Mandatory)][guid]$ExpectedSupervisorPin,
        [Parameter(Mandatory)][guid]$ExpectedRun,
        [Parameter(Mandatory)][guid]$ExpectedAttempt,
        [Parameter(Mandatory)][long]$ExpectedEpoch,
        [Parameter(Mandatory)][long]$ExpectedFrozenSequence,
        [Parameter(Mandatory)][string]$ExpectedFrozenTailHash,
        [Parameter(Mandatory)][string]$ExpectedEvidenceDigest
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        $sigErr = [Cts.Pilot.HostAdmission.Authority.AuthorityError]::SignatureInvalid
        foreach ($req in @(
            'Purpose', 'AuthorizationId', 'StoreId', 'HostInstallation', 'SupervisorPin',
            'Run', 'Attempt', 'Epoch', 'FrozenSequence', 'FrozenTailHash', 'EvidenceDigest',
            'PublicKeyHex', 'SignatureBase64'
        )) {
            if (-not $Authorization.ContainsKey($req) -or $null -eq $Authorization[$req]) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    $sigErr, 'PilotHostAdmissionAuthoritySignatureInvalid',
                    "Signed authorization is missing required field '$req'."
                )
            }
        }
        if ($Authorization.Purpose -isnot [string] -or $Authorization.Purpose -cne 'ReconcileHostAdmission') {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $sigErr, 'PilotHostAdmissionAuthoritySignatureInvalid',
                'Authorization Purpose must be ReconcileHostAdmission.'
            )
        }

        $authId = ConvertTo-CtsPilotNormalizedGuid -Value $Authorization.AuthorizationId -FieldName 'AuthorizationId' -ErrorKind $sigErr
        $storeId = ConvertTo-CtsPilotNormalizedGuid -Value $Authorization.StoreId -FieldName 'StoreId' -ErrorKind $sigErr
        $hostId = ConvertTo-CtsPilotNormalizedGuid -Value $Authorization.HostInstallation -FieldName 'HostInstallation' -ErrorKind $sigErr
        $supPin = ConvertTo-CtsPilotNormalizedGuid -Value $Authorization.SupervisorPin -FieldName 'SupervisorPin' -ErrorKind $sigErr
        $runId = ConvertTo-CtsPilotNormalizedGuid -Value $Authorization.Run -FieldName 'Run' -ErrorKind $sigErr
        $attemptId = ConvertTo-CtsPilotNormalizedGuid -Value $Authorization.Attempt -FieldName 'Attempt' -ErrorKind $sigErr

        if (($Authorization.Epoch -isnot [long] -and $Authorization.Epoch -isnot [int]) -or
            ($Authorization.FrozenSequence -isnot [long] -and $Authorization.FrozenSequence -isnot [int])) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $sigErr, 'PilotHostAdmissionAuthoritySignatureInvalid',
                'Authorization Epoch and FrozenSequence must be integers.'
            )
        }
        $epoch = [long]$Authorization.Epoch
        $frozenSeq = [long]$Authorization.FrozenSequence
        if ($Authorization.FrozenTailHash -isnot [string] -or $Authorization.EvidenceDigest -isnot [string] -or
            $Authorization.PublicKeyHex -isnot [string] -or $Authorization.SignatureBase64 -isnot [string]) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $sigErr, 'PilotHostAdmissionAuthoritySignatureInvalid',
                'Authorization hash and signature fields must be strings.'
            )
        }
        $tailHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($Authorization.FrozenTailHash, 'FrozenTailHash')
        $digest = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($Authorization.EvidenceDigest, 'EvidenceDigest')
        $expKeyHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($ExpectedPublicKeySha256, 'ExpectedPublicKeySha256')
        $expTailHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($ExpectedFrozenTailHash, 'ExpectedFrozenTailHash')
        $expDigest = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($ExpectedEvidenceDigest, 'ExpectedEvidenceDigest')

        if ($storeId -ne $ExpectedStoreId -or
            $hostId -ne $ExpectedHostInstallation -or
            $supPin -ne $ExpectedSupervisorPin -or
            $runId -ne $ExpectedRun -or
            $attemptId -ne $ExpectedAttempt -or
            $epoch -ne $ExpectedEpoch -or
            $frozenSeq -ne $ExpectedFrozenSequence -or
            $tailHash -cne $expTailHash -or
            $digest -cne $expDigest) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $sigErr, 'PilotHostAdmissionAuthoritySignatureInvalid',
                'Signed authorization does not match expected reconciliation bindings.'
            )
        }

        if ($Authorization.ContainsKey('PublicKeySha256') -and $null -ne $Authorization.PublicKeySha256) {
            if ($Authorization.PublicKeySha256 -isnot [string] -or $Authorization.PublicKeySha256 -cne $expKeyHash) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    $sigErr, 'PilotHostAdmissionAuthoritySignatureInvalid',
                    'Authorization PublicKeySha256 does not match ExpectedPublicKeySha256.'
                )
            }
        }

        $canonical = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::BuildCanonicalReconciliation(
            $authId, $storeId, $hostId, $supPin, $runId, $attemptId, $epoch, $frozenSeq, $tailHash, $digest
        )
        return [bool][Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::VerifySignedReconciliation(
            $canonical,
            $Authorization.PublicKeyHex,
            $expKeyHash,
            $Authorization.SignatureBase64
        )
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function New-CtsPilotHostAuthorityBinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$StoreEnrollment,
        [Parameter(Mandatory)][string]$AuthorityPublicKeySha256,
        [string]$RegistryAnchorPath,
        [bool]$RequireMachineScope = $true,
        [switch]$StrictVolumeRootAcl,
        [string]$AuthorityKeyName
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        Assert-CtsPilotStoreFunctionsLoaded
        Initialize-CtsPilotHostAdmissionEngine

        $e = [Cts.Pilot.HostAdmission.Engine]::Enrollment($StoreEnrollment)
        $strictAcl = [bool]($StrictVolumeRootAcl.IsPresent -or $e.StrictVolumeRootAcl)
        $requireAdmin = [bool]$e.RequireAdminOwner
        if ($RequireMachineScope -and -not $requireAdmin) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                'PilotHostAdmissionAuthorityBindingMismatch',
                'Machine-scoped authority anchor requires RequireAdminOwner on the store enrollment.'
            )
        }

        $resolvedAuthorityKeyName = $null
        if ($PSBoundParameters.ContainsKey('AuthorityKeyName')) {
            $resolvedAuthorityKeyName = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateAuthorityKeyName($AuthorityKeyName)
        }

        $pubHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($AuthorityPublicKeySha256, 'AuthorityPublicKeySha256')
        $storeIdN = ([guid]$e.StoreId).ToString('N')
        $resolvedAnchorPath = if ([string]::IsNullOrEmpty($RegistryAnchorPath)) {
            if ($RequireMachineScope) { "HKLM:\SOFTWARE\ctsReliability\Anchor\$storeIdN" }
            else { "HKCU:\Software\ctsReliability-Test\Anchor\$storeIdN" }
        }
        else {
            $RegistryAnchorPath
        }
        $subKey = $null
        $null = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateAnchorPath($resolvedAnchorPath, $RequireMachineScope, [ref]$subKey)

        $receiptHash = ConvertTo-CtsPilotEnrollmentReceiptSha256 -ValidatedEnrollment $e
        $bindingHash = ConvertTo-CtsPilotAuthorityBindingSha256 `
            -ValidatedEnrollment $e `
            -EnrollmentReceiptSha256 $receiptHash `
            -RegistryAnchorPath $resolvedAnchorPath `
            -AuthorityPublicKeySha256 $pubHash `
            -RequireMachineScope $RequireMachineScope `
            -StrictVolumeRootAcl $strictAcl

        $enrollmentCopy = [Cts.Pilot.HostAdmission.Engine]::Enrollment($e)

        Invoke-CtsPilotWithAnchorMutex -RegistryAnchorPath $resolvedAnchorPath -RequireMachineScope $RequireMachineScope -ScriptBlock {
            $open = Open-CtsPilotHostAdmissionStore -Enrollment $e -RequireAdminOwner $requireAdmin -StrictVolumeRootAcl:$strictAcl
            if ([long]$open.Sequence -ne 0L -or $open.Disposition -cne 'Idle') {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::AnchorMismatch,
                    'PilotHostAdmissionAuthorityAnchorMismatch',
                    'Authority anchor enrollment requires a fresh Idle store at Genesis sequence 0.'
                )
            }
            $initialBlob = @{
                Version                  = 1L
                StoreId                  = [string]$e.StoreId
                HostInstallation         = [string]$e.HostInstallation
                SupervisorPin            = [string]$e.SupervisorPin
                StoreEnrollment          = $enrollmentCopy
                AuthorityPublicKeySha256 = $pubHash
                EnrollmentReceiptSha256  = $receiptHash
                AuthorityBindingSha256   = $bindingHash
                RequireMachineScope      = $RequireMachineScope
                StrictVolumeRootAcl      = $strictAcl
                AuthorityKeyName         = $resolvedAuthorityKeyName
                AuthorityKeyScope        = $RequireMachineScope
                Sequence                 = [long]$open.Sequence
                TailHash                 = [string]$open.TailHash
                Pending                  = $null
            }
            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::CreateAnchorExclusive(
                $resolvedAnchorPath,
                $RequireMachineScope,
                $initialBlob
            )
        }

        $bindingEnrollmentCopy = [Cts.Pilot.HostAdmission.Engine]::Enrollment($e)
        $liveDebt = if ($null -ne $resolvedAuthorityKeyName) {
            'PrivilegeSeparatedAdminRollback'
        }
        else {
            'PrivilegeSeparatedAdminRollback;EphemeralInMemoryCngKeyCustody'
        }
        return @{
            Version                  = 1L
            StoreEnrollment          = $bindingEnrollmentCopy
            EnrollmentReceiptSha256  = $receiptHash
            RegistryAnchorPath       = $resolvedAnchorPath
            AuthorityPublicKeySha256 = $pubHash
            RequireMachineScope      = $RequireMachineScope
            StrictVolumeRootAcl      = $strictAcl
            AuthorityBindingSha256   = $bindingHash
            AuthorityKeyName         = $resolvedAuthorityKeyName
            AntiRollbackBoundary     = 'LocalDpapiRegistryAnchorWithPendingIntent'
            AuthorityModel           = 'SignedReconciliationWithLocalRegistryAnchor'
            LiveDebt                 = $liveDebt
        }
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function Open-CtsPilotHostAuthorityBinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RegistryAnchorPath,
        [bool]$RequireMachineScope = $true,
        [string]$ExpectedAuthorityPublicKeySha256
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        Assert-CtsPilotStoreFunctionsLoaded
        Initialize-CtsPilotHostAdmissionEngine

        $subKey = $null
        $null = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateAnchorPath($RegistryAnchorPath, $RequireMachineScope, [ref]$subKey)

        $expectedPubHash = $null
        if ($PSBoundParameters.ContainsKey('ExpectedAuthorityPublicKeySha256')) {
            $expectedPubHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64(
                $ExpectedAuthorityPublicKeySha256,
                'ExpectedAuthorityPublicKeySha256'
            )
        }

        return Invoke-CtsPilotWithAnchorMutex -RegistryAnchorPath $RegistryAnchorPath -RequireMachineScope $RequireMachineScope -ScriptBlock {
            $anchor = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ReadAnchor($RegistryAnchorPath, $RequireMachineScope)

            foreach ($req in @(
                'Version', 'StoreId', 'HostInstallation', 'SupervisorPin', 'StoreEnrollment',
                'AuthorityPublicKeySha256', 'EnrollmentReceiptSha256', 'AuthorityBindingSha256',
                'RequireMachineScope', 'StrictVolumeRootAcl', 'Sequence', 'TailHash', 'Pending'
            )) {
                if (-not $anchor.ContainsKey($req)) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                        'PilotHostAdmissionAuthorityCorruptAnchor',
                        "Registry anchor blob is missing field '$req'."
                    )
                }
            }

            if ($anchor.Version -isnot [long] -or [long]$anchor.Version -ne 1L -or
                $anchor.Sequence -isnot [long] -or [long]$anchor.Sequence -lt 0L -or
                $anchor.TailHash -isnot [string] -or $anchor.TailHash -cnotmatch '\A[0-9A-F]{64}\z' -or
                $anchor.RequireMachineScope -isnot [bool] -or
                $anchor.StrictVolumeRootAcl -isnot [bool] -or
                $anchor.StoreEnrollment -isnot [hashtable]) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                    'PilotHostAdmissionAuthorityCorruptAnchor',
                    'Registry anchor blob contains malformed header or StoreEnrollment fields.'
                )
            }

            $e = $null
            try {
                $e = [Cts.Pilot.HostAdmission.Engine]::Enrollment($anchor.StoreEnrollment)
            }
            catch {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                    'PilotHostAdmissionAuthorityCorruptAnchor',
                    'Registry anchor StoreEnrollment failed schema validation.'
                )
            }

            $anchorMachine = [bool]$anchor.RequireMachineScope
            $strictAcl = [bool]$anchor.StrictVolumeRootAcl
            if ($anchorMachine -ne $RequireMachineScope) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                    'PilotHostAdmissionAuthorityBindingMismatch',
                    'Registry anchor RequireMachineScope does not match requested scope.'
                )
            }
            if ($RequireMachineScope -and -not [bool]$e.RequireAdminOwner) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                    'PilotHostAdmissionAuthorityBindingMismatch',
                    'Machine-scoped authority anchor requires RequireAdminOwner on StoreEnrollment.'
                )
            }
            if ([bool]$e.StrictVolumeRootAcl -and -not $strictAcl) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                    'PilotHostAdmissionAuthorityBindingMismatch',
                    'StrictVolumeRootAcl cannot be downgraded from StoreEnrollment.'
                )
            }
            if ($anchor.ContainsKey('AuthorityKeyScope') -and $null -ne $anchor.AuthorityKeyScope) {
                if ($anchor.AuthorityKeyScope -isnot [bool] -or [bool]$anchor.AuthorityKeyScope -ne $RequireMachineScope) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                        'PilotHostAdmissionAuthorityBindingMismatch',
                        'Registry anchor AuthorityKeyScope does not match requested scope.'
                    )
                }
            }

            if ($anchor.StoreId -cne $e.StoreId -or
                $anchor.HostInstallation -cne $e.HostInstallation -or
                $anchor.SupervisorPin -cne $e.SupervisorPin) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                    'PilotHostAdmissionAuthorityBindingMismatch',
                    'Registry anchor identity fields do not match persisted StoreEnrollment.'
                )
            }

            if ($anchor.AuthorityPublicKeySha256 -isnot [string] -or $anchor.AuthorityPublicKeySha256 -cnotmatch '\A[0-9A-F]{64}\z' -or
                $anchor.EnrollmentReceiptSha256 -isnot [string] -or $anchor.EnrollmentReceiptSha256 -cnotmatch '\A[0-9A-F]{64}\z' -or
                $anchor.AuthorityBindingSha256 -isnot [string] -or $anchor.AuthorityBindingSha256 -cnotmatch '\A[0-9A-F]{64}\z') {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                    'PilotHostAdmissionAuthorityCorruptAnchor',
                    'Registry anchor digest fields are malformed.'
                )
            }

            $pubHash = [string]$anchor.AuthorityPublicKeySha256
            $storedReceiptHash = [string]$anchor.EnrollmentReceiptSha256
            $storedBindingHash = [string]$anchor.AuthorityBindingSha256

            $actualReceiptHash = ConvertTo-CtsPilotEnrollmentReceiptSha256 -ValidatedEnrollment $e
            if ($actualReceiptHash -cne $storedReceiptHash) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                    'PilotHostAdmissionAuthorityBindingMismatch',
                    'Persisted StoreEnrollment receipts do not match EnrollmentReceiptSha256.'
                )
            }

            $actualBindingHash = ConvertTo-CtsPilotAuthorityBindingSha256 `
                -ValidatedEnrollment $e `
                -EnrollmentReceiptSha256 $actualReceiptHash `
                -RegistryAnchorPath $RegistryAnchorPath `
                -AuthorityPublicKeySha256 $pubHash `
                -RequireMachineScope $RequireMachineScope `
                -StrictVolumeRootAcl $strictAcl
            if ($actualBindingHash -cne $storedBindingHash) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                    'PilotHostAdmissionAuthorityBindingMismatch',
                    'Registry anchor binding fields do not match AuthorityBindingSha256.'
                )
            }

            if ($null -ne $expectedPubHash -and $pubHash -cne $expectedPubHash) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                    'PilotHostAdmissionAuthorityBindingMismatch',
                    'Registry anchor AuthorityPublicKeySha256 does not match ExpectedAuthorityPublicKeySha256.'
                )
            }

            $authorityKeyName = $null
            if ($anchor.ContainsKey('AuthorityKeyName') -and $null -ne $anchor.AuthorityKeyName) {
                if ($anchor.AuthorityKeyName -isnot [string]) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                        'PilotHostAdmissionAuthorityCorruptAnchor',
                        'Registry anchor AuthorityKeyName must be a string.'
                    )
                }
                if (-not [string]::IsNullOrEmpty($anchor.AuthorityKeyName)) {
                    $authorityKeyName = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateAuthorityKeyName($anchor.AuthorityKeyName)
                    $keyScope = if ($anchor.ContainsKey('AuthorityKeyScope') -and $anchor.AuthorityKeyScope -is [bool]) {
                        [bool]$anchor.AuthorityKeyScope
                    }
                    else {
                        $RequireMachineScope
                    }
                    $persistedSigner = $null
                    try {
                        $persistedSigner = Open-CtsPilotPersistedAuthoritySigner -KeyName $authorityKeyName -RequireMachineScope $keyScope
                        if ($persistedSigner.PublicKeySha256 -cne $pubHash) {
                            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::BindingMismatch,
                                'PilotHostAdmissionAuthorityBindingMismatch',
                                'Persisted CNG authority key SHA-256 does not match anchored AuthorityPublicKeySha256.'
                            )
                        }
                    }
                    finally {
                        if ($null -ne $persistedSigner) { $persistedSigner.Dispose() }
                    }
                }
            }

            $reconstructed = @{
                Version                  = 1L
                StoreEnrollment          = ([Cts.Pilot.HostAdmission.Engine]::Enrollment($e))
                EnrollmentReceiptSha256  = $actualReceiptHash
                RegistryAnchorPath       = $RegistryAnchorPath
                AuthorityPublicKeySha256 = $pubHash
                RequireMachineScope      = $RequireMachineScope
                StrictVolumeRootAcl      = $strictAcl
                AuthorityBindingSha256   = $actualBindingHash
                AuthorityKeyName         = $authorityKeyName
                AntiRollbackBoundary     = 'LocalDpapiRegistryAnchorWithPendingIntent'
                AuthorityModel           = 'SignedReconciliationWithLocalRegistryAnchor'
                LiveDebt                 = $(if ($null -ne $authorityKeyName) { 'PrivilegeSeparatedAdminRollback' } else { 'PrivilegeSeparatedAdminRollback;EphemeralInMemoryCngKeyCustody' })
            }
            $null = Test-CtsPilotAuthorityBindingStructure -Binding $reconstructed
            return $reconstructed
        }
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function Get-CtsPilotAnchoredReconciliationPreview {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Binding
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        Assert-CtsPilotStoreFunctionsLoaded
        Initialize-CtsPilotHostAdmissionEngine

        $verified = Test-CtsPilotAuthorityBindingStructure -Binding $Binding
        return Invoke-CtsPilotWithAnchorMutex -RegistryAnchorPath $verified.RegistryAnchorPath -RequireMachineScope $verified.RequireMachineScope -ScriptBlock {
            $anchor = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ReadAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope)
            Assert-CtsPilotAnchorMatchesBinding -AnchorBlob $anchor -VerifiedBinding $verified

            $e = $verified.Enrollment
            $admin = $verified.RequireAdminOwner
            $strict = $verified.StrictVolumeRootAcl
            $anchorSeq = [long]$anchor.Sequence
            $anchorTail = [string]$anchor.TailHash

            if ($null -ne $anchor.Pending) {
                if ([long]$anchor.Pending.ExpectedFromSequence -ne $anchorSeq -or $anchor.Pending.ExpectedFromHash -cne $anchorTail) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                        'PilotHostAdmissionAuthorityCorruptAnchor',
                        'Registry anchor Pending metadata disagrees with anchor checkpoint.'
                    )
                }
            }

            $preview = $null
            try {
                $preview = Get-CtsPilotHostAdmissionReconciliation `
                    -Enrollment $e `
                    -RequireAdminOwner $admin `
                    -StrictVolumeRootAcl:$strict `
                    -ExpectedMinSequence $anchorSeq `
                    -ExpectedTailHash $anchorTail
            }
            catch {
                $errCode = ($_.FullyQualifiedErrorId -split ',')[0]
                if ($errCode -ceq 'PilotHostAdmissionReconciliationDenied' -and
                    $null -ne $anchor.Pending -and
                    $anchor.Pending.Operation -ceq 'Reconcile') {
                    $openState = Open-CtsPilotHostAdmissionStore `
                        -Enrollment $e `
                        -RequireAdminOwner $admin `
                        -StrictVolumeRootAcl:$strict `
                        -ExpectedMinSequence $anchorSeq `
                        -ExpectedTailHash $anchorTail
                    if ($openState.Disposition -ceq 'Idle' -and
                        [long]$openState.Sequence -eq ([long]$anchor.Pending.TargetFrozenSequence + 1L)) {
                        return @{
                            StoreId                   = [string]$e.StoreId
                            HostInstallation          = [string]$e.HostInstallation
                            SupervisorPin             = [string]$e.SupervisorPin
                            Run                       = [string]$anchor.Pending.TargetRun
                            Attempt                   = [string]$anchor.Pending.TargetAttempt
                            Epoch                     = [long]$anchor.Pending.TargetEpoch
                            FrozenSequence            = [long]$anchor.Pending.TargetFrozenSequence
                            FrozenTailHash            = [string]$anchor.Pending.TargetFrozenTailHash
                            EvidenceDigest            = [string]$anchor.Pending.TargetEvidenceDigest
                            OutstandingLaunches       = @()
                            EligibleForReconciliation = $true
                            TargetAuthorizationId     = [string]$anchor.Pending.TargetAuthorizationId
                            PendingReconcileCommitted = $true
                            AnchorSequence            = $anchorSeq
                            AnchorTailHash            = $anchorTail
                            AnchorPending             = $anchor.Pending
                        }
                    }
                }
                throw
            }

            if ($null -eq $anchor.Pending) {
                if ([long]$preview.FrozenSequence -ne $anchorSeq -or $preview.FrozenTailHash -cne $anchorTail) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::AnchorMismatch,
                        'PilotHostAdmissionAuthorityAnchorMismatch',
                        'Store journal sequence/tail differs from settled registry anchor.'
                    )
                }
            }
            $result = @{}
            foreach ($k in $preview.Keys) { $result[$k] = $preview[$k] }
            $result['AnchorSequence'] = $anchorSeq
            $result['AnchorTailHash'] = $anchorTail
            $result['AnchorPending'] = $anchor.Pending
            return $result
        }
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function Invoke-CtsPilotAnchoredAdmission {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Binding,
        [Parameter(Mandatory)][ValidateSet('Open', 'Preview', 'Start', 'Reserve', 'Use', 'Observe')][string]$Operation,
        [hashtable]$Data,
        [object]$AttemptSession
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        Assert-CtsPilotStoreFunctionsLoaded
        Initialize-CtsPilotHostAdmissionEngine

        $verified = Test-CtsPilotAuthorityBindingStructure -Binding $Binding
        if ($Operation -in @('Start', 'Reserve', 'Use', 'Observe') -and $null -eq $Data) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::InvalidInput,
                'PilotHostAdmissionAuthorityInvalidInput',
                "Operation '$Operation' requires -Data."
            )
        }
        if ($Operation -in @('Reserve', 'Use') -and $null -eq $AttemptSession) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                [Cts.Pilot.HostAdmission.Authority.AuthorityError]::InvalidInput,
                'PilotHostAdmissionAuthorityInvalidInput',
                "Operation '$Operation' requires -AttemptSession."
            )
        }
        if ($Operation -eq 'Start') {
            foreach ($k in @('Run', 'Attempt', 'Epoch', 'ExpectedRoles')) {
                if (-not $Data.ContainsKey($k) -or $null -eq $Data[$k]) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::InvalidInput,
                        'PilotHostAdmissionAuthorityInvalidInput',
                        "Start -Data is missing '$k'."
                    )
                }
            }
        }
        if ($Operation -eq 'Use') {
            foreach ($k in @('Binding', 'Start')) {
                if (-not $Data.ContainsKey($k) -or $null -eq $Data[$k]) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::InvalidInput,
                        'PilotHostAdmissionAuthorityInvalidInput',
                        "Use -Data is missing '$k'."
                    )
                }
            }
        }

        return Invoke-CtsPilotWithAnchorMutex -RegistryAnchorPath $verified.RegistryAnchorPath -RequireMachineScope $verified.RequireMachineScope -ScriptBlock {
            $anchor = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ReadAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope)
            Assert-CtsPilotAnchorMatchesBinding -AnchorBlob $anchor -VerifiedBinding $verified

            if ($null -ne $anchor.Pending) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::PendingUncertain,
                    'PilotHostAdmissionAuthorityPendingUncertain',
                    'Registry anchor has an unresolved Pending intent from a prior interrupted operation; signed reconciliation is required.'
                )
            }

            $e = $verified.Enrollment
            $admin = $verified.RequireAdminOwner
            $strict = $verified.StrictVolumeRootAcl
            $anchorSeq = [long]$anchor.Sequence
            $anchorTail = [string]$anchor.TailHash

            $openState = Open-CtsPilotHostAdmissionStore `
                -Enrollment $e `
                -RequireAdminOwner $admin `
                -StrictVolumeRootAcl:$strict `
                -ExpectedMinSequence $anchorSeq `
                -ExpectedTailHash $anchorTail

            if ([long]$openState.Sequence -ne $anchorSeq -or $openState.TailHash -cne $anchorTail) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::AnchorMismatch,
                    'PilotHostAdmissionAuthorityAnchorMismatch',
                    'Store journal is ahead of or inconsistent with the settled registry anchor.'
                )
            }

            if ($Operation -eq 'Open') {
                $openState['RegistryAnchorPath'] = $verified.RegistryAnchorPath
                $openState['AuthorityAnchorSequence'] = $anchorSeq
                $openState['AuthorityAnchorTailHash'] = $anchorTail
                return $openState
            }
            if ($Operation -eq 'Preview') {
                $previewState = Get-CtsPilotHostAdmissionReconciliation `
                    -Enrollment $e `
                    -RequireAdminOwner $admin `
                    -StrictVolumeRootAcl:$strict `
                    -ExpectedMinSequence $anchorSeq `
                    -ExpectedTailHash $anchorTail
                $previewState['RegistryAnchorPath'] = $verified.RegistryAnchorPath
                $previewState['AuthorityAnchorSequence'] = $anchorSeq
                $previewState['AuthorityAnchorTailHash'] = $anchorTail
                return $previewState
            }

            $pendingBlob = @{}
            foreach ($k in $anchor.Keys) { $pendingBlob[$k] = $anchor[$k] }
            $pendingBlob['Pending'] = @{
                Operation            = $Operation
                ExpectedFromSequence = $anchorSeq
                ExpectedFromHash     = $anchorTail
                StartedUtc           = [DateTime]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
            }
            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::WriteAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope, $pendingBlob)

            $storeResult = $null
            try {
                switch ($Operation) {
                    'Start' {
                        $storeResult = Start-CtsPilotHostAdmissionAttempt `
                            -Enrollment $e `
                            -Run $Data.Run `
                            -Attempt $Data.Attempt `
                            -Epoch $Data.Epoch `
                            -ExpectedRoles $Data.ExpectedRoles `
                            -RequireAdminOwner $admin `
                            -StrictVolumeRootAcl:$strict `
                            -ExpectedMinSequence $anchorSeq `
                            -ExpectedTailHash $anchorTail
                    }
                    'Reserve' {
                        $storeResult = New-CtsPilotHostLaunchReservation `
                            -Enrollment $e `
                            -AttemptSession $AttemptSession `
                            -Binding $Data `
                            -RequireAdminOwner $admin `
                            -StrictVolumeRootAcl:$strict `
                            -ExpectedMinSequence $anchorSeq `
                            -ExpectedTailHash $anchorTail
                    }
                    'Use' {
                        $storeResult = Use-CtsPilotHostLaunchReservation `
                            -Enrollment $e `
                            -AttemptSession $AttemptSession `
                            -Binding $Data.Binding `
                            -Start $Data.Start `
                            -RequireAdminOwner $admin `
                            -StrictVolumeRootAcl:$strict `
                            -ExpectedMinSequence $anchorSeq `
                            -ExpectedTailHash $anchorTail
                    }
                    'Observe' {
                        $storeResult = Add-CtsPilotHostAdmissionObservation `
                            -Enrollment $e `
                            -Observation $Data `
                            -RequireAdminOwner $admin `
                            -StrictVolumeRootAcl:$strict `
                            -ExpectedMinSequence $anchorSeq `
                            -ExpectedTailHash $anchorTail
                    }
                }
            }
            catch {
                $errCode = ($_.FullyQualifiedErrorId -split ',')[0]
                if ($errCode -in @(
                    'PilotHostAdmissionInvalidInput',
                    'PilotHostAdmissionBlocked',
                    'PilotHostAdmissionReplay',
                    'PilotHostAdmissionReconciliationDenied',
                    'PilotHostAdmissionBusy'
                )) {
                    try {
                        $recheck = Open-CtsPilotHostAdmissionStore `
                            -Enrollment $e `
                            -RequireAdminOwner $admin `
                            -StrictVolumeRootAcl:$strict `
                            -ExpectedMinSequence $anchorSeq `
                            -ExpectedTailHash $anchorTail
                        if ([long]$recheck.Sequence -eq $anchorSeq -and $recheck.TailHash -ceq $anchorTail) {
                            $rollbackBlob = @{}
                            foreach ($k in $anchor.Keys) { $rollbackBlob[$k] = $anchor[$k] }
                            $rollbackBlob['Pending'] = $null
                            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::WriteAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope, $rollbackBlob)
                        }
                    }
                    catch {
                        # Leave Pending set if post-failure journal verification cannot prove no write occurred.
                    }
                }
                throw
            }

            $settledBlob = @{}
            foreach ($k in $anchor.Keys) { $settledBlob[$k] = $anchor[$k] }
            $settledBlob['Sequence'] = [long]$storeResult.Sequence
            $settledBlob['TailHash'] = [string]$storeResult.TailHash
            $settledBlob['Pending'] = $null
            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::WriteAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope, $settledBlob)

            $storeResult['RegistryAnchorPath'] = $verified.RegistryAnchorPath
            $storeResult['AuthorityAnchorSequence'] = [long]$storeResult.Sequence
            $storeResult['AuthorityAnchorTailHash'] = [string]$storeResult.TailHash
            return $storeResult
        }
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function Resolve-CtsPilotAuthorizedReconciliation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Binding,
        [Parameter(Mandatory)][hashtable]$Authorization
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        Assert-CtsPilotStoreFunctionsLoaded
        Initialize-CtsPilotHostAdmissionEngine

        $verified = Test-CtsPilotAuthorityBindingStructure -Binding $Binding
        return Invoke-CtsPilotWithAnchorMutex -RegistryAnchorPath $verified.RegistryAnchorPath -RequireMachineScope $verified.RequireMachineScope -ScriptBlock {
            $anchor = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ReadAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope)
            Assert-CtsPilotAnchorMatchesBinding -AnchorBlob $anchor -VerifiedBinding $verified

            $e = $verified.Enrollment
            $admin = $verified.RequireAdminOwner
            $strict = $verified.StrictVolumeRootAcl
            $anchorSeq = [long]$anchor.Sequence
            $anchorTail = [string]$anchor.TailHash
            $hadPending = ($null -ne $anchor.Pending)

            $openState = Open-CtsPilotHostAdmissionStore `
                -Enrollment $e `
                -RequireAdminOwner $admin `
                -StrictVolumeRootAcl:$strict `
                -ExpectedMinSequence $anchorSeq `
                -ExpectedTailHash $anchorTail

            if (-not $hadPending) {
                if ([long]$openState.Sequence -ne $anchorSeq -or $openState.TailHash -cne $anchorTail) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::AnchorMismatch,
                        'PilotHostAdmissionAuthorityAnchorMismatch',
                        'Store journal is ahead of or inconsistent with the settled registry anchor.'
                    )
                }
            }
            else {
                if ([long]$anchor.Pending.ExpectedFromSequence -ne $anchorSeq -or $anchor.Pending.ExpectedFromHash -cne $anchorTail) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor,
                        'PilotHostAdmissionAuthorityCorruptAnchor',
                        'Registry anchor Pending metadata disagrees with anchor checkpoint.'
                    )
                }
            }

            if ($hadPending -and
                $anchor.Pending.Operation -ceq 'Reconcile' -and
                $openState.Disposition -ceq 'Idle' -and
                [long]$openState.Sequence -eq ([long]$anchor.Pending.TargetFrozenSequence + 1L)) {
                $targetAuthId = ConvertTo-CtsPilotNormalizedGuid `
                    -Value $anchor.Pending.TargetAuthorizationId `
                    -FieldName 'TargetAuthorizationId' `
                    -ErrorKind ([Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor)
                $targetRun = ConvertTo-CtsPilotNormalizedGuid `
                    -Value $anchor.Pending.TargetRun `
                    -FieldName 'TargetRun' `
                    -ErrorKind ([Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor)
                $targetAttempt = ConvertTo-CtsPilotNormalizedGuid `
                    -Value $anchor.Pending.TargetAttempt `
                    -FieldName 'TargetAttempt' `
                    -ErrorKind ([Cts.Pilot.HostAdmission.Authority.AuthorityError]::CorruptAnchor)

                $sigOk = Test-CtsPilotSignedReconciliation `
                    -Authorization $Authorization `
                    -ExpectedPublicKeySha256 $verified.AuthorityPublicKeySha256 `
                    -ExpectedStoreId ([guid]$e.StoreId) `
                    -ExpectedHostInstallation ([guid]$e.HostInstallation) `
                    -ExpectedSupervisorPin ([guid]$e.SupervisorPin) `
                    -ExpectedRun $targetRun `
                    -ExpectedAttempt $targetAttempt `
                    -ExpectedEpoch ([long]$anchor.Pending.TargetEpoch) `
                    -ExpectedFrozenSequence ([long]$anchor.Pending.TargetFrozenSequence) `
                    -ExpectedFrozenTailHash ([string]$anchor.Pending.TargetFrozenTailHash) `
                    -ExpectedEvidenceDigest ([string]$anchor.Pending.TargetEvidenceDigest)
                if (-not $sigOk) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::SignatureInvalid,
                        'PilotHostAdmissionAuthoritySignatureInvalid',
                        'Signed authorization failed verification.'
                    )
                }

                $callerAuthId = ConvertTo-CtsPilotNormalizedGuid `
                    -Value $Authorization.AuthorizationId `
                    -FieldName 'AuthorizationId' `
                    -ErrorKind ([Cts.Pilot.HostAdmission.Authority.AuthorityError]::SignatureInvalid)
                if ($callerAuthId -ne $targetAuthId) {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::ReconciliationDenied,
                        'PilotHostAdmissionAuthorityReconciliationDenied',
                        'Signed authorization AuthorizationId does not match the committed pending reconciliation.'
                    )
                }

                $settledBlob = @{}
                foreach ($k in $anchor.Keys) { $settledBlob[$k] = $anchor[$k] }
                $settledBlob['Sequence'] = [long]$openState.Sequence
                $settledBlob['TailHash'] = [string]$openState.TailHash
                $settledBlob['Pending'] = $null
                [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::WriteAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope, $settledBlob)

                return @{
                    Status                  = 'Reconciled'
                    Disposition             = 'Recorded'
                    Kind                    = 'Reconcile'
                    RecordId                = $targetAuthId.ToString('D')
                    StoreId                 = [string]$e.StoreId
                    HostInstallation        = [string]$e.HostInstallation
                    SupervisorPin           = [string]$e.SupervisorPin
                    Sequence                = [long]$openState.Sequence
                    TailHash                = [string]$openState.TailHash
                    RegistryAnchorPath      = $verified.RegistryAnchorPath
                    AuthorityAnchorSequence = [long]$openState.Sequence
                    AuthorityAnchorTailHash = [string]$openState.TailHash
                    ClearedPendingState     = $true
                }
            }

            try {
                $preview = Get-CtsPilotHostAdmissionReconciliation `
                    -Enrollment $e `
                    -RequireAdminOwner $admin `
                    -StrictVolumeRootAcl:$strict `
                    -ExpectedMinSequence $anchorSeq `
                    -ExpectedTailHash $anchorTail
            }
            catch {
                $errCode = ($_.FullyQualifiedErrorId -split ',')[0]
                if ($errCode -ceq 'PilotHostAdmissionReconciliationDenied') {
                    throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                        [Cts.Pilot.HostAdmission.Authority.AuthorityError]::ReconciliationDenied,
                        'PilotHostAdmissionAuthorityReconciliationDenied',
                        'Store is not occupied and cannot be reconciled.'
                    )
                }
                throw
            }

            if (-not [bool]$preview.EligibleForReconciliation) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    [Cts.Pilot.HostAdmission.Authority.AuthorityError]::ReconciliationDenied,
                    'PilotHostAdmissionAuthorityReconciliationDenied',
                    'Store has outstanding un-exited launches and is not eligible for reconciliation.'
                )
            }

            $null = Test-CtsPilotSignedReconciliation `
                -Authorization $Authorization `
                -ExpectedPublicKeySha256 $verified.AuthorityPublicKeySha256 `
                -ExpectedStoreId ([guid]$preview.StoreId) `
                -ExpectedHostInstallation ([guid]$preview.HostInstallation) `
                -ExpectedSupervisorPin ([guid]$preview.SupervisorPin) `
                -ExpectedRun ([guid]$preview.Run) `
                -ExpectedAttempt ([guid]$preview.Attempt) `
                -ExpectedEpoch ([long]$preview.Epoch) `
                -ExpectedFrozenSequence ([long]$preview.FrozenSequence) `
                -ExpectedFrozenTailHash ([string]$preview.FrozenTailHash) `
                -ExpectedEvidenceDigest ([string]$preview.EvidenceDigest)

            $storeAuth = @{
                Purpose          = 'ReconcileHostAdmission'
                AuthorizationId  = (ConvertTo-CtsPilotNormalizedGuid -Value $Authorization.AuthorizationId -FieldName 'AuthorizationId').ToString('D')
                StoreId          = ([guid]$preview.StoreId).ToString('D')
                HostInstallation = ([guid]$preview.HostInstallation).ToString('D')
                SupervisorPin    = ([guid]$preview.SupervisorPin).ToString('D')
                Run              = ([guid]$preview.Run).ToString('D')
                Attempt          = ([guid]$preview.Attempt).ToString('D')
                Epoch            = [long]$preview.Epoch
                FrozenSequence   = [long]$preview.FrozenSequence
                FrozenTailHash   = [string]$preview.FrozenTailHash
                EvidenceDigest   = [string]$preview.EvidenceDigest
            }

            $priorPending = $null
            if ($hadPending) {
                $priorPending = @{}
                foreach ($pk in $anchor.Pending.Keys) { $priorPending[$pk] = $anchor.Pending[$pk] }
            }

            $pendingBlob = @{}
            foreach ($k in $anchor.Keys) { $pendingBlob[$k] = $anchor[$k] }
            $pendingBlob['Pending'] = @{
                Operation             = 'Reconcile'
                ExpectedFromSequence  = $anchorSeq
                ExpectedFromHash      = $anchorTail
                StartedUtc            = [DateTime]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
                TargetAuthorizationId = $storeAuth.AuthorizationId
                TargetRun             = $storeAuth.Run
                TargetAttempt         = $storeAuth.Attempt
                TargetEpoch           = [long]$storeAuth.Epoch
                TargetFrozenSequence  = [long]$preview.FrozenSequence
                TargetFrozenTailHash  = [string]$preview.FrozenTailHash
                TargetEvidenceDigest  = [string]$preview.EvidenceDigest
            }
            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::WriteAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope, $pendingBlob)

            $recResult = $null
            try {
                $recResult = Resolve-CtsPilotHostAdmissionReconciliation `
                    -Enrollment $e `
                    -Authorization $storeAuth `
                    -RequireAdminOwner $admin `
                    -StrictVolumeRootAcl:$strict `
                    -ExpectedMinSequence ([long]$preview.FrozenSequence) `
                    -ExpectedTailHash ([string]$preview.FrozenTailHash)
            }
            catch {
                $errCode = ($_.FullyQualifiedErrorId -split ',')[0]
                if ($errCode -in @(
                    'PilotHostAdmissionInvalidInput',
                    'PilotHostAdmissionBlocked',
                    'PilotHostAdmissionReplay',
                    'PilotHostAdmissionReconciliationDenied',
                    'PilotHostAdmissionBusy'
                )) {
                    try {
                        $recheck = Open-CtsPilotHostAdmissionStore `
                            -Enrollment $e `
                            -RequireAdminOwner $admin `
                            -StrictVolumeRootAcl:$strict `
                            -ExpectedMinSequence $anchorSeq `
                            -ExpectedTailHash $anchorTail
                        if ([long]$recheck.Sequence -eq [long]$preview.FrozenSequence -and $recheck.TailHash -ceq $preview.FrozenTailHash) {
                            $rollbackBlob = @{}
                            foreach ($k in $anchor.Keys) { $rollbackBlob[$k] = $anchor[$k] }
                            $rollbackBlob['Pending'] = $priorPending
                            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::WriteAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope, $rollbackBlob)
                        }
                    }
                    catch {
                        # Leave Pending = Reconcile set if post-failure journal verification cannot prove no write occurred.
                    }
                }
                throw
            }

            $settledBlob = @{}
            foreach ($k in $anchor.Keys) { $settledBlob[$k] = $anchor[$k] }
            $settledBlob['Sequence'] = [long]$recResult.Sequence
            $settledBlob['TailHash'] = [string]$recResult.TailHash
            $settledBlob['Pending'] = $null
            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::WriteAnchor($verified.RegistryAnchorPath, $verified.RequireMachineScope, $settledBlob)

            $recResult['Status'] = 'Reconciled'
            $recResult['RegistryAnchorPath'] = $verified.RegistryAnchorPath
            $recResult['AuthorityAnchorSequence'] = [long]$recResult.Sequence
            $recResult['AuthorityAnchorTailHash'] = [string]$recResult.TailHash
            $recResult['ClearedPendingState'] = $hadPending
            return $recResult
        }
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

function ConvertTo-CtsPilotConnectedHostUseReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$UseResult
    )
    try {
        Initialize-CtsPilotHostAdmissionAuthority
        $invErr = [Cts.Pilot.HostAdmission.Authority.AuthorityError]::InvalidInput
        if ($null -eq $UseResult) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $invErr,
                'PilotHostAdmissionAuthorityInvalidInput',
                'UseResult cannot be null.'
            )
        }

        $requiredKeys = @(
            'Disposition', 'Kind', 'RecordId', 'StoreId',
            'HostInstallation', 'SupervisorPin', 'Binding',
            'Sequence', 'TailHash', 'AntiRollbackBoundary', 'AuthorityModel'
        )
        foreach ($req in $requiredKeys) {
            if (-not $UseResult.ContainsKey($req) -or $null -eq $UseResult[$req]) {
                throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                    $invErr,
                    'PilotHostAdmissionAuthorityInvalidInput',
                    "UseResult is missing required field '$req'."
                )
            }
        }

        if ($UseResult.Disposition -isnot [string] -or $UseResult.Disposition -cne 'Recorded') {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $invErr,
                'PilotHostAdmissionAuthorityInvalidInput',
                'UseResult Disposition must be Recorded.'
            )
        }
        if ($UseResult.Kind -isnot [string] -or $UseResult.Kind -cne 'Use') {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $invErr,
                'PilotHostAdmissionAuthorityInvalidInput',
                'UseResult Kind must be Use.'
            )
        }
        if ($UseResult.AntiRollbackBoundary -isnot [string] -or [string]::IsNullOrEmpty($UseResult.AntiRollbackBoundary) -or
            $UseResult.AuthorityModel -isnot [string] -or [string]::IsNullOrEmpty($UseResult.AuthorityModel)) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $invErr,
                'PilotHostAdmissionAuthorityInvalidInput',
                'UseResult AntiRollbackBoundary and AuthorityModel must be non-empty strings.'
            )
        }

        $null = ConvertTo-CtsPilotNormalizedGuid -Value $UseResult.RecordId -FieldName 'RecordId' -ErrorKind $invErr
        $null = ConvertTo-CtsPilotNormalizedGuid -Value $UseResult.StoreId -FieldName 'StoreId' -ErrorKind $invErr
        $null = ConvertTo-CtsPilotNormalizedGuid -Value $UseResult.HostInstallation -FieldName 'HostInstallation' -ErrorKind $invErr
        $null = ConvertTo-CtsPilotNormalizedGuid -Value $UseResult.SupervisorPin -FieldName 'SupervisorPin' -ErrorKind $invErr

        if (($UseResult.Sequence -isnot [long] -and $UseResult.Sequence -isnot [int]) -or [long]$UseResult.Sequence -lt 1L) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $invErr,
                'PilotHostAdmissionAuthorityInvalidInput',
                'UseResult Sequence must be a positive integer.'
            )
        }
        if ($UseResult.TailHash -isnot [string]) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $invErr,
                'PilotHostAdmissionAuthorityInvalidInput',
                'UseResult TailHash must be a string.'
            )
        }
        $tailHash = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateUpperHex64($UseResult.TailHash, 'TailHash')

        if ($UseResult.Binding -isnot [hashtable]) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $invErr,
                'PilotHostAdmissionAuthorityInvalidInput',
                'UseResult Binding must be a hashtable.'
            )
        }
        $nestedBinding = $UseResult.Binding
        if (-not $nestedBinding.ContainsKey('Binding') -or $nestedBinding['Binding'] -isnot [hashtable] -or
            -not $nestedBinding.ContainsKey('Start') -or $null -eq $nestedBinding['Start']) {
            throw [Cts.Pilot.HostAdmission.Authority.AuthorityException]::new(
                $invErr,
                'PilotHostAdmissionAuthorityInvalidInput',
                'UseResult Binding must contain Binding and Start.'
            )
        }
        $bindingCopy = @{}
        foreach ($bk in $nestedBinding.Keys) {
            $bv = $nestedBinding[$bk]
            if ($bv -is [hashtable]) {
                $innerCopy = @{}
                foreach ($ik in $bv.Keys) { $innerCopy[$ik] = $bv[$ik] }
                $bindingCopy[$bk] = $innerCopy
            }
            else {
                $bindingCopy[$bk] = $bv
            }
        }

        return @{
            Disposition          = [string]$UseResult.Disposition
            Kind                 = [string]$UseResult.Kind
            RecordId             = [string]$UseResult.RecordId
            StoreId              = [string]$UseResult.StoreId
            HostInstallation     = [string]$UseResult.HostInstallation
            SupervisorPin        = [string]$UseResult.SupervisorPin
            Binding              = $bindingCopy
            Sequence             = [long]$UseResult.Sequence
            TailHash             = $tailHash
            AntiRollbackBoundary = [string]$UseResult.AntiRollbackBoundary
            AuthorityModel       = [string]$UseResult.AuthorityModel
        }
    }
    catch {
        Throw-CtsPilotHostAdmissionAuthorityException -Cmdlet $PSCmdlet -ErrorRecordOrException $_
    }
}

