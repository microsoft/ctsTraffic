# Opt in with an existing, trusted CTS_PILOT_ANCHOR_TEST_SCRATCH on a direct fixed drive.
Describe 'Offline activation anchor reservation' -Tag 'OfflineActivationAnchor' -Skip:(-not $env:CTS_PILOT_ANCHOR_TEST_SCRATCH) {
    BeforeAll {
        $scratch = (Resolve-Path -LiteralPath $env:CTS_PILOT_ANCHOR_TEST_SCRATCH -ErrorAction Stop).ProviderPath
        if ($scratch -notmatch '\A[A-Z]:\\(?:[A-Z0-9_-][A-Z0-9_. -]{0,62}\\)*[A-Z0-9_-][A-Z0-9_. -]{0,62}\z' -or
            [IO.DriveInfo]::new($scratch.Substring(0, 3)).DriveType -ne [IO.DriveType]::Fixed) {
            throw 'Expected a dedicated local fixed-drive scratch directory, not a drive root.'
        }
        for ($path = $scratch; $path; $path = [IO.Path]::GetDirectoryName($path)) {
            $attributes = [IO.File]::GetAttributes($path)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
                -not ($attributes -band [IO.FileAttributes]::Directory) -or
                [IO.Path]::GetFileName($path) -match '(?:[. ]$|\ActsReliability\z)') {
                throw "Unsafe scratch ancestor: $path"
            }
        }
        $source = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline\PilotOfflineActivationAnchor.cs'
        $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256 -ErrorAction Stop).Hash
        $exe = (Get-Process -Id $PID).Path
        $probe = @'
$ErrorActionPreference = 'Stop'
$source = [IO.File]::ReadAllBytes($env:CTS_ANCHOR_SOURCE)
$sha = [Security.Cryptography.SHA256]::Create()
try { $sourceHash = [BitConverter]::ToString($sha.ComputeHash($source)).Replace('-', '') }
finally { $sha.Dispose() }
if ($sourceHash -cne $env:CTS_ANCHOR_SOURCE_HASH) { throw 'Anchor source changed.' }
Add-Type -TypeDefinition ([Text.Encoding]::UTF8.GetString($source).TrimStart([char]0xfeff))

function Invoke-Reservation([guid]$Run, [guid]$Attempt, [string]$Interruption) {
    $items = [Collections.Generic.List[object]]::new()
    $failure = $null
    try {
        [CtsReliability.PilotOfflineActivationAnchor]::ReserveScratch(
            $root, $identity, $installation, $Run, $Attempt,
            [CtsReliability.PilotOfflineActivationAnchor+Interruption]$Interruption) |
            ForEach-Object { $items.Add($_) }
    }
    catch { $failure = $_.Exception.GetBaseException() }
    @{
        Count = $items.Count
        Items = @($items | ForEach-Object {
            @{ Installation = [string]$_.Installation; Run = [string]$_.Run; Attempt = [string]$_.Attempt }
        })
        ErrorType = $(if ($failure) { $failure.GetType().FullName })
        Message = $(if ($failure) { $failure.Message })
        NativeError = $(if ($failure -is [ComponentModel.Win32Exception]) { $failure.NativeErrorCode })
    }
}

$root = $env:CTS_ANCHOR_ROOT
$leaf = Join-Path $root 'activation.pilot-anchor'
$installation = [guid]$env:CTS_ANCHOR_INSTALLATION
$identity = $env:CTS_ANCHOR_IDENTITY
$replacementIdentity = $null
if ($env:CTS_ANCHOR_SETUP) {
    # The provisioner obtains the original ID from its own open file handle, not the anchor under test.
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class AnchorTestProvisioner
{
    [StructLayout(LayoutKind.Sequential)]
    public struct FileId { public ulong Volume, Low, High; }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out FileId id, uint size);

    public static string Create(string path, byte[] bytes)
    {
        using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
        {
            file.Write(bytes, 0, bytes.Length);
            file.Flush(true);
            return ReadIdentity(file.SafeFileHandle);
        }
    }

    public static string Identify(string path)
    {
        using (var file = File.OpenRead(path))
            return ReadIdentity(file.SafeFileHandle);
    }

    private static string ReadIdentity(SafeFileHandle handle)
    {
        FileId id;
        if (!GetFileInformationByHandleEx(handle, 18, out id, 24))
            throw new Win32Exception();
        return (BitConverter.ToString(BitConverter.GetBytes(id.Volume)) +
                BitConverter.ToString(BitConverter.GetBytes(id.Low)) +
                BitConverter.ToString(BitConverter.GetBytes(id.High))).Replace("-", "");
    }
}
"@
    $genesis = [Convert]::FromBase64String($env:CTS_ANCHOR_GENESIS)
    $identity = [AnchorTestProvisioner]::Create($leaf, $genesis)
    switch ($env:CTS_ANCHOR_SETUP) {
        'BadGenesis' {
            $genesis[63] = 13
            [IO.File]::WriteAllBytes($leaf, $genesis)
        }
        { $_ -in 'Missing', 'Replacement' } {
            [IO.File]::Move($leaf, (Join-Path (Split-Path -Parent $root) 'original.anchor'))
            if ($_ -eq 'Replacement') {
                $replacementIdentity = [AnchorTestProvisioner]::Create($leaf, $genesis)
            }
        }
    }
}
$initial = Invoke-Reservation ([guid]$env:CTS_ANCHOR_RUN) ([guid]$env:CTS_ANCHOR_ATTEMPT) $env:CTS_ANCHOR_FAULT
$remainingIdentity = if ($env:CTS_ANCHOR_SETUP -in 'BadGenesis', 'Replacement') {
    [AnchorTestProvisioner]::Identify($leaf)
}
$beforeLocalRetry = $null
$retry = if ($env:CTS_ANCHOR_FAULT -eq 'BeforeWrite') {
    $beforeLocalRetry = [Convert]::ToBase64String([IO.File]::ReadAllBytes($leaf))
    Invoke-Reservation ([guid]::NewGuid()) ([guid]::NewGuid()) None
}
ConvertTo-Json -Compress -Depth 6 -InputObject @{
    PID = $PID; Edition = $PSVersionTable.PSEdition; Version = $PSVersionTable.PSVersion.ToString()
    SourceHash = $sourceHash; Identity = $identity; ReplacementIdentity = $replacementIdentity
    RemainingIdentity = $remainingIdentity; Initial = $initial
    BeforeLocalRetry = $beforeLocalRetry; LocalRetry = $retry
}
'@

        function Invoke-AnchorProbe([string]$Setup, [string]$Fault = 'None', [string]$Identity) {
            $run = [guid]::NewGuid()
            $attempt = [guid]::NewGuid()
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = $exe
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}"' -f $fixture.Probe
            $start.WorkingDirectory = $fixture.Work
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $inputs = @{
                TEMP = $fixture.Work; TMP = $fixture.Work
                CTS_ANCHOR_SOURCE = $source; CTS_ANCHOR_SOURCE_HASH = $sourceHash
                CTS_ANCHOR_ROOT = $fixture.Root; CTS_ANCHOR_INSTALLATION = $fixture.Installation.ToString()
                CTS_ANCHOR_GENESIS = [Convert]::ToBase64String($fixture.Genesis)
                CTS_ANCHOR_SETUP = $Setup; CTS_ANCHOR_FAULT = $Fault; CTS_ANCHOR_IDENTITY = $Identity
                CTS_ANCHOR_RUN = $run.ToString(); CTS_ANCHOR_ATTEMPT = $attempt.ToString()
            }
            foreach ($key in $inputs.Keys) { $start.EnvironmentVariables[$key] = [string]$inputs[$key] }
            $process = [Diagnostics.Process]::new()
            $process.StartInfo = $start
            $started = $settled = $false
            try {
                if (-not $process.Start()) { throw 'Anchor probe did not start.' }
                $started = $true
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                if (-not $process.WaitForExit(30000) -or -not $stdout.Wait(5000) -or -not $stderr.Wait(5000)) {
                    throw "Anchor probe $($process.Id) did not settle."
                }
                $settled = $true
                if ($process.ExitCode -ne 0 -or $stderr.Result) {
                    throw "Anchor probe $($process.Id) exited $($process.ExitCode): $($stderr.Result)"
                }
                @($stdout.Result.Trim() -split '\r?\n').Count | Should -Be 1
                $report = ConvertFrom-Json -InputObject $stdout.Result -ErrorAction Stop
                $report.PID | Should -Be $process.Id
                $report.PID | Should -Not -Be $PID
                $report.Edition | Should -BeExactly $PSVersionTable.PSEdition
                $report.Version | Should -BeExactly $PSVersionTable.PSVersion.ToString()
                $report.SourceHash | Should -BeExactly $sourceHash
                $report.Identity | Should -MatchExactly '\A[0-9A-F]{48}\z'
                $report.Identity | Should -Not -BeExactly ('0' * 48)
                if ($Identity) { $report.Identity | Should -BeExactly $Identity }
                $report | Add-Member -NotePropertyMembers @{ ExpectedRun = $run; ExpectedAttempt = $attempt }
                $report
            }
            finally {
                try {
                    if ($started -and -not $settled) {
                        # A timed-out Desktop probe can leave a CodeDOM descendant using this directory.
                        $fixture.Preserve = $true
                        if (-not $process.HasExited) { $process.Kill() }
                        $null = $process.WaitForExit(5000)
                    }
                }
                finally { $process.Dispose() }
            }
        }

        function Assert-AnchorBytes([string]$Path, [byte[]]$Expected) {
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path)) |
                Should -BeExactly ([Convert]::ToBase64String($Expected))
        }

        function Get-OccupiedBytes($Report, [int]$SuffixLength = 128) {
            $suffix = ('CTSO1|{0:N}|{1:N}|{2:N}|{3}' -f
                $fixture.Installation, $Report.ExpectedRun, $Report.ExpectedAttempt, ('0' * 22)) + "`n"
            [byte[]]($fixture.Genesis + [Text.Encoding]::ASCII.GetBytes($suffix.Substring(0, $SuffixLength)))
        }

        function Assert-Reservation($Report) {
            $Report.Initial.ErrorType | Should -BeNullOrEmpty
            $Report.Initial.Count | Should -Be 1
            $Report.Initial.Items[0].Installation | Should -BeExactly $fixture.Installation.ToString()
            $Report.Initial.Items[0].Run | Should -BeExactly $Report.ExpectedRun.ToString()
            $Report.Initial.Items[0].Attempt | Should -BeExactly $Report.ExpectedAttempt.ToString()
        }

        function Assert-Denial($Result, [string]$Reason, [int]$NativeError = 0) {
            $Result.Count | Should -Be 0
            $Result.Items | Should -BeNullOrEmpty
            if ($NativeError) {
                $Result.ErrorType | Should -BeExactly 'System.ComponentModel.Win32Exception'
                $Result.NativeError | Should -Be $NativeError
            }
            else {
                $Result.ErrorType | Should -BeExactly 'System.IO.IOException'
                $Result.Message | Should -BeExactly $Reason
            }
        }
    }

    BeforeEach {
        $id = [guid]::NewGuid()
        $work = Join-Path $scratch ('anchor-case-' + $id.ToString('N').Substring(0, 12))
        $root = Join-Path $work "cts-pilot-offline-anchor-$($id.ToString('N'))"
        $fixture = @{
            Installation = $id; Work = $work; Root = $root; Owned = $false; Preserve = $false
            Leaf = Join-Path $root 'activation.pilot-anchor'
            Probe = Join-Path $work 'probe.ps1'
            Genesis = [Text.Encoding]::ASCII.GetBytes(('CTSA1|{0:N}{1}' -f $id, ('0' * 25)) + "`n")
        }
        if ($root.Length -gt 214) { throw 'Anchor scratch path is too long; choose a shorter parent.' }
        $null = New-Item -ItemType Directory -Path $work -ErrorAction Stop
        $fixture.Owned = $true
        $null = New-Item -ItemType Directory -Path $root -ErrorAction Stop
        [IO.File]::WriteAllText($fixture.Probe, $probe)
    }

    AfterEach {
        if ($fixture -and $fixture.Owned) {
            if ($fixture.Preserve) { throw "Probe exit or descendant custody unconfirmed; preserving $($fixture.Work)" }
            Remove-Item -LiteralPath $fixture.Work -Recurse -Force -ErrorAction Stop
        }
    }

    It 'returns the bound reservation only after exact occupancy and denies a fresh attempt' {
        $first = Invoke-AnchorProbe -Setup Pristine
        Assert-Reservation $first
        $expected = Get-OccupiedBytes $first
        Assert-AnchorBytes $fixture.Leaf $expected

        $fresh = Invoke-AnchorProbe -Identity $first.Identity
        Assert-Denial $fresh.Initial 'Activation anchor is not pristine.'
        Assert-AnchorBytes $fixture.Leaf $expected
    }

    It 'emits nothing on <Fault> and retains exact bytes that deny a fresh attempt' -TestCases @(
        @{ Fault = 'TornWrite'; Length = 64; Reason = 'Fixture interrupted after flushing the exact prefix.' }
        @{ Fault = 'AfterReadBack'; Length = 128; Reason = 'Fixture interrupted after readback; no reservation returned.' }
    ) {
        param($Fault, $Length, $Reason)
        $first = Invoke-AnchorProbe -Setup Pristine -Fault $Fault
        Assert-Denial $first.Initial $Reason
        $expected = Get-OccupiedBytes $first $Length
        Assert-AnchorBytes $fixture.Leaf $expected

        $fresh = Invoke-AnchorProbe -Identity $first.Identity
        Assert-Denial $fresh.Initial 'Activation anchor is not pristine.'
        Assert-AnchorBytes $fixture.Leaf $expected
    }

    It 'denies <Setup> without recreating or repairing the anchor' -TestCases @(
        @{ Setup = 'BadGenesis' }
        @{ Setup = 'Missing' }
        @{ Setup = 'Replacement' }
    ) {
        param($Setup)
        $result = Invoke-AnchorProbe -Setup $Setup
        switch ($Setup) {
            'BadGenesis' {
                Assert-Denial $result.Initial 'Activation anchor is not pristine.'
                $result.RemainingIdentity | Should -BeExactly $result.Identity
                $bad = [byte[]]$fixture.Genesis.Clone()
                $bad[63] = 13
                Assert-AnchorBytes $fixture.Leaf $bad
            }
            'Missing' {
                Assert-Denial $result.Initial -NativeError 2
                Test-Path -LiteralPath $fixture.Leaf | Should -BeFalse
            }
            'Replacement' {
                $result.ReplacementIdentity | Should -MatchExactly '\A[0-9A-F]{48}\z'
                $result.ReplacementIdentity | Should -Not -BeExactly $result.Identity
                Assert-Denial $result.Initial 'Activation anchor custody mismatch.'
                $result.RemainingIdentity | Should -BeExactly $result.ReplacementIdentity
                Assert-AnchorBytes $fixture.Leaf $fixture.Genesis
            }
        }
        if ($Setup -ne 'BadGenesis') {
            Assert-AnchorBytes (Join-Path $fixture.Work 'original.anchor') $fixture.Genesis
        }
    }

    It 'emits nothing before the first write, but pristine bytes cannot attest to the prior attempt' {
        $first = Invoke-AnchorProbe -Setup Pristine -Fault BeforeWrite
        Assert-Denial $first.Initial 'Fixture interrupted before writing.'
        $first.BeforeLocalRetry | Should -BeExactly ([Convert]::ToBase64String($fixture.Genesis))
        Assert-Denial $first.LocalRetry 'Activation anchor attempt already made in this process.'
        Assert-AnchorBytes $fixture.Leaf $fixture.Genesis

        # Deliberately bypass the trusted caller's no-retry policy to show the process boundary.
        $fresh = Invoke-AnchorProbe -Identity $first.Identity
        Assert-Reservation $fresh
        Assert-AnchorBytes $fixture.Leaf (Get-OccupiedBytes $fresh)
    }
}
