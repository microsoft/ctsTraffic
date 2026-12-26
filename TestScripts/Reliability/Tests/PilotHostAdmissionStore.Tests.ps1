#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }

<#
Purpose:
    Pester regression tests of the internal, offline host-wide admission store.
    Exercises real protected files, binding custody, occupancy, historical hash
    anchors, and separately authorized reconciliation. Not a standalone runner.

Preconditions:
    Windows PowerShell 5.1 or PowerShell 7+ on Windows and Pester 6.2.0.
    The internal offline admission script must exist. The current unelevated
    user must be able to create a dedicated C:\cts-step2-admission-<guid>
    directory and protect its ACL. No VM, traffic, network, or external service
    is used. Do not execute until source and fixture custody are review-ready.

Post-conditions:
    Pester reports failures without changing product files. Each test disposes
    tracked returned handles and removes only its owned fixture directories.
    Cleanup failures are failures, not suppressed success. No durable host
    enrollment, child processes, jobs, or sessions are intentionally retained.

    Wrappers and return/error adapters were checked against the initial source.
    Content faults use closed files, not private state or test-only seams.
#>

Describe 'Offline host-wide pilot admission store' -Tag 'PilotHostAdmissionStore' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        $source = Join-Path $PSScriptRoot '..\src\PilotHostAdmissionStore.ps1'
        $custody = Join-Path $PSScriptRoot '..\src\PilotCustodyNative.ps1'
        foreach ($required in @($source, $custody)) {
            if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
                throw "Source is not ready; this is a fixture prerequisite, not a regression: $required"
            }
        }
        . $custody
        . $source
        $apiNames = @(
            'New-CtsPilotHostAdmissionStoreOffline', 'Open-CtsPilotHostAdmissionStore',
            'Start-CtsPilotHostAdmissionAttempt', 'New-CtsPilotHostLaunchReservation',
            'Use-CtsPilotHostLaunchReservation', 'Add-CtsPilotHostAdmissionObservation',
            'Get-CtsPilotHostAdmissionReconciliation', 'Resolve-CtsPilotHostAdmissionReconciliation'
        )
        foreach ($name in $apiNames) {
            $null = Get-Command -Name $name -CommandType Function -ErrorAction Stop
        }
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        [IO.DriveInfo]::new('C:\').DriveType | Should -Be ([IO.DriveType]::Fixed)
        $leafNames = @('admission.journal', 'admission.witness', 'admission.enrollment')

        function Assert-AdmissionLabels($Result) {
            @($Result).Count | Should -Be 1
            $Result.AntiRollbackBoundary | Should -BeExactly 'LocalCrashAndJournalTruncationOnly'
            $Result.AuthorityModel | Should -BeExactly 'CallerSuppliedOfflineContract'
        }

        function Assert-AdmissionSuccess($Result, [string]$Disposition = 'Recorded') {
            Assert-AdmissionLabels $Result
            $Result.Disposition | Should -BeExactly $Disposition
        }

        function Save-AdmissionHandles($Fixture, $Result) {
            $values = @($Result)
            if ($Result -is [Collections.IDictionary] -and $Result.Contains('AttemptSession')) {
                $values += $Result['AttemptSession']
            } elseif ($null -ne $Result.PSObject.Properties['AttemptSession']) {
                $values += $Result.AttemptSession
            }
            foreach ($value in $values) {
                if ($value -is [IDisposable] -and -not $Fixture.Handles.Contains($value)) {
                    $Fixture.Handles.Add($value)
                }
            }
        }

        function Close-AdmissionHandles($Fixture) {
            foreach ($handle in $Fixture.Handles) { $handle.Dispose() }
            $Fixture.Handles.Clear()
        }

        function New-AdmissionRoot {
            $root = 'C:\cts-step2-admission-' + [guid]::NewGuid().ToString('N')
            if ([IO.Directory]::Exists($root) -or [IO.File]::Exists($root)) {
                throw 'Fixture requires an unused test-owned path.'
            }
            $null = [IO.Directory]::CreateDirectory($root)
            $ownedRoots.Add($root)
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($principal in @($sid,
                    [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
                    [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
            }
            Set-Acl -LiteralPath $root -AclObject $acl -ErrorAction Stop
            (Get-Acl -LiteralPath $root).AreAccessRulesProtected | Should -BeTrue
            [IO.Directory]::GetFileSystemEntries($root).Count | Should -Be 0
            $root
        }

        function New-AdmissionFixture {
            $compilerRoot = New-AdmissionRoot
            $oldTemp, $oldTmp = $env:TEMP, $env:TMP
            try {
                $env:TEMP = $env:TMP = $compilerRoot
                Initialize-CtsPilotCustodyNative
                Initialize-CtsPilotHostAdmissionEngine
            }
            finally { $env:TEMP, $env:TMP = $oldTemp, $oldTmp }
            $root = New-AdmissionRoot
            $hostId = [guid]::NewGuid()
            $supervisor = [guid]::NewGuid()
            $created = New-CtsPilotHostAdmissionStoreOffline -TrustedRootPath $root `
                -HostInstallation $hostId -SupervisorPin $supervisor -RequireAdminOwner:$false
            $created.Disposition | Should -BeExactly 'EnrolledOffline'
            $created.Enrollment | Should -BeOfType ([hashtable])
            Assert-AdmissionLabels $created
            $f = @{
                Root = $root; Host = $hostId; Supervisor = $supervisor
                Enrollment = $created.Enrollment
                Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = [long]1
                Roles = @(); Session = $null
                Handles = [Collections.Generic.List[IDisposable]]::new()
            }
            $fixtures.Add($f)
            Save-AdmissionHandles $f $created
            $f.Roles = @(
                @{
                    Role = 'Server'; Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid()
                    GuestInstallation = [guid]::NewGuid(); SpecHash = 'A' * 64
                    ExecutableHash = 'B' * 64; GuardianPin = [guid]::NewGuid()
                }
                @{
                    Role = 'Client'; Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid()
                    GuestInstallation = [guid]::NewGuid(); SpecHash = 'C' * 64
                    ExecutableHash = 'D' * 64; GuardianPin = [guid]::NewGuid()
                }
            )
            $f
        }

        function Get-AdmissionBytes($Fixture) {
            $manifest = [ordered]@{}
            foreach ($name in $leafNames) {
                $path = Join-Path $Fixture.Root $name
                $manifest[$name] = if ([IO.File]::Exists($path)) {
                    [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))
                } else { '<missing>' }
            }
            $manifest['entries'] = @([IO.Directory]::GetFileSystemEntries($Fixture.Root) |
                ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object) -join '|'
            ConvertTo-Json -InputObject $manifest -Compress
        }

        function Assert-AdmissionDenied([scriptblock]$Operation, [switch]$ParameterValidation) {
            $failure = $null
            $results = [Collections.Generic.List[object]]::new()
            try { & $Operation | ForEach-Object { $results.Add($_) } }
            catch { $failure = $_ }
            $results.Count | Should -Be 0
            $failure | Should -Not -BeNullOrEmpty
            if ($ParameterValidation -and
                $failure.Exception -is [System.Management.Automation.ParameterBindingException]) {
                $failure.FullyQualifiedErrorId | Should -Match '^ParameterArgumentValidation'
                return
            }
            $failure.Exception | Should -BeOfType ([InvalidOperationException])
            $failure.FullyQualifiedErrorId | Should -Match '^PilotHostAdmission(?:InvalidInput|Blocked|Replay|CorruptState|CustodyMismatch|StoreUnavailable|ReconciliationDenied|AnchorMismatch)(?:,|$)'
        }

        function Assert-AdmissionNoWrite($Fixture, [scriptblock]$Operation, [switch]$ParameterValidation) {
            $before = Get-AdmissionBytes $Fixture
            Assert-AdmissionDenied $Operation -ParameterValidation:$ParameterValidation
            (Get-AdmissionBytes $Fixture) | Should -BeExactly $before
        }

        function Open-Admission($Fixture, [hashtable]$Extra = @{}) {
            $result = Open-CtsPilotHostAdmissionStore -Enrollment $Fixture.Enrollment `
                -RequireAdminOwner:$false @Extra
            Assert-AdmissionLabels $result
            $result.Disposition | Should -BeIn @('Idle', 'Occupied', 'Blocked')
            Save-AdmissionHandles $Fixture $result
            $result
        }

        function Start-Admission($Fixture) {
            $result = Start-CtsPilotHostAdmissionAttempt -Enrollment $Fixture.Enrollment `
                -Run $Fixture.Run -Attempt $Fixture.Attempt -Epoch $Fixture.Epoch `
                -ExpectedRoles $Fixture.Roles -RequireAdminOwner:$false
            Assert-AdmissionSuccess $result
            $result.AttemptSession | Should -Not -BeNullOrEmpty
            Save-AdmissionHandles $Fixture $result
            $Fixture.Session = $result.AttemptSession
            $result
        }

        function New-AdmissionBinding($Fixture, [int]$Slot = 0) {
            $b = $Fixture.Roles[$Slot].Clone()
            $b.HostInstallation = $Fixture.Host
            $b.Run = $Fixture.Run
            $b.Attempt = $Fixture.Attempt
            $b.Epoch = $Fixture.Epoch
            $b.Reservation = [guid]::NewGuid()
            $b
        }

        function Reserve-Admission($Fixture, $Binding) {
            $result = New-CtsPilotHostLaunchReservation -Enrollment $Fixture.Enrollment `
                -AttemptSession $Fixture.Session -Binding $Binding -RequireAdminOwner:$false
            Assert-AdmissionSuccess $result
            Save-AdmissionHandles $Fixture $result
            $result
        }

        function Use-Admission($Fixture, $Binding, [guid]$Start) {
            $result = Use-CtsPilotHostLaunchReservation -Enrollment $Fixture.Enrollment `
                -AttemptSession $Fixture.Session -Binding $Binding -Start $Start -RequireAdminOwner:$false
            Assert-AdmissionSuccess $result
            Save-AdmissionHandles $Fixture $result
            $result
        }

        function New-AdmissionObservation($Fixture, [string]$Kind, $Launch) {
            $o = @{
                Kind = $Kind; ObservationId = [guid]::NewGuid()
                Run = $Fixture.Run; Attempt = $Fixture.Attempt; Epoch = $Fixture.Epoch
                Reservation = [guid]::Empty; Start = [guid]::Empty; ChildPin = [guid]::Empty
                Created = [long]0; ExitCode = $null; PositiveExitProof = $false
                EvidenceDigest = 'E' * 64
            }
            if ($null -ne $Launch) {
                $o.Reservation = $Launch.Binding.Reservation
                $o.Start = $Launch.Start
                $o.ChildPin = $Launch.Child
                $o.Created = $Launch.Created
            }
            if ($Kind -ceq 'PositiveExit') {
                $o.ExitCode = [int]0
                $o.PositiveExitProof = $true
            }
            $o
        }

        function Add-Admission($Fixture, $Observation) {
            $result = Add-CtsPilotHostAdmissionObservation -Enrollment $Fixture.Enrollment `
                -Observation $Observation -RequireAdminOwner:$false
            Assert-AdmissionSuccess $result
            Save-AdmissionHandles $Fixture $result
            $result
        }

        function New-AdmissionLaunch($Fixture, [int]$Slot = 0, [switch]$Unbound) {
            $launch = @{
                Binding = New-AdmissionBinding $Fixture $Slot; Start = [guid]::NewGuid()
                Child = [guid]::NewGuid(); Created = [datetime]::UtcNow.ToFileTimeUtc()
            }
            $null = Reserve-Admission $Fixture $launch.Binding
            $null = Use-Admission $Fixture $launch.Binding $launch.Start
            if (-not $Unbound) {
                $null = Add-Admission $Fixture (New-AdmissionObservation $Fixture ChildBound $launch)
            }
            $launch
        }

        function Get-AdmissionPreview($Fixture) {
            $preview = Get-CtsPilotHostAdmissionReconciliation -Enrollment $Fixture.Enrollment `
                -RequireAdminOwner:$false
            Assert-AdmissionLabels $preview
            $preview.StoreId | Should -Not -Be ([guid]::Empty)
            $preview.HostInstallation | Should -Be $Fixture.Host
            $preview.SupervisorPin | Should -Be $Fixture.Supervisor
            $preview.Run | Should -Be $Fixture.Run
            $preview.Attempt | Should -Be $Fixture.Attempt
            $preview.Epoch | Should -Be $Fixture.Epoch
            $preview.FrozenTailHash | Should -MatchExactly '\A[A-F0-9]{64}\z'
            $preview.EvidenceDigest | Should -MatchExactly '\A[A-F0-9]{64}\z'
            $preview
        }

        function New-AdmissionAuthorization($Preview) {
            @{
                Purpose = 'ReconcileHostAdmission'; AuthorizationId = [guid]::NewGuid()
                StoreId = $Preview.StoreId; HostInstallation = $Preview.HostInstallation
                SupervisorPin = $Preview.SupervisorPin
                Run = $Preview.Run; Attempt = $Preview.Attempt; Epoch = $Preview.Epoch
                FrozenSequence = $Preview.FrozenSequence; FrozenTailHash = $Preview.FrozenTailHash
                EvidenceDigest = $Preview.EvidenceDigest
            }
        }

        function Resolve-Admission($Fixture, $Authorization) {
            $result = Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $Fixture.Enrollment `
                -Authorization $Authorization -RequireAdminOwner:$false
            Assert-AdmissionSuccess $result
            Save-AdmissionHandles $Fixture $result
            $result
        }

        function Assert-AdmissionOccupied($Fixture) {
            $otherRun, $otherAttempt = [guid]::NewGuid(), [guid]::NewGuid()
            Assert-AdmissionNoWrite $Fixture {
                Start-CtsPilotHostAdmissionAttempt -Enrollment $Fixture.Enrollment `
                    -Run $otherRun -Attempt $otherAttempt -Epoch ([long]2) `
                    -ExpectedRoles $Fixture.Roles -RequireAdminOwner:$false
            }
        }

        function Confirm-AdmissionFaultCustody($Fixture) {
            Close-AdmissionHandles $Fixture
            foreach ($name in $leafNames) {
                $path = Join-Path $Fixture.Root $name
                $handle = [IO.File]::Open($path, [IO.FileMode]::Open,
                    [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
                $handle.Dispose()
            }
        }

        function Read-AdmissionWitness($Fixture) {
            $bytes = [IO.File]::ReadAllBytes((Join-Path $Fixture.Root 'admission.witness'))
            $bytes.Length | Should -Be 1024
            $length = [BitConverter]::ToInt32($bytes, 0)
            $length | Should -BeGreaterThan 0
            $length | Should -BeLessOrEqual ($bytes.Length - 36)
            [Text.UTF8Encoding]::new($false, $true).GetString($bytes, 4, $length)
        }

        function Invoke-AdmissionRestartProbe($Fixture) {
            $work = New-AdmissionRoot
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') {
                'powershell.exe'
            } else { 'pwsh.exe' })
            $probe = @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. $env:CTS_ADMISSION_TEST_CUSTODY
. $env:CTS_ADMISSION_TEST_SOURCE
$e = [Management.Automation.PSSerializer]::Deserialize($env:CTS_ADMISSION_TEST_RECEIPT)
$request = [Management.Automation.PSSerializer]::Deserialize($env:CTS_ADMISSION_TEST_REQUEST)
$opened = Open-CtsPilotHostAdmissionStore -Enrollment $e -RequireAdminOwner:$false
if ($opened.Disposition -cne 'Occupied') { throw 'Restart did not retain occupancy.' }
$failure = $null
try {
    $null = Start-CtsPilotHostAdmissionAttempt -Enrollment $e -Run $request.Run `
        -Attempt $request.Attempt -Epoch $request.Epoch -ExpectedRoles $request.Roles -RequireAdminOwner:$false
} catch { $failure = $_ }
if ($null -eq $failure -or $failure.FullyQualifiedErrorId -notmatch '^PilotHostAdmissionBlocked(?:,|$)') {
    throw 'Restart unexpectedly acquired launch continuity.'
}
[pscustomobject]@{ PID = $PID; Edition = $PSVersionTable.PSEdition; StoreId = $opened.StoreId
    AntiRollbackBoundary = $opened.AntiRollbackBoundary; AuthorityModel = $opened.AuthorityModel } |
    ConvertTo-Json -Compress
'@
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' +
                [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.WorkingDirectory = $work
            $start.EnvironmentVariables['TEMP'] = $start.EnvironmentVariables['TMP'] = $work
            $start.EnvironmentVariables['CTS_ADMISSION_TEST_CUSTODY'] = $custody
            $start.EnvironmentVariables['CTS_ADMISSION_TEST_SOURCE'] = $source
            $start.EnvironmentVariables['CTS_ADMISSION_TEST_RECEIPT'] =
                [Management.Automation.PSSerializer]::Serialize($Fixture.Enrollment)
            $start.EnvironmentVariables['CTS_ADMISSION_TEST_REQUEST'] =
                [Management.Automation.PSSerializer]::Serialize(@{
                    Run = $Fixture.Run; Attempt = $Fixture.Attempt; Epoch = $Fixture.Epoch; Roles = $Fixture.Roles
                })
            $child = [Diagnostics.Process]::new()
            $child.StartInfo = $start
            $started = $false
            try {
                $started = $child.Start()
                if (-not $started) { throw 'Admission restart fixture did not start.' }
                $stdout = $child.StandardOutput.ReadToEndAsync()
                $stderr = $child.StandardError.ReadToEndAsync()
                if (-not $child.WaitForExit(45000)) { throw 'Admission restart fixture exceeded 45 seconds.' }
                if (-not $stdout.Wait(5000) -or -not $stderr.Wait(5000)) { throw 'Restart fixture output did not settle.' }
                $child.ExitCode | Should -Be 0 -Because $stderr.Result
                $stderr.Result | Should -BeNullOrEmpty
                $report = ConvertFrom-Json -InputObject $stdout.Result
                $report.PID | Should -Be $child.Id
                $report.PID | Should -Not -Be $PID
                $report.Edition | Should -BeExactly $PSVersionTable.PSEdition
                $report.StoreId | Should -Be $Fixture.Enrollment.StoreId
                Assert-AdmissionLabels $report
            }
            finally {
                try {
                    if ($started -and -not $child.HasExited) { Stop-Process -Id $child.Id -Force -ErrorAction Stop }
                    if ($started -and -not $child.WaitForExit(5000)) { throw 'Restart child exit was not confirmed.' }
                }
                finally { $child.Dispose() }
            }
        }

        function Complete-AdmissionChildren($Fixture) {
            foreach ($slot in 0..($Fixture.Roles.Count - 1)) {
                $launch = New-AdmissionLaunch $Fixture $slot
                $null = Add-Admission $Fixture (New-AdmissionObservation $Fixture PositiveExit $launch)
            }
        }
    }

    BeforeEach {
        $ownedRoots = [Collections.Generic.List[string]]::new()
        $fixtures = [Collections.Generic.List[object]]::new()
        $f = New-AdmissionFixture
    }

    AfterEach {
        try {
            foreach ($fixture in $fixtures) { Close-AdmissionHandles $fixture }
        }
        finally {
            foreach ($root in $ownedRoots) {
                if ($root -cnotmatch '^C:\\cts-step2-admission-[0-9a-f]{32}$') {
                    throw 'Refusing cleanup outside the owned fixture path grammar.'
                }
                if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $true) }
                [IO.Directory]::Exists($root) | Should -BeFalse
            }
        }
    }

    It 'enrolls an empty protected root and returns the original external receipt and honest labels' {
        foreach ($name in $leafNames) {
            [IO.File]::Exists((Join-Path $f.Root $name)) | Should -BeTrue
        }
        $f.Enrollment.Count | Should -BeGreaterThan 0
        $null = Open-Admission $f
        $witness = Read-AdmissionWitness $f | ConvertFrom-Json
        Assert-AdmissionLabels $witness
        $witness.State | Should -BeExactly 'Settled'
    }

    It 'opens an existing idle enrollment without rewriting any leaf' {
        $before = Get-AdmissionBytes $f
        $null = Open-Admission $f
        (Get-AdmissionBytes $f) | Should -BeExactly $before
        $null = Start-Admission $f
        Assert-AdmissionOccupied $f
    }

    It 'does not enroll a dirty test-owned directory or overwrite an existing enrollment' {
        $dirty = New-AdmissionRoot
        $canary = Join-Path $dirty 'owned-canary.txt'
        [IO.File]::WriteAllText($canary, 'leave unchanged')
        Assert-AdmissionDenied {
            New-CtsPilotHostAdmissionStoreOffline -TrustedRootPath $dirty `
                -HostInstallation $f.Host -SupervisorPin $f.Supervisor -RequireAdminOwner:$false
        }
        [IO.Directory]::GetFileSystemEntries($dirty).Count | Should -Be 1
        [IO.File]::ReadAllText($canary) | Should -BeExactly 'leave unchanged'
        Assert-AdmissionNoWrite $f {
            New-CtsPilotHostAdmissionStoreOffline -TrustedRootPath $f.Root `
                -HostInstallation $f.Host -SupervisorPin $f.Supervisor -RequireAdminOwner:$false
        }
    }

    It 'keeps one host-wide occupied attempt across distinct run identifiers and ordinary reopen' {
        $null = Start-Admission $f
        $null = Open-Admission $f
        Assert-AdmissionOccupied $f
        $preview = Get-AdmissionPreview $f
        $preview.Run | Should -Be $f.Run
    }

    It 'does not recover a launch-capable session by restarting the same occupied attempt' {
        $null = Start-Admission $f
        $before = Get-AdmissionBytes $f
        Invoke-AdmissionRestartProbe $f
        (Get-AdmissionBytes $f) | Should -BeExactly $before
        $null = Open-Admission $f
        Assert-AdmissionNoWrite $f {
            Start-CtsPilotHostAdmissionAttempt -Enrollment $f.Enrollment -Run $f.Run `
                -Attempt $f.Attempt -Epoch $f.Epoch -ExpectedRoles $f.Roles -RequireAdminOwner:$false
        }
    }

    It 'accepts the exact hash at an older anchored sequence after the journal advances' {
        $null = Start-Admission $f
        $old = Get-AdmissionPreview $f
        $binding = New-AdmissionBinding $f
        $null = Reserve-Admission $f $binding
        $current = Get-AdmissionPreview $f
        $current.FrozenSequence | Should -BeGreaterThan $old.FrozenSequence
        $current.FrozenTailHash | Should -Not -BeExactly $old.FrozenTailHash
        $null = Open-Admission $f @{
            ExpectedMinSequence = [long]$old.FrozenSequence; ExpectedTailHash = $old.FrozenTailHash
        }
        $result = Use-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
            -Binding $binding -Start ([guid]::NewGuid()) -RequireAdminOwner:$false `
            -ExpectedMinSequence ([long]$old.FrozenSequence) -ExpectedTailHash $old.FrozenTailHash
        Assert-AdmissionSuccess $result
    }

    It 'rejects a wrong historical hash on reads and on mutation without appending' {
        $null = Start-Admission $f
        $old = Get-AdmissionPreview $f
        $binding = New-AdmissionBinding $f
        $null = Reserve-Admission $f $binding
        $current = Get-AdmissionPreview $f
        $wrong = if ($old.FrozenTailHash -ceq ('F' * 64)) { 'A' * 64 } else { 'F' * 64 }
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false `
                -ExpectedMinSequence ([long]$old.FrozenSequence) -ExpectedTailHash $wrong
        }
        # A current tail is not the historical tail, even though it is a valid hash.
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false `
                -ExpectedMinSequence ([long]$old.FrozenSequence) -ExpectedTailHash $current.FrozenTailHash
        }
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false `
                -ExpectedMinSequence ([long]($current.FrozenSequence + 1)) -ExpectedTailHash $current.FrozenTailHash
        }
        Assert-AdmissionNoWrite $f {
            Use-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $binding -Start ([guid]::NewGuid()) -RequireAdminOwner:$false `
                -ExpectedMinSequence ([long]$old.FrozenSequence) -ExpectedTailHash $wrong
        }
    }

    It 'requires both anchor arguments rather than accepting a lone <Anchor>' -TestCases @(
        @{ Anchor = 'ExpectedMinSequence' }; @{ Anchor = 'ExpectedTailHash' }
    ) {
        param($Anchor)
        $null = Start-Admission $f
        $preview = Get-AdmissionPreview $f
        $extra = @{}
        $extra[$Anchor] = if ($Anchor -ceq 'ExpectedMinSequence') {
            [long]$preview.FrozenSequence
        } else { $preview.FrozenTailHash }
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false @extra
        }
    }

    It 'denies a torn append instead of treating its valid prefix as idle' {
        $null = Start-Admission $f
        Confirm-AdmissionFaultCustody $f
        $path = Join-Path $f.Root 'admission.journal'
        $stream = [IO.File]::Open($path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.WriteByte(123); $stream.Flush($true) }
        finally { $stream.Dispose() }
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false
        }
        Assert-AdmissionOccupied $f
    }

    It 'denies truncation back to a formerly valid journal with the newer witness left intact' {
        Confirm-AdmissionFaultCustody $f
        $path = Join-Path $f.Root 'admission.journal'
        $idleBytes = [IO.File]::ReadAllBytes($path)
        $null = Start-Admission $f
        Confirm-AdmissionFaultCustody $f
        [IO.File]::WriteAllBytes($path, $idleBytes)
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false
        }
        Assert-AdmissionOccupied $f
    }

    It 'denies an older valid witness beside a newer journal and does not repair it' {
        Confirm-AdmissionFaultCustody $f
        $path = Join-Path $f.Root 'admission.witness'
        $oldWitness = [IO.File]::ReadAllBytes($path)
        $null = Start-Admission $f
        Confirm-AdmissionFaultCustody $f
        [IO.File]::WriteAllBytes($path, $oldWitness)
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false
        }
        Assert-AdmissionOccupied $f
    }

    It 'denies a damaged witness without creating a replacement' {
        $null = Start-Admission $f
        Confirm-AdmissionFaultCustody $f
        $path = Join-Path $f.Root 'admission.witness'
        $bytes = [IO.File]::ReadAllBytes($path)
        $bytes.Length | Should -BeGreaterThan 0
        $bytes[0] = $bytes[0] -bxor 1
        [IO.File]::WriteAllBytes($path, $bytes)
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false
        }
    }

    It 'denies a correctly framed Pending witness rather than repairing or treating it as idle' {
        $null = Start-Admission $f
        $preview = Get-AdmissionPreview $f
        Confirm-AdmissionFaultCustody $f
        $text = Read-AdmissionWitness $f
        $text | Should -Match '"State":"Settled"'
        $text = $text.Replace('"State":"Settled"', '"State":"Pending"')
        $text = $text.Replace('"MutationId":"00000000-0000-0000-0000-000000000000"',
            ('"MutationId":"' + [guid]::NewGuid().ToString('D') + '"'))
        $text = $text.Replace('"NextSequence":0', ('"NextSequence":' + ($preview.FrozenSequence + 1)))
        $payload = [Text.UTF8Encoding]::new($false, $true).GetBytes($text)
        $frame = [byte[]]::new(1024)
        [BitConverter]::GetBytes([int]$payload.Length).CopyTo($frame, 0)
        $payload.CopyTo($frame, 4)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $sha.ComputeHash($payload).CopyTo($frame, 4 + $payload.Length) }
        finally { $sha.Dispose() }
        [IO.File]::WriteAllBytes((Join-Path $f.Root 'admission.witness'), $frame)
        (Read-AdmissionWitness $f | ConvertFrom-Json).State | Should -BeExactly 'Pending'
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false
        }
        Assert-AdmissionOccupied $f
    }

    It 'does not recreate missing <Leaf> on ordinary open or mutation' -TestCases @(
        @{ Leaf = 'admission.journal' }; @{ Leaf = 'admission.witness' }; @{ Leaf = 'admission.enrollment' }
    ) {
        param($Leaf)
        $null = Start-Admission $f
        Confirm-AdmissionFaultCustody $f
        $path = Join-Path $f.Root $Leaf
        [IO.File]::Delete($path)
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false
        }
        Assert-AdmissionOccupied $f
        [IO.File]::Exists($path) | Should -BeFalse
    }

    It 'rejects a byte-identical replacement <Leaf> using the external original receipt' -TestCases @(
        @{ Leaf = 'admission.journal' }; @{ Leaf = 'admission.witness' }; @{ Leaf = 'admission.enrollment' }
    ) {
        param($Leaf)
        $null = Start-Admission $f
        Confirm-AdmissionFaultCustody $f
        $path = Join-Path $f.Root $Leaf
        $saved = Join-Path $f.Root ('original-' + $Leaf)
        $originalAcl = Get-Acl -LiteralPath $path
        [IO.File]::Move($path, $saved)
        [IO.File]::Copy($saved, $path)
        Set-Acl -LiteralPath $path -AclObject $originalAcl
        # Moving the original aside prevents file-ID reuse from confounding the fixture.
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false
        }
        Assert-AdmissionOccupied $f
    }

    It 'rejects a replacement root even with the original leaves moved back without replacement' {
        $null = Start-Admission $f
        Confirm-AdmissionFaultCustody $f
        $moved = 'C:\cts-step2-admission-' + [guid]::NewGuid().ToString('N')
        [IO.Directory]::Move($f.Root, $moved)
        $ownedRoots.Add($moved)
        $null = [IO.Directory]::CreateDirectory($f.Root)
        Set-Acl -LiteralPath $f.Root -AclObject (Get-Acl -LiteralPath $moved)
        foreach ($name in $leafNames) {
            [IO.File]::Move((Join-Path $moved $name), (Join-Path $f.Root $name))
        }
        Assert-AdmissionNoWrite $f {
            Open-CtsPilotHostAdmissionStore -Enrollment $f.Enrollment -RequireAdminOwner:$false
        }
    }

    It 'binds each reservation to the exact declared expected-role slot including <Field>' -TestCases @(
        @{ Field = 'Role' }; @{ Field = 'Vm' }; @{ Field = 'Boot' }
        @{ Field = 'GuestInstallation' }; @{ Field = 'SpecHash' }
        @{ Field = 'ExecutableHash' }; @{ Field = 'GuardianPin' }
    ) {
        param($Field)
        $null = Start-Admission $f
        $binding = New-AdmissionBinding $f
        switch ($Field) {
            'Role' { $binding.Role = 'server' }
            'SpecHash' { $binding.SpecHash = 'F' * 64 }
            'ExecutableHash' { $binding.ExecutableHash = 'F' * 64 }
            default { $binding[$Field] = [guid]::NewGuid() }
        }
        Assert-AdmissionNoWrite $f {
            New-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $binding -RequireAdminOwner:$false
        }
        $valid = New-AdmissionBinding $f
        $null = Reserve-Admission $f $valid
        $null = Use-Admission $f $valid ([guid]::NewGuid())
    }

    It 'requires an actual launch-capable attempt session rather than a copied public view' {
        $null = Start-Admission $f
        $binding = New-AdmissionBinding $f
        $copy = [pscustomobject]($f.Session | Select-Object *)
        Assert-AdmissionNoWrite $f {
            New-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $copy `
                -Binding $binding -RequireAdminOwner:$false
        }
        $null = Reserve-Admission $f $binding
    }

    It 'does not share attempt-session authority between independent enrolled roots' {
        $null = Start-Admission $f
        $other = New-AdmissionFixture
        $null = Start-Admission $other
        $binding = New-AdmissionBinding $other
        Assert-AdmissionNoWrite $other {
            New-CtsPilotHostLaunchReservation -Enrollment $other.Enrollment -AttemptSession $f.Session `
                -Binding $binding -RequireAdminOwner:$false
        }
        $null = Reserve-Admission $other $binding
    }

    It 'reserves each expected slot once and consumes each reservation once' {
        $null = Start-Admission $f
        $binding = New-AdmissionBinding $f
        $null = Reserve-Admission $f $binding
        Assert-AdmissionNoWrite $f {
            New-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $binding -RequireAdminOwner:$false
        }
        $duplicateSlot = New-AdmissionBinding $f
        Assert-AdmissionNoWrite $f {
            New-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $duplicateSlot -RequireAdminOwner:$false
        }
        $start = [guid]::NewGuid()
        $null = Use-Admission $f $binding $start
        Assert-AdmissionNoWrite $f {
            Use-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $binding -Start $start -RequireAdminOwner:$false
        }
        Assert-AdmissionNoWrite $f {
            Use-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $binding -Start ([guid]::NewGuid()) -RequireAdminOwner:$false
        }
    }

    It 'does not reuse a start identifier for another correctly reserved role' {
        $null = Start-Admission $f
        $a, $b = (New-AdmissionBinding $f 0), (New-AdmissionBinding $f 1)
        $null = Reserve-Admission $f $a
        $null = Reserve-Admission $f $b
        $start = [guid]::NewGuid()
        $null = Use-Admission $f $a $start
        Assert-AdmissionNoWrite $f {
            Use-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $b -Start $start -RequireAdminOwner:$false
        }
        $null = Use-Admission $f $b ([guid]::NewGuid())
    }

    It 'freezes the expected-role set rather than retaining caller-owned mutable slots' {
        $original = $f.Roles[0].Clone()
        $null = Start-Admission $f
        $f.Roles[0].SpecHash = 'F' * 64
        $binding = New-AdmissionBinding $f
        Assert-AdmissionNoWrite $f {
            New-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $binding -RequireAdminOwner:$false
        }
        $f.Roles[0] = $original
        $valid = New-AdmissionBinding $f
        foreach ($change in @('Extra', 'Missing', 'LowercaseHash')) {
            $binding = $valid.Clone()
            switch ($change) {
                'Extra' { $binding.UntrustedReceipt = 'not a contract field' }
                'Missing' { $binding.Remove('GuardianPin') }
                'LowercaseHash' { $binding.SpecHash = $binding.SpecHash.ToLowerInvariant() }
            }
            Assert-AdmissionNoWrite $f {
                New-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                    -Binding $binding -RequireAdminOwner:$false
            }
        }
        $null = Reserve-Admission $f $valid
    }

    It 'rejects an empty or duplicate expected-role set without occupying the store' {
        $valid = $f.Roles
        foreach ($invalid in @(@{ Roles = @() }, @{ Roles = @($valid[0], $valid[0].Clone()) })) {
            Assert-AdmissionNoWrite $f {
                Start-CtsPilotHostAdmissionAttempt -Enrollment $f.Enrollment -Run $f.Run `
                    -Attempt $f.Attempt -Epoch $f.Epoch -ExpectedRoles $invalid.Roles -RequireAdminOwner:$false
            } -ParameterValidation
        }
        $f.Roles = @($valid[0])
        $null = Start-Admission $f
    }

    It 'rejects an expected-role count above 64 without an admission write' {
        $roles = @(
            foreach ($i in 1..65) {
                $role = $f.Roles[0].Clone()
                $role.Vm = [guid]::NewGuid()
                $role
            }
        )
        Assert-AdmissionNoWrite $f {
            Start-CtsPilotHostAdmissionAttempt -Enrollment $f.Enrollment -Run $f.Run `
                -Attempt $f.Attempt -Epoch $f.Epoch -ExpectedRoles $roles -RequireAdminOwner:$false
        } -ParameterValidation
        $f.Roles = @($roles[0..63])
        $null = Start-Admission $f
    }

    It 'accepts clean completion only after all expected roles were consumed bound and positively exited' {
        $null = Start-Admission $f
        Complete-AdmissionChildren $f
        $null = Add-Admission $f (New-AdmissionObservation $f CleanCompletionObserved)
        $preview = Get-AdmissionPreview $f
        $preview.EligibleForReconciliation | Should -BeTrue
        @($preview.OutstandingLaunches).Count | Should -Be 0
        Assert-AdmissionOccupied $f
    }

    It 'does not accept empty or partial clean completion merely because known children exited' {
        $null = Start-Admission $f
        $empty = New-AdmissionObservation $f CleanCompletionObserved
        Assert-AdmissionNoWrite $f {
            Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $empty -RequireAdminOwner:$false
        }
        $launch = New-AdmissionLaunch $f
        $null = Add-Admission $f (New-AdmissionObservation $f PositiveExit $launch)
        $partial = New-AdmissionObservation $f CleanCompletionObserved
        Assert-AdmissionNoWrite $f {
            Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $partial -RequireAdminOwner:$false
        }
        # An unconsumed role does not create a fictional child-exit obligation.
        $preview = Get-AdmissionPreview $f
        $preview.EligibleForReconciliation | Should -BeTrue
        @($preview.OutstandingLaunches).Count | Should -Be 0
    }

    It 'never upgrades <Kind> to clean completion even after every child exited' -TestCases @(
        @{ Kind = 'Loss' }; @{ Kind = 'StopIntentObserved' }; @{ Kind = 'StopDeliveryObserved' }
    ) {
        param($Kind)
        $null = Start-Admission $f
        $launches = @((New-AdmissionLaunch $f 0), (New-AdmissionLaunch $f 1))
        $observation = if ($Kind -ceq 'Loss') {
            New-AdmissionObservation $f $Kind
        } else { New-AdmissionObservation $f $Kind $launches[0] }
        $null = Add-Admission $f $observation
        foreach ($launch in $launches) {
            $null = Add-Admission $f (New-AdmissionObservation $f PositiveExit $launch)
        }
        $clean = New-AdmissionObservation $f CleanCompletionObserved
        Assert-AdmissionNoWrite $f {
            Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $clean -RequireAdminOwner:$false
        }
        Assert-AdmissionOccupied $f
    }

    It 'keeps a consumed but unbound potential child outstanding during reconciliation' {
        $null = Start-Admission $f
        $launch = New-AdmissionLaunch $f -Unbound
        $preview = Get-AdmissionPreview $f
        $preview.EligibleForReconciliation | Should -BeFalse
        @($preview.OutstandingLaunches).Count | Should -Be 1
        $auth = New-AdmissionAuthorization $preview
        Assert-AdmissionNoWrite $f {
            Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $f.Enrollment `
                -Authorization $auth -RequireAdminOwner:$false
        }
        $null = Add-Admission $f (New-AdmissionObservation $f ChildBound $launch)
        $null = Add-Admission $f (New-AdmissionObservation $f PositiveExit $launch)
        (Get-AdmissionPreview $f).EligibleForReconciliation | Should -BeTrue
    }

    It 'requires the consumed start for child binding and the full bound tuple for positive exit' {
        $null = Start-Admission $f
        $launch = New-AdmissionLaunch $f -Unbound
        $wrongStart = New-AdmissionObservation $f ChildBound $launch
        $wrongStart.Start = [guid]::NewGuid()
        Assert-AdmissionNoWrite $f {
            Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $wrongStart -RequireAdminOwner:$false
        }
        $null = Add-Admission $f (New-AdmissionObservation $f ChildBound $launch)
        foreach ($field in @('Reservation', 'Start', 'ChildPin', 'Created')) {
            $wrongExit = New-AdmissionObservation $f PositiveExit $launch
            if ($field -ceq 'Created') { $wrongExit.Created++ }
            else { $wrongExit[$field] = [guid]::NewGuid() }
            Assert-AdmissionNoWrite $f {
                Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $wrongExit -RequireAdminOwner:$false
            }
        }
        (Get-AdmissionPreview $f).EligibleForReconciliation | Should -BeFalse
        $null = Add-Admission $f (New-AdmissionObservation $f PositiveExit $launch)
    }

    It 'requires actual Boolean positive proof and an actual Int32 exit including nonzero exits' {
        $null = Start-Admission $f
        $launch = New-AdmissionLaunch $f
        foreach ($invalid in @(
                @{ Field = 'PositiveExitProof'; Value = $false },
                @{ Field = 'PositiveExitProof'; Value = 'true' },
                @{ Field = 'ExitCode'; Value = [long]0 },
                @{ Field = 'ExitCode'; Value = $null })) {
            $o = New-AdmissionObservation $f PositiveExit $launch
            $o[$invalid.Field] = $invalid.Value
            Assert-AdmissionNoWrite $f {
                Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $o -RequireAdminOwner:$false
            }
        }
        $exit = New-AdmissionObservation $f PositiveExit $launch
        $exit.ExitCode = [int]37
        $null = Add-Admission $f $exit
        (Get-AdmissionPreview $f).EligibleForReconciliation | Should -BeTrue
    }

    It 'does not accept observations from another attempt or replay an observation identifier' {
        $null = Start-Admission $f
        $launch = New-AdmissionLaunch $f
        $wrong = New-AdmissionObservation $f PositiveExit $launch
        $wrong.Attempt = [guid]::NewGuid()
        Assert-AdmissionNoWrite $f {
            Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $wrong -RequireAdminOwner:$false
        }
        $exit = New-AdmissionObservation $f PositiveExit $launch
        $null = Add-Admission $f $exit
        Assert-AdmissionNoWrite $f {
            Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $exit -RequireAdminOwner:$false
        }
    }

    It 'releases occupancy only on separate exact authorization after all consumed children exited' {
        $null = Start-Admission $f
        Complete-AdmissionChildren $f
        Assert-AdmissionOccupied $f
        $preview = Get-AdmissionPreview $f
        $preview.EligibleForReconciliation | Should -BeTrue
        $null = Resolve-Admission $f (New-AdmissionAuthorization $preview)
        $f.Run = [guid]::NewGuid()
        $f.Attempt = [guid]::NewGuid()
        $f.Epoch = [long]2
        $null = Start-Admission $f
        Assert-AdmissionOccupied $f
    }

    It 'denies changed authorization fields against an otherwise eligible frozen preview' {
        $null = Start-Admission $f
        Complete-AdmissionChildren $f
        $preview = Get-AdmissionPreview $f
        $preview.EligibleForReconciliation | Should -BeTrue
        $valid = New-AdmissionAuthorization $preview
        foreach ($field in @('Purpose', 'StoreId', 'HostInstallation', 'SupervisorPin',
                'Run', 'Attempt', 'Epoch', 'FrozenSequence', 'FrozenTailHash', 'EvidenceDigest')) {
            $auth = $valid.Clone()
            switch ($field) {
                'Purpose' { $auth.Purpose = 'reconcilehostadmission' }
                'Epoch' { $auth.Epoch++ }
                'FrozenSequence' { $auth.FrozenSequence++ }
                'FrozenTailHash' {
                    $auth.FrozenTailHash = if ($auth.FrozenTailHash -ceq ('F' * 64)) { 'A' * 64 } else { 'F' * 64 }
                }
                'EvidenceDigest' {
                    $auth.EvidenceDigest = if ($auth.EvidenceDigest -ceq ('F' * 64)) { 'A' * 64 } else { 'F' * 64 }
                }
                default { $auth[$field] = [guid]::NewGuid() }
            }
            Assert-AdmissionNoWrite $f {
                Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $f.Enrollment `
                    -Authorization $auth -RequireAdminOwner:$false
            }
        }
        foreach ($change in @('Extra', 'Missing', 'EmptyAuthorizationId')) {
            $auth = $valid.Clone()
            switch ($change) {
                'Extra' { $auth.UntrustedReceipt = 'not a contract field' }
                'Missing' { $auth.Remove('EvidenceDigest') }
                'EmptyAuthorizationId' { $auth.AuthorizationId = [guid]::Empty }
            }
            Assert-AdmissionNoWrite $f {
                Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $f.Enrollment `
                    -Authorization $auth -RequireAdminOwner:$false
            }
        }
        $null = Resolve-Admission $f $valid
    }

    It 'invalidates a previously exact authorization when another observation advances the evidence' {
        $null = Start-Admission $f
        Complete-AdmissionChildren $f
        $old = Get-AdmissionPreview $f
        $auth = New-AdmissionAuthorization $old
        $null = Add-Admission $f (New-AdmissionObservation $f Loss)
        $current = Get-AdmissionPreview $f
        $current.FrozenSequence | Should -BeGreaterThan $old.FrozenSequence
        $current.EvidenceDigest | Should -Not -BeExactly $old.EvidenceDigest
        Assert-AdmissionNoWrite $f {
            Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $f.Enrollment `
                -Authorization $auth -RequireAdminOwner:$false
        }
        $null = Resolve-Admission $f (New-AdmissionAuthorization $current)
    }

    It 'does not reuse authorization identifiers or revive reconciled run and attempt identifiers' {
        $null = Start-Admission $f
        Complete-AdmissionChildren $f
        $firstRun, $firstAttempt = $f.Run, $f.Attempt
        $auth = New-AdmissionAuthorization (Get-AdmissionPreview $f)
        $null = Resolve-Admission $f $auth
        foreach ($reuse in @(
                @{ Run = $firstRun; Attempt = [guid]::NewGuid() },
                @{ Run = [guid]::NewGuid(); Attempt = $firstAttempt })) {
            Assert-AdmissionNoWrite $f {
                Start-CtsPilotHostAdmissionAttempt -Enrollment $f.Enrollment -Run $reuse.Run `
                    -Attempt $reuse.Attempt -Epoch ([long]2) -ExpectedRoles $f.Roles -RequireAdminOwner:$false
            }
        }
        $f.Run = [guid]::NewGuid()
        $f.Attempt = [guid]::NewGuid()
        $f.Epoch = [long]2
        $null = Start-Admission $f
        Complete-AdmissionChildren $f
        $next = New-AdmissionAuthorization (Get-AdmissionPreview $f)
        $next.AuthorizationId = $auth.AuthorizationId
        Assert-AdmissionNoWrite $f {
            Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $f.Enrollment `
                -Authorization $next -RequireAdminOwner:$false
        }
        $next.AuthorizationId = [guid]::NewGuid()
        $null = Resolve-Admission $f $next
    }

    It 'retires the old attempt session and forbids reservation and start reuse across reconciliation' {
        $null = Start-Admission $f
        $oldSession = $f.Session
        $oldLaunch = New-AdmissionLaunch $f
        $null = Add-Admission $f (New-AdmissionObservation $f PositiveExit $oldLaunch)
        $null = Resolve-Admission $f (New-AdmissionAuthorization (Get-AdmissionPreview $f))
        $f.Run = [guid]::NewGuid()
        $f.Attempt = [guid]::NewGuid()
        $f.Epoch = [long]2
        $null = Start-Admission $f
        $binding = New-AdmissionBinding $f
        Assert-AdmissionNoWrite $f {
            New-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $oldSession `
                -Binding $binding -RequireAdminOwner:$false
        }
        $binding.Reservation = $oldLaunch.Binding.Reservation
        Assert-AdmissionNoWrite $f {
            New-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $binding -RequireAdminOwner:$false
        }
        $binding.Reservation = [guid]::NewGuid()
        $null = Reserve-Admission $f $binding
        Assert-AdmissionNoWrite $f {
            Use-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                -Binding $binding -Start $oldLaunch.Start -RequireAdminOwner:$false
        }
        $null = Use-Admission $f $binding ([guid]::NewGuid())
    }

    It 'does not consume a reservation with a substituted host run attempt epoch or reservation' {
        $null = Start-Admission $f
        $binding = New-AdmissionBinding $f
        $null = Reserve-Admission $f $binding
        foreach ($field in @('HostInstallation', 'Run', 'Attempt', 'Epoch', 'Reservation')) {
            $changed = $binding.Clone()
            if ($field -ceq 'Epoch') { $changed.Epoch++ }
            else { $changed[$field] = [guid]::NewGuid() }
            Assert-AdmissionNoWrite $f {
                Use-CtsPilotHostLaunchReservation -Enrollment $f.Enrollment -AttemptSession $f.Session `
                    -Binding $changed -Start ([guid]::NewGuid()) -RequireAdminOwner:$false
            }
        }
        $null = Use-Admission $f $binding ([guid]::NewGuid())
    }

    It 'requires exact observation shape valid FILETIME and the not-applicable sentinels' {
        $null = Start-Admission $f
        $launch = New-AdmissionLaunch $f -Unbound
        foreach ($change in @('Extra', 'Missing', 'ZeroCreated', 'NegativeCreated')) {
            $o = New-AdmissionObservation $f ChildBound $launch
            switch ($change) {
                'Extra' { $o.UntrustedReceipt = 'not a contract field' }
                'Missing' { $o.Remove('EvidenceDigest') }
                'ZeroCreated' { $o.Created = [long]0 }
                'NegativeCreated' { $o.Created = [long]-1 }
            }
            Assert-AdmissionNoWrite $f {
                Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $o -RequireAdminOwner:$false
            }
        }
        $null = Add-Admission $f (New-AdmissionObservation $f ChildBound $launch)
        $loss = New-AdmissionObservation $f Loss
        $loss.Start = [guid]::NewGuid()
        Assert-AdmissionNoWrite $f {
            Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $loss -RequireAdminOwner:$false
        }
        $null = Add-Admission $f (New-AdmissionObservation $f Loss)
    }

    It 'does not export offline store commands through the live module or enable a live rehearsal path' {
        $modulePath = Join-Path $PSScriptRoot '..\CtsReliability.psm1'
        $moduleText = [IO.File]::ReadAllText($modulePath)
        foreach ($name in $apiNames) {
            $moduleText | Should -Not -Match ([regex]::Escape("'" + $name + "'"))
        }
        $liveSource = Join-Path $PSScriptRoot '..\src\PilotRunner.ps1'
        . $liveSource
        { Assert-CtsFinitePilotExecutionSupported } |
            Should -Throw -ExceptionType ([NotSupportedException]) -ErrorId 'ExecutionUnsupported'
    }

    It 'retires an unbound launch via PreLaunchAborted, rejects replay or clean completion, and reconciles cleanly with Loss' {
        $null = Start-Admission $f
        $boundLaunch = New-AdmissionLaunch $f 0
        $null = Add-Admission $f (New-AdmissionObservation $f PositiveExit $boundLaunch)
        $unboundLaunch = New-AdmissionLaunch $f 1 -Unbound

        $beforeAbort = Get-AdmissionPreview $f
        $beforeAbort.EligibleForReconciliation | Should -BeFalse
        @($beforeAbort.OutstandingLaunches).Count | Should -Be 1

        $preAbort = New-AdmissionObservation $f PreLaunchAborted
        $preAbort.Reservation = $unboundLaunch.Binding.Reservation
        $preAbort.Start = $unboundLaunch.Start
        $null = Add-Admission $f $preAbort

        $previewAfterAbort = Get-AdmissionPreview $f
        $previewAfterAbort.EligibleForReconciliation | Should -BeTrue
        @($previewAfterAbort.OutstandingLaunches).Count | Should -Be 0

        $badChildBound = New-AdmissionObservation $f ChildBound $unboundLaunch
        $badPositiveExit = New-AdmissionObservation $f PositiveExit $unboundLaunch
        $dupPreAbort = New-AdmissionObservation $f PreLaunchAborted
        $dupPreAbort.Reservation = $unboundLaunch.Binding.Reservation
        $dupPreAbort.Start = $unboundLaunch.Start

        foreach ($replayObs in @($badChildBound, $badPositiveExit, $dupPreAbort)) {
            $before = Get-AdmissionBytes $f
            $caught = $null
            try {
                $null = Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $replayObs -RequireAdminOwner:$false
            }
            catch { $caught = $_ }
            $caught | Should -Not -BeNullOrEmpty
            $caught.FullyQualifiedErrorId | Should -Match '^PilotHostAdmissionReplay(?:,|$)'
            (Get-AdmissionBytes $f) | Should -BeExactly $before
        }

        $cleanObs = New-AdmissionObservation $f CleanCompletionObserved
        $beforeClean = Get-AdmissionBytes $f
        $cleanErr = $null
        try {
            $null = Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $cleanObs -RequireAdminOwner:$false
        }
        catch { $cleanErr = $_ }
        $cleanErr | Should -Not -BeNullOrEmpty
        $cleanErr.FullyQualifiedErrorId | Should -Match '^PilotHostAdmissionBlocked(?:,|$)'
        (Get-AdmissionBytes $f) | Should -BeExactly $beforeClean

        $null = Add-Admission $f (New-AdmissionObservation $f Loss)
        $opened = Open-Admission $f
        $opened.Disposition | Should -BeExactly 'Blocked'
        $opened.Loss | Should -BeTrue

        $previewWithLoss = Get-AdmissionPreview $f
        $previewWithLoss.EligibleForReconciliation | Should -BeTrue
        @($previewWithLoss.OutstandingLaunches).Count | Should -Be 0

        $beforeClean2 = Get-AdmissionBytes $f
        $cleanErr2 = $null
        try {
            $null = Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation (New-AdmissionObservation $f CleanCompletionObserved) -RequireAdminOwner:$false
        }
        catch { $cleanErr2 = $_ }
        $cleanErr2 | Should -Not -BeNullOrEmpty
        $cleanErr2.FullyQualifiedErrorId | Should -Match '^PilotHostAdmissionBlocked(?:,|$)'
        (Get-AdmissionBytes $f) | Should -BeExactly $beforeClean2

        $null = Resolve-Admission $f (New-AdmissionAuthorization $previewWithLoss)
        (Open-Admission $f).Disposition | Should -BeExactly 'Idle'

        $f.Run = [guid]::NewGuid()
        $f.Attempt = [guid]::NewGuid()
        $f.Epoch = [long]2
        $null = Start-Admission $f
    }

    It 'rejects invalid PreLaunchAborted shapes including already ChildBound, non-empty ChildPin, positive Created, non-null ExitCode, or PositiveExitProof' {
        $null = Start-Admission $f
        $boundLaunch = New-AdmissionLaunch $f 0

        $alreadyBound = New-AdmissionObservation $f PreLaunchAborted
        $alreadyBound.Reservation = $boundLaunch.Binding.Reservation
        $alreadyBound.Start = $boundLaunch.Start
        $beforeBound = Get-AdmissionBytes $f
        $boundErr = $null
        try {
            $null = Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $alreadyBound -RequireAdminOwner:$false
        }
        catch { $boundErr = $_ }
        $boundErr | Should -Not -BeNullOrEmpty
        $boundErr.FullyQualifiedErrorId | Should -Match '^PilotHostAdmissionReplay(?:,|$)'
        (Get-AdmissionBytes $f) | Should -BeExactly $beforeBound

        $unboundLaunch = New-AdmissionLaunch $f 1 -Unbound
        foreach ($invalid in @(
                @{ Field = 'ChildPin'; Value = [guid]::NewGuid() },
                @{ Field = 'Created'; Value = [long]1 },
                @{ Field = 'ExitCode'; Value = [int]0 },
                @{ Field = 'PositiveExitProof'; Value = $true })) {
            $obs = New-AdmissionObservation $f PreLaunchAborted
            $obs.Reservation = $unboundLaunch.Binding.Reservation
            $obs.Start = $unboundLaunch.Start
            $obs[$invalid.Field] = $invalid.Value

            $before = Get-AdmissionBytes $f
            $err = $null
            try {
                $null = Add-CtsPilotHostAdmissionObservation -Enrollment $f.Enrollment -Observation $obs -RequireAdminOwner:$false
            }
            catch { $err = $_ }
            $err | Should -Not -BeNullOrEmpty
            $err.FullyQualifiedErrorId | Should -Match '^PilotHostAdmissionInvalidInput(?:,|$)'
            (Get-AdmissionBytes $f) | Should -BeExactly $before
        }

        $preview = Get-AdmissionPreview $f
        $preview.EligibleForReconciliation | Should -BeFalse
        @($preview.OutstandingLaunches).Count | Should -Be 2

        $validPreAbort = New-AdmissionObservation $f PreLaunchAborted
        $validPreAbort.Reservation = $unboundLaunch.Binding.Reservation
        $validPreAbort.Start = $unboundLaunch.Start
        $null = Add-Admission $f $validPreAbort
        @((Get-AdmissionPreview $f).OutstandingLaunches).Count | Should -Be 1
    }
}
