<#
Purpose:
    Pester 5 offline regression suite for `CtsPilotReservationCustody`
    (`..\offline\PilotReservationCustody.ps1`), verifying reservation state
    transitions, ordinal binding correlation, fail-closed sticky `Unknown`
    behavior on throwing/malformed issuers, and the source AST command-call
    invariant.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 5+.
    - Sibling script `..\offline\PilotReservationCustody.ps1` is present; no
      elevation, Hyper-V, or external modules required.

Post-conditions:
    - Runs strictly in-memory with zero file, network, or process side effects
      and restores `$ErrorActionPreference` after each preference test case.
#>
Describe 'Offline pilot reservation custody' {
    BeforeAll {
        $source = Join-Path $PSScriptRoot '..\offline\PilotReservationCustody.ps1'
        . $source

        function New-Binding {
            $b = [CtsPilotCustodyBinding]::new()
            $b.HostInstallation = [guid]::NewGuid()
            $b.GuestInstallation = [guid]::NewGuid()
            $b.Run = [guid]::NewGuid()
            $b.Attempt = [guid]::NewGuid()
            $b.Epoch = 1
            $b.Role = 'Server'
            $b.Vm = [guid]::NewGuid()
            $b.Boot = [guid]::NewGuid()
            $b.SpecHash = 'A' * 64
            $b.ExecutableHash = 'B' * 64
            $b.GuardianPin = [guid]::NewGuid()
            $b.Reservation = [guid]::NewGuid()
            $b
        }

        function New-CustodyFixture($binding) {
            $evidenceType = [CtsPilotCustodyEvidence]
            $f = @{
                Key = "$($binding.HostInstallation)|$($binding.GuestInstallation)|$($binding.Run)|$($binding.Attempt)|$($binding.Epoch)|$($binding.Role)|$($binding.Vm)|$($binding.Boot)|$($binding.SpecHash)|$($binding.ExecutableHash)|$($binding.GuardianPin)|$($binding.Reservation)"
                HostSession = [guid]::NewGuid(); GuestSession = [guid]::NewGuid()
                HostVersion = [guid]::NewGuid(); GuestVersion = [guid]::NewGuid()
                Calls = [System.Collections.Generic.List[object]]::new()
                Attempts = [System.Collections.Generic.List[string]]::new()
                Trusted = $true; At = ''; Fault = ''; BeforeAck = $null
                HistoryUncertain = $false
            }
            $issuer = {
                param($op, $key, $challenge, $hostSession, $guestSession, $hostRecord, $version)
                $f.Calls.Add([pscustomobject]@{
                    Op = [string]$op; Key = $key; Challenge = $challenge
                    HostSession = $hostSession; GuestSession = $guestSession
                    HostRecord = $hostRecord; Version = $version
                })
                $receipt = $evidenceType::new()
                $receipt.Operation = $op
                $receipt.BindingKey = $f.Key
                $receipt.Challenge = $challenge
                $receipt.HostSession = $f.HostSession
                $receipt.GuestSession = $f.GuestSession
                $receipt.HostRecord = $hostRecord
                $receipt.CheckedVersion = $version
                if ($op -eq 'HostCheck' -and $f.HistoryUncertain) { return $receipt }
                if ($op -like '*Check') {
                    $receipt.Finding = 'CurrentUnused'
                    if ($op -eq 'HostCheck') { $receipt.CheckedVersion = $f.HostVersion }
                    else { $receipt.CheckedVersion = $f.GuestVersion }
                } else {
                    $f.Attempts.Add([string]$op)
                    if ($null -ne $f.BeforeAck) { & $f.BeforeAck }
                    $receipt.Finding = 'DurablyRecorded'
                }
                if (-not $f.Trusted) { return [pscustomobject]($receipt | Select-Object *) }
                if ($op -eq $f.At) {
                    switch ($f.Fault) {
                        'denied' {
                            $receipt.Finding = 'SettledDenied'
                            if ($op -like '*Check') { $receipt.CheckedVersion = [guid]::Empty }
                        }
                        'lost'  { return }
                        'throw' { throw 'Fixture lost contact before receipt delivery.' }
                        'multiple' { return $receipt, $receipt }
                        'unused' { $receipt.Finding = 'CurrentUnused' }
                        'wrong operation' { $receipt.Operation = 'GuestCheck' }
                        'binding' { $receipt.BindingKey = $f.Key.Replace('|Server|', '|Client|') }
                        'ordinal binding' { $receipt.BindingKey = $f.NonExactKey }
                        'challenge' { $receipt.Challenge = $f.Calls[0].Challenge }
                        'host session' { $receipt.HostSession = [guid]::NewGuid() }
                        'guest session' { $receipt.GuestSession = [guid]::NewGuid() }
                        'record' { $receipt.HostRecord = [guid]::NewGuid() }
                        'version' { $receipt.CheckedVersion = [guid]::NewGuid() }
                        'empty version' { $receipt.CheckedVersion = [guid]::Empty }
                    }
                }
                $receipt
            }.GetNewClosure()
            $f.Issuer = $issuer
            $f
        }

        function Assert-StickyUnknown($model, $binding, $fixture, $expectedTrace) {
            ($fixture.Calls.Op -join ',') | Should -Be $expectedTrace
            $fixture.Fault = ''
            $fixture.Trusted = $true
            $model.ReserveHost($binding) | Should -Be 'Unknown'
            $model.ReserveGuest($binding) | Should -Be 'Unknown'
            ($fixture.Calls.Op -join ',') | Should -Be $expectedTrace
        }
    }

    It 'starts guest checks only after the exact host receipt, and never retries either completed stage' {
        $b = New-Binding
        $f = New-CustodyFixture $b
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        $m.ReserveGuest($b) | Should -Be 'Denied'
        $f.Calls.Count | Should -Be 0
        $f.BeforeAck = { $f.GuestBeforeAck = $m.ReserveGuest($b) }.GetNewClosure()
        $m.ReserveHost($b) | Should -Be 'HostRecorded'
        $f.GuestBeforeAck | Should -Be 'Denied'
        ($f.Calls.Op -join ',') | Should -Be 'HostCheck,HostPersist'
        $f.BeforeAck = $null
        $m.ReserveHost($b) | Should -Be 'Denied'
        $m.ReserveGuest($b) | Should -Be 'GuestRecorded'
        $m.ReserveGuest($b) | Should -Be 'Denied'
        ($f.Calls.Op -join ',') | Should -Be 'HostCheck,HostPersist,GuestCheck,GuestPersist'
        ($f.Attempts -join ',') | Should -Be 'HostPersist,GuestPersist'
        ($f.Calls.Challenge | Select-Object -Unique).Count | Should -Be 4
        $f.Calls[0].HostSession | Should -Be ([guid]::Empty)
        $f.Calls[0].GuestSession | Should -Be ([guid]::Empty)
        $f.Calls[0].HostRecord | Should -Be ([guid]::Empty)
        $f.Calls[0].Version | Should -Be ([guid]::Empty)
        $f.Calls[2].Version | Should -Be ([guid]::Empty)
        foreach ($call in $f.Calls) { $call.Key | Should -BeExactly $f.Key }
        foreach ($call in $f.Calls[1..3]) {
            $call.HostRecord | Should -Be $f.Calls[1].Challenge
            $call.HostSession | Should -Be $f.HostSession
            $call.GuestSession | Should -Be $f.GuestSession
        }
        $f.Calls[1].Version | Should -Be $f.HostVersion
        $f.Calls[3].Version | Should -Be $f.GuestVersion
    }

    It 'rejects an absent or malformed host binding without asking the fixture' {
        $b = New-Binding
        $f = New-CustodyFixture $b
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        $m.ReserveHost($null) | Should -Be 'Denied'
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        $b.Epoch = 0
        $m.ReserveHost($b) | Should -Be 'Denied'
        $f.Calls.Count | Should -Be 0
    }

    It 'refuses a guest request with only <field> changed before consulting the fixture' -TestCases @(
        'HostInstallation', 'GuestInstallation', 'Run', 'Attempt', 'Epoch', 'Role',
        'Vm', 'Boot', 'SpecHash', 'ExecutableHash', 'GuardianPin', 'Reservation' |
            ForEach-Object { @{ field = $_ } }
    ) {
        param($field)
        $b = New-Binding
        $f = New-CustodyFixture $b
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        $m.ReserveHost($b) | Should -Be 'HostRecorded'
        $original = $b.$field
        switch ($field) {
            'Epoch' { $b.Epoch = 2 }
            'Role' { $b.Role = 'Client' }
            'SpecHash' { $b.SpecHash = 'C' * 64 }
            'ExecutableHash' { $b.ExecutableHash = 'D' * 64 }
            default { $b.$field = [guid]::NewGuid() }
        }
        $m.ReserveGuest($b) | Should -Be 'Denied'
        $b.$field = $original
        $m.ReserveGuest($b) | Should -Be 'Denied'
        ($f.Calls.Op -join ',') | Should -Be 'HostCheck,HostPersist'
    }

    It 'does not accept untyped evidence even when its data matches the request' {
        $b = New-Binding
        $f = New-CustodyFixture $b
        $f.Trusted = $false
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        $m.ReserveHost($b) | Should -Be 'Unknown'
        Assert-StickyUnknown $m $b $f 'HostCheck'
    }

    It 'SEC-01 denies an ordinally noncanonical <site> role before consulting the fixture' -TestCases @(
        @{ site = 'Host'; trace = '' }
        @{ site = 'Guest'; trace = 'HostCheck,HostPersist' }
    ) {
        param($site, $trace)
        $b = New-Binding
        $f = New-CustodyFixture $b
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        if ($site -eq 'Guest') { $m.ReserveHost($b) | Should -Be 'HostRecorded' }
        # U+00AD is present ordinally even when a linguistic comparison ignores it.
        $alternateRole = "Ser$([char]0x00AD)ver"
        [string]::Equals($b.Role, $alternateRole, [StringComparison]::Ordinal) | Should -BeFalse
        $b.Role = $alternateRole
        $decision = $m."Reserve$site"($b)
        "$decision|$($f.Calls.Op -join ',')" | Should -BeExactly "Denied|$trace"
    }

    It 'SEC-01 goes sticky Unknown on an ordinally nonexact receipt key at <stage> without advance or retry' -TestCases @(
        @{ stage = 'HostCheck'; trace = 'HostCheck' }
        @{ stage = 'HostPersist'; trace = 'HostCheck,HostPersist' }
        @{ stage = 'GuestCheck'; trace = 'HostCheck,HostPersist,GuestCheck' }
        @{ stage = 'GuestPersist'; trace = 'HostCheck,HostPersist,GuestCheck,GuestPersist' }
    ) {
        param($stage, $trace)
        $b = New-Binding
        $f = New-CustodyFixture $b
        $f.NonExactKey = $f.Key.Replace('|Server|', "|Ser$([char]0x00AD)ver|")
        [string]::Equals($f.Key, $f.NonExactKey, [StringComparison]::Ordinal) | Should -BeFalse
        $f.At = $stage
        $f.Fault = 'ordinal binding'
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        if ($stage -like 'Guest*') {
            $m.ReserveHost($b) | Should -Be 'HostRecorded'
            $decision = $m.ReserveGuest($b)
        } else {
            $decision = $m.ReserveHost($b)
        }
        $firstTrace = $f.Calls.Op -join ','
        $f.Fault = ''
        $retryHost = $m.ReserveHost($b)
        $retryGuest = $m.ReserveGuest($b)
        $finalTrace = $f.Calls.Op -join ','
        "$decision|$firstTrace|$retryHost|$retryGuest|$finalTrace" | Should -BeExactly "Unknown|$trace|Unknown|Unknown|$trace"
    }

    It 'keeps a correlated <site> check refusal settled and does not retry or persist at that site' -TestCases @(
        @{ site = 'Host'; trace = 'HostCheck'; attempts = '' }
        @{ site = 'Guest'; trace = 'HostCheck,HostPersist,GuestCheck'; attempts = 'HostPersist' }
    ) {
        param($site, $trace, $attempts)
        $b = New-Binding
        $f = New-CustodyFixture $b
        $f.At = "${site}Check"
        $f.Fault = 'denied'
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        if ($site -eq 'Guest') { $m.ReserveHost($b) | Should -Be 'HostRecorded' }
        $m."Reserve$site"($b) | Should -Be 'Denied'
        $f.Fault = ''
        $m.ReserveHost($b) | Should -Be 'Denied'
        $m.ReserveGuest($b) | Should -Be 'Denied'
        ($f.Calls.Op -join ',') | Should -Be $trace
        ($f.Attempts -join ',') | Should -Be $attempts
    }

    It 'goes sticky Unknown on <fault> at <stage> without progressing or retrying' -TestCases @(
        foreach ($site in @('Host', 'Guest')) {
            foreach ($fault in @('lost', 'throw', 'multiple', 'denied', 'unused', 'binding', 'challenge',
                    'host session', 'guest session', 'record', 'version')) {
                @{ stage = "${site}Persist"; fault = $fault }
            }
        }
        @{ stage = 'HostPersist'; fault = 'wrong operation' }
        @{ stage = 'HostCheck'; fault = 'binding' }
        @{ stage = 'HostCheck'; fault = 'empty version' }
        @{ stage = 'GuestCheck'; fault = 'binding' }
        @{ stage = 'GuestCheck'; fault = 'record' }
        @{ stage = 'GuestCheck'; fault = 'empty version' }
        @{ stage = 'GuestCheck'; fault = 'challenge' }
    ) {
        param($stage, $fault)
        $b = New-Binding
        $f = New-CustodyFixture $b
        $f.At = $stage
        $f.Fault = $fault
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        if ($stage -like 'Guest*') {
            $m.ReserveHost($b) | Should -Be 'HostRecorded'
            $m.ReserveGuest($b) | Should -Be 'Unknown'
        } else {
            $m.ReserveHost($b) | Should -Be 'Unknown'
        }
        $trace = switch ($stage) {
            'HostCheck'    { 'HostCheck' }
            'HostPersist'  { 'HostCheck,HostPersist' }
            'GuestCheck'   { 'HostCheck,HostPersist,GuestCheck' }
            'GuestPersist' { 'HostCheck,HostPersist,GuestCheck,GuestPersist' }
        }
        Assert-StickyUnknown $m $b $f $trace
    }

    It 'does not adopt a replacement <pin> session even with an unchanged request and exact host record' -TestCases @(
        @{ pin = 'HostSession' }
        @{ pin = 'GuestSession' }
    ) {
        param($pin)
        $b = New-Binding
        $f = New-CustodyFixture $b
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        $m.ReserveHost($b) | Should -Be 'HostRecorded'
        $original = $f.$pin
        $f.$pin = [guid]::NewGuid()
        $m.ReserveGuest($b) | Should -Be 'Unknown'
        $f.Calls[2].$pin | Should -Be $original
        $f.$pin = $original
        Assert-StickyUnknown $m $b $f 'HostCheck,HostPersist,GuestCheck'
    }

    It 'cannot adopt or retry after a restart following a lost <site> receipt' -TestCases @(
        @{ site = 'Host'; trace = 'HostCheck,HostPersist'; attempts = 'HostPersist' }
        @{ site = 'Guest'; trace = 'HostCheck,HostPersist,GuestCheck,GuestPersist'; attempts = 'HostPersist,GuestPersist' }
    ) {
        param($site, $trace, $attempts)
        $b = New-Binding
        $f = New-CustodyFixture $b
        $f.At = "${site}Persist"
        $f.Fault = 'lost'
        $m = [CtsPilotReservationCustody]::new($f.Issuer)
        if ($site -eq 'Guest') { $m.ReserveHost($b) | Should -Be 'HostRecorded' }
        $m."Reserve$site"($b) | Should -Be 'Unknown'
        ($f.Attempts -join ',') | Should -Be $attempts
        $f.Fault = ''
        $f.HistoryUncertain = $true
        $f.HostSession = [guid]::NewGuid()
        $f.GuestSession = [guid]::NewGuid()
        $fresh = [CtsPilotReservationCustody]::new($f.Issuer)
        $fresh.ReserveGuest($b) | Should -Be 'Denied'
        $fresh.ReserveHost($b) | Should -Be 'Unknown'
        $restartCheck = $f.Calls[$f.Calls.Count - 1]
        $restartCheck.Challenge | Should -Not -Be $f.Calls[0].Challenge
        $restartCheck.HostRecord | Should -Be ([guid]::Empty)
        $restartCheck.HostSession | Should -Be ([guid]::Empty)
        $restartCheck.GuestSession | Should -Be ([guid]::Empty)
        Assert-StickyUnknown $fresh $b $f "$trace,HostCheck"
        ($f.Attempts -join ',') | Should -Be $attempts
    }

    It 'goes sticky Unknown without escaping when the issuer throws at <stage> under ErrorActionPreference=<preference>' -TestCases @(
        foreach ($preference in @('Stop', 'Continue')) {
            foreach ($stage in @('HostCheck', 'HostPersist', 'GuestCheck', 'GuestPersist')) {
                @{ stage = $stage; preference = $preference }
            }
        }
    ) {
        param($stage, $preference)
        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = $preference
        try {
            $b = New-Binding
            $f = New-CustodyFixture $b
            $f.At = $stage
            $f.Fault = 'throw'
            $m = [CtsPilotReservationCustody]::new($f.Issuer)
            if ($stage -like 'Guest*') {
                $m.ReserveHost($b) | Should -Be 'HostRecorded'
                $m.ReserveGuest($b) | Should -Be 'Unknown'
            } else {
                $m.ReserveHost($b) | Should -Be 'Unknown'
            }
            $trace = switch ($stage) {
                'HostCheck'    { 'HostCheck' }
                'HostPersist'  { 'HostCheck,HostPersist' }
                'GuestCheck'   { 'HostCheck,HostPersist,GuestCheck' }
                'GuestPersist' { 'HostCheck,HostPersist,GuestCheck,GuestPersist' }
            }
            Assert-StickyUnknown $m $b $f $trace
        }
        finally {
            $ErrorActionPreference = $previousPreference
        }
    }

    It 'has only the injected fixture command call and no module import directive in the source AST' {
        $tokens = $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$parseErrors)
        @($parseErrors).Count | Should -Be 0
        $commands = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
        $commands.Count | Should -Be 1
        $commands[0].CommandElements[0].Extent.Text | Should -BeExactly '$fixtureIssuer'
        @($ast.UsingStatements | Where-Object UsingStatementKind -eq 'Module').Count | Should -Be 0
        @($ast.ScriptRequirements.RequiredModules | Where-Object { $_ }).Count | Should -Be 0
    }
}
