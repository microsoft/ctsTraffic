#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }
<#
Purpose:
    Independent offline Pester 6.2.0 contract tests for the Step 3A
    `src\PilotTransportAuth.ps1` library loaded internally by
    `CtsReliability.psm1`. Covers per-guardian secrets, direction-bound mutual
    challenge-response authentication, monotonic authenticated framing,
    guest-issued single-use lease renewal with locally anchored deadlines,
    overflow-safe conservative lease bounds, Step 3 enrollment manifest
    validation, module non-export invariants, and preserved live refusals.
    Not a standalone runner.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 6.2.0.
    - Sibling `..\CtsReliability.psm1` and `..\src\PilotTransportAuth.ps1` exist.
    - Strictly offline; requires no elevation, no Hyper-V module, no VM, no
      network, and no D: drive access.

Post-conditions:
    - Pester owns test results; this file does not return a standalone exit code.
    - Disposes every `GuardianSecret` and `PeerAuthSession` created by each
      case in `try`/`finally` blocks.
    - Creates no persistent files, registry entries, processes, jobs, or
      remote sessions, and leaves module exports and live refusals unchanged.
#>

Describe 'PilotTransportAuth offline contract' -Tag 'PilotTransportAuth' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            throw 'Fixture prerequisite: Windows host is required.'
        }
        if ((Get-Module Pester).Version -ne [version]'6.2.0') {
            throw 'Fixture prerequisite: Pester exactly 6.2.0 is required.'
        }

        $modulePath = Join-Path $PSScriptRoot '..\CtsReliability.psm1'
        $sourcePath = Join-Path $PSScriptRoot '..\src\PilotTransportAuth.ps1'
        if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
            throw "Target source file not found: $sourcePath"
        }

        $script:ProductModule = Import-Module $modulePath -PassThru -Force -ErrorAction Stop

        $script:AuthFunctionNames = @(
            'Initialize-CtsPilotTransportAuthType',
            'New-CtsPilotGuardianSecret',
            'New-CtsPilotPeerAuthSession',
            'New-CtsPilotPeerChallenge',
            'New-CtsPilotPeerResponse',
            'Complete-CtsPilotPeerAuthentication',
            'Protect-CtsPilotAuthenticatedFrame',
            'Unprotect-CtsPilotAuthenticatedFrame',
            'New-CtsPilotGuestRenewalChallenge',
            'Approve-CtsPilotGuestRenewalChallenge',
            'Complete-CtsPilotGuestRenewal',
            'Get-CtsPilotLeaseBound',
            'New-CtsPilotEnrollmentManifest',
            'Test-CtsPilotEnrollmentManifest'
        )

        foreach ($fnName in $script:AuthFunctionNames) {
            $cmd = & $script:ProductModule {
                param($Name)
                Get-Command -Name $Name -CommandType Function -ErrorAction Stop
            } $fnName
            Set-Item -Path ("Function:\{0}" -f $fnName) -Value $cmd.ScriptBlock
        }

        Initialize-CtsPilotTransportAuthType

        function Get-UpperSha256Hex {
            param([Parameter(Mandatory)][byte[]]$Bytes)
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToUpperInvariant()
            }
            finally {
                $sha.Dispose()
            }
        }

        function New-TestIdentityTuple {
            param([string]$Direction = 'Server')
            @{
                Direction   = $Direction
                RunId       = [guid]::NewGuid()
                AttemptId   = [guid]::NewGuid()
                Epoch       = [long]1
                VmId        = [guid]::NewGuid()
                BootId      = [guid]::NewGuid()
                GuardianPin = [guid]::NewGuid()
            }
        }

        function New-AuthenticatedPeerPair {
            param(
                [string]$Direction = 'Server',
                [byte[]]$Secret,
                [hashtable]$Tuple,
                [long]$GuestInitialDeadlineTicks = 0
            )
            if ($null -eq $Tuple) { $Tuple = New-TestIdentityTuple -Direction $Direction }
            $ownedSecret = $null
            if ($null -eq $Secret) {
                $ownedSecret = New-CtsPilotGuardianSecret -VmId $Tuple.VmId -GuardianPin $Tuple.GuardianPin
                $secretBytes = $ownedSecret.Secret
            }
            else {
                $secretBytes = $Secret
            }

            $hostSession = New-CtsPilotPeerAuthSession -SharedSecret $secretBytes -Role 'Host' -Direction $Tuple.Direction `
                -RunId $Tuple.RunId -AttemptId $Tuple.AttemptId -Epoch $Tuple.Epoch `
                -VmId $Tuple.VmId -BootId $Tuple.BootId -GuardianPin $Tuple.GuardianPin

            $guestParams = @{
                SharedSecret = $secretBytes
                Role         = 'Guest'
                Direction    = $Tuple.Direction
                RunId        = $Tuple.RunId
                AttemptId    = $Tuple.AttemptId
                Epoch        = $Tuple.Epoch
                VmId         = $Tuple.VmId
                BootId       = $Tuple.BootId
                GuardianPin  = $Tuple.GuardianPin
            }
            if ($PSBoundParameters.ContainsKey('GuestInitialDeadlineTicks')) {
                $guestParams['InitialDeadlineTicks'] = $GuestInitialDeadlineTicks
            }
            $guestSession = New-CtsPilotPeerAuthSession @guestParams

            $hChallenge = New-CtsPilotPeerChallenge -Session $hostSession
            $gChallenge = New-CtsPilotPeerChallenge -Session $guestSession
            $hResponse = New-CtsPilotPeerResponse -Session $hostSession -PeerChallenge $gChallenge
            $gResponse = New-CtsPilotPeerResponse -Session $guestSession -PeerChallenge $hChallenge
            $hAuth = Complete-CtsPilotPeerAuthentication -Session $hostSession -PeerResponse $gResponse
            $gAuth = Complete-CtsPilotPeerAuthentication -Session $guestSession -PeerResponse $hResponse

            [pscustomobject]@{
                Tuple        = $Tuple
                SecretObject = $ownedSecret
                SecretBytes  = $secretBytes
                Host         = $hostSession
                Guest        = $guestSession
                HostChallenge  = $hChallenge
                GuestChallenge = $gChallenge
                HostResponse   = $hResponse
                GuestResponse  = $gResponse
                HostAuth       = $hAuth
                GuestAuth      = $gAuth
            }
        }

        function Dispose-PeerPair {
            param($Pair)
            if ($null -eq $Pair) { return }
            if ($null -ne $Pair.Host) { $Pair.Host.Dispose() }
            if ($null -ne $Pair.Guest) { $Pair.Guest.Dispose() }
            if ($null -ne $Pair.SecretObject) { $Pair.SecretObject.Dispose() }
        }

        function Flip-FirstHexChar {
            param([Parameter(Mandatory)][string]$Hex)
            $replacement = if ($Hex[0] -eq '0') { '1' } else { '0' }
            return $replacement + $Hex.Substring(1)
        }

        function New-ValidLeaseBoundFixture {
            Get-CtsPilotLeaseBound `
                -TransportRoundTripMs 10 `
                -ProcessingSlackMs 20 `
                -SchedulerJitterMs 30 `
                -SuspendMarginMs 40 `
                -HeartbeatIntervalMs 50 `
                -MaxListenerAgeMs 100 `
                -RequestedLeaseMs 200 `
                -TicksPerMillisecond 10000
        }

        function New-ValidExecutableReceiptFixture {
            @{
                VolumeGuid      = '\\?\Volume{11111111-2222-4333-8444-555555555555}\'
                DirectoryFileId = '0123456789ABCDEF0123456789ABCDEF'
                FileId          = 'FEDCBA9876543210FEDCBA9876543210'
                ByteLength      = [long]4096
                Sha256          = ('A' * 64)
            }
        }

        function New-ValidManifestInputs {
            $serverVmId = [guid]::NewGuid()
            $clientVmId = [guid]::NewGuid()
            $serverPin = [guid]::NewGuid()
            $clientPin = [guid]::NewGuid()
            $serverSecret = New-CtsPilotGuardianSecret -VmId $serverVmId -GuardianPin $serverPin
            $clientSecret = New-CtsPilotGuardianSecret -VmId $clientVmId -GuardianPin $clientPin
            @{
                TrustedRoot             = 'C:\ctsReliability\pilot'
                RequireAdminOwner       = $true
                StoreId                 = [guid]::NewGuid()
                HostInstallation        = [guid]::NewGuid()
                SupervisorPin           = [guid]::NewGuid()
                AuthorityPublicKeySha256 = ('B' * 64)
                AnchorRegistryPath      = 'HKLM:\SOFTWARE\CtsPilot\Anchor'
                ServerVmId              = $serverVmId
                ClientVmId              = $clientVmId
                ServerGuardianPin       = $serverPin
                ClientGuardianPin       = $clientPin
                ServerSecretSha256      = $serverSecret.SecretSha256
                ClientSecretSha256      = $clientSecret.SecretSha256
                ExecutableReceipt       = New-ValidExecutableReceiptFixture
                LeaseBound              = New-ValidLeaseBoundFixture
                _ServerSecretObj        = $serverSecret
                _ClientSecretObj        = $clientSecret
            }
        }
    }

    Context '1. Per-Guardian Secrets (New-CtsPilotGuardianSecret)' {
        It 'generates distinct 32-byte non-zero secrets per (VmId, GuardianPin) with matching SHA-256' {
            $vmA = [guid]::NewGuid(); $pinA = [guid]::NewGuid()
            $vmB = [guid]::NewGuid(); $pinB = [guid]::NewGuid()
            $s1 = New-CtsPilotGuardianSecret -VmId $vmA -GuardianPin $pinA
            $s2 = New-CtsPilotGuardianSecret -VmId $vmB -GuardianPin $pinB
            $s3 = New-CtsPilotGuardianSecret -VmId $vmA -GuardianPin $pinA
            try {
                foreach ($entry in @(@($s1, $vmA, $pinA), @($s2, $vmB, $pinB), @($s3, $vmA, $pinA))) {
                    $obj = $entry[0]
                    $obj.Version | Should -Be 1
                    $obj.VmId | Should -Be $entry[1]
                    $obj.GuardianPin | Should -Be $entry[2]
                    $obj.BindingScope | Should -Be 'PerGuardian'
                    $obj.AuthorityModel | Should -Be 'CallerSuppliedOfflineContract'
                    $obj.IsDisposed | Should -BeFalse
                    $bytes = $obj.Secret
                    $bytes.Length | Should -Be 32
                    ($bytes | Where-Object { $_ -ne 0 }).Count | Should -BeGreaterThan 0
                    $obj.SecretSha256 | Should -MatchExactly '\A[0-9A-F]{64}\z'
                    $obj.SecretSha256 | Should -BeExactly (Get-UpperSha256Hex -Bytes $bytes)
                }

                $s1.SecretSha256 | Should -Not -BeExactly $s2.SecretSha256
                $s1.SecretSha256 | Should -Not -BeExactly $s3.SecretSha256
                $s2.SecretSha256 | Should -Not -BeExactly $s3.SecretSha256
            }
            finally {
                $s1.Dispose(); $s2.Dispose(); $s3.Dispose()
            }
        }

        It 'returns a defensive copy of secret bytes and zeroes internal secret on Dispose()' {
            $s = New-CtsPilotGuardianSecret -VmId ([guid]::NewGuid()) -GuardianPin ([guid]::NewGuid())
            try {
                $copy1 = $s.Secret
                $expectedSha = $s.SecretSha256
                [Array]::Clear($copy1, 0, $copy1.Length)

                $copy2 = $s.Secret
                (Get-UpperSha256Hex -Bytes $copy2) | Should -BeExactly $expectedSha

                $s.Dispose()
                $s.IsDisposed | Should -BeTrue
                { $s.Dispose() } | Should -Not -Throw
                ($null -eq $s.Secret) | Should -BeTrue
                { $null = $s.get_Secret() } | Should -Throw '*disposed*'
            }
            finally {
                $s.Dispose()
            }
        }

        It 'rejects empty VmId or empty GuardianPin' {
            { New-CtsPilotGuardianSecret -VmId ([guid]::Empty) -GuardianPin ([guid]::NewGuid()) } |
                Should -Throw -ErrorId 'PilotTransportAuthInvalidInput*'
            { New-CtsPilotGuardianSecret -VmId ([guid]::NewGuid()) -GuardianPin ([guid]::Empty) } |
                Should -Throw -ErrorId 'PilotTransportAuthInvalidInput*'
        }
    }

    Context '2. Mutual Challenge-Response Authentication' {
        It 'completes full Host-to-Guest and Guest-to-Host mutual auth for <Direction> direction with Seq starting at 0' -ForEach @(
            @{ Direction = 'Server' }
            @{ Direction = 'Client' }
        ) {
            $pair = New-AuthenticatedPeerPair -Direction $Direction
            try {
                $pair.HostChallenge.Role | Should -BeExactly 'Host'
                $pair.GuestChallenge.Role | Should -BeExactly 'Guest'
                $pair.HostChallenge.Direction | Should -BeExactly $Direction
                $pair.GuestChallenge.Direction | Should -BeExactly $Direction
                $pair.HostChallenge.NonceHex | Should -MatchExactly '\A[0-9a-f]{64}\z'
                $pair.GuestChallenge.NonceHex | Should -MatchExactly '\A[0-9a-f]{64}\z'
                $pair.HostChallenge.NonceHex | Should -Not -BeExactly $pair.GuestChallenge.NonceHex

                $pair.HostResponse.ResponderRole | Should -BeExactly 'Host'
                $pair.GuestResponse.ResponderRole | Should -BeExactly 'Guest'
                $pair.HostResponse.PeerNonceHex | Should -BeExactly $pair.GuestChallenge.NonceHex
                $pair.GuestResponse.PeerNonceHex | Should -BeExactly $pair.HostChallenge.NonceHex

                $pair.HostAuth.Authenticated | Should -BeTrue
                $pair.GuestAuth.Authenticated | Should -BeTrue
                $pair.HostAuth.State | Should -BeExactly 'Authenticated'
                $pair.GuestAuth.State | Should -BeExactly 'Authenticated'
                $pair.HostAuth.SendSeq | Should -Be 0
                $pair.HostAuth.RecvSeq | Should -Be 0
                $pair.GuestAuth.SendSeq | Should -Be 0
                $pair.GuestAuth.RecvSeq | Should -Be 0

                $pair.Host.Authenticated | Should -BeTrue
                $pair.Guest.Authenticated | Should -BeTrue
                ([string]$pair.Host.State) | Should -BeExactly 'Authenticated'
                ([string]$pair.Guest.State) | Should -BeExactly 'Authenticated'
                $pair.Host.SendSeq | Should -Be 0
                $pair.Host.RecvSeq | Should -Be 0
                $pair.Guest.SendSeq | Should -Be 0
                $pair.Guest.RecvSeq | Should -Be 0
            }
            finally {
                Dispose-PeerPair $pair
            }
        }

        It 'rejects short (<32 bytes) or all-zero secrets, Epoch <= 0, empty GUIDs, and invalid InitialDeadlineTicks' {
            $tuple = New-TestIdentityTuple
            $validSecret = New-CtsPilotGuardianSecret -VmId $tuple.VmId -GuardianPin $tuple.GuardianPin
            try {
                { New-CtsPilotPeerAuthSession -SharedSecret ([byte[]]@()) -Role 'Host' -Direction 'Server' `
                    -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch 1 -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidSecret*'

                $shortSecret = [byte[]]::new(31)
                for ($i = 0; $i -lt 31; $i++) { $shortSecret[$i] = 7 }
                { New-CtsPilotPeerAuthSession -SharedSecret $shortSecret -Role 'Host' -Direction 'Server' `
                    -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch 1 -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidSecret*'

                $zeroSecret = [byte[]]::new(32)
                { New-CtsPilotPeerAuthSession -SharedSecret $zeroSecret -Role 'Host' -Direction 'Server' `
                    -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch 1 -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidSecret*'

                foreach ($badEpoch in @([long]0, [long]-5)) {
                    { New-CtsPilotPeerAuthSession -SharedSecret $validSecret.Secret -Role 'Host' -Direction 'Server' `
                        -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $badEpoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin } |
                        Should -Throw -ErrorId 'PilotTransportAuthInvalidInput*'
                }

                foreach ($guidField in @('RunId', 'AttemptId', 'VmId', 'BootId', 'GuardianPin')) {
                    $params = @{
                        SharedSecret = $validSecret.Secret
                        Role         = 'Host'
                        Direction    = 'Server'
                        RunId        = $tuple.RunId
                        AttemptId    = $tuple.AttemptId
                        Epoch        = [long]1
                        VmId         = $tuple.VmId
                        BootId       = $tuple.BootId
                        GuardianPin  = $tuple.GuardianPin
                    }
                    $params[$guidField] = [guid]::Empty
                    { New-CtsPilotPeerAuthSession @params } | Should -Throw -ErrorId 'PilotTransportAuthInvalidInput*'
                }

                { New-CtsPilotPeerAuthSession -SharedSecret $validSecret.Secret -Role 'Host' -Direction 'Server' `
                    -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch 1 -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin `
                    -InitialDeadlineTicks 1000 } |
                    Should -Throw -ErrorId 'PilotTransportAuthRoleMismatch*'

                { New-CtsPilotPeerAuthSession -SharedSecret $validSecret.Secret -Role 'Guest' -Direction 'Server' `
                    -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch 1 -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin `
                    -InitialDeadlineTicks 0 } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidInput*'
            }
            finally {
                $validSecret.Dispose()
            }
        }

        It 'rejects duplicate New-CtsPilotPeerChallenge and same-role challenge or response' {
            $tuple = New-TestIdentityTuple
            $sec = New-CtsPilotGuardianSecret -VmId $tuple.VmId -GuardianPin $tuple.GuardianPin
            $host1 = New-CtsPilotPeerAuthSession -SharedSecret $sec.Secret -Role 'Host' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            $host2 = New-CtsPilotPeerAuthSession -SharedSecret $sec.Secret -Role 'Host' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            $guest = New-CtsPilotPeerAuthSession -SharedSecret $sec.Secret -Role 'Guest' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            try {
                $c1 = New-CtsPilotPeerChallenge -Session $host1
                { New-CtsPilotPeerChallenge -Session $host1 } | Should -Throw -ErrorId 'PilotTransportAuthInvalidState*'

                $c2 = New-CtsPilotPeerChallenge -Session $host2
                { New-CtsPilotPeerResponse -Session $host1 -PeerChallenge $c2 } | Should -Throw -ErrorId 'PilotTransportAuthRoleMismatch*'

                $cg = New-CtsPilotPeerChallenge -Session $guest
                $rh1 = New-CtsPilotPeerResponse -Session $host1 -PeerChallenge $cg
                $badResp = $rh1.Clone()
                $badResp.ResponderRole = 'Guest'
                { Complete-CtsPilotPeerAuthentication -Session $host1 -PeerResponse $badResp } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'
                ([string]$host1.State) | Should -BeExactly 'Faulted'
            }
            finally {
                $host1.Dispose(); $host2.Dispose(); $guest.Dispose(); $sec.Dispose()
            }
        }

        It 'rejects wrong binding field <Field> in challenge and response' -ForEach @(
            @{ Field = 'RunId' }
            @{ Field = 'AttemptId' }
            @{ Field = 'Epoch' }
            @{ Field = 'VmId' }
            @{ Field = 'BootId' }
            @{ Field = 'GuardianPin' }
            @{ Field = 'Direction' }
        ) {
            $tuple = New-TestIdentityTuple -Direction 'Server'
            $sec = New-CtsPilotGuardianSecret -VmId $tuple.VmId -GuardianPin $tuple.GuardianPin
            $hostSession = New-CtsPilotPeerAuthSession -SharedSecret $sec.Secret -Role 'Host' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            $guestSession = New-CtsPilotPeerAuthSession -SharedSecret $sec.Secret -Role 'Guest' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            try {
                $hc = New-CtsPilotPeerChallenge -Session $hostSession
                $gc = New-CtsPilotPeerChallenge -Session $guestSession

                $mutatedChallenge = $gc.Clone()
                $mutatedChallenge[$Field] = switch ($Field) {
                    'Epoch' { [long]($gc['Epoch'] + 1) }
                    'Direction' { 'Client' }
                    default { [guid]::NewGuid() }
                }
                { New-CtsPilotPeerResponse -Session $hostSession -PeerChallenge $mutatedChallenge } |
                    Should -Throw -ErrorId 'PilotTransportAuthBindingMismatch*'

                $null = New-CtsPilotPeerResponse -Session $hostSession -PeerChallenge $gc
                $gr = New-CtsPilotPeerResponse -Session $guestSession -PeerChallenge $hc
                $mutatedResponse = $gr.Clone()
                $mutatedResponse[$Field] = $mutatedChallenge[$Field]
                { Complete-CtsPilotPeerAuthentication -Session $hostSession -PeerResponse $mutatedResponse } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'
                ([string]$hostSession.State) | Should -BeExactly 'Faulted'
            }
            finally {
                $hostSession.Dispose(); $guestSession.Dispose(); $sec.Dispose()
            }
        }

        It 'rejects tampered MacHex and wrong secret, faulting the session' {
            $tuple = New-TestIdentityTuple -Direction 'Client'
            $sec1 = New-CtsPilotGuardianSecret -VmId $tuple.VmId -GuardianPin $tuple.GuardianPin
            $sec2 = New-CtsPilotGuardianSecret -VmId $tuple.VmId -GuardianPin $tuple.GuardianPin

            # Tampered MacHex
            $h1 = New-CtsPilotPeerAuthSession -SharedSecret $sec1.Secret -Role 'Host' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            $g1 = New-CtsPilotPeerAuthSession -SharedSecret $sec1.Secret -Role 'Guest' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin

            # Wrong secret
            $h2 = New-CtsPilotPeerAuthSession -SharedSecret $sec1.Secret -Role 'Host' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            $gWrong = New-CtsPilotPeerAuthSession -SharedSecret $sec2.Secret -Role 'Guest' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            try {
                $hc1 = New-CtsPilotPeerChallenge -Session $h1
                $gc1 = New-CtsPilotPeerChallenge -Session $g1
                $null = New-CtsPilotPeerResponse -Session $h1 -PeerChallenge $gc1
                $gr1 = New-CtsPilotPeerResponse -Session $g1 -PeerChallenge $hc1
                $tamperedResp = $gr1.Clone()
                $tamperedResp.MacHex = Flip-FirstHexChar -Hex $gr1.MacHex

                { Complete-CtsPilotPeerAuthentication -Session $h1 -PeerResponse $tamperedResp } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'
                ([string]$h1.State) | Should -BeExactly 'Faulted'
                $h1.Authenticated | Should -BeFalse
                { Complete-CtsPilotPeerAuthentication -Session $h1 -PeerResponse $gr1 } |
                    Should -Throw -ErrorId 'PilotTransportAuthSessionFaulted*'
                { Protect-CtsPilotAuthenticatedFrame -Session $h1 -FrameType 'Ping' -Payload ([byte[]]@(1)) } |
                    Should -Throw -ErrorId 'PilotTransportAuthSessionFaulted*'

                $hc2 = New-CtsPilotPeerChallenge -Session $h2
                $gcWrong = New-CtsPilotPeerChallenge -Session $gWrong
                $null = New-CtsPilotPeerResponse -Session $h2 -PeerChallenge $gcWrong
                $grWrong = New-CtsPilotPeerResponse -Session $gWrong -PeerChallenge $hc2
                { Complete-CtsPilotPeerAuthentication -Session $h2 -PeerResponse $grWrong } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'
                ([string]$h2.State) | Should -BeExactly 'Faulted'
            }
            finally {
                $h1.Dispose(); $g1.Dispose(); $h2.Dispose(); $gWrong.Dispose()
                $sec1.Dispose(); $sec2.Dispose()
            }
        }

        It 'rejects replayed challenge/response and operations on a disposed session' {
            $pair = New-AuthenticatedPeerPair -Direction 'Server'
            try {
                { New-CtsPilotPeerResponse -Session $pair.Host -PeerChallenge $pair.GuestChallenge } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidState*'
                { Complete-CtsPilotPeerAuthentication -Session $pair.Host -PeerResponse $pair.GuestResponse } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidState*'

                $pair.Host.Dispose()
                $pair.Host.IsDisposed | Should -BeTrue
                ([string]$pair.Host.State) | Should -BeExactly 'Disposed'
                $pair.Host.Authenticated | Should -BeFalse
                { $pair.Host.Dispose() } | Should -Not -Throw

                { New-CtsPilotPeerChallenge -Session $pair.Host } | Should -Throw -ErrorId 'PilotTransportAuthSessionDisposed*'
                { New-CtsPilotPeerResponse -Session $pair.Host -PeerChallenge $pair.GuestChallenge } | Should -Throw -ErrorId 'PilotTransportAuthSessionDisposed*'
                { Complete-CtsPilotPeerAuthentication -Session $pair.Host -PeerResponse $pair.GuestResponse } | Should -Throw -ErrorId 'PilotTransportAuthSessionDisposed*'
                { Protect-CtsPilotAuthenticatedFrame -Session $pair.Host -FrameType 'Ping' -Payload ([byte[]]@(1)) } | Should -Throw -ErrorId 'PilotTransportAuthSessionDisposed*'
                $gFrame = Protect-CtsPilotAuthenticatedFrame -Session $pair.Guest -FrameType 'Ping' -Payload ([byte[]]@(1))
                { Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Host -Frame $gFrame } | Should -Throw -ErrorId 'PilotTransportAuthSessionDisposed*'
                { Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Host -GuestChallengeFrame $gFrame } | Should -Throw -ErrorId 'PilotTransportAuthSessionDisposed*'
            }
            finally {
                Dispose-PeerPair $pair
            }
        }
    }

    Context '3. Direction-Bound Authenticated Frames' {
        It 'performs bidirectional monotonic Seq = 1, 2, ... roundtrips including empty payload' {
            $pair = New-AuthenticatedPeerPair -Direction 'Server'
            try {
                $p1 = [Text.Encoding]::UTF8.GetBytes('host-hello-1')
                $p2 = [byte[]]@()
                $g1 = [Text.Encoding]::UTF8.GetBytes('guest-ack-1')
                $g2 = [byte[]]@(10, 20, 30, 40)

                $hf1 = Protect-CtsPilotAuthenticatedFrame -Session $pair.Host -FrameType 'Control.Init' -Payload $p1
                $hf2 = Protect-CtsPilotAuthenticatedFrame -Session $pair.Host -FrameType 'Heartbeat_Empty' -Payload $p2
                $hf1.Seq | Should -Be 1
                $hf2.Seq | Should -Be 2
                $pair.Host.SendSeq | Should -Be 2

                $u1 = Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Guest -Frame $hf1
                $u1.Verified | Should -BeTrue
                $u1.Seq | Should -Be 1
                $u1.FromRole | Should -BeExactly 'Host'
                $u1.FrameType | Should -BeExactly 'Control.Init'
                ([Convert]::ToBase64String($u1.Payload)) | Should -BeExactly ([Convert]::ToBase64String($p1))

                $u2 = Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Guest -Frame $hf2
                $u2.Verified | Should -BeTrue
                $u2.Seq | Should -Be 2
                $u2.Payload.Length | Should -Be 0
                $pair.Guest.RecvSeq | Should -Be 2

                $gf1 = Protect-CtsPilotAuthenticatedFrame -Session $pair.Guest -FrameType 'Guest.Ack-1' -Payload $g1
                $gf2 = Protect-CtsPilotAuthenticatedFrame -Session $pair.Guest -FrameType 'Guest.Ack-2' -Payload $g2
                $gf1.Seq | Should -Be 1
                $gf2.Seq | Should -Be 2
                $pair.Guest.SendSeq | Should -Be 2

                $ug1 = Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Host -Frame $gf1
                $ug2 = Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Host -Frame $gf2
                $ug1.Seq | Should -Be 1
                $ug2.Seq | Should -Be 2
                ([Convert]::ToBase64String($ug1.Payload)) | Should -BeExactly ([Convert]::ToBase64String($g1))
                ([Convert]::ToBase64String($ug2.Payload)) | Should -BeExactly ([Convert]::ToBase64String($g2))
                $pair.Host.RecvSeq | Should -Be 2
            }
            finally {
                Dispose-PeerPair $pair
            }
        }

        It 'rejects frame operations before authentication, replay, out-of-order Seq, and sender reflection' {
            $tuple = New-TestIdentityTuple -Direction 'Server'
            $sec = New-CtsPilotGuardianSecret -VmId $tuple.VmId -GuardianPin $tuple.GuardianPin
            $unauth = New-CtsPilotPeerAuthSession -SharedSecret $sec.Secret -Role 'Host' -Direction $tuple.Direction `
                -RunId $tuple.RunId -AttemptId $tuple.AttemptId -Epoch $tuple.Epoch -VmId $tuple.VmId -BootId $tuple.BootId -GuardianPin $tuple.GuardianPin
            $pair = New-AuthenticatedPeerPair -Direction 'Server'
            try {
                { Protect-CtsPilotAuthenticatedFrame -Session $unauth -FrameType 'Early' -Payload ([byte[]]@(1)) } |
                    Should -Throw -ErrorId 'PilotTransportAuthNotAuthenticated*'

                $hf1 = Protect-CtsPilotAuthenticatedFrame -Session $pair.Host -FrameType 'Msg' -Payload ([byte[]]@(1))
                $hf2 = Protect-CtsPilotAuthenticatedFrame -Session $pair.Host -FrameType 'Msg' -Payload ([byte[]]@(2))

                # Out-of-order: deliver Seq 2 before Seq 1
                { Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Guest -Frame $hf2 } |
                    Should -Throw -ErrorId 'PilotTransportAuthOutOfOrderFrame*'
                $pair.Guest.RecvSeq | Should -Be 0

                # Valid Seq 1
                $null = Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Guest -Frame $hf1
                $pair.Guest.RecvSeq | Should -Be 1

                # Replay Seq 1
                { Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Guest -Frame $hf1 } |
                    Should -Throw -ErrorId 'PilotTransportAuthReplayDetected*'

                # Sender reflection (Host tries to unprotect its own Host frame)
                { Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Host -Frame $hf2 } |
                    Should -Throw -ErrorId 'PilotTransportAuthRoleMismatch*'

                # Valid Seq 2 still accepted cleanly
                ($null -ne (Unprotect-CtsPilotAuthenticatedFrame -Session $pair.Guest -Frame $hf2)) | Should -BeTrue
            }
            finally {
                $unauth.Dispose(); $sec.Dispose()
                Dispose-PeerPair $pair
            }
        }

        It 'rejects tampered payload, malformed Base64, tampered MAC, unexpected frame key, and cross-session key reuse' {
            $sharedTuple = New-TestIdentityTuple -Direction 'Server'
            $serverSecret = New-CtsPilotGuardianSecret -VmId $sharedTuple.VmId -GuardianPin $sharedTuple.GuardianPin
            $clientSecret = New-CtsPilotGuardianSecret -VmId $sharedTuple.VmId -GuardianPin $sharedTuple.GuardianPin

            $serverPair = New-AuthenticatedPeerPair -Direction 'Server' -Secret $serverSecret.Secret -Tuple $sharedTuple
            $clientGuardianSameTuplePair = New-AuthenticatedPeerPair -Direction 'Server' -Secret $clientSecret.Secret -Tuple $sharedTuple
            $clientDirectionPair = New-AuthenticatedPeerPair -Direction 'Client'
            try {
                $frame = Protect-CtsPilotAuthenticatedFrame -Session $serverPair.Host -FrameType 'PayloadTest' -Payload ([byte[]]@(1, 2, 3, 4))

                $tamperedPayload = $frame.Clone()
                $tamperedPayload.PayloadBase64 = [Convert]::ToBase64String([byte[]]@(9, 9, 9, 9))
                { Unprotect-CtsPilotAuthenticatedFrame -Session $serverPair.Guest -Frame $tamperedPayload } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'

                $badBase64 = $frame.Clone()
                $badBase64.PayloadBase64 = 'not!valid!b64'
                { Unprotect-CtsPilotAuthenticatedFrame -Session $serverPair.Guest -Frame $badBase64 } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'

                $tamperedMac = $frame.Clone()
                $tamperedMac.MacHex = Flip-FirstHexChar -Hex $frame.MacHex
                { Unprotect-CtsPilotAuthenticatedFrame -Session $serverPair.Guest -Frame $tamperedMac } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'

                $extraKey = $frame.Clone()
                $extraKey['Sneaky'] = 'x'
                { Unprotect-CtsPilotAuthenticatedFrame -Session $serverPair.Guest -Frame $extraKey } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'

                # Cross-session key reuse: Client guardian secret cannot decrypt/verify Server guardian session
                { Unprotect-CtsPilotAuthenticatedFrame -Session $clientGuardianSameTuplePair.Guest -Frame $frame } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'

                # Cross-direction reuse: Client direction session rejects Server direction frame
                { Unprotect-CtsPilotAuthenticatedFrame -Session $clientDirectionPair.Guest -Frame $frame } |
                    Should -Throw -ErrorId 'PilotTransportAuthBindingMismatch*'
            }
            finally {
                Dispose-PeerPair $serverPair
                Dispose-PeerPair $clientGuardianSameTuplePair
                Dispose-PeerPair $clientDirectionPair
                $serverSecret.Dispose()
                $clientSecret.Dispose()
            }
        }
    }

    Context '4. Guest-Issued Single-Use Lease Renewal' {
        It 'advances CurrentDeadlineTicks -> CandidateDeadlineTicks across consecutive renewals' {
            $pair = New-AuthenticatedPeerPair -Direction 'Client' -GuestInitialDeadlineTicks 1000
            try {
                $pair.Guest.HasCurrentDeadline | Should -BeTrue
                $pair.Guest.CurrentDeadlineTicks | Should -Be 1000

                $ch1 = New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 500 -LeaseDurationTicks 1000
                $ch1.CandidateDeadlineTicks | Should -Be 1500
                $grant1 = Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Host -GuestChallengeFrame $ch1
                $grant1.Granted | Should -BeTrue
                $grant1.RenewalId | Should -Be $ch1.RenewalId

                $done1 = Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $grant1 -LocalNowTicks 800
                $done1.Renewed | Should -BeTrue
                $done1.PreviousDeadlineTicks | Should -Be 1000
                $done1.NewDeadlineTicks | Should -Be 1500
                $pair.Guest.CurrentDeadlineTicks | Should -Be 1500
                $pair.Guest.LeaseLost | Should -BeFalse

                # Second renewal
                $ch2 = New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 1200 -LeaseDurationTicks 1000
                $grant2 = Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Host -GuestChallengeFrame $ch2
                $done2 = Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $grant2 -LocalNowTicks 1400
                $done2.PreviousDeadlineTicks | Should -Be 1500
                $done2.NewDeadlineTicks | Should -Be 2200
                $pair.Guest.CurrentDeadlineTicks | Should -Be 2200
            }
            finally {
                Dispose-PeerPair $pair
            }
        }

        It 'rejects replayed HostGrantFrame and duplicate RenewalId on Host' {
            $pair = New-AuthenticatedPeerPair -Direction 'Client' -GuestInitialDeadlineTicks 1000
            try {
                $ch1 = New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 500 -LeaseDurationTicks 1000
                $grant1 = Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Host -GuestChallengeFrame $ch1
                $null = Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $grant1 -LocalNowTicks 600

                # Replaying HostGrantFrame directly when no renewal is pending
                { Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $grant1 -LocalNowTicks 700 } |
                    Should -Throw -ErrorId 'PilotTransportAuthNoPendingRenewal*'

                # Replaying HostGrantFrame even after issuing a new pending renewal
                $ch2 = New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 750 -LeaseDurationTicks 1000
                { Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $grant1 -LocalNowTicks 800 } |
                    Should -Throw -ErrorId 'PilotTransportAuthReplayDetected*'

                # Host rejects replayed GuestChallengeFrame
                { Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Host -GuestChallengeFrame $ch1 } |
                    Should -Throw -ErrorId 'PilotTransportAuthReplayDetected*'

                # Cleanly complete ch2 to confirm state was not corrupted
                $grant2 = Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Host -GuestChallengeFrame $ch2
                $done2 = Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $grant2 -LocalNowTicks 850
                $done2.NewDeadlineTicks | Should -Be 1750
            }
            finally {
                Dispose-PeerPair $pair
            }
        }

        It 'latches LeaseLost when grant arrives at or after LocalNowTicks == CurrentDeadlineTicks' {
            $pair = New-AuthenticatedPeerPair -Direction 'Client' -GuestInitialDeadlineTicks 1000
            try {
                $ch = New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 500 -LeaseDurationTicks 1000
                $grant = Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Host -GuestChallengeFrame $ch

                { Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $grant -LocalNowTicks 1000 } |
                    Should -Throw -ErrorId 'PilotTransportAuthLeaseExpired*'
                $pair.Guest.LeaseLost | Should -BeTrue
                $pair.Guest.CurrentDeadlineTicks | Should -Be 1000

                { New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 1001 -LeaseDurationTicks 1000 } |
                    Should -Throw -ErrorId 'PilotTransportAuthLeaseLost*'
            }
            finally {
                Dispose-PeerPair $pair
            }
        }

        It 'latches LeaseLost on clock regression (LocalNowTicks < OldLastTicks)' {
            $pairComplete = New-AuthenticatedPeerPair -Direction 'Client' -GuestInitialDeadlineTicks 1000
            $pairIssue = New-AuthenticatedPeerPair -Direction 'Client' -GuestInitialDeadlineTicks 1000
            try {
                $ch1 = New-CtsPilotGuestRenewalChallenge -Session $pairComplete.Guest -LocalNowTicks 500 -LeaseDurationTicks 1000
                $grant1 = Approve-CtsPilotGuestRenewalChallenge -HostSession $pairComplete.Host -GuestChallengeFrame $ch1
                { Complete-CtsPilotGuestRenewal -GuestSession $pairComplete.Guest -HostGrantFrame $grant1 -LocalNowTicks 499 } |
                    Should -Throw -ErrorId 'PilotTransportAuthClockRegression*'
                $pairComplete.Guest.LeaseLost | Should -BeTrue
                { New-CtsPilotGuestRenewalChallenge -Session $pairComplete.Guest -LocalNowTicks 600 -LeaseDurationTicks 1000 } |
                    Should -Throw -ErrorId 'PilotTransportAuthLeaseLost*'

                $ch2 = New-CtsPilotGuestRenewalChallenge -Session $pairIssue.Guest -LocalNowTicks 500 -LeaseDurationTicks 1000
                $grant2 = Approve-CtsPilotGuestRenewalChallenge -HostSession $pairIssue.Host -GuestChallengeFrame $ch2
                $null = Complete-CtsPilotGuestRenewal -GuestSession $pairIssue.Guest -HostGrantFrame $grant2 -LocalNowTicks 600
                { New-CtsPilotGuestRenewalChallenge -Session $pairIssue.Guest -LocalNowTicks 599 -LeaseDurationTicks 1000 } |
                    Should -Throw -ErrorId 'PilotTransportAuthClockRegression*'
                $pairIssue.Guest.LeaseLost | Should -BeTrue
            }
            finally {
                Dispose-PeerPair $pairComplete
                Dispose-PeerPair $pairIssue
            }
        }

        It 'rejects wrong RenewalId, non-ascending deadline, duplicate pending challenge, and role mismatches' {
            $pair = New-AuthenticatedPeerPair -Direction 'Client' -GuestInitialDeadlineTicks 1000
            $otherPair = New-AuthenticatedPeerPair -Direction 'Client' -GuestInitialDeadlineTicks 1000
            try {
                # Non-ascending deadline (candidate 1000 <= current 1000)
                { New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 600 -LeaseDurationTicks 400 } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidInput*'

                # Role mismatches
                { New-CtsPilotGuestRenewalChallenge -Session $pair.Host -LocalNowTicks 600 -LeaseDurationTicks 1000 } |
                    Should -Throw -ErrorId 'PilotTransportAuthRoleMismatch*'

                $ch = New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 600 -LeaseDurationTicks 1000
                { New-CtsPilotGuestRenewalChallenge -Session $pair.Guest -LocalNowTicks 610 -LeaseDurationTicks 1000 } |
                    Should -Throw -ErrorId 'PilotTransportAuthRenewalPending*'
                { Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Guest -GuestChallengeFrame $ch } |
                    Should -Throw -ErrorId 'PilotTransportAuthRoleMismatch*'

                # Wrong session binding / RenewalId from another session pair is rejected
                $otherCh = New-CtsPilotGuestRenewalChallenge -Session $otherPair.Guest -LocalNowTicks 600 -LeaseDurationTicks 1000
                $otherGrant = Approve-CtsPilotGuestRenewalChallenge -HostSession $otherPair.Host -GuestChallengeFrame $otherCh
                { Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $otherGrant -LocalNowTicks 700 } |
                    Should -Throw -ErrorId 'PilotTransportAuthBindingMismatch*'

                # Same tuple + secret on a separate session pair still fails nonce/MAC verification
                $sameTuplePair = New-AuthenticatedPeerPair -Direction 'Client' -Secret $pair.SecretBytes -Tuple $pair.Tuple -GuestInitialDeadlineTicks 1000
                try {
                    $sameCh = New-CtsPilotGuestRenewalChallenge -Session $sameTuplePair.Guest -LocalNowTicks 600 -LeaseDurationTicks 1000
                    $sameGrant = Approve-CtsPilotGuestRenewalChallenge -HostSession $sameTuplePair.Host -GuestChallengeFrame $sameCh
                    { Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $sameGrant -LocalNowTicks 700 } |
                        Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'
                }
                finally {
                    Dispose-PeerPair $sameTuplePair
                }

                # Tampering top-level RenewalId on valid grant is caught
                $grant = Approve-CtsPilotGuestRenewalChallenge -HostSession $pair.Host -GuestChallengeFrame $ch
                $badGrant = $grant.Clone()
                $badGrant.RenewalId = [guid]::NewGuid()
                { Complete-CtsPilotGuestRenewal -GuestSession $pair.Guest -HostGrantFrame $badGrant -LocalNowTicks 700 } |
                    Should -Throw -ErrorId 'PilotTransportAuthVerificationFailed*'
            }
            finally {
                Dispose-PeerPair $pair
                Dispose-PeerPair $otherPair
            }
        }
    }

    Context '5. Conservative Lease Bound (Get-CtsPilotLeaseBound)' {
        It 'computes exact MinimumSafeLeaseMs, ticks, and margins for valid inputs and exact boundaries' {
            $bound = New-ValidLeaseBoundFixture
            $bound.Valid | Should -BeTrue
            $bound.MinimumSafeLeaseMs | Should -Be 110
            $bound.RequestedLeaseMs | Should -Be 200
            $bound.MaxListenerAgeMs | Should -Be 100
            $bound.HeartbeatIntervalMs | Should -Be 50
            $bound.MinimumSafeLeaseTicks | Should -Be 1100000
            $bound.RequestedLeaseTicks | Should -Be 2000000
            $bound.MaxListenerAgeTicks | Should -Be 1000000
            $bound.HeartbeatIntervalTicks | Should -Be 500000
            $bound.AuthorityModel | Should -BeExactly 'CallerSuppliedOfflineContract'

            # Tight boundary equality: 2*RTT(10) + Slack(20) + Jitter(30) + Suspend(40) = 110;
            # 2*Heartbeat(55) = 110; MaxListenerAge = 30 = RTT+Slack; RequestedLease = 110 = MinimumSafeLease
            $tight = Get-CtsPilotLeaseBound `
                -TransportRoundTripMs 10 -ProcessingSlackMs 20 -SchedulerJitterMs 30 -SuspendMarginMs 40 `
                -HeartbeatIntervalMs 55 -MaxListenerAgeMs 30 -RequestedLeaseMs 110 -TicksPerMillisecond 10000
            $tight.Valid | Should -BeTrue
            $tight.MinimumSafeLeaseMs | Should -Be 110
        }

        It 'rejects unsafe lease bounds' {
            # RequestedLeaseMs < MinimumSafeLeaseMs (109 < 110)
            { Get-CtsPilotLeaseBound -TransportRoundTripMs 10 -ProcessingSlackMs 20 -SchedulerJitterMs 30 -SuspendMarginMs 40 `
                -HeartbeatIntervalMs 50 -MaxListenerAgeMs 100 -RequestedLeaseMs 109 -TicksPerMillisecond 10000 } |
                Should -Throw -ErrorId 'PilotTransportAuthUnsafeLeaseBound*'

            # 2 * HeartbeatIntervalMs > MinimumSafeLeaseMs (112 > 110)
            { Get-CtsPilotLeaseBound -TransportRoundTripMs 10 -ProcessingSlackMs 20 -SchedulerJitterMs 30 -SuspendMarginMs 40 `
                -HeartbeatIntervalMs 56 -MaxListenerAgeMs 100 -RequestedLeaseMs 200 -TicksPerMillisecond 10000 } |
                Should -Throw -ErrorId 'PilotTransportAuthUnsafeLeaseBound*'

            # MaxListenerAgeMs < TransportRoundTripMs + ProcessingSlackMs (29 < 30)
            { Get-CtsPilotLeaseBound -TransportRoundTripMs 10 -ProcessingSlackMs 20 -SchedulerJitterMs 30 -SuspendMarginMs 40 `
                -HeartbeatIntervalMs 50 -MaxListenerAgeMs 29 -RequestedLeaseMs 200 -TicksPerMillisecond 10000 } |
                Should -Throw -ErrorId 'PilotTransportAuthUnsafeLeaseBound*'

            # MaxListenerAgeMs > RequestedLeaseMs (201 > 200)
            { Get-CtsPilotLeaseBound -TransportRoundTripMs 10 -ProcessingSlackMs 20 -SchedulerJitterMs 30 -SuspendMarginMs 40 `
                -HeartbeatIntervalMs 50 -MaxListenerAgeMs 201 -RequestedLeaseMs 200 -TicksPerMillisecond 10000 } |
                Should -Throw -ErrorId 'PilotTransportAuthUnsafeLeaseBound*'
        }

        It 'rejects non-positive inputs and Int64 overflow cases' {
            foreach ($paramName in @('TransportRoundTripMs', 'ProcessingSlackMs', 'SchedulerJitterMs', 'SuspendMarginMs',
                'HeartbeatIntervalMs', 'MaxListenerAgeMs', 'RequestedLeaseMs', 'TicksPerMillisecond')) {
                foreach ($bad in @([long]0, [long]-1)) {
                    $p = @{
                        TransportRoundTripMs = [long]10
                        ProcessingSlackMs    = [long]20
                        SchedulerJitterMs    = [long]30
                        SuspendMarginMs      = [long]40
                        HeartbeatIntervalMs  = [long]50
                        MaxListenerAgeMs     = [long]100
                        RequestedLeaseMs     = [long]200
                        TicksPerMillisecond  = [long]10000
                    }
                    $p[$paramName] = $bad
                    { Get-CtsPilotLeaseBound @p } | Should -Throw -ErrorId 'PilotTransportAuthInvalidInput*'
                }
            }

            # 2 * TransportRoundTripMs overflow
            { Get-CtsPilotLeaseBound -TransportRoundTripMs ([long]::MaxValue) -ProcessingSlackMs 1 -SchedulerJitterMs 1 -SuspendMarginMs 1 `
                -HeartbeatIntervalMs 1 -MaxListenerAgeMs 1 -RequestedLeaseMs 1 -TicksPerMillisecond 1 } |
                Should -Throw -ErrorId 'PilotTransportAuthLeaseOverflow*'

            # Sum overflow in MinimumSafeLeaseMs
            { Get-CtsPilotLeaseBound -TransportRoundTripMs 10 -ProcessingSlackMs ([long]::MaxValue) -SchedulerJitterMs 1 -SuspendMarginMs 1 `
                -HeartbeatIntervalMs 1 -MaxListenerAgeMs 1 -RequestedLeaseMs 1 -TicksPerMillisecond 1 } |
                Should -Throw -ErrorId 'PilotTransportAuthLeaseOverflow*'

            # 2 * HeartbeatIntervalMs overflow
            { Get-CtsPilotLeaseBound -TransportRoundTripMs 10 -ProcessingSlackMs 20 -SchedulerJitterMs 30 -SuspendMarginMs 40 `
                -HeartbeatIntervalMs ([long]::MaxValue) -MaxListenerAgeMs 100 -RequestedLeaseMs 200 -TicksPerMillisecond 1 } |
                Should -Throw -ErrorId 'PilotTransportAuthLeaseOverflow*'

            # Ticks multiplication overflow
            { Get-CtsPilotLeaseBound -TransportRoundTripMs 10 -ProcessingSlackMs 20 -SchedulerJitterMs 30 -SuspendMarginMs 40 `
                -HeartbeatIntervalMs 50 -MaxListenerAgeMs 100 -RequestedLeaseMs 200 -TicksPerMillisecond ([long]::MaxValue) } |
                Should -Throw -ErrorId 'PilotTransportAuthLeaseOverflow*'
        }
    }

    Context '6. Enrollment Manifest (New-CtsPilotEnrollmentManifest / Test-CtsPilotEnrollmentManifest)' {
        It 'creates and validates a valid manifest with LiveActivationAuthorized = $false' {
            $inputs = New-ValidManifestInputs
            try {
                $manifest = New-CtsPilotEnrollmentManifest `
                    -TrustedRoot $inputs.TrustedRoot `
                    -RequireAdminOwner $inputs.RequireAdminOwner `
                    -StoreId $inputs.StoreId `
                    -HostInstallation $inputs.HostInstallation `
                    -SupervisorPin $inputs.SupervisorPin `
                    -AuthorityPublicKeySha256 $inputs.AuthorityPublicKeySha256 `
                    -AnchorRegistryPath $inputs.AnchorRegistryPath `
                    -ServerVmId $inputs.ServerVmId `
                    -ClientVmId $inputs.ClientVmId `
                    -ServerGuardianPin $inputs.ServerGuardianPin `
                    -ClientGuardianPin $inputs.ClientGuardianPin `
                    -ServerSecretSha256 $inputs.ServerSecretSha256 `
                    -ClientSecretSha256 $inputs.ClientSecretSha256 `
                    -ExecutableReceipt $inputs.ExecutableReceipt `
                    -LeaseBound $inputs.LeaseBound

                $manifest.LiveActivationAuthorized | Should -BeFalse
                $validation = Test-CtsPilotEnrollmentManifest -Manifest $manifest
                $validation.Valid | Should -BeTrue
                $validation.Version | Should -Be 1
                $validation.LiveActivationAuthorized | Should -BeFalse
                $validation.AuthorityModel | Should -BeExactly 'CallerSuppliedOfflineContract'
                $validation.ManifestSha256 | Should -MatchExactly '\A[0-9A-F]{64}\z'
            }
            finally {
                $inputs._ServerSecretObj.Dispose()
                $inputs._ClientSecretObj.Dispose()
            }
        }

        It 'rejects shared secret SHA-256, same VmId, same GuardianPin, and LiveActivationAuthorized = $true' {
            $inputs = New-ValidManifestInputs
            try {
                $baseManifest = New-CtsPilotEnrollmentManifest `
                    -TrustedRoot $inputs.TrustedRoot -RequireAdminOwner $inputs.RequireAdminOwner `
                    -StoreId $inputs.StoreId -HostInstallation $inputs.HostInstallation -SupervisorPin $inputs.SupervisorPin `
                    -AuthorityPublicKeySha256 $inputs.AuthorityPublicKeySha256 -AnchorRegistryPath $inputs.AnchorRegistryPath `
                    -ServerVmId $inputs.ServerVmId -ClientVmId $inputs.ClientVmId `
                    -ServerGuardianPin $inputs.ServerGuardianPin -ClientGuardianPin $inputs.ClientGuardianPin `
                    -ServerSecretSha256 $inputs.ServerSecretSha256 -ClientSecretSha256 $inputs.ClientSecretSha256 `
                    -ExecutableReceipt $inputs.ExecutableReceipt -LeaseBound $inputs.LeaseBound

                # Shared secret SHA-256
                $sharedSec = $baseManifest.Clone()
                $sharedSec.ClientSecretSha256 = $sharedSec.ServerSecretSha256
                { Test-CtsPilotEnrollmentManifest -Manifest $sharedSec } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # Same VmId
                $sameVm = $baseManifest.Clone()
                $sameVm.ClientVmId = $sameVm.ServerVmId
                { Test-CtsPilotEnrollmentManifest -Manifest $sameVm } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # Same GuardianPin
                $samePin = $baseManifest.Clone()
                $samePin.ClientGuardianPin = $samePin.ServerGuardianPin
                { Test-CtsPilotEnrollmentManifest -Manifest $samePin } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # LiveActivationAuthorized = $true
                $liveAuth = $baseManifest.Clone()
                $liveAuth.LiveActivationAuthorized = $true
                { Test-CtsPilotEnrollmentManifest -Manifest $liveAuth } |
                    Should -Throw -ErrorId 'PilotTransportAuthLiveActivationDenied*'
            }
            finally {
                $inputs._ServerSecretObj.Dispose()
                $inputs._ClientSecretObj.Dispose()
            }
        }

        It 'rejects incomplete ExecutableReceipt, invalid LeaseBound, missing manifest fields, and bad paths' {
            $inputs = New-ValidManifestInputs
            try {
                $baseManifest = New-CtsPilotEnrollmentManifest `
                    -TrustedRoot $inputs.TrustedRoot -RequireAdminOwner $inputs.RequireAdminOwner `
                    -StoreId $inputs.StoreId -HostInstallation $inputs.HostInstallation -SupervisorPin $inputs.SupervisorPin `
                    -AuthorityPublicKeySha256 $inputs.AuthorityPublicKeySha256 -AnchorRegistryPath $inputs.AnchorRegistryPath `
                    -ServerVmId $inputs.ServerVmId -ClientVmId $inputs.ClientVmId `
                    -ServerGuardianPin $inputs.ServerGuardianPin -ClientGuardianPin $inputs.ClientGuardianPin `
                    -ServerSecretSha256 $inputs.ServerSecretSha256 -ClientSecretSha256 $inputs.ClientSecretSha256 `
                    -ExecutableReceipt $inputs.ExecutableReceipt -LeaseBound $inputs.LeaseBound

                # Incomplete ExecutableReceipt (<5 fields)
                $badReceipt1 = $baseManifest.Clone()
                $rMissing = (New-ValidExecutableReceiptFixture)
                $rMissing.Remove('Sha256')
                $badReceipt1.ExecutableReceipt = $rMissing
                { Test-CtsPilotEnrollmentManifest -Manifest $badReceipt1 } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # ExecutableReceipt ByteLength <= 0
                $badReceipt2 = $baseManifest.Clone()
                $rZeroBytes = (New-ValidExecutableReceiptFixture)
                $rZeroBytes.ByteLength = [long]0
                $badReceipt2.ExecutableReceipt = $rZeroBytes
                { Test-CtsPilotEnrollmentManifest -Manifest $badReceipt2 } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # Invalid LeaseBound (tampered MinimumSafeLeaseMs)
                $badBound1 = $baseManifest.Clone()
                $lbTampered = $inputs.LeaseBound.Clone()
                $lbTampered.MinimumSafeLeaseMs = [long]999
                $badBound1.LeaseBound = $lbTampered
                { Test-CtsPilotEnrollmentManifest -Manifest $badBound1 } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # Invalid LeaseBound (Valid = $false)
                $badBound2 = $baseManifest.Clone()
                $lbFalse = $inputs.LeaseBound.Clone()
                $lbFalse.Valid = $false
                $badBound2.LeaseBound = $lbFalse
                { Test-CtsPilotEnrollmentManifest -Manifest $badBound2 } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # Missing top-level field
                $missingField = $baseManifest.Clone()
                $missingField.Remove('AnchorRegistryPath')
                { Test-CtsPilotEnrollmentManifest -Manifest $missingField } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # Invalid TrustedRoot (trailing backslash)
                $badRoot = $baseManifest.Clone()
                $badRoot.TrustedRoot = 'C:\ctsReliability\pilot\'
                { Test-CtsPilotEnrollmentManifest -Manifest $badRoot } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'

                # Invalid AnchorRegistryPath (unrooted)
                $badReg = $baseManifest.Clone()
                $badReg.AnchorRegistryPath = 'SOFTWARE\CtsPilot\Anchor'
                { Test-CtsPilotEnrollmentManifest -Manifest $badReg } |
                    Should -Throw -ErrorId 'PilotTransportAuthInvalidManifest*'
            }
            finally {
                $inputs._ServerSecretObj.Dispose()
                $inputs._ClientSecretObj.Dispose()
            }
        }
    }

    Context '7. Preserved Refusals and Module Export Boundaries' {
        It 'does not export any PilotTransportAuth functions from CtsReliability.psm1' {
            $exported = $script:ProductModule.ExportedCommands
            foreach ($fnName in $script:AuthFunctionNames) {
                $exported.ContainsKey($fnName) | Should -BeFalse -Because "$fnName must remain internal"
            }
        }

        It 'preserves existing live execution refusals' {
            InModuleScope CtsReliability {
                foreach ($op in @('Admit', 'ServerDispatch', 'ClientDispatch', 'CreateWorker')) {
                    { Request-CtsPilotFiniteHostOperation -Operation $op } |
                        Should -Throw -ErrorId 'PilotSupervisorUnavailable*'
                }
                { Request-CtsPilotFiniteGuestOperation -Operation 'LaunchGuardian' } |
                    Should -Throw -ErrorId 'PilotGuestReservationUnavailable*'
                { Assert-CtsFinitePilotExecutionSupported } |
                    Should -Throw -ErrorId 'ExecutionUnsupported*'

                $dummyApproval = [pscustomobject]@{
                    ServerVMName = 'ctsRel-A'; ClientVMName = 'ctsRel-B'
                    ServerAddress = '192.168.1.1'; ClientAddress = '192.168.1.2'
                }
                $cred = [pscredential]::new('test', [Security.SecureString]::new())
                { Invoke-CtsFinitePilotRun -Approval $dummyApproval -ReferenceSnapshotPath 'C:\ref' -ReferenceSnapshotId 'ref' -CurrentSnapshotPath 'C:\cur' -Credential $cred -Apply } |
                    Should -Throw -ErrorId 'ExecutionUnsupported*'
            }
        }
    }
}
