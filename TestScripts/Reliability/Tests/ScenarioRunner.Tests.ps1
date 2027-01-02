BeforeAll {
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:Root 'CtsReliability.psm1') -Force

    $script:LabPath = Join-Path $script:Root 'lab.v1.json'
    $script:Lab = New-CtsTestLab -VmCount 3
    $script:SnapshotBytes = ConvertTo-CtsTestSnapshotBytes -Snapshot (New-CtsTestSnapshot -Definition $script:Lab -ProcessorArchitecture AMD64)
    $script:SnapshotPath = Join-Path $TestDrive 'snapshot.json'
    [IO.File]::WriteAllBytes($script:SnapshotPath, $script:SnapshotBytes)
    $script:RunId = '11111111-1111-1111-1111-111111111111'

    function Get-SmokePlan([string]$Name) {
        & (Get-Module CtsReliability) {
            param($root, $labPath, $name, $snapshot, $runId)
            Resolve-CtsScenarioPlan -ScenarioBytes ([IO.File]::ReadAllBytes((Join-Path $root "scenarios\smoke-$name.scenario.json"))) `
                -LabBytes ([IO.File]::ReadAllBytes($labPath)) -SnapshotBytes $snapshot -Architecture amd64 -BinarySha256 ('a' * 64) `
                -BinaryArchitecture amd64 -RunId $runId -HostLabRoot 'C:\ctsReliability'
        } $script:Root $script:LabPath $Name $script:SnapshotBytes $script:RunId
    }

    function Get-Refusals($Plan) {
        & (Get-Module CtsReliability) {
            param($plan, $labPath) Get-CtsScenarioRunRefusals -Plan $plan -Definition (Get-CtsLabDefinition -Path $labPath)
        } $Plan $script:LabPath
    }

    function Invoke-Phase([string]$Phase, [string]$Scenario = '2vm-ipv4', [hashtable]$Extra = @{}) {
        $path = Join-Path $script:Root "scenarios\smoke-$Scenario.scenario.json"
        $arguments = @{ Phase = $Phase; ScenarioPath = $path; SnapshotPath = $script:SnapshotPath; LabPath = $script:LabPath; RunId = $script:RunId }
        if ($Phase -eq 'Firewall') { $arguments.FirewallEnvelopePath = $script:Envelopes.firewall }
        if ($Phase -eq 'Run') { $arguments.BinaryEnvelopePath = $script:Envelopes.binaryStage; $arguments.RunEnvelopePath = $script:Envelopes.run }
        foreach ($key in $Extra.Keys) { $arguments[$key] = $Extra[$key] }
        & (Get-Module CtsReliability) { param($p) Invoke-CtsScenarioRunner @p } $arguments
    }

    # Events that change something and are not undo; a blocked gate must produce none.
    function Get-Forward { @($script:Sim.Log | Where-Object { $_ -cmatch '\A(consume|create|nd-enable|net-apply|stage|launch)\b' }) }
    function Get-Events([string]$Prefix) { @($script:Sim.Log | Where-Object { $_ -cmatch "\A$Prefix\b" }) }

    function Get-GuestPath([string]$Vm, [string]$Path) { $Path.Replace([string]$script:Lab.labRoot, (Join-Path $script:Sim.Work "guest\$Vm")) }
}

Describe 'Get-CtsScenarioRunRefusals' {
    It 'accepts smoke scenario <_>' -ForEach '2vm-ipv4', '2vm-ipv6', '3vm-ipv4', '3vm-ipv6' {
        Get-Refusals (Get-SmokePlan $_) | Should -BeNullOrEmpty
    }

    It 'refuses <Name>' -ForEach @(
        @{ Name = 'warmup'; Change = { param($p) $p.run.iterations.warmup = 1 }; Expect = 'warmup 0' }
        @{ Name = 'measured'; Change = { param($p) $p.run.iterations.measured = 2 }; Expect = 'measured 1' }
        @{ Name = 'leak'; Change = { param($p) $p.collect.leak.enabled = $true }; Expect = 'leak collection' }
        @{ Name = 'metrics'; Change = { param($p) $p.collect.metrics = @('cpu') }; Expect = 'metrics' }
        @{ Name = 'snapshot fields'; Change = { param($p) $p.collect.requiredSnapshotFields = @('os') }; Expect = 'requiredSnapshotFields' }
        @{ Name = 'a blocker'; Change = { param($p) $p.blockers = @('mesh') }; Expect = 'blockers' }
    ) {
        $plan = Get-SmokePlan '2vm-ipv4'
        & $Change $plan
        @(Get-Refusals $plan) -join ';' | Should -Match $Expect
    }
}

Describe 'Scenario runner phases' {
    BeforeEach {
        $script:Sim = @{
            Work = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            Log = [Collections.Generic.List[string]]::new()
            Missing = [Collections.Generic.HashSet[string]]::new()      # "A/rule" absent on the guest
            Different = [Collections.Generic.HashSet[string]]::new()    # "A/rule" present with other properties
            NdEnabled = [Collections.Generic.HashSet[string]]::new()    # "A/rule"
            NdAbsent = $false
            Host = 'Idle'; NetworkStatus = 'Ready'; NetworkPlanStatus = 'NoChange'; PreStaged = $false
            FailConsume = ''; FailStage = $false
            Stdout = @{}; ChildExit = 0; SkipArtifact = ''; Outcome = 'Completed'
            Launches = [Collections.Generic.List[object]]::new()
            Timeouts = [Collections.Generic.List[int]]::new()
            StatLength = @{}; ShortChunk = $false; BadHash = $false
            ConsumedSha = @{}
            OnLaunch = $null
        }
        $null = New-Item -ItemType Directory (Join-Path $script:Sim.Work 'hostlab') -Force
        $script:Envelopes = @{}
        foreach ($subject in 'firewall', 'binaryStage', 'run', 'networkApply') {
            $file = Join-Path $script:Sim.Work "$subject.envelope"
            [IO.File]::WriteAllText($file, $subject)
            $script:Envelopes[$subject] = $file
        }

        Mock -ModuleName CtsReliability Read-CtsScenarioRunnerConfig { [pscustomobject]@{ Path = 'x'; HostLabRoot = (Join-Path $script:Sim.Work 'hostlab'); EnrolledAuthorities = @() } }
        Mock -ModuleName CtsReliability ConvertTo-CtsG1bHostLabRoot { $Path }
        Mock -ModuleName CtsReliability Get-CtsScenarioEndpoint { @{ vmId = 'v'; guestName = 'g'; hostMachineId = 'h' } }
        Mock -ModuleName CtsReliability ConvertFrom-CtsApprovalEnvelopeJson { [pscustomobject]@{ subject = $Json } }
        Mock -ModuleName CtsReliability Assert-CtsApprovalEnvelope { if ($Envelope.subject -cne $ExpectedSubject) { throw "envelope subject is not $ExpectedSubject" } }
        Mock -ModuleName CtsReliability Use-CtsApprovalEnvelope {
            if ($script:Sim.FailConsume -ceq $ExpectedSubject) { throw "envelope for $ExpectedSubject was already used" }
            $script:Sim.Log.Add("consume $ExpectedSubject")
            $script:Sim.ConsumedSha[$ExpectedSubject] = $ExpectedApprovalSha256
        }
        Mock -ModuleName CtsReliability Get-CtsPilotConnectedHostState {
            [pscustomobject]@{ Disposition = $script:Sim.Host; Reason = 'test'; Pointer = [pscustomobject]@{ AuthorityKeyName = 'k' } }
        }
        Mock -ModuleName CtsReliability Get-CtsStoredCredential { [pscredential]::new('u', [Security.SecureString]::new()) }
        Mock -ModuleName CtsReliability New-CtsGuestSession { [pscustomobject]@{ VMName = $VMName; Letter = $VMName.Substring($VMName.Length - 1).ToUpperInvariant(); Session = $null } }
        Mock -ModuleName CtsReliability Close-CtsScenarioSessions { }
        Mock -ModuleName CtsReliability New-CtsScenarioRunDirectory { $null = New-Item -ItemType Directory $Path -Force }
        Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest -RemoveParameterType GuestSession {
            $vm = $GuestSession.Letter
            $script:Sim.Timeouts.Add($TimeoutSeconds)
            switch -CaseSensitive ($Operation) {
                'ScenarioIdentity' { return [pscustomobject]@{ Name = (Get-CtsLabTopology -Definition $script:Lab).Vms.Where({ $_.Letter -ceq $vm })[0].ComputerName } }
                'ScenarioFirewallDryRun' {
                    return [pscustomobject]@{ items = @($ArgumentList[1].firewall.rules | ForEach-Object {
                                $key = "$vm/$($_.name)"
                                $different = $script:Sim.Different.Contains($key)
                                $absent = $script:Sim.Missing.Contains($key)
                                [pscustomobject]@{ item = "Firewall:$($_.name)"; status = $(if ($different -or $absent) { 'WouldChange' } else { 'Compliant' })
                                    before = [pscustomobject]@{ exists = -not $absent }; error = $null }
                            }) }
                }
                'ScenarioFirewallCreate' {
                    $names = @((ConvertFrom-Json $ArgumentList[0]) | ForEach-Object name)
                    $script:Sim.Log.Add("create $vm $($names -join ',')")
                    foreach ($n in $names) { $null = $script:Sim.Missing.Remove("$vm/$n") }
                }
                'ScenarioFirewallRemove' { $script:Sim.Log.Add("remove $vm $($ArgumentList[0])"); $null = $script:Sim.Missing.Add("$vm/$($ArgumentList[0])") }
                'ScenarioNdRules' {
                    return [pscustomobject]@{ Rules = @($ArgumentList[0].Split(';') | ForEach-Object {
                                [pscustomobject]@{ Name = $_; Exists = -not $script:Sim.NdAbsent; Enabled = $script:Sim.NdEnabled.Contains("$vm/$_") }
                            }) }
                }
                'ScenarioNdEnable' { foreach ($n in $ArgumentList[0].Split(';')) { $script:Sim.Log.Add("nd-enable $vm $n"); $null = $script:Sim.NdEnabled.Add("$vm/$n") } }
                'ScenarioNdDisable' { foreach ($n in $ArgumentList[0].Split(';')) { $script:Sim.Log.Add("nd-disable $vm $n"); $null = $script:Sim.NdEnabled.Remove("$vm/$n") } }
                'ScenarioBinaryStage' {
                    # The real guest block sets admin-only ACLs, so only its effect is simulated.
                    if ($script:Sim.FailStage) { throw 'stage failed' }
                    $script:Sim.Log.Add("stage $vm")
                    $directory = Get-GuestPath $vm $ArgumentList[0]
                    $null = New-Item -ItemType Directory $directory -Force
                    [IO.File]::WriteAllBytes("$directory\ctsTraffic.exe", [Convert]::FromBase64String($ArgumentList[1]))
                    return [pscustomobject]@{ Created = -not $script:Sim.PreStaged }
                }
                default {
                    $a = @($ArgumentList)
                    $a[0] = Get-GuestPath $vm $a[0]
                    if ($Operation -ceq 'ScenarioBinaryRemove') { $script:Sim.Log.Add("bin-remove $vm") }
                    $result = & $ScriptBlock @a
                    $leaf = Split-Path -Leaf $a[0]
                    if ($Operation -ceq 'ScenarioArtifactStat') {
                        if ($script:Sim.StatLength.ContainsKey($leaf)) { $result.Length = $script:Sim.StatLength[$leaf] }
                        if ($script:Sim.BadHash) { $result.Sha256 = '0' * 64 }
                    }
                    if ($Operation -ceq 'ScenarioArtifactChunk') {
                        $script:Sim.Log.Add("chunk $leaf")
                        if ($script:Sim.ShortChunk) { $result.Data = [Convert]::ToBase64String([byte[]]::new(1)) }
                    }
                    return $result
                }
            }
        }
        Mock -ModuleName CtsReliability Get-CtsTestNetworkPlan { [pscustomobject]@{ status = $script:Sim.NetworkPlanStatus } }
        Mock -ModuleName CtsReliability Save-CtsTestNetworkPlan { [pscustomobject]@{ Path = $Path; ApprovalSha256 = 'b' * 64; Plan = @{} } }
        Mock -ModuleName CtsReliability Get-CtsExpectedApprovalSha256 -ParameterFilter { $Subject -ceq 'networkApply' } { 'c' * 64 }
        Mock -ModuleName CtsReliability Set-CtsTestNetwork { $script:Sim.Log.Add('net-apply'); [pscustomobject]@{ Status = $script:Sim.NetworkStatus } }
        Mock -ModuleName CtsReliability Test-CtsTestNetwork { [pscustomobject]@{ status = $script:Sim.NetworkStatus } }
        Mock -ModuleName CtsReliability Open-CtsPilotPersistedAuthoritySigner { [pscustomobject]@{ } | Add-Member ScriptMethod Dispose { } -PassThru }
        Mock -ModuleName CtsReliability New-CtsPilotConnectedExecutionApproval -RemoveParameterType Signer {
            @{ Server = $ServerVMName; Client = $ClientVMName; ServerAddress = $ServerAddress; ClientAddress = $ClientAddress
                ServerArguments = $ServerArguments; ClientArguments = $ClientArguments; Host = $HostRunDirectory; Guest = $GuestRunDirectory; Executable = $Executable
                RunId = [guid]$RunId; AttemptId = [guid]$AttemptId
                Stage = $Stage; Channel = $Channel; Epoch = [long]$Epoch; ExpectedSha256 = $ExpectedSha256 }
        }
        Mock -ModuleName CtsReliability Assert-CtsPilotServerPortFree -RemoveParameterType GuestSession { }
        Mock -ModuleName CtsReliability Invoke-CtsPilotConnectedLaunch -RemoveParameterType ReconcileSigner {
            $script:Sim.Log.Add("launch $($Approval.Server)->$($Approval.Client)")
            $script:Sim.Launches.Add([pscustomobject]@{ Approval = $Approval; Targets = @($ManagementProbe); Port = $ServerPort; Monitor = $MonitorTimeoutMs })
            if ($script:Sim.OnLaunch) { & $script:Sim.OnLaunch $Approval }
            $null = New-Item -ItemType Directory $Approval.Host
            $expected = [int](($Approval.ServerArguments -cmatch '\A-ServerExitLimit:')[0] -split ':')[1]
            foreach ($role in 'Server', 'Client') {
                $vm = $Approval.$role.Substring($Approval.$role.Length - 1).ToUpperInvariant()
                $directory = Get-GuestPath $vm $Approval.Guest
                $null = New-Item -ItemType Directory $directory -Force
                $stdout = "  SuccessfulConnections [$expected]   NetworkErrors [0]   ProtocolErrors [0]"
                $rows = $expected
                if ($script:Sim.Stdout.ContainsKey($role)) { $stdout = $script:Sim.Stdout[$role] -f $expected }
                $files = @{
                    "ctsTraffic.$role.stdout.log" = @('  Historic Connection Statistics (all connections over the complete lifetime)  ',
                        '-------------------------------------------------------------------------------', $stdout, '',
                        '  Total Bytes Recv : 10', '  Total Bytes Sent : 10', '  Total Time : 5 ms.')
                    "ctsTraffic.$role.stderr.log" = @()
                    "$role.connections.csv" = @('TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId') +
                        @(1..$rows | ForEach-Object { "0.1,a,b,1,1,1,1,1,Succeeded,id$_" })
                    "$role.status.csv" = @('x')
                }
                foreach ($name in $files.Keys) {
                    if ($name -cne $script:Sim.SkipArtifact) { Set-Content -LiteralPath (Join-Path $directory $name) -Value $files[$name] }
                }
            }
            $exit = [pscustomobject]@{ reason = 'Exited'; stopRequested = $false; childExitCode = $script:Sim.ChildExit }
            [pscustomobject]@{ Outcome = $script:Sim.Outcome; LossLatched = $false; LossReason = 'probe'; Server = $exit; Client = $exit }
        }

        # Start state: every lab rule is present except the scenario's owned rules (the management rule must pre-exist).
        function Set-PlanRulesMissing([string]$Scenario) {
            foreach ($rule in (Get-SmokePlan $Scenario).setup.firewall.rules) {
                if ($rule.name -cne 'ctsRel-WinRM-HTTP') { $null = $script:Sim.Missing.Add("$($rule.vm)/$($rule.name)") }
            }
        }
    }

    Context 'Firewall gates change nothing' {
        It 'blocks when <Name>' -ForEach @(
            @{ Name = 'the host is not Idle'; Expect = 'not Idle'; Arrange = { $script:Sim.Host = 'Blocked' } }
            @{ Name = 'the envelope is for another subject'; Expect = 'subject is not firewall'; Arrange = { $script:Envelopes.firewall = $script:Envelopes.run } }
            @{ Name = 'the envelope is missing'; Expect = 'FirewallEnvelopePath'; Arrange = { $script:Envelopes.firewall = '' } }
            @{ Name = 'a plan rule exists but differs'; Expect = 'only absent approved'; Arrange = {
                    $rule = (Get-SmokePlan '2vm-ipv6').setup.firewall.rules[0]
                    $null = $script:Sim.Missing.Remove("$($rule.vm)/$($rule.name)"); $null = $script:Sim.Different.Add("$($rule.vm)/$($rule.name)")
                } }
            @{ Name = 'the management rule is missing'; Expect = 'only absent approved'; Arrange = { $null = $script:Sim.Missing.Add('A/ctsRel-WinRM-HTTP') } }
            @{ Name = 'a lab rule outside the plan is missing'; Expect = 'only absent approved'; Arrange = { $null = $script:Sim.Missing.Add('C/ctsRel-ICMPv4-Echo-AC') } }
            @{ Name = 'an ND rule does not exist'; Expect = 'ND rule*is missing'; Arrange = { $script:Sim.NdAbsent = $true } }
            @{ Name = 'the envelope cannot be consumed'; Expect = 'already used'; Arrange = { $script:Sim.FailConsume = 'firewall' } }
        ) {
            Set-PlanRulesMissing '2vm-ipv6'
            & $Arrange
            { Invoke-Phase Firewall '2vm-ipv6' } | Should -Throw -ExpectedMessage "*$Expect*"
            Get-Forward | Should -BeNullOrEmpty
        }
    }

    Context 'Run gates change nothing' {
        It 'blocks before any phase work when <Name>' -ForEach @(
            @{ Name = 'Firewall has not run'; Expect = 'Firewall phase first'; Firewall = $false; Arrange = { } }
            @{ Name = 'the host is not Idle'; Expect = 'not Idle'; Firewall = $true; Arrange = { $script:Sim.Host = 'Blocked' } }
            @{ Name = 'the binaryStage envelope is wrong'; Expect = 'subject is not binaryStage'; Firewall = $true; Arrange = { $script:Envelopes.binaryStage = $script:Envelopes.run } }
            @{ Name = 'the run envelope is wrong'; Expect = 'subject is not run'; Firewall = $true; Arrange = { $script:Envelopes.run = $script:Envelopes.firewall } }
        ) {
            Set-PlanRulesMissing '2vm-ipv4'
            if ($Firewall) { $null = Invoke-Phase Firewall }
            $script:Sim.Log.Clear()
            & $Arrange
            { Invoke-Phase Run } | Should -Throw -ExpectedMessage "*$Expect*"
            $script:Sim.Log | Should -BeNullOrEmpty
        }

        It 'refuses the journal of another plan' {
            Set-PlanRulesMissing '2vm-ipv4'
            $null = Invoke-Phase Firewall
            $script:Sim.Log.Clear()
            { Invoke-Phase Run '2vm-ipv6' } | Should -Throw -ExpectedMessage '*another plan*'
            $script:Sim.Log | Should -BeNullOrEmpty
        }

        It 'stops with <Forward> forward changes when <Name>' -ForEach @(
            @{ Name = 'a rule is gone'; Expect = 'no longer compliant'; Forward = @(); Arrange = {
                    $rule = (Get-SmokePlan '2vm-ipv6').setup.firewall.rules[0]; $null = $script:Sim.Missing.Add("$($rule.vm)/$($rule.name)") } }
            @{ Name = 'ND rules are disabled'; Expect = 'ND rules are disabled'; Forward = @(); Arrange = { $script:Sim.NdEnabled.Clear() } }
            @{ Name = 'the network is not Ready'; Expect = 'Test network is Blocked'; Forward = @(); Arrange = { $script:Sim.NetworkStatus = 'Blocked' } }
            @{ Name = 'binaryStage cannot be consumed'; Expect = 'already used'; Forward = @(); Arrange = { $script:Sim.FailConsume = 'binaryStage' } }
            @{ Name = 'staging fails'; Expect = 'stage failed'; Forward = @('consume binaryStage'); Arrange = { $script:Sim.FailStage = $true } }
            @{ Name = 'run cannot be consumed'; Expect = 'already used'; Forward = @('consume binaryStage', 'stage A', 'stage B'); Arrange = { $script:Sim.FailConsume = 'run' } }
        ) {
            Set-PlanRulesMissing '2vm-ipv6'
            $null = Invoke-Phase Firewall '2vm-ipv6'
            $script:Sim.Log.Clear()
            & $Arrange
            $result = Invoke-Phase Run '2vm-ipv6'
            $result.verdict | Should -Be 'Failed'
            $result.error | Should -BeLike "*$Expect*"
            (Get-Forward) -join '|' | Should -Be ($Forward -join '|')
        }
    }

    Context 'Successful runs' {
        It 'expands <Scenario> into <Count> pair(s) with plan argv, management probes and planSha256 directories' -ForEach @(
            @{ Scenario = '2vm-ipv4'; Count = 1; Family = 'InterNetwork' }
            @{ Scenario = '2vm-ipv6'; Count = 1; Family = 'InterNetworkV6' }
            @{ Scenario = '3vm-ipv4'; Count = 2; Family = 'InterNetwork' }
            @{ Scenario = '3vm-ipv6'; Count = 2; Family = 'InterNetworkV6' }
        ) {
            Set-PlanRulesMissing $Scenario
            $firewall = Invoke-Phase Firewall $Scenario
            $result = Invoke-Phase Run $Scenario
            $result.error | Should -BeNullOrEmpty
            $result.verdict | Should -Be 'Succeeded'
            $result.planSha256 | Should -Be $firewall.PlanSha256

            $plan = Get-SmokePlan $Scenario
            $letters = if ($Count -eq 1) { @('B') } else { 'B', 'C' }
            $script:Sim.Launches.Count | Should -Be $Count
            $managed = @((Get-CtsLabTopology -Definition $script:Lab).Vms.Where({ $_.Letter -cin (@('A') + $letters) }) | ForEach-Object { "$($_.MgmtNic.IPv4Address):4444" })
            for ($i = 0; $i -lt $Count; $i++) {
                $launch = $script:Sim.Launches[$i]
                $a = $launch.Approval
                $a.Server | Should -BeLike '*A'
                $a.Client | Should -BeLike "*$($letters[$i])"
                ([Net.IPAddress]$a.ServerAddress).AddressFamily | Should -Be $Family
                ([Net.IPAddress]$a.ClientAddress).AddressFamily | Should -Be $Family
                $launch.Port | Should -Be 4444
                ($launch.Targets | ForEach-Object { "$($_.Address):$($_.Port)" } | Sort-Object) -join ' ' | Should -Be (($managed | Sort-Object) -join ' ')
                $a.Guest | Should -BeLike "*\$($result.planSha256.Substring(0, 16))-p$i-*"
                $a.Host | Should -BeLike "*\$($result.planSha256.Substring(0, 16))-p$i-*"
                foreach ($role in 'Server', 'Client') {
                    $name = $result.pairs[$i].($role.ToLowerInvariant())
                    $planArgv = @($plan.run.instances.Where({ $_.id -ceq $name })[0].argv)
                    $expected = $planArgv + "-ConnectionFilename:$($a.Guest)\$role.connections.csv" + "-StatusFilename:$($a.Guest)\$role.status.csv"
                    $a."${role}Arguments" -join "`n" | Should -BeExactly ($expected -join "`n")
                }
                $result.pairs[$i].artifacts.Count | Should -Be 8
            }
            $script:Sim.Launches.Approval.Guest | Sort-Object -Unique | Should -HaveCount $Count
        }

        It 'consumes each envelope before its action, with the network apply between' {
            Set-PlanRulesMissing '3vm-ipv6'
            $script:Sim.NetworkPlanStatus = 'ApplyRequired'
            $firewall = Invoke-Phase Firewall '3vm-ipv6'
            $result = Invoke-Phase Run '3vm-ipv6' @{ NetworkPlanPath = $firewall.NetworkPlanPath; NetworkPlanSha256 = $firewall.NetworkPlanSha256
                NetworkEnvelopePath = $script:Envelopes.networkApply }
            $result.verdict | Should -Be 'Succeeded'
            $steps = (Get-Forward | ForEach-Object { ($_ -split ' ')[0..$(if ($_ -like 'consume*') { 1 } else { 0 })] -join ' ' } | Get-Unique) -join ','
            $steps | Should -Be 'consume firewall,create,nd-enable,net-apply,consume binaryStage,stage,consume run,launch'
            Get-Events 'consume run' | Should -HaveCount 1
            foreach ($subject in 'firewall', 'binaryStage', 'run') { $script:Sim.ConsumedSha[$subject] | Should -Be $result.approvals[$subject] }
        }

        It 'creates only absent approved rules and undoes only what it created' {
            Set-PlanRulesMissing '2vm-ipv6'
            $rules = @((Get-SmokePlan '2vm-ipv6').setup.firewall.rules)
            $kept = "$($rules[0].vm)/$($rules[0].name)"
            $null = $script:Sim.Missing.Remove($kept)                      # already there and identical
            $ndName = @((Get-SmokePlan '2vm-ipv6').setup.firewall.ndRules)[0]
            $null = $script:Sim.NdEnabled.Add("A/$ndName")                 # already enabled
            $approved = @($script:Sim.Missing)

            $null = Invoke-Phase Firewall '2vm-ipv6'
            $created = @(Get-Events 'create' | ForEach-Object { $p = $_ -split ' '; $p[2] -split ',' | ForEach-Object { "$($p[1])/$_" } })
            ($created | Sort-Object) -join ' ' | Should -Be (($approved | Sort-Object) -join ' ')
            Get-Events "nd-enable A $ndName" | Should -BeNullOrEmpty

            $result = Invoke-Phase Run '2vm-ipv6'
            $removed = @(Get-Events 'remove' | ForEach-Object { $p = $_ -split ' '; "$($p[1])/$($p[2])" })
            ($removed | Sort-Object) -join ' ' | Should -Be (($approved | Sort-Object) -join ' ')
            $enabled = @(Get-Events 'nd-enable' | ForEach-Object { $_ -replace '\And-enable ' })
            $disabled = @(Get-Events 'nd-disable' | ForEach-Object { $_ -replace '\And-disable ' })
            ($disabled | Sort-Object) -join ' ' | Should -Be (($enabled | Sort-Object) -join ' ')
            $disabled | Should -Not -Contain "A $ndName"
            Get-Events 'bin-remove' | Should -HaveCount 2
            $result.cleanup.Left | Should -BeNullOrEmpty
        }

        It 'leaves a binary that was already staged' {
            Set-PlanRulesMissing '2vm-ipv4'
            $script:Sim.PreStaged = $true
            $null = Invoke-Phase Firewall
            (Invoke-Phase Run).verdict | Should -Be 'Succeeded'
            Get-Events 'bin-remove' | Should -BeNullOrEmpty
        }

        It 'reports, and does not remove, a created rule that has since changed' {
            Set-PlanRulesMissing '2vm-ipv4'
            $null = Invoke-Phase Firewall
            $rule = (Get-SmokePlan '2vm-ipv4').setup.firewall.rules[0]
            $null = $script:Sim.Different.Add("$($rule.vm)/$($rule.name)")
            $script:Sim.Log.Clear()
            $cleanup = Invoke-Phase Cleanup
            $cleanup.Left -join ';' | Should -BeLike "*$($rule.name)*differs*"
            Get-Events "remove $($rule.vm) $($rule.name)" | Should -BeNullOrEmpty
        }

        It 'removes nothing when there is no journal' {
            (Invoke-Phase Cleanup).Removed | Should -BeNullOrEmpty
            $script:Sim.Log | Should -BeNullOrEmpty
        }
    }

    Context 'Verdict failures stop before the second pair and still clean up' {
        It 'does not succeed on <Name>' -ForEach @(
            @{ Name = 'a time limit with exit 0'; Verdict = 'Failed'; Expect = 'time limit'; Arrange = {
                    $script:Sim.Stdout.Client = "Time-limit of 240000 ms reached`n  SuccessfulConnections [{0}]   NetworkErrors [0]   ProtocolErrors [0]" } }
            @{ Name = 'a short connection count'; Verdict = 'Failed'; Expect = 'successful connections'; Arrange = {
                    $script:Sim.Stdout.Client = '  SuccessfulConnections [1]   NetworkErrors [0]   ProtocolErrors [0]' } }
            @{ Name = 'a nonzero exit code'; Verdict = 'Failed'; Expect = 'with code 0'; Arrange = { $script:Sim.ChildExit = 1 } }
            @{ Name = 'a failed probe outcome'; Verdict = 'Failed'; Expect = 'ProbeFailed'; Arrange = { $script:Sim.Outcome = 'ProbeFailed' } }
            @{ Name = 'a missing artifact'; Verdict = 'Incomplete'; Expect = "artifact 'Client.connections.csv'"; Arrange = { $script:Sim.SkipArtifact = 'Client.connections.csv' } }
            @{ Name = 'an oversize artifact'; Verdict = 'Incomplete'; Expect = 'size limits'; Arrange = { $script:Sim.StatLength['Server.status.csv'] = 4MB + 1 } }
        ) {
            Set-PlanRulesMissing '3vm-ipv4'
            $null = Invoke-Phase Firewall '3vm-ipv4'
            & $Arrange
            $result = Invoke-Phase Run '3vm-ipv4'
            $result.verdict | Should -Be 'Failed'
            $result.pairs | Should -HaveCount 1
            $result.pairs[0].verdict | Should -Be $Verdict
            $result.pairs[0].problems -join ';' | Should -BeLike "*$Expect*"
            $script:Sim.Launches.Count | Should -Be 1
            Get-Events 'remove' | Should -Not -BeNullOrEmpty
            Get-Events 'bin-remove' | Should -HaveCount 3
            if ($Name -eq 'an oversize artifact') { Get-Events 'chunk Server.status.csv' | Should -BeNullOrEmpty }
        }
    }

    Context 'Launch identities, cleanup outcome and per-run journals' {
        BeforeEach {
            # Journal records of this scenario RunId, readable while the runner still holds the journal open.
            function Get-LaunchIntents {
                foreach ($file in Get-ChildItem -LiteralPath (Join-Path $script:Sim.Work "hostlab\runs\$script:RunId") -Filter 'run-*.journal.jsonl') {
                    $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'ReadWrite')
                    try { $text = [IO.StreamReader]::new($stream).ReadToEnd() } finally { $stream.Dispose() }
                    $text -split "`n" | Where-Object { $_ } | ConvertFrom-Json | Where-Object { $_.kind -ceq 'launch-intent' }
                }
            }
        }

        It 'gives each 3-VM launch its own admission Run and Attempt id, journaled before the launch' {
            $root = Join-Path $script:Sim.Work 'admission'
            $null = New-Item -ItemType Directory $root
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($principal in $sid, [Security.Principal.SecurityIdentifier]'S-1-5-18', [Security.Principal.SecurityIdentifier]'S-1-5-32-544') {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
            }
            Set-Acl -LiteralPath $root -AclObject $acl
            $script:Sim.Enrollment = (& (Get-Module CtsReliability) {
                    param($root) New-CtsPilotHostAdmissionStoreOffline -TrustedRootPath $root -HostInstallation ([guid]::NewGuid()) -SupervisorPin ([guid]::NewGuid()) -RequireAdminOwner:$false
                } $root).Enrollment
            $script:Sim.Journaled = [Collections.Generic.List[bool]]::new()
            # Start on a real offline ledger, then reconcile the (never launched) attempt so the next Start is admitted.
            $script:Sim.OnLaunch = {
                param($approval)
                $script:Sim.Journaled.Add(@(Get-LaunchIntents | Where-Object { $_.engineRunId -ceq "$($approval.RunId)" -and $_.attemptId -ceq "$($approval.AttemptId)" }).Count -eq 1)
                & (Get-Module CtsReliability) {
                    param($enrollment, $run, $attempt)
                    $roles = foreach ($role in 'Server', 'Client') {
                        @{ Role = $role; Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); GuestInstallation = [guid]::NewGuid()
                            SpecHash = 'A' * 64; ExecutableHash = 'B' * 64; GuardianPin = [guid]::NewGuid() }
                    }
                    $null = Start-CtsPilotHostAdmissionAttempt -Enrollment $enrollment -Run $run -Attempt $attempt -Epoch 1 -ExpectedRoles $roles -RequireAdminOwner:$false
                    $candidate = Get-CtsPilotHostAdmissionReconciliation -Enrollment $enrollment -RequireAdminOwner:$false
                    $authorization = @{ Purpose = 'ReconcileHostAdmission'; AuthorizationId = [guid]::NewGuid() }
                    foreach ($name in 'StoreId', 'HostInstallation', 'SupervisorPin', 'Run', 'Attempt', 'Epoch', 'FrozenSequence', 'FrozenTailHash', 'EvidenceDigest') {
                        $authorization[$name] = $candidate.$name
                    }
                    $null = Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $enrollment -Authorization $authorization -RequireAdminOwner:$false
                } $script:Sim.Enrollment $approval.RunId $approval.AttemptId
            }
            Set-PlanRulesMissing '3vm-ipv4'
            $null = Invoke-Phase Firewall '3vm-ipv4'

            $result = Invoke-Phase Run '3vm-ipv4'

            $result.pairs.problems | Should -BeNullOrEmpty
            $result.verdict | Should -Be 'Succeeded'
            $approvals = @($script:Sim.Launches.Approval)
            $approvals | Should -HaveCount 2
            $ids = @($approvals | ForEach-Object { "$($_.RunId)" }) + @($approvals | ForEach-Object { "$($_.AttemptId)" })
            @($ids | Sort-Object -Unique) | Should -HaveCount 4
            $ids | Should -Not -Contain $script:RunId
            $script:Sim.Journaled -join ',' | Should -Be 'True,True'
            Get-Events 'consume run' | Should -HaveCount 1
        }

        It 'journals and launches only the first pair when it fails' {
            Set-PlanRulesMissing '3vm-ipv4'
            $null = Invoke-Phase Firewall '3vm-ipv4'
            $script:Sim.ChildExit = 1
            (Invoke-Phase Run '3vm-ipv4').verdict | Should -Be 'Failed'
            $script:Sim.Launches.Count | Should -Be 1
            @(Get-LaunchIntents) | Should -HaveCount 1
        }

        It 'reports Failed, also in the summary file, when cleanup <Name>' -ForEach @(
            @{ Name = 'leaves an item'; Arrange = {
                    # The first created rule no longer matches by the time cleanup looks at it.
                    $script:Sim.OnLaunch = { $rule = (Get-SmokePlan '2vm-ipv4').setup.firewall.rules[0]; $null = $script:Sim.Different.Add("$($rule.vm)/$($rule.name)") }
                } }
            @{ Name = 'throws'; Arrange = { Mock -ModuleName CtsReliability Invoke-CtsScenarioCleanupPhase { throw 'cleanup broke' } } }
        ) {
            Set-PlanRulesMissing '2vm-ipv4'
            $null = Invoke-Phase Firewall
            & $Arrange

            $result = Invoke-Phase Run

            $result.pairs[0].verdict | Should -Be 'Succeeded'
            $result.verdict | Should -Be 'Failed'
            (Get-Content -LiteralPath $result.summaryPath -Raw | ConvertFrom-Json).verdict | Should -Be 'Failed'
        }

        It 'does not let another run journal answer a stage-intent' {
            $runRoot = Join-Path $script:Sim.Work "hostlab\runs\$script:RunId"
            $null = New-Item -ItemType Directory $runRoot -Force
            Set-Content (Join-Path $runRoot 'run-aaaaaaaa.journal.jsonl') '{"kind":"stage-intent","vm":"A"}'
            Set-Content (Join-Path $runRoot 'run-bbbbbbbb.journal.jsonl') '{"kind":"stage-intent","vm":"A"}', '{"kind":"stage-result","vm":"A","created":false}'

            (Invoke-Phase Cleanup).Left -join ';' | Should -Be 'A: staged binary state unknown'
        }
    }

    Context 'Engine input rules' {
        BeforeAll {
            # Captured before any mock, so the engine's own approval code runs.
            $script:RealApproval = & (Get-Module CtsReliability) { Get-Command New-CtsPilotConnectedExecutionApproval -CommandType Function }
        }

        It 'produces only paths, approvals and launch specs the engine accepts for <_>' -ForEach '2vm-ipv4', '2vm-ipv6', '3vm-ipv4', '3vm-ipv6' {
            Set-PlanRulesMissing $_
            $null = Invoke-Phase Firewall $_
            $result = Invoke-Phase Run $_
            $result.verdict | Should -Be 'Succeeded'

            $paths = @($result.summaryPath)
            $paths += @($result.pairs | ForEach-Object { $_.hostRunDirectory; $_.guestRunDirectory })
            $paths += @((Get-ChildItem -LiteralPath (Join-Path $script:Sim.Work "hostlab\runs\$script:RunId") -Recurse).FullName)
            foreach ($a in $script:Sim.Launches.Approval) {
                $paths += $a.Host, $a.Guest, $a.Executable
                $paths += @(@($a.ServerArguments) + @($a.ClientArguments) | Where-Object { $_ -cmatch '\A-\w+Filename:' } | ForEach-Object { ($_ -split ':', 2)[1] })
            }
            $rejected = & (Get-Module CtsReliability) {
                param($paths)
                Initialize-CtsPilotCustodyNative
                $rule = ('CtsReliability.PilotCustody.FileCustody' -as [type]).Assembly.GetType('CtsReliability.PilotCustody.Native', $true).GetMethod('ValidatePath', [Reflection.BindingFlags]'Static,NonPublic')
                foreach ($path in $paths) { try { $null = $rule.Invoke($null, [object[]]@([string]$path)) } catch { $path } }
            } $paths
            $rejected | Should -BeNullOrEmpty

            $signer = & (Get-Module CtsReliability) { New-CtsPilotAuthoritySigner }
            try {
                foreach ($a in $script:Sim.Launches.Approval) {
                    $approval = & $script:RealApproval -Signer $signer -Stage $a.Stage -Channel $a.Channel -RunId $a.RunId -AttemptId $a.AttemptId -Epoch $a.Epoch `
                        -ServerVMName $a.Server -ClientVMName $a.Client -ServerAddress $a.ServerAddress -ClientAddress $a.ClientAddress -Executable $a.Executable `
                        -ExpectedSha256 $a.ExpectedSha256 -ServerArguments $a.ServerArguments -ClientArguments $a.ClientArguments `
                        -HostRunDirectory $a.Host -GuestRunDirectory $a.Guest
                    & (Get-Module CtsReliability) {
                        param($approval, $pin)
                        $null = Test-CtsPilotConnectedExecutionApproval -Approval $approval -ExpectedPublicKeySha256 $pin
                        # Same command line and LaunchSpec construction as Invoke-CtsPilotConnectedLaunch.
                        Initialize-CtsPilotSuspendedLaunchType
                        foreach ($arguments in $approval.ServerArguments, $approval.ClientArguments) {
                            $line = ConvertTo-CtsWindowsCommandLine -Argv ([string[]]$arguments) -CtsTrafficRegistry -ApplicationPath $approval.Executable
                            $null = [CtsReliability.PilotSuspended.LaunchSpec]::Create($approval.Executable, $line, $approval.GuestRunDirectory, @{ SystemRoot = 'C:\Windows' })
                        }
                    } $approval $signer.PublicKeySha256
                }
            }
            finally { $signer.Dispose() }
        }

        It 'refuses a host root the engine cannot use before anything changes, and still cleans up' {
            Set-PlanRulesMissing '2vm-ipv4'
            $null = New-Item -ItemType Directory (Join-Path $script:Sim.Work ('x' * 64))
            Mock -ModuleName CtsReliability Read-CtsScenarioRunnerConfig { [pscustomobject]@{ Path = 'x'; HostLabRoot = (Join-Path $script:Sim.Work ('x' * 64)); EnrolledAuthorities = @() } }

            { Invoke-Phase Review } | Should -Throw '*engine rejects the path*'
            { Invoke-Phase Firewall } | Should -Throw '*engine rejects the path*'
            { Invoke-Phase Run } | Should -Throw '*engine rejects the path*'
            $script:Sim.Log | Should -BeNullOrEmpty

            # Leave a journal under the long root, as a runner without the check would, then restore the check as a tripwire.
            Mock -ModuleName CtsReliability Assert-CtsScenarioEnginePaths { }
            $null = Invoke-Phase Firewall
            Mock -ModuleName CtsReliability Assert-CtsScenarioEnginePaths { throw 'Cleanup must not be gated' }
            (Invoke-Phase Cleanup).Removed | Should -Not -BeNullOrEmpty
        }

        It 'stages the binary with an Administrators owner and its own protected DACL' {
            $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
            if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Set-ItResult -Skipped -Because 'setting the owner needs elevation'; return }
            Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest -RemoveParameterType GuestSession { & $ScriptBlock @ArgumentList }
            $source = Join-Path $script:Sim.Work 'source.exe'
            [IO.File]::WriteAllText($source, 'binary')
            $directory = Join-Path $script:Sim.Work 'tools'

            $staged = & (Get-Module CtsReliability) {
                param($directory, $context) Install-CtsScenarioBinary -GuestSession 'unused' -Directory $directory -Context $context
            } $directory ([pscustomobject]@{ BinaryPath = $source; BinarySha256 = (Get-FileHash $source).Hash.ToLowerInvariant() })

            $staged.Created | Should -BeTrue
            $acl = Get-Acl -LiteralPath (Join-Path $directory 'ctsTraffic.exe')
            $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
            $acl.AreAccessRulesProtected | Should -BeTrue
            $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
            ($rules | ForEach-Object { "$($_.IdentityReference) $($_.AccessControlType) $($_.FileSystemRights)" } | Sort-Object) -join '; ' |
                Should -Be 'S-1-5-18 Allow FullControl; S-1-5-32-544 Allow FullControl'
        }
    }

    Context 'Architecture selection' {
        BeforeAll {
            $repo = Split-Path -Parent (Split-Path -Parent $script:Root)
            $script:BinaryHash = @{}
            foreach ($pair in @{ amd64 = 'x64'; arm64 = 'arm64' }.GetEnumerator()) {
                $script:BinaryHash[$pair.Key] = (Get-FileHash -LiteralPath (Join-Path $repo "Releases\2.0.4.0\$($pair.Value)\ctsTraffic.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            $script:ArmSnapshotPath = Join-Path $TestDrive 'snapshot-arm64.json'
            [IO.File]::WriteAllBytes($script:ArmSnapshotPath, (ConvertTo-CtsTestSnapshotBytes -Snapshot (New-CtsTestSnapshot -Definition $script:Lab -ProcessorArchitecture ARM64)))
        }

        It 'defaults to amd64 and the x64 binary' {
            $review = Invoke-Phase Review
            $review.BinarySha256 | Should -BeExactly $script:BinaryHash.amd64
            $review.PlanSha256 | Should -BeExactly (Invoke-Phase Review '2vm-ipv4' @{ Architecture = 'AMD64' }).PlanSha256
        }

        It 'uses the arm64 binary in the plan, the network approval, staging and every consumed approval' {
            Set-PlanRulesMissing '2vm-ipv4'
            $script:Sim.NetworkPlanStatus = 'ApplyRequired'
            $arm = @{ Architecture = 'arm64'; SnapshotPath = $script:ArmSnapshotPath }
            $review = Invoke-Phase Review '2vm-ipv4' $arm
            $review.BinarySha256 | Should -BeExactly $script:BinaryHash.arm64
            $firewall = Invoke-Phase Firewall '2vm-ipv4' $arm
            $firewall.PlanSha256 | Should -BeExactly $review.PlanSha256
            $result = Invoke-Phase Run '2vm-ipv4' ($arm + @{ NetworkPlanPath = $firewall.NetworkPlanPath; NetworkPlanSha256 = $firewall.NetworkPlanSha256
                    NetworkEnvelopePath = $script:Envelopes.networkApply })
            $result.error | Should -BeNullOrEmpty
            $result.planSha256 | Should -BeExactly $review.PlanSha256
            Should -Invoke -ModuleName CtsReliability Set-CtsTestNetwork -Times 1 -Exactly -ParameterFilter {
                $ApprovalContext.ScenarioPlan.planSha256 -ceq $review.PlanSha256 -and $ApprovalContext.ScenarioPlan.identity.architecture -ceq 'arm64'
            }
            foreach ($subject in 'firewall', 'binaryStage', 'run') { $script:Sim.ConsumedSha[$subject] | Should -Be $review.Approvals[$subject] }
            $script:Sim.Launches.Count | Should -Be 1
            $script:Sim.Launches[0].Approval.ExpectedSha256 | Should -Be $script:BinaryHash.arm64
            Get-Events 'stage' | Should -HaveCount 2
        }

        It 'refuses arm64 without a checked-in binary in the <Phase> phase before any side effect' -ForEach @(
            @{ Phase = 'Review' }, @{ Phase = 'Firewall' }, @{ Phase = 'Run' }, @{ Phase = 'Cleanup' }
        ) {
            Mock -ModuleName CtsReliability Test-Path { Microsoft.PowerShell.Management\Test-Path @PesterBoundParameters }
            Mock -ModuleName CtsReliability Test-Path { $false } -ParameterFilter { "$LiteralPath" -like '*\Releases\2.0.4.0\arm64\ctsTraffic.exe' }
            { Invoke-Phase $Phase '2vm-ipv4' @{ Architecture = 'arm64'; SnapshotPath = $script:ArmSnapshotPath } } |
                Should -Throw '*no checked-in ctsTraffic binary for arm64*'
            $script:Sim.Log | Should -BeNullOrEmpty
            Should -Invoke -ModuleName CtsReliability New-CtsGuestSession -Times 0 -Exactly
            @(Get-ChildItem -LiteralPath (Join-Path $script:Sim.Work 'hostlab') -Force) | Should -BeNullOrEmpty
        }

        It 'refuses an amd64 plan on an arm64 snapshot before any side effect' {
            { Invoke-Phase Firewall '2vm-ipv4' @{ SnapshotPath = $script:ArmSnapshotPath } } | Should -Throw
            $script:Sim.Log | Should -BeNullOrEmpty
        }

        It 'refuses architecture <_>' -ForEach 'x86', 'x64', '' {
            { Invoke-Phase Review '2vm-ipv4' @{ Architecture = $_ } } | Should -Throw '*Architecture*'
            $script:Sim.Log | Should -BeNullOrEmpty
        }
    }

    Context 'Unsupported plans change nothing' {
        It 'refuses <Name> before any side effect' -ForEach @(
            @{ Name = 'UDP'; Expect = 'UDP is not supported'
                Change = { param($server, $client, $p) $server.argv = @($server.argv) + '-Protocol:udp' } }
            @{ Name = 'an IPv4 link-local address'; Expect = "link-local or scoped address '169.254.1.2'"
                Change = { param($server, $client, $p) $client.argv = @($client.argv) + '-Bind:169.254.1.2' } }
            @{ Name = 'a scoped address'; Expect = "link-local or scoped address 'fd00::2%3'"
                Change = { param($server, $client, $p) $client.argv = @($client.argv) + '-Bind:fd00::2%3' } }
            @{ Name = 'a link-local argument token'; Expect = 'link-local is not supported'
                Change = { param($server, $client, $p) $client.argv = @($client.argv) + '-Extra:{ll:A}' } }
            @{ Name = 'a server without -ServerExitLimit'; Expect = 'has no -ServerExitLimit'
                Change = { param($server, $client, $p) $server.argv = @($server.argv | Where-Object { $_ -notlike '-ServerExitLimit:*' }) } }
            @{ Name = 'mixed address families'; Expect = 'exactly one address family'
                Change = { param($server, $client, $p) $client.argv = @($client.argv) + '-Bind:fd00::2' } }
            @{ Name = 'thresholds'; Expect = 'thresholds are not evaluated'
                Change = { param($server, $client, $p) $p.verdictInputs = @{ maxFailures = 0 } } }
            @{ Name = 'preflight steps'; Expect = 'preflight steps are not supported'
                Change = { param($server, $client, $p) $p.setup.preflight = @('check') } }
        ) {
            Set-PlanRulesMissing '2vm-ipv4'
            $script:RefusedPlan = Get-SmokePlan '2vm-ipv4'
            $server = @($script:RefusedPlan.run.instances | Where-Object { $_.mode -ceq 'server' })[0]
            $client = @($script:RefusedPlan.run.instances | Where-Object { $_.mode -ceq 'client' })[0]
            & $Change $server $client $script:RefusedPlan
            Mock -ModuleName CtsReliability Resolve-CtsScenarioPlan { $script:RefusedPlan }

            { Invoke-Phase Firewall } | Should -Throw "*This scenario cannot be run:*$([WildcardPattern]::Escape($Expect))*"
            $script:Sim.Log | Should -BeNullOrEmpty
            Should -Invoke -ModuleName CtsReliability New-CtsGuestSession -Times 0 -Exactly
            @(Get-ChildItem -LiteralPath (Join-Path $script:Sim.Work 'hostlab') -Force) | Should -BeNullOrEmpty
        }
    }

    Context 'Bounded artifact copy' {
        BeforeEach {
            $script:GuestDir = Join-Path $script:Sim.Work 'guest\A'
            $null = New-Item -ItemType Directory $script:GuestDir -Force
            [IO.File]::WriteAllBytes((Join-Path $script:GuestDir 'f.csv'), [byte[]]::new(600KB))
            $script:HostFile = Join-Path $script:Sim.Work 'f.csv'
            function Copy-One([long]$PairBytes = 0, [long]$ElapsedSeconds = 0) {
                $clock = [Diagnostics.Stopwatch]::new()
                if ($ElapsedSeconds) {
                    [Diagnostics.Stopwatch].GetField('_elapsed', [Reflection.BindingFlags]'NonPublic,Instance').SetValue($clock, $ElapsedSeconds * [Diagnostics.Stopwatch]::Frequency)
                }
                & (Get-Module CtsReliability) {
                    param($guest, $hostFile, $clock, $bytes)
                    Copy-CtsScenarioArtifact -GuestSession ([pscustomobject]@{ Letter = 'A' }) -GuestPath $guest -HostPath $hostFile -PairClock $clock -PairBytes ([ref]$bytes)
                } "$($script:Lab.labRoot)\f.csv" $script:HostFile $clock $PairBytes
            }
        }

        It 'pulls 256 KiB chunks with each remote call time-bounded' {
            (Copy-One).Length | Should -Be 600KB
            Get-Events 'chunk' | Should -HaveCount 3
            $script:Sim.Timeouts | ForEach-Object { $_ | Should -BeLessOrEqual 60 }
        }

        It 'rejects the pair size cap before reading' {
            { Copy-One -PairBytes (16MB - 100KB) } | Should -Throw '*size limits*'
            Get-Events 'chunk' | Should -BeNullOrEmpty
            Test-Path $script:HostFile | Should -BeFalse
        }

        It 'stops at the pair deadline' {
            { Copy-One -ElapsedSeconds 181 } | Should -Throw '*deadline*'
            $script:Sim.Timeouts | Should -BeNullOrEmpty
        }

        It 'marks the file partial on <Name>' -ForEach @(
            @{ Name = 'a short chunk'; Expect = '*short or long chunk*'; Arrange = { $script:Sim.ShortChunk = $true } }
            @{ Name = 'a hash mismatch'; Expect = '*changed during the copy*'; Arrange = { $script:Sim.BadHash = $true } }
        ) {
            & $Arrange
            { Copy-One } | Should -Throw $Expect
            Test-Path $script:HostFile | Should -BeFalse
            Test-Path "$($script:HostFile).partial" | Should -BeTrue
        }
    }
}
