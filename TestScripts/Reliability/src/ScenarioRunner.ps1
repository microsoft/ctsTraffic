<#
Purpose: S16-min scenario runner behind Invoke-CtsScenarioRun.ps1 (phases Review, Firewall, Run, Cleanup) for finite
TCP smoke scenarios on the lab VMs, through Invoke-CtsPilotConnectedLaunch. Internal functions; nothing is exported.

Preconditions: the host config file (admin-only ACL, see Get-CtsScenarioRunnerConfigPath) names HostLabRoot and the
enrolled approval authorities. Firewall and Run need an enrolled, Idle host, the guest credential, elevation and one
signed approval envelope per subject. The runner never enrolls and never mints.

Post-conditions: every gate fails closed. Envelopes are consumed before the first change they approve. Only absent,
approved, owned firewall rules are created; what was created is journaled under <HostLabRoot>\runs\<RunId> and removed by
Cleanup only while it still matches. A consumed envelope is never reused and nothing is retried.
#>

$script:CtsScenarioProbeBudgetMs = 10000          # per management target: one connect wait plus lease renewals
$script:CtsScenarioMonitorMarginMs = 120000
$script:CtsScenarioTransferMarginMs = 30000
$script:CtsScenarioMaxFileBytes = 4MB
$script:CtsScenarioMaxPairBytes = 16MB
$script:CtsScenarioChunkBytes = 256KB

function Get-CtsScenarioRunnerConfigPath {
    Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ctsReliability\runner.json'
}

function Get-CtsScenarioAclProblem {
    # $null when only SYSTEM, Administrators or TrustedInstaller own the item and can write, delete or re-ACL it.
    param([Parameter(Mandatory)][string]$Path)
    $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return "'$Path' is a reparse point." }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sidType = [Security.Principal.SecurityIdentifier]
    $owner = $acl.GetOwner($sidType).Value
    if ($owner -notin $trusted) { return "'$Path' is owned by $owner, not by SYSTEM, Administrators or TrustedInstaller." }
    # Write, append, extended attributes, delete child, write attributes, delete, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, GENERIC_ALL.
    $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
    foreach ($ace in $acl.GetAccessRules($true, $true, $sidType)) {
        if ([string]$ace.AccessControlType -ne 'Allow' -or -not ([long][int]$ace.FileSystemRights -band $writeMask)) { continue }
        $sid = $ace.IdentityReference.Value
        if ($sid -in $trusted) { continue }
        if ($sid -eq 'S-1-3-0' -and ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        return "'$Path' can be changed by $sid."
    }
    return $null
}

function Read-CtsScenarioRunnerConfig {
    $path = Get-CtsScenarioRunnerConfigPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Runner config '$path' does not exist." }
    foreach ($target in @((Split-Path -Parent $path), $path)) {
        $problem = Get-CtsScenarioAclProblem -Path $target
        if ($problem) { throw "Runner config refused: $problem" }
    }
    $config = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    foreach ($name in 'schemaVersion', 'hostLabRoot', 'enrolledAuthorities') {
        if ($null -eq (Get-CtsProp $config $name)) { throw "Runner config '$path' has no '$name'." }
    }
    if ($config.schemaVersion -ne 1) { throw "Runner config '$path' has an unsupported schemaVersion." }
    $root = ConvertTo-CtsG1bHostLabRoot ([string]$config.hostLabRoot)
    $problem = Get-CtsScenarioAclProblem -Path $root
    if ($problem) { throw "Runner config refused: hostLabRoot $problem" }
    [pscustomobject]@{ Path = $path; HostLabRoot = $root; EnrolledAuthorities = @($config.enrolledAuthorities) }
}

function Get-CtsScenarioPairs {
    # One (server, client) pair per client instance, in plan order.
    param([Parameter(Mandatory)]$Plan)
    $instances = @($Plan.run.instances)
    $index = 0
    foreach ($client in $instances | Where-Object { $_.mode -ceq 'client' }) {
        $server = @($instances | Where-Object { $_.mode -ceq 'server' -and $_.id -ceq $client.target.instance })
        if ($server.Count -ne 1) { throw "Client '$($client.id)' has no single server instance." }
        $bind = @($client.argv | Where-Object { $_ -cmatch '\A-Bind:' })
        $endpoints = @($server[0].listen.endpoints)
        if ($bind.Count -ne 1 -or $endpoints.Count -ne 1) { throw "Pair '$($client.id)' needs exactly one -Bind and one listen endpoint." }
        [pscustomobject]@{
            Index = $index++; Server = $server[0]; Client = $client
            ServerAddress = [string]$endpoints[0].address; ClientAddress = $bind[0].Substring(6); Port = [int]$server[0].port
        }
    }
}

function Get-CtsScenarioArgValue {
    param([object[]]$Argv, [string]$Name)
    $hit = @($Argv | Where-Object { $_ -cmatch "\A-${Name}:" })
    if ($hit.Count -eq 1) { return $hit[0].Substring($Name.Length + 2) }
}

function Get-CtsScenarioBudget {
    # Probe and monitor budget of one pair, checked against the server time limit, the engine cap and the watchdog.
    param([Parameter(Mandatory)]$Pair, [int]$TargetCount)
    $clientLimit = [long](Get-CtsScenarioArgValue $Pair.Client.argv 'TimeLimit')
    $serverLimit = [long](Get-CtsScenarioArgValue $Pair.Server.argv 'TimeLimit')
    $probe = [long]$TargetCount * $script:CtsScenarioProbeBudgetMs
    [pscustomobject]@{
        ProbeMs = $probe; ClientLimitMs = $clientLimit; ServerLimitMs = $serverLimit
        MonitorTimeoutMs = $probe + $clientLimit + $script:CtsScenarioMonitorMarginMs
    }
}

function Get-CtsScenarioRunRefusals {
    # Every reason this plan cannot be run by S16-min; empty when it can. Reads only the plan and the lab definition.
    [OutputType([string])]
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Definition)
    $problems = [System.Collections.Generic.List[string]]::new()
    $instances = @($Plan.run.instances)
    $servers = @($instances | Where-Object { $_.mode -ceq 'server' })
    $clients = @($instances | Where-Object { $_.mode -ceq 'client' })
    $argv = @($instances | ForEach-Object { $_.argv })
    if (@($Plan.blockers).Count -ne 0) { $problems.Add('the plan has blockers') }
    if (@($argv | Where-Object { $_ -match '\A-Protocol:udp\z' }).Count -gt 0) { $problems.Add('UDP is not supported') }

    $addresses = [System.Collections.Generic.List[string]]::new()
    foreach ($server in $servers) {
        if ([string]$server.listen.kind -cne 'addresses') { $problems.Add("server '$($server.id)' does not listen on bound addresses") }
        foreach ($endpoint in @($server.listen.endpoints)) { $addresses.Add([string]$endpoint.address) }
        if ($null -eq (Get-CtsScenarioArgValue $server.argv 'ServerExitLimit')) { $problems.Add("server '$($server.id)' has no -ServerExitLimit (stopAfterIterations)") }
    }
    foreach ($token in $argv) { if ($token -cmatch '\A-(Listen|Target|Bind):(.+)\z') { $addresses.Add($Matches[2]) } }
    $families = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($address in $addresses) {
        $ip = $null
        if (-not [Net.IPAddress]::TryParse($address, [ref]$ip)) { $problems.Add("address '$address' is not an IP literal"); continue }
        $null = $families.Add([string]$ip.AddressFamily)
        if ($ip.IsIPv6LinkLocal -or $address -match '\A169\.254\.|%') { $problems.Add("link-local or scoped address '$address' is not supported") }
    }
    if (@($argv | Where-Object { $_ -match '\{ll:|fe80:' }).Count -gt 0) { $problems.Add('link-local is not supported') }
    if ($families.Count -ne 1) { $problems.Add('exactly one address family per run') }

    $iterations = $Plan.run.iterations
    if ([long]$iterations.warmup -ne 0 -or [long]$iterations.measured -ne 1 -or @($Plan.run.schedule.slots).Count -ne 1) { $problems.Add('needs warmup 0, measured 1 and one schedule slot') }
    if ([bool]$Plan.collect.leak.enabled -or $Plan.collect.leak.Contains('noiseFloor')) { $problems.Add('leak collection is not supported') }
    if (@($Plan.collect.metrics).Count -ne 0 -or @($Plan.collect.requiredSnapshotFields).Count -ne 0) { $problems.Add('metrics and requiredSnapshotFields are not collected') }
    foreach ($value in @($Plan.run.instrumentation.Values)) { if ([string]$value -cnotin 'disabled', 'none') { $problems.Add("instrumentation '$value' is not supported") } }
    if (@($Plan.verdictInputs.Keys).Count -ne 0) { $problems.Add('thresholds are not evaluated') }
    if (@($Plan.setup.preflight).Count -ne 0) { $problems.Add('preflight steps are not supported') }

    $port = [int]$Definition.test.ctsTrafficPort
    foreach ($server in $servers) {
        if (@($clients | Where-Object { $_.target.instance -ceq $server.id }).Count -ne 1) { $problems.Add("server '$($server.id)' needs exactly one client") }
        if ([int]$server.port -ne $port) { $problems.Add("server '$($server.id)' does not use the lab port $port") }
    }
    if ($clients.Count -eq 0) { $problems.Add('no client instance') }
    if ($problems.Count -eq 0) {
        $targets = @($Plan.topology.vms).Count * @($servers | ForEach-Object { [int]$_.port } | Sort-Object -Unique).Count
        if ($targets -gt 16) { $problems.Add("$targets management probe targets exceed 16") }
        foreach ($pair in Get-CtsScenarioPairs -Plan $Plan) {
            if ([int]$pair.Client.expectedConnections -le 0 -or [int]$pair.Server.expectedConnections -le 0) { $problems.Add('expectedConnections must be positive') }
            $budget = Get-CtsScenarioBudget -Pair $pair -TargetCount $targets
            if ($budget.ServerLimitMs -lt $budget.ProbeMs + $budget.ClientLimitMs + $script:CtsScenarioTransferMarginMs) {
                $problems.Add("server time limit $($budget.ServerLimitMs) ms is too short for the probes and the client time limit")
            }
            if ($budget.MonitorTimeoutMs -gt 600000 -or $budget.MonitorTimeoutMs -gt [long]$Plan.run.watchdog.watchdogMs) {
                $problems.Add("monitor timeout $($budget.MonitorTimeoutMs) ms exceeds 600000 or the scenario watchdog")
            }
        }
    }
    return $problems.ToArray()
}

function Get-CtsScenarioRunContext {
    # Common read-only preflight of every phase: config, lab, plan, refusals.
    param(
        [Parameter(Mandatory)][string]$ScenarioPath,
        [Parameter(Mandatory)][string]$SnapshotPath,
        [Parameter(Mandatory)][string]$LabPath,
        [Parameter(Mandatory)][string]$RunId,
        [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64'
    )
    if ($RunId -cnotmatch '\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z') { throw 'RunId must be a lower-case GUID (D format); use the same one in every phase.' }
    $config = Read-CtsScenarioRunnerConfig
    $labBytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $LabPath).ProviderPath)
    $definition = Get-CtsLabDefinition -Path $LabPath
    $raw = [Text.Encoding]::UTF8.GetString($labBytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
    foreach ($name in 'schemaVersion', 'labId', 'namePrefix', 'labRoot', 'vm', 'management', 'test', 'guest') {
        if ((ConvertTo-Json (Get-CtsProp $definition $name) -Depth 10 -Compress) -cne (ConvertTo-Json (Get-CtsProp $raw $name) -Depth 10 -Compress)) {
            throw "lab.local.json changes '$name'; the plan is bound to the lab file bytes, so it cannot be run."
        }
    }
    $Architecture = $Architecture.ToLowerInvariant()
    $repo = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
    $binary = Join-Path $repo "Releases\2.0.4.0\$(if ($Architecture -ceq 'arm64') { 'arm64' } else { 'x64' })\ctsTraffic.exe"
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "There is no checked-in ctsTraffic binary for $Architecture ('$binary')." }
    $binarySha = (Get-FileHash -LiteralPath $binary -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    $plan = Resolve-CtsScenarioPlan -ScenarioBytes ([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ScenarioPath).ProviderPath)) `
        -LabBytes $labBytes -SnapshotBytes ([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $SnapshotPath).ProviderPath)) `
        -Architecture $Architecture -BinarySha256 $binarySha -BinaryArchitecture $Architecture -RunId $RunId -HostLabRoot $config.HostLabRoot
    $problems = @(Get-CtsScenarioRunRefusals -Plan $plan -Definition $definition)
    if ($problems.Count -gt 0) { throw "This scenario cannot be run: $($problems -join '; ')." }
    $approvals = @{}
    foreach ($subject in 'run', 'firewall', 'binaryStage') {
        $approvals[$subject] = (Assert-CtsApprovalPlanUsable -ScenarioPlan $plan -Subject $subject).approvalSha256
    }
    $topology = Get-CtsLabTopology -Definition $definition
    $participants = foreach ($record in @($plan.topology.vms)) {
        $vm = @($topology.Vms | Where-Object { $_.Letter -ceq $record.vm })
        if ($vm.Count -ne 1) { throw "VM '$($record.vm)' is not in the lab definition." }
        $vm[0]
    }
    [pscustomobject]@{
        RunId = $RunId; Architecture = $Architecture; Config = $config; Definition = $definition; Topology = $topology; Plan = $plan
        Approvals = $approvals; Participants = @($participants); Pairs = @(Get-CtsScenarioPairs -Plan $plan)
        Family = $(if ($plan.run.instances[0].argv -match '\A-(Listen|Target):.*:') { 'IPv6' } else { 'IPv4' })
        BinaryPath = $binary; BinarySha256 = $binarySha
        RunRoot = Join-Path $config.HostLabRoot "runs\$RunId"
    }
}

function Get-CtsScenarioToolDirectory {
    # The engine limits a path component to 63 characters, so the directory takes part of the SHA-256; the file is verified in full.
    param([Parameter(Mandatory)]$Context)
    "$($Context.Definition.labRoot)\tools\$($Context.BinarySha256.Substring(0, 32))"
}

function Get-CtsScenarioPairLayout {
    # Run directories and executable of one launch attempt. The full planSha256 is in the journals and the summary.
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Pair, [Parameter(Mandatory)][guid]$AttemptId)
    $leaf = "$($Context.Plan.planSha256.Substring(0, 16))-p$($Pair.Index)-$($AttemptId.ToString('N').Substring(0, 8))"
    [pscustomobject]@{
        HostRunDirectory = Join-Path $Context.RunRoot $leaf
        GuestRunDirectory = "$($Context.Definition.labRoot)\runs\$($Context.RunId)\$leaf"
        Executable = "$(Get-CtsScenarioToolDirectory -Context $Context)\ctsTraffic.exe"
    }
}

function Assert-CtsScenarioEnginePaths {
    # Applies the engine's own path rule to the longest file below every directory a run will use, before anything changes.
    param([Parameter(Mandatory)]$Context)
    Initialize-CtsPilotCustodyNative
    $native = ('CtsReliability.PilotCustody.FileCustody' -as [type]).Assembly.GetType('CtsReliability.PilotCustody.Native', $true)
    $rule = $native.GetMethod('ValidatePath', [Reflection.BindingFlags]'Static,NonPublic')
    foreach ($pair in $Context.Pairs) {
        $layout = Get-CtsScenarioPairLayout -Context $Context -Pair $pair -AttemptId ([guid]::Empty)
        foreach ($path in @(
                "$($layout.HostRunDirectory)\ctsTraffic.Server.stdout.log.partial"
                "$($layout.GuestRunDirectory)\bundle\src\PilotOriginalProcessHandle.ps1"
                "$($layout.GuestRunDirectory)\reservation\reservation.pilot-lock"
                $layout.Executable)) {
            try { $null = $rule.Invoke($null, [object[]]@([string]$path)) }
            catch {
                throw "This run cannot start: the engine rejects the path '$path' ($($path.Length) characters; at most 240, each component at most 63 plain characters). Use a shorter hostLabRoot or lab root."
            }
        }
    }
}

function Get-CtsScenarioEndpoint {
    # Envelope endpoint: the VM of the first server instance, on this host.
    param([Parameter(Mandatory)]$Context)
    $vm = @($Context.Topology.Vms | Where-Object { $_.Letter -ceq $Context.Pairs[0].Server.vm })[0]
    $live = @(Get-VM -Name $vm.Name -ErrorAction Stop)
    if ($live.Count -ne 1) { throw "Expected exactly one Hyper-V VM named '$($vm.Name)'." }
    @{ vmId = $live[0].Id.ToString(); guestName = [string]$vm.ComputerName; hostMachineId = [string]$env:COMPUTERNAME }
}

function Read-CtsScenarioEnvelope {
    # Reads and verifies an envelope without consuming it, so a bad one fails before any other approval is spent.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path, [Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)][string]$ApprovalSha256,
        [Parameter(Mandatory)]$Context)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        $parameter = '-' + $Subject.Substring(0, 1).ToUpperInvariant() + $Subject.Substring(1) + 'EnvelopePath'
        throw "This phase needs a '$Subject' approval envelope ($parameter)."
    }
    $file = (Resolve-Path -LiteralPath $Path).ProviderPath
    if ([IO.FileInfo]::new($file).Length -gt 64KB) { throw "Envelope '$file' is too large." }
    $envelope = ConvertFrom-CtsApprovalEnvelopeJson -Json ([IO.File]::ReadAllText($file))
    $null = Assert-CtsApprovalEnvelope -Envelope $envelope -EnrolledAuthorities $Context.Config.EnrolledAuthorities -ExpectedSubject $Subject `
        -ExpectedApprovalSha256 $ApprovalSha256 -ExpectedEndpoint (Get-CtsScenarioEndpoint -Context $Context) -MachineId $env:COMPUTERNAME
    return $envelope
}

function Use-CtsScenarioEnvelope {
    param([Parameter(Mandatory)]$Envelope, [Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)]$Context)
    $null = Use-CtsApprovalEnvelope -Envelope $Envelope -EnrolledAuthorities $Context.Config.EnrolledAuthorities -ExpectedSubject $Subject `
        -ExpectedApprovalSha256 $Context.Approvals[$Subject] -ExpectedEndpoint (Get-CtsScenarioEndpoint -Context $Context) `
        -MachineId $env:COMPUTERNAME -HostLabRoot $Context.Config.HostLabRoot -ConsumerId "ctsRunner:$($Context.RunId):$PID"
}

function Get-CtsScenarioNetworkApproval {
    # For Set-CtsTestNetwork.ps1 -Apply: the envelope and the approval context built from the approved scenario plan.
    param(
        [Parameter(Mandatory)][string]$ApprovalEnvelopePath,
        [Parameter(Mandatory)][string]$ScenarioPath,
        [Parameter(Mandatory)][string]$SnapshotPath,
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$LabPath,
        [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64'
    )
    $context = Get-CtsScenarioRunContext -ScenarioPath $ScenarioPath -SnapshotPath $SnapshotPath -LabPath $LabPath -RunId $RunId -Architecture $Architecture
    $file = (Resolve-Path -LiteralPath $ApprovalEnvelopePath).ProviderPath
    if ([IO.FileInfo]::new($file).Length -gt 64KB) { throw "Envelope '$file' is too large." }
    [pscustomobject]@{
        Envelope = ConvertFrom-CtsApprovalEnvelopeJson -Json ([IO.File]::ReadAllText($file))
        ApprovalContext = @{
            ScenarioPlan = $context.Plan; EnrolledAuthorities = $context.Config.EnrolledAuthorities
            ExpectedEndpoint = (Get-CtsScenarioEndpoint -Context $context); HostLabRoot = $context.Config.HostLabRoot
            ConsumerId = "ctsNetwork:$($context.RunId):$PID"; MachineId = [string]$env:COMPUTERNAME
        }
    }
}

function Assert-CtsScenarioHostIdle {
    $state = Get-CtsPilotConnectedHostState -RequireMachineScope $true
    if ($state.Disposition -cne 'Idle') { throw "Host admission is '$($state.Disposition)' ($($state.Reason)), not Idle." }
    return $state
}

function Open-CtsScenarioSessions {
    param([Parameter(Mandatory)][object[]]$Vms, [Parameter(Mandatory)][pscredential]$Credential, [Parameter(Mandatory)][hashtable]$Sessions)
    foreach ($vm in $Vms) {
        if ($Sessions.ContainsKey($vm.Letter)) { continue }
        $session = New-CtsGuestSession -VMName $vm.Name -Channel Direct -Credential $Credential
        $Sessions[$vm.Letter] = $session
        $name = Invoke-CtsTestNetworkGuest -GuestSession $session -ScriptBlock { [pscustomobject]@{ Name = $env:COMPUTERNAME } } -Operation 'ScenarioIdentity' -TimeoutSeconds 60
        if ([string]$name.Name -ine $vm.ComputerName) { throw "VM '$($vm.Name)' reports computer name '$($name.Name)', not '$($vm.ComputerName)'." }
    }
}

function Close-CtsScenarioSessions {
    param([Parameter(Mandatory)][hashtable]$Sessions)
    foreach ($session in $Sessions.Values) { Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue }
}

function ConvertTo-CtsScenarioRuleKey {
    param([Parameter(Mandatory)]$Rule)
    $fields = foreach ($name in 'name', 'displayName', 'group', 'direction', 'action', 'profile', 'protocol', 'localPort', 'icmpType') { [string](Get-CtsProp $Rule $name) }
    (@($fields) + @((@(Get-CtsProp $Rule 'localAddress') | Sort-Object) -join ',') + @((@(Get-CtsProp $Rule 'remoteAddress') | Sort-Object) -join ',')) -join '|'
}

function Get-CtsScenarioFirewallState {
    # Dry run of the full lab rule set on one VM, plus the plan rules of that VM. Refuses plan/lab disagreement.
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Vm, [Parameter(Mandatory)]$Session)
    $config = Get-CtsTestNetworkFirewallConfig -Definition $Context.Definition -Topology $Context.Topology -VmName $Vm.Name
    $planRules = @($Context.Plan.setup.firewall.rules | Where-Object { $_.vm -ceq $Vm.Letter })
    foreach ($rule in $planRules) {
        $desired = @($config.firewall.rules | Where-Object { $_.name -ceq $rule.name })
        if ($desired.Count -ne 1 -or (ConvertTo-CtsScenarioRuleKey $desired[0]) -cne (ConvertTo-CtsScenarioRuleKey $rule)) {
            throw "Plan rule '$($rule.name)' on VM $($Vm.Letter) does not match the lab definition."
        }
    }
    $report = Invoke-CtsTestNetworkGuest -GuestSession $Session -ScriptBlock {
        param($src, $cfg) & ([scriptblock]::Create($src)) -Config $cfg -DryRun $true
    } -ArgumentList @($script:CtsGuestConfigScript, $config) -Operation 'ScenarioFirewallDryRun' -TimeoutSeconds 120
    [pscustomobject]@{ Vm = $Vm; PlanRules = $planRules; Items = @($report.items) }
}

function Get-CtsScenarioNdRules {
    # State of the plan's built-in ND rules on a guest (IPv6 only); a missing rule is refused.
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Session)
    $names = @(if ($Context.Plan.setup.firewall.Contains('ndRules')) { $Context.Plan.setup.firewall.ndRules })
    if ($names.Count -eq 0) { return }
    $result = Invoke-CtsTestNetworkGuest -GuestSession $Session -Operation 'ScenarioNdRules' -TimeoutSeconds 60 -ArgumentList @(($names -join ';')) -ScriptBlock {
        param($joined)
        $rules = foreach ($n in $joined.Split(';')) {
            $r = Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue
            [pscustomobject]@{ Name = $n; Exists = [bool]$r; Enabled = ($r -and [string]$r.Enabled -eq 'True') }
        }
        [pscustomobject]@{ Rules = @($rules) }
    }
    foreach ($rule in @($result.Rules)) {
        if (-not $rule.Exists) { throw "Built-in ND rule '$($rule.Name)' is missing." }
        $rule
    }
}

function New-CtsScenarioRunDirectory {
    param([Parameter(Mandatory)][string]$Path)
    (New-CtsPilotConnectedProtectedDirectory -Path $Path -RequireAdminOwner $true).Dispose()
}

function Add-CtsScenarioJournal {
    param([Parameter(Mandatory)]$Journal, [Parameter(Mandatory)][System.Collections.IDictionary]$Record)
    Add-CtsTestNetworkJournalRecord -Stream $Journal.Stream -Record $Record
}

function Read-CtsScenarioJournal {
    param([Parameter(Mandatory)][string]$Path)
    foreach ($line in [IO.File]::ReadAllLines($Path)) { if ($line) { $line | ConvertFrom-Json } }
}

function Invoke-CtsScenarioReviewPhase {
    # Offline: plan hash, approval digests, argv and rules to approve.
    param([Parameter(Mandatory)]$Context)
    $endpoint = $null
    try { $endpoint = Get-CtsScenarioEndpoint -Context $Context } catch { Write-Warning "Envelope endpoint not available: $($_.Exception.Message)" }
    [pscustomobject]@{
        Phase = 'Review'; RunId = $Context.RunId; PlanSha256 = $Context.Plan.planSha256
        Endpoint = $endpoint; Approvals = $Context.Approvals; BinarySha256 = $Context.BinarySha256
        HostLabRoot = $Context.Config.HostLabRoot
        Instances = @($Context.Plan.run.instances | ForEach-Object { "$($_.id) [$($_.vm)] $($_.argv -join ' ')" })
        FirewallRules = @($Context.Plan.setup.firewall.rules | ForEach-Object { "$($_.vm) $($_.name) $($_.protocol) $($_.localAddress -join ',') <- $($_.remoteAddress -join ',')" })
        NdRules = @(if ($Context.Plan.setup.firewall.Contains('ndRules')) { $Context.Plan.setup.firewall.ndRules })
    }
}

function Invoke-CtsScenarioFirewallPhase {
    # Creates only absent approved rules, enables disabled ND rules, then plans the test network for its approval.
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][AllowEmptyString()][string]$FirewallEnvelopePath)
    $null = Assert-CtsScenarioHostIdle
    $envelope = Read-CtsScenarioEnvelope -Path $FirewallEnvelopePath -Subject firewall -ApprovalSha256 $Context.Approvals.firewall -Context $Context
    $journalPath = Join-Path $Context.RunRoot 'firewall.journal.jsonl'
    if (Test-Path -LiteralPath $journalPath) { throw "'$journalPath' exists; run Cleanup and use a new RunId." }
    $credential = Get-CtsStoredCredential -Target $Context.Definition.guest.credentialTarget
    $sessions = @{}
    $journal = $null
    try {
        Open-CtsScenarioSessions -Vms $Context.Topology.Vms -Credential $credential -Sessions $sessions
        $create = [ordered]@{}
        $nd = [ordered]@{}
        foreach ($vm in $Context.Topology.Vms) {
            $state = Get-CtsScenarioFirewallState -Context $Context -Vm $vm -Session $sessions[$vm.Letter]
            $missing = foreach ($item in $state.Items | Where-Object { $_.status -cne 'Compliant' }) {
                $rule = @($state.PlanRules | Where-Object { "Firewall:$($_.name)" -ceq $item.item })
                if ($rule.Count -ne 1 -or $item.status -cne 'WouldChange' -or [bool]$item.before.exists -or -not (Test-CtsOwnedFirewallRuleName $rule[0].name)) {
                    throw "VM $($vm.Letter): '$($item.item)' is $($item.status); only absent approved ctsRel rules are created. Provision the lab first."
                }
                $rule[0]
            }
            if (@($missing).Count -gt 0) { $create[$vm.Letter] = @($missing) }
        }
        foreach ($vm in $Context.Participants) {
            $disabled = @(Get-CtsScenarioNdRules -Context $Context -Session $sessions[$vm.Letter] | Where-Object { -not $_.Enabled } | ForEach-Object Name)
            if ($disabled.Count -gt 0) { $nd[$vm.Letter] = $disabled }
        }

        New-CtsScenarioRunDirectory -Path $Context.RunRoot
        Use-CtsScenarioEnvelope -Envelope $envelope -Subject firewall -Context $Context
        $journal = New-CtsTestNetworkFile -Path $journalPath -AllowRead
        Add-CtsScenarioJournal $journal ([ordered]@{ kind = 'start'; planSha256 = $Context.Plan.planSha256; approvalSha256 = $Context.Approvals.firewall })
        foreach ($letter in @($create.Keys)) {
            $rules = @($create[$letter])
            Add-CtsScenarioJournal $journal ([ordered]@{ kind = 'create-intent'; vm = $letter; names = @($rules | ForEach-Object { [string]$_.name }) })
            $null = Invoke-CtsTestNetworkGuest -GuestSession $sessions[$letter] -Operation 'ScenarioFirewallCreate' -TimeoutSeconds 120 `
                -ArgumentList @((ConvertTo-Json -InputObject $rules -Depth 5 -Compress)) -ScriptBlock {
                param($json)
                $ErrorActionPreference = 'Stop'
                $rules = ConvertFrom-Json $json
                foreach ($r in $rules) {
                    $p = @{ Name = $r.name; DisplayName = $r.displayName; Group = $r.group; Direction = $r.direction; Action = $r.action
                        Profile = $r.profile; Protocol = $r.protocol; LocalAddress = @($r.localAddress); RemoteAddress = @($r.remoteAddress); Enabled = 'True' }
                    if ($r.PSObject.Properties['localPort'] -and $r.localPort) { $p.LocalPort = $r.localPort }
                    if ($r.PSObject.Properties['icmpType'] -and $r.icmpType) { $p.IcmpType = $r.icmpType }
                    $null = New-NetFirewallRule @p
                }
                [pscustomobject]@{ Created = $true }
            }
            Add-CtsScenarioJournal $journal ([ordered]@{ kind = 'create-result'; vm = $letter })
        }
        foreach ($letter in @($nd.Keys)) {
            Add-CtsScenarioJournal $journal ([ordered]@{ kind = 'nd-intent'; vm = $letter; names = @($nd[$letter]) })
            $null = Invoke-CtsTestNetworkGuest -GuestSession $sessions[$letter] -Operation 'ScenarioNdEnable' -TimeoutSeconds 60 `
                -ArgumentList @((@($nd[$letter]) -join ';')) -ScriptBlock {
                param($joined)
                $ErrorActionPreference = 'Stop'
                foreach ($n in $joined.Split(';')) { Enable-NetFirewallRule -Name $n }
                [pscustomobject]@{ Enabled = $true }
            }
            Add-CtsScenarioJournal $journal ([ordered]@{ kind = 'nd-result'; vm = $letter })
        }
        foreach ($vm in $Context.Topology.Vms) {
            $bad = @((Get-CtsScenarioFirewallState -Context $Context -Vm $vm -Session $sessions[$vm.Letter]).Items | Where-Object { $_.status -cne 'Compliant' })
            if ($bad.Count -gt 0) { throw "VM $($vm.Letter) is not compliant after apply: $(@($bad | ForEach-Object item) -join ', ')." }
        }
        Add-CtsScenarioJournal $journal ([ordered]@{ kind = 'complete' })
    }
    finally {
        if ($journal) { $journal.Stream.Dispose() }
        Close-CtsScenarioSessions -Sessions $sessions
    }

    $networkPlan = Get-CtsTestNetworkPlan -Definition $Context.Definition -AddressFamily $Context.Family -Credential $credential
    $result = [ordered]@{ Phase = 'Firewall'; RunId = $Context.RunId; PlanSha256 = $Context.Plan.planSha256; NetworkStatus = [string]$networkPlan.status
        NetworkPlanPath = $null; NetworkPlanSha256 = $null; NetworkApprovalSha256 = $null }
    if ($networkPlan.status -ceq 'Blocked') { throw 'The test network plan is Blocked; run Cleanup and fix the lab.' }
    if ($networkPlan.status -cne 'NoChange') {
        $saved = Save-CtsTestNetworkPlan -Plan $networkPlan -Path (Join-Path $Context.RunRoot 'network.plan.json')
        $result.NetworkPlanPath = $saved.Path
        $result.NetworkPlanSha256 = $saved.ApprovalSha256
        $result.NetworkApprovalSha256 = Get-CtsExpectedApprovalSha256 -Subject networkApply -ScenarioPlan $Context.Plan `
            -ApplyPlan $saved.Plan -PlanFileSha256 $saved.ApprovalSha256
    }
    [pscustomobject]$result
}

function Copy-CtsScenarioArtifact {
    # Bounded pull of one fixed-name guest file; on any miss the partial file is renamed and this throws.
    param(
        [Parameter(Mandatory)]$GuestSession, [Parameter(Mandatory)][string]$GuestPath, [Parameter(Mandatory)][string]$HostPath,
        [Parameter(Mandatory)][System.Diagnostics.Stopwatch]$PairClock, [Parameter(Mandatory)][ref]$PairBytes
    )
    $fileClock = [System.Diagnostics.Stopwatch]::StartNew()
    $remaining = {
        $seconds = [int][Math]::Floor([Math]::Min(60000 - $fileClock.ElapsedMilliseconds, 180000 - $PairClock.ElapsedMilliseconds) / 1000)
        if ($seconds -lt 1) { throw "Copy deadline passed for '$GuestPath'." }
        $seconds
    }
    $stat = Invoke-CtsTestNetworkGuest -GuestSession $GuestSession -Operation 'ScenarioArtifactStat' -TimeoutSeconds (& $remaining) `
        -ArgumentList @($GuestPath, [long]$script:CtsScenarioMaxFileBytes) -ScriptBlock {
        param($path, $cap)
        $ErrorActionPreference = 'Stop'
        $item = Get-Item -LiteralPath $path -Force
        $regular = -not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
        $hash = if ($regular -and $item.Length -le $cap) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash } else { $null }
        [pscustomobject]@{ Regular = $regular; Length = [long]$item.Length; Sha256 = $hash }
    }
    $length = [long]$stat.Length
    if (-not $stat.Regular -or $length -gt $script:CtsScenarioMaxFileBytes -or ($PairBytes.Value + $length) -gt $script:CtsScenarioMaxPairBytes) {
        throw "Guest artifact '$GuestPath' is not a regular file within the size limits ($length bytes)."
    }
    $PairBytes.Value += $length
    $stream = [IO.File]::Open($HostPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $done = $false
    try {
        $offset = 0L
        while ($offset -lt $length) {
            $expected = [int][Math]::Min([long]$script:CtsScenarioChunkBytes, $length - $offset)
            $chunk = Invoke-CtsTestNetworkGuest -GuestSession $GuestSession -Operation 'ScenarioArtifactChunk' -TimeoutSeconds (& $remaining) `
                -ArgumentList @($GuestPath, $offset, $expected) -ScriptBlock {
                param($path, $offset, $count)
                $ErrorActionPreference = 'Stop'
                $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                try {
                    $null = $fs.Seek($offset, [IO.SeekOrigin]::Begin)
                    $buffer = New-Object byte[] $count
                    $read = 0
                    while ($read -lt $count) { $n = $fs.Read($buffer, $read, $count - $read); if ($n -le 0) { break }; $read += $n }
                    [pscustomobject]@{ Data = [Convert]::ToBase64String($buffer, 0, $read) }
                }
                finally { $fs.Dispose() }
            }
            $bytes = [Convert]::FromBase64String([string]$chunk.Data)
            if ($bytes.Length -ne $expected) { throw "Guest artifact '$GuestPath' returned a short or long chunk." }
            $stream.Write($bytes, 0, $bytes.Length)
            $offset += $expected
        }
        $stream.Dispose()
        if ((Get-FileHash -LiteralPath $HostPath -Algorithm SHA256).Hash -cne [string]$stat.Sha256) { throw "Guest artifact '$GuestPath' changed during the copy." }
        $done = $true
    }
    finally {
        $stream.Dispose()
        if (-not $done) { Move-Item -LiteralPath $HostPath -Destination "$HostPath.partial" -ErrorAction SilentlyContinue }
    }
    [pscustomobject]@{ Path = $HostPath; Length = $length; Sha256 = ([string]$stat.Sha256).ToLowerInvariant() }
}

function Get-CtsScenarioSideProblems {
    # Why one side of a pair did not succeed; exit code 0 alone is never success.
    [OutputType([string])]
    param([string]$Role, $Evidence, [Parameter(Mandatory)][string]$StdoutPath, [Parameter(Mandatory)][string]$CsvPath, [int]$Expected)
    if ($null -eq $Evidence) { return "$Role has no exit evidence" }
    if ([string](Get-CtsProp $Evidence 'reason') -cne 'Exited' -or (Get-CtsProp $Evidence 'stopRequested') -ne $false -or
        $null -eq (Get-CtsProp $Evidence 'childExitCode') -or [long](Get-CtsProp $Evidence 'childExitCode') -ne 0) {
        "$Role did not exit on its own with code 0"
    }
    $summary = Get-CtsTrafficTcpSummary -Path $StdoutPath -MaxArtifactBytes $script:CtsScenarioMaxFileBytes
    if (-not $summary.Complete) { "$Role summary: $($summary.Issue)" }
    elseif ($summary.Summary -cnotmatch 'SuccessfulConnections\s+\[(\d+)\]\s+NetworkErrors\s+\[(\d+)\]\s+ProtocolErrors\s+\[(\d+)\]' -or
        [long]$Matches[1] -ne $Expected -or [long]$Matches[2] -ne 0 -or [long]$Matches[3] -ne 0) {
        "$Role summary does not show $Expected successful connections and no errors"
    }
    if ([IO.File]::ReadAllText($StdoutPath) -cmatch 'Time-limit of') { "$Role hit its time limit" }
    try {
        $csv = Get-CtsTrafficTcpConnectionResults -Path $CsvPath -MaxArtifactBytes $script:CtsScenarioMaxFileBytes
        $ok = @($csv.ResultCounts | Where-Object { $_.Result -ceq 'Succeeded' } | ForEach-Object Count)
        if ($csv.RecordedRows -ne $Expected -or $ok.Count -ne 1 -or $ok[0] -ne $Expected) { "$Role connection CSV does not show $Expected succeeded rows" }
    }
    catch { "$Role connection CSV: $($_.Exception.Message)" }
}

function Install-CtsScenarioBinary {
    # Copies the pinned binary into an admin-only guest directory; Created is false when the same file was already there.
    param([Parameter(Mandatory)]$GuestSession, [Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)]$Context)
    $bytes = [IO.File]::ReadAllBytes($Context.BinaryPath)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $actual = ([BitConverter]::ToString($hash.ComputeHash($bytes)) -replace '-').ToLowerInvariant() } finally { $hash.Dispose() }
    if ($actual -cne $Context.BinarySha256) { throw 'The host binary changed after it was planned.' }
    Invoke-CtsTestNetworkGuest -GuestSession $GuestSession -Operation 'ScenarioBinaryStage' -TimeoutSeconds 180 `
        -ArgumentList @($Directory, [Convert]::ToBase64String($bytes), $Context.BinarySha256) -ScriptBlock {
        param($dir, $data, $sha)
        $ErrorActionPreference = 'Stop'
        $null = New-Item -ItemType Directory -Path $dir -Force
        $path = Join-Path $dir 'ctsTraffic.exe'
        foreach ($p in @($dir, $path)) {
            if ((Test-Path -LiteralPath $p) -and ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "'$p' is a reparse point." }
        }
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),
                        'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        }
        Set-Acl -LiteralPath $dir -AclObject $acl
        $created = $false
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            $content = [Convert]::FromBase64String($data)
            $fs = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $fs.Write($content, 0, $content.Length) } finally { $fs.Dispose() }
            $created = $true
        }
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $sha) {
            if ($created) { Remove-Item -LiteralPath $path -Force }
            throw "'$path' does not have the approved SHA-256."
        }
        # The engine opens the executable only with an admin owner and its own protected DACL; an inherited one is refused.
        $fileAcl = New-Object Security.AccessControl.FileSecurity
        $fileAcl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
        $fileAcl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $fileAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),
                        'FullControl', 'Allow')))
        }
        Set-Acl -LiteralPath $path -AclObject $fileAcl
        [pscustomobject]@{ Created = $created }
    }
}

function Invoke-CtsScenarioPair {
    # One Server + one Client through the engine, bounded artifact copy and verdict.
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Pair, [Parameter(Mandatory)][hashtable]$Sessions,
        [Parameter(Mandatory)]$Signer, [Parameter(Mandatory)][pscredential]$Credential, [Parameter(Mandatory)][object[]]$Targets,
        [Parameter(Mandatory)]$Journal)
    $serverVm = @($Context.Participants | Where-Object { $_.Letter -ceq $Pair.Server.vm })[0]
    $clientVm = @($Context.Participants | Where-Object { $_.Letter -ceq $Pair.Client.vm })[0]
    # The admission ledger accepts a Run or Attempt id once, so each launch gets its own; directories stay under the scenario RunId.
    $engineRunId = [guid]::NewGuid()
    $attemptId = [guid]::NewGuid()
    $layout = Get-CtsScenarioPairLayout -Context $Context -Pair $Pair -AttemptId $attemptId
    $hostRunDir = $layout.HostRunDirectory
    $guestRunDir = $layout.GuestRunDirectory
    $executable = $layout.Executable
    $argv = @{}
    foreach ($role in 'Server', 'Client') {
        $argv[$role] = [string[]](@($Pair.$role.argv) + "-ConnectionFilename:$guestRunDir\$role.connections.csv" + "-StatusFilename:$guestRunDir\$role.status.csv")
    }
    $approval = New-CtsPilotConnectedExecutionApproval -Signer $Signer -Stage BinaryNatural -Channel Direct -RunId $engineRunId `
        -AttemptId $attemptId -Epoch 1 -ServerVMName $serverVm.Name -ClientVMName $clientVm.Name -ServerAddress $Pair.ServerAddress `
        -ClientAddress $Pair.ClientAddress -Executable $executable -ExpectedSha256 $Context.BinarySha256.ToUpperInvariant() `
        -ServerArguments $argv.Server -ClientArguments $argv.Client -HostRunDirectory $hostRunDir -GuestRunDirectory $guestRunDir

    $null = Assert-CtsPilotServerPortFree -GuestSession $Sessions[$serverVm.Letter] -ExpectedGuest $serverVm.ComputerName -Port $Pair.Port -TimeoutSeconds 60
    $clientProbePort = 0
    if ($clientProbePort -eq $Pair.Port) { throw 'ClientProbePort must differ from the server port.' }
    $budget = Get-CtsScenarioBudget -Pair $Pair -TargetCount $Targets.Count
    $outcome = [ordered]@{ pair = $Pair.Index; server = $Pair.Server.id; client = $Pair.Client.id
        engineRunId = $engineRunId.ToString('D'); attemptId = $attemptId.ToString('D')
        hostRunDirectory = $hostRunDir; guestRunDirectory = $guestRunDir; verdict = 'Failed'; problems = @(); artifacts = @() }
    $problems = [System.Collections.Generic.List[string]]::new()
    $result = $null
    Add-CtsScenarioJournal $Journal ([ordered]@{ kind = 'launch-intent'; pair = $Pair.Index; engineRunId = $outcome.engineRunId; attemptId = $outcome.attemptId
            planSha256 = $Context.Plan.planSha256; approvalSha256 = $Context.Approvals.run })
    try {
        $result = Invoke-CtsPilotConnectedLaunch -Approval $approval -Credential $Credential -ServerPort $Pair.Port -ClientProbePort $clientProbePort `
            -ManagementProbe $Targets -ReconcileSigner $Signer -MonitorTimeoutMs $budget.MonitorTimeoutMs
        if ([string]$result.Outcome -cne 'Completed' -or $result.LossLatched) { $problems.Add("launch $($result.Outcome): $($result.LossReason)") }
    }
    catch { $problems.Add("launch failed: $($_.Exception.Message)") }

    $artifacts = [System.Collections.Generic.List[object]]::new()
    $pairClock = [System.Diagnostics.Stopwatch]::StartNew()
    $pairBytes = 0L
    $copied = $true
    if ($result) {
        foreach ($role in 'Server', 'Client') {
            $vm = if ($role -eq 'Server') { $serverVm } else { $clientVm }
            foreach ($name in "ctsTraffic.$role.stdout.log", "ctsTraffic.$role.stderr.log", "$role.connections.csv", "$role.status.csv") {
                try {
                    $artifacts.Add((Copy-CtsScenarioArtifact -GuestSession $Sessions[$vm.Letter] -GuestPath "$guestRunDir\$name" `
                                -HostPath (Join-Path $hostRunDir $name) -PairClock $pairClock -PairBytes ([ref]$pairBytes)))
                }
                catch { $copied = $false; $problems.Add("artifact '$name': $($_.Exception.Message)") }
            }
        }
        if ($copied) {
            foreach ($role in 'Server', 'Client') {
                foreach ($problem in Get-CtsScenarioSideProblems -Role $role -Evidence $result.$role -StdoutPath (Join-Path $hostRunDir "ctsTraffic.$role.stdout.log") `
                        -CsvPath (Join-Path $hostRunDir "$role.connections.csv") -Expected ([int]$Pair.$role.expectedConnections)) { $problems.Add($problem) }
            }
        }
    }
    try { $null = Assert-CtsScenarioHostIdle } catch { $problems.Add($_.Exception.Message) }
    $outcome.artifacts = @($artifacts)
    $outcome.problems = @($problems)
    $outcome.verdict = if (-not $copied -or -not $result) { 'Incomplete' } elseif ($problems.Count -eq 0) { 'Succeeded' } else { 'Failed' }
    $outcome
}

function Invoke-CtsScenarioRunPhase {
    # Verify firewall, network, stage binary, run every pair, then clean up. First non-success stops.
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][AllowEmptyString()][string]$BinaryEnvelopePath,
        [Parameter(Mandatory)][AllowEmptyString()][string]$RunEnvelopePath,
        [string]$NetworkEnvelopePath, [string]$NetworkPlanPath, [string]$NetworkPlanSha256)
    $state = Assert-CtsScenarioHostIdle
    $journalPath = Join-Path $Context.RunRoot 'firewall.journal.jsonl'
    if (-not (Test-Path -LiteralPath $journalPath)) { throw 'Run the Firewall phase first.' }
    $records = @(Read-CtsScenarioJournal -Path $journalPath)
    if ($records.Count -lt 2 -or $records[0].planSha256 -cne $Context.Plan.planSha256 -or $records[-1].kind -cne 'complete') {
        throw 'The firewall journal is incomplete or belongs to another plan.'
    }
    if ($NetworkPlanPath -and (-not $NetworkPlanSha256 -or -not $NetworkEnvelopePath)) { throw '-NetworkPlanPath needs -NetworkPlanSha256 and -NetworkEnvelopePath.' }
    $binaryEnvelope = Read-CtsScenarioEnvelope -Path $BinaryEnvelopePath -Subject binaryStage -ApprovalSha256 $Context.Approvals.binaryStage -Context $Context
    $runEnvelope = Read-CtsScenarioEnvelope -Path $RunEnvelopePath -Subject run -ApprovalSha256 $Context.Approvals.run -Context $Context

    $credential = Get-CtsStoredCredential -Target $Context.Definition.guest.credentialTarget
    $attempt = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $summary = [ordered]@{ runId = $Context.RunId; planSha256 = $Context.Plan.planSha256; approvals = $Context.Approvals; verdict = 'Failed'; error = $null; pairs = @(); cleanup = $null }
    $sessions = @{}
    $journal = $null
    $signer = $null
    try {
        Open-CtsScenarioSessions -Vms $Context.Topology.Vms -Credential $credential -Sessions $sessions
        foreach ($vm in $Context.Topology.Vms) {
            $bad = @((Get-CtsScenarioFirewallState -Context $Context -Vm $vm -Session $sessions[$vm.Letter]).Items | Where-Object { $_.status -cne 'Compliant' })
            if ($bad.Count -gt 0) { throw "VM $($vm.Letter) firewall is no longer compliant: $(@($bad | ForEach-Object item) -join ', ')." }
        }
        foreach ($vm in $Context.Participants) {
            if (@(Get-CtsScenarioNdRules -Context $Context -Session $sessions[$vm.Letter] | Where-Object { -not $_.Enabled }).Count -gt 0) { throw "VM $($vm.Letter) ND rules are disabled." }
        }

        $evidence = Join-Path $Context.RunRoot "network-$attempt.jsonl"
        if ($NetworkPlanPath) {
            $network = Get-CtsScenarioNetworkApproval -ApprovalEnvelopePath $NetworkEnvelopePath -ScenarioPath $Context.ScenarioPath `
                -SnapshotPath $Context.SnapshotPath -RunId $Context.RunId -LabPath $Context.LabPath -Architecture $Context.Architecture
            $applied = Set-CtsTestNetwork -Definition $Context.Definition -AddressFamily $Context.Family -PlanPath $NetworkPlanPath `
                -ApprovedPlanSha256 $NetworkPlanSha256 -EvidencePath $evidence -Apply -Credential $credential `
                -ApprovalEnvelope $network.Envelope -ApprovalContext $network.ApprovalContext
            if ($applied.Status -cne 'Ready') { throw "Test network apply is $($applied.Status)." }
        }
        else {
            $verified = Test-CtsTestNetwork -Definition $Context.Definition -AddressFamily $Context.Family -EvidencePath $evidence -Credential $credential
            if ($verified.status -cne 'Ready') { throw "Test network is $($verified.status)." }
        }

        $signer = Open-CtsPilotPersistedAuthoritySigner -KeyName $state.Pointer.AuthorityKeyName -RequireMachineScope $true
        $journal = New-CtsTestNetworkFile -Path (Join-Path $Context.RunRoot "run-$attempt.journal.jsonl") -AllowRead
        Use-CtsScenarioEnvelope -Envelope $binaryEnvelope -Subject binaryStage -Context $Context
        $directory = Get-CtsScenarioToolDirectory -Context $Context
        foreach ($vm in $Context.Participants) {
            Add-CtsScenarioJournal $journal ([ordered]@{ kind = 'stage-intent'; vm = $vm.Letter })
            $staged = Install-CtsScenarioBinary -GuestSession $sessions[$vm.Letter] -Directory $directory -Context $Context
            Add-CtsScenarioJournal $journal ([ordered]@{ kind = 'stage-result'; vm = $vm.Letter; created = [bool]$staged.Created })
        }

        $port = @($Context.Pairs | ForEach-Object Port | Sort-Object -Unique)
        $targets = @(foreach ($vm in $Context.Participants) { foreach ($p in $port) { @{ Address = [string]$vm.MgmtNic.IPv4Address; Port = [int]$p } } })
        Use-CtsScenarioEnvelope -Envelope $runEnvelope -Subject run -Context $Context
        foreach ($pair in $Context.Pairs) {
            $outcome = Invoke-CtsScenarioPair -Context $Context -Pair $pair -Sessions $sessions -Signer $signer -Credential $credential -Targets $targets -Journal $journal
            $summary.pairs = @($summary.pairs) + $outcome
            if ($outcome.verdict -cne 'Succeeded') { break }
        }
        if (@($summary.pairs | Where-Object { $_.verdict -ceq 'Succeeded' }).Count -eq $Context.Pairs.Count) { $summary.verdict = 'Succeeded' }
    }
    catch { $summary.error = $_.Exception.Message }
    finally {
        if ($signer) { $signer.Dispose() }
        if ($journal) { $journal.Stream.Dispose() }
        Close-CtsScenarioSessions -Sessions $sessions
        try { $summary.cleanup = Invoke-CtsScenarioCleanupPhase -Context $Context }
        catch { $summary.cleanup = [ordered]@{ error = $_.Exception.Message } }
        # A dictionary here is the cleanup error above.
        if ($summary.cleanup -is [System.Collections.IDictionary] -or @($summary.cleanup.Left).Count -gt 0) { $summary.verdict = 'Failed' }
        $file = New-CtsTestNetworkFile -Path (Join-Path $Context.RunRoot "summary-$attempt.json")
        try { Write-CtsTestNetworkBytes -Stream $file.Stream -Bytes ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $summary -Depth 8))) }
        finally { $file.Stream.Dispose() }
    }
    $summary.summaryPath = $file.Path
    [pscustomobject]$summary
}

function Invoke-CtsScenarioCleanupPhase {
    # Undoes only journaled changes that still match; anything else is left and reported.
    param([Parameter(Mandatory)]$Context)
    $journals = @(if (Test-Path -LiteralPath $Context.RunRoot) {
            Get-ChildItem -LiteralPath $Context.RunRoot -File | Where-Object { $_.Name -cmatch '\A(firewall|run-[0-9a-f]{8})\.journal\.jsonl\z' }
        })
    $removed = [System.Collections.Generic.List[string]]::new()
    $left = [System.Collections.Generic.List[string]]::new()
    $records = @(foreach ($file in $journals) {
            $entries = @(Read-CtsScenarioJournal -Path $file.FullName)
            # An intent is answered only by a result of the same Run, not by a later one for the same VM.
            foreach ($record in $entries | Where-Object { $_.kind -ceq 'stage-intent' }) {
                if (@($entries | Where-Object { $_.kind -ceq 'stage-result' -and $_.vm -ceq $record.vm }).Count -eq 0) { $left.Add("$($record.vm): staged binary state unknown") }
            }
            $entries
        })
    $firewall = @($records | Where-Object { $_.kind -cin 'create-intent', 'nd-intent' })
    $staged = @($records | Where-Object { $_.kind -ceq 'stage-result' -and $_.created })
    if ($firewall.Count -gt 0 -or $staged.Count -gt 0) {
        if (@($records | Where-Object { $_.kind -ceq 'start' -and $_.planSha256 -cne $Context.Plan.planSha256 }).Count -gt 0) {
            throw 'The journal belongs to another plan; use the inputs of that run.'
        }
        $credential = Get-CtsStoredCredential -Target $Context.Definition.guest.credentialTarget
        $sessions = @{}
        try {
            foreach ($letter in @($firewall + $staged | ForEach-Object vm | Sort-Object -Unique)) {
                $vm = @($Context.Topology.Vms | Where-Object { $_.Letter -ceq $letter })[0]
                try {
                    Open-CtsScenarioSessions -Vms @($vm) -Credential $credential -Sessions $sessions
                    foreach ($record in $firewall | Where-Object { $_.vm -ceq $letter -and $_.kind -ceq 'create-intent' }) {
                        $state = Get-CtsScenarioFirewallState -Context $Context -Vm $vm -Session $sessions[$letter]
                        foreach ($name in @($record.names)) {
                            $item = @($state.Items | Where-Object { $_.item -ceq "Firewall:$name" })
                            if ($item.Count -eq 1 -and $item[0].status -ceq 'Compliant') {
                                $null = Invoke-CtsTestNetworkGuest -GuestSession $sessions[$letter] -Operation 'ScenarioFirewallRemove' -TimeoutSeconds 60 -ArgumentList @($name) -ScriptBlock {
                                    param($n) Remove-NetFirewallRule -Name $n -ErrorAction Stop; [pscustomobject]@{ Removed = $n }
                                }
                                $removed.Add("$letter rule $name")
                            }
                            elseif ($item.Count -ne 1 -or [bool]$item[0].before.exists) { $left.Add("$letter rule ${name}: differs from what was created") }
                        }
                    }
                    foreach ($record in $firewall | Where-Object { $_.vm -ceq $letter -and $_.kind -ceq 'nd-intent' }) {
                        $null = Invoke-CtsTestNetworkGuest -GuestSession $sessions[$letter] -Operation 'ScenarioNdDisable' -TimeoutSeconds 60 -ArgumentList @((@($record.names) -join ';')) -ScriptBlock {
                            param($joined) foreach ($n in $joined.Split(';')) { Disable-NetFirewallRule -Name $n -ErrorAction Stop }; [pscustomobject]@{ Disabled = $joined }
                        }
                        $removed.Add("$letter ND rules $(@($record.names) -join ',') disabled")
                    }
                    if (@($staged | Where-Object { $_.vm -ceq $letter }).Count -gt 0) {
                        $directory = Get-CtsScenarioToolDirectory -Context $Context
                        $null = Invoke-CtsTestNetworkGuest -GuestSession $sessions[$letter] -Operation 'ScenarioBinaryRemove' -TimeoutSeconds 60 `
                            -ArgumentList @($directory, $Context.BinarySha256) -ScriptBlock {
                            param($dir, $sha)
                            $ErrorActionPreference = 'Stop'
                            $path = Join-Path $dir 'ctsTraffic.exe'
                            if (Test-Path -LiteralPath $path) {
                                if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $sha) { throw "'$path' changed; not removed." }
                                Remove-Item -LiteralPath $path -Force
                            }
                            if ((Test-Path -LiteralPath $dir) -and -not (Get-ChildItem -LiteralPath $dir -Force)) { Remove-Item -LiteralPath $dir -Force }
                            [pscustomobject]@{ Removed = $path }
                        }
                        $removed.Add("$letter staged binary")
                    }
                }
                catch { $left.Add("${letter}: $($_.Exception.Message)") }
            }
        }
        finally { Close-CtsScenarioSessions -Sessions $sessions }
    }
    [pscustomobject]@{ Phase = 'Cleanup'; RunId = $Context.RunId; Removed = @($removed); Left = @($left) }
}

function Invoke-CtsScenarioRunner {
    param(
        [Parameter(Mandatory)][ValidateSet('Review', 'Firewall', 'Run', 'Cleanup')][string]$Phase,
        [Parameter(Mandatory)][string]$ScenarioPath,
        [Parameter(Mandatory)][string]$SnapshotPath,
        [Parameter(Mandatory)][string]$LabPath,
        [Parameter(Mandatory)][string]$RunId,
        [string]$FirewallEnvelopePath,
        [string]$NetworkEnvelopePath,
        [string]$BinaryEnvelopePath,
        [string]$RunEnvelopePath,
        [string]$NetworkPlanPath,
        [string]$NetworkPlanSha256,
        [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64'
    )
    $context = Get-CtsScenarioRunContext -ScenarioPath $ScenarioPath -SnapshotPath $SnapshotPath -LabPath $LabPath -RunId $RunId -Architecture $Architecture
    $context | Add-Member -NotePropertyMembers @{ ScenarioPath = $ScenarioPath; SnapshotPath = $SnapshotPath; LabPath = $LabPath }
    # Cleanup stays available whatever the paths are.
    if ($Phase -cne 'Cleanup') { Assert-CtsScenarioEnginePaths -Context $context }
    switch ($Phase) {
        'Review' { Invoke-CtsScenarioReviewPhase -Context $context }
        'Firewall' { Invoke-CtsScenarioFirewallPhase -Context $context -FirewallEnvelopePath $FirewallEnvelopePath }
        'Run' {
            Invoke-CtsScenarioRunPhase -Context $context -BinaryEnvelopePath $BinaryEnvelopePath -RunEnvelopePath $RunEnvelopePath `
                -NetworkEnvelopePath $NetworkEnvelopePath -NetworkPlanPath $NetworkPlanPath -NetworkPlanSha256 $NetworkPlanSha256
        }
        'Cleanup' { Invoke-CtsScenarioCleanupPhase -Context $context }
    }
}
