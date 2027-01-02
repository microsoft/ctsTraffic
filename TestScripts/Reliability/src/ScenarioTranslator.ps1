#Requires -Version 7.5
<#
Purpose:
    Dot-sourced helper library with the scenario translator (plan-reconciled.md slice S4): Resolve-CtsScenarioPlan turns
    the BYTES of a schemaVersion 2 scenario, a lab definition and a snapshot into one deterministic, canonical plan
    (CtsPlan, planSchemaVersion 1): identity, topology, addresses, setup (network, firewall, binary, preflight), run
    (instances with argv, schedule, budget), collect, cleanup, verdictInputs, blockers and approvals. It is pure: it
    reads no file, clock, network or host state, and it never applies, starts, stops or measures anything.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+; compatible with Set-StrictMode -Version Latest.
    - Loaded with the rest of CtsReliability.psm1 (ScenarioSchema.ps1, CtsTrafficArguments.ps1, Lab.ps1, GuestConfig.ps1,
      CanonicalJson.ps1, SafePath.ps1, ScenarioPlan.ps1 are called at run time).
    - The first call compiles one small C# exception type with Add-Type (FullLanguage mode, C# 5 syntax).
    - ASCII-only source. The architecture is a parameter: the only architecture literals in this file are the
      ValidateSet of -Architecture and -BinaryArchitecture; every other use compares against the parameter value.

Post-conditions:
    - A content problem (a schema fault, an architecture mismatch, an unresolved peer, a port or firewall limit, a
      snapshot that does not match the lab) throws CtsReliability.CtsScenarioPlanException, an ArgumentException whose
      Errors property is the complete list of { code; path; message }, sorted by path then code (ordinal). No partial
      plan is returned. A malformed argument (binary digest, run id, host lab root, unreadable lab or snapshot bytes)
      throws a plain ArgumentException.
    - Same inputs give the same plan on both editions. planSha256 covers the plan without approvals; each approval
      digest is SHA-256 of the canonical preimage of plan-reconciled.md section 6, so any bound input flips it.
    - Thresholds and verdict text are opaque: they are carried verbatim in verdictInputs and never evaluated.
    - Link-local addresses are symbolic tokens {ll:<vm>:<link>}; no fe80 literal or zone is ever planned.
    - workload.stopAfterIterations (optional) makes the run finite: client argv gets -Iterations, server argv
      -ServerExitLimit (sum of its clients' iterations x connections), each instance expectedConnections, and an IPv6 plan
      setup.firewall.ndRules. A mesh, a listener without a client or more than one slot is a blocker (FINITE-*).
#>

$script:CtsPlanSchemaVersion = 1
$script:CtsPlanMaxFirewallPorts = 64
$script:CtsPlanDestinationTemplate = '{guestRoot}\tools\{binarySha256}\ctsTraffic.exe'
$script:CtsPlanExceptionSource = @'
using System;
namespace CtsReliability {
    public sealed class CtsScenarioPlanException : ArgumentException {
        private readonly object[] errors;
        public CtsScenarioPlanException(string message, object[] errors) : base(message) { this.errors = errors; }
        public object[] Errors { get { return this.errors; } }
    }
}
'@

function Initialize-CtsScenarioPlanException {
    if ('CtsReliability.CtsScenarioPlanException' -as [type]) { return }
    Add-Type -ErrorAction Stop -Language CSharp -TypeDefinition $script:CtsPlanExceptionSource
}

function New-CtsPlanError {
    param([string]$Code, [string]$Path, [string]$Message)
    return [pscustomobject][ordered]@{ code = $Code; path = $Path; message = $Message }
}

function Add-CtsPlanError {
    param($Errors, [string]$Code, [string]$Path, [string]$Message)
    $Errors.Add((New-CtsPlanError $Code $Path $Message))
}

function Stop-CtsPlan {
    # Throws the complete, sorted fault list; the exception message is the first fault.
    param($Errors)
    Initialize-CtsScenarioPlanException
    $list = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($e in $Errors) { if ($seen.Add($e.code + [char]0x1F + $e.path + [char]0x1F + $e.message)) { $list.Add($e) } }
    $list.Sort([System.Comparison[object]] {
            param($a, $b)
            $c = [string]::CompareOrdinal([string]$a.path, [string]$b.path)
            if ($c -ne 0) { return $c }
            $c = [string]::CompareOrdinal([string]$a.code, [string]$b.code)
            if ($c -ne 0) { return $c }
            return [string]::CompareOrdinal([string]$a.message, [string]$b.message)
        })
    $first = $list[0]
    $ctorArguments = [object[]]::new(2)
    $ctorArguments[0] = '{0} {1}: {2}' -f $first.code, (Format-CtsMessageValue $first.path 256), (Format-CtsMessageValue $first.message 512)
    $ctorArguments[1] = [object[]]$list.ToArray()
    throw [System.Activator]::CreateInstance(('CtsReliability.CtsScenarioPlanException' -as [type]), $ctorArguments)
}

function Sort-CtsPlanOrdinal {
    # Ordinal (culture-free) sort of items by a string key; stable for equal keys. Always returns an array.
    param($Items, [scriptblock]$Key = { param($x) [string]$x })
    $keyed = [System.Collections.Generic.List[object]]::new()
    $order = 0
    foreach ($item in @($Items)) { $keyed.Add(@{ K = [string](& $Key $item); O = $order; V = $item }); $order++ }
    $keyed.Sort([System.Comparison[object]] {
            param($a, $b)
            $c = [string]::CompareOrdinal($a.K, $b.K)
            if ($c -ne 0) { return $c }
            return $a.O - $b.O
        })
    return , @($keyed | ForEach-Object { $_.V })
}

function Stop-CtsPlanArgument {
    param([string]$Message)
    throw [System.ArgumentException]::new($Message)
}

function Read-CtsPlanLab {
    # The lab definition from its bytes (never a file): the members the planner consumes are checked and the address
    # plan (plus the enabled-count cap) must resolve; anything else is an argument fault.
    param([byte[]]$Bytes)
    try {
        $offset = 0
        if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191) { $offset = 3 }
        $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($Bytes, $offset, $Bytes.Length - $offset)
        $definition = $text | ConvertFrom-Json -ErrorAction Stop
    }
    catch { Stop-CtsPlanArgument "LabBytes is not a valid UTF-8 JSON document: $(Format-CtsMessageValue $_.Exception.Message 160)" }
    $problems = [System.Collections.Generic.List[string]]::new()
    $isInt = { param($v) ($v -is [int] -or $v -is [long]) }
    if ($definition -isnot [System.Management.Automation.PSCustomObject]) { Stop-CtsPlanArgument 'LabBytes must contain one JSON object.' }
    $version = Get-CtsProp $definition 'schemaVersion'
    if (-not (& $isInt $version) -or $version -ne 1) { $problems.Add('schemaVersion must be 1') }
    $labId = Get-CtsProp $definition 'labId'
    if ($labId -isnot [string] -or -not (Test-CtsScnIdText $labId)) { $problems.Add('labId must be a safe id') }
    $prefix = Get-CtsProp $definition 'namePrefix'
    if ($prefix -isnot [string] -or $prefix -cnotmatch '\A[A-Za-z][A-Za-z0-9-]{0,9}\z') { $problems.Add('namePrefix must be 1-10 letters, digits or hyphens, starting with a letter') }
    $vm = Get-CtsProp $definition 'vm'
    $count = Get-CtsProp $vm 'count'
    if (-not (& $isInt $count) -or $count -lt 2 -or $count -gt 5) { $problems.Add('vm.count must be 2 through 5') }
    $management = Get-CtsProp $definition 'management'
    foreach ($name in 'switchName', 'subnet', 'hostAddress') {
        $value = Get-CtsProp $management $name
        if ($value -isnot [string] -or $value.Length -eq 0) { $problems.Add("management.$name must be a non-empty string") }
    }
    if ($problems.Count -eq 0) {
        try {
            $null = ConvertTo-CtsIPv4Network ([string]$management.subnet)
            if (-not (Test-CtsIPv4InSubnet -Address ([string]$management.hostAddress) -Cidr ([string]$management.subnet))) { $problems.Add('management.hostAddress is not inside management.subnet') }
        }
        catch { $problems.Add("management: $(Format-CtsMessageValue $_.Exception.Message 120)") }
    }
    $test = Get-CtsProp $definition 'test'
    foreach ($pair in @(@('ipv4Prefix', 24), @('ipv6Prefix', 64))) {
        $value = Get-CtsProp $test $pair[0]
        if (-not (& $isInt $value) -or $value -ne $pair[1]) { $problems.Add("test.$($pair[0]) must be $($pair[1])") }
    }
    $port = Get-CtsProp $test 'ctsTrafficPort'
    if (-not (& $isInt $port) -or $port -lt 1024 -or $port -gt 65535 -or ($script:CtsScnReservedPorts -contains [int]$port)) { $problems.Add('test.ctsTrafficPort must be an unreserved port from 1024 through 65535') }
    $guest = Get-CtsProp $definition 'guest'
    $rootPath = Get-CtsProp $guest 'rootPath'
    if ($rootPath -isnot [string]) { $problems.Add('guest.rootPath must be a string') }
    else {
        try { $guest.rootPath = ConvertTo-CtsGuestRootPath $rootPath }
        catch { $problems.Add(("{0}" -f (Format-CtsMessageValue $_.Exception.Message 200))) }
    }
    if ($problems.Count -eq 0) {
        foreach ($addressError in @((Resolve-CtsLabAddressPlan -Definition $definition -VmCount ([int]$count)).Errors) + @(Get-CtsLabAddressCapErrors -Definition $definition)) {
            $problems.Add("$($addressError.Code) $($addressError.Path)")
        }
    }
    if ($problems.Count -gt 0) { Stop-CtsPlanArgument ('LabBytes is not a usable lab definition: ' + ($problems -join '; ') + '.') }
    return $definition
}

function Test-CtsPlanAdapterName {
    # A snapshot adapter alias becomes /setup/network nics[].alias and is later used as an interface alias: it must be
    # printable free text (reuses the free-text rules), at most 256 characters, not blank, and free of wildcard,
    # path-separator and '..' forms.
    param([AllowNull()]$Name)
    if ($Name -isnot [string] -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    if (-not (Test-CtsScnFreeTextValue $Name 256)) { return $false }
    foreach ($bad in '*', '?', '\', '/', '..') {
        if ($Name.IndexOf($bad, [System.StringComparison]::Ordinal) -ge 0) { return $false }
    }
    return $true
}

function Get-CtsPlanSnapshotFacts {
    # Matches the snapshot's guest devices to the lab VMs. Returns @{ Errors; Vms } where Vms maps a VM letter to
    # { Architecture; Adapters[{ Name; Mac; IfIndex }] }. Every guest device must be a lab VM and every lab VM must
    # have exactly one complete guest device, so the architecture check covers non-participants too.
    param($Snapshot, $Definition, $Topology)
    $errors = [System.Collections.Generic.List[object]]::new()
    $vms = New-CtsScnMap
    $labId = Get-CtsProp $Snapshot 'labId'
    if ($labId -isnot [string] -or -not (Test-CtsScnOrdinalEq $labId ([string]$Definition.labId))) {
        Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' '/identity/snapshotSha256' "the snapshot labId '$(Format-CtsMessageValue $labId)' is not the lab's labId."
    }
    $devices = Get-CtsProp $Snapshot 'devices'
    $byName = New-CtsScnMap
    foreach ($device in @($devices)) {
        if (-not (Test-CtsScnOrdinalEq (Get-CtsProp $device 'role') 'guest')) { continue }
        $name = Get-CtsProp $device 'vmName'
        if ($name -isnot [string] -or $byName.ContainsKey($name)) {
            Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' '/identity/snapshotSha256' "the snapshot has a guest device with a missing or duplicate vmName '$(Format-CtsMessageValue $name)'."
            continue
        }
        $byName[$name] = $device
    }
    $known = New-CtsScnMap
    foreach ($vm in $Topology.Vms) {
        $known[[string]$vm.Name] = $true
        $path = "/topology/vms/$($vm.Letter)"
        if (-not $byName.ContainsKey([string]$vm.Name)) { Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' $path "the snapshot has no guest device for lab VM '$($vm.Name)'."; continue }
        $device = $byName[[string]$vm.Name]
        if (-not (Test-CtsScnOrdinalEq (Get-CtsProp $device 'status') 'complete')) { Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' $path "the snapshot device for '$($vm.Name)' is not complete."; continue }
        try {
            $identity = Get-CtsG1bInventoryData $device 'identity'
            $architecture = Get-CtsProp $identity 'processorArchitecture'
            $adapters = @(Get-CtsG1bInventoryData $device 'adapters')
        }
        catch { Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' $path "the snapshot device for '$($vm.Name)' lacks identity or adapter inventory."; continue }
        if ($architecture -isnot [string] -or $architecture.Length -eq 0) { Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' $path "the snapshot device for '$($vm.Name)' has no processorArchitecture."; continue }
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($adapter in $adapters) {
            $mac = Get-CtsG1bMac (Get-CtsProp $adapter 'macAddress')
            $alias = Get-CtsProp $adapter 'name'
            $ifIndex = Get-CtsProp $adapter 'ifIndex'
            if ($null -ne $mac -and $alias -is [string] -and ($ifIndex -is [int] -or $ifIndex -is [long]) -and $ifIndex -gt 0) {
                $list.Add(@{ Name = $alias; Mac = $mac; IfIndex = [long]$ifIndex })
            }
        }
        $vms[[string]$vm.Letter] = @{ Architecture = $architecture; Adapters = $list }
    }
    foreach ($name in @($byName.get_Keys())) {
        if (-not $known.ContainsKey($name)) { Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' '/identity/snapshotSha256' "the snapshot has a guest device '$(Format-CtsMessageValue $name)' that is not a lab VM." }
    }
    return @{ Errors = $errors; Vms = $vms }
}

function New-CtsPlanAddressIndex {
    # Lookup of the lab address plan by 'vm|link|family|index' (family ipv4|ipv6) and a count per 'vm|link|family'.
    param($AddressPlan)
    $address = New-CtsScnMap
    $count = New-CtsScnMap
    foreach ($entry in $AddressPlan.Entries) {
        $family = if (Test-CtsScnOrdinalEq $entry.Family 'IPv4') { 'ipv4' } else { 'ipv6' }
        $address[('{0}|{1}|{2}|{3}' -f $entry.Vm, $entry.Link, $family, $entry.Index)] = $entry
        $key = '{0}|{1}|{2}' -f $entry.Vm, $entry.Link, $family
        $count[$key] = 1 + [int]$count[$key]
    }
    return @{ Address = $address; Count = $count }
}

function ConvertTo-CtsPlanBind {
    # A schema-valid bind or peer selector as { Link; Family; Indices }. Family is ipv4, ipv6 or linklocal (the scope
    # 'linkLocal' form is link-local); a link-local selector has the single index 0; 'all' expands to the lab's count.
    param($Node, [string]$Vm, $Index)
    $link = [string]$Node['link']
    $family = [string]$Node['family']
    if ($Node.Contains('scope')) { $family = 'linklocal' }
    $indices = [System.Collections.Generic.List[int]]::new()
    if (Test-CtsScnOrdinalEq $family 'linklocal') { $indices.Add(0) }
    elseif ($Node['indices'] -is [string]) {
        $count = [int]$Index.Count[('{0}|{1}|{2}' -f $Vm, $link, $family)]
        for ($i = 0; $i -lt $count; $i++) { $indices.Add($i) }
    }
    else { foreach ($i in $Node['indices']) { $indices.Add([int]$i) } }
    return @{ Link = $link; Family = $family; Indices = $indices.ToArray() }
}

function Get-CtsPlanAddressToken {
    # The literal address of (vm, link, family, index), or the symbolic link-local token; $null when the plan has none.
    param($Index, [string]$Vm, [string]$Link, [string]$Family, [int]$Position)
    if (Test-CtsScnOrdinalEq $Family 'linklocal') { return ('{{ll:{0}:{1}}}' -f $Vm, $Link) }
    $key = '{0}|{1}|{2}|{3}' -f $Vm, $Link, $Family, $Position
    if (-not $Index.Address.ContainsKey($key)) { return $null }
    return [string]$Index.Address[$key].Address
}

function Set-CtsPlanPorts {
    # Explicit ports are kept; auto ports are the lab base plus an ordinal over the auto listeners sorted by
    # (vm, link, family or scope, first index, declaration), skipping reserved and explicitly used ports.
    param($Servers, [int]$Base, $Errors)
    $explicit = @{}
    $autos = [System.Collections.Generic.List[object]]::new()
    foreach ($server in $Servers) {
        if ($server.PortSpec -is [string]) { $autos.Add($server) }
        else { $server.Port = [int]$server.PortSpec; $explicit[$server.Port] = $true }
    }
    $autos.Sort([System.Comparison[object]] {
            param($a, $b)
            $c = [string]::CompareOrdinal($a.Vm, $b.Vm)
            if ($c -ne 0) { return $c }
            $c = [string]::CompareOrdinal([string]$a.Link, [string]$b.Link)
            if ($c -ne 0) { return $c }
            $c = [string]::CompareOrdinal([string]$a.FamilyKey, [string]$b.FamilyKey)
            if ($c -ne 0) { return $c }
            if ($a.FirstIndex -ne $b.FirstIndex) { return $a.FirstIndex - $b.FirstIndex }
            return $a.Index - $b.Index
        })
    $next = $Base
    foreach ($server in $autos) {
        while ($explicit.ContainsKey($next) -or ($script:CtsScnReservedPorts -contains $next)) { $next++ }
        if ($next -gt 65535) {
            Add-CtsPlanError $Errors 'SCN-LIMIT' "/instances/$($server.Index)/port" 'no unreserved port is left for an automatic port.'
            break
        }
        $server.Port = $next
        $next++
    }
}

function New-CtsPlanListen {
    param($Server)
    if ($Server.Wildcard) {
        [string[]]$families = if (Test-CtsScnOrdinalEq $Server.Scope 'any') { 'ipv4', 'ipv6' } else { [string]$Server.Scope }
        return [ordered]@{ kind = 'wildcard'; scope = $Server.Scope; bindsAllInterfaces = $true; families = $families }
    }
    $endpoints = foreach ($endpoint in $Server.Endpoints) {
        $item = [ordered]@{ vm = $Server.Vm; linkId = $Server.Link; family = $Server.Family; index = [long]$endpoint.Position }
        if ($null -ne $endpoint.Address) { $item['address'] = $endpoint.Address }
        $item
    }
    return [ordered]@{ kind = 'addresses'; endpoints = @($endpoints) }
}

function Get-CtsPlanListenerEndpointId {
    param($Server)
    if ($Server.Wildcard) { return ('{0}-wildcard-{1}-p{2}' -f $Server.Vm, $Server.Scope, $Server.Port) }
    return ('{0}-{1}-{2}-i{3}-p{4}' -f $Server.Vm, $Server.Link, $Server.Family, (($Server.Indices | ForEach-Object { [string]$_ }) -join '.'), $Server.Port)
}

function Get-CtsPlanWorkloadTokens {
    # Workload tokens in the fixed order of the contract, then the registry-checked extraArguments in lexical order.
    param($Workload, [long]$TimeLimitMs, $Errors)
    $tokens = [System.Collections.Generic.List[string]]::new()
    $tcp = Test-CtsScnOrdinalEq $Workload['protocol'] 'tcp'
    $tokens.Add('-Protocol:' + $Workload['protocol'])
    if ($tcp) { $tokens.Add('-IO:' + $Workload['io']); $tokens.Add('-Pattern:' + $Workload['pattern']) }
    $tokens.Add('-Verify:' + $Workload['verify'])
    if ($tcp) { $tokens.Add('-Transfer:' + [string][long]$Workload['transferBytes']) }
    $tokens.Add('-TimeLimit:' + [string]$TimeLimitMs)
    $tokens.Add('-StatusUpdate:' + [string][long]$Workload['statusUpdateMs'])
    $extra = [System.Collections.Generic.List[string]]::new()
    if ($Workload.Contains('extraArguments')) {
        $position = 0
        foreach ($item in $Workload['extraArguments']) {
            $check = Test-CtsTrafficExtraArgument -Name $item['name'] -Value $item['value']
            if (-not $check.Ok) { Add-CtsPlanError $Errors $check.Code "/workload/extraArguments/$position/$($check.Field)" $check.Message }
            else { $extra.Add([string]$check.Canonical) }
            $position++
        }
    }
    $extra.Sort([System.StringComparer]::Ordinal)
    foreach ($token in $extra) { $tokens.Add($token) }
    return , $tokens
}

function Get-CtsPlanNodeMode {
    # The instance mode as the schema infers it: an explicit mode, else a role literally named server or client.
    param($Node)
    $mode = $Node['mode']
    if ($null -ne $mode) { return $mode }
    $role = $Node['role']
    if ((Test-CtsScnOrdinalEq $role 'server') -or (Test-CtsScnOrdinalEq $role 'client')) { return $role }
    return $null
}

function Resolve-CtsPlanPeers {
    # Resolves every client to its listener and expands diagonal pairs (or one mesh instance). Returns the run
    # instances (declaration order) and records which listeners and NICs use link-local.
    param($Tree, $Servers, $ServersById, $Index, $LinkVms, $LinkLocalUse, $ServerLinkLocal, $WorkloadTokens, $Errors)
    $mesh = Test-CtsScnOrdinalEq $Tree['reachability'] 'mesh'
    $instances = [System.Collections.Generic.List[object]]::new()
    $roleVm = New-CtsScnMap
    foreach ($participant in $Tree['participants']) { $roleVm[[string]$participant['role']] = [string]$participant['vm'] }
    $position = -1
    foreach ($node in $Tree['instances']) {
        $position++
        if (-not (Test-CtsScnOrdinalEq (Get-CtsPlanNodeMode $node) 'client')) { continue }
        $path = "/instances/$position"
        $vm = $roleVm[[string]$node['role']]
        $bind = ConvertTo-CtsPlanBind $node['bind'] $vm $Index
        $peer = $node['peer']
        $server = $null
        if ($peer.Contains('instance')) {
            if ($ServersById.ContainsKey([string]$peer['instance'])) { $server = $ServersById[[string]$peer['instance']] }
        }
        else {
            $selector = ConvertTo-CtsPlanBind $peer '' $Index
            $candidates = [System.Collections.Generic.List[object]]::new()
            foreach ($candidate in $Servers) {
                if ($candidate.Wildcard -or -not (Test-CtsScnOrdinalEq $candidate.Link $selector.Link) -or -not (Test-CtsScnOrdinalEq $candidate.Family $selector.Family)) { continue }
                if (Test-CtsScnOrdinalEq $vm $candidate.Vm) { continue }
                $covered = $true
                if ($peer['indices'] -isnot [string]) { foreach ($i in $selector.Indices) { if ($candidate.Indices -notcontains $i) { $covered = $false } } }
                if ($covered) { $candidates.Add($candidate) }
            }
            if ($candidates.Count -eq 1) { $server = $candidates[0] }
        }
        if ($null -eq $server) { Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" 'the peer does not resolve to exactly one server listener.'; continue }
        if (Test-CtsScnOrdinalEq $server.Vm $vm) { Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" 'a client and its server listener must run on different VMs.'; continue }
        if ($server.Wildcard) {
            # A wildcard listener, whatever its scope, is never paired with a link-local client (contract pin 5).
            if (Test-CtsScnOrdinalEq $bind.Family 'linklocal') { Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" "a link-local client cannot be paired with the wildcard listener of '$(Format-CtsMessageValue $server.Id)'; use explicit link-local listener addresses."; continue }
            if ((Test-CtsScnOrdinalEq $server.Scope 'ipv6' ) -and (Test-CtsScnOrdinalEq $bind.Family 'ipv4')) { Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" "family mismatch: the IPv6 wildcard listener '::' of '$(Format-CtsMessageValue $server.Id)' cannot accept the IPv4 client; use listen 'any' or an IPv4 listener."; continue }
            if ((Test-CtsScnOrdinalEq $server.Scope 'ipv4') -and (Test-CtsScnOrdinalEq $bind.Family 'ipv6')) { Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" "family mismatch: the IPv4 wildcard listener '0.0.0.0' of '$(Format-CtsMessageValue $server.Id)' cannot accept the IPv6 client; use listen 'any' or an IPv6 listener."; continue }
            if (-not $LinkVms.ContainsKey($bind.Link) -or -not $LinkVms[$bind.Link].ContainsKey($server.Vm)) { Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" "the server VM '$($server.Vm)' is not attached to link '$(Format-CtsMessageValue $bind.Link)'."; continue }
        }
        elseif (-not (Test-CtsScnOrdinalEq $server.Link $bind.Link) -or -not (Test-CtsScnOrdinalEq $server.Family $bind.Family)) {
            Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" "the client binds link '$(Format-CtsMessageValue $bind.Link)' family '$(Format-CtsMessageValue $bind.Family)', which is not the listener's link and family."
            continue
        }
        elseif ($server.Indices.Count -ne $bind.Indices.Count) {
            Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" "the client binds $($bind.Indices.Count) address(es) and the listener $($server.Indices.Count); k<->k pairing needs equal counts."
            continue
        }

        $pairs = [System.Collections.Generic.List[object]]::new()
        $pairOk = $true
        for ($k = 0; $k -lt $bind.Indices.Count; $k++) {
            # k-to-k for a wildcard listener too: the client's k-th bound index targets the same-numbered address index on
            # the server VM (a wildcard has no index list of its own), consistent with the diagonal default.
            $serverPosition = if ($server.Wildcard) { $bind.Indices[$k] } else { $server.Indices[$k] }
            $bindToken = Get-CtsPlanAddressToken $Index $vm $bind.Link $bind.Family $bind.Indices[$k]
            $targetToken = Get-CtsPlanAddressToken $Index $server.Vm $bind.Link $bind.Family $serverPosition
            if ($null -eq $bindToken -or $null -eq $targetToken) { $pairOk = $false; break }
            $pairs.Add(@{ Bind = $bindToken; Target = $targetToken })
        }
        if (-not $pairOk -or $pairs.Count -eq 0) { Add-CtsPlanError $Errors 'SCN-PEER-UNRESOLVED' "$path/peer" 'the lab address plan has no address for a paired index.'; continue }

        if (Test-CtsScnOrdinalEq $bind.Family 'linklocal') {
            $LinkLocalUse[('{0}|{1}' -f $vm, $bind.Link)] = $true
            $LinkLocalUse[('{0}|{1}' -f $server.Vm, $bind.Link)] = $true
            $ServerLinkLocal[$server.Index] = $true
        }
        $connections = if ($node.Contains('connections')) { [long]$node['connections'] } else { [long]$Tree['workload']['connections'] }
        $groups = [System.Collections.Generic.List[object]]::new()
        if ($mesh) { $groups.Add($pairs.ToArray()) } else { foreach ($pair in $pairs) { $groups.Add(@($pair)) } }
        $groupNumber = 0
        foreach ($group in $groups) {
            $id = if ($groups.Count -eq 1) { [string]$node['id'] } else { '{0}-p{1}' -f $node['id'], $groupNumber }
            $argv = [System.Collections.Generic.List[string]]::new()
            $argv.Add('-Port:' + $server.Port)
            $argv.Add('-Connections:' + $connections)
            foreach ($pair in $group) { $argv.Add('-Target:' + $pair.Target) }
            foreach ($pair in $group) { $argv.Add('-Bind:' + $pair.Bind) }
            foreach ($token in $WorkloadTokens.Client) { $argv.Add($token) }
            $instances.Add(@{
                    DeclIndex = $position; Id = $id; Vm = $vm; Role = [string]$node['role']; Mode = 'client'; Argv = $argv.ToArray()
                    Target = [ordered]@{ instance = $server.Id; listenerEndpointId = (Get-CtsPlanListenerEndpointId $server); port = [long]$server.Port }
                    Connections = $connections; TargetCount = @($group).Count
                })
            $groupNumber++
        }
    }
    return , $instances
}

function Resolve-CtsPlanServers {
    # Servers in declaration order with their parsed listen, bind and port request. Server ports are assigned later.
    param($Tree, $Index)
    $servers = [System.Collections.Generic.List[object]]::new()
    $roleVm = New-CtsScnMap
    foreach ($participant in $Tree['participants']) { $roleVm[[string]$participant['role']] = [string]$participant['vm'] }
    $position = -1
    foreach ($node in $Tree['instances']) {
        $position++
        if (-not (Test-CtsScnOrdinalEq (Get-CtsPlanNodeMode $node) 'server')) { continue }
        $vm = $roleVm[[string]$node['role']]
        $listen = [string]$node['listen']
        $server = @{
            Index = $position; Id = [string]$node['id']; Vm = $vm; Role = [string]$node['role']; Persistent = [bool]$node['persistent']
            PortSpec = $node['port']; Port = 0; Listen = $listen; Wildcard = (-not (Test-CtsScnOrdinalEq $listen 'bind'))
            Scope = $null; Link = ''; Family = ''; FamilyKey = ''; Indices = [int[]]@(); FirstIndex = 0; Endpoints = @()
        }
        if ($server.PortSpec -isnot [string]) { $server.PortSpec = [int]$server.PortSpec }
        if ($server.Wildcard) {
            $server.Scope = if (Test-CtsScnOrdinalEq $listen 'any') { 'any' } elseif (Test-CtsScnOrdinalEq $listen '0.0.0.0') { 'ipv4' } else { 'ipv6' }
            $server.FamilyKey = $server.Scope
        }
        else {
            $bind = ConvertTo-CtsPlanBind $node['bind'] $vm $Index
            $server.Link = $bind.Link; $server.Family = $bind.Family; $server.FamilyKey = $bind.Family; $server.Indices = $bind.Indices
            if ($bind.Indices.Count -gt 0) { $server.FirstIndex = $bind.Indices[0] }
            $endpoints = [System.Collections.Generic.List[object]]::new()
            foreach ($i in $bind.Indices) {
                $endpoints.Add(@{ Position = $i; Address = (Get-CtsPlanAddressToken $Index $vm $bind.Link $bind.Family $i) })
            }
            $server.Endpoints = $endpoints.ToArray()
        }
        $servers.Add($server)
    }
    return , $servers
}

function New-CtsPlanFirewall {
    # One rule list per participant VM from the S5 generator, fed a topology reduced to the scenario's links so the
    # rule set depends only on the plan's (vm, protocol, port, link-local) facts, never on the lab's other links or on
    # how the listeners are written (wildcard or specific).
    param($Definition, $Topology, $AddressPlan, $ParticipantVms, $ScenarioLinks, $PortsByVm, [bool]$IcmpLinkLocal, $Errors)
    $reduced = [System.Collections.Generic.List[object]]::new()
    foreach ($letter in $ParticipantVms) {
        $vm = @($Topology.Vms | Where-Object { Test-CtsScnOrdinalEq $_.Letter $letter })[0]
        $nics = @($vm.TestNics | Where-Object { $ScenarioLinks[$letter].ContainsKey([string]$_.Link) })
        $reduced.Add([pscustomobject]@{ Letter = $vm.Letter; Number = $vm.Number; Name = $vm.Name; ComputerName = $vm.ComputerName; MgmtNic = $vm.MgmtNic; TestNics = $nics })
    }
    $filtered = [pscustomobject]@{ LabId = $Topology.LabId; VmCount = $Topology.VmCount; AddressPlanSha256 = $Topology.AddressPlanSha256; Links = @(); Vms = $reduced.ToArray() }
    $rules = [System.Collections.Generic.List[object]]::new()
    foreach ($letter in $ParticipantVms) {
        $vm = @($reduced | Where-Object { Test-CtsScnOrdinalEq $_.Letter $letter })[0]
        try {
            $generated = @(Get-CtsGuestFirewallRules -Definition $Definition -Topology $filtered -VmName ([string]$vm.Name) -Ports @($PortsByVm[$letter]) -AddressPlan $AddressPlan -IcmpLinkLocal:$IcmpLinkLocal)
        }
        catch {
            Add-CtsPlanError $Errors 'SCN-FIREWALL-UNSUPPORTED' '/setup/firewall' "the firewall rule set cannot be generated: $(Format-CtsMessageValue $_.Exception.Message 200)"
            return $null
        }
        foreach ($rule in $generated) {
            if (-not (Test-CtsScnOrdinalEq $rule.name $script:CtsManagementFirewallRuleName) -and -not (Test-CtsOwnedFirewallRuleName $rule.name)) {
                Add-CtsPlanError $Errors 'SCN-FIREWALL-UNSUPPORTED' '/setup/firewall' "the generated rule name '$(Format-CtsMessageValue $rule.name)' is not an owned rule name."
                return $null
            }
            $record = [ordered]@{ vm = [string]$letter; name = [string]$rule.name; displayName = [string]$rule.displayName; group = [string]$rule.group
                direction = [string]$rule.direction; action = [string]$rule.action; profile = [string]$rule.profile; protocol = [string]$rule.protocol }
            if ($null -ne $rule.localPort) { $record['localPort'] = [string]$rule.localPort }
            if ($null -ne $rule.icmpType) { $record['icmpType'] = [string]$rule.icmpType }
            $record['localAddress'] = @($rule.localAddress | ForEach-Object { [string]$_ })
            $record['remoteAddress'] = @($rule.remoteAddress | ForEach-Object { [string]$_ })
            $rules.Add($record)
        }
    }
    return , $rules
}

function New-CtsPlanStep {
    param([string]$StepId, [string]$Kind, $Target, $Params, [bool]$Mutates)
    return [ordered]@{ stepId = $StepId; kind = $Kind; target = $Target; params = $Params; mutates = $Mutates }
}

function Resolve-CtsScenarioPlan {
    <#
    .SYNOPSIS
    Turns scenario, lab and snapshot bytes into one canonical, deterministic plan; throws the complete fault list.
    .DESCRIPTION
    See the file header. Input bytes are hashed exactly as given (scenarioSha256, labSha256, snapshotSha256), so any
    whitespace change is a different plan. -Architecture is the architecture the run is for; the binary and every
    snapshot guest must match it. Addresses and instances expand k<->k (diagonal: one client run-instance per index
    pair; mesh: one client run-instance with every pair). Nothing is applied or started.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][byte[]]$ScenarioBytes,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][byte[]]$LabBytes,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][byte[]]$SnapshotBytes,
        [Parameter(Mandatory)][ValidateSet('amd64', 'arm64')][string]$Architecture,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$BinarySha256,
        [Parameter(Mandatory)][ValidateSet('amd64', 'arm64')][string]$BinaryArchitecture,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$RunId,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$HostLabRoot
    )
    $ordinalIgnoreCase = [System.StringComparison]::OrdinalIgnoreCase
    if ($null -eq $ScenarioBytes) { $ScenarioBytes = [byte[]]::new(0) }
    if ($null -eq $LabBytes) { Stop-CtsPlanArgument 'LabBytes is required.' }
    if ($null -eq $SnapshotBytes) { Stop-CtsPlanArgument 'SnapshotBytes is required.' }
    if ($BinarySha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z') { Stop-CtsPlanArgument 'BinarySha256 must be 64 hexadecimal characters.' }
    $binarySha = $BinarySha256.ToLowerInvariant()
    if ($RunId -isnot [string] -or -not (Test-CtsScnIdText $RunId)) { Stop-CtsPlanArgument "RunId '$(Format-CtsMessageValue $RunId)' is not a safe run id (letters, digits, '.', '_' or '-', at most 64 characters, no device name)." }
    Assert-CtsSafePathSegment -Name $RunId -Label 'RunId'
    try { $hostLabRoot = ConvertTo-CtsG1bHostLabRoot $HostLabRoot }
    catch { Stop-CtsPlanArgument "HostLabRoot '$(Format-CtsMessageValue $HostLabRoot)' is not a canonical host lab directory." }

    $definition = Read-CtsPlanLab $LabBytes
    try { $snapshot = Read-CtsG1bSnapshot $SnapshotBytes }
    catch { Stop-CtsPlanArgument "SnapshotBytes is not a usable snapshot: $(Format-CtsMessageValue $_.Exception.Message 160)" }
    $vmCount = [int]$definition.vm.count
    $topology = Get-CtsLabTopology -Definition $definition -VmCount $vmCount
    $addressPlan = Get-CtsTestAddressPlan -Definition $definition -VmCount $vmCount

    $facts = Get-CtsPlanSnapshotFacts $snapshot $definition $topology
    if ($facts.Errors.Count -gt 0) { Stop-CtsPlan $facts.Errors }

    $errors = [System.Collections.Generic.List[object]]::new()
    if (-not [string]::Equals($BinaryArchitecture, $Architecture, $ordinalIgnoreCase)) {
        Add-CtsPlanError $errors 'SCN-ARCH-MISMATCH' '/identity/binary/architecture' "the binary architecture '$BinaryArchitecture' is not the requested architecture '$Architecture'."
    }
    foreach ($vm in $topology.Vms) {
        $guestArchitecture = [string]$facts.Vms[[string]$vm.Letter].Architecture
        if (-not [string]::Equals($guestArchitecture, $Architecture, $ordinalIgnoreCase)) {
            Add-CtsPlanError $errors 'SCN-ARCH-MISMATCH' "/topology/vms/$($vm.Letter)/architecture" "the snapshot reports guest '$($vm.Name)' as '$(Format-CtsMessageValue $guestArchitecture 32)', not the requested architecture '$Architecture'."
        }
    }

    $schema = Invoke-CtsScenarioSchema -ScenarioBytes $ScenarioBytes -Definition $definition
    foreach ($fault in $schema.Errors) { $errors.Add($fault) }
    if ($errors.Count -gt 0) { Stop-CtsPlan $errors }
    $tree = $schema.Tree
    $architectureName = $Architecture.ToLowerInvariant()

    $index = New-CtsPlanAddressIndex $addressPlan
    $workload = $tree['workload']
    $watchdogMs = [long]$tree['watchdog']['watchdogMs']

    # Participants, links and the per-VM scenario links.
    $roleVm = New-CtsScnMap
    $participantVms = [System.Collections.Generic.List[string]]::new()
    foreach ($participant in $tree['participants']) {
        $roleVm[[string]$participant['role']] = [string]$participant['vm']
        $participantVms.Add([string]$participant['vm'])
    }
    $participantVms.Sort([System.StringComparer]::Ordinal)
    $linkVms = New-CtsScnMap
    $scenarioLinks = New-CtsScnMap
    foreach ($letter in $participantVms) { $scenarioLinks[$letter] = New-CtsScnMap }
    foreach ($link in $tree['links']) {
        $linkVms[[string]$link['linkId']] = New-CtsScnMap
        foreach ($vm in $link['vms']) {
            $linkVms[[string]$link['linkId']][[string]$vm] = $true
            if ($scenarioLinks.ContainsKey([string]$vm)) { $scenarioLinks[[string]$vm][[string]$link['linkId']] = $true }
        }
    }

    # Listeners, ports and the port cap.
    $servers = Resolve-CtsPlanServers $tree $index
    $serversById = New-CtsScnMap
    foreach ($server in $servers) { $serversById[$server.Id] = $server }
    Set-CtsPlanPorts $servers ([int]$definition.test.ctsTrafficPort) $errors
    $distinctPorts = @{}
    foreach ($server in $servers) { $distinctPorts[[int]$server.Port] = $true }
    if ($distinctPorts.Count -gt $script:CtsPlanMaxFirewallPorts) {
        Add-CtsPlanError $errors 'SCN-LIMIT' '/instances' "the plan uses $($distinctPorts.Count) distinct ports; at most $($script:CtsPlanMaxFirewallPorts) firewall port rules are supported."
    }

    # Clients, pairs and run instances.
    $protocolName = $workload['protocol'].ToUpperInvariant()
    $serverTokens = Get-CtsPlanWorkloadTokens $workload $watchdogMs $errors
    $clientTokens = Get-CtsPlanWorkloadTokens $workload ([long]$workload['timeLimitMs']) $errors
    $workloadTokens = @{ Server = $serverTokens; Client = $clientTokens }
    $linkLocalUse = @{}
    $serverLinkLocal = @{}
    $clientRuns = Resolve-CtsPlanPeers $tree $servers $serversById $index $linkVms $linkLocalUse $serverLinkLocal $workloadTokens $errors
    foreach ($server in $servers) {
        if (-not $server.Wildcard -and (Test-CtsScnOrdinalEq $server.Family 'linklocal')) {
            $linkLocalUse[('{0}|{1}' -f $server.Vm, $server.Link)] = $true
            $serverLinkLocal[$server.Index] = $true
        }
    }

    # workload.stopAfterIterations makes the run finite: clients get -Iterations, servers -ServerExitLimit for exactly the
    # connections their clients will make. Absent, nothing below changes the plan.
    $stopAfter = if ($workload.Contains('stopAfterIterations')) { [long]$workload['stopAfterIterations'] } else { [long]0 }
    $serverExpected = New-CtsScnMap
    $finiteBlockers = [System.Collections.Generic.List[object]]::new()
    if ($stopAfter -gt 0) {
        $multiTarget = Test-CtsScnOrdinalEq $tree['reachability'] 'mesh'
        foreach ($run in $clientRuns) {
            if ($run.TargetCount -gt 1) { $multiTarget = $true }
            $id = [string]$run.Target.instance
            $serverExpected[$id] = [long]$serverExpected[$id] + $stopAfter * [long]$run.Connections
        }
        if ($multiTarget) {
            $finiteBlockers.Add([ordered]@{ id = 'FINITE-UNDETERMINED'; note = 'stopAfterIterations needs single-target clients: the connections each listener receives from a mesh or multi-target client are not determinable.' })
        }
        foreach ($server in $servers) {
            if (-not $serverExpected.ContainsKey($server.Id)) {
                $finiteBlockers.Add([ordered]@{ id = 'FINITE-UNDETERMINED'; note = "stopAfterIterations: listener '$(Format-CtsMessageValue $server.Id)' has no client, so it would never stop." })
                break
            }
        }
        if (([long]$tree['iterations']['warmup'] + [long]$tree['iterations']['measured']) -gt 1) {
            $finiteBlockers.Add([ordered]@{ id = 'FINITE-MULTI-SLOT'; note = 'stopAfterIterations needs exactly one schedule slot: a listener with -ServerExitLimit cannot serve a later slot.' })
        }
        # One id per blocker kind.
        if ($finiteBlockers.Count -gt 1 -and $finiteBlockers[0].id -ceq $finiteBlockers[1].id) { $finiteBlockers.RemoveAt(1) }
    }
    $determinable = $finiteBlockers.Count -eq 0

    # Run instances in declaration order (servers as declared, each client expanded in place).
    $runInstances = [System.Collections.Generic.List[object]]::new()
    $foldedIds = New-CtsScnMap
    $emit = {
        param($id, $record, $path)
        $key = $id.ToUpperInvariant()
        if ($foldedIds.ContainsKey($key)) { Add-CtsPlanError $errors 'SCN-ID-DUPLICATE' $path "the expanded instance id '$(Format-CtsMessageValue $id)' collides (case-insensitively) with another instance id."; return }
        $foldedIds[$key] = $true
        $runInstances.Add($record)
    }
    $position = -1
    foreach ($node in $tree['instances']) {
        $position++
        $path = "/instances/$position/id"
        if (Test-CtsScnOrdinalEq (Get-CtsPlanNodeMode $node) 'server') {
            $server = $serversById[[string]$node['id']]
            if ($server.Port -le 0) { continue }
            $argv = [System.Collections.Generic.List[string]]::new()
            if ($server.Wildcard) {
                $argv.Add($(if (Test-CtsScnOrdinalEq $server.Listen 'any') { '-Listen:*' } else { '-Listen:' + $server.Listen }))
            }
            else {
                foreach ($endpoint in $server.Endpoints) {
                    if ($null -eq $endpoint.Address) { Add-CtsPlanError $errors 'SCN-BIND-INVALID' "/instances/$position/bind" 'the lab address plan has no address for a bound index.' }
                    else { $argv.Add('-Listen:' + $endpoint.Address) }
                }
            }
            $argv.Add('-Port:' + $server.Port)
            if ($stopAfter -gt 0 -and $determinable) { $argv.Add('-ServerExitLimit:' + [string]$serverExpected[$server.Id]) }
            foreach ($token in $serverTokens) { $argv.Add($token) }
            $record = [ordered]@{
                id = $server.Id; vm = $server.Vm; role = $server.Role; mode = 'server'
                argv = $argv.ToArray(); argvTemplate = $argv.ToArray()
                listen = (New-CtsPlanListen $server); port = [long]$server.Port; listenerEndpointId = (Get-CtsPlanListenerEndpointId $server)
                persistent = $server.Persistent
            }
            if ($stopAfter -gt 0 -and $determinable) { $record['expectedConnections'] = [long]$serverExpected[$server.Id] }
            & $emit $server.Id $record $path
        }
        else {
            foreach ($run in $clientRuns) {
                if ($run.DeclIndex -ne $position) { continue }
                $clientArgv = [System.Collections.Generic.List[string]]::new([string[]]$run.Argv)
                if ($stopAfter -gt 0) { $clientArgv.Insert(2, '-Iterations:' + [string]$stopAfter) }
                $record = [ordered]@{
                    id = $run.Id; vm = $run.Vm; role = $run.Role; mode = 'client'
                    argv = $clientArgv.ToArray(); argvTemplate = $clientArgv.ToArray(); target = $run.Target
                }
                if ($stopAfter -gt 0) { $record['expectedConnections'] = $stopAfter * [long]$run.Connections }
                & $emit $run.Id $record $path
            }
        }
    }

    # Per-NIC identity from the snapshot (MAC join), addresses and link-local NICs.
    $nicRecords = [System.Collections.Generic.List[object]]::new()
    $topologyVms = [System.Collections.Generic.List[object]]::new()
    $addressRecords = [System.Collections.Generic.List[object]]::new()
    foreach ($letter in $participantVms) {
        $labVm = @($topology.Vms | Where-Object { Test-CtsScnOrdinalEq $_.Letter $letter })[0]
        $adapters = $facts.Vms[$letter].Adapters
        $nics = [System.Collections.Generic.List[object]]::new()
        foreach ($linkId in (Sort-CtsPlanOrdinal @($scenarioLinks[$letter].get_Keys()))) {
            $nic = @($labVm.TestNics | Where-Object { Test-CtsScnOrdinalEq $_.Link $linkId })
            if ($nic.Count -ne 1) { Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' "/topology/vms/$letter" "VM '$letter' has no test NIC on link '$(Format-CtsMessageValue $linkId)'."; continue }
            $matched = @($adapters | Where-Object { Test-CtsScnOrdinalEq $_.Mac ([string]$nic[0].MacAddress).ToUpperInvariant() })
            if ($matched.Count -ne 1) { Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' "/topology/vms/$letter" "the snapshot has $($matched.Count) adapter(s) with the MAC of VM '$letter' on link '$(Format-CtsMessageValue $linkId)'; exactly one is required."; continue }
            if (-not (Test-CtsPlanAdapterName $matched[0].Name)) { Add-CtsPlanError $errors 'SCN-SNAPSHOT-INVALID' "/topology/vms/$letter" "the snapshot adapter name '$(Format-CtsMessageValue ([string]$matched[0].Name))' of VM '$letter' on link '$(Format-CtsMessageValue $linkId)' is not a safe adapter alias (1 to 256 printable characters; no control, bidi or invisible characters, no leading or trailing space, no wildcard, path separator or '..')."; continue }
            $mac = ConvertTo-CtsMacDisplay ([string]$nic[0].MacAddress)
            $entries = @($addressPlan.Entries | Where-Object { (Test-CtsScnOrdinalEq $_.Vm $letter) -and (Test-CtsScnOrdinalEq $_.Link $linkId) })
            $ipv4 = @($entries | Where-Object { Test-CtsScnOrdinalEq $_.Family 'IPv4' } | ForEach-Object { [ordered]@{ index = [long]$_.Index; address = [string]$_.Address; prefixLength = [long]$_.PrefixLength } })
            $ipv6 = @($entries | Where-Object { Test-CtsScnOrdinalEq $_.Family 'IPv6' } | ForEach-Object { [ordered]@{ index = [long]$_.Index; address = [string]$_.Address; prefixLength = [long]$_.PrefixLength } })
            $nics.Add([ordered]@{ linkId = $linkId; alias = $matched[0].Name; ifIndex = $matched[0].IfIndex; mac = $mac })
            $nicRecords.Add([ordered]@{ vm = $letter; linkId = $linkId; alias = $matched[0].Name; ifIndex = $matched[0].IfIndex; mac = $mac; ipv4 = $ipv4; ipv6 = $ipv6 })
            $record = [ordered]@{ vm = $letter; linkId = $linkId; ipv4 = $ipv4; ipv6 = $ipv6 }
            if ($linkLocalUse.ContainsKey(('{0}|{1}' -f $letter, $linkId))) {
                $record['linkLocal'] = [ordered]@{ binding = [ordered]@{ vm = $letter; linkId = $linkId; family = 'linklocal'; index = [long]0 }; nic = [ordered]@{ mac = $mac } }
            }
            $addressRecords.Add($record)
        }
        $topologyVms.Add([ordered]@{ vm = $letter; computerName = [string]$labVm.ComputerName; architecture = $architectureName; nics = $nics.ToArray() })
    }
    if ($errors.Count -gt 0) { Stop-CtsPlan $errors }

    # Firewall: every participant VM gets the ports of its own listeners; link-local only where a listener uses it.
    $portsByVm = @{}
    foreach ($letter in $participantVms) { $portsByVm[$letter] = [System.Collections.Generic.List[object]]::new() }
    foreach ($server in $servers) {
        $portsByVm[$server.Vm].Add(@{ Protocol = $protocolName; Port = $server.Port; LinkLocal = [bool]$serverLinkLocal.ContainsKey($server.Index) })
    }
    $verifyLinkLocal = Test-CtsScnOrdinalEq $tree['requires']['linkLocal'] 'verify'
    $icmpLinkLocal = ($linkLocalUse.Count -gt 0) -or $verifyLinkLocal
    if ($tree.Contains('unresolved')) {
        $noteIndex = -1
        foreach ($item in $tree['unresolved']) {
            $noteIndex++
            if ($item.Contains('note') -and -not (Test-CtsScnFreeTextValue ([string]$item['note']) 1024)) { Add-CtsPlanError $errors 'SCN-TEXT-INVALID' "/unresolved/$noteIndex/note" 'a note carried into the plan must be at most 1024 characters of printable text (no control, format or separator characters, no leading or trailing space).' }
        }
    }
    $rules = New-CtsPlanFirewall $definition $topology $addressPlan $participantVms.ToArray() $scenarioLinks $portsByVm $icmpLinkLocal $errors
    if ($errors.Count -gt 0) { Stop-CtsPlan $errors }

    $participantTarget = $participantVms.ToArray()
    $preflight = [System.Collections.Generic.List[object]]::new()
    if ($verifyLinkLocal) {
        $bindings = foreach ($record in $nicRecords) { [ordered]@{ vm = $record.vm; linkId = $record.linkId; family = 'linklocal'; index = [long]0 } }
        $preflight.Add((New-CtsPlanStep 'preflight-linklocal' 'linkLocalDiscovery' $participantTarget ([ordered]@{ bindings = @($bindings) }) $false))
    }
    $setup = [ordered]@{
        network   = New-CtsPlanStep 'setup-network' 'network' $participantTarget ([ordered]@{ nics = $nicRecords.ToArray() }) $true
        firewall  = New-CtsPlanStep 'setup-firewall' 'firewall' $participantTarget ([ordered]@{ group = $script:CtsFirewallGroup }) $true
        binary    = New-CtsPlanStep 'setup-binary' 'stageBinary' $participantTarget ([ordered]@{
                hostLabRoot = $hostLabRoot; guestRoot = [string]$definition.guest.rootPath; destination = $script:CtsPlanDestinationTemplate
            }) $true
        preflight = $preflight.ToArray()
    }
    $setup.firewall['rules'] = $rules.ToArray()
    $setup.firewall['ruleSetSha256'] = Get-CtsCanonicalJsonSha256 $rules.ToArray()
    # A finite IPv6 run also needs the built-in Neighbor Discovery rules (bound to approval through planSha256).
    if ($stopAfter -gt 0 -and @($clientRuns | ForEach-Object { $_.Argv } | Where-Object { $_ -cmatch '\A-Target:.*:' }).Count -gt 0) {
        $setup.firewall['ndRules'] = @('CoreNet-ICMP6-NDA-In', 'CoreNet-ICMP6-NDS-In')
    }

    # Run section.
    $iterations = $tree['iterations']
    $warmup = [long]$iterations['warmup']
    $measured = [long]$iterations['measured']
    $leak = $tree['collect']['leak']
    $leakEnabled = [bool]$leak['enabled']
    $budgetFacts = @{
        Warmup = $warmup; Measured = $measured; TimeLimitMs = [long]$workload['timeLimitMs']
        TimeoutSeconds = [long]$iterations['coolDown']['quiescence']['timeoutSeconds']; LeakEnabled = $leakEnabled
        NoiseCount = $null; NoiseIntervalMs = $null; WatchdogMs = $watchdogMs
    }
    if ($leakEnabled) { $budgetFacts.NoiseCount = [long]$leak['noiseFloor']['count']; $budgetFacts.NoiseIntervalMs = [long]$leak['noiseFloor']['intervalMs'] }
    $budget = Get-CtsScnWatchdogRequiredMs $budgetFacts $participantVms.Count
    $slots = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt ($warmup + $measured); $i++) {
        $slots.Add([ordered]@{ slot = ('S' + $i); kind = $(if ($i -lt $warmup) { 'warmup' } else { 'measured' }) })
    }
    $startOrder = @(@($runInstances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.id }) + @($runInstances | Where-Object { $_.mode -ceq 'client' } | ForEach-Object { $_.id }))
    $stopOrder = @(@($runInstances | Where-Object { $_.mode -ceq 'client' } | ForEach-Object { $_.id }) + @($runInstances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.id }))
    $run = [ordered]@{
        instances = $runInstances.ToArray()
        iterations = $iterations
        schedule = [ordered]@{ slots = $slots.ToArray(); startOrder = $startOrder; stopOrder = $stopOrder }
        timingBudgetMs = [long]$budget
        watchdog = [ordered]@{ watchdogMs = $watchdogMs }
        stopPolicy = [ordered]@{ ladder = @('graceful', 'forced', 'unknown'); retryUnknown = $false }
        instrumentation = $tree['instrumentation']
    }
    if ($workload.Contains('verifyReason')) { $run['verifyReason'] = $workload['verifyReason'] }

    $captures = [System.Collections.Generic.List[string]]::new()
    if ($leakEnabled) { for ($i = 0; $i -lt ($warmup + $measured); $i++) { $captures.Add('S' + $i) } }
    $leakPlan = [ordered]@{ enabled = $leakEnabled; captures = $captures.ToArray() }
    if ($leak.Contains('noiseFloor')) { $leakPlan['noiseFloor'] = $leak['noiseFloor'] }
    $collect = [ordered]@{
        leak = $leakPlan
        completenessRules = [ordered]@{ present = 'Complete'; missing = 'Incomplete'; partial = 'Incomplete' }
        metrics = $tree['collect']['metrics']
        sampleIntervalMs = $tree['collect']['sampleIntervalMs']
        requiredSnapshotFields = $tree['collect']['requiredSnapshotFields']
    }

    $cleanupSteps = foreach ($step in @(@('cleanup-stop-instances', 'stopInstances'), @('cleanup-remove-firewall-rules', 'removeOwnedFirewallRules'), @('cleanup-remove-binary', 'removeStagedBinary'))) {
        New-CtsPlanStep $step[0] $step[1] 'plan' ([ordered]@{}) $true
    }

    $nonParticipants = Sort-CtsPlanOrdinal @($topology.Vms | ForEach-Object { [string]$_.Letter } | Where-Object { -not (Test-CtsScnOrdinalIn $_ $participantTarget) })
    $participantList = @((Sort-CtsPlanOrdinal @($tree['participants']) { param($p) [string]$p['vm'] }) | ForEach-Object { [ordered]@{ role = [string]$_['role']; vm = [string]$_['vm'] } })
    $linkList = @((Sort-CtsPlanOrdinal @($tree['links']) { param($l) [string]$l['linkId'] }) | ForEach-Object { [ordered]@{ linkId = [string]$_['linkId']; vms = (Sort-CtsPlanOrdinal @($_['vms'] | ForEach-Object { [string]$_ })) } })

    $blockers = @(if ($tree.Contains('unresolved')) { foreach ($item in $tree['unresolved']) { [ordered]@{ id = [string]$item['id']; note = [string]$item['note'] } } })
    if (Test-CtsScnOrdinalEq $protocolName 'UDP') {
        # ctsTraffic UDP defaults to MediaStream (needs -BitsPerSecond, -FrameRate and -StreamLength, rejects -Connections), which
        # the typed scenario does not express; the plan is valid for firewall rules but must not be launched or approved.
        $blockers = @($blockers) + @([ordered]@{ id = 'UDP-NOT-LAUNCHABLE'; note = 'UDP is not launchable: the emitted argv lacks the MediaStream options (-BitsPerSecond, -FrameRate, -StreamLength) that ctsTraffic UDP requires; the plan is usable for firewall rule generation only.' })
    }
    if ($finiteBlockers.Count -gt 0) { $blockers = @($blockers) + $finiteBlockers.ToArray() }
    $identity = [ordered]@{
        scenarioId = [string]$tree['scenarioId']; scenarioVersion = [long]$tree['scenarioVersion']
        scenarioSha256 = Get-CtsBytesSha256 $ScenarioBytes; labSha256 = Get-CtsBytesSha256 $LabBytes
        addressPlanSha256 = [string]$addressPlan.AddressPlanSha256; snapshotSha256 = Get-CtsBytesSha256 $SnapshotBytes
        labId = [string]$definition.labId; architecture = $architectureName
        binary = [ordered]@{ sha256 = $binarySha; architecture = $BinaryArchitecture.ToLowerInvariant() }
        runId = $RunId
    }
    $plan = [ordered]@{
        planSchemaVersion = [long]$script:CtsPlanSchemaVersion
        identity = $identity
        topology = [ordered]@{ participants = $participantList; links = $linkList; nonParticipants = $nonParticipants; vms = $topologyVms.ToArray(); reachability = [string]$tree['reachability'] }
        addresses = $addressRecords.ToArray()
        setup = $setup
        run = $run
        collect = $collect
        cleanup = [ordered]@{ steps = @($cleanupSteps) }
        verdictInputs = $(if ($tree.Contains('thresholds')) { [ordered]@{ thresholds = $tree['thresholds'] } } else { [ordered]@{} })
        blockers = $blockers
    }
    try { $planSha256 = Get-CtsCanonicalJsonSha256 $plan }
    catch { Stop-CtsPlan @((New-CtsPlanError 'SCN-THRESH-NONCANON' '/thresholds' "the plan has no canonical form: $(Format-CtsMessageValue $_.Exception.Message 160)")) }

    $required = [System.Collections.Generic.List[object]]::new()
    if ($blockers.Count -eq 0) {
        $subjects = @(
            @{ Subject = 'run'; Digest = (Get-CtsCanonicalJsonSha256 $run); Fields = @('/run') }
            @{ Subject = 'networkApply'; Digest = (Get-CtsCanonicalJsonSha256 $setup.network); Fields = @('/setup/network') }
            @{ Subject = 'firewall'; Digest = [string]$setup.firewall['ruleSetSha256']; Fields = @('/setup/firewall/ruleSetSha256') }
            @{ Subject = 'binary'; Digest = (Get-CtsCanonicalJsonSha256 $identity['binary']); Fields = @('/identity/binary') }
        )
        foreach ($subject in $subjects) {
            $preimage = [ordered]@{
                approvalSchemaVersion = [long]1; subject = $subject.Subject; scenarioId = $identity.scenarioId; scenarioVersion = $identity.scenarioVersion
                scenarioSha256 = $identity.scenarioSha256; labSha256 = $identity.labSha256; addressPlanSha256 = $identity.addressPlanSha256
                snapshotSha256 = $identity.snapshotSha256; architecture = $identity.architecture
                binary = [ordered]@{ sha256 = $identity.binary.sha256; architecture = $identity.binary.architecture }
                runId = $identity.runId; planSha256 = $planSha256; watchdogMs = $watchdogMs; subjectDigest = $subject.Digest
            }
            $entry = [ordered]@{
                subject = $subject.Subject
                bindFields = @($subject.Fields + @('/identity', '/planSha256', '/run/watchdog/watchdogMs'))
                subjectDigest = $subject.Digest
                approvalSha256 = Get-CtsCanonicalJsonSha256 $preimage
            }
            if (Test-CtsScnOrdinalEq $subject.Subject 'networkApply') { $entry['state'] = 'pending observation' }
            $required.Add($entry)
        }
    }
    $plan['approvals'] = [ordered]@{ required = $required.ToArray() }
    $plan['planSha256'] = $planSha256
    return $plan
}
