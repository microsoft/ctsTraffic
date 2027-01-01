#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Pester tests for the lab's multi-address plan (S1): derivation, rules, caps, scalars and the 3-VM lab.

.DESCRIPTION
    Purpose:
        Verifies, from the reconciled plan (sections 4 and 9, S1 row), that
          - the derivation IPv4 192.168.L.(V+10k) and IPv6 fd00:L::V / fd00:L::<k hex>:V is exact
            (literal vectors for N=1, 2, 3 and 24/64, plus an independent reference model),
          - overflow and every section-4 validation rule is a definition error (negative per rule),
          - no address collides across VMs or links (property test over 2..5 VMs, several counts),
          - the scalar topology fields equal address index 0 (including the peer fields),
          - the file reader accepts counts up to the per-family limits (24 IPv4, 64 IPv6) and overrides, and refuses larger counts with LAB-ADDR-COUNT-RANGE (scalar cap 64),
          - addressPlanSha256 matches independently computed golden values, is deterministic, order-independent
            and changes with the plan; the canonical JSON refuses case-colliding keys and lone surrogates,
          - the overflow branch (LAB-ADDR-OVERFLOW) is unit-tested through the module-internal derivation,
          - every negative asserts the exact LAB-ADDR-* code and path (plan-time rules go through the exported
            Get-CtsTestAddressPlan; module-internal functions are reached with Invoke-InLab),
          - the checked-in lab.v1.json declares 3 VMs / 3 links and no alternate lab JSON file exists.
        Derivation and rule
        tests build in-memory definitions with New-CtsTestLab and call Get-CtsLabTopology /
        Get-CtsTestAddressPlan directly. A rule negative passes only if a plan-time call throws
        (and the message names the offending value); a control case beside each table proves the
        same shape is accepted when valid, so a stub that always throws or never throws fails.

    Preconditions:
        - PowerShell 7 + Pester 5 or later; ..\CtsReliability.psm1 and ..\lab.v1.json readable.
        - Tests\CtsTestLab.Fixture.ps1 present (New-CtsTestLab).
        - lab.local.json is never read: every load passes a nonexistent -LocalPath or an explicit one under $TestDrive.

    Post-conditions:
        - Only files under Pester's $TestDrive are written. No host, VM or network state is touched.
#>

BeforeDiscovery {
    # Rule negatives. Each case is an override list (or a raw test.addresses object) that must be rejected.
    # Token = text that a useful error message must include (the offending value or member).
    $script:RuleCases = @(
        # rule 4: canonical text, unicast, prefix present and equal to 24/64
        @{ Rule = 'IPv4 without a /prefix'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5') }); Token = '192.168.1.5' }
        @{ Rule = 'IPv4 with /25'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/25') }); Token = '192.168.1.5/25' }
        @{ Rule = 'IPv4 with /16'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/16') }); Token = '192.168.1.5/16' }
        @{ Rule = 'IPv6 with /48'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:1::5/48') }); Token = 'fd00:1::5/48' }
        @{ Rule = 'IPv6 with /128'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:1::5/128') }); Token = 'fd00:1::5/128' }
        @{ Rule = 'IPv4 with leading zeros (non-canonical)'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.001.005/24') }); Token = '192.168.001.005' }
        @{ Rule = 'IPv6 upper case (non-canonical)'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('FD00:1::5/64') }); Token = 'FD00:1::5' }
        @{ Rule = 'IPv6 uncompressed (non-canonical)'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:1:0:0:0:0:0:5/64') }); Token = 'fd00:1:0:0:0:0:0:5' }
        @{ Rule = 'text that is not an address'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('banana/24') }); Token = 'banana' }
        @{ Rule = 'empty address string'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('') }); Token = 'addresses' }
        @{ Rule = 'IPv6 link-local'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fe80::5/64') }); Token = 'fe80::5' }
        @{ Rule = 'IPv4 link-local'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('169.254.1.5/24') }); Token = '169.254.1.5' }
        @{ Rule = 'IPv4-mapped IPv6'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('::ffff:192.168.1.5/64') }); Token = '::ffff:192.168.1.5' }
        @{ Rule = 'IPv6 multicast'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('ff02::1/64') }); Token = 'ff02::1' }
        @{ Rule = 'IPv4 multicast'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('224.0.0.5/24') }); Token = '224.0.0.5' }
        @{ Rule = 'IPv4 loopback'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('127.0.0.1/24') }); Token = '127.0.0.1' }
        @{ Rule = 'IPv6 loopback'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('::1/64') }); Token = '::1' }
        # rule 5: inside the link prefix
        @{ Rule = 'IPv4 inside another link''s prefix'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.2.5/24') }); Token = '192.168.2.5' }
        @{ Rule = 'IPv6 inside another link''s prefix'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:2::5/64') }); Token = 'fd00:2::5' }
        @{ Rule = 'IPv4 outside every lab prefix'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('10.0.0.5/24') }); Token = '10.0.0.5' }
        @{ Rule = 'IPv6 outside every lab prefix'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('2001:db8::5/64') }); Token = '2001:db8::5' }
        # rule 6: management subnet / host address
        @{ Rule = 'IPv4 in the management subnet'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.250.5/24') }); Token = '192.168.250.5' }
        @{ Rule = 'the management host address'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.250.254/24') }); Token = '192.168.250.254' }
        # rule 7: network, broadcast, subnet-router anycast
        @{ Rule = 'IPv4 network address'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.0/24') }); Token = '192.168.1.0' }
        @{ Rule = 'IPv4 broadcast address'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.255/24') }); Token = '192.168.1.255' }
        @{ Rule = 'IPv6 subnet-router anycast (::)'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:1::/64') }); Token = 'fd00:1::' }
        # rule 7: lab-wide uniqueness
        @{ Rule = 'the same IPv4 on two VMs of one link'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.50/24') }, @{ vm = 'B'; link = 'AB'; addresses = @('192.168.1.50/24') }); Token = '192.168.1.50' }
        @{ Rule = 'the same IPv6 on two VMs of one link'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:1::50/64') }, @{ vm = 'B'; link = 'AB'; addresses = @('fd00:1::50/64') }); Token = 'fd00:1::50' }
        @{ Rule = 'an IPv4 repeated inside one list'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.50/24', '192.168.1.50/24') }); Token = '192.168.1.50' }
        @{ Rule = 'an IPv4 equal to the derived address of another NIC'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.2/24') }); Token = '192.168.1.2' }
        @{ Rule = 'an IPv6 equal to the derived address of another NIC'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:1::2/64') }); Token = 'fd00:1::2' }
        # rule 2: vm/link shape
        @{ Rule = 'an undeclared VM letter'; Overrides = @(@{ vm = 'Z'; link = 'AB'; addresses = @('192.168.1.5/24') }); Token = 'Z' }
        @{ Rule = 'a VM beyond vm.count'; Overrides = @(@{ vm = 'E'; link = 'DE'; addresses = @('192.168.10.5/24') }); Token = 'E' }
        @{ Rule = 'an undeclared link pair'; Overrides = @(@{ vm = 'A'; link = 'AZ'; addresses = @('192.168.1.5/24') }); Token = 'AZ' }
        @{ Rule = 'a link the VM is not on'; Overrides = @(@{ vm = 'A'; link = 'BC'; addresses = @('192.168.3.5/24') }); Token = 'BC' }
        @{ Rule = 'a duplicate (vm, link) entry'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24') }, @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.6/24') }); Token = 'AB' }
        @{ Rule = 'an entry without addresses'; Overrides = @(@{ vm = 'A'; link = 'AB' }); Token = 'addresses' }
        @{ Rule = 'an entry without vm'; Overrides = @(@{ link = 'AB'; addresses = @('192.168.1.5/24') }); Token = 'vm' }
        @{ Rule = 'an entry without link'; Overrides = @(@{ vm = 'A'; addresses = @('192.168.1.5/24') }); Token = 'link' }
        @{ Rule = 'a non-string address (number)'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @(5) }); Token = 'addresses' }
    )
    # Exact "CODE path" each rule must report (the message carries "CODE path: text"). The set of distinct
    # codes in the message must equal the codes listed here, so an extra or a different rule cannot hide.
    $e0 = 'test.addresses.overrides[0].addresses[0]'
    $ruleExpect = @{
        'IPv4 without a /prefix'                              = @("LAB-ADDR-PREFIX $e0")
        'IPv4 with /25'                                       = @("LAB-ADDR-PREFIX $e0")
        'IPv4 with /16'                                       = @("LAB-ADDR-PREFIX $e0")
        'IPv6 with /48'                                       = @("LAB-ADDR-PREFIX $e0")
        'IPv6 with /128'                                      = @("LAB-ADDR-PREFIX $e0")
        'IPv4 with leading zeros (non-canonical)'             = @("LAB-ADDR-INVALID $e0")
        'IPv6 upper case (non-canonical)'                     = @("LAB-ADDR-INVALID $e0")
        'IPv6 uncompressed (non-canonical)'                   = @("LAB-ADDR-INVALID $e0")
        'text that is not an address'                         = @("LAB-ADDR-INVALID $e0")
        'empty address string'                                = @("LAB-ADDR-PREFIX $e0")
        'IPv6 link-local'                                     = @("LAB-ADDR-INVALID $e0")
        'IPv4 link-local'                                     = @("LAB-ADDR-INVALID $e0")
        'IPv4-mapped IPv6'                                    = @("LAB-ADDR-INVALID $e0")
        'IPv6 multicast'                                      = @("LAB-ADDR-INVALID $e0")
        'IPv4 multicast'                                      = @("LAB-ADDR-INVALID $e0")
        'IPv4 loopback'                                       = @("LAB-ADDR-INVALID $e0")
        'IPv6 loopback'                                       = @("LAB-ADDR-INVALID $e0")
        'IPv4 inside another link''s prefix'                  = @("LAB-ADDR-OUTSIDE-LINK $e0")
        'IPv6 inside another link''s prefix'                  = @("LAB-ADDR-OUTSIDE-LINK $e0")
        'IPv4 outside every lab prefix'                       = @("LAB-ADDR-OUTSIDE-LINK $e0")
        'IPv6 outside every lab prefix'                       = @("LAB-ADDR-OUTSIDE-LINK $e0")
        'IPv4 in the management subnet'                       = @("LAB-ADDR-OUTSIDE-LINK $e0")
        'the management host address'                         = @("LAB-ADDR-OUTSIDE-LINK $e0")
        'IPv4 network address'                                = @("LAB-ADDR-RESERVED $e0")
        'IPv4 broadcast address'                              = @("LAB-ADDR-RESERVED $e0")
        'IPv6 subnet-router anycast (::)'                     = @("LAB-ADDR-RESERVED $e0")
        'the same IPv4 on two VMs of one link'                = @('LAB-ADDR-DUPLICATE test.addresses')
        'the same IPv6 on two VMs of one link'                = @('LAB-ADDR-DUPLICATE test.addresses')
        'an IPv4 repeated inside one list'                    = @('LAB-ADDR-DUPLICATE test.addresses')
        'an IPv4 equal to the derived address of another NIC' = @('LAB-ADDR-DUPLICATE test.addresses')
        'an IPv6 equal to the derived address of another NIC' = @('LAB-ADDR-DUPLICATE test.addresses')
        'an undeclared VM letter'                             = @('LAB-ADDR-OVERRIDE-VM test.addresses.overrides[0].vm')
        'a VM beyond vm.count'                                = @('LAB-ADDR-OVERRIDE-VM test.addresses.overrides[0].vm', 'LAB-ADDR-OVERRIDE-LINK test.addresses.overrides[0].link')
        'an undeclared link pair'                             = @('LAB-ADDR-OVERRIDE-LINK test.addresses.overrides[0].link')
        'a link the VM is not on'                             = @('LAB-ADDR-OVERRIDE-NOT-ATTACHED test.addresses.overrides[0]')
        'a duplicate (vm, link) entry'                        = @('LAB-ADDR-OVERRIDE-DUPLICATE test.addresses.overrides[1]')
        'an entry without addresses'                          = @('LAB-ADDR-TYPE test.addresses.overrides[0].addresses')
        'an entry without vm'                                 = @('LAB-ADDR-TYPE test.addresses.overrides[0].vm')
        'an entry without link'                               = @('LAB-ADDR-TYPE test.addresses.overrides[0].link')
        'a non-string address (number)'                       = @("LAB-ADDR-TYPE $e0")
        'a lower-case VM letter'                              = @('LAB-ADDR-OVERRIDE-VM test.addresses.overrides[0].vm')
        'a lower-case link pair'                              = @('LAB-ADDR-OVERRIDE-LINK test.addresses.overrides[0].link')
        'a reversed link pair (BA)'                           = @('LAB-ADDR-OVERRIDE-LINK test.addresses.overrides[0].link')
        'addresses given as a bare string'                    = @('LAB-ADDR-TYPE test.addresses.overrides[0].addresses')
        'addresses given as a number'                         = @('LAB-ADDR-TYPE test.addresses.overrides[0].addresses')
        'addresses given as an object'                        = @('LAB-ADDR-TYPE test.addresses.overrides[0].addresses')
        'an empty addresses array'                            = @('LAB-ADDR-OVERRIDE-EMPTY test.addresses.overrides[0].addresses')
        'an IPv4 with a trailing newline after the prefix'    = @("LAB-ADDR-PREFIX $e0")
        'an IPv6 with a trailing newline after the prefix'    = @("LAB-ADDR-PREFIX $e0")
        'an IPv4 prefix with a leading zero (/024)'           = @("LAB-ADDR-PREFIX $e0")
        'an IPv4 prefix with a plus sign (/+24)'              = @("LAB-ADDR-PREFIX $e0")
        'an IPv6 with a space before the prefix'              = @("LAB-ADDR-INVALID $e0")
        'an empty prefix after the slash'                     = @("LAB-ADDR-PREFIX $e0")
    }
    $script:RuleCases += @(
        @{ Rule = 'a lower-case VM letter'; Overrides = @(@{ vm = 'a'; link = 'AB'; addresses = @('192.168.1.5/24') }); Token = "'a'" }
        @{ Rule = 'a lower-case link pair'; Overrides = @(@{ vm = 'A'; link = 'ab'; addresses = @('192.168.1.5/24') }); Token = "'ab'" }
        @{ Rule = 'a reversed link pair (BA)'; Overrides = @(@{ vm = 'A'; link = 'BA'; addresses = @('192.168.1.5/24') }); Token = "'BA'" }
        @{ Rule = 'addresses given as a bare string'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = '192.168.1.5/24' }); Token = 'addresses' }
        @{ Rule = 'addresses given as a number'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = 5 }); Token = 'addresses' }
        @{ Rule = 'addresses given as an object'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = [pscustomobject]@{ x = 1 } }); Token = 'addresses' }
        @{ Rule = 'an empty addresses array'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @() }); Token = 'addresses' }
        # F2: a trailing newline must not slip past a '$'-anchored prefix pattern
        @{ Rule = 'an IPv4 with a trailing newline after the prefix'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @("192.168.1.5/24`n") }); Token = '/24' }
        @{ Rule = 'an IPv6 with a trailing newline after the prefix'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @("fd00:1::5/64`n") }); Token = '/64' }
        @{ Rule = 'an IPv4 prefix with a leading zero (/024)'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/024') }); Token = '/024' }
        @{ Rule = 'an IPv4 prefix with a plus sign (/+24)'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/+24') }); Token = '/+24' }
        @{ Rule = 'an IPv6 with a space before the prefix'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:1::5 /64') }); Token = 'fd00:1::5' }
        @{ Rule = 'an empty prefix after the slash'; Overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/') }); Token = '192.168.1.5/' }
    )
    $script:RuleCases = @(foreach ($case in $script:RuleCases) {
            if (-not $ruleExpect.ContainsKey($case.Rule)) { throw "RuleCases row '$($case.Rule)' has no exact code/path in `$ruleExpect" }
            $case['Expect'] = $ruleExpect[$case.Rule]
            $case
        })
    # Count rules: raw values for test.addresses.<member>. Every one must be rejected at plan time.
    $script:CountCases = @(
        @{ Rule = 'IPv4 count as a string'; Member = 'ipv4Count'; Value = '2' }
        @{ Rule = 'IPv6 count as a string'; Member = 'ipv6Count'; Value = '2' }
        @{ Rule = 'IPv4 count as a float'; Member = 'ipv4Count'; Value = 2.5 }
        @{ Rule = 'IPv4 count as a bool'; Member = 'ipv4Count'; Value = $true }
        @{ Rule = 'IPv4 count of zero'; Member = 'ipv4Count'; Value = 0 }
        @{ Rule = 'IPv6 count of zero'; Member = 'ipv6Count'; Value = 0 }
        @{ Rule = 'IPv4 count negative'; Member = 'ipv4Count'; Value = -1 }
        @{ Rule = 'IPv4 count 25 (overflow)'; Member = 'ipv4Count'; Value = 25 }
        @{ Rule = 'IPv4 count 1000 (overflow)'; Member = 'ipv4Count'; Value = 1000 }
        @{ Rule = 'IPv6 count 65 (overflow)'; Member = 'ipv6Count'; Value = 65 }
        @{ Rule = 'IPv6 count 1000 (overflow)'; Member = 'ipv6Count'; Value = 1000 }
    )
    $script:CountCases = @(foreach ($case in $script:CountCases) {
            $case['Code'] = if ($case.Rule -match 'string|float|bool') { 'LAB-ADDR-TYPE' } else { 'LAB-ADDR-COUNT-RANGE' }
            $case
        })
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:ReliabilityRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:LabPath = Join-Path $script:ReliabilityRoot 'lab.v1.json'
    $script:LabJson = Get-Content -LiteralPath $script:LabPath -Raw
    $script:NoLocal = Join-Path $TestDrive 'no-local.json'

    # ---- independent reference model of section 4 (written from the spec, not from the code) ----
    function Get-RefAddress([string]$Family, [int]$Link, [int]$Vm, [int]$K) {
        if ($Family -eq 'IPv4') { return '192.168.{0}.{1}' -f $Link, ($Vm + 10 * $K) }
        if ($K -eq 0) { return 'fd00:{0}::{1}' -f $Link, $Vm }
        return 'fd00:{0}::{1}:{2}' -f $Link, $K.ToString('x'), $Vm
    }
    function Get-RefLinkNumber([string]$Pair) {
        $pairs = @('AB', 'AC', 'BC', 'AD', 'BD', 'CD', 'AE', 'BE', 'CE', 'DE')
        return 1 + [array]::IndexOf($pairs, $Pair)
    }
    function Test-InLinkPrefix([string]$Family, [string]$Address, [int]$Link) {
        $ip = [System.Net.IPAddress]::Parse($Address).GetAddressBytes()
        if ($Family -eq 'IPv4') { return ($ip[0] -eq 192 -and $ip[1] -eq 168 -and $ip[2] -eq $Link) }
        $prefix = [System.Net.IPAddress]::Parse("fd00:${Link}::").GetAddressBytes()
        for ($i = 0; $i -lt 8; $i++) { if ($ip[$i] -ne $prefix[$i]) { return $false } }
        return $true
    }

    # ---- helpers ----
    function New-AddressLab {
        param([int]$VmCount = 3, $Ipv4Count, $Ipv6Count, $Overrides, $Raw)
        # Distinct names: New-CtsTestLab has its own -Ipv4Count/-Ipv6Count/-Overrides that would shadow these in the callback.
        $wantV4 = $Ipv4Count; $wantV6 = $Ipv6Count; $wantOverrides = $Overrides; $wantRaw = $Raw
        New-CtsTestLab -VmCount $VmCount -Mutate {
            param($d)
            if ($null -ne $wantRaw) {
                $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]$wantRaw) -Force
                return
            }
            $a = [ordered]@{}
            if ($null -ne $wantV4) { $a['ipv4Count'] = $wantV4 }
            if ($null -ne $wantV6) { $a['ipv6Count'] = $wantV6 }
            if ($null -ne $wantOverrides) {
                $a['overrides'] = @($wantOverrides | ForEach-Object { [pscustomobject]$_ })
            }
            if ($a.Count -gt 0) { $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]$a) -Force }
        }.GetNewClosure()
    }
    function Get-FlatAddresses($Topology) {
        foreach ($vm in $Topology.Vms) {
            $letter = $vm.Name.Substring($vm.Name.Length - 1)
            foreach ($nic in $vm.TestNics) {
                foreach ($a in @($nic.Addresses)) {
                    [pscustomobject]@{
                        Vm = $vm.Name; Letter = $letter; Link = $nic.Link; LinkNumber = [int]$nic.LinkNumber
                        Family = [string]$a.Family; Address = ([string]$a.Address -replace '/\d+$', ''); PrefixLength = [int]$a.PrefixLength
                        Index = [int]$a.Index; Source = [string]$a.Source
                    }
                }
            }
        }
    }
    function Get-Addresses([string]$Letter, [string]$Link, [string]$Family, $Flat) {
        @($Flat | Where-Object { $_.Letter -eq $Letter -and $_.Link -eq $Link -and $_.Family -eq $Family } | Sort-Object Index | ForEach-Object Address)
    }
    # Get-CtsTestAddressPlan is exported (the module exports 69 functions), so this calls it directly; the
    # wrapper keeps one place for the signature. Resolve-CtsLabAddressPlan, Get-CtsDerivedLabAddress and the
    # canonical JSON writer are module-internal and are reached through Invoke-InLab.
    function Invoke-AddressPlan($Definition, $Topology) {
        Get-CtsTestAddressPlan -Definition $Definition -Topology $Topology
    }
    function Invoke-InLab([scriptblock]$Script, [object[]]$Arguments = @()) {
        & (Get-Module CtsReliability) $Script @Arguments
    }
    function Get-ErrorCodes([string]$Message) {
        @([regex]::Matches($Message, 'LAB-ADDR-[A-Z-]+') | ForEach-Object Value | Sort-Object -Unique)
    }
    # Runs every plan-time entry point. Any exception is a rejection; the exact-code assertions in each test
    # then fail for a stray binding or runtime fault, because its message carries no LAB-ADDR code.
    function Get-PlanOutcome($Definition) {
        $outcome = [ordered]@{ Thrown = $false; Message = ''; Topology = $null }
        try {
            $outcome.Topology = Get-CtsLabTopology -Definition $Definition
        } catch {
            $outcome.Thrown = $true; $outcome.Message = $_.Exception.Message
            return [pscustomobject]$outcome
        }
        try {
            $null = Invoke-AddressPlan $Definition $outcome.Topology
        } catch {
            $outcome.Thrown = $true; $outcome.Message = $_.Exception.Message
        }
        return [pscustomobject]$outcome
    }
    function New-LabFile([scriptblock]$Mutate) {
        $definition = $script:LabJson | ConvertFrom-Json
        & $Mutate $definition
        $path = Join-Path $TestDrive ('lab-{0}.json' -f [guid]::NewGuid())
        $definition | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $path -Encoding UTF8
        return $path
    }
}

Describe 'New-CtsTestLab (the 2-VM fixture that replaces reading the default lab)' {
    It 'builds an in-memory definition with the requested VM count, independent of lab.v1.json' {
        $d = New-CtsTestLab -VmCount 2
        $d.vm.count | Should -Be 2
        $t = Get-CtsLabTopology -Definition $d
        @($t.Vms).Count | Should -Be 2
        @($t.Links.Pair) | Should -Be @('AB')
        @($t.Vms | ForEach-Object { $_.TestNics.Count }) | Should -Be @(1, 1)
    }

    It 'returns a fresh deep copy on every call' {
        $first = New-CtsTestLab -VmCount 2
        $first.vm.count = 5
        $first.test.ctsTrafficPort = 1
        $second = New-CtsTestLab -VmCount 2
        $second.vm.count | Should -Be 2
        $second.test.ctsTrafficPort | Should -Be 4444
    }

    It 'populates test.addresses only in memory' {
        $d = New-CtsTestLab -VmCount 3 -Ipv4Count 3 -Ipv6Count 2
        $d.test.addresses.ipv4Count | Should -Be 3
        (New-CtsTestLab -VmCount 3).test.PSObject.Properties['addresses'] | Should -BeNullOrEmpty
        $script:LabJson | Should -Not -Match 'ipv4Count'
    }
}

Describe 'lab.v1.json (checked in)' {
    It 'declares three VMs in the raw file' {
        ($script:LabJson | ConvertFrom-Json).vm.count | Should -Be 3
    }

    It 'loads as three VMs and produces links AB, AC and BC numbered 1, 2, 3 with six test NICs' {
        $d = Get-CtsLabDefinition -LocalPath $script:NoLocal
        $d.vm.count | Should -Be 3
        $t = Get-CtsLabTopology -Definition $d
        @($t.Vms.Name) | Should -Be @('ctsRel-A', 'ctsRel-B', 'ctsRel-C')
        ($t.Links | ForEach-Object { '{0}={1}' -f $_.Pair, $_.Number }) -join ',' | Should -Be 'AB=1,AC=2,BC=3'
        @($t.Vms | ForEach-Object { $_.TestNics }).Count | Should -Be 6
        @($t.Links.SwitchName | Select-Object -Unique).Count | Should -Be 3
    }

    It 'keeps the committed address plan at one IPv4 and one IPv6 address per NIC with no overrides' {
        $a = ($script:LabJson | ConvertFrom-Json).test.PSObject.Properties['addresses']
        if ($a) {
            $a.Value.PSObject.Properties['ipv4Count'].Value | Should -BeIn @($null, 1)
            $a.Value.PSObject.Properties['ipv6Count'].Value | Should -BeIn @($null, 1)
            @($a.Value.PSObject.Properties['overrides'].Value).Count | Should -Be 0
        }
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition (Get-CtsLabDefinition -LocalPath $script:NoLocal)))
        $flat.Count | Should -Be 12
        @($flat | Group-Object { '{0}|{1}' -f $_.Vm, $_.Link } | ForEach-Object Count | Select-Object -Unique) | Should -Be @(2)
    }

    It 'has no alternate lab JSON file anywhere under the Reliability tree' {
        $others = @(Get-ChildItem -LiteralPath $script:ReliabilityRoot -Recurse -File -Filter 'lab*.json' |
                Where-Object { $_.Name -notin @('lab.v1.json', 'lab.local.json') } | ForEach-Object FullName)
        $others | Should -BeNullOrEmpty
    }
}

Describe 'address derivation vectors' {
    It 'derives the N=1 primary addresses for the three-VM lab (links AB=1, AC=2, BC=3)' {
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition (New-AddressLab -VmCount 3)))
        (Get-Addresses 'A' 'AB' 'IPv4' $flat) | Should -Be @('192.168.1.1')
        (Get-Addresses 'A' 'AB' 'IPv6' $flat) | Should -Be @('fd00:1::1')
        (Get-Addresses 'B' 'AB' 'IPv4' $flat) | Should -Be @('192.168.1.2')
        (Get-Addresses 'B' 'AB' 'IPv6' $flat) | Should -Be @('fd00:1::2')
        (Get-Addresses 'A' 'AC' 'IPv4' $flat) | Should -Be @('192.168.2.1')
        (Get-Addresses 'C' 'AC' 'IPv6' $flat) | Should -Be @('fd00:2::3')
        (Get-Addresses 'B' 'BC' 'IPv4' $flat) | Should -Be @('192.168.3.2')
        (Get-Addresses 'C' 'BC' 'IPv4' $flat) | Should -Be @('192.168.3.3')
        (Get-Addresses 'C' 'BC' 'IPv6' $flat) | Should -Be @('fd00:3::3')
        $flat.Count | Should -Be 12
        @($flat | Where-Object Source -ne 'Derived').Count | Should -Be 0
        @($flat | Where-Object Family -eq 'IPv4' | Where-Object PrefixLength -ne 24).Count | Should -Be 0
        @($flat | Where-Object Family -eq 'IPv6' | Where-Object PrefixLength -ne 64).Count | Should -Be 0
    }

    It 'derives N=2 (IPv4 k=1 adds 10 to the host octet, IPv6 k=1 adds the group 1)' {
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition (New-AddressLab -VmCount 3 -Ipv4Count 2 -Ipv6Count 2)))
        (Get-Addresses 'A' 'AB' 'IPv4' $flat) | Should -Be @('192.168.1.1', '192.168.1.11')
        (Get-Addresses 'A' 'AB' 'IPv6' $flat) | Should -Be @('fd00:1::1', 'fd00:1::1:1')
        (Get-Addresses 'B' 'AB' 'IPv4' $flat) | Should -Be @('192.168.1.2', '192.168.1.12')
        (Get-Addresses 'B' 'AB' 'IPv6' $flat) | Should -Be @('fd00:1::2', 'fd00:1::1:2')
        $flat.Count | Should -Be 24
    }

    It 'derives N=3 with the exact documented list' {
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition (New-AddressLab -VmCount 3 -Ipv4Count 3 -Ipv6Count 3)))
        (Get-Addresses 'A' 'AB' 'IPv4' $flat) | Should -Be @('192.168.1.1', '192.168.1.11', '192.168.1.21')
        (Get-Addresses 'A' 'AB' 'IPv6' $flat) | Should -Be @('fd00:1::1', 'fd00:1::1:1', 'fd00:1::2:1')
        (Get-Addresses 'C' 'BC' 'IPv4' $flat) | Should -Be @('192.168.3.3', '192.168.3.13', '192.168.3.23')
        (Get-Addresses 'C' 'BC' 'IPv6' $flat) | Should -Be @('fd00:3::3', 'fd00:3::1:3', 'fd00:3::2:3')
        $flat.Count | Should -Be 36
        (@($flat | Where-Object { $_.Letter -eq 'A' -and $_.Link -eq 'AB' -and $_.Family -eq 'IPv4' } | Sort-Object Index | ForEach-Object Index)) | Should -Be @(0, 1, 2)
    }

    It 'derives the 24/64 limits on a five-VM lab, including the last index of each family' {
        $topology = Get-CtsLabTopology -Definition (New-AddressLab -VmCount 5 -Ipv4Count 24 -Ipv6Count 64)
        $flat = @(Get-FlatAddresses $topology)
        (Get-Addresses 'E' 'DE' 'IPv4' $flat)[23] | Should -Be '192.168.10.235'
        (Get-Addresses 'E' 'DE' 'IPv6' $flat)[23] | Should -Be 'fd00:10::17:5'
        (Get-Addresses 'A' 'AB' 'IPv6' $flat)[63] | Should -Be 'fd00:1::3f:1'
        (Get-Addresses 'A' 'AB' 'IPv4' $flat)[23] | Should -Be '192.168.1.231'
        (Get-Addresses 'A' 'AB' 'IPv4' $flat).Count | Should -Be 24
        (Get-Addresses 'A' 'AB' 'IPv6' $flat).Count | Should -Be 64
        $nicCount = (@($topology.Vms | ForEach-Object { $_.TestNics }).Count)
        $nicCount | Should -Be 20
        $flat.Count | Should -Be (20 * (24 + 64))
    }

    It 'matches the independent reference model for every vm, link, family and index at 24/64' {
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition (New-AddressLab -VmCount 5 -Ipv4Count 24 -Ipv6Count 64)))
        $bad = foreach ($a in $flat) {
            $v = [int][char]$a.Letter - [int][char]'A' + 1
            $expected = Get-RefAddress $a.Family (Get-RefLinkNumber $a.Link) $v $a.Index
            if ($a.Address -ne $expected) { '{0}/{1}/{2}[{3}] got {4} expected {5}' -f $a.Letter, $a.Link, $a.Family, $a.Index, $a.Address, $expected }
        }
        @($bad) | Should -BeNullOrEmpty
    }

    It 'orders each NIC''s addresses by family then index, with contiguous indexes 0..N-1' {
        $topology = Get-CtsLabTopology -Definition (New-AddressLab -VmCount 3 -Ipv4Count 4 -Ipv6Count 3)
        foreach ($vm in $topology.Vms) {
            foreach ($nic in $vm.TestNics) {
                $list = @($nic.Addresses)
                $sorted = @($list | Sort-Object @{ Expression = { $_.Family }; Ascending = $true }, @{ Expression = { [int]$_.Index }; Ascending = $true })
                ($list | ForEach-Object { '{0}:{1}' -f $_.Family, $_.Index }) | Should -Be ($sorted | ForEach-Object { '{0}:{1}' -f $_.Family, $_.Index })
                @($list | Where-Object Family -eq 'IPv4' | ForEach-Object Index) | Should -Be @(0, 1, 2, 3)
                @($list | Where-Object Family -eq 'IPv6' | ForEach-Object Index) | Should -Be @(0, 1, 2)
            }
        }
    }

    It 'lets the plan function agree with the topology addresses' {
        $d = New-AddressLab -VmCount 3 -Ipv4Count 2 -Ipv6Count 2
        $t = Get-CtsLabTopology -Definition $d
        $plan = Invoke-AddressPlan $d $t
        $plan.PSObject.Properties.Name | Should -Contain 'Entries'
        $plan.PSObject.Properties.Name | Should -Contain 'Links'
        $rows = @($plan.Entries)
        $rows.Count | Should -Be 24
        $fromPlan = @($rows | ForEach-Object { ([string]$_.Address -replace '/\d+$', '') } | Sort-Object)
        $fromTopology = @(Get-FlatAddresses $t | ForEach-Object Address | Sort-Object)
        $fromPlan | Should -Be $fromTopology
        @($rows | Where-Object { $_.Source -ne 'Derived' }).Count | Should -Be 0
        @($rows | ForEach-Object { [int]$_.PrefixLength } | Select-Object -Unique | Sort-Object) | Should -Be @(24, 64)
    }

    It 'hashes the canonical JSON of the sorted plan plus the link prefixes' {
        $d = New-AddressLab -VmCount 3 -Ipv4Count 2 -Ipv6Count 2
        $plan = Invoke-AddressPlan $d (Get-CtsLabTopology -Definition $d)
        foreach ($name in 'CanonicalJson', 'AddressPlanSha256', 'Schema') { $plan.PSObject.Properties.Name | Should -Contain $name }
        $expected = Get-CtsTestSha256 ([Text.UTF8Encoding]::new($false).GetBytes([string]$plan.CanonicalJson))
        $plan.AddressPlanSha256 | Should -BeExactly $expected.ToLowerInvariant()
        $json = $plan.CanonicalJson | ConvertFrom-Json
        @($json.addresses).Count | Should -Be 24
        @($json.linkPrefixes | ForEach-Object { '{0}={1}={2}={3}' -f $_.link, $_.number, $_.ipv4Prefix, $_.ipv6Prefix }) |
            Should -Be @('AB=1=192.168.1.0/24=fd00:1::/64', 'AC=2=192.168.2.0/24=fd00:2::/64', 'BC=3=192.168.3.0/24=fd00:3::/64')
        # canonical: no insignificant whitespace, top-level keys in ordinal order, and the schema tag is inside the hashed document (F4)
        $plan.CanonicalJson | Should -Not -Match '[\s]'
        @(([regex]::Matches($plan.CanonicalJson, '^\{"addresses":\[.*\],"linkPrefixes":\[.*\],"schema":"([^"]+)"\}$')).Groups[1].Value) | Should -Be @('ctsReliability.addressPlan/1')
        $json.schema | Should -BeExactly 'ctsReliability.addressPlan/1'
        $plan.Schema | Should -BeExactly $json.schema
        $plan.CanonicalJson | Should -Match '\{"address":"192\.168\.1\.1","family":"IPv4","index":0,"link":"AB","prefixLength":24,"source":"Derived","vm":"A"\}'
        $plan.CanonicalJson | Should -Not -Match '\n'
    }

    It 'binds the hash to the schema tag: the same document without it hashes differently' {
        $plan = Invoke-AddressPlan (New-AddressLab -VmCount 3) $null
        $without = [regex]::Replace($plan.CanonicalJson, ',"schema":"[^"]*"', '')
        $without | Should -Not -BeExactly $plan.CanonicalJson
        (Get-CtsTestSha256 ([Text.UTF8Encoding]::new($false).GetBytes($without))).ToLowerInvariant() | Should -Not -BeExactly $plan.AddressPlanSha256
    }
}

Describe 'no address collides across VMs or links (property)' {
    It 'is unique, in-prefix, unicast and exactly counted for <VmCount> VMs at <V4>/<V6> addresses per NIC' -ForEach @(
        @{ VmCount = 2; V4 = 1; V6 = 1 }, @{ VmCount = 3; V4 = 1; V6 = 1 }, @{ VmCount = 5; V4 = 1; V6 = 1 }
        @{ VmCount = 3; V4 = 3; V6 = 5 }, @{ VmCount = 4; V4 = 10; V6 = 17 }, @{ VmCount = 5; V4 = 24; V6 = 64 }
        @{ VmCount = 2; V4 = 24; V6 = 64 }, @{ VmCount = 5; V4 = 24; V6 = 1 }, @{ VmCount = 5; V4 = 1; V6 = 64 }
    ) {
        $topology = Get-CtsLabTopology -Definition (New-AddressLab -VmCount $VmCount -Ipv4Count $V4 -Ipv6Count $V6)
        $flat = @(Get-FlatAddresses $topology)
        $nics = @($topology.Vms | ForEach-Object { $_.TestNics }).Count
        $nics | Should -Be ($VmCount * ($VmCount - 1))
        $flat.Count | Should -Be ($nics * ($V4 + $V6))

        # every address text is unique lab-wide (case-insensitive, so no near-duplicate IPv6 spellings)
        $dups = @($flat | Group-Object { $_.Address.ToLowerInvariant() } | Where-Object Count -gt 1 | ForEach-Object Name)
        $dups | Should -BeNullOrEmpty
        # ... and unique as parsed addresses
        @($flat | ForEach-Object { [System.Net.IPAddress]::Parse($_.Address).ToString() } | Select-Object -Unique).Count | Should -Be $flat.Count

        $outside = foreach ($a in $flat) { if (-not (Test-InLinkPrefix $a.Family $a.Address $a.LinkNumber)) { '{0} not in link {1}' -f $a.Address, $a.Link } }
        @($outside) | Should -BeNullOrEmpty

        foreach ($a in @($flat | Where-Object Family -eq 'IPv4')) {
            $octet = [int]($a.Address.Split('.')[3])
            $octet | Should -BeGreaterThan 0 -Because $a.Address
            $octet | Should -BeLessThan 255 -Because $a.Address
        }
        # the same link/family has the same address at the same index only for one VM
        $perSlot = @($flat | Group-Object { '{0}|{1}|{2}' -f $_.Link, $_.Family, $_.Index } | Where-Object Count -ne 2)
        $perSlot | Should -BeNullOrEmpty
    }
}

Describe 'scalar topology fields equal address index 0' {
    It 'keeps IPv4Address, IPv6Address, PeerIPv4 and PeerIPv6 equal to index 0 at N=<V4>/<V6>' -ForEach @(
        @{ V4 = 1; V6 = 1 }, @{ V4 = 3; V6 = 3 }, @{ V4 = 24; V6 = 64 }
    ) {
        $topology = Get-CtsLabTopology -Definition (New-AddressLab -VmCount 4 -Ipv4Count $V4 -Ipv6Count $V6)
        foreach ($vm in $topology.Vms) {
            foreach ($nic in $vm.TestNics) {
                $zero4 = @($nic.Addresses | Where-Object { $_.Family -eq 'IPv4' -and [int]$_.Index -eq 0 })
                $zero6 = @($nic.Addresses | Where-Object { $_.Family -eq 'IPv6' -and [int]$_.Index -eq 0 })
                $zero4.Count | Should -Be 1
                $zero6.Count | Should -Be 1
                $nic.IPv4Address | Should -Be ($zero4[0].Address -replace '/\d+$', '')
                $nic.IPv6Address | Should -Be ($zero6[0].Address -replace '/\d+$', '')
                $peerNic = @(($topology.Vms | Where-Object Name -eq $nic.PeerVm).TestNics | Where-Object Link -eq $nic.Link)[0]
                $nic.PeerIPv4 | Should -Be ($peerNic.Addresses | Where-Object { $_.Family -eq 'IPv4' -and [int]$_.Index -eq 0 } | ForEach-Object { $_.Address -replace '/\d+$', '' })
                $nic.PeerIPv6 | Should -Be ($peerNic.Addresses | Where-Object { $_.Family -eq 'IPv6' -and [int]$_.Index -eq 0 } | ForEach-Object { $_.Address -replace '/\d+$', '' })
            }
        }
        # and index 0 is the reference primary, not merely self-consistent
        $a = @($topology.Vms[0].TestNics | Where-Object Link -eq 'AB')[0]
        $a.IPv4Address | Should -Be '192.168.1.1'
        $a.IPv6Address | Should -Be 'fd00:1::1'
        $a.PeerIPv4 | Should -Be '192.168.1.2'
        $a.PeerIPv6 | Should -Be 'fd00:1::2'
    }
}

Describe 'explicit overrides (accepted shapes)' {
    It 'uses the override list as the COMPLETE set for that family and derives the other family' {
        $d = New-AddressLab -VmCount 3 -Ipv4Count 5 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24', '192.168.1.99/24') })
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition $d))
        (Get-Addresses 'A' 'AB' 'IPv4' $flat) | Should -Be @('192.168.1.5', '192.168.1.99')
        @($flat | Where-Object { $_.Letter -eq 'A' -and $_.Link -eq 'AB' -and $_.Family -eq 'IPv4' } | ForEach-Object Source | Select-Object -Unique) | Should -Be @('Explicit')
        (Get-Addresses 'A' 'AB' 'IPv6' $flat) | Should -Be @('fd00:1::1')
        @($flat | Where-Object { $_.Letter -eq 'A' -and $_.Link -eq 'AB' -and $_.Family -eq 'IPv6' } | ForEach-Object Source) | Should -Be @('Derived')
        # the peer and the other link are untouched by the override: ipv4Count 5 still applies to them
        (Get-Addresses 'B' 'AB' 'IPv4' $flat).Count | Should -Be 5
        (Get-Addresses 'A' 'AC' 'IPv4' $flat).Count | Should -Be 5
        @($flat | Where-Object { $_.Letter -eq 'A' -and $_.Link -eq 'AB' -and $_.Family -eq 'IPv4' } | Sort-Object Index | ForEach-Object Index) | Should -Be @(0, 1)
    }

    It 'sets the scalar fields from the explicit index-0 address and accepts the boundary hosts' {
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.254/24', 'fd00:1::ffff/64') })
        $t = Get-CtsLabTopology -Definition $d
        $nic = @($t.Vms[0].TestNics | Where-Object Link -eq 'AB')[0]
        $nic.IPv4Address | Should -Be '192.168.1.254'
        $nic.IPv6Address | Should -Be 'fd00:1::ffff'
        (@(Get-FlatAddresses $t | Where-Object { $_.Letter -eq 'A' -and $_.Link -eq 'AB' } | ForEach-Object Source | Select-Object -Unique)) | Should -Be @('Explicit')
    }

    It 'accepts one entry per (vm, link) for different links and VMs' {
        $d = New-AddressLab -VmCount 3 -Overrides @(
            @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.40/24') }
            @{ vm = 'A'; link = 'AC'; addresses = @('192.168.2.40/24') }
            @{ vm = 'B'; link = 'AB'; addresses = @('192.168.1.41/24') })
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition $d))
        (Get-Addresses 'A' 'AB' 'IPv4' $flat) | Should -Be @('192.168.1.40')
        (Get-Addresses 'A' 'AC' 'IPv4' $flat) | Should -Be @('192.168.2.40')
        (Get-Addresses 'B' 'AB' 'IPv4' $flat) | Should -Be @('192.168.1.41')
        (Get-Addresses 'B' 'BC' 'IPv4' $flat) | Should -Be @('192.168.3.2')
    }
}

Describe 'definition rules (every rule is a plan-time error)' {
    It 'rejects <Rule>' -ForEach $script:RuleCases {
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Overrides $Overrides)
        $outcome.Thrown | Should -BeTrue -Because "'$Rule' must be a definition error"
        foreach ($e in $Expect) { $outcome.Message.Contains("${e}:") | Should -BeTrue -Because "'$Rule' must report exactly '$e' - got: $($outcome.Message)" }
        (Get-ErrorCodes $outcome.Message) | Should -Be @($Expect | ForEach-Object { ($_ -split ' ')[0] } | Sort-Object -Unique) -Because "'$Rule' must report only its own rule: $($outcome.Message)"
        $outcome.Message | Should -Match ([regex]::Escape($Token)) -Because 'the error must name the offending value'
    }

    It 'rejects <Rule>' -ForEach $script:CountCases {
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Raw @{ $Member = $Value })
        $outcome.Thrown | Should -BeTrue -Because "'$Rule' must be a definition error"
        $outcome.Message.Contains("$Code test.addresses.${Member}:") | Should -BeTrue -Because "'$Rule' must report '$Code test.addresses.$Member' - got: $($outcome.Message)"
        (Get-ErrorCodes $outcome.Message) | Should -Be @($Code) -Because $outcome.Message
    }

    It 'reports an undeclared link pair as LAB-ADDR-OVERRIDE-LINK at the offending overrides[n].link' {
        $d = New-AddressLab -VmCount 3 -Overrides @(
            @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24') }
            @{ vm = 'A'; link = 'AZ'; addresses = @('192.168.1.6/24') })
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        $outcome.Message | Should -Match ([regex]::Escape('LAB-ADDR-OVERRIDE-LINK test.addresses.overrides[1].link')) -Because $outcome.Message
        $outcome.Message | Should -Match 'AZ'
        $outcome.Message | Should -Not -Match 'bounds of the array' -Because 'an undeclared link must be a planned error, not a raw runtime fault'
        $outcome.Message | Should -Not -Match 'overrides\[0\]' -Because 'the valid first entry must not be reported'
        $outcome.Message | Should -Not -Match 'LAB-ADDR-OVERRIDE-VM' -Because 'the VM letter A is declared'
    }

    It 'reports a real management overlap as LAB-ADDR-MGMT-OVERLAP at management.subnet: <Case>' -ForEach @(
        @{ Case = 'management inside link 2'; Subnet = '192.168.2.0/24'; Vms = 3; Pairs = @('AC') }
        @{ Case = 'management is a supernet of every link'; Subnet = '192.168.0.0/16'; Vms = 3; Pairs = @('AB', 'AC', 'BC') }
        @{ Case = 'management is a /25 inside link 1'; Subnet = '192.168.1.128/25'; Vms = 2; Pairs = @('AB') }
    ) {
        $d = New-CtsTestLab -VmCount $Vms -Mutate { param($x) $x.management.subnet = $Subnet }.GetNewClosure()
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains('LAB-ADDR-MGMT-OVERLAP management.subnet:') | Should -BeTrue -Because $outcome.Message
        (Get-ErrorCodes $outcome.Message) | Should -Be @('LAB-ADDR-MGMT-OVERLAP') -Because $outcome.Message
        foreach ($pair in $Pairs) { $outcome.Message | Should -Match "Link $pair prefix" -Because 'every overlapped link is named' }
        @([regex]::Matches($outcome.Message, 'LAB-ADDR-MGMT-OVERLAP')).Count | Should -Be $Pairs.Count -Because 'one error per overlapped link, none for the others'
    }

    It 'does not report an overlap for the default management subnet at any VM count' -ForEach @(2, 3, 4, 5) {
        (Get-PlanOutcome (New-CtsTestLab -VmCount $_)).Thrown | Should -BeFalse
    }

    It 'reports an unparsable management subnet as LAB-ADDR-INVALID at management.subnet' {
        $d = New-CtsTestLab -VmCount 3 -Mutate { param($x) $x.management.subnet = 'not-a-cidr' }
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains('LAB-ADDR-INVALID management.subnet:') | Should -BeTrue -Because $outcome.Message
    }

    It 'reports vm.count <Count> as LAB-ADDR-VMCOUNT at vm.count (plan resolver) and refuses it publicly' -ForEach @(
        @{ Count = 0 }, @{ Count = 1 }, @{ Count = 6 }, @{ Count = 99 }, @{ Count = -1 }
    ) {
        $d = New-CtsTestLab -VmCount 3
        $r = Invoke-InLab { param($def, $n) Resolve-CtsLabAddressPlan -Definition $def -VmCount $n } @($d, $Count)
        @($r.Errors).Count | Should -Be 1
        $r.Errors[0].Code | Should -BeExactly 'LAB-ADDR-VMCOUNT'
        $r.Errors[0].Path | Should -BeExactly 'vm.count'
        $r.Plan | Should -BeNullOrEmpty -Because 'a rejected definition must not yield a plan'
        $d.vm.count = $Count
        { Get-CtsTestAddressPlan -Definition $d } | Should -Throw
        { Get-CtsLabTopology -Definition $d } | Should -Throw
    }

    It 'accepts every vm.count from 2 through 5 in the plan resolver' -ForEach @(2, 3, 4, 5) {
        $r = Invoke-InLab { param($def, $n) Resolve-CtsLabAddressPlan -Definition $def -VmCount $n } @((New-CtsTestLab -VmCount 3), $_)
        @($r.Errors).Count | Should -Be 0
        @($r.Plan.Links).Count | Should -Be ($_ * ($_ - 1) / 2)
    }

    It 'enforces the test prefix lengths exactly: <Name>' -ForEach @(
        @{ Name = 'ipv4Prefix 25'; Member = 'ipv4Prefix'; Value = 25 }
        @{ Name = 'ipv4Prefix as "24" plus a trailing newline'; Member = 'ipv4Prefix'; Value = "24`n" }
        @{ Name = 'ipv6Prefix 48'; Member = 'ipv6Prefix'; Value = 48 }
        @{ Name = 'ipv6Prefix as "64" plus a trailing newline'; Member = 'ipv6Prefix'; Value = "64`n" }
        @{ Name = 'ipv6Prefix as "064"'; Member = 'ipv6Prefix'; Value = '064' }
        @{ Name = 'ipv6Prefix as " 64"'; Member = 'ipv6Prefix'; Value = ' 64' }
    ) {
        $d = New-CtsTestLab -VmCount 3 -Mutate { param($x) $x.test.$Member = $Value }.GetNewClosure()
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains("LAB-ADDR-PREFIX test.${Member}:") | Should -BeTrue -Because $outcome.Message
        (Get-ErrorCodes $outcome.Message) | Should -Be @('LAB-ADDR-PREFIX') -Because $outcome.Message
    }

    It 'accepts the test prefix lengths 24 and 64 as numbers and as plain digit strings' {
        foreach ($pair in @(@(24, 64), @('24', '64'))) {
            $d = New-CtsTestLab -VmCount 3 -Mutate { param($x) $x.test.ipv4Prefix = $pair[0]; $x.test.ipv6Prefix = $pair[1] }.GetNewClosure()
            (Get-PlanOutcome $d).Thrown | Should -BeFalse
        }
    }

    It 'rejects explicit lists over the family limit with LAB-ADDR-COUNT-RANGE at overrides[0].addresses: <Family> <Size>' -ForEach @(
        @{ Family = 'IPv4'; Size = 25 }, @{ Family = 'IPv6'; Size = 65 }
    ) {
        $list = if ($Family -eq 'IPv4') { @(100..(99 + $Size) | ForEach-Object { "192.168.1.$_/24" }) } else { @(1..$Size | ForEach-Object { 'fd00:1::{0:x}/64' -f (0x100 + $_) }) }
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = $list }))
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains('LAB-ADDR-COUNT-RANGE test.addresses.overrides[0].addresses:') | Should -BeTrue -Because $outcome.Message
        (Get-ErrorCodes $outcome.Message) | Should -Be @('LAB-ADDR-COUNT-RANGE') -Because $outcome.Message
    }

    It 'accepts explicit lists exactly at the limit (24 IPv4, 64 IPv6) and keeps every entry as Explicit' {
        $v4 = @(100..123 | ForEach-Object { "192.168.1.$_/24" })
        $v6 = @(1..64 | ForEach-Object { 'fd00:1::{0:x}/64' -f (0x100 + $_) })
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = ($v4 + $v6) })
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition $d))
        (Get-Addresses 'A' 'AB' 'IPv4' $flat).Count | Should -Be 24
        (Get-Addresses 'A' 'AB' 'IPv6' $flat).Count | Should -Be 64
        @($flat | Where-Object { $_.Letter -eq 'A' -and $_.Link -eq 'AB' } | ForEach-Object Source | Select-Object -Unique) | Should -Be @('Explicit')
    }

    It 'rejects a non-array overrides member (<Case>) as LAB-ADDR-TYPE at test.addresses.overrides' -ForEach @(
        @{ Case = 'a string'; Value = 'x' }, @{ Case = 'a number'; Value = 5 }, @{ Case = 'an object'; Value = ([pscustomobject]@{ vm = 'A' }) }, @{ Case = 'null'; Value = $null }
    ) {
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Raw @{ overrides = $Value })
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains('LAB-ADDR-TYPE test.addresses.overrides:') | Should -BeTrue -Because $outcome.Message
        (Get-ErrorCodes $outcome.Message) | Should -Be @('LAB-ADDR-TYPE') -Because $outcome.Message
    }

    It 'rejects a non-object override entry as LAB-ADDR-TYPE at test.addresses.overrides[0]' {
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Raw @{ overrides = @('A:AB:192.168.1.5/24') })
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains('LAB-ADDR-TYPE test.addresses.overrides[0]:') | Should -BeTrue -Because $outcome.Message
    }

    It 'rejects test.addresses that is not an object as LAB-ADDR-TYPE at test.addresses' {
        $d = New-CtsTestLab -VmCount 3 -Mutate { param($x) $x.test | Add-Member -NotePropertyName addresses -NotePropertyValue 'x' -Force }
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains('LAB-ADDR-TYPE test.addresses:') | Should -BeTrue -Because $outcome.Message
    }

    It 'rejects unknown members as LAB-ADDR-UNKNOWN-MEMBER at the member path: <Case>' -ForEach @(
        @{ Case = 'in test.addresses'; Raw = @{ ipv5Count = 1 }; Path = 'test.addresses.ipv5Count' }
        @{ Case = 'with the wrong case in test.addresses'; Raw = @{ Ipv4Count = 1 }; Path = 'test.addresses.Ipv4Count' }
        @{ Case = 'in an override entry'; Raw = @{ overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24'); note = 'x' }) }; Path = 'test.addresses.overrides[0].note' }
    ) {
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Raw $Raw)
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains("LAB-ADDR-UNKNOWN-MEMBER ${Path}:") | Should -BeTrue -Because $outcome.Message
    }

    It 'reports a second override''s problem at its own index (overrides[1]), not at the valid first entry' {
        $d = New-AddressLab -VmCount 3 -Overrides @(
            @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24') }
            @{ vm = 'B'; link = 'AB'; addresses = @('192.168.1.6/24', '192.168.9.9/24') })
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        $outcome.Message.Contains('LAB-ADDR-OUTSIDE-LINK test.addresses.overrides[1].addresses[1]:') | Should -BeTrue -Because $outcome.Message
        $outcome.Message | Should -Not -Match 'overrides\[0\]'
    }

    It 'accepts the control for every shape above (valid values do not throw)' {
        foreach ($case in @(
                @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24') }
                @{ vm = 'A'; link = 'AB'; addresses = @('fd00:1::5/64') }
                @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24', '192.168.1.6/24', 'fd00:1::5/64') }
                @{ vm = 'B'; link = 'BC'; addresses = @('192.168.3.200/24') })) {
            $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Overrides @($case))
            $outcome.Thrown | Should -BeFalse -Because $outcome.Message
        }
        foreach ($pair in @(@(1, 1), @(24, 64), @(24, 1), @(1, 64))) {
            (Get-PlanOutcome (New-AddressLab -VmCount 3 -Ipv4Count $pair[0] -Ipv6Count $pair[1])).Thrown | Should -BeFalse
        }
    }

    It 'rejects every error together rather than only the first' {
        $d = New-AddressLab -VmCount 3 -Overrides @(
            @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/25') }
            @{ vm = 'Z'; link = 'AB'; addresses = @('192.168.1.6/24') })
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        $outcome.Message | Should -Match '192\.168\.1\.5/25'
        $outcome.Message | Should -Match 'Z'
    }
}

Describe 'file reader cap (scalar 64; per-family limits 24 IPv4 / 64 IPv6)' {
    It 'loads <Case> and derives the requested counts' -ForEach @(
        @{ Case = 'ipv4Count 2'; Addresses = @{ ipv4Count = 2 }; V4 = 2; V6 = 1 }
        @{ Case = 'ipv6Count 2'; Addresses = @{ ipv6Count = 2 }; V4 = 1; V6 = 2 }
        @{ Case = 'ipv4Count 24 and ipv6Count 64'; Addresses = @{ ipv4Count = 24; ipv6Count = 64 }; V4 = 24; V6 = 64 }
    ) {
        $path = New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]$Addresses) -Force }
        $definition = Get-CtsLabDefinition -Path $path -LocalPath $script:NoLocal
        $nic = (Get-CtsLabTopology -Definition $definition).Vms[0].TestNics[0]
        @($nic.Addresses | Where-Object Family -ceq 'IPv4').Count | Should -Be $V4
        @($nic.Addresses | Where-Object Family -ceq 'IPv6').Count | Should -Be $V6
    }

    It 'loads a valid explicit override (the reader no longer refuses overrides)' {
        $path = New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]@{ overrides = @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24') }) }) -Force }
        $definition = Get-CtsLabDefinition -Path $path -LocalPath $script:NoLocal
        $nic = (Get-CtsLabTopology -Definition $definition).Vms[0].TestNics | Where-Object Link -ceq 'AB' | Select-Object -First 1
        @($nic.Addresses | Where-Object Family -ceq 'IPv4' | ForEach-Object Address) | Should -Be @('192.168.1.5')
    }

    It 'refuses <Case> with LAB-ADDR-COUNT-RANGE at the count' -ForEach @(
        @{ Case = 'ipv4Count 25'; Addresses = @{ ipv4Count = 25 }; Paths = @('test.addresses.ipv4Count') }
        @{ Case = 'ipv6Count 65'; Addresses = @{ ipv6Count = 65 }; Paths = @('test.addresses.ipv6Count') }
        @{ Case = 'ipv4Count 64 (the scalar cap, above the IPv4 limit)'; Addresses = @{ ipv4Count = 64 }; Paths = @('test.addresses.ipv4Count') }
    ) {
        $path = New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]$Addresses) -Force }
        $message = try { $null = Get-CtsLabDefinition -Path $path -LocalPath $script:NoLocal; '' } catch { $_.Exception.Message }
        $message | Should -Not -BeNullOrEmpty -Because "$Case must not load"
        foreach ($p in $Paths) { $message.Contains("LAB-ADDR-COUNT-RANGE ${p}:") | Should -BeTrue -Because "expected LAB-ADDR-COUNT-RANGE at $p - got: $message" }
    }

    It 'does not refuse a count of exactly the scalar cap (64) with LAB-ADDR-NOTENABLED' {
        $path = New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]@{ ipv4Count = 64 }) -Force }
        $message = try { $null = Get-CtsLabDefinition -Path $path -LocalPath $script:NoLocal; '' } catch { $_.Exception.Message }
        $message | Should -Not -Match 'LAB-ADDR-NOTENABLED'
    }

    It 'the scalar cap helper reports nothing for <Case>: a count above its family limit is only LAB-ADDR-COUNT-RANGE' -ForEach @(
        @{ Case = 'ipv4Count 65 and ipv6Count 64'; V4 = 65; V6 = 64 }
        @{ Case = 'ipv4Count 25 and ipv6Count 65'; V4 = 25; V6 = 65 }
        @{ Case = 'ipv4Count 100 and ipv6Count 1000'; V4 = 100; V6 = 1000 }
    ) {
        $codes = Invoke-InLab {
            param($a, $b)
            $d = [pscustomobject]@{ test = [pscustomobject]@{ addresses = [pscustomobject]@{ ipv4Count = $a; ipv6Count = $b } } }
            @(Get-CtsLabAddressCapErrors -Definition $d | ForEach-Object { "$($_.Code) $($_.Path)" })
        } @($V4, $V6)
        @($codes).Count | Should -Be 0
    }

    It 'reports ipv6Count 65 once, as LAB-ADDR-COUNT-RANGE, with no LAB-ADDR-NOTENABLED' {
        $path = New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]@{ ipv6Count = 65 }) -Force }
        $message = try { $null = Get-CtsLabDefinition -Path $path -LocalPath $script:NoLocal; '' } catch { $_.Exception.Message }
        $message.Contains('LAB-ADDR-COUNT-RANGE test.addresses.ipv6Count:') | Should -BeTrue -Because $message
        $message | Should -Not -Match 'LAB-ADDR-NOTENABLED'
        ([regex]::Matches($message, 'LAB-ADDR-[A-Z-]+ test\.addresses\.ipv6Count')).Count | Should -Be 1
    }

    It 'allows a 1/1 plan with no overrides to load (the cap is a ceiling, not a ban)' {
        $path = New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]@{ ipv4Count = 1; ipv6Count = 1; overrides = @() }) -Force }
        (Get-CtsLabDefinition -Path $path -LocalPath $script:NoLocal).vm.count | Should -Be 3
    }

    It 'applies the same limits to settings arriving through the local override file' {
        $local = Join-Path $TestDrive 'addr.local.json'
        '{ "test": { "addresses": { "ipv4Count": 3 } } }' | Set-Content -LiteralPath $local
        $nic = (Get-CtsLabTopology -Definition (Get-CtsLabDefinition -LocalPath $local)).Vms[0].TestNics[0]
        @($nic.Addresses | Where-Object Family -ceq 'IPv4').Count | Should -Be 3
        '{ "test": { "addresses": { "ipv4Count": 25 } } }' | Set-Content -LiteralPath $local
        $message = try { $null = Get-CtsLabDefinition -LocalPath $local; '' } catch { $_.Exception.Message }
        $message.Contains('LAB-ADDR-COUNT-RANGE test.addresses.ipv4Count:') | Should -BeTrue -Because $message
    }
    It 'refuses an invalid count in the file with the exact code, whatever the cap: <Name>' -ForEach @(
        @{ Name = 'a string count'; Value = '"2"'; Code = 'LAB-ADDR-TYPE' }, @{ Name = 'zero'; Value = '0'; Code = 'LAB-ADDR-COUNT-RANGE' }, @{ Name = 'a float'; Value = '1.5'; Code = 'LAB-ADDR-TYPE' }
        @{ Name = 'an overflow'; Value = '25'; Code = 'LAB-ADDR-COUNT-RANGE' }, @{ Name = 'a negative'; Value = '-1'; Code = 'LAB-ADDR-COUNT-RANGE' }, @{ Name = 'a bool'; Value = 'true'; Code = 'LAB-ADDR-TYPE' }
    ) {
        $path = Join-Path $TestDrive ('raw-{0}.json' -f [guid]::NewGuid())
        $script:LabJson.Replace('"ctsTrafficPort": 4444', '"ctsTrafficPort": 4444, "addresses": { "ipv4Count": ' + $Value + ' }') | Set-Content -LiteralPath $path
        ($script:LabJson -match 'ctsTrafficPort": 4444') | Should -BeTrue
        $message = try { $null = Get-CtsLabDefinition -Path $path -LocalPath $script:NoLocal; '' } catch { $_.Exception.Message }
        $message.Contains("$Code test.addresses.ipv4Count:") | Should -BeTrue -Because "expected $Code - got: $message"
    }

    It 'refuses an unknown member under test.addresses with LAB-ADDR-UNKNOWN-MEMBER at the member' {
        $path = New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]@{ ipv5Count = 1 }) -Force }
        $message = try { $null = Get-CtsLabDefinition -Path $path -LocalPath $script:NoLocal; '' } catch { $_.Exception.Message }
        $message.Contains('LAB-ADDR-UNKNOWN-MEMBER test.addresses.ipv5Count:') | Should -BeTrue -Because $message
    }

    It 'loads an explicit 1/1 plan and an empty addresses object identically to an absent one' {
        $absent = Get-CtsLabDefinition -LocalPath $script:NoLocal
        $explicit = Get-CtsLabDefinition -Path (New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]@{ ipv4Count = 1; ipv6Count = 1 }) -Force }) -LocalPath $script:NoLocal
        $empty = Get-CtsLabDefinition -Path (New-LabFile { param($d) $d.test | Add-Member -NotePropertyName addresses -NotePropertyValue ([pscustomobject]@{}) -Force }) -LocalPath $script:NoLocal
        $reference = Get-CtsLabTopology -Definition $absent | ConvertTo-Json -Depth 20
        (Get-CtsLabTopology -Definition $explicit | ConvertTo-Json -Depth 20) | Should -Be $reference
        (Get-CtsLabTopology -Definition $empty | ConvertTo-Json -Depth 20) | Should -Be $reference
        @(Get-FlatAddresses (Get-CtsLabTopology -Definition $explicit)).Count | Should -Be 12
    }
}

Describe 'addressPlanSha256' {
    BeforeAll {
        $script:Base = New-AddressLab -VmCount 3
        $script:BaseTopology = Get-CtsLabTopology -Definition $script:Base
        $script:BasePlan = Invoke-AddressPlan $script:Base $script:BaseTopology
        $script:BaseSha = $script:BasePlan.AddressPlanSha256
    }

    It 'is exposed on the plan and on the topology and is 64 lower-case hex characters' {
        $script:BasePlan.PSObject.Properties.Name | Should -Contain 'AddressPlanSha256'
        $script:BaseTopology.PSObject.Properties.Name | Should -Contain 'AddressPlanSha256'
        $script:BaseSha | Should -Match '^[0-9a-f]{64}$'
        $script:BaseTopology.AddressPlanSha256 | Should -BeExactly $script:BaseSha
    }

    # Golden values were computed independently (Python, from the section 4 derivation and the canonical JSON rules:
    # ordinal key order, no whitespace, UTF-8 without BOM, schema tag inside the document), not by this code.
    It 'matches the golden SHA-256 for <Case>' -ForEach @(
        @{ Case = 'the default 3-VM lab (1 IPv4 + 1 IPv6 per NIC)'; Build = { New-AddressLab -VmCount 3 }; Sha = '55b936b31f7db95d2cecd6e802f96a130a8b2f883abb7654f7edf400dd512d51' }
        @{ Case = 'a 2-VM lab with 2 IPv4 and 3 IPv6 per NIC'; Build = { New-AddressLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 3 }; Sha = '4fd8cdfb987b32e0b89ae26f7bc56e347112a48563be4c0bc06875007a7aae88' }
        @{ Case = 'a 5-VM lab at the 24/64 limits'; Build = { New-AddressLab -VmCount 5 -Ipv4Count 24 -Ipv6Count 64 }; Sha = '54ec846bd12fcee883387300b15062849335a40c0e2f6965b113b2183180b29b' }
        @{ Case = 'a 3-VM lab with explicit lists given out of order'; Build = { New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.100/24', '192.168.1.20/24', 'fd00:1::10/64', 'fd00:1::9/64') }) }; Sha = '05e750b707efbb2e4968f9a05137f207f80d4ba9267db86416e448995040bcec' }
    ) {
        $d = & $Build
        $t = Get-CtsLabTopology -Definition $d
        (Invoke-AddressPlan $d $t).AddressPlanSha256 | Should -BeExactly $Sha
        $t.AddressPlanSha256 | Should -BeExactly $Sha
    }

    It 'is deterministic for the same plan' {
        $again = New-AddressLab -VmCount 3
        (Invoke-AddressPlan $again (Get-CtsLabTopology -Definition $again)).AddressPlanSha256 | Should -BeExactly $script:BaseSha
    }

    It 'changes when a count, the VM set or an override changes' {
        $variants = @(
            (New-AddressLab -VmCount 3 -Ipv4Count 2),
            (New-AddressLab -VmCount 3 -Ipv6Count 2),
            (New-AddressLab -VmCount 4),
            (New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.50/24') })),
            (New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.51/24') })))
        $hashes = @($variants | ForEach-Object { (Invoke-AddressPlan $_ (Get-CtsLabTopology -Definition $_)).AddressPlanSha256 })
        @($hashes + $script:BaseSha | Select-Object -Unique).Count | Should -Be ($variants.Count + 1)
    }

    It 'does not depend on the order of override entries or of the addresses inside a list' {
        $one = @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.50/24', '192.168.1.60/24') }
        $two = @{ vm = 'B'; link = 'BC'; addresses = @('192.168.3.60/24') }
        $oneReversed = @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.60/24', '192.168.1.50/24') }
        $x = New-AddressLab -VmCount 3 -Overrides @($one, $two)
        $y = New-AddressLab -VmCount 3 -Overrides @($two, $oneReversed)
        $px = Invoke-AddressPlan $x (Get-CtsLabTopology -Definition $x)
        $py = Invoke-AddressPlan $y (Get-CtsLabTopology -Definition $y)
        $py.AddressPlanSha256 | Should -BeExactly $px.AddressPlanSha256
        $py.CanonicalJson | Should -BeExactly $px.CanonicalJson
    }
}

Describe 'explicit address index order (ascending unsigned bytes)' {
    It 'gives index 0 to the lowest address: IPv4 <Given> becomes <Sorted>' -ForEach @(
        @{ Given = @('192.168.1.99/24', '192.168.1.5/24'); Sorted = @('192.168.1.5', '192.168.1.99') }
        @{ Given = @('192.168.1.100/24', '192.168.1.20/24'); Sorted = @('192.168.1.20', '192.168.1.100') }
        @{ Given = @('192.168.1.5/24', '192.168.1.99/24'); Sorted = @('192.168.1.5', '192.168.1.99') }
    ) {
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = $Given })
        $t = Get-CtsLabTopology -Definition $d
        $nic = @($t.Vms[0].TestNics | Where-Object Link -eq 'AB')[0]
        @($nic.Addresses | Where-Object Family -eq 'IPv4' | Sort-Object { [int]$_.Index } | ForEach-Object { $_.Address -replace '/\d+$', '' }) | Should -Be $Sorted
        @($nic.Addresses | Where-Object Family -eq 'IPv4' | Sort-Object { [int]$_.Index } | ForEach-Object { [int]$_.Index }) | Should -Be @(0, 1)
        $nic.IPv4Address | Should -Be $Sorted[0] -Because 'the scalar field is address index 0'
        $peer = @($t.Vms[1].TestNics | Where-Object Link -eq 'AB')[0]
        $peer.IPv4Address | Should -Be '192.168.1.2' -Because 'the peer keeps its derived primary'
        $nic.PeerIPv4 | Should -Be '192.168.1.2'
        $peer.PeerIPv4 | Should -Be $Sorted[0] -Because 'B''s peer scalar is index 0 of A'
    }

    It 'orders IPv6 by bytes, not by text: fd00:1::10 sorts after fd00:1::9' {
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('fd00:1::10/64', 'fd00:1::9/64') })
        $flat = @(Get-FlatAddresses (Get-CtsLabTopology -Definition $d))
        (Get-Addresses 'A' 'AB' 'IPv6' $flat) | Should -Be @('fd00:1::9', 'fd00:1::10')
        $nic = @((Get-CtsLabTopology -Definition $d).Vms[0].TestNics | Where-Object Link -eq 'AB')[0]
        $nic.IPv6Address | Should -Be 'fd00:1::9'
    }

    It 'gives the same plan (entries and hash) for any permutation of one list' {
        $a = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.7/24', '192.168.1.3/24', '192.168.1.200/24') })
        $b = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.200/24', '192.168.1.7/24', '192.168.1.3/24') })
        $pa = Invoke-AddressPlan $a (Get-CtsLabTopology -Definition $a)
        $pb = Invoke-AddressPlan $b (Get-CtsLabTopology -Definition $b)
        $pa.AddressPlanSha256 | Should -BeExactly $pb.AddressPlanSha256
        (Get-Addresses 'A' 'AB' 'IPv4' @(Get-FlatAddresses (Get-CtsLabTopology -Definition $a))) | Should -Be @('192.168.1.3', '192.168.1.7', '192.168.1.200')
    }
}

Describe 'plan API shape' {
    It 'returns Entries, Links, CanonicalJson and AddressPlanSha256 with the documented members' {
        $d = New-AddressLab -VmCount 3 -Ipv4Count 2 -Ipv6Count 2
        $plan = Invoke-AddressPlan $d (Get-CtsLabTopology -Definition $d)
        foreach ($name in 'Entries', 'Links', 'CanonicalJson', 'AddressPlanSha256', 'Schema') { $plan.PSObject.Properties.Name | Should -Contain $name }
        @($plan.Entries).Count | Should -Be 24
        foreach ($name in 'Vm', 'Link', 'LinkNumber', 'Family', 'Address', 'PrefixLength', 'Index', 'Source') { $plan.Entries[0].PSObject.Properties.Name | Should -Contain $name }
        ($plan.Links | ForEach-Object { '{0}={1}={2}={3}' -f $_.Pair, $_.Number, $_.IPv4Prefix, $_.IPv6Prefix }) -join ',' |
            Should -Be 'AB=1=192.168.1.0/24=fd00:1::/64,AC=2=192.168.2.0/24=fd00:2::/64,BC=3=192.168.3.0/24=fd00:3::/64'
        # sorted by Vm, Link, Family, Index (ordinal)
        $keys = @($plan.Entries | ForEach-Object { '{0}|{1}|{2}|{3:D3}' -f $_.Vm, $_.Link, $_.Family, $_.Index })
        $keys | Should -Be @($keys | Sort-Object { $_ } -CaseSensitive)
        $keys[0] | Should -Be 'A|AB|IPv4|000'
    }

    It 'returns the same hash through the topology and the plan for explicit and derived plans' -ForEach @(
        @{ V = 2 }, @{ V = 4 }
    ) {
        $d = New-AddressLab -VmCount $V -Ipv4Count 3
        $t = Get-CtsLabTopology -Definition $d
        $t.AddressPlanSha256 | Should -BeExactly (Invoke-AddressPlan $d $t).AddressPlanSha256
        $t.AddressPlanSha256 | Should -Match '^[0-9a-f]{64}$'
    }
}

Describe 'derived-address overflow (LAB-ADDR-OVERFLOW)' {
    It 'returns the derived address at the documented edge: <Family> link <Link> vm <Vm> index <Index> = <Expected>' -ForEach @(
        @{ Family = 'IPv4'; Link = 1; Vm = 1; Index = 0; Expected = '192.168.1.1' }
        @{ Family = 'IPv4'; Link = 1; Vm = 4; Index = 25; Expected = '192.168.1.254' }
        @{ Family = 'IPv4'; Link = 10; Vm = 5; Index = 24; Expected = '192.168.10.245' }
        @{ Family = 'IPv6'; Link = 1; Vm = 1; Index = 0; Expected = 'fd00:1::1' }
        @{ Family = 'IPv6'; Link = 1; Vm = 1; Index = 0xFFFF; Expected = 'fd00:1::ffff:1' }
        @{ Family = 'IPv6'; Link = 3; Vm = 3; Index = 63; Expected = 'fd00:3::3f:3' }
    ) {
        $got = Invoke-InLab { param($f, $l, $v, $i) Get-CtsDerivedLabAddress -Family $f -LinkNumber $l -VmNumber $v -Index $i } @($Family, $Link, $Vm, $Index)
        $got | Should -BeExactly $Expected
    }

    It 'returns null when the index leaves the link prefix: <Family> link <Link> vm <Vm> index <Index>' -ForEach @(
        @{ Family = 'IPv4'; Link = 1; Vm = 5; Index = 25 }
        @{ Family = 'IPv4'; Link = 1; Vm = 1; Index = 26 }
        @{ Family = 'IPv4'; Link = 1; Vm = 1; Index = 1000 }
        @{ Family = 'IPv4'; Link = 1; Vm = 1; Index = -1 }
        @{ Family = 'IPv6'; Link = 1; Vm = 1; Index = 0x10000 }
        @{ Family = 'IPv6'; Link = 1; Vm = 1; Index = 100000 }
        @{ Family = 'IPv6'; Link = 1; Vm = 1; Index = -1 }
    ) {
        $got = Invoke-InLab { param($f, $l, $v, $i) Get-CtsDerivedLabAddress -Family $f -LinkNumber $l -VmNumber $v -Index $i } @($Family, $Link, $Vm, $Index)
        $got | Should -BeNullOrEmpty -Because 'an index outside the prefix must never wrap into another address'
    }

    It 'turns a null derived address into LAB-ADDR-OVERFLOW at test.addresses.<family>Count and yields no plan' -ForEach @(
        @{ Family = 'IPv4'; Member = 'ipv4Count'; Count = 5 }
        @{ Family = 'IPv6'; Member = 'ipv6Count'; Count = 4 }
    ) {
        # The 24/64 limits can never overflow, so the branch is reached by making the derivation report
        # "outside the prefix" from index 3 on; the resolver must then fail closed.
        $d = New-AddressLab -VmCount 3 -Raw @{ $Member = $Count }
        # Pester has no fall-through to the real command, so the default mock re-implements the section 4 formula;
        # the filtered mock (declared after it, so it wins) reports overflow for this family from index 3 on.
        Mock -ModuleName CtsReliability Get-CtsDerivedLabAddress {
            if ($Family -eq 'IPv4') { '192.168.{0}.{1}' -f $LinkNumber, ($VmNumber + 10 * $Index) }
            elseif ($Index -eq 0) { 'fd00:{0}::{1}' -f $LinkNumber, $VmNumber }
            else { 'fd00:{0}::{1}:{2}' -f $LinkNumber, $Index.ToString('x'), $VmNumber }
        }
        $filter = [scriptblock]::Create("`$Family -eq '$Family' -and `$Index -ge 3")
        Mock -ModuleName CtsReliability Get-CtsDerivedLabAddress { $null } -ParameterFilter $filter
        $r = Invoke-InLab { param($def) Resolve-CtsLabAddressPlan -Definition $def -VmCount 3 } @($d)
        $r.Plan | Should -BeNullOrEmpty
        @($r.Errors).Count | Should -Be 6 -Because 'one overflow per test NIC (3 VMs have 6 NICs); the loop stops each NIC at its first overflow'
        @($r.Errors | ForEach-Object Code | Select-Object -Unique) | Should -Be @('LAB-ADDR-OVERFLOW')
        @($r.Errors | ForEach-Object Path | Select-Object -Unique) | Should -Be @("test.addresses.$Member")
        $r.Errors[0].Message | Should -Match 'index 3 for vm A on link AB'
        $thrown = try { $null = Get-CtsTestAddressPlan -Definition $d; $null } catch { $_.Exception }
        $thrown | Should -Not -BeNullOrEmpty
        $thrown.Data['Codes'] | Should -Contain 'LAB-ADDR-OVERFLOW'
        $thrown.Message.Contains("LAB-ADDR-OVERFLOW test.addresses.${Member}:") | Should -BeTrue
    }

    It 'does not overflow when the derivation stays inside the prefix (control for the mocked case)' {
        $d = New-AddressLab -VmCount 3 -Ipv4Count 5 -Ipv6Count 4
        $r = Invoke-InLab { param($def) Resolve-CtsLabAddressPlan -Definition $def -VmCount 3 } @($d)
        @($r.Errors).Count | Should -Be 0
        $r.Plan | Should -Not -BeNullOrEmpty
    }
}

Describe 'canonical JSON used for the address plan hash' {
    BeforeAll {
        function ConvertTo-LabCanon($Value) { Invoke-InLab { param($v) ConvertTo-CtsCanonicalJson $v } @(, $Value) }
    }

    It 'writes ordinal key order, no whitespace, minimal escapes and raw non-ASCII' {
        $dict = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $dict['b'] = 1; $dict['a'] = @(1, 2); $dict['_'] = 'x'; $dict['Z'] = $null; $dict['C'] = $true
        ConvertTo-LabCanon $dict | Should -BeExactly '{"C":true,"Z":null,"_":"x","a":[1,2],"b":1}'
        $text = 'q"b\c' + [char]10 + [char]9 + [char]1 + 'd é €'
        ConvertTo-LabCanon ([pscustomobject]@{ s = $text }) | Should -BeExactly ('{"s":"q\"b\\c\u000a\u0009\u0001d é €"}')
        ConvertTo-LabCanon (@{ n = 12345678901; neg = -7; z = 0 }) | Should -BeExactly '{"n":12345678901,"neg":-7,"z":0}'
    }

    It 'refuses a value with no canonical form: <Name>' -ForEach @(
        @{ Name = 'a double'; Make = { 1.5 } }
        @{ Name = 'a decimal'; Make = { [decimal]1.5 } }
        @{ Name = 'a datetime'; Make = { [datetime]'2020-01-01' } }
        @{ Name = 'a double inside an object'; Make = { [pscustomobject]@{ x = 2.0 } } }
    ) {
        $value = & $Make
        { ConvertTo-LabCanon $value } | Should -Throw
    }

    It 'refuses object keys that differ only by case (F3): <Name>' -ForEach @(
        @{ Name = 'a case-sensitive ordered dictionary'; Make = { $o = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal); $o['a'] = 1; $o['A'] = 2; $o } }
        @{ Name = 'a case-sensitive dictionary'; Make = { $x = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal); $x['id'] = 1; $x['ID'] = 2; $x } }
        @{ Name = 'a nested object'; Make = { $x = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal); $x['k'] = 1; $x['K'] = 2; @{ outer = @($x) } } }
    ) {
        $value = & $Make
        $message = try { $null = ConvertTo-LabCanon $value; '' } catch { $_.Exception.Message }
        $message | Should -Match 'differ only by case' -Because 'two keys that case-fold alike have no canonical JSON form'
    }

    It 'accepts keys that differ in more than case (control for the case-collision refusal)' {
        ConvertTo-LabCanon ([pscustomobject]@{ a = 1; ab = 2 }) | Should -BeExactly '{"a":1,"ab":2}'
    }

    It 'refuses a lone surrogate in a string or a key (F3): <Name>' -ForEach @(
        @{ Name = 'lone high surrogate'; Text = "a$([char]0xD800)b" }
        @{ Name = 'lone low surrogate'; Text = "a$([char]0xDC00)b" }
        @{ Name = 'reversed pair'; Text = "$([char]0xDC00)$([char]0xD800)" }
        @{ Name = 'trailing high surrogate'; Text = "a$([char]0xD83D)" }
    ) {
        { ConvertTo-LabCanon $Text } | Should -Throw -ExpectedMessage '*unpaired*surrogate*'
        { ConvertTo-LabCanon @($Text) } | Should -Throw -ExpectedMessage '*unpaired*surrogate*'
        $dict = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $dict[$Text] = 1
        { ConvertTo-LabCanon $dict } | Should -Throw -ExpectedMessage '*unpaired*surrogate*'
    }

    It 'keeps a valid surrogate pair as one raw character' {
        $emoji = [string]::new(@([char]0xD83D, [char]0xDE00))
        ConvertTo-LabCanon $emoji | Should -BeExactly ('"' + $emoji + '"')
    }
}

Describe 'operator-supplied values in error messages (F5: control characters escaped, long values truncated)' {
    It 'escapes control characters and keeps printable text: <Name>' -ForEach @(
        @{ Name = 'CR LF'; Value = "a`r`nb"; Expected = 'a\u000d\u000ab' }
        @{ Name = 'ESC'; Value = "a$([char]27)[31mb"; Expected = 'a\u001b[31mb' }
        @{ Name = 'NUL and TAB'; Value = "a$([char]0)$([char]9)b"; Expected = 'a\u0000\u0009b' }
        @{ Name = 'DEL'; Value = "a$([char]0x7f)b"; Expected = 'a\u007fb' }
        @{ Name = 'a C1 control (NEL)'; Value = "a$([char]0x85)b"; Expected = 'a\u0085b' }
        @{ Name = 'a lone high surrogate'; Value = "a$([char]0xD800)b"; Expected = 'a\ud800b' }
        @{ Name = 'a lone low surrogate'; Value = "a$([char]0xDC00)b"; Expected = 'a\udc00b' }
        @{ Name = 'plain printable text with a quote and non-ASCII'; Value = "it's é €"; Expected = "it's é €" }
        @{ Name = 'a valid surrogate pair'; Value = [string]::new(@([char]0xD83D, [char]0xDE00)); Expected = [string]::new(@([char]0xD83D, [char]0xDE00)) }
        @{ Name = 'an empty string'; Value = ''; Expected = '' }
    ) {
        $got = Invoke-InLab { param($v) Format-CtsMessageValue $v } @($Value)
        $got | Should -BeExactly $Expected
    }

    It 'leaves a value of exactly 80 characters whole and cuts a longer one to 80 plus an ellipsis' {
        $at80 = 'x' * 80
        (Invoke-InLab { param($v) Format-CtsMessageValue $v } @($at80)) | Should -BeExactly $at80
        (Invoke-InLab { param($v) Format-CtsMessageValue $v } @('x' * 81)) | Should -BeExactly (('x' * 80) + '...')
        (Invoke-InLab { param($v) Format-CtsMessageValue $v } @('y' * 5000)) | Should -BeExactly (('y' * 80) + '...')
    }

    It 'never splits a surrogate pair at the cut' {
        $text = ('x' * 79) + [string]::new(@([char]0xD83D, [char]0xDE00)) + 'tail'
        $got = Invoke-InLab { param($v) Format-CtsMessageValue $v } @($text)
        $got | Should -Not -Match '\\ud83d' -Because 'the pair must stay whole or be dropped, never escaped half-way'
        $got | Should -Match '\.\.\.$'
        @($got.ToCharArray() | Where-Object { [char]::IsSurrogate($_) }).Count | Should -Not -Be 1
    }

    It 'escapes the value in the message of <Rule> and keeps the code and path' -ForEach @(
        @{ Rule = 'an invalid VM letter'; Code = 'LAB-ADDR-OVERRIDE-VM'; Path = 'test.addresses.overrides[0].vm'; Override = @{ vm = "A`r`n"; link = 'AB'; addresses = @('192.168.1.5/24') }; Escaped = '\u000d\u000a' }
        @{ Rule = 'an invalid link pair'; Code = 'LAB-ADDR-OVERRIDE-LINK'; Path = 'test.addresses.overrides[0].link'; Override = @{ vm = 'A'; link = "AB$([char]27)[31m"; addresses = @('192.168.1.5/24') }; Escaped = '\u001b' }
        @{ Rule = 'an address with a trailing CRLF'; Code = 'LAB-ADDR-PREFIX'; Path = 'test.addresses.overrides[0].addresses[0]'; Override = @{ vm = 'A'; link = 'AB'; addresses = @("192.168.1.5/24`r`n") }; Escaped = '\u000d\u000a' }
        @{ Rule = 'an address with an ESC inside'; Code = 'LAB-ADDR-INVALID'; Path = 'test.addresses.overrides[0].addresses[0]'; Override = @{ vm = 'A'; link = 'AB'; addresses = @("192.168.1.5$([char]27)/24") }; Escaped = '\u001b' }
        @{ Rule = 'an address with an LF before the slash'; Code = 'LAB-ADDR-INVALID'; Path = 'test.addresses.overrides[0].addresses[0]'; Override = @{ vm = 'A'; link = 'AB'; addresses = @("10.0.0.5`n/24") }; Escaped = '\u000a' }
        @{ Rule = 'an unknown override member'; Code = 'LAB-ADDR-UNKNOWN-MEMBER'; Path = 'test.addresses.overrides[0].bad'; Override = @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24'); "bad`nname" = 1 }; Escaped = '\u000a' }
    ) {
        $d = New-AddressLab -VmCount 3 -Overrides @($Override)
        $message = try { $null = Get-CtsTestAddressPlan -Definition $d; '' } catch { $_.Exception.Message }
        $message | Should -Match "$Code " -Because "the rule must still be reported: $message"
        $message.Contains($Path) | Should -BeTrue -Because "path $Path in: $message"
        $message.Contains($Escaped) | Should -BeTrue -Because "the control characters must appear as \uXXXX in: $message"
        foreach ($raw in 10, 13, 27) {
            $message.Contains([string][char]$raw) | Should -BeFalse -Because "raw control character 0x$($raw.ToString('x2')) must not reach the message: $message"
        }
        @($message.ToCharArray() | Where-Object { [int]$_ -lt 0x20 }).Count | Should -Be 0
    }

    It 'truncates a very long operator value in the message of <Rule>' -ForEach @(
        @{ Rule = 'an address'; Override = @{ vm = 'A'; link = 'AB'; addresses = @(('x' * 300) + '/24') } }
        @{ Rule = 'a VM letter'; Override = @{ vm = ('V' * 300); link = 'AB'; addresses = @('192.168.1.5/24') } }
        @{ Rule = 'a link pair'; Override = @{ vm = 'A'; link = ('L' * 300); addresses = @('192.168.1.5/24') } }
    ) {
        $d = New-AddressLab -VmCount 3 -Overrides @($Override)
        $message = try { $null = Get-CtsTestAddressPlan -Definition $d; '' } catch { $_.Exception.Message }
        $message | Should -Match 'LAB-ADDR-' -Because 'the value must still be rejected'
        $message | Should -Not -Match '([xVL])\1{120}' -Because "a 300-character value must be cut, not echoed: $message"
        $message | Should -Match '\.\.\.' -Because 'a cut value ends with an ellipsis'
    }
}

Describe 'Format-CtsMessageValue escapes format and separator characters (R5)' {
    It 'escapes <Name> as <Expected>' -ForEach @(
        @{ Name = 'U+202E right-to-left override'; Value = "a$([char]0x202E)b"; Expected = 'a\u202eb' }
        @{ Name = 'U+200B zero-width space'; Value = "a$([char]0x200B)b"; Expected = 'a\u200bb' }
        @{ Name = 'U+FEFF byte-order mark'; Value = "a$([char]0xFEFF)b"; Expected = 'a\ufeffb' }
        @{ Name = 'U+2028 line separator'; Value = "a$([char]0x2028)b"; Expected = 'a\u2028b' }
        @{ Name = 'U+2029 paragraph separator'; Value = "a$([char]0x2029)b"; Expected = 'a\u2029b' }
        @{ Name = 'U+2066 isolate (Cf)'; Value = "a$([char]0x2066)b"; Expected = 'a\u2066b' }
        @{ Name = 'several in a row'; Value = "$([char]0x202E)$([char]0x200B)$([char]0xFEFF)"; Expected = '\u202e\u200b\ufeff' }
    ) {
        $got = Invoke-InLab { param($v) Format-CtsMessageValue $v } @($Value)
        $got | Should -BeExactly $Expected
        @($got.ToCharArray() | Where-Object { [int]$_ -gt 0x7e }).Count | Should -Be 0 -Because 'no invisible character may survive'
    }

    It 'leaves a literal backslash and ordinary text untouched: <Name>' -ForEach @(
        @{ Name = 'a backslash'; Value = 'a\b'; Expected = 'a\b' }
        @{ Name = 'text that already looks like an escape'; Value = 'x\u0041y'; Expected = 'x\u0041y' }
        @{ Name = 'a UNC path'; Value = '\\server\share'; Expected = '\\server\share' }
        @{ Name = 'a no-break space (Zs, visible spacing)'; Value = "a$([char]0x00A0)b"; Expected = "a$([char]0x00A0)b" }
        @{ Name = 'Latin and CJK letters'; Value = 'é漢字'; Expected = 'é漢字' }
    ) {
        Invoke-InLab { param($v) Format-CtsMessageValue $v } @($Value) | Should -BeExactly $Expected
    }
}

Describe 'Format-CtsMessageValue ASCII fast path and small MaxLength (S3-R2)' {
    BeforeAll {
        function Format-ReferenceValue([string]$Text, [int]$MaxLength) {
            # The escaping algorithm without the ASCII fast path.
            $chars = $Text.ToCharArray()
            $builder = [System.Text.StringBuilder]::new()
            $limit = [Math]::Min($chars.Length, $MaxLength)
            for ($i = 0; $i -lt $limit; $i++) {
                $c = $chars[$i]
                $category = [char]::GetUnicodeCategory($c)
                if ([char]::IsHighSurrogate($c) -and $i + 1 -lt $chars.Length -and [char]::IsLowSurrogate($chars[$i + 1])) {
                    [void]$builder.Append($c).Append($chars[$i + 1])
                    $i++
                    if ($i + 1 -ge $limit) { $limit = $i + 1 }
                }
                elseif ([int]$c -lt 0x20 -or ([int]$c -ge 0x7F -and [int]$c -le 0x9F) -or [char]::IsSurrogate($c) -or $category -in 'Format', 'LineSeparator', 'ParagraphSeparator') {
                    [void]$builder.AppendFormat('\u{0:x4}', [int]$c)
                }
                else { [void]$builder.Append($c) }
            }
            if ($chars.Length -gt $limit) { [void]$builder.Append('...') }
            return $builder.ToString()
        }
    }

    It 'drops a hostile tail after the cut: <Name> after <Max> clean characters' -ForEach @(
        foreach ($max in 1, 2, 5, 10, 79, 80) {
            @{ Name = 'ESC'; Hostile = [string][char]27; Max = $max }
            @{ Name = 'U+202E'; Hostile = [string][char]0x202E; Max = $max }
            @{ Name = 'LF'; Hostile = "`n"; Max = $max }
            @{ Name = 'U+200B'; Hostile = [string][char]0x200B; Max = $max }
            @{ Name = 'NEL'; Hostile = [string][char]0x85; Max = $max }
            @{ Name = 'a lone surrogate'; Hostile = [string][char]0xD800; Max = $max }
        }
    ) {
        $text = ('a' * $Max) + $Hostile + ('b' * 50) + $Hostile
        $got = Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @($text, $Max)
        $got | Should -BeExactly (('a' * $Max) + '...')
        @($got.ToCharArray() | Where-Object { [int]$_ -lt 0x20 -or [int]$_ -gt 0x7e }).Count | Should -Be 0
    }

    It 'still escapes a hostile character that lies inside the kept head: <Name>' -ForEach @(
        @{ Name = 'ESC'; Hostile = [string][char]27; Escaped = '\u001b' }
        @{ Name = 'U+202E'; Hostile = [string][char]0x202E; Escaped = '\u202e' }
        @{ Name = 'LF'; Hostile = "`n"; Escaped = '\u000a' }
    ) {
        Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @(('ab' + $Hostile + 'cd'), 6) | Should -BeExactly ('ab' + $Escaped + 'cd')
        Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @(('ab' + $Hostile + 'cdef'), 4) | Should -BeExactly ('ab' + $Escaped + 'c...')
    }

    It 'cuts printable ASCII at exactly MaxLength and leaves a shorter or equal text whole' {
        Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @('abcdef', 3) | Should -BeExactly 'abc...'
        Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @('abc', 3) | Should -BeExactly 'abc'
        Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @('ab', 3) | Should -BeExactly 'ab'
        Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @('abcd', 1) | Should -BeExactly 'a...'
    }

    It 'MaxLength 0 gives only an ellipsis for any non-empty text and an empty string for an empty one: <Label>' -ForEach @(
        @{ Label = 'plain'; Text = 'abc' }
        @{ Label = 'ESC'; Text = "$([char]27)abc" }
        @{ Label = 'U+202E'; Text = "$([char]0x202E)abc" }
    ) {
        Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @($Text, 0) | Should -BeExactly '...'
        Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @('', 0) | Should -BeExactly ''
    }

    It 'a negative MaxLength never throws, never echoes the text and never leaks a control character: <Label>' -ForEach @(
        @{ Label = 'plain'; Text = 'abc' }
        @{ Label = 'ESC'; Text = "ab$([char]27)c" }
        @{ Label = 'U+202E'; Text = "ab$([char]0x202E)c" }
        @{ Label = 'long'; Text = 'x' * 300 }
    ) {
        foreach ($max in -1, -5, [int]::MinValue) {
            $got = Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @($Text, $max)
            $got | Should -BeExactly '...'
        }
    }

    It 'gives the same output as the algorithm without the fast path for a corpus of values and cut lengths' {
        $pair = [string]::new(@([char]0xD83D, [char]0xDE00))
        $corpus = @(
            '', 'a', 'abc', ('x' * 200), "it's é €", 'a\b', "ab$([char]27)cd", "a$([char]0x202E)b", "a$([char]0x200B)b",
            ("a" * 4) + $pair + 'tail', $pair, ($pair * 3), "a$([char]0xD800)b", "a$([char]0xDC00)b", "$([char]0xDC00)$([char]0xD800)",
            ('a' * 10) + "`r`n" + ('b' * 10), "tab`there", "a$([char]0x7f)b", "a$([char]0x9f)b", "a$([char]0xA0)b", "a$([char]0x2028)b"
        )
        foreach ($text in $corpus) {
            foreach ($max in -1, 0, 1, 2, 3, 4, 5, 6, 10, 80, 256, 512) {
                $got = Invoke-InLab { param($v, $m) Format-CtsMessageValue $v $m } @($text, $max)
                $want = if ($max -lt 0) { '...' } else { Format-ReferenceValue $text $max }
                $got | Should -BeExactly $want -Because ("text of length {0}, MaxLength {1}" -f $text.Length, $max)
            }
        }
    }

    It 'renders a null value as an empty string and honours the default of 80' {
        Invoke-InLab { Format-CtsMessageValue $null } | Should -BeExactly ''
        Invoke-InLab { param($v) Format-CtsMessageValue $v } @(('x' * 81)) | Should -BeExactly (('x' * 80) + '...')
    }
}

Describe 'malformed prefix lengths in plan-time rules (R5)' {
    BeforeAll {
        function Assert-CleanPlanMessage([string]$Message, [string]$Escaped) {
            $Message | Should -Not -Match 'Cannot convert' -Because "a cast error must not leak: $Message"
            @($Message.ToCharArray() | Where-Object { [int]$_ -lt 0x20 -or ([int]$_ -ge 0x7f -and [int]$_ -le 0x9f) -or [int]$_ -in 0x200B, 0x202E, 0x2028, 0x2029, 0xFEFF }).Count |
                Should -Be 0 -Because "a raw control or invisible character reached the message: $Message"
            if ($Escaped) { $Message.Contains($Escaped) | Should -BeTrue -Because "expected $Escaped in: $Message" }
        }
    }

    It 'reports a management.subnet prefix of <Name> as LAB-ADDR-INVALID at management.subnet with the fixed text' -ForEach @(
        @{ Name = 'letters'; Prefix = 'ab'; Escaped = $null }
        @{ Name = 'an ESC'; Prefix = "$([char]27)"; Escaped = '\u001b' }
        @{ Name = 'a trailing LF'; Prefix = "24`n"; Escaped = '\u000a' }
        @{ Name = 'nothing'; Prefix = ''; Escaped = $null }
        @{ Name = 'a leading space'; Prefix = ' 24'; Escaped = $null }
        @{ Name = 'a plus sign'; Prefix = '+24'; Escaped = $null }
        @{ Name = 'an overflowing number'; Prefix = '99999999999'; Escaped = $null }
        @{ Name = '33'; Prefix = '33'; Escaped = $null }
    ) {
        $subnet = "192.168.250.0/$Prefix"
        $d = New-CtsTestLab -VmCount 3 -Mutate { param($x) $x.management.subnet = $subnet }.GetNewClosure()
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        (Get-ErrorCodes $outcome.Message) | Should -Be @('LAB-ADDR-INVALID') -Because $outcome.Message
        $outcome.Message.Contains('LAB-ADDR-INVALID management.subnet:') | Should -BeTrue -Because $outcome.Message
        $outcome.Message | Should -Match 'invalid prefix length' -Because $outcome.Message
        Assert-CleanPlanMessage $outcome.Message $Escaped
    }

    It 'still plans a management.subnet of /<Prefix> that does not overlap a test link' -ForEach @(
        @{ Prefix = 8 }, @{ Prefix = 16 }, @{ Prefix = 25 }, @{ Prefix = 30 }, @{ Prefix = 32 }
    ) {
        $subnet = "10.77.0.0/$Prefix"
        $d = New-CtsTestLab -VmCount 3 -Mutate { param($x) $x.management.subnet = $subnet; $x.management.hostAddress = '10.77.0.1' }.GetNewClosure()
        $outcome = Get-PlanOutcome $d
        $outcome.Message | Should -Be '' -Because 'a valid prefix must not be rejected'
        $outcome.Topology.Links.Count | Should -Be 3
    }

    It 'reports an override address prefix of <Name> as LAB-ADDR-PREFIX at the address path, escaped, with no cast error' -ForEach @(
        @{ Name = 'letters'; Text = '192.168.1.5/ab'; Escaped = $null }
        @{ Name = 'an ESC'; Text = "192.168.1.5/$([char]27)"; Escaped = '\u001b' }
        @{ Name = 'a trailing LF'; Text = "192.168.1.5/24`n"; Escaped = '\u000a' }
        @{ Name = 'nothing'; Text = '192.168.1.5/'; Escaped = $null }
        @{ Name = 'a leading space'; Text = '192.168.1.5/ 24'; Escaped = $null }
        @{ Name = 'a plus sign'; Text = '192.168.1.5/+24'; Escaped = $null }
        @{ Name = 'an overflowing number'; Text = '192.168.1.5/99999999999'; Escaped = $null }
        @{ Name = 'a leading zero'; Text = '192.168.1.5/024'; Escaped = $null }
        @{ Name = 'a bidi override'; Text = "192.168.1.5/$([char]0x202E)24"; Escaped = '\u202e' }
        @{ Name = 'a zero-width space'; Text = "192.168.1.5/2$([char]0x200B)4"; Escaped = '\u200b' }
    ) {
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @($Text) })
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        (Get-ErrorCodes $outcome.Message) | Should -Be @('LAB-ADDR-PREFIX') -Because $outcome.Message
        $outcome.Message.Contains('LAB-ADDR-PREFIX test.addresses.overrides[0].addresses[0]:') | Should -BeTrue -Because $outcome.Message
        Assert-CleanPlanMessage $outcome.Message $Escaped
    }

    It 'reports an override address with a bad host part as LAB-ADDR-INVALID, escaped: <Name>' -ForEach @(
        @{ Name = 'an ESC in the host'; Text = "192.168.1.$([char]27)5/24"; Escaped = '\u001b' }
        @{ Name = 'a zero-width space in the host'; Text = "192.168.1.5$([char]0x200B)/24"; Escaped = '\u200b' }
        @{ Name = 'a BOM in the host'; Text = "$([char]0xFEFF)192.168.1.5/24"; Escaped = '\ufeff' }
    ) {
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @($Text) })
        $outcome = Get-PlanOutcome $d
        (Get-ErrorCodes $outcome.Message) | Should -Be @('LAB-ADDR-INVALID') -Because $outcome.Message
        $outcome.Message.Contains('LAB-ADDR-INVALID test.addresses.overrides[0].addresses[0]:') | Should -BeTrue -Because $outcome.Message
        Assert-CleanPlanMessage $outcome.Message $Escaped
    }

    It 'still accepts a canonical /24 override address (the rejection above is about the prefix, not the rule)' {
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24') })
        (Get-PlanOutcome $d).Message | Should -Be ''
    }

    It 'escapes the management.subnet value when it overlaps a test link (LAB-ADDR-MGMT-OVERLAP)' {
        $d = New-CtsTestLab -VmCount 3 -Mutate { param($x) $x.management.subnet = '192.168.2.0/24' }
        $outcome = Get-PlanOutcome $d
        (Get-ErrorCodes $outcome.Message) | Should -Contain 'LAB-ADDR-MGMT-OVERLAP'
        $outcome.Message | Should -Match 'overlaps management\.subnet 192\.168\.2\.0/24'
    }
}

Describe 'Address validation compares names ordinally (U+200B is ignorable under culture comparison)' {
    BeforeAll { $script:Zwsp = [string][char]0x200B }

    It 'rejects a test.addresses member that differs from a known name only by U+200B' {
        $raw = @{ "ipv4Count$script:Zwsp" = 1 }
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Raw $raw)
        $outcome.Thrown | Should -BeTrue
        (Get-ErrorCodes $outcome.Message) | Should -Contain 'LAB-ADDR-UNKNOWN-MEMBER'
    }

    It 'rejects an override member that differs from a known name only by U+200B' {
        $override = @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24'); "note$script:Zwsp" = 1 }
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Raw @{ overrides = @($override) })
        (Get-ErrorCodes $outcome.Message) | Should -Contain 'LAB-ADDR-UNKNOWN-MEMBER'
        $dup = @{ vm = 'A'; link = 'AB'; addresses = @('192.168.1.5/24'); "vm$script:Zwsp" = 'B' }
        $outcome = Get-PlanOutcome (New-AddressLab -VmCount 3 -Raw @{ overrides = @($dup) })
        (Get-ErrorCodes $outcome.Message) | Should -Contain 'LAB-ADDR-UNKNOWN-MEMBER'
    }

    It 'rejects an override vm that differs from a declared letter only by U+200B' {
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = "A$script:Zwsp"; link = 'AB'; addresses = @('192.168.1.5/24') })
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        (Get-ErrorCodes $outcome.Message) | Should -Contain 'LAB-ADDR-OVERRIDE-VM'
    }

    It 'rejects an override link that differs from a lab link only by U+200B' {
        $d = New-AddressLab -VmCount 3 -Overrides @(@{ vm = 'A'; link = "AB$script:Zwsp"; addresses = @('192.168.1.5/24') })
        $outcome = Get-PlanOutcome $d
        $outcome.Thrown | Should -BeTrue
        (Get-ErrorCodes $outcome.Message) | Should -Contain 'LAB-ADDR-OVERRIDE-LINK'
    }
}