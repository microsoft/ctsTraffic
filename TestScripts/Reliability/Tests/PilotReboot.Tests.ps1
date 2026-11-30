#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    function New-RebootXml([int]$RecordId, [string]$Guest = 'CTSREL-A') {
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>' +
            '<Provider Name="Microsoft-Windows-Kernel-General"/><EventID>12</EventID>' +
            "<EventRecordID>$RecordId</EventRecordID><Channel>System</Channel><Computer>$Guest</Computer>" +
            '</System></Event>'
    }
    $script:Anchor = New-RebootXml 100
    $script:Sample = [pscustomobject]@{
        Guest = 'CTSREL-A'; ObservedUtc = '2026-11-30T21:15:00Z'; LatestXml = $script:Anchor; AnchorXml = $script:Anchor
    }
}

Describe 'reboot evidence' {
    It 'confirms a newer startup event only with the original event still present' {
        $baselineSample = $script:Sample
        $after = [pscustomobject]@{
            Guest = 'CTSREL-A'; ObservedUtc = '2026-11-30T21:16:00Z'
            AnchorXml = $script:Anchor; LatestXml = (New-RebootXml 101)
        }
        InModuleScope CtsReliability -Parameters @{ Before = $baselineSample; After = $after } {
            param($Before, $After)
            $baseline = New-CtsPilotRebootBaseline -Target 'ctsRel-A' -ExpectedGuest 'CTSREL-A' -Sample $Before
            (Test-CtsPilotRebootSample -Baseline $baseline -Target 'ctsRel-A' -Sample $Before).Outcome | Should -Be 'NotObserved'
            (Test-CtsPilotRebootSample -Baseline $baseline -Target 'ctsRel-A' -Sample $After).Outcome | Should -Be 'RebootConfirmed'
        }
    }

    It 'does not confirm reboot for missing anchors, changed guests or inconsistent events' {
        $baselineSample = $script:Sample
        $cases = @(
            [pscustomobject]@{ Guest = 'CTSREL-A'; ObservedUtc = '2026-11-30T21:16:00Z'; AnchorXml = $null; LatestXml = (New-RebootXml 101) }
            [pscustomobject]@{ Guest = 'CTSREL-B'; ObservedUtc = '2026-11-30T21:16:00Z'; AnchorXml = $script:Anchor; LatestXml = (New-RebootXml 101) }
            [pscustomobject]@{ Guest = 'CTSREL-A'; ObservedUtc = '2026-11-30T21:16:00Z'; AnchorXml = $script:Anchor; LatestXml = (New-RebootXml 99) }
            [pscustomobject]@{ Guest = 'CTSREL-A'; ObservedUtc = '2026-11-30T21:16:00Z'; AnchorXml = $script:Anchor; LatestXml = (New-RebootXml 101 'CTSREL-B') }
            [pscustomobject]@{ Guest = 'CTSREL-A'; ObservedUtc = 'bad'; AnchorXml = $script:Anchor; LatestXml = (New-RebootXml 101) }
        )
        InModuleScope CtsReliability -Parameters @{ Before = $baselineSample; Cases = $cases } {
            param($Before, $Cases)
            $baseline = New-CtsPilotRebootBaseline -Target 'ctsRel-A' -ExpectedGuest 'CTSREL-A' -Sample $Before
            foreach ($sample in $Cases) {
                (Test-CtsPilotRebootSample -Baseline $baseline -Target 'ctsRel-A' -Sample $sample).Outcome | Should -Be 'Unknown'
            }
            (Test-CtsPilotRebootSample -Baseline $baseline -Target 'ctsRel-B' -Sample $Before).Outcome | Should -Be 'Unknown'
        }
    }

    It 'rejects malformed or wrong-provider baseline events' {
        $sample = [pscustomobject]@{
            Guest = 'CTSREL-A'; ObservedUtc = '2026-11-30T21:15:00Z'
            LatestXml = $script:Anchor.Replace('Microsoft-Windows-Kernel-General', 'Other')
        }
        InModuleScope CtsReliability -Parameters @{ Sample = $sample } {
            param($Sample)
            { New-CtsPilotRebootBaseline -Target 'ctsRel-A' -ExpectedGuest 'CTSREL-A' -Sample $Sample } | Should -Throw '*metadata*'
        }
    }
}
