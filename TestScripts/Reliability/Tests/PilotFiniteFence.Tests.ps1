#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    . (Join-Path $PSScriptRoot '..\src\PilotFiniteFence.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    function New-FencePair {
        $server = [CtsFiniteBinding]@{
            Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = 7; Role = 'Server'
            Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); SpecHash = ('A' * 64); ExecutableHash = ('B' * 64)
            GuardianPin = [guid]::NewGuid(); Reservation = [guid]::NewGuid()
        }
        $client = [CtsFiniteBinding]@{
            Run = $server.Run; Attempt = $server.Attempt; Epoch = $server.Epoch; Role = 'Client'
            Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); SpecHash = ('C' * 64); ExecutableHash = ('D' * 64)
            GuardianPin = [guid]::NewGuid(); Reservation = [guid]::NewGuid()
        }
        [pscustomobject]@{
            Server = [CtsFiniteStartedBinding]@{
                Binding = $server; Start = [guid]::NewGuid(); ChildPin = [guid]::NewGuid(); Created = 80
            }
            Client = [CtsFiniteStartedBinding]@{
                Binding = $client; Start = [guid]::NewGuid(); ChildPin = [guid]::NewGuid(); Created = 81
            }
        }
    }

    function Set-DifferentFenceValue($Record, $Field) {
        $Record.$Field = switch ($Field) {
            'Role' { if ($Record.Role -eq 'Client') { 'Server' } else { 'Client' }; break }
            { $_ -in 'Epoch', 'Created' } { $Record.$Field + 1; break }
            { $_ -in 'SpecHash', 'ExecutableHash' } { 'F' * 64; break }
            default { [guid]::NewGuid() }
        }
    }
}

Describe 'private finite fence transitions' {
    It '<Site> rejects missing, stale, future and changed listener evidence, then spends exactly once' -ForEach @(
        @{ Site = 'HostDispatch'; Now = 100L }, @{ Site = 'GuestStart'; Now = 10000L }
    ) {
        $pair = New-FencePair
        $fence = [CtsFiniteFence]::new($Site, $pair.Client.Binding, $pair.Server, $Now, ($Now + 20), 30, 5)
        $fence.Spend($pair.Client.Binding, $Now, $null, $Now) | Should -BeFalse
        $fence.Spend($pair.Client.Binding, $Now, $pair.Server, ($Now - 5)) | Should -BeFalse
        $fence.Spend($pair.Client.Binding, $Now, $pair.Server, ($Now + 1)) | Should -BeFalse
        foreach ($field in 'Run', 'Attempt', 'Epoch', 'Role', 'Vm', 'Boot', 'SpecHash', 'ExecutableHash', 'GuardianPin', 'Reservation') {
            $old = $pair.Client.Binding.$field
            Set-DifferentFenceValue $pair.Client.Binding $field
            $fence.Spend($pair.Client.Binding, $Now, $pair.Server, ($Now - 4)) | Should -BeFalse -Because "the reservation must match $field"
            $pair.Client.Binding.$field = $old
            $old = $pair.Server.Binding.$field
            Set-DifferentFenceValue $pair.Server.Binding $field
            $fence.Spend($pair.Client.Binding, $Now, $pair.Server, ($Now - 4)) | Should -BeFalse -Because "the listener must match $field"
            $pair.Server.Binding.$field = $old
        }
        foreach ($field in 'Start', 'ChildPin', 'Created') {
            $old = $pair.Server.$field
            Set-DifferentFenceValue $pair.Server $field
            $fence.Spend($pair.Client.Binding, $Now, $pair.Server, ($Now - 4)) | Should -BeFalse -Because "the listener must match $field"
            $pair.Server.$field = $old
        }
        $fence.IsSpent() | Should -BeFalse
        $fence.Spend($pair.Client.Binding, $Now, $pair.Server, ($Now - 4)) | Should -BeTrue
        $fence.Spend($pair.Client.Binding, ($Now + 1), $pair.Server, ($Now + 1)) | Should -BeFalse
    }

    It 'checks lease equality, bounded renewal, sticky loss and rollback on its local time axis' {
        $pair = New-FencePair
        $server = $pair.Server.Binding
        $fence = [CtsFiniteFence]::new('HostDispatch', $server, $null, 100, 110, 20, 5)
        $server.Epoch++
        $fence.Renew($server, 102, 120) | Should -BeFalse
        $server.Epoch--
        $fence.Renew($server, 102, 123) | Should -BeFalse
        $fence.Renew($server, 102, 120) | Should -BeTrue
        $fence.CheckLease(119) | Should -BeTrue
        $fence.CheckLease(120) | Should -BeFalse
        $fence.Renew($server, 121, 130) | Should -BeFalse
        $fence.Spend($server, 121, $null, 0) | Should -BeFalse
        $fence.ObservedExitCode() | Should -BeNullOrEmpty

        $other = [CtsFiniteFence]::new('GuestStart', $server, $null, 800, 810, 20, 5)
        $other.CheckLease(804) | Should -BeTrue
        $other.CheckLease(803) | Should -BeFalse
        $other.CheckLease(805) | Should -BeFalse
        $other.IsLost() | Should -BeTrue
    }

    It 'separates a one-shot stop request, delivery, and original-child exit across loss' {
        $pair = New-FencePair
        $child = $pair.Server
        $fence = [CtsFiniteFence]::new('GuestStart', $child.Binding, $null, 100, 110, 20, 5)
        $fence.BindOriginalChild($child) | Should -BeFalse
        $fence.Spend($child.Binding, 101, $null, 0) | Should -BeTrue
        $fence.BindOriginalChild($child) | Should -BeTrue
        $fence.BindOriginalChild($child) | Should -BeFalse
        $fence.StopDelivery() | Should -Be 'NotRequested'
        $fence.ObserveDelivery($child) | Should -BeFalse
        $fence.Lose()
        $fence.Renew($child.Binding, 102, 115) | Should -BeFalse
        $fence.ObservedExitCode() | Should -BeNullOrEmpty
        foreach ($field in 'Start', 'ChildPin', 'Created') {
            $old = $child.$field
            Set-DifferentFenceValue $child $field
            $fence.ReserveStop($child) | Should -BeFalse
            $fence.ObserveOriginalExit($child, 1) | Should -BeFalse
            $child.$field = $old
        }
        $fence.ReserveStop($child) | Should -BeTrue
        $fence.ReserveStop($child) | Should -BeFalse
        $fence.StopDelivery() | Should -Be 'Unknown'
        $fence.ObservedExitCode() | Should -BeNullOrEmpty
        $old = $child.Binding.Boot
        Set-DifferentFenceValue $child.Binding 'Boot'
        $fence.ObserveDelivery($child) | Should -BeFalse
        $fence.ObserveOriginalExit($child, 1) | Should -BeFalse
        $child.Binding.Boot = $old
        $fence.ObserveDelivery($child) | Should -BeTrue
        $fence.StopDelivery() | Should -Be 'Delivered'
        $fence.ObservedExitCode() | Should -BeNullOrEmpty
        $fence.ObserveOriginalExit($child, 0) | Should -BeTrue
        $fence.ObserveOriginalExit($child, 1) | Should -BeFalse
        $fence.ObservedExitCode() | Should -Be 0
        $fence.IsLost() | Should -BeTrue
    }
}

Describe 'closed finite pilot source boundaries' {
    It 'does not export finite launch functions or let a caller provide authority to either provider' {
        foreach ($name in 'Request-CtsPilotFiniteHostOperation', 'Request-CtsPilotFiniteGuestOperation',
            'Start-CtsPilotEndpointWorker', 'Start-CtsPilotGuardian', 'Invoke-CtsPilotCoordinatedWorkers') {
            (Get-Module CtsReliability).ExportedCommands.ContainsKey($name) | Should -BeFalse
        }
        InModuleScope CtsReliability {
            foreach ($name in 'Request-CtsPilotFiniteHostOperation', 'Request-CtsPilotFiniteGuestOperation') {
                $parameters = (Get-Command $name -CommandType Function).ScriptBlock.Ast.Body.ParamBlock.Parameters
                @($parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) | Should -Be @('Operation')
            }
            foreach ($operation in 'Admit', 'ServerDispatch', 'ClientDispatch', 'CreateWorker') {
                { Request-CtsPilotFiniteHostOperation -Operation $operation } | Should -Throw -ErrorId 'PilotSupervisorUnavailable*'
            }
            { Request-CtsPilotFiniteGuestOperation -Operation LaunchGuardian } | Should -Throw -ErrorId 'PilotGuestReservationUnavailable*'
        }
    }

    It 'direct guardian source has a denying reservation stub and no direct child-start call' {
        $tokens = $errors = $null
        $guardian = [Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot '..\support\PilotGuardian.ps1'), [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        $guardian.FindAll({
            param($node)
            ($node -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $node.Member.Value -eq 'Start') -or
            ($node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Start-Process')
        }, $true) | Should -BeNullOrEmpty
        $reserve = $guardian.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Start-GuardianReservedChild'
        }, $true)
        $guard = $reserve.Body.EndBlock.Statements
        $guard.Count | Should -Be 1
        $guard[0] | Should -BeOfType ([Management.Automation.Language.ThrowStatementAst])
        $guard[0].Extent.Text | Should -Match 'PilotGuestReservationUnavailable'
    }
}
