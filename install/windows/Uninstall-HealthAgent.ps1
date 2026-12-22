#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Removes the endpoint health agent scheduled task, program files and (optionally) its data.

.DESCRIPTION
    Revoke the device on the server as well (POST /api/v1/admin/devices/<id>/revoke or
    "python -m eha_server revoke <id>"), otherwise it will show as stale on the dashboard.

.EXAMPLE
    .\install\windows\Uninstall-HealthAgent.ps1 -RemoveData
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'EndpointHealthAgent'),
    [switch]$RemoveData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'AgentPaths.ps1')

$TaskName = 'Endpoint Health Agent'
$DataDir = Join-Path $env:ProgramData 'EndpointHealthAgent'

$VenvDir = Join-Path $InstallDir 'venv'
if (Test-Path -LiteralPath $VenvDir) {
    Assert-AgentDirectory -LiteralPath $InstallDir -Private
    Assert-AgentTree -LiteralPath $VenvDir
    foreach ($marker in @('pyvenv.cfg', 'Lib\site-packages\eha_agent\__init__.py')) {
        if (-not (Test-Path -LiteralPath (Join-Path $VenvDir $marker) -PathType Leaf)) {
            throw "Refusing to remove an unrecognized environment at $VenvDir"
        }
    }
}
if ($RemoveData -and (Test-Path -LiteralPath $DataDir)) {
    Assert-AgentDirectory -LiteralPath $DataDir -Private
    Assert-AgentTree -LiteralPath $DataDir
    foreach ($child in (Get-ChildItem -LiteralPath $DataDir -Force)) {
        if ($child.Name -notin @('agent.json', 'queue')) { throw "Unexpected file in $DataDir" }
    }
}

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Unregister scheduled task')) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
}

if ((Test-Path -LiteralPath $VenvDir) -and $PSCmdlet.ShouldProcess($VenvDir, 'Remove verified agent environment')) {
    Remove-Item -LiteralPath $VenvDir -Recurse -Force
}

if ($RemoveData -and (Test-Path -LiteralPath $DataDir) -and $PSCmdlet.ShouldProcess($DataDir, 'Remove config, token and queued reports')) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
}

Write-Output 'Uninstalled. Remember to revoke the device on the server.'
