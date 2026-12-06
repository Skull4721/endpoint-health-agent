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

$TaskName = 'Endpoint Health Agent'
$DataDir = Join-Path $env:ProgramData 'EndpointHealthAgent'

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Unregister scheduled task')) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
}

if ((Test-Path -LiteralPath $InstallDir) -and $PSCmdlet.ShouldProcess($InstallDir, 'Remove program files')) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

if ($RemoveData -and (Test-Path -LiteralPath $DataDir) -and $PSCmdlet.ShouldProcess($DataDir, 'Remove config, token and queued reports')) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
}

Write-Output 'Uninstalled. Remember to revoke the device on the server.'
