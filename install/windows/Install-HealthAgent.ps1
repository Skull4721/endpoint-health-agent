#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs the endpoint health agent and registers it as a scheduled task.

.DESCRIPTION
    1. Creates a Python virtual environment under Program Files and installs the agent into it.
    2. Locks down the ProgramData folder that holds the device token (SYSTEM and Administrators only).
    3. Enrolls the device with a one-time enrollment code.
    4. Registers a scheduled task that runs as SYSTEM at startup and every 15 minutes.

    Run it from a checkout of the repository (or a copy of it on a file share).
    Supports -WhatIf to show what would change without changing anything.

.EXAMPLE
    .\install\windows\Install-HealthAgent.ps1 -ServerUrl https://health.example.internal -EnrollmentCode ABCD-EFGH-JKLM-NPQR

.EXAMPLE
    .\install\windows\Install-HealthAgent.ps1 -ServerUrl https://health.example.internal -EnrollmentCode ABCD-EFGH-JKLM-NPQR -CaBundle C:\certs\internal-ca.pem -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https://')]
    [string]$ServerUrl,

    [Parameter(Mandatory = $true)]
    [ValidateLength(8, 64)]
    [string]$EnrollmentCode,

    [string]$CaBundle,

    [string]$PythonExe = 'py.exe',

    [string]$InstallDir = (Join-Path $env:ProgramFiles 'EndpointHealthAgent'),

    [ValidateRange(5, 1440)]
    [int]$IntervalMinutes = 15
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName = 'Endpoint Health Agent'
$DataDir = Join-Path $env:ProgramData 'EndpointHealthAgent'
$ConfigPath = Join-Path $DataDir 'agent.json'
$QueueDir = Join-Path $DataDir 'queue'
$VenvDir = Join-Path $InstallDir 'venv'
$AgentPython = Join-Path $VenvDir 'Scripts\python.exe'
$SourceDir = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

function Invoke-Checked {
    param([string]$FilePath, [string[]]$Arguments)
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$FilePath exited with code $LASTEXITCODE"
    }
}

# --- 1. Python environment --------------------------------------------------------------------
if (-not (Get-Command $PythonExe -ErrorAction SilentlyContinue)) {
    throw "Python launcher '$PythonExe' not found. Install Python 3.11+ for all users, or pass -PythonExe."
}

if ($PSCmdlet.ShouldProcess($VenvDir, 'Create virtual environment and install agent')) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    if ((Split-Path -Path $PythonExe -Leaf) -in @('py', 'py.exe')) {
        Invoke-Checked $PythonExe @('-3', '-m', 'venv', $VenvDir)
    } else {
        Invoke-Checked $PythonExe @('-m', 'venv', $VenvDir)
    }
    Invoke-Checked $AgentPython @('-m', 'pip', 'install', '--quiet', '--upgrade', 'pip')
    # Installs only the agent (psutil); the server extras are not needed on endpoints.
    Invoke-Checked $AgentPython @('-m', 'pip', 'install', '--quiet', $SourceDir)
}

# --- 2. Private data folder (holds the device token) ------------------------------------------
if ($PSCmdlet.ShouldProcess($DataDir, 'Create data folder readable only by SYSTEM and Administrators')) {
    New-Item -ItemType Directory -Path $QueueDir -Force | Out-Null
    # Remove inherited permissions (BUILTIN\Users can read ProgramData by default), then grant
    # full control to SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) only. SIDs keep this
    # working on non-English editions of Windows.
    Invoke-Checked 'icacls.exe' @($DataDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
}

# --- 3. Enrollment ----------------------------------------------------------------------------
if ($PSCmdlet.ShouldProcess($ServerUrl, 'Enroll this device')) {
    $enrollArgs = @('-m', 'eha_agent', 'enroll', '--server', $ServerUrl, '--code', $EnrollmentCode,
        '--config', $ConfigPath, '--queue-dir', $QueueDir)
    if ($CaBundle) {
        if (-not (Test-Path -LiteralPath $CaBundle)) { throw "CA bundle not found: $CaBundle" }
        $enrollArgs += @('--ca-bundle', $CaBundle)
    }
    Invoke-Checked $AgentPython $enrollArgs
}

# --- 4. Scheduled task ------------------------------------------------------------------------
$action = New-ScheduledTaskAction -Execute $AgentPython `
    -Argument "-m eha_agent run --config `"$ConfigPath`"" `
    -WorkingDirectory $InstallDir

$atStartup = New-ScheduledTaskTrigger -AtStartup
$atStartup.Delay = 'PT2M'
# Omitting -RepetitionDuration repeats indefinitely (Windows 10 / Server 2016 and later).
$repeating = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) `
    -RandomDelay (New-TimeSpan -Minutes 2)

$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
    -RestartCount 2 -RestartInterval (New-TimeSpan -Minutes 5)

if ($PSCmdlet.ShouldProcess($TaskName, 'Register scheduled task (runs as SYSTEM)')) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    Register-ScheduledTask -TaskName $TaskName -Description 'Collects device health and reports it to the endpoint health server.' `
        -Action $action -Trigger @($atStartup, $repeating) -Principal $principal -Settings $settings | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Output "Installed. The task '$TaskName' runs every $IntervalMinutes minutes as SYSTEM."
    Write-Output "Check the last result with: Get-ScheduledTaskInfo -TaskName '$TaskName'"
}
