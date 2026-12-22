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

    Use a reviewed wheel, an independently verified digest and an all-users Python 3.11+ installation.
    Use -StageOnly to install and verify the software without enrollment or task registration.
    Supply a one-time code at the hidden prompt, or use -CodeStdin with a protected standard input stream.

.EXAMPLE
    .\install\windows\Install-HealthAgent.ps1 -ServerUrl https://health.example.internal -Wheel $file -Sha256 $digest -PythonExe $python
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https://')]
    [string]$ServerUrl,

    [Parameter(Mandatory = $true)]
    [string]$Wheel,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$Sha256,

    [Parameter(Mandatory = $true)]
    [string]$PythonExe,

    [switch]$CodeStdin,
    [switch]$StageOnly,
    [string]$CaBundle,

    [string]$InstallDir = (Join-Path $env:ProgramFiles 'EndpointHealthAgent'),

    [ValidateRange(5, 1440)]
    [int]$IntervalMinutes = 15
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'AgentPaths.ps1')

$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$TaskName = 'Endpoint Health Agent'
$DataDir = Join-Path $env:ProgramData 'EndpointHealthAgent'
$ConfigPath = Join-Path $DataDir 'agent.json'
$QueueDir = Join-Path $DataDir 'queue'
$VenvDir = Join-Path $InstallDir 'venv'
$AgentPython = Join-Path $VenvDir 'Scripts\python.exe'
$SourceDir = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

function Invoke-Checked {
    param([string]$FilePath, [string[]]$Arguments)
    $priorPath = $env:Path
    try {
        $env:Path = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
        & $FilePath @Arguments
    } finally {
        $env:Path = $priorPath
    }
    if ($LASTEXITCODE -ne 0) {
        throw "$FilePath exited with code $LASTEXITCODE"
    }
}

# --- 1. Python environment --------------------------------------------------------------------
if (-not [IO.Path]::IsPathRooted($PythonExe) -or
    (Split-Path $PythonExe -Leaf) -ne 'python.exe' -or -not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
    throw 'Provide the full path to a trusted all-users python.exe.'
}
$PythonExe = (Resolve-Path -LiteralPath $PythonExe).Path
if (-not $StageOnly -and -not $PythonExe.StartsWith(($env:ProgramFiles + '\'), [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Use a trusted all-users Python under Program Files for a SYSTEM task.'
}
if ((Split-Path $InstallDir -Parent) -ne $env:ProgramFiles) {
    throw 'Choose a dedicated folder directly under Program Files.'
}
$Wheel = (Resolve-Path -LiteralPath $Wheel).Path
if ((Split-Path $Wheel -Leaf) -notmatch '^endpoint_health_agent-[a-zA-Z0-9._-]+\.whl$') {
    throw 'Expected an endpoint_health_agent wheel.'
}
if ($PSCmdlet.ShouldProcess($VenvDir, 'Create virtual environment and install agent')) {
    Initialize-AgentDirectory -LiteralPath $InstallDir
    Assert-AgentTree -LiteralPath $InstallDir
    if (Test-Path -LiteralPath $VenvDir) { throw 'Review and uninstall the old agent before installing.' }
    $staged = Join-Path $InstallDir (Split-Path $Wheel -Leaf)
    Copy-Item -LiteralPath $Wheel -Destination $staged -Force
    try {
        if ((Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash -ne $Sha256) { throw 'Wheel hash mismatch.' }
        Invoke-Checked $PythonExe @('-I', '-c', 'import sys; sys.exit(sys.version_info < (3,11))')
        Invoke-Checked $PythonExe @('-I', '-m', 'venv', $VenvDir)
        $pip = @('-I', '-m', 'pip', '--isolated')
        $lock = Join-Path $SourceDir 'requirements-agent.lock'
        Invoke-Checked $AgentPython ($pip + @('install', '--no-cache-dir', '--only-binary=:all:', '--require-hashes', '-r', $lock))
        Invoke-Checked $AgentPython ($pip + @('install', '--no-index', '--no-deps', $staged))
        Invoke-Checked $AgentPython ($pip + @('check'))
    } finally {
        Remove-Item -LiteralPath $staged -Force
    }
}

# --- 2. Private data folder (holds the device token) ------------------------------------------
if ($PSCmdlet.ShouldProcess($DataDir, 'Create data folder readable only by SYSTEM and Administrators')) {
    Initialize-AgentDirectory -LiteralPath $DataDir
    Initialize-AgentDirectory -LiteralPath $QueueDir
    Assert-AgentTree -LiteralPath $DataDir
}

if ($StageOnly) { return }

# --- 3. Enrollment ----------------------------------------------------------------------------
if ($PSCmdlet.ShouldProcess($ServerUrl, 'Enroll this device')) {
    $enrollArgs = @('-I', '-m', 'eha_agent', 'enroll', '--server', $ServerUrl,
        '--config', $ConfigPath, '--queue-dir', $QueueDir)
    if ($CodeStdin) { $enrollArgs += @('--code-stdin') }
    if ($CaBundle) {
        if (-not (Test-Path -LiteralPath $CaBundle)) { throw "CA bundle not found: $CaBundle" }
        $bundle = Join-Path $InstallDir 'ca.pem'
        Copy-Item -LiteralPath $CaBundle -Destination $bundle -Force
        $enrollArgs += @('--ca-bundle', $bundle)
    }
    Invoke-Checked $AgentPython $enrollArgs
}

# --- 4. Scheduled task ------------------------------------------------------------------------
$action = New-ScheduledTaskAction -Execute $AgentPython `
    -Argument "-I -m eha_agent run --config `"$ConfigPath`"" `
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
