<#
.SYNOPSIS
  Installs or removes the hardened FishRuntime Windows Scheduled Task for the current user.

.DESCRIPTION
  Registers an interactive user-logon Scheduled Task named "FishRuntime" (configurable)
  with a configurable logon delay (default: PT1M / 60 seconds so Keeper initializes first),
  no execution time limit (PT0S), automatic restart (999 retries at 1-minute intervals),
  battery-safe execution, and zero hardcoded user paths.

.EXAMPLE
  .\install-task.ps1
  .\install-task.ps1 -ExecutablePath "$env:LOCALAPPDATA\Programs\fish-runtime\fish-runtime.exe" -StartNow
  .\install-task.ps1 -LogonDelay (New-TimeSpan -Seconds 30) -StartNow
  .\install-task.ps1 -Uninstall
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [string]$TaskName = 'FishRuntime',

  [string]$ExecutablePath = (Join-Path $env:LOCALAPPDATA 'Programs\fish-runtime\fish-runtime.exe'),

  [string]$Arguments = '',

  [TimeSpan]$LogonDelay = (New-TimeSpan -Seconds 60),

  [switch]$StartNow,

  [switch]$Uninstall,

  [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Uninstall) {
  $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  if (-not $existing) {
    Write-Host "Scheduled task '$TaskName' is not installed."
    return
  }
  if ($PSCmdlet.ShouldProcess($TaskName, 'Unregister scheduled task')) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'."
  }
  return
}

if (-not $ExecutablePath) {
  throw 'ExecutablePath must not be empty.'
}

if ($LogonDelay -lt [TimeSpan]::Zero) {
  throw 'LogonDelay must be greater than or equal to 00:00:00.'
}

if (($LogonDelay.Ticks % [TimeSpan]::TicksPerSecond) -ne 0) {
  throw 'LogonDelay must be specified in whole seconds (Task Scheduler does not accept fractional seconds).'
}

if (-not $PSBoundParameters.ContainsKey('ExecutablePath') -and -not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) {
  $legacyDirExe = Join-Path $env:LOCALAPPDATA 'Programs\Fish\fish-runtime.exe'
  if (Test-Path -LiteralPath $legacyDirExe -PathType Leaf) {
    $ExecutablePath = $legacyDirExe
  }
}

if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) {
  if (-not $Force) {
    throw "Fish runtime executable not found at '$ExecutablePath'. Install Fish first or pass -ExecutablePath / -Force."
  }
  $resolvedExe = [System.IO.Path]::GetFullPath($ExecutablePath)
} else {
  $resolvedExe = (Resolve-Path -LiteralPath $ExecutablePath).Path
}

$workingDir = Split-Path -Path $resolvedExe -Parent
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

$actionParams = @{
  Execute          = $resolvedExe
  WorkingDirectory = $workingDir
}
if ($Arguments) {
  $actionParams.Argument = $Arguments
}

$action = New-ScheduledTaskAction @actionParams
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
$logonDelayIso = 'PT0S'
if ($LogonDelay -gt [TimeSpan]::Zero) {
  $logonDelayIso = [System.Xml.XmlConvert]::ToString($LogonDelay)
  $trigger.Delay = $logonDelayIso
}
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited

$settings = New-ScheduledTaskSettingsSet `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) `
  -RestartCount 999 `
  -RestartInterval (New-TimeSpan -Minutes 1) `
  -MultipleInstances IgnoreNew

$settings.DisallowStartIfOnBatteries = $false
$settings.StopIfGoingOnBatteries = $false
$settings.ExecutionTimeLimit = 'PT0S'

$description = 'Runs the headless Fish Keeper-native agent browser runtime at user logon.'

if ($PSCmdlet.ShouldProcess($TaskName, "Register scheduled task for '$resolvedExe'")) {
  Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description $description `
    -Force | Out-Null

  Write-Host "Registered scheduled task '$TaskName' for $currentUser -> $resolvedExe (LogonDelay=$logonDelayIso)"

  if ($StartNow) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Started scheduled task '$TaskName'."
  }
}
