#Requires -Version 5.1
<#
.SYNOPSIS
    Collects event logs from this computer and from test machines, then runs the example hunts over them.

.DESCRIPTION
    Runs the same `cindertrace` commands you would type, one after another, into one local database:

      1. `collect windows` on this computer (skip it with -SkipLocal);
      2. `collect windows --computer ...` for the computers in -Computer, if any;
      3. `lab` for each hunt in examples/windows_hunts.py.

    A step that fails is reported and the next one still runs; the exit code is 1 if any step failed. The
    Security channel of this computer needs a terminal run as administrator, so without one only System is read
    here. The password for -User is asked for by cindertrace and never stored.

.PARAMETER Computer
    Test machines to read over PowerShell remoting.

.PARAMETER User
    The account to connect with, such as LAB-VM\ct_reader.

.PARAMETER Since
    How far back to collect: 30m, 12h, 7d (default 1d).

.PARAMETER Database
    The SQLite file to collect into (default collected.db, in the current folder).

.EXAMPLE
    .\collect_and_hunt.ps1

.EXAMPLE
    .\collect_and_hunt.ps1 -Computer LAB-VM -User LAB-VM\ct_reader -Since 2h
#>
[CmdletBinding()]
param(
    [string[]] $Computer = @(),
    [string] $User = '',
    [ValidatePattern('^(\d+[dhms])+$')] [string] $Since = '1d',
    [string] $Database = 'collected.db',
    [string[]] $Hunt = @('failed_logons', 'new_services', 'log_cleared'),
    [switch] $SkipLocal
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

if ($null -eq (Get-Command -Name cindertrace -ErrorAction SilentlyContinue)) {
    throw 'cindertrace is not on PATH. Install it with `pip install cindertrace`, or activate its environment first.'
}
if ($SkipLocal -and $Computer.Count -eq 0) { throw 'Nothing to collect: name a -Computer or leave out -SkipLocal.' }
$hunts = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'examples/windows_hunts.py'
if (-not (Test-Path -LiteralPath $hunts)) { throw "The example hunts are not at $hunts. Keep this script in its folder." }

$script:Failed = @()

function Invoke-Step {
    param([string] $Title, [string[]] $Arguments)
    Write-Host ''
    Write-Host "== $Title" -ForegroundColor Cyan
    & cindertrace @Arguments
    if ($LASTEXITCODE -ne 0) { $script:Failed += $Title }
}

if (-not $SkipLocal) {
    $arguments = @('collect', 'windows', '--channel', 'System', '--since', $Since, '--sqlite', $Database)
    $identity = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    if ($identity.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { $arguments += @('--channel', 'Security') }
    else { Write-Warning 'Not running as administrator, so the Security channel of this computer is left out.' }
    Invoke-Step -Title 'This computer' -Arguments $arguments
}
if ($Computer.Count -gt 0) {
    $arguments = @('collect', 'windows', '--channel', 'Security', '--channel', 'System', '--since', $Since, '--sqlite', $Database)
    foreach ($name in $Computer) { $arguments += @('--computer', $name) }
    if ($User) { $arguments += @('--user', $User) }
    Invoke-Step -Title ($Computer -join ', ') -Arguments $arguments
}
if (Test-Path -LiteralPath $Database) {
    foreach ($name in $Hunt) { Invoke-Step -Title "Hunt: $name" -Arguments @('lab', "${hunts}:$name", '--sqlite', $Database) }
}

Write-Host ''
if ($script:Failed.Count -gt 0) {
    Write-Warning "These steps failed: $($script:Failed -join '; ')"
    exit 1
}
Write-Host "Done. Everything is in $Database; keep that file on this computer." -ForegroundColor Green
