#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Lets this computer connect to a Windows test machine that isn't in a domain.

.DESCRIPTION
    Outside a domain, Windows only connects over HTTP to computers listed in TrustedHosts. This adds the
    names you give to that list, keeps what is already there, and checks that each one answers. Run it once,
    as administrator, on the computer you collect from. Collecting itself needs no administrator rights.

    The list applies to everyone who uses this computer, and a listed computer isn't asked to prove who it
    is, so list only your own test machines. Wildcards are refused. -Undo removes the names again.

.PARAMETER Computer
    One or more computer names or IPv4 addresses, as you will write them after --computer.

.PARAMETER Undo
    Remove these names from the list instead.

.EXAMPLE
    .\setup_controller.ps1 -Computer LAB-VM

.EXAMPLE
    .\setup_controller.ps1 -Computer LAB-VM -Undo
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$')] [string[]] $Computer,
    [switch] $Undo
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$TrustedHosts = 'WSMan:\localhost\Client\TrustedHosts'

if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
    throw 'This computer is joined to a domain, where TrustedHosts is not needed. This script is for test machines you own.'
}

# The setting can only be read and changed while the WinRM service runs. It is stopped again afterwards;
# starting it does not open this computer to remote connections.
$wasRunning = (Get-Service -Name WinRM).Status -eq 'Running'
if (-not $wasRunning) { Start-Service -Name WinRM }
try {
    $current = @(([string](Get-Item $TrustedHosts).Value) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($Undo) { $new = @($current | Where-Object { $Computer -notcontains $_ }) }
    elseif ($current -contains '*') {
        $new = $current
        Write-Warning 'TrustedHosts already allows every computer (*). A list of names is safer.'
    }
    else { $new = @($current + $Computer | Select-Object -Unique) }
    if (($new -join ',') -ne ($current -join ',')) { Set-Item $TrustedHosts -Value ($new -join ',') -Force }
    Write-Host "TrustedHosts is now: $(if ($new.Count) { $new -join ', ' } else { '(empty)' })"

    if (-not $Undo) {
        foreach ($name in $Computer) {
            try {
                Test-WSMan -ComputerName $name | Out-Null
                Write-Host "$name answers."
            }
            catch {
                Write-Warning ("$name does not answer yet. Check that it is on, that setup_target.ps1 ran there, and " +
                    "that both computers are on the same network. If the name isn't found, use its IP address.")
            }
        }
    }
}
finally {
    if (-not $wasRunning) { Stop-Service -Name WinRM -Force }
}
