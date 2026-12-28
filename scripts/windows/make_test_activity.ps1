#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Makes a few harmless events on a test machine, so the example hunts have something to find.

.DESCRIPTION
    Run it inside the VM after setup_target.ps1, as administrator. It makes:

      - failed logons (event 4625) for an account that doesn't exist, so none can be locked out;
      - one new service (event 7045), never started, and removed again straight away.

    Hunt for them with failed_logons and new_services from examples/windows_hunts.py.

.PARAMETER FailedLogons
    How many failed logons to make (1 to 50, default 6; failed_logons looks for 5 or more).
#>
[CmdletBinding()]
param([ValidateRange(1, 50)] [int] $FailedLogons = 6)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
    throw 'This computer is joined to a domain. This script is only for test machines you own.'
}

$nobody = 'ct_nobody'
if (Get-LocalUser -Name $nobody -ErrorAction SilentlyContinue) { throw "There is a real account named $nobody; not using it." }
$guess = New-Object System.Security.SecureString
foreach ($character in [guid]::NewGuid().ToString().ToCharArray()) { $guess.AppendChar($character) }
$credential = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$nobody", $guess)
$refused = 0
foreach ($n in 1..$FailedLogons) {
    try { Start-Process -FilePath "$env:SystemRoot\System32\whoami.exe" -WorkingDirectory "$env:SystemRoot\System32" -Credential $credential }
    catch { $refused++ }
}
Write-Host "$refused failed logon(s) for $nobody."

$service = 'cindertrace-lab-test'
New-Service -Name $service -BinaryPathName "$env:SystemRoot\System32\cmd.exe /c exit" -StartupType Manual | Out-Null
& "$env:SystemRoot\System32\sc.exe" delete $service | Out-Null
if ($LASTEXITCODE -ne 0) { throw "The service $service was created but could not be removed; run: sc.exe delete $service" }
Write-Host "One service, $service, installed and removed."
