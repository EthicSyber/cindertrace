#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Prepares a Windows test machine (a VM) so another computer can read its event logs with cindertrace.

.DESCRIPTION
    Run it inside the VM, in Windows PowerShell as administrator. It:

      1. creates a local account that can only connect remotely and read event logs
         (Remote Management Users and Event Log Readers; it is not an administrator);
      2. turns on PowerShell remoting, and limits it to computers on the VM's own subnet;
      3. records logons (successful and failed) and new processes in the Security log.

    What was there before is saved first, in C:\ProgramData\cindertrace-lab\target.json, and -Undo puts it
    back. It refuses to run on a computer joined to a domain: this is for test machines you own.

.PARAMETER ReaderName
    The account to create (default ct_reader).

.PARAMETER Password
    Its password, as a SecureString. Asked for when left out.

.PARAMETER Undo
    Remove the account and put remoting, the firewall and auditing back as they were.

.EXAMPLE
    .\setup_target.ps1

.EXAMPLE
    .\setup_target.ps1 -Undo
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z][A-Za-z0-9_-]{0,19}$')] [string] $ReaderName = 'ct_reader',
    [System.Security.SecureString] $Password,
    [switch] $Undo
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$StateFolder = Join-Path $env:ProgramData 'cindertrace-lab'
$StateFile = Join-Path $StateFolder 'target.json'
$AuditFile = Join-Path $StateFolder 'audit.csv'
$PolicyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$PolicyName = 'LocalAccountTokenFilterPolicy'
$ListenerKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener\*+HTTP'
$FirewallRules = 'WINRM-HTTP-In-TCP*'
# Groups and audit categories by ID, because their names change with the Windows language.
$ReaderGroups = @('S-1-5-32-580', 'S-1-5-32-573')   # Remote Management Users, Event Log Readers
$AuditIds = @('{0CCE9215-69AE-11D9-BED3-505054503030}',   # Logon
    '{0CCE922B-69AE-11D9-BED3-505054503030}')             # Process Creation


function Invoke-AuditPol {
    param([string[]] $Arguments)
    $output = & "$env:SystemRoot\System32\auditpol.exe" @Arguments
    if ($LASTEXITCODE -ne 0) { throw "auditpol $($Arguments -join ' ') failed: $output" }
}

function Get-TokenPolicy {
    # The policy's value, or $null when it isn't set.
    $item = Get-ItemProperty -Path $PolicyKey
    if ($item.PSObject.Properties.Name -contains $PolicyName) { return [int]$item.$PolicyName }
    return $null
}

function Restore-TokenPolicy {
    param($Value)
    if ($null -ne $Value) { Set-ItemProperty -Path $PolicyKey -Name $PolicyName -Value ([int]$Value) -Type DWord }
    elseif ($null -ne (Get-TokenPolicy)) { Remove-ItemProperty -Path $PolicyKey -Name $PolicyName }
}

function Get-State {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'"
    $rules = @(Get-NetFirewallRule -Name $FirewallRules -ErrorAction SilentlyContinue | ForEach-Object {
            [ordered]@{ Name = $_.Name; Enabled = [string]$_.Enabled
                RemoteAddress = @(($_ | Get-NetFirewallAddressFilter).RemoteAddress) } })
    [ordered]@{
        Reader = $ReaderName; ServiceStart = [string]$service.StartMode; ServiceRunning = ($service.State -eq 'Running')
        HadListener = (Test-Path -LiteralPath $ListenerKey); TokenPolicy = Get-TokenPolicy; Rules = $rules
    }
}

function Invoke-Setup {
    if (Test-Path -LiteralPath $StateFile) {
        throw "This computer is already set up. Run this script with -Undo first to start again."
    }
    if (Get-LocalUser -Name $ReaderName -ErrorAction SilentlyContinue) {
        throw "An account named $ReaderName already exists; choose another with -ReaderName."
    }
    if ($null -eq $Password) { $Password = Read-Host -AsSecureString "Choose a password for the new account $ReaderName" }
    if ($Password.Length -eq 0) { throw 'The password is empty; Windows does not allow remoting with a blank password.' }

    New-Item -ItemType Directory -Path $StateFolder -Force | Out-Null
    if (Test-Path -LiteralPath $AuditFile) { Remove-Item -LiteralPath $AuditFile }
    Invoke-AuditPol @('/backup', "/file:$AuditFile")
    $state = Get-State
    ConvertTo-Json -InputObject $state -Depth 4 | Set-Content -LiteralPath $StateFile -Encoding UTF8

    Write-Host "1/3  Creating $ReaderName..."
    New-LocalUser -Name $ReaderName -Password $Password -Description 'cindertrace lab: reads event logs remotely' | Out-Null
    foreach ($sid in $ReaderGroups) { Add-LocalGroupMember -SID $sid -Member $ReaderName }

    Write-Host '2/3  Turning on PowerShell remoting for this subnet...'
    Enable-PSRemoting -SkipNetworkProfileCheck -Force | Out-Null
    Get-NetFirewallRule -Name $FirewallRules | Set-NetFirewallRule -RemoteAddress LocalSubnet
    # Turning remoting on can give local administrators full rights over the network. The reader doesn't need that.
    Restore-TokenPolicy $state.TokenPolicy

    Write-Host '3/3  Recording logons and new processes in the Security log...'
    foreach ($id in $AuditIds) { Invoke-AuditPol @('/set', "/subcategory:$id", '/success:enable', '/failure:enable') }

    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' } |
            ForEach-Object { $_.IPAddress })
    Write-Host ''
    Write-Host "Ready. This computer is $env:COMPUTERNAME ($($addresses -join ', '))."
    Write-Host 'On the computer you collect from, as administrator, once:'
    Write-Host "  .\setup_controller.ps1 -Computer $env:COMPUTERNAME"
    Write-Host 'Then, without administrator rights:'
    Write-Host "  cindertrace collect windows --computer $env:COMPUTERNAME --user $env:COMPUTERNAME\$ReaderName --channel Security --channel System"
}

function Invoke-Undo {
    if (-not (Test-Path -LiteralPath $StateFile)) { throw 'There is nothing to undo: this script has not set up this computer.' }
    $state = Get-Content -Raw -LiteralPath $StateFile | ConvertFrom-Json

    if (Get-LocalUser -Name $state.Reader -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $state.Reader }
    Invoke-AuditPol @('/restore', "/file:$AuditFile")

    $saved = @{}
    foreach ($rule in @($state.Rules)) { $saved[$rule.Name] = $rule }
    foreach ($rule in @(Get-NetFirewallRule -Name $FirewallRules -ErrorAction SilentlyContinue)) {
        if ($saved.ContainsKey($rule.Name)) {
            $before = $saved[$rule.Name]
            $rule | Set-NetFirewallRule -RemoteAddress @($before.RemoteAddress) -Enabled $before.Enabled
        }
        else { $rule | Set-NetFirewallRule -Enabled False }
    }
    if (-not $state.ServiceRunning -and (Get-Service -Name WinRM).Status -eq 'Running') {
        # Remoting was off before: refuse remote sessions, remove the listener, then stop the service.
        Disable-PSRemoting -Force -WarningAction SilentlyContinue
        if (-not $state.HadListener) {
            Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTP' } |
                Remove-Item -Recurse -Force
        }
        Stop-Service -Name WinRM -Force
    }
    $startup = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }[[string]$state.ServiceStart]
    if ($startup) { Set-Service -Name WinRM -StartupType $startup }
    Restore-TokenPolicy $state.TokenPolicy

    Remove-Item -LiteralPath $AuditFile, $StateFile
    Write-Host "Undone: the account $($state.Reader) is removed, and remoting, the firewall and auditing are as they were."
}


if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Run this in Windows PowerShell (powershell.exe), not PowerShell 7.' }
if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
    throw 'This computer is joined to a domain. This script is only for test machines you own.'
}
if ($Undo) { Invoke-Undo } else { Invoke-Setup }
