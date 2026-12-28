#Requires -Version 5.1
<#
.SYNOPSIS
    Runs collect_windows.ps1 on another Windows computer over PowerShell remoting and prints its output here.

.DESCRIPTION
    `cindertrace collect windows --computer NAME` runs this script; you can also run it by hand.
    It opens one session to the computer, sends the collector that sits next to this file
    (collect_windows.ps1), prints the JSON lines it returns, and closes the session. The collector runs
    in memory over there: no file is copied to the computer and nothing is installed on it.

    Without -UserName the session uses the account you are signed in with. With -UserName the password
    is read from standard input, as one line holding the base64 of its UTF-8 bytes, so it never appears
    on a command line and any character survives the console's code page. Base64 hides nothing; what
    protects the password is that it only travels through a pipe between two of your own processes.

    A connection that fails prints one line and exits with 3:

        {"kind":"error","code":"connect","reason":"ServerNotTrusted","message":"..."}

.PARAMETER ComputerName
    The computer to read, as a name or an IPv4 address.

.PARAMETER UserName
    The account to connect with, such as LAB-VM\ct_reader. The password comes from standard input.

.PARAMETER UseSsl
    Connect over HTTPS (port 5986). The computer's certificate must be one this computer trusts.

.PARAMETER Channel
    Passed to the collector, as are StartUtc, MaxEvents and EventId. See collect_windows.ps1.

.EXAMPLE
    .\collect_windows_remote.ps1 -ComputerName SRV01 -Channel System -StartUtc 2026-12-20T00:00:00Z
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $ComputerName,
    [string] $UserName = '',
    [switch] $UseSsl,
    [Parameter(Mandatory = $true)] [string[]] $Channel,
    [Parameter(Mandatory = $true)] [string] $StartUtc,
    [int] $MaxEvents = 5000,
    [string[]] $EventId = @()
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'


function Write-ErrorLine {
    # One error record as a line of ASCII JSON.
    param([string] $Code, [string] $Reason, [string] $Message)
    $json = ConvertTo-Json -InputObject ([ordered]@{ kind = 'error'; code = $Code; reason = $Reason; message = $Message }) -Compress
    [regex]::Replace($json, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
}


function ConvertTo-Credential {
    # The base64 line from standard input as a credential. Returns nothing when it can't be read.
    param([string] $Name, [string] $Line)
    if ([string]::IsNullOrWhiteSpace($Line)) { return }
    try { $text = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($Line.Trim())) }
    catch { return }
    if ($text.Length -eq 0) { return }
    $secure = New-Object System.Security.SecureString
    foreach ($character in $text.ToCharArray()) { $secure.AppendChar($character) }
    $secure.MakeReadOnly()
    return New-Object System.Management.Automation.PSCredential($Name, $secure)
}


if ($ComputerName -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$') {
    Write-ErrorLine -Code 'bad_request' -Message "Not a computer name: '$ComputerName'."
    exit 2
}
if ($UserName -and $UserName -notmatch '^[\w.][\w .@$\\-]{0,255}$') {
    Write-ErrorLine -Code 'bad_request' -Message "Not an account name: '$UserName'."
    exit 2
}

$credential = $null
if ($UserName) {
    $line = [System.Console]::In.ReadLine()
    if ($null -eq $line) { $line = [string](@($input) | Select-Object -First 1) }  # PowerShell itself may have read it
    $credential = ConvertTo-Credential -Name $UserName -Line $line
    $line = $null
    if ($null -eq $credential) {
        Write-ErrorLine -Code 'bad_request' -Message 'No password arrived on standard input.'
        exit 2
    }
}

$connection = @{
    ComputerName  = $ComputerName
    # NoMachineProfile: the account's Windows profile is not loaded over there; the collector needs none of it.
    # IdleTimeout: the computer ends the session by itself two minutes after losing contact.
    SessionOption = New-PSSessionOption -NoMachineProfile -OpenTimeout 30000 -IdleTimeout 120000
}
if ($UseSsl) { $connection['UseSSL'] = $true }
if ($null -ne $credential) { $connection['Credential'] = $credential }

$exitCode = 0
$session = $null
try {
    try { $session = New-PSSession @connection }
    catch {
        $reason = ([string]$_.FullyQualifiedErrorId -split ',')[0]
        Write-ErrorLine -Code 'connect' -Reason $reason -Message ([string]$_.Exception.Message)
        exit 3
    }
    # Everything is passed as arguments, never put into the script's text; the collector checks it again.
    $values = @(($Channel -join ','), $StartUtc, $MaxEvents, ($EventId -join ','))
    try {
        Invoke-Command -Session $session -FilePath (Join-Path $PSScriptRoot 'collect_windows.ps1') -ArgumentList $values |
            ForEach-Object { [string]$_ }
    }
    catch [System.Management.Automation.Remoting.PSRemotingTransportException] {
        Write-ErrorLine -Code 'connect' -Reason 'ConnectionLost' -Message ([string]$_.Exception.Message)
        $exitCode = 3
    }
    catch {
        Write-ErrorLine -Code 'unexpected' -Message ([string]$_.Exception.Message)
        $exitCode = 1
    }
}
finally {
    if ($null -ne $session -and $session.State -eq 'Opened') { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
}
exit $exitCode
