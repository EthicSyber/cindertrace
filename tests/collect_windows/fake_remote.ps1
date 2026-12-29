# Test harness for collect_windows_remote.ps1 on any computer with PowerShell 7.
#
# Defines a stand-in New-PSSession that opens a real remoting session into a second PowerShell process
# on this computer (the same protocol, over pipes in place of the network), with the stand-in Get-WinEvent
# from fake_host.ps1 loaded in it. The remoting script and the collector then run unchanged.
#
#   CINDERTRACE_FAKE_EVENTS    the events the other computer serves (see fake_host.ps1)
#   CINDERTRACE_FAKE_CONNECT   makes the connection fail with this error ID, such as ServerNotTrusted
#   CINDERTRACE_FAKE_PASSWORD  the only password the connection accepts; unset: no credential may be given
#   CINDERTRACE_FAKE_DROP      set: the connection is lost after the first line (a really dead session takes
#                              this pipe transport a minute to notice, so this one is acted out)
#   CINDERTRACE_FAKE_LOG       a file that gets one JSON line saying how the session was asked for
[CmdletBinding()]
param([string] $ComputerName, [string] $UserName, [switch] $UseSsl, [string[]] $Channel, [string] $StartUtc,
    [int] $MaxEvents, [string[]] $EventId)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function New-PSSessionOption {
    # The real one has these parameters on Windows only.
    param([switch] $NoMachineProfile, [int] $OpenTimeout, [int] $IdleTimeout)
    [pscustomobject]@{ NoMachineProfile = [bool]$NoMachineProfile; OpenTimeout = $OpenTimeout; IdleTimeout = $IdleTimeout }
}

function New-PSSession {
    [CmdletBinding()]
    param([string] $ComputerName, [pscredential] $Credential, [switch] $UseSSL, $SessionOption)
    $fail = {
        param($Id)
        $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new(
            [System.Management.Automation.Remoting.PSRemotingTransportException]::new("Connecting to remote server $ComputerName failed."),
            "$Id,PSSessionOpenFailed", 'OpenError', $ComputerName))
    }
    @{ computer = $ComputerName; user = $(if ($Credential) { $Credential.UserName } else { '' }); ssl = [bool]$UseSSL
        no_profile = $SessionOption.NoMachineProfile; secret_left = [bool]$env:CINDERTRACE_REMOTE_SECRET } | ConvertTo-Json -Compress | Set-Content $env:CINDERTRACE_FAKE_LOG
    if ($env:CINDERTRACE_FAKE_CONNECT) { . $fail $env:CINDERTRACE_FAKE_CONNECT; return }
    $given = if ($Credential) { $Credential.GetNetworkCredential().Password } else { $null }
    if ([string]$given -cne [string]$env:CINDERTRACE_FAKE_PASSWORD) { . $fail 'AccessDenied'; return }

    $runspace = [runspacefactory]::CreateOutOfProcessRunspace($null)
    $runspace.Open()
    $session = [System.Management.Automation.Runspaces.PSSession]::Create($runspace, 'Test', $PSCmdlet)
    $text = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'fake_host.ps1')
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
    foreach ($name in 'Get-Option', 'Get-FakeChannel', 'Get-WinEvent') {
        $body = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }.GetNewClosure(), $true).Body.Extent.Text
        Invoke-Command -Session $session -ArgumentList $name, $body.Trim().TrimStart('{').TrimEnd('}') -ScriptBlock {
            param($Name, $Body) Set-Item "function:global:$Name" ([scriptblock]::Create($Body)) }
    }
    Invoke-Command -Session $session -ArgumentList (Get-Content -Raw -LiteralPath $env:CINDERTRACE_FAKE_EVENTS) -ScriptBlock {
        param($Json) $global:CindertraceFakeEvents = $Json | ConvertFrom-Json }
    return $session
}

if ($env:CINDERTRACE_FAKE_DROP) {
    function Invoke-Command {
        [CmdletBinding()]
        param($Session, $FilePath, $ArgumentList, $ScriptBlock)
        if (-not $FilePath) { return Microsoft.PowerShell.Core\Invoke-Command @PSBoundParameters }
        Microsoft.PowerShell.Core\Invoke-Command @PSBoundParameters | Select-Object -First 1
        throw [System.Management.Automation.Remoting.PSRemotingTransportException]::new('The connection was lost.')
    }
}

& $env:CINDERTRACE_COLLECTOR @PSBoundParameters
exit $LASTEXITCODE
