# Test harness for collect_windows.ps1 on any computer with PowerShell 7.
#
# Defines a stand-in Get-WinEvent that serves events from the JSON file named by
# $env:CINDERTRACE_FAKE_EVENTS, then runs the real collector script with the same arguments.
# A function named Get-WinEvent wins over the cmdlet, and the collector (run as a child scope)
# sees it, so the collector's own code runs unchanged.
#
# The JSON: {"channels": {"<name>": {"enabled": true, "deny": false, "fail_after": -1,
#                                     "events": [{"id": 4625, "time": "<ISO UTC>", "level": "...", "xml": "..."}]}}}
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string[]] $Channel,
    [Parameter(Mandatory = $true)] [string] $StartUtc,
    [int] $MaxEvents = 5000,
    [string[]] $EventId = @()
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$global:CindertraceFakeEvents = Get-Content -Raw -LiteralPath $env:CINDERTRACE_FAKE_EVENTS | ConvertFrom-Json

function Get-Option {
    param($Object, [string] $Name, $Default)
    if ($Object.PSObject.Properties.Name -contains $Name) { return $Object.$Name }
    return $Default
}

function Get-FakeChannel {
    param([string] $Name, [System.Management.Automation.PSCmdlet] $Caller)
    $match = $global:CindertraceFakeEvents.channels.PSObject.Properties | Where-Object { $_.Name -eq $Name }
    if ($null -eq $match) {
        $Caller.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
            [System.Exception]::new("There is not an event log on the localhost computer that matches `"$Name`"."),
            'NoMatchingLogsFound', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $Name))
    }
    $channel = $match.Value
    if (Get-Option $channel 'deny' $false) { throw [System.UnauthorizedAccessException]::new('Attempted to perform an unauthorized operation.') }
    return $channel
}

function Get-WinEvent {
    [CmdletBinding()]
    param([string] $ListLog, [hashtable] $FilterHashtable, [int] $MaxEvents = [int]::MaxValue)
    if ($ListLog) {
        $channel = Get-FakeChannel -Name $ListLog -Caller $PSCmdlet
        return [pscustomobject]@{ LogName = $ListLog; IsEnabled = [bool](Get-Option $channel 'enabled' $true) }
    }
    $channel = Get-FakeChannel -Name $FilterHashtable.LogName -Caller $PSCmdlet
    $start = [datetime]$FilterHashtable.StartTime
    $ids = @()
    if ($FilterHashtable.ContainsKey('Id')) { $ids = @($FilterHashtable.Id) }
    $failAfter = [int](Get-Option $channel 'fail_after' -1)
    $selected = @($channel.events | Where-Object {
            ([datetime]::Parse($_.time, [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal') -ge $start) -and
            ($ids.Count -eq 0 -or $ids -contains [int]$_.id) } | Select-Object -First $MaxEvents)
    if ($selected.Count -eq 0) {
        $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
            [System.Exception]::new('No events were found that match the specified selection criteria.'),
            'NoMatchingEventsFound', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null))
    }
    $sent = 0
    foreach ($item in $selected) {
        if ($failAfter -ge 0 -and $sent -ge $failAfter) { throw [System.IO.IOException]::new('The handle is invalid.') }
        $record = [pscustomobject]@{ Xml = [string]$item.xml }
        if ($item.level -eq '!throw') {
            $record | Add-Member -MemberType ScriptProperty -Name LevelDisplayName -Value { throw 'no provider metadata' }
        }
        else {
            $record | Add-Member -MemberType NoteProperty -Name LevelDisplayName -Value ([string]$item.level)
        }
        $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
        $record
        $sent++
    }
}

$collector = $env:CINDERTRACE_COLLECTOR
& $collector @PSBoundParameters
exit $LASTEXITCODE
