#Requires -Version 5.1
<#
.SYNOPSIS
    Reads Windows event log channels on this computer and writes each event as one JSON line.

.DESCRIPTION
    `cindertrace collect windows` runs this script; you can also run it by hand to see what it does.
    It only reads. It never writes a file, changes a setting or log, or runs anything except
    Get-WinEvent. Everything it prints goes to standard output, one JSON object per line:

        {"kind":"start", ...}                         who and what was asked for
        {"kind":"channel_start","channel":"System"}   then, for each channel:
        {"kind":"event","channel":"System","level":"Information","xml":"<Event ...>"}
        {"kind":"channel_end","channel":"System","status":"ok","count":12,"truncated":false}
        {"kind":"end","count":12}                     the last line: the run finished

    A failure on one channel (not found, access denied, disabled) is reported on its channel_end
    line and the other channels are still read. A bad argument or an unexpected failure prints one
    {"kind":"error",...} line and exits with 2 or 1. The output is ASCII only (other characters are
    \uXXXX escapes), so it reads the same whatever the console's code page.

.PARAMETER Channel
    One or more channel names, such as System or Microsoft-Windows-Sysmon/Operational. A single
    comma-separated string works too, which is how cindertrace passes several channels.

.PARAMETER StartUtc
    Read events created at or after this UTC time, written as yyyy-MM-ddTHH:mm:ssZ.

.PARAMETER MaxEvents
    The most events to read per channel, newest first (1 to 200000, default 5000).

.PARAMETER EventId
    Only these event IDs (up to 20, each 0 to 65535). Comma-separated or an array.

.EXAMPLE
    .\collect_windows.ps1 -Channel System -StartUtc 2026-12-20T00:00:00Z -MaxEvents 50

.EXAMPLE
    .\collect_windows.ps1 -Channel Security -StartUtc 2026-12-20T00:00:00Z -EventId 4624,4625 > logons.jsonl
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string[]] $Channel,
    [Parameter(Mandatory = $true)] [string] $StartUtc,
    [int] $MaxEvents = 5000,
    [string[]] $EventId = @()
)
# The values are checked in Get-ValidatedRequest, so a bad one gives a JSON error line too.

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$script:ProtocolVersion = 1
$script:ChannelPattern = '^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,254}$'
$script:MaxChannels = 16
$script:MaxEventIds = 20
$script:MaxEventsLimit = 200000
$script:EventTotal = 0
$script:ExitCode = 1


function ConvertTo-JsonLine {
    # One record as one line of ASCII JSON: anything outside ASCII becomes a \uXXXX escape.
    param([Parameter(Mandatory = $true)] [System.Collections.IDictionary] $Record)
    $json = ConvertTo-Json -InputObject $Record -Compress -Depth 3
    if ($json -match '[^\x00-\x7F]') {
        $json = [regex]::Replace($json, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
    }
    return $json
}


function Split-ListArgument {
    # "a,b" and @("a", "b") both become @("a", "b"); blanks are dropped.
    param([string[]] $Values)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($value in @($Values)) {
        foreach ($part in ([string]$value -split ',')) {
            $trimmed = $part.Trim()
            if ($trimmed.Length -gt 0) { $out.Add($trimmed) }
        }
    }
    return $out.ToArray()
}


function Get-ValidatedRequest {
    # Checks every argument. Returns @{ Error = '...' } for a bad one, else the request as a hashtable.
    param(
        [string[]] $Channel,
        [string] $StartUtc,
        [int] $MaxEvents,
        [string[]] $EventId
    )
    $channels = @(Split-ListArgument $Channel | Select-Object -Unique)
    if ($channels.Count -eq 0) { return @{ Error = 'No channel was given.' } }
    if ($channels.Count -gt $script:MaxChannels) {
        return @{ Error = "At most $($script:MaxChannels) channels per run." }
    }
    foreach ($name in $channels) {
        if ($name -notmatch $script:ChannelPattern) {
            return @{ Error = "Not a channel name: '$name'. Use letters, digits, space and . _ / -" }
        }
    }

    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $start = [datetime]::MinValue
    $ok = [datetime]::TryParseExact($StartUtc, "yyyy-MM-dd'T'HH:mm:ss'Z'",
        [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref] $start)
    if (-not $ok) { return @{ Error = "StartUtc is not a valid time: '$StartUtc'." } }
    if ($start -gt [datetime]::UtcNow.AddMinutes(5)) {
        return @{ Error = 'StartUtc is in the future.' }
    }

    if ($MaxEvents -lt 1 -or $MaxEvents -gt $script:MaxEventsLimit) {
        return @{ Error = 'MaxEvents must be between 1 and 200000.' }
    }

    $ids = New-Object System.Collections.Generic.List[int]
    foreach ($text in (Split-ListArgument $EventId)) {
        $id = 0
        if (-not [int]::TryParse($text, [System.Globalization.NumberStyles]::None,
                [System.Globalization.CultureInfo]::InvariantCulture, [ref] $id) -or $id -gt 65535) {
            return @{ Error = "Not an event ID: '$text'. Use whole numbers from 0 to 65535." }
        }
        if (-not $ids.Contains($id)) { $ids.Add($id) }
    }
    if ($ids.Count -gt $script:MaxEventIds) {
        return @{ Error = "At most $($script:MaxEventIds) event IDs per run." }
    }

    return @{ Error = ''; Channels = $channels; Start = $start; MaxEvents = $MaxEvents; EventIds = $ids.ToArray() }
}


function Get-FailureStatus {
    # Sorts a Get-WinEvent failure into a status that cindertrace explains to the person.
    param([Parameter(Mandatory = $true)] [System.Management.Automation.ErrorRecord] $ErrorRecord)
    $id = [string]$ErrorRecord.FullyQualifiedErrorId
    if ($id -like 'NoMatchingEventsFound*') { return 'no_events' }
    if ($id -like 'NoMatchingLogsFound*') { return 'not_found' }
    $exception = $ErrorRecord.Exception
    while ($null -ne $exception) {
        $type = $exception.GetType().FullName
        if ($type -eq 'System.UnauthorizedAccessException') { return 'access_denied' }
        if ($type -eq 'System.Diagnostics.Eventing.Reader.EventLogNotFoundException') { return 'not_found' }
        $exception = $exception.InnerException
    }
    return 'failed'
}


function New-EventLine {
    # One event as a JSON line: the event's own XML plus its level as Windows names it.
    param(
        [Parameter(Mandatory = $true)] $EventRecord,
        [Parameter(Mandatory = $true)] [string] $Channel
    )
    $level = ''
    try { $level = [string]$EventRecord.LevelDisplayName } catch { $level = '' }  # some providers have no names
    return ConvertTo-JsonLine ([ordered]@{
        kind    = 'event'
        channel = $Channel
        level   = $level
        xml     = [string]$EventRecord.ToXml()
    })
}


function Read-Channel {
    # Writes channel_start, the channel's events, then channel_end. Never throws for a channel problem.
    param(
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [datetime] $Start,
        [Parameter(Mandatory = $true)] [int] $MaxEvents,
        [int[]] $EventIds = @()
    )
    ConvertTo-JsonLine ([ordered]@{ kind = 'channel_start'; channel = $Name })
    $result = [ordered]@{ kind = 'channel_end'; channel = $Name; status = 'ok'; count = 0; truncated = $false; message = '' }
    $counter = @{ Value = 0 }
    try {
        $log = Get-WinEvent -ListLog $Name -ErrorAction Stop
        if (-not $log.IsEnabled) {
            $result.status = 'disabled'
            $result.message = 'The channel exists but is turned off, so it holds no new events.'
        }
        else {
            $filter = @{ LogName = $Name; StartTime = $Start }
            if ($EventIds.Count -gt 0) { $filter['Id'] = $EventIds }
            Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop | ForEach-Object {
                New-EventLine -EventRecord $_ -Channel $Name
                $counter.Value++
            }
        }
    }
    catch {
        $status = Get-FailureStatus $_
        if ($status -ne 'no_events') {
            $result.status = $status
            $result.message = [string]$_.Exception.Message
        }
    }
    $result.count = $counter.Value
    $script:EventTotal += $counter.Value
    $result.truncated = ($result.status -eq 'ok' -and $counter.Value -ge $MaxEvents)
    ConvertTo-JsonLine $result
}


function Invoke-Collector {
    # The whole run, written to the output as JSON lines. Sets $script:ExitCode:
    # 0 finished (channel problems are on their channel_end lines), 1 unexpected failure, 2 bad arguments.
    param(
        [string[]] $Channel,
        [string] $StartUtc,
        [int] $MaxEvents,
        [string[]] $EventId
    )
    $script:ExitCode = 1
    $script:EventTotal = 0
    $request = Get-ValidatedRequest -Channel $Channel -StartUtc $StartUtc -MaxEvents $MaxEvents -EventId $EventId
    if ($request.Error) {
        ConvertTo-JsonLine ([ordered]@{ kind = 'error'; code = 'bad_request'; message = $request.Error })
        $script:ExitCode = 2
        return
    }
    if ($null -eq (Get-Command -Name Get-WinEvent -ErrorAction SilentlyContinue)) {
        ConvertTo-JsonLine ([ordered]@{ kind = 'error'; code = 'unsupported'
                message = 'Get-WinEvent is not available here; the collector runs on Windows only.' })
        return
    }
    try {
        ConvertTo-JsonLine ([ordered]@{
            kind          = 'start'
            protocol      = $script:ProtocolVersion
            computer      = [string][System.Environment]::MachineName
            powershell    = $PSVersionTable.PSVersion.ToString()
            language_mode = [string]$ExecutionContext.SessionState.LanguageMode
            start_utc     = $request.Start.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
            max_events    = $request.MaxEvents
            channels      = $request.Channels
            event_ids     = $request.EventIds
        })
        foreach ($name in $request.Channels) {
            Read-Channel -Name $name -Start $request.Start -MaxEvents $request.MaxEvents -EventIds $request.EventIds
        }
        ConvertTo-JsonLine ([ordered]@{ kind = 'end'; count = $script:EventTotal })
        $script:ExitCode = 0
    }
    catch {
        ConvertTo-JsonLine ([ordered]@{ kind = 'error'; code = 'unexpected'; message = [string]$_.Exception.Message })
        $script:ExitCode = 1
    }
}


# Run, unless the file is dot-sourced to load the functions on their own.
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Collector -Channel $Channel -StartUtc $StartUtc -MaxEvents $MaxEvents -EventId $EventId
    # Sent to another computer it isn't a file, and `exit` there would close the session under the output.
    if ($PSCommandPath) { exit $script:ExitCode }
}
