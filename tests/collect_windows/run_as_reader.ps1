# Runs the collector as the account setup_target.ps1 made, for the live test in test_collect_remote.py.
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$secure = New-Object System.Security.SecureString
foreach ($character in $env:CINDERTRACE_REMOTE_PASSWORD.ToCharArray()) { $secure.AppendChar($character) }
$credential = New-Object System.Management.Automation.PSCredential($env:CINDERTRACE_READER_USER, $secure)
$env:CINDERTRACE_REMOTE_PASSWORD = ''

# The other account can't read this one's folders, so the script goes to a shared one and temp files to Windows'.
$copy = Join-Path $env:PUBLIC 'ct_collect_windows.ps1'
Copy-Item -LiteralPath $env:CT_COLLECTOR -Destination $copy -Force
$env:TEMP = Join-Path $env:SystemRoot 'Temp'
$env:TMP = $env:TEMP
try {
    $process = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -ArgumentList "-NoLogo -NoProfile -NonInteractive -File $copy -Channel Security,System -StartUtc $env:CT_START" `
        -WorkingDirectory "$env:SystemRoot\System32" -Credential $credential `
        -RedirectStandardOutput $env:CT_OUT -RedirectStandardError $env:CT_ERR -Wait -PassThru
    "exit code $($process.ExitCode)"
}
finally { Remove-Item -LiteralPath $copy -Force }
