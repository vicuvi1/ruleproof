<#
  UNTESTED. Runs the Atomic Red Team tests in atomic-tests.json, cleans up, and exports the logs.
  Needs Invoke-AtomicRedTeam and the atomics folder, see README.md.
#>
#Requires -RunAsAdministrator
param(
    [switch]$ThisIsADisposableVM,
    [string]$Atomics = 'C:\AtomicRedTeam\atomics',
    [string]$Exports = (Join-Path $PSScriptRoot 'exports')
)
$ErrorActionPreference = 'Stop'
if (-not $ThisIsADisposableVM) {
    throw 'These tests attack the computer they run on. Use a lab VM only: .\run-tests.ps1 -ThisIsADisposableVM'
}
Import-Module Invoke-AtomicRedTeam

$folder = Join-Path $Exports (Get-Date -Format 'yyyy-MM-dd_HHmm')
New-Item -ItemType Directory -Path $folder | Out-Null
$start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')

$tests = (Get-Content (Join-Path $PSScriptRoot 'atomic-tests.json') -Raw | ConvertFrom-Json).tests
$done = @()
foreach ($test in $tests) {
    if ($done -contains $test.guid) { continue }   # one test can serve two rules
    $done += $test.guid
    $options = @{ TestGuids = $test.guid; PathToAtomicsFolder = $Atomics }
    if ($test.input) {
        $options.InputArgs = @{}
        $test.input.PSObject.Properties | ForEach-Object { $options.InputArgs[$_.Name] = $_.Value }
    }
    Write-Host "`n== $($test.technique) $($test.name)"
    Invoke-AtomicTest $test.technique @options -TimeoutSeconds 60
    Start-Sleep -Seconds 5
    Invoke-AtomicTest $test.technique @options -Cleanup
}

# The cleanup of T1564.002 at the pinned commit writes ${user_name} where #{user_name} is meant, so the account stays.
net user 'AtomicOperator$' /delete 2>$null

# Export only the events since the start of this run.
$query = "*[System[TimeCreated[@SystemTime>='$start']]]"
foreach ($log in 'Microsoft-Windows-Sysmon/Operational', 'Security', 'System') {
    $file = Join-Path $folder (($log -replace '[/ ]', '-') + '.evtx')
    wevtutil epl $log $file "/q:$query"
    if ($LASTEXITCODE -ne 0) { throw "Export of $log failed" }
}
Write-Host "`nExported to $folder"
Write-Host 'Copy that folder out of the VM, then restore the snapshot.'
