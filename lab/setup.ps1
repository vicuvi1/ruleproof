<#
  UNTESTED. Prepares an isolated Windows VM for the ruleproof lab.
  Run it in an administrator PowerShell, in the VM, after you have taken a snapshot.
  It does not download anything. Put Sysmon64.exe from Microsoft Sysinternals next to this file first.
#>
#Requires -RunAsAdministrator
param([switch]$ThisIsADisposableVM)
$ErrorActionPreference = 'Stop'

if (-not $ThisIsADisposableVM) {
    throw 'This changes audit settings and installs a driver. Run it only in a lab VM: .\setup.ps1 -ThisIsADisposableVM'
}

$sysmon = Join-Path $PSScriptRoot 'Sysmon64.exe'
if (-not (Test-Path $sysmon)) {
    throw 'Download Sysmon from https://learn.microsoft.com/sysinternals/downloads/sysmon and copy Sysmon64.exe here.'
}

# Sysmon shows its licence in a window on first use. Read it there and accept it yourself.
& $sysmon -i (Join-Path $PSScriptRoot 'sysmon.xml')
if ($LASTEXITCODE -ne 0) { throw "Sysmon returned $LASTEXITCODE" }

# Audit policy by GUID, because the names are translated on Windows in other languages.
$subcategories = [ordered]@{
    '{0CCE922B-69AE-11D9-BED3-505054503030}' = 'Process Creation (4688)'
    '{0CCE9227-69AE-11D9-BED3-505054503030}' = 'Other Object Access Events (4698, scheduled tasks)'
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'User Account Management (4720)'
    '{0CCE9211-69AE-11D9-BED3-505054503030}' = 'Security System Extension (4697, services)'
    '{0CCE923B-69AE-11D9-BED3-505054503030}' = 'Directory Service Access (4662, only useful on a domain controller)'
}
foreach ($guid in $subcategories.Keys) {
    auditpol /set /subcategory:$guid /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $($subcategories[$guid])" }
    Write-Host "Auditing $($subcategories[$guid])"
}

# Put the command line in event 4688.
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord

# Room for the whole session.
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456
wevtutil sl Security /ms:268435456
Write-Host 'Ready. Take a second snapshot now, then run .\run-tests.ps1'
