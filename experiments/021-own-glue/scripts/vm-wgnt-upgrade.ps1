# What happens on one computer when a program with WireGuard-NT 1.1's
# library arrives where 0.10.1's driver is in use, and afterwards. In
# the experiment 013 virtual machine, over PowerShell Direct (which does
# not use the guest's network). Run elevated on the host:
#
#   pwsh -NoProfile -File scripts\vm-wgnt-upgrade.ps1 -Repo <repo> -PasswordFile <file> -Log <file>
#
# No smuga, no Nord and no key are involved: wgnt-guest.ps1 calls
# WireGuard's own library directly. The questions, in order:
#
#   A. 0.10.1 alone: its driver installs and an adapter works.
#   B. While a 0.10.1 program holds an adapter up (standing in for
#      another product's tunnel), a 1.1 program creates one. Does the
#      driver become 1.1? What does the held adapter go through, and is
#      its configuration still there afterwards?
#   C. After that, a 0.10.1 program on the 1.1 driver: is the allowed
#      address it sets still there when read back? (1.1 reads a flag
#      from bytes 0.10.1 callers treat as padding.)
#   D. The way back: with no adapter left, does WireGuardDeleteDriver
#      remove the driver, and does a 0.10.1 program then bring 0.10.1's
#      back?
#
# It reports what happened and judges nothing: read the report.
# Written 2026-11-29 from the 018 script; NOT YET RUN.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-wgnt-upgrade'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Say($text) { Write-Host $text }
function Step($text) { Say ("`n== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
function Guest([scriptblock] $block, $arguments) { Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock $block -ArgumentList $arguments }
# One step of the guest script, in a process of its own.
function Wg([string] $version, [string] $action, [string] $name = 'wgnt-test') {
    Guest { param($v, $a, $n) & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\smuga\wgnt-guest.ps1 -DllFolder "C:\smuga\wg-$v" -Action $a -Name $n 2>&1 | ForEach-Object { "    [$v] $_" } } @($version, $action, $name) | ForEach-Object { Say $_ }
}
function Driver([string] $when) {
    $r = Guest {
        $d = Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'"
        $f = "$env:WINDIR\System32\drivers\wireguard.sys"
        'service {0}; wireguard.sys {1}; adapters: {2}' -f $(if ($d) { $d.State } else { 'absent' }),
            $(if (Test-Path $f) { (Get-Item $f).VersionInfo.FileVersion } else { 'absent' }),
            ((Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object InterfaceDescription -like 'WireGuard*' | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ', ')
    }
    Say "  driver ${when}: $r"
}

try {
    Step 'Prepare: a checkpoint to return to, and the files'
    if (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) { Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint }
    if ((Get-VM $VmName).State -ne 'Running') { Start-VM $VmName }
    $deadline = (Get-Date).AddMinutes(10)
    while ($true) { try { Guest { $true } | Out-Null; break } catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 3 } }
    $session = New-PSSession -VMName $VmName -Credential $cred
    $work = Join-Path $env:TEMP "smuga-wgnt-$PID"
    foreach ($v in '0.10.1', '1.1') {
        # Each library out of WireGuard's own archive, as downloaded in experiment 013.
        $zip = Join-Path $Repo "third_party\wireguard-nt-upstream\wireguard-nt-$v.zip"
        Expand-Archive -Path $zip -DestinationPath (Join-Path $work $v) -Force
        $dll = Join-Path $work "$v\wireguard-nt\bin\amd64\wireguard.dll"
        $signed = Get-AuthenticodeSignature $dll
        Say ("  wireguard.dll {0}: SHA-256 {1}; signature {2}, {3}" -f $v, (Get-FileHash $dll -Algorithm SHA256).Hash.ToLower(), $signed.Status, ($signed.SignerCertificate.Subject -replace ',.*', ''))
        if ($signed.Status -ne 'Valid' -or $signed.SignerCertificate.Subject -notlike 'CN=WireGuard LLC,*') { throw "wireguard.dll $v is not validly signed by WireGuard LLC" }
        Invoke-Command -Session $session -ArgumentList $v { param($v) New-Item -ItemType Directory -Force "C:\smuga\wg-$v" | Out-Null }
        Copy-Item -ToSession $session -Path $dll -Destination "C:\smuga\wg-$v\"
    }
    Copy-Item -ToSession $session -Path (Join-Path $PSScriptRoot 'wgnt-guest.ps1') -Destination 'C:\smuga\'
    # The guest script runs under the Windows PowerShell every Windows
    # has (5.1): a clean guest has no PowerShell 7.
    Say ('  PowerShell in the guest: ' + (Guest { $PSVersionTable.PSVersion.ToString() }))
    Driver 'at the start'

    Step 'A. 0.10.1 alone'
    Wg '0.10.1' 'make' 'wg-a'
    Driver 'after A'

    Step 'B. 1.1 arrives while a 0.10.1 program holds an adapter up'
    $held = Invoke-Command -Session $session -AsJob { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\smuga\wgnt-guest.ps1 -DllFolder C:\smuga\wg-0.10.1 -Action hold -Name wg-held 2>&1 | ForEach-Object { "    [0.10.1, holding] $_" } }
    $deadline = (Get-Date).AddMinutes(2)
    while (-not (Guest { Test-Path 'C:\smuga\release-hold.ready' })) { if ((Get-Date) -gt $deadline) { throw 'the holding program did not get its adapter up' }; Start-Sleep -Seconds 1 }
    Driver 'with the 0.10.1 adapter held'
    Wg '1.1' 'make' 'wg-new'
    Driver 'after the 1.1 program made its adapter'
    Guest { 'now' | Set-Content 'C:\smuga\release-hold' } | Out-Null
    Receive-Job $held -Wait | ForEach-Object { Say $_ }
    Driver 'after B'

    Step 'C. A 0.10.1 program on the driver as it now is'
    Wg '0.10.1' 'make' 'wg-c'
    Driver 'after C'

    Step 'D. The way back'
    Wg '1.1' 'delete-driver'
    Driver 'after WireGuardDeleteDriver'
    Wg '0.10.1' 'make' 'wg-d'
    Driver 'after a 0.10.1 program made an adapter again'

    Step 'System log: WireGuard and device-installation events during the run'
    Guest { Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = (Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'WireGuard' } | Select-Object -First 30 | ForEach-Object { '    {0:HH:mm:ss} {1}: {2}' -f $_.TimeCreated, $_.ProviderName, ($_.Message -split "`n")[0] } } | ForEach-Object { Say $_ }
}
finally {
    if ($session) { Remove-PSSession $session }
    Say "`nThe guest is left as the run left it. To put it back: Restore-VMSnapshot -VMName $VmName -Name $Checkpoint"
    Stop-Transcript | Out-Null
}
