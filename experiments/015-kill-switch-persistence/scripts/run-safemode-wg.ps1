# Experiment 015, fourth part: can the WireGuard driver be used in Safe
# Mode with Networking?
#
# The probe service (harness/src/bootprobe.rs, with wg=...) runs in Safe
# Mode as SYSTEM and tries to create a WireGuard adapter with upstream
# wireguard.dll, bring it up and remove it (harness/src/wg.rs). No keys,
# no peer: this is about the driver, not a tunnel. Two Safe Mode boots:
# as Windows is, and with the driver added to the Safe Mode list. A run
# in normal mode comes first, to show the test itself works.
# No kill-switch filters are installed. Run elevated.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $DllZip = 'third_party\wireguard-nt-upstream\wireguard-nt-0.10.1.zip',
    [string] $DllSha256 = 'd2ad6ce25634776f5067fd9d5750a5e3d2add1adde98eb1f56a2df194d0e9cbb'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
$report = New-Object System.Collections.Generic.List[string]
function Say($text) { Write-Host $text; $report.Add($text) }
function Step($text) { Say ("`n== " + $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
$out = Join-Path $Repo 'experiments\015-kill-switch-persistence\out'
New-Item -ItemType Directory -Force (Join-Path $out 'raw') | Out-Null
$safeKeys = 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot'
$netClass = '{4d36e972-e325-11ce-bfc1-08002be10318}'

function Guest([scriptblock] $block, $arguments) {
    Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock $block -ArgumentList $arguments
}
function WaitForGuest {
    $deadline = (Get-Date).AddMinutes(10)
    while ($true) {
        try { Guest { $true } | Out-Null; return }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 5 }
    }
}
function Tool([string[]] $arguments) {
    $r = Guest { param($a) $o = & C:\smuga\smuga-exp-015.exe @a 2>&1 | ForEach-Object { "$_" }; @{ code = $LASTEXITCODE; out = $o } } (, $arguments)
    foreach ($line in $r.out) { Say "  $line" }
    if ($r.code -ne 0) { Say ("  exit code 0x{0:X}" -f $r.code) }
}
function DriverState {
    Guest { param($k, $class)
        $d = @(Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -like '*wireguard*' -or $_.PathName -like '*wireguard*' })
        if (-not $d) { '  no WireGuard driver service registered' }
        foreach ($x in $d) {
            '  driver service {0}: state={1} start={2}; in the Safe Mode with Networking list: {3}' -f $x.Name, $x.State, $x.StartMode, (Test-Path "$k\Network\$($x.Name)")
        }
        '  network adapter class in the Safe Mode with Networking list: {0}' -f (Test-Path "$k\Network\$class")
        '  wireguard.sys present: {0}' -f (Test-Path "$env:windir\System32\drivers\wireguard.sys")
    } @($safeKeys, $netClass) | ForEach-Object { Say $_ }
}

# One boot into Safe Mode with Networking; returns nothing, reports the
# section of the probe's log written there.
function Variant([string] $name) {
    Step "Variant: $name"
    Guest { Remove-Item C:\smuga\bootprobe.log -ErrorAction SilentlyContinue; (bcdedit /set '{current}' safeboot network) -join ' ' } | ForEach-Object { Say "  bcdedit: $_" }
    Stop-VM -Name $VmName
    Start-VM -Name $VmName
    $section = $null
    $deadline = (Get-Date).AddMinutes(8)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 10
        try {
            $r = Guest { param($k)
                @{ safe = [bool](Get-ItemProperty "$k\Option" -ErrorAction SilentlyContinue)
                   lines = @(Get-Content C:\smuga\bootprobe.log -ErrorAction SilentlyContinue) } } $safeKeys
        } catch { continue }
        if ($r.safe) { continue }
        $section = @(); $inside = $false
        foreach ($line in $r.lines) {
            if ($line -like 'start *') { $inside = $line -notlike '* safeboot=none' }
            if ($inside) { $section += $line }
        }
        break
    }
    if (-not $section) { Say '  no Safe Mode section in the probe log: the guest did not enter Safe Mode, or the probe did not start there'; return }
    $section | Set-Content -Path (Join-Path $out "raw\safemode-wg-$name.log") -Encoding ASCII
    Say ('  ' + $section[0])
    $section | Where-Object { $_ -like 'wg *' } | ForEach-Object { Say "  in Safe Mode: $_" }
    if (-not ($section -like 'wg *')) { Say '  the probe wrote no WireGuard lines' }
    if ($section[-1] -ne 'done') { Say '  (the probe did not finish its Safe Mode run)' }
    Say '  back in normal mode:'
    DriverState
}

$started = $false
$listed = @()
try {
    $exe = Join-Path $Repo 'experiments\015-kill-switch-persistence\harness\target\x86_64-pc-windows-msvc\release\smuga-exp-015.exe'
    $scratch = Join-Path $env:TEMP ("smuga-015-" + [guid]::NewGuid().ToString('N'))
    Expand-Archive -Path (Join-Path $Repo $DllZip) -DestinationPath $scratch
    $dll = Join-Path $scratch 'wireguard-nt\bin\amd64\wireguard.dll'
    $hash = (Get-FileHash $dll -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $DllSha256) { throw "wireguard.dll from the upstream archive has hash $hash, not the expected one" }
    Say ('tool sha256: ' + (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())
    Say "wireguard.dll sha256: $hash"
    if ((Get-VM -Name $VmName).State -ne 'Running') { Start-VM -Name $VmName }
    WaitForGuest
    $started = $true
    $session = New-PSSession -VMName $VmName -Credential $cred
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga | Out-Null }
    Copy-Item -ToSession $session -Path $exe, $dll -Destination C:\smuga\ -Force
    Remove-PSSession $session
    Remove-Item $scratch -Recurse -Force
    Tool 'off'

    Step 'The driver before the test'
    DriverState

    Step 'Control: the same test in normal mode'
    Tool 'wgtest', 'C:\smuga\wireguard.dll'
    DriverState

    Step 'Register the probe service for Safe Mode with Networking'
    Guest { param($k)
        sc.exe delete smuga-bootprobe | Out-Null
        '  ' + ((sc.exe create smuga-bootprobe binPath= 'C:\smuga\smuga-exp-015.exe bootprobe 1.1.1.1:443 C:\smuga\bootprobe.log 5 leave-safe-mode wg=C:\smuga\wireguard.dll' start= auto) -join ' ')
        New-Item -Path "$k\Network\smuga-bootprobe" -Force | Out-Null
        Set-ItemProperty -Path "$k\Network\smuga-bootprobe" -Name '(default)' -Value 'Service'
    } $safeKeys | ForEach-Object { Say $_ }

    Variant 'driver-not-listed'

    Step 'Add the WireGuard driver to the Safe Mode with Networking list'
    $listed = @(Guest { param($k)
        $names = @(Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -like '*wireguard*' -or $_.PathName -like '*wireguard*' } | ForEach-Object Name)
        if (-not $names) { $names = @('WireGuard') }
        foreach ($n in $names) {
            New-Item -Path "$k\Network\$n" -Force | Out-Null
            Set-ItemProperty -Path "$k\Network\$n" -Name '(default)' -Value 'Driver'
        }
        $names
    } $safeKeys)
    Say ('  listed: ' + ($listed -join ', '))

    Variant 'driver-listed'

    Say "`nRUN COMPLETE"
}
catch {
    Say "`nRUN FAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($started) {
            Step 'Clean up: probe removed, Safe Mode list and option restored'
            WaitForGuest
            Guest { param($k, $names)
                sc.exe delete smuga-bootprobe | Out-Null
                Remove-Item "$k\Network\smuga-bootprobe" -Force -ErrorAction SilentlyContinue
                foreach ($n in $names) { Remove-Item "$k\Network\$n" -Force -ErrorAction SilentlyContinue }
                bcdedit /deletevalue '{current}' safeboot 2>&1 | Out-Null
                Remove-Item C:\smuga\bootprobe.log -ErrorAction SilentlyContinue
            } @($safeKeys, $listed)
            Stop-VM -Name $VmName; Start-VM -Name $VmName; WaitForGuest
            $t = Get-Date; $back = $false
            while (((Get-Date) - $t).TotalSeconds -lt 120) {
                if ((Guest { (& C:\smuga\smuga-exp-015.exe probe) -join ' ' }) -match 'outside=true') { $back = $true; break }
                Start-Sleep -Seconds 3
            }
            Say ('  network after clean-up and a reboot: ' + $(if ($back) { 'working' } else { 'NOT working; restore the before-015 checkpoint' }))
        }
    } catch { Say "clean-up failed: $($_.Exception.Message); restore the before-015 checkpoint" }
    $report.Add("`nrun finished (UTC): " + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    [IO.File]::WriteAllLines((Join-Path $out 'result-safemode-wg.txt'), $report)
    Stop-VM -Name $VmName -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
    Write-Host "`nDone. This window can be closed."
    Start-Sleep -Seconds 15
}
