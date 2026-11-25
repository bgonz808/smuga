# Experiment 015, third part: do persistent filters apply in Safe Mode?
#
# The probe service (harness/src/bootprobe.rs) is allowed to start in Safe
# Mode, the guest is told to boot into Safe Mode once, and the probe
# records what it sees, then clears the Safe Mode option and restarts the
# guest. Its log is read after the guest is back in normal mode, since
# PowerShell Direct may not answer in Safe Mode. Run elevated.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Target = '1.1.1.1:443',
    [int] $HoldSecs = 40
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

# One boot into Safe Mode ($mode: network or minimal) with the given
# filters installed.
function Variant([string] $name, [string] $kind, [string] $mode) {
    Step "Variant: $name"
    Tool 'off'
    if ($kind) { Tool 'engage', $kind }
    Guest { param($m) Remove-Item C:\smuga\bootprobe.log -ErrorAction SilentlyContinue; (bcdedit /set '{current}' safeboot $m) -join ' ' } $mode | ForEach-Object { Say "  bcdedit: $_" }
    Stop-VM -Name $VmName
    Start-VM -Name $VmName
    $section = $null; $answeredInSafeMode = $false
    $deadline = (Get-Date).AddMinutes(8)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 10
        try {
            $r = Guest { param($k)
                @{ safe = [bool](Get-ItemProperty "$k\Option" -ErrorAction SilentlyContinue)
                   lines = @(Get-Content C:\smuga\bootprobe.log -ErrorAction SilentlyContinue) } } $safeKeys
        } catch { continue }
        if ($r.safe) { $answeredInSafeMode = $true; continue }
        # Back in normal mode: take the section the probe wrote in Safe Mode.
        $section = @(); $inside = $false
        foreach ($line in $r.lines) {
            if ($line -like 'start *') { $inside = $line -notlike '* safeboot=none' }
            if ($inside) { $section += $line }
        }
        break
    }
    Say "  PowerShell Direct answered while in Safe Mode: $answeredInSafeMode"
    if (-not $section) { Say '  no Safe Mode section in the probe log: the guest did not enter Safe Mode, or the probe did not start there'; return }
    $section | Set-Content -Path (Join-Path $out "raw\safemode-$name.log") -Encoding ASCII
    Say ('  ' + $section[0])
    $previous = ''; $count = 0; $first = ''
    foreach ($line in $section) {
        if ($line -notmatch '^uptime_ms=(\d+) (bfe=\S+ connect=\S+)$') { continue }
        if ($Matches[2] -ne $previous) {
            if ($count) { Say ("  from {0,6} ms: {1}  x{2}" -f $first, $previous, $count) }
            $previous = $Matches[2]; $first = $Matches[1]; $count = 0
        }
        $count++
    }
    if ($count) { Say ("  from {0,6} ms: {1}  x{2}" -f $first, $previous, $count) }
    $section | Where-Object { $_ -like 'filters=*' } | ForEach-Object { Say "  in Safe Mode: $_" }
    if ($section[-1] -ne 'done') { Say '  (the probe did not finish its Safe Mode run)' }
}

$started = $false
try {
    $exe = Join-Path $Repo 'experiments\015-kill-switch-persistence\harness\target\x86_64-pc-windows-msvc\release\smuga-exp-015.exe'
    Say ('tool sha256: ' + (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())
    if ((Get-VM -Name $VmName).State -ne 'Running') { Start-VM -Name $VmName }
    WaitForGuest
    $started = $true
    $session = New-PSSession -VMName $VmName -Credential $cred
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga | Out-Null }
    Copy-Item -ToSession $session -Path $exe -Destination C:\smuga\ -Force
    Remove-PSSession $session

    Step 'What Windows starts in Safe Mode (registry, before any change)'
    Guest { param($k)
        foreach ($s in 'BFE', 'mpssvc', 'Dhcp', 'Tcpip', 'vmicvmsession', 'WinDefend') {
            '  {0}: minimal={1} network={2}' -f $s, (Test-Path "$k\Minimal\$s"), (Test-Path "$k\Network\$s")
        }
    } $safeKeys | ForEach-Object { Say $_ }

    Step 'Register the probe service and allow it in Safe Mode'
    Guest { param($target, $hold, $k)
        sc.exe delete smuga-bootprobe | Out-Null
        '  ' + ((sc.exe create smuga-bootprobe binPath= "C:\smuga\smuga-exp-015.exe bootprobe $target C:\smuga\bootprobe.log $hold leave-safe-mode" start= auto group= 'System Reserved') -join ' ')
        foreach ($m in 'Minimal', 'Network') {
            New-Item -Path "$k\$m\smuga-bootprobe" -Force | Out-Null
            Set-ItemProperty -Path "$k\$m\smuga-bootprobe" -Name '(default)' -Value 'Service'
        }
    } @($Target, $HoldSecs, $safeKeys) | ForEach-Object { Say $_ }

    Variant 'networking-no-filters' '' 'network'
    Variant 'networking-persistent-and-boot' 'persistent+boot' 'network'
    Variant 'minimal-persistent-and-boot' 'persistent+boot' 'minimal'

    Say "`nRUN COMPLETE"
}
catch {
    Say "`nRUN FAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($started) {
            Step 'Clean up: filters off, probe removed, Safe Mode option cleared'
            WaitForGuest
            Tool 'off'
            Guest { param($k)
                sc.exe delete smuga-bootprobe | Out-Null
                Remove-Item "$k\Minimal\smuga-bootprobe", "$k\Network\smuga-bootprobe" -Force -ErrorAction SilentlyContinue
                bcdedit /deletevalue '{current}' safeboot 2>&1 | Out-Null
                Remove-Item C:\smuga\bootprobe.log -ErrorAction SilentlyContinue
            } $safeKeys
            Stop-VM -Name $VmName; Start-VM -Name $VmName; WaitForGuest
            Tool 'status'
            $t = Get-Date; $back = $false
            while (((Get-Date) - $t).TotalSeconds -lt 120) {
                if ((Guest { (& C:\smuga\smuga-exp-015.exe probe) -join ' ' }) -match 'outside=true') { $back = $true; break }
                Start-Sleep -Seconds 3
            }
            Say ('  network after clean-up and a reboot: ' + $(if ($back) { 'working' } else { 'NOT working; restore the before-015 checkpoint' }))
        }
    } catch { Say "clean-up failed: $($_.Exception.Message); restore the before-015 checkpoint" }
    $report.Add("`nrun finished (UTC): " + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    [IO.File]::WriteAllLines((Join-Path $out 'result-safemode.txt'), $report)
    Stop-VM -Name $VmName -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
    Write-Host "`nDone. This window can be closed."
    Start-Sleep -Seconds 15
}
