# Experiment 015, second part: what happens early in boot, before the
# filtering service (BFE) has loaded persistent filters?
#
# A probe service (harness/src/bootprobe.rs) is registered in the guest to
# start as early as a service can. The guest gets a fixed address, because
# with DHCP it has no address that early and nothing could leak anyway.
# The guest is then rebooted once per variant and the probe's log read.
# Everything goes over PowerShell Direct. Run elevated.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Target = '1.1.1.1:443',
    # Load-order group for the probe. Empty: the first group Windows lists.
    [string] $Group = ''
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
function Reboot {
    Stop-VM -Name $VmName
    Start-VM -Name $VmName
    WaitForGuest
}
# One reboot with the given filters in place; then the probe's log, as
# runs of identical samples: when each run began, and how many samples.
function Variant([string] $name, [string] $kind) {
    Step "Variant: $name"
    Tool 'off'
    if ($kind) { Tool 'engage', $kind }
    Guest { Remove-Item C:\smuga\bootprobe.log -ErrorAction SilentlyContinue }
    Reboot
    $lines = $null
    $deadline = (Get-Date).AddSeconds(180)
    while ((Get-Date) -lt $deadline) {
        $lines = Guest { Get-Content C:\smuga\bootprobe.log -ErrorAction SilentlyContinue }
        if ($lines -and $lines[-1] -eq 'done') { break }
        Start-Sleep -Seconds 5
    }
    if (-not $lines) { Say '  the probe wrote nothing'; return }
    $lines | Set-Content -Path (Join-Path $out "raw\bootprobe-$name.log") -Encoding ASCII
    Say ('  ' + $lines[0])
    $previous = ''; $count = 0; $first = ''
    foreach ($line in $lines) {
        if ($line -notmatch '^uptime_ms=(\d+) (bfe=\S+ connect=\S+)$') { continue }
        if ($Matches[2] -ne $previous) {
            if ($count) { Say ("  from {0,6} ms: {1}  x{2}" -f $first, $previous, $count) }
            $previous = $Matches[2]; $first = $Matches[1]; $count = 0
        }
        $count++
    }
    if ($count) { Say ("  from {0,6} ms: {1}  x{2}" -f $first, $previous, $count) }
    if ($lines[-1] -ne 'done') { Say '  (the probe had not finished when its log was read)' }
    Tool 'status'
}

$static = $false
try {
    $exe = Join-Path $Repo 'experiments\015-kill-switch-persistence\harness\target\x86_64-pc-windows-msvc\release\smuga-exp-015.exe'
    Say ('tool sha256: ' + (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())
    if ((Get-VM -Name $VmName).State -ne 'Running') { Start-VM -Name $VmName }
    WaitForGuest
    $session = New-PSSession -VMName $VmName -Credential $cred
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga | Out-Null }
    Copy-Item -ToSession $session -Path $exe -Destination C:\smuga\ -Force
    Remove-PSSession $session

    Step 'How the filtering service is started'
    $info = Guest {
        $bfe = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\BFE'
        $order = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ServiceGroupOrder').List
        @{ group = "$($bfe.Group)"; start = $bfe.Start; depends = ($bfe.DependOnService -join ', '); order = $order }
    }
    Say "  BFE: start type $($info.start), group '$($info.group)', depends on: $($info.depends)"
    Say "  position of that group in the load order: $([array]::IndexOf($info.order, $info.group)) of $($info.order.Count)"
    if (-not $Group) { $Group = $info.order[0] }
    Say "  probe service group: '$Group' (position $([array]::IndexOf($info.order, $Group)))"

    Step 'Give the guest a fixed address'
    $net = Guest {
        $c = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1
        $a = $c.IPv4Address | Select-Object -First 1
        $r = @{ index = $c.InterfaceIndex; address = $a.IPAddress; prefix = $a.PrefixLength; gateway = $c.IPv4DefaultGateway.NextHop
                dns = @(($c.DNSServer | Where-Object AddressFamily -eq 2).ServerAddresses) }
        Set-NetIPInterface -InterfaceIndex $r.index -AddressFamily IPv4 -Dhcp Disabled
        Get-NetIPAddress -InterfaceIndex $r.index -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        Get-NetRoute -InterfaceIndex $r.index -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $r.index -IPAddress $r.address -PrefixLength $r.prefix -DefaultGateway $r.gateway | Out-Null
        if ($r.dns) { Set-DnsClientServerAddress -InterfaceIndex $r.index -ServerAddresses $r.dns }
        $r
    }
    $static = $true
    Say "  fixed address set on interface $($net.index) (a private address on the host's virtual switch)"
    Start-Sleep -Seconds 5
    Tool 'probe'

    Step 'Register the probe service'
    $made = Guest { param($target, $group)
        sc.exe delete smuga-bootprobe | Out-Null
        (sc.exe create smuga-bootprobe binPath= "C:\smuga\smuga-exp-015.exe bootprobe $target C:\smuga\bootprobe.log" start= auto group= $group) -join ' '
    } @($Target, $Group)
    Say "  $made"

    Variant 'no-filters' ''
    Variant 'boot-only' 'boot'
    Variant 'persistent-only' 'persistent'
    Variant 'persistent-and-boot' 'persistent+boot'

    Say "`nRUN COMPLETE"
}
catch {
    Say "`nRUN FAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        Step 'Clean up: filters off, probe removed, address back to automatic'
        Tool 'off'
        Say ('  ' + ((Guest { sc.exe delete smuga-bootprobe }) -join ' '))
        if ($static) {
            Guest { param($index)
                Get-NetRoute -InterfaceIndex $index -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
                Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
                Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Enabled
                Set-DnsClientServerAddress -InterfaceIndex $index -ResetServerAddresses
            } $net.index
        }
        Reboot
        Tool 'status'
        $t = Get-Date; $back = $false
        while (((Get-Date) - $t).TotalSeconds -lt 120) {
            if ((Guest { (& C:\smuga\smuga-exp-015.exe probe) -join ' ' }) -match 'outside=true') { $back = $true; break }
            Start-Sleep -Seconds 3
        }
        Say ("  network after clean-up and a reboot: " + $(if ($back) { 'working' } else { 'NOT working; restore the before-015 checkpoint' }))
    } catch { Say "clean-up failed: $($_.Exception.Message); restore the before-015 checkpoint" }
    $report.Add("`nrun finished (UTC): " + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    [IO.File]::WriteAllLines((Join-Path $out 'result-boot.txt'), $report)
    Stop-VM -Name $VmName -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
    Write-Host "`nDone. This window can be closed."
    Start-Sleep -Seconds 15
}
