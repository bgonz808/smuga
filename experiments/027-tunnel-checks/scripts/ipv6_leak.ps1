# Experiment 027: does anything leave by IPv6 while the VPN is connected?
# Nord's tunnel carries IPv4 only; the kill switch blocks IPv6 at the
# same layers as IPv4 but for address discovery (DHCPv6, neighbour and
# router discovery). This proves it, on a network that does give IPv6:
#   1. that the network does: a global IPv6 address and an IPv6 default
#      route, and IPv6 reachable without the tunnel (TCP 443, ping);
#   2. connected (kill switch on): the same must fail, and IPv4 must work
#      (through the tunnel);
#   3. disconnected again: IPv6 reachable again.
# No address is printed: only whether each thing was reached.
#
# CONNECTS AND DISCONNECTS THE VPN: run only when that is wanted.
# With -AsConnected it does neither: only step 2, on a connection the
# owner made with the kill switch on. Without step 1 it cannot show that
# IPv6 would have worked; it shows only that the network gives this
# computer IPv6 and that nothing reached by it while connected.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File ipv6_leak.ps1 [-Place fastest]
#   powershell -NoProfile -ExecutionPolicy Bypass -File ipv6_leak.ps1 -AsConnected
param(
    [string] $Smuga = 'C:\Program Files\smuga-poc\smuga.exe',
    [string] $Place = 'fastest',
    [switch] $AsConnected
)
$ErrorActionPreference = 'Stop'
$v6 = @('2620:fe::fe', '2606:4700:4700::1111', '2001:4860:4860::8888')

function Probe-All([string] $when) {
    foreach ($a in $v6) {
        $tcp = (Test-NetConnection -ComputerName $a -Port 443 -WarningAction SilentlyContinue -InformationLevel Quiet)
        # [bool]: with two replies, `-ne $null` gave the replies, not True,
        # and the verdict's `-eq $true` missed them (2026-12-05).
        $icmp = [bool](ping -6 -n 2 -w 1500 $a | Select-String 'time[=<]')
        [pscustomobject]@{ When = $when; To = "[$a]"; 'TCP 443' = $tcp; 'ICMPv6' = $icmp }
    }
    $v4 = (Test-NetConnection -ComputerName 1.1.1.1 -Port 443 -WarningAction SilentlyContinue -InformationLevel Quiet)
    [pscustomobject]@{ When = $when; To = '1.1.1.1 (IPv4)'; 'TCP 443' = $v4; 'ICMPv6' = '-' }
}

$global = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -match '^[23]' -and $_.AddressState -eq 'Preferred' })
$route = @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
"global IPv6 addresses: $($global.Count); IPv6 default routes: $($route.Count)"
if (-not $global.Count -or -not $route.Count) { throw 'this network gives no IPv6 yet: nothing to test' }
$status = & $Smuga status 2>&1 | Out-String
$state = ($status -split "`n")[0].Trim()
if ($status -notmatch 'kill switch on') { "warning: the status does not say the kill switch is on:`n$status" }
if ($AsConnected) {
    # The owner's connection as it is: nothing is connected or disconnected.
    if ($state -notlike 'Connected:*') { throw "status says '$state': -AsConnected tests a connection that is up, and only that" }
    if ($status -notmatch 'kill switch on') { throw 'the kill switch is off: IPv6 is not meant to be blocked then' }
    $rows = @(Probe-All 'connected')
    $now = ((& $Smuga status 2>&1 | Select-Object -First 1) -join '').Trim()
    "status before: '$state'; after: '$now'" + $(if ($now -ne $state) { '  CHANGED during the run' } else { '' })
} else {
    # Until 2026-12-05 this looked for 'connected to', which status never
    # says: it would have probed through the tunnel as "without", then
    # disconnected the owner. Found by reading it, before any run.
    if ($state -ne 'Not connected') { throw "status says '$state': disconnect first" }
    $rows = @(Probe-All 'without the tunnel')
    if (-not ($rows | Where-Object { $_.'TCP 443' -eq $true -and $_.To -like '`[*' })) { throw 'IPv6 does not reach anything even without the tunnel: nothing to test' }
    "connecting: $Place"
    # The disconnect covers the connect too (see tunnel_speed.ps1).
    try {
        & $Smuga connect $Place
        if ($LASTEXITCODE -ne 0) { throw "connect failed ($LASTEXITCODE)" }
        Start-Sleep -Seconds 3
        $rows += Probe-All 'connected'
    } finally {
        # `smuga disconnect` only asks: wait for the service to finish.
        & $Smuga disconnect | Out-Null
        $until = (Get-Date).AddSeconds(15)
        do { $now = ((& $Smuga status 2>&1 | Select-Object -First 1) -join '').Trim(); if ($now -eq 'Not connected') { break }; Start-Sleep -Milliseconds 250 } while ((Get-Date) -lt $until)
        if ($now -eq 'Not connected') { "disconnected; status now: $now" } else { "NOT DISCONNECTED after 15 s: status says '$now'. Disconnect from the tray." }
    }
    Start-Sleep -Seconds 3
    $rows += Probe-All 'after'
}
$rows | Format-Table -AutoSize
$leak = @($rows | Where-Object { $_.When -eq 'connected' -and $_.To -like '`[*' -and ($_.'TCP 443' -eq $true -or $_.'ICMPv6' -eq $true) })
$v4ok = @($rows | Where-Object { $_.When -eq 'connected' -and $_.To -like '1.1.1.1*' -and $_.'TCP 443' -eq $true })
"VERDICT: " + $(if ($leak.Count) { "LEAK: $($leak.Count) IPv6 destination(s) reached while connected" } elseif (-not $v4ok.Count) { 'no IPv6 left, but IPv4 did not work through the tunnel either: inconclusive' } else { 'nothing left by IPv6 while connected; IPv4 went through the tunnel' })
if ($AsConnected) { 'NOT SHOWN: that IPv6 would have reached them without the tunnel (that needs a Disconnect: run without -AsConnected)' }
