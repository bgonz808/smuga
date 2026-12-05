# Experiment 027: how fast is the tunnel? (The owner, 2026-12-04: "Curious
# if the VPN tunnel itself is maximally performant vs hamstrung".) The
# same measurements without the tunnel and through it (the installed
# product, smuga-poc), one after the other:
#   - round trip: ICMP to 1.1.1.1, and TCP connect time to the test server;
#   - download: one stream, then four at once (Cloudflare's speed test
#     endpoint, speed.cloudflare.com/__down);
#   - upload: one stream (speed.cloudflare.com/__up);
#   - processor time while downloading: the System process (the kernel's
#     WireGuard driver, wireguard-nt, does the tunnel's work there) and our
#     service;
#   - through the tunnel, the largest packet that passes unfragmented.
# Cloudflare's endpoint sees this computer's address without the tunnel
# and Nord's with it, as any web page would. Nothing is printed of either.
#
# CONNECTS AND DISCONNECTS THE VPN: run only when that is wanted.
# With -AsConnected it does neither: it measures a connection the owner
# made, through the tunnel only, and refuses unless status says Connected.
# The processor times are hidden from a prompt that is not elevated.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tunnel_speed.ps1 [-Place fastest] [-Rounds 3]
#   powershell -NoProfile -ExecutionPolicy Bypass -File tunnel_speed.ps1 -AsConnected
param(
    [string] $Smuga = 'C:\Program Files\smuga-poc\smuga.exe',
    [string] $Place = 'fastest',
    [int] $Rounds = 3,
    [int] $DownMB = 50,
    [int] $UpMB = 10,
    [switch] $AsConnected
)
$ErrorActionPreference = 'Stop'
$down = 'https://speed.cloudflare.com/__down?bytes='
$up = 'https://speed.cloudflare.com/__up'

function Median($xs) { $s = @($xs | Sort-Object); if ($s.Count) { $s[[int][math]::Floor($s.Count / 2)] } else { [double]::NaN } }

function Download([int] $bytes, [int] $streams) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = 1..$streams | ForEach-Object { Start-Process curl.exe -ArgumentList @('-s', '-o', 'NUL', '--max-time', '120', "$down$bytes") -PassThru -NoNewWindow }
    $p | ForEach-Object { $_.WaitForExit() }
    [math]::Round($bytes * $streams * 8 / $sw.Elapsed.TotalSeconds / 1e6, 1)
}

function Upload([int] $bytes) {
    $f = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllBytes($f, (New-Object byte[] $bytes))
        $bps = & curl.exe -s -o NUL --max-time 120 -w '%{speed_upload}' --data-binary "@$f" $up
        [math]::Round([double]$bps * 8 / 1e6, 1)
    } finally { Remove-Item $f -ErrorAction SilentlyContinue }
}

function Cpu() {
    $sys = (Get-Process -Id 4).TotalProcessorTime
    $svc = (Get-Process smuga-service -ErrorAction SilentlyContinue | Select-Object -First 1).TotalProcessorTime
    # Not elevated, Windows hides both: say so rather than report 0.
    if ($null -eq $sys -or $null -eq $svc) { return $null }
    @($sys.TotalMilliseconds, $svc.TotalMilliseconds)
}

function CpuSeconds($before, $after, [int] $i) {
    if ($null -eq $before -or $null -eq $after) { 'hidden: not elevated' } else { [math]::Round(($after[$i] - $before[$i]) / 1000, 1) }
}

# The first line of status: "Not connected", "Connected: <place>", ...
function State() { ((& $Smuga status 2>&1 | Select-Object -First 1) -join '').Trim() }

# `smuga disconnect` only asks; the service finishes after it returns
# (status read at once still said Connected, 2026-12-05). Wait for it.
function Disconnect-AndWait() {
    & $Smuga disconnect | Out-Null
    $until = (Get-Date).AddSeconds(15)
    do { $now = State; if ($now -eq 'Not connected') { return "disconnected; status now: $now" }; Start-Sleep -Milliseconds 250 } while ((Get-Date) -lt $until)
    "NOT DISCONNECTED after 15 s: status says '$now'. Disconnect from the tray."
}

function MaxUnfragmented() {
    # ping's -l is the ICMP payload: the packet is 28 bytes more.
    $lo, $hi = 1000, 1472
    while ($lo -lt $hi) {
        $mid = [int][math]::Ceiling(($lo + $hi) / 2)
        $ok = (ping -n 1 -w 1000 -f -l $mid 1.1.1.1 | Select-String 'TTL=') -ne $null
        if ($ok) { $lo = $mid } else { $hi = $mid - 1 }
    }
    $lo + 28
}

function Measure-All([string] $label) {
    $icmp = Median (ping -n 20 1.1.1.1 | Select-String 'time[=<](\d+)ms' | ForEach-Object { [int]$_.Matches[0].Groups[1].Value })
    $tcp = Median (1..10 | ForEach-Object { [double](& curl.exe -s -o NUL -w '%{time_connect}' "${down}0") * 1000 })
    $before = Cpu
    $one = Median (1..$Rounds | ForEach-Object { Download ($DownMB * 1MB) 1 })
    $four = Median (1..$Rounds | ForEach-Object { Download ([int]($DownMB * 1MB / 2)) 4 })
    $after = Cpu
    $upl = Median (1..[math]::Max(1, $Rounds - 1) | ForEach-Object { Upload ($UpMB * 1MB) })
    [pscustomobject]@{
        Way = $label
        'Round trip ICMP (ms)' = $icmp
        'TCP connect (ms)' = [math]::Round($tcp, 1)
        'Down 1 stream (Mbit/s)' = $one
        'Down 4 streams (Mbit/s)' = $four
        'Up 1 stream (Mbit/s)' = $upl
        'CPU System, downloading (s)' = CpuSeconds $before $after 0
        'CPU service, downloading (s)' = CpuSeconds $before $after 1
    }
}

$state = State
if ($AsConnected) {
    # The owner's connection as it is: nothing is connected or disconnected.
    if ($state -notlike 'Connected:*') { throw "status says '$state': -AsConnected measures a connection that is up, and only that" }
    Measure-All 'through the tunnel (connected by the owner)' | Format-List
    "largest packet through the tunnel unfragmented: $(MaxUnfragmented) bytes"
    $now = State
    "status before: '$state'; after: '$now'" + $(if ($now -ne $state) { '  CHANGED during the run' } else { '' })
    return
}
# Until 2026-12-05 this looked for 'connected to', which status never
# says: it would have measured through the tunnel as "without", then
# disconnected the owner. Found by reading it, before any run.
if ($state -ne 'Not connected') { throw "status says '$state': disconnect first, so that the first measurement is without the tunnel" }
$rows = @(Measure-All 'without the tunnel')
# Said now, so that it is not lost if connecting fails.
$rows | Format-List
"connecting: $Place"
# The disconnect covers the connect too: a connect that fails or hangs
# must not leave the VPN half up (the first run did, 2026-12-04).
try {
    & $Smuga connect $Place
    if ($LASTEXITCODE -ne 0) { throw "connect failed ($LASTEXITCODE)" }
    $tunnel = Measure-All 'through the tunnel'
    $tunnel | Format-List
    "largest packet through the tunnel unfragmented: $(MaxUnfragmented) bytes"
} finally {
    Disconnect-AndWait
}
