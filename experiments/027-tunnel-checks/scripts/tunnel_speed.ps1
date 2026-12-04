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
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tunnel_speed.ps1 [-Place fastest] [-Rounds 3]
param(
    [string] $Smuga = 'C:\Program Files\smuga-poc\smuga.exe',
    [string] $Place = 'fastest',
    [int] $Rounds = 3,
    [int] $DownMB = 50,
    [int] $UpMB = 10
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
    $sys = (Get-Process -Id 4).TotalProcessorTime.TotalMilliseconds
    $svc = (Get-Process smuga-service -ErrorAction SilentlyContinue | Measure-Object -Property TotalProcessorTime -Sum).Sum
    @($sys, $(if ($svc) { $svc.TotalMilliseconds } else { 0 }))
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
        'CPU System, downloading (s)' = [math]::Round(($after[0] - $before[0]) / 1000, 1)
        'CPU service, downloading (s)' = [math]::Round(($after[1] - $before[1]) / 1000, 1)
    }
}

$status = & $Smuga status 2>&1 | Out-String
if ($status -match 'connected to') { throw "connected already: disconnect first, so that the first measurement is without the tunnel" }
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
    & $Smuga disconnect | Out-Null
    'disconnected; status now: ' + ((& $Smuga status 2>&1 | Select-Object -First 1) -join '')
}
