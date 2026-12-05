# Experiment 027: the measuring half of tunnel_speed.ps1, alone, so that
# speed_lib_test.ps1 can load it against a fake server on 127.0.0.1 with
# no way to reach the VPN: nothing here connects or disconnects.
#
# Until 2026-12-05 the download rates were bytes over a stopwatch held
# around Start-Process curl.exe: the figure took in starting the process
# (measured on loopback: 26 ms against 4.4 ms on curl's clock), the name
# lookup, the TCP and TLS handshakes and the wait for the first byte (not
# measured apart then), against 0.45 s for 50 MiB at 940 Mbit/s. The
# upload rate was curl's own speed_upload already: handshakes in, process
# start out. And "TCP connect" was curl's time_connect, which includes
# the name lookup. Now each rate comes from curl's own clock for each
# transfer, two ways:
#   Body:  from the first byte to the last (download), or from the end of
#          the handshakes to the answer (upload): what the line carries;
#   Whole: from the start of the transfer, handshakes included: what one
#          short transfer of that size feels like.
# All the streams of one measurement run in one curl (--parallel
# --parallel-immediate): they start together, and each transfer's times
# count from its own start, so the streams' windows overlap; the window
# of the whole is from the earliest start of the body to the latest end.

function Median($xs) { $s = @($xs | Sort-Object); if ($s.Count) { $s[[int][math]::Floor($s.Count / 2)] } else { [double]::NaN } }

$script:CurlFormat = '%{size_download} %{size_upload} %{time_namelookup} %{time_connect} %{time_pretransfer} %{time_starttransfer} %{time_total}\n'

# Runs one curl with the given arguments; one object per transfer.
# --fail: an error page (an upload to the wrong path counted its bytes as
# sent, the fake server, 2026-12-05) fails the run instead of timing it.
function Curl-Runs([string[]] $curlArgs) {
    $out = & curl.exe -s --fail --max-time 120 -w $script:CurlFormat @curlArgs
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "curl failed ($code)" }
    foreach ($line in @($out | Where-Object { $_ -match '\S' })) {
        $f = @($line.Trim() -split '\s+' | ForEach-Object { [double]$_ })
        if ($f.Count -ne 7) { throw "curl's times not understood: '$line'" }
        [pscustomobject]@{ Down = $f[0]; Up = $f[1]; Lookup = $f[2]; Connect = $f[3]; Pre = $f[4]; First = $f[5]; Total = $f[6] }
    }
}

function Rate([double] $bytes, [double] $seconds) {
    if ($seconds -le 0) { return [double]::NaN }
    [math]::Round($bytes * 8 / $seconds / 1e6, 1)
}

# $base ends in "bytes=". Each of $streams downloads $bytes.
function Download([string] $base, [long] $bytes, [int] $streams) {
    $a = @('--parallel', '--parallel-immediate', '--parallel-max', "$streams")
    foreach ($i in 1..$streams) { $a += @('-o', 'NUL', "$base$bytes") }
    $t = @(Curl-Runs $a)
    $got = ($t | Measure-Object Down -Sum).Sum
    # A cut transfer (an error page, a time limit) must not pass as a rate.
    if ($t.Count -ne $streams -or $got -ne $bytes * $streams) { throw "download: got $got bytes in $($t.Count) transfers, wanted $($bytes * $streams) in $streams" }
    $end = ($t | Measure-Object Total -Maximum).Maximum
    [pscustomobject]@{
        Body = Rate $got ($end - ($t | Measure-Object First -Minimum).Minimum)
        Whole = Rate $got $end
    }
}

# Each of $streams sends $bytes (zeros) to $url.
function Upload([string] $url, [long] $bytes, [int] $streams) {
    $f = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllBytes($f, (New-Object byte[] $bytes))
        # One --data-binary goes to every URL of the run (checked
        # against the fake server, which counts what it received).
        $a = @('--parallel', '--parallel-immediate', '--parallel-max', "$streams", '--data-binary', "@$f")
        foreach ($i in 1..$streams) { $a += @('-o', 'NUL', $url) }
        $t = @(Curl-Runs $a)
    } finally { Remove-Item $f -ErrorAction SilentlyContinue }
    $sent = ($t | Measure-Object Up -Sum).Sum
    if ($t.Count -ne $streams -or $sent -ne $bytes * $streams) { throw "upload: sent $sent bytes in $($t.Count) transfers, wanted $($bytes * $streams) in $streams" }
    $end = ($t | Measure-Object Total -Maximum).Maximum
    [pscustomobject]@{
        # Pre: handshakes done, the body about to go. The answer comes one
        # round trip after the last byte, a little inside the window.
        Body = Rate $sent ($end - ($t | Measure-Object Pre -Minimum).Minimum)
        Whole = Rate $sent $end
    }
}

# Medians over $n requests for nothing ($base + "0"), in milliseconds:
# the name lookup, the TCP handshake alone, and the two together (what
# "TCP connect" meant until 2026-12-05).
# The lookup is mostly not the network: each curl is a new process, and
# on 2026-12-05 (Wi-Fi, no tunnel, the name in Windows' cache) its first
# lookup took 25-35 ms, a second name in the same process 9 ms, and .NET's
# own lookup in a warm process 2 ms. Compare it between rows, not with
# what a DNS server takes.
function Connect-Times([string] $base, [int] $n) {
    $t = @(1..$n | ForEach-Object { Curl-Runs @('-o', 'NUL', "${base}0") })
    [pscustomobject]@{
        Lookup = [math]::Round((Median ($t | ForEach-Object { $_.Lookup * 1000 })), 1)
        Handshake = [math]::Round((Median ($t | ForEach-Object { ($_.Connect - $_.Lookup) * 1000 })), 1)
        Both = [math]::Round((Median ($t | ForEach-Object { $_.Connect * 1000 })), 1)
    }
}
