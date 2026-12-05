# Experiment 027: tests speed_lib.ps1 against fake_speed_server.py on
# 127.0.0.1. Touches neither the internet nor the VPN: it loads only the
# library (which has no connect or disconnect in it), never
# tunnel_speed.ps1.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File speed_lib_test.ps1
# -Lib: another copy of the library, to see a guard's check fail when the
# guard is taken out of it.
param([string] $Python = 'python', [string] $Lib = (Join-Path $PSScriptRoot 'speed_lib.ps1'))
$ErrorActionPreference = 'Stop'
. $Lib

$failed = 0
function Check([string] $what, [bool] $ok, $detail) {
    if ($ok) { "ok    $what" } else { "FAIL  $what  ($detail)"; $script:failed++ }
}

$portFile = [IO.Path]::GetTempFileName()
$srv = Start-Process $Python -ArgumentList @('-I', '-B', (Join-Path $PSScriptRoot 'fake_speed_server.py')) -RedirectStandardOutput $portFile -PassThru -WindowStyle Hidden
try {
    $until = (Get-Date).AddSeconds(10)
    do { $port = (Get-Content $portFile -ErrorAction SilentlyContinue | Select-Object -First 1); if ($port) { break }; Start-Sleep -Milliseconds 100 } while ((Get-Date) -lt $until)
    if (-not $port) { throw 'the fake server did not say its port' }
    $base = "http://127.0.0.1:$($port.Trim())/__down?bytes="
    $up = "http://127.0.0.1:$($port.Trim())/__up"

    foreach ($n in 1, 4) {
        $r = Download $base (8MB) $n
        Check "download, $n stream(s): rates are numbers above 0" ($r.Body -gt 0 -and $r.Whole -gt 0) "$($r.Body) / $($r.Whole)"
        Check "download, $n stream(s): the body alone is no slower than the whole" ($r.Body -ge $r.Whole) "$($r.Body) < $($r.Whole)"
        $r = Upload $up (4MB) $n
        Check "upload, $n stream(s): rates are numbers above 0" ($r.Body -gt 0 -and $r.Whole -gt 0) "$($r.Body) / $($r.Whole)"
        Check "upload, $n stream(s): the body alone is no slower than the whole" ($r.Body -ge $r.Whole) "$($r.Body) < $($r.Whole)"
    }

    # Every stream counted, not one: 4 streams of 1 byte each.
    $t = @(Curl-Runs @('--parallel', '--parallel-immediate', '-o', 'NUL', "${base}1", '-o', 'NUL', "${base}2", '-o', 'NUL', "${base}3", '-o', 'NUL', "${base}4"))
    Check 'one line of times per transfer' ($t.Count -eq 4) $t.Count
    Check "each transfer's own size" ((($t | Measure-Object Down -Sum).Sum) -eq 10) (($t | ForEach-Object Down) -join ',')

    # What is cut short or refused must throw, not pass as a rate.
    $wrong = "http://127.0.0.1:$($port.Trim())/nothing?bytes="
    $msg = ''; try { Download $wrong 1000 2 | Out-Null } catch { $msg = $_.Exception.Message }
    Check 'a download answered with an error page throws' ($msg -like 'curl failed*' -or $msg -like 'download: got*') 'no throw'
    # Before --fail this one counted its 1000 bytes as sent and passed.
    $msg = ''; try { Upload "http://127.0.0.1:$($port.Trim())/nothing" 1000 1 | Out-Null } catch { $msg = $_.Exception.Message }
    Check 'an upload answered with an error page throws' ($msg -like 'curl failed*') 'no throw'
    # Fewer bytes than asked, with no error at all (a server that limits
    # `bytes`): only the size check stands between that and a rate.
    $capped = "http://127.0.0.1:$($port.Trim())/__down?cap=999&bytes="
    $msg = ''; try { Download $capped 999 2 | Out-Null } catch { $msg = $_.Exception.Message }
    Check 'at the limit exactly, it passes' ($msg -eq '') $msg
    $msg = ''; try { Download $capped 1000 2 | Out-Null } catch { $msg = $_.Exception.Message }
    Check 'one byte over a limit the server keeps quietly, it throws' ($msg -like 'download: got 1998 bytes*') $msg

    $c = Connect-Times $base 5
    Check 'lookup + handshake = both, to a rounding' ([math]::Abs($c.Lookup + $c.Handshake - $c.Both) -le 0.2) "$($c.Lookup) + $($c.Handshake) vs $($c.Both)"

    # The old way against the new, for nothing: a stopwatch around
    # Start-Process curl.exe for 0 bytes is the fixed cost the old method
    # put into every rate, here, with no network in it.
    $old = Median (1..5 | ForEach-Object {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $p = Start-Process curl.exe -ArgumentList @('-s', '-o', 'NUL', "${base}0") -PassThru -NoNewWindow
        $p.WaitForExit(); $sw.Elapsed.TotalMilliseconds })
    $new = Median (1..5 | ForEach-Object { (Curl-Runs @('-o', 'NUL', "${base}0"))[0].Total * 1000 })
    "info  0 bytes, the old way: $([math]::Round($old)) ms (process start included); curl's own clock: $([math]::Round($new, 1)) ms"
} finally {
    Stop-Process -Id $srv.Id -ErrorAction SilentlyContinue
    Remove-Item $portFile -ErrorAction SilentlyContinue
}
if ($failed) { "$failed FAILED"; exit 1 } else { 'all passed' }
