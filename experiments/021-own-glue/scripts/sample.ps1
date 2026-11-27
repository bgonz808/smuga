# One measurement window over the two smuga programs, as JSON.
# Raw counters are read twice, $Seconds apart, and subtracted. Context
# switches are summed over threads present at both readings, so a thread
# that came or went does not distort the figure; those are counted apart.
param([int]$Seconds = 60)
$names = 'smuga-service', 'smuga-tray'
function Snap {
    $p = Get-CimInstance Win32_PerfRawData_PerfProc_Process -Filter "Name = 'smuga-service' or Name = 'smuga-tray'"
    $t = Get-CimInstance Win32_PerfRawData_PerfProc_Thread -Filter "Name like 'smuga-%'"
    @{ p = $p; t = $t; at = Get-Date }
}
$a = Snap; Start-Sleep $Seconds; $b = Snap
$took = ($b.at - $a.at).TotalSeconds
$out = foreach ($n in $names) {
    $p1 = $a.p | Where-Object Name -eq $n; $p2 = $b.p | Where-Object Name -eq $n
    if (-not $p2 -or -not $p1 -or $p1.IDProcess -ne $p2.IDProcess) { continue }
    $t1 = $a.t | Where-Object IDProcess -eq $p2.IDProcess; $t2 = $b.t | Where-Object IDProcess -eq $p2.IDProcess
    $both = foreach ($t in $t2) { $o = $t1 | Where-Object IDThread -eq $t.IDThread; if ($o) { $t.ContextSwitchesPersec - $o.ContextSwitchesPersec } }
    [pscustomobject]@{
        name = $n; seconds = [math]::Round($took, 1)
        working_set_mb = [math]::Round($p2.WorkingSet / 1MB, 1)
        private_ws_mb = [math]::Round($p2.WorkingSetPrivate / 1MB, 1)
        private_bytes_mb = [math]::Round($p2.PrivateBytes / 1MB, 1)
        threads = $p2.ThreadCount; threads_new = @($t2).Count - @($both).Count; threads_gone = @($t1).Count - @($both).Count
        threads_that_ran = @($both | Where-Object { $_ -gt 0 }).Count
        handles = $p2.HandleCount
        context_switches = ($both | Measure-Object -Sum).Sum
        page_faults = $p2.PageFaultsPersec - $p1.PageFaultsPersec
        cpu_ms = [math]::Round(($p2.PercentProcessorTime - $p1.PercentProcessorTime) / 10000, 1)
        io_operations = ($p2.IOReadOperationsPersec + $p2.IOWriteOperationsPersec + $p2.IOOtherOperationsPersec) - ($p1.IOReadOperationsPersec + $p1.IOWriteOperationsPersec + $p1.IOOtherOperationsPersec)
    }
}
ConvertTo-Json @($out) -Compress
