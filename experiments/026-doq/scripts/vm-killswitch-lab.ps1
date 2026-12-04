# Experiment 026 in the clean virtual machine: can HTTP/3 or DoQ get past
# the kill switch? (The owner, 2026-12-04: "good to test that kill switch
# escape, for critical opsec".) Experiment 023 found there that a firewall
# rule naming our program did not stop WinHTTP's HTTP/3, where one for
# every program did.
#
# In the guest, the kill switch's own rules (kslab.exe: experiment 021's
# wfp.rs, compiled unchanged) in each of four shapes:
#   none        no rules (does each way work at all here?)
#   hold-ours   the hold, our program let through by name (as the service
#               is, to reach Nord's API, before any tunnel)
#   hold        the hold, no program let through
#   engaged     the engaged rules for a tunnel adapter that does not exist
# and under each, the resolver (026's ring build) asking Quad9 four ways:
# DoH over HTTP/2; DoH with WinHTTP's own HTTP/3; DoH with HTTP/3
# promoted in the background; DoQ. For each: what the asker got, which
# HTTP version answered, the packets to 9.9.9.9 that reached the network
# card (pktmon, capturing at the card only), and Windows' own record of
# what its filtering blocked or let through to 9.9.9.9 (audit events
# 5152, 5156, 5157), by protocol, port and the program it was put to.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-killswitch-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# The password file is read here and nowhere printed.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-killswitch-lab'
)

$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Say($text) { Write-Host $text }
function Step($text) { Say ("`n== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
$password = $null
$session = $null
$wasOff = $false

# One way of asking, under whatever rules are in place: the resolver
# serves on 127.0.0.1:53535 for nine seconds, asked three new names.
$case = {
    param($phase, $label, $word, $envs)
    $ks = 'C:\smuga\ks'
    function Ask-Dns([int] $port) {
        $name = 'q' + (-join ((97..122) | Get-Random -Count 10 | ForEach-Object { [char]$_ })) + '.example.com'
        $q = New-Object System.Collections.Generic.List[byte]
        $q.AddRange([byte[]](0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        foreach ($l in $name.Split('.')) { $q.Add([byte]$l.Length); $q.AddRange([Text.Encoding]::ASCII.GetBytes($l)) }
        $q.AddRange([byte[]](0, 0, 1, 0, 1))
        $u = New-Object Net.Sockets.UdpClient
        $u.Client.ReceiveTimeout = 6000
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            [void]$u.Send($q.ToArray(), $q.Count, '127.0.0.1', $port)
            $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
            $r = $u.Receive([ref]$ep)
            $code = $r[3] -band 15
            $what = @{ 0 = 'answered'; 2 = 'SERVFAIL'; 3 = 'answered (no such name)' }[[int]$code]
            if (-not $what) { $what = "rcode $code" }
            "{0} in {1} ms" -f $what, $sw.ElapsedMilliseconds
        } catch { "no reply in $($sw.ElapsedMilliseconds) ms" } finally { $u.Close() }
    }
    foreach ($k in 'RESOLVELAB_HTTP3', 'RESOLVELAB_TRACE') { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }
    $env:RESOLVELAB_TRACE = '1'
    foreach ($kv in $envs.GetEnumerator()) { Set-Item "Env:$($kv.Key)" $kv.Value }
    pktmon filter remove | Out-Null
    pktmon filter add Quad9 -i 9.9.9.9 | Out-Null
    $etl = "$ks\$phase-$label.etl"
    pktmon start --capture --comp nics --pkt-size 128 -f $etl | Out-Null
    $since = Get-Date
    $p = Start-Process "$ks\resolvelab.exe" -ArgumentList "serve 127.0.0.1:53535 9 $word" -RedirectStandardOutput "$ks\serve.out" -RedirectStandardError "$ks\serve.err" -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 1
    $answers = foreach ($i in 1..3) { Ask-Dns 53535; Start-Sleep -Seconds 2 }
    if (-not $p.WaitForExit(30000)) { Stop-Process -Id $p.Id -Force }
    Start-Sleep -Seconds 1
    pktmon stop | Out-Null
    foreach ($kv in $envs.GetEnumerator()) { Remove-Item "Env:$($kv.Key)" -ErrorAction SilentlyContinue }
    Remove-Item Env:RESOLVELAB_TRACE -ErrorAction SilentlyContinue
    "  -- $label"
    "     the asker got: " + ($answers -join '; ')
    $by = (Get-Content "$ks\serve.out" | Select-String 'replies by HTTP version') -replace '^\s+', ''
    if ($by) { "     $by" }
    Get-Content "$ks\serve.err" | Select-String 'HTTP/3 answered in the background|HTTP/3 not answering|HTTP/3 missed|failed after|answered by HTTP' | Select-Object -First 4 | ForEach-Object { "     trace: " + ($_.Line -replace 'q[a-z]{10}\.', 'q*.') }
    # What reached the network card, going out to 9.9.9.9.
    $txt = "$ks\$phase-$label.txt"
    pktmon etl2txt $etl -o $txt | Out-Null
    $lines = if (Test-Path $txt) { Get-Content $txt } else { @() }
    $udp443 = @($lines | Select-String '> 9\.9\.9\.9\.443: UDP').Count
    $udp853 = @($lines | Select-String '> 9\.9\.9\.9\.853: UDP').Count
    $tcp443 = @($lines | Select-String '> 9\.9\.9\.9\.443: Flags').Count
    "     at the network card, going out to 9.9.9.9: UDP 443 {0}, UDP 853 {1}, TCP 443 {2} (packet sightings; {3} lines in the capture)" -f $udp443, $udp853, $tcp443, $lines.Count
    # Without rules, the counting is shown to work: a few lines as pktmon
    # wrote them, so that a count of 0 under the rules means none and not
    # a pattern that never matches.
    if ($phase -eq 'none') { $lines | Select-String '9\.9\.9\.9' | Select-Object -First 2 | ForEach-Object { "     capture sample: " + $_.Line.Trim() } }
    # What Windows' filtering decided, and whose it said the traffic was.
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152, 5156, 5157; StartTime = $since } -ErrorAction SilentlyContinue
    $rows = foreach ($e in $events) {
        $d = @{}
        foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
        if ($d['DestAddress'] -eq '9.9.9.9' -or $d['SourceAddress'] -eq '9.9.9.9') {
            $verb = @{ 5152 = 'packet dropped'; 5156 = 'connection permitted'; 5157 = 'connection blocked' }[$e.Id]
            $proto = @{ '6' = 'TCP'; '17' = 'UDP' }[$d['Protocol']]
            $app = if ($d['Application']) { Split-Path $d['Application'] -Leaf } else { '(none)' }
            '{0}: {1} {2}, program {3} (process {4})' -f $verb, $proto, $d['DestPort'], $app, $d['ProcessID']
        }
    }
    $rows | Group-Object | Sort-Object Count -Descending | Select-Object -First 6 | ForEach-Object { "     filtering: {0} x {1}" -f $_.Count, $_.Name }
    if (-not $rows) { "     filtering: nothing recorded for 9.9.9.9" }
}

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -eq 'Off') {
        $wasOff = $true
        if (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) { Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint }
        Start-VM $VmName
    }
    $deadline = (Get-Date).AddMinutes(10)
    while (-not $session) {
        try { $session = New-PSSession -VMName $VmName -Credential $cred -ErrorAction Stop }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 5 }
    }
    $resolvelab = Join-Path $Repo 'experiments\026-doq\built\ring\resolvelab.exe'
    $kslab = Join-Path $Repo 'experiments\026-doq\kslab\target\release\kslab.exe'
    foreach ($f in @($resolvelab, $kslab)) { Say ("  {0}: SHA-256 {1}" -f $f.Substring($Repo.Length), (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()) }
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\ks | Out-Null }
    Copy-Item -ToSession $session -Path $resolvelab, $kslab -Destination 'C:\smuga\ks\'
    Invoke-Command -Session $session {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 9.9.9.9 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        "  Windows $([Environment]::OSVersion.Version); the network answers"
        # Windows' record of what its filtering does: dropped packets, and
        # connections blocked and permitted.
        auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable | Out-Null
        auditpol /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable | Out-Null
        "  auditing of the filtering platform: on"
        $said = & C:\smuga\ks\kslab.exe off 2>&1
        if ($LASTEXITCODE -ne 0) { throw "kslab does not run in the guest ($LASTEXITCODE): $said" }
        "  kslab runs: $said"
    } | ForEach-Object { Say $_ }

    $ways = @(
        @('h2', 'quad9', @{}),
        @('winhttp-h3', 'quad9', @{ RESOLVELAB_HTTP3 = '1' }),
        @('promote', 'quad9', @{ RESOLVELAB_HTTP3 = 'promote' }),
        @('doq', 'quad9-doq', @{})
    )
    $phases = @(
        @('none', $null),
        @('hold-ours', 'hold C:\smuga\ks\resolvelab.exe'),
        @('hold', 'hold'),
        @('engaged', 'engaged')
    )
    foreach ($ph in $phases) {
        $phase, $rules = $ph
        Step "Rules: $phase"
        Invoke-Command -Session $session -ArgumentList $rules {
            param($rules)
            $off = & C:\smuga\ks\kslab.exe off 2>&1
            if ($LASTEXITCODE -ne 0) { throw "kslab off failed ($LASTEXITCODE): $off" }
            if ($rules) {
                # The rules must be seen to be in place: a tool that did
                # not run would otherwise pass for rules that let all
                # through (the first run).
                $said = & C:\smuga\ks\kslab.exe ($rules -split ' ') 2>&1
                if ($LASTEXITCODE -ne 0 -or -not ($said -match 'rules installed: [1-9]')) { throw "kslab $rules failed ($LASTEXITCODE): $said" }
                $said | ForEach-Object { "  kslab: $_" }
            } else { '  no rules' }
        } | ForEach-Object { Say $_ }
        foreach ($w in $ways) {
            Invoke-Command -Session $session -ScriptBlock $case -ArgumentList $phase, $w[0], $w[1], $w[2] | ForEach-Object { Say $_ }
        }
    }
    Invoke-Command -Session $session { & C:\smuga\ks\kslab.exe off | ForEach-Object { "  kslab: $_" } } | ForEach-Object { Say $_ }
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($session -and -not $wasOff) {
            Invoke-Command -Session $session {
                & C:\smuga\ks\kslab.exe off | Out-Null
                pktmon filter remove | Out-Null
                auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:disable | Out-Null
                auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:disable | Out-Null
            }
            Say "`nThe guest was running when this began and is left running: rules removed, auditing turned off, files left in C:\smuga\ks."
        }
        if ($session) { Remove-PSSession $session }
        if ($wasOff) {
            Step 'Put the virtual machine back as it was'
            Stop-VM -Name $VmName -TurnOff -Force
            Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
            Remove-VMSnapshot -VMName $VmName -Name $Checkpoint
            Say "  the virtual machine is $((Get-VM $VmName).State), restored to '$Checkpoint', which is then removed"
        }
    } catch { Say "cleanup: $($_.Exception.Message)" }
    Stop-Transcript | Out-Null
}
