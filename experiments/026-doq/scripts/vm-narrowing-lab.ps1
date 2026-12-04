# Experiment 026 in the clean virtual machine: the hold's permit for the
# service, narrowed (the owner, 2026-12-04: "narrowing ... test as
# needed"; "is there pareto optimal considering security AND
# usability?"). Until then the hold let the service's program reach
# anything; the first kill switch run here saw DoH over HTTP/2 and DoQ
# leave by it. Now: that program by TCP to port 443 at Nord's API and the
# resolvers it is looked up with, and nothing else; more addresses let
# through by `wfp::widen` if a lookup finds the API elsewhere.
#
# kslab.exe (experiment 021's wfp.rs, compiled unchanged) puts the rules
# in place and, named in them, probes as that program: TCP connections
# and UDP datagrams to chosen places. Each probe is held against what the
# rules should allow; the old hold must let through what the narrowed
# one stops (else the test could not tell them apart), and the narrowed
# one must let through what the service needs. Windows' audit of its
# filtering is shown with each.
#
# Also: hickory's own HTTP/3 (026's ring-h3 build), with no rules, to see
# whose Windows says it is.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-narrowing-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# The password file is read here and nowhere printed.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-narrowing-lab'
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
$unexpected = 0

# The probes, and what each rule set should let happen: c = connected or
# sent, r = refused. Order: none, hold-wide, hold (narrowed), widened.
$probes = @(
    @('tcp:104.16.208.203:443', 'c', 'c', 'c', 'c', "Nord's API, built-in address"),
    @('tcp:9.9.9.9:443', 'c', 'c', 'c', 'c', 'a resolver the API is looked up with'),
    @('tcp:149.112.112.112:443', 'c', 'c', 'r', 'c', 'elsewhere by TCP 443 (widened in the last set)'),
    @('tcp:149.112.112.10:443', 'c', 'c', 'r', 'r', 'elsewhere by TCP 443 (never widened)'),
    @('tcp:104.16.208.203:80', 'c', 'c', 'r', 'r', "Nord's API's address, another port"),
    @('udp:9.9.9.9:853', 'c', 'c', 'r', 'r', 'DoQ'),
    @('udp:9.9.9.9:443', 'c', 'c', 'r', 'r', 'QUIC of our own'),
    @('udp:8.8.8.8:53', 'c', 'r', 'r', 'r', 'plain DNS (port 53 blocked in every hold)')
)

$phase = {
    param($label, $column, $rules, $probes)
    $ks = 'C:\smuga\ks'
    $off = & "$ks\kslab.exe" off 2>&1
    if ($LASTEXITCODE -ne 0) { throw "kslab off failed ($LASTEXITCODE): $off" }
    if ($rules) {
        $said = & "$ks\kslab.exe" ($rules -split ' ') 2>&1
        if ($LASTEXITCODE -ne 0 -or -not ($said -match 'rules installed: [1-9]')) { throw "kslab $rules failed ($LASTEXITCODE): $said" }
        $said | ForEach-Object { "  kslab: $_" }
    } else { '  no rules' }
    $since = Get-Date
    $specs = $probes | ForEach-Object { $_[0] }
    $results = & "$ks\kslab.exe" probe @specs 2>&1
    # Windows writes its audit records a little after the fact: wait, so
    # that each set reads its own and not the next one's.
    Start-Sleep -Seconds 4
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152, 5156, 5157; StartTime = $since } -ErrorAction SilentlyContinue
    $said = foreach ($e in $events) {
        $d = @{}
        foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
        $app = if ($d['Application']) { Split-Path $d['Application'] -Leaf } else { '(none)' }
        if ($app -eq 'kslab.exe') {
            $verb = @{ 5152 = 'dropped'; 5156 = 'permitted'; 5157 = 'blocked' }[$e.Id]
            $proto = @{ '6' = 'tcp'; '17' = 'udp' }[$d['Protocol']]
            '{0} {1}:{2}:{3}' -f $verb, $proto, $d['DestAddress'], $d['DestPort']
        }
    }
    $bad = 0
    for ($i = 0; $i -lt $probes.Count; $i++) {
        $p = $probes[$i]
        $line = [string]$results[$i]
        $spec = $p[0]
        if ($spec -like 'tcp:*') {
            # A refused connection is reported to the program at once.
            $got = if ($line -match ': connected$') { 'c' } else { 'r' }
            $how = $line -replace '^[^ ]+ ', ''
        } else {
            # A datagram is sent whatever the rules say (the call returns
            # before they are applied): Windows' own record decides.
            $got = if ($said -contains "blocked $spec" -or $said -contains "dropped $spec") { 'r' } elseif ($said -contains "permitted $spec") { 'c' } else { '?' }
            $how = @{ c = 'permitted (audit)'; r = 'blocked (audit)'; '?' = 'no record' }[$got]
        }
        $want = $p[$column]
        $mark = if ($got -eq $want) { 'as it should' } else { $bad++; 'UNEXPECTED' }
        "  {0,-24} {1,-38} want {2,-8} {3}  ({4})" -f $spec, $how, @{ c = 'through'; r = 'refused' }[$want], $mark, $p[5]
    }
    "  unexpected in this set: $bad"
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
    $resolvelab = Join-Path $Repo 'experiments\026-doq\built\ring-h3\resolvelab.exe'
    $kslab = Join-Path $Repo 'experiments\026-doq\kslab\target\release\kslab.exe'
    foreach ($f in @($resolvelab, $kslab)) { Say ("  {0}: SHA-256 {1}" -f $f.Substring($Repo.Length), (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()) }
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\ks | Out-Null }
    Copy-Item -ToSession $session -Path $resolvelab, $kslab -Destination 'C:\smuga\ks\'
    Invoke-Command -Session $session {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 9.9.9.9 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        "  Windows $([Environment]::OSVersion.Version); the network answers"
        auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable | Out-Null
        auditpol /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable | Out-Null
        "  auditing of the filtering platform: on"
        $said = & C:\smuga\ks\kslab.exe off 2>&1
        if ($LASTEXITCODE -ne 0) { throw "kslab does not run in the guest ($LASTEXITCODE): $said" }
        "  kslab runs: $said"
    } | ForEach-Object { Say $_ }

    Step "hickory's own HTTP/3, no rules: whose does Windows say it is?"
    Invoke-Command -Session $session {
        $since = Get-Date
        $out = & C:\smuga\ks\resolvelab.exe ask quad9-h3 www.example.com A 2>&1 | Select-Object -First 1
        "  resolvelab ask quad9-h3: $out"
        Start-Sleep -Seconds 2
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5156; StartTime = $since } -ErrorAction SilentlyContinue
        $rows = foreach ($e in $events) {
            $d = @{}
            foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
            if ($d['DestAddress'] -eq '9.9.9.9') { 'permitted: {0} {1}, program {2} (process {3})' -f @{ '6' = 'TCP'; '17' = 'UDP' }[$d['Protocol']], $d['DestPort'], (Split-Path $d['Application'] -Leaf), $d['ProcessID'] }
        }
        $rows | Group-Object | ForEach-Object { "  filtering: {0} x {1}" -f $_.Count, $_.Name }
    } | ForEach-Object { Say $_ }

    $sets = @(
        @('none', 1, $null),
        @('hold-wide: the hold as it was, kslab.exe named', 2, 'hold-wide C:\smuga\ks\kslab.exe'),
        @('hold: narrowed, kslab.exe named', 3, 'hold C:\smuga\ks\kslab.exe'),
        @('hold-widen: narrowed, then widened by 149.112.112.112', 4, 'hold-widen C:\smuga\ks\kslab.exe 149.112.112.112')
    )
    foreach ($s in $sets) {
        Start-Sleep -Seconds 2
        Step "Rules: $($s[0])"
        $lines = Invoke-Command -Session $session -ScriptBlock $phase -ArgumentList $s[0], $s[1], $s[2], $probes
        foreach ($l in $lines) { Say $l; if ($l -match 'unexpected in this set: (\d+)') { $unexpected += [int]$Matches[1] } }
    }
    Invoke-Command -Session $session { & C:\smuga\ks\kslab.exe off | ForEach-Object { "  kslab: $_" } } | ForEach-Object { Say $_ }
    Say "`nVERDICT: $(if ($unexpected -eq 0) { 'every probe as it should be' } else { "$unexpected probe(s) UNEXPECTED" })"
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
