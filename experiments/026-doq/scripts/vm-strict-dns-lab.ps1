# Experiment 026 in the clean virtual machine: strict DNS (the owner,
# 2026-12-04: "Strict"). The kill switch has blocked port 53 everywhere
# but to the tunnel's resolvers through the tunnel; now port 853 (DNS
# over TLS, over QUIC) is blocked the same way, on every adapter, the
# tunnel's too, for every program.
#
# kslab.exe (experiment 021's wfp.rs, compiled unchanged) puts in place
# the engaged rules with the guest's own adapter in the tunnel's place
# (everything through it let through, as through a tunnel) and 9.9.9.9 its
# resolver for port 53: once `loose` (as before), once strict. It then
# probes, as a program the rules do not name, and holds each probe
# against what the rules should let happen: the loose rules must let
# DoT and DoQ through (else the test could not tell them apart), the
# strict ones must stop them and leave the rest as it was.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-strict-dns-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# The password file is read here and nowhere printed.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-strict-dns-lab'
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
# sent, r = refused. Order: none, tunnel (loose, as before), tunnel (strict).
$probes = @(
    @('tcp:9.9.9.9:443', 'c', 'c', 'c', 'HTTPS (and DoH) through the tunnel'),
    @('udp:9.9.9.9:53', 'c', 'c', 'c', "the tunnel's resolver, port 53"),
    @('udp:8.8.8.8:53', 'c', 'r', 'r', 'another resolver, port 53'),
    @('tcp:8.8.8.8:53', 'c', 'r', 'r', 'another resolver, port 53 by TCP'),
    @('tcp:9.9.9.9:853', 'c', 'c', 'r', 'DoT'),
    @('udp:9.9.9.9:853', 'c', 'c', 'r', 'DoQ'),
    @('tcp:1.1.1.1:853', 'c', 'c', 'r', 'DoT elsewhere'),
    @('udp:94.140.14.14:853', 'c', 'c', 'r', 'DoQ elsewhere')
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
        "  {0,-24} {1,-38} want {2,-8} {3}  ({4})" -f $spec, $how, @{ c = 'through'; r = 'refused' }[$want], $mark, $p[4]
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
    $kslab = Join-Path $Repo 'experiments\026-doq\kslab\target\release\kslab.exe'
    foreach ($f in @($kslab)) { Say ("  {0}: SHA-256 {1}" -f $f.Substring($Repo.Length), (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()) }
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\ks | Out-Null }
    Copy-Item -ToSession $session -Path $kslab -Destination 'C:\smuga\ks\'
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

    $alias = Invoke-Command -Session $session { (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).InterfaceAlias }
    Say "  the guest's adapter, in the tunnel's place: $alias"
    $sets = @(
        @('none', 1, $null),
        @('tunnel, loose (port 853 not blocked, as before)', 2, "tunnel $alias 9.9.9.9 loose"),
        @('tunnel, strict (port 853 blocked as port 53 is)', 3, "tunnel $alias 9.9.9.9")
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
