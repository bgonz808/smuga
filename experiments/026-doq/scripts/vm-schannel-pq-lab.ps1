# Experiment 026 in the clean virtual machine: Windows' TLS (Schannel) with
# its post-quantum group switched on (the owner, 2026-12-04: "2) yes").
# Microsoft: the group `x25519_mlkem768` is "not enabled by default",
# switched on for the whole computer (Enable-TlsEccCurve, or the Group
# Policy "ECC Curve Order"), active after a restart.
#
#   1. As the guest comes: DoH by WinHTTP (the resolver, 026's ring
#      build, HTTP/2) to Cloudflare and Quad9, the packets captured.
#   2. The group switched on, placed first; the guest restarted.
#   3. The same again.
# The two captures are brought back to the host and read there
# (tls_groups.py): which key-exchange groups the ClientHello offered,
# which the ServerHello took.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed but
# the two captures written to -Out.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-schannel-pq-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file> -Out <folder>
#
# The password file is read here and nowhere printed.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [Parameter(Mandatory)] [string] $Out,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-schannel-pq-lab'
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

function Connect-Guest {
    $deadline = (Get-Date).AddMinutes(10)
    $s = $null
    while (-not $s) {
        try { $s = New-PSSession -VMName $VmName -Credential $cred -ErrorAction Stop }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 5 }
    }
    Invoke-Command -Session $s {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
    }
    $s
}

$capture = {
    param($label)
    $ks = 'C:\smuga\ks'
    "  Schannel's groups, in order: " + ((Get-TlsEccCurve) -join ', ')
    pktmon filter remove | Out-Null
    pktmon filter add Tls -t TCP -p 443 | Out-Null
    pktmon start --capture --comp nics --pkt-size 0 -f "$ks\$label.etl" | Out-Null
    foreach ($w in 'cloudflare', 'quad9') {
        $o = & "$ks\resolvelab.exe" ask $w www.example.com A 2>&1 | Select-Object -First 1
        "  $w (WinHTTP, HTTP/2): $o"
    }
    pktmon stop | Out-Null
    pktmon etl2pcap "$ks\$label.etl" -o "$ks\$label.pcapng" | Out-Null
    "  capture: " + (Get-Item "$ks\$label.pcapng").Length + " bytes"
}

try {
    Step 'Prepare'
    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -eq 'Off') {
        $wasOff = $true
        if (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) { Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint }
        Start-VM $VmName
    } else {
        throw 'the guest is running: this test restarts it and changes its TLS settings, so it runs only on a guest that was off (to be put back by its checkpoint)'
    }
    $session = Connect-Guest
    $resolvelab = Join-Path $Repo 'experiments\026-doq\built\ring\resolvelab.exe'
    Say ("  {0}: SHA-256 {1}" -f $resolvelab.Substring($Repo.Length), (Get-FileHash $resolvelab -Algorithm SHA256).Hash.ToLower())
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\ks | Out-Null }
    Copy-Item -ToSession $session -Path $resolvelab -Destination 'C:\smuga\ks\'
    Invoke-Command -Session $session { "  Windows $([Environment]::OSVersion.Version)" } | ForEach-Object { Say $_ }

    Step 'As the guest comes'
    Invoke-Command -Session $session -ScriptBlock $capture -ArgumentList 'default' | ForEach-Object { Say $_ }

    Step 'The post-quantum group switched on, first, for the whole (guest) computer'
    Invoke-Command -Session $session {
        $done = $null
        foreach ($n in 'x25519_mlkem768', 'X25519MLKEM768', 'x25519mlkem768') {
            try { Enable-TlsEccCurve -Name $n -Position 0 -ErrorAction Stop; $done = $n; break } catch { "  Enable-TlsEccCurve -Name $n refused: $($_.Exception.Message)" }
        }
        if (-not $done) { throw 'no name for the post-quantum group was taken' }
        "  Enable-TlsEccCurve -Name $done -Position 0: done"
        "  Schannel's groups now (before the restart): " + ((Get-TlsEccCurve) -join ', ')
    } | ForEach-Object { Say $_ }

    Step 'The guest restarted'
    try { Invoke-Command -Session $session { Restart-Computer -Force } } catch { }
    Remove-PSSession $session -ErrorAction SilentlyContinue
    $session = $null
    Start-Sleep -Seconds 20
    $session = Connect-Guest
    Say '  back'

    Step 'With the post-quantum group'
    Invoke-Command -Session $session -ScriptBlock $capture -ArgumentList 'pq' | ForEach-Object { Say $_ }

    Copy-Item -FromSession $session -Path 'C:\smuga\ks\default.pcapng', 'C:\smuga\ks\pq.pcapng' -Destination $Out
    Say "  the two captures copied to the host"
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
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
