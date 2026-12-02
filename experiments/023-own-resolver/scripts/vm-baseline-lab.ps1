# Experiment 023 in the clean virtual machine: this resolver beside two
# that many people run, asked the same things.
#
#   ours             resolvelab serve (validator, Windows' cryptography)
#   Unbound 1.26.2   NLnet Labs' resolver, forwarding over TLS to the
#                    same resolvers, checking signatures itself
#   dnscrypt-proxy   2.1.21, as it is shipped (its example settings)
#
# Each in turn listens on 127.0.0.1:53 in the guest and is put the same
# questions by `resolvelab probe` (harness/src/probe.rs), while Windows'
# packet monitor records the guest's adapter. What each takes on disk
# and in memory is noted.
#
# The two others are downloaded INTO THE GUEST, from their makers' own
# pages, and held to the SHA-256 those pages gave on 2026-12-01
# (below). Nothing is downloaded to the host. The guest is put back as
# it was (a checkpoint taken before and restored after), so nothing of
# them remains.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-baseline-lab.ps1 `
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
    [string] $Checkpoint = 'before-baseline-lab'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Say($text) { Write-Host $text }
function Step($text) { Say ("`n== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
$password = $null
$session = $null
$serving = $null
$wasOff = $false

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
    $serving = New-PSSession -VMName $VmName -Credential $cred
    $ours = Join-Path $Repo 'experiments\024-native-checking\built\native\resolvelab.exe'
    $prober = Join-Path $Repo 'experiments\023-own-resolver\built\plain\resolvelab.exe'
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\lab\ours, C:\smuga\lab\probe | Out-Null }
    Copy-Item -ToSession $session -Path $ours -Destination 'C:\smuga\lab\ours\'
    Copy-Item -ToSession $session -Path $prober -Destination 'C:\smuga\lab\probe\'
    Invoke-Command -Session $session {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        "  Windows $([Environment]::OSVersion.Version); the network answers"
    } | ForEach-Object { Say $_ }

    Step 'The two others, downloaded into the guest and held to their makers'' hashes'
    Invoke-Command -Session $session {
        $ProgressPreference = 'SilentlyContinue'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $wanted = @(
            @{ Name = 'unbound'; Url = 'https://nlnetlabs.nl/downloads/unbound/unbound-1.26.2.zip'; Hash = '1274c4798ee418601b422e2c8112503844b4644f4bad73e6a691da8c9d1bc0d6' },
            @{ Name = 'dnscrypt-proxy'; Url = 'https://github.com/DNSCrypt/dnscrypt-proxy/releases/download/2.1.21/dnscrypt-proxy-win64-2.1.21.zip'; Hash = 'd4eaf32b53ed47351d7d4a92675fecd578f1a47f4fcdda0b31464ee6132ee033' }
        )
        foreach ($w in $wanted) {
            $zip = "C:\smuga\lab\$($w.Name).zip"
            try {
                Invoke-WebRequest -Uri $w.Url -OutFile $zip -UseBasicParsing -TimeoutSec 180
                $hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
                if ($hash -ne $w.Hash) { Remove-Item $zip; "  $($w.Name): the file's SHA-256 is $hash, not the $($w.Hash) its maker gave. Not used."; continue }
                Expand-Archive -Path $zip -DestinationPath "C:\smuga\lab\$($w.Name)" -Force
                "  $($w.Name): $((Get-Item $zip).Length) bytes, SHA-256 as its maker gave"
            } catch { "  $($w.Name): could not be fetched: $($_.Exception.Message.Split("`n")[0])" }
        }
    } | ForEach-Object { Say $_ }

    Step 'Settings for the two others'
    Invoke-Command -Session $session {
        $unbound = (Get-ChildItem C:\smuga\lab\unbound -Recurse -Filter unbound.exe -ErrorAction SilentlyContinue | Select-Object -First 1).DirectoryName
        if ($unbound) {
            # Forwarding to the same resolvers, over TLS (Unbound does not
            # speak HTTPS to a resolver), names of the certificates
            # checked against Windows' own authorities; signatures
            # checked by Unbound itself, from the root's key.
            $anchor = & "$unbound\unbound-anchor.exe" -a "$unbound\root.key" 2>&1
            "  unbound-anchor: exit $LASTEXITCODE; root.key $((Test-Path "$unbound\root.key"))"
            @"
server:
    verbosity: 1
    interface: 127.0.0.1
    port: 53
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    access-control: 127.0.0.0/8 allow
    auto-trust-anchor-file: "$($unbound -replace '\\', '/')/root.key"
    tls-win-cert: yes
    use-syslog: no
    logfile: "$($unbound -replace '\\', '/')/unbound.log"
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 9.9.9.9@853#dns.quad9.net
"@ | Set-Content -Path "$unbound\lab.conf" -Encoding ascii
            "  Unbound: in $unbound, settings written (lab.conf)"
        } else { '  Unbound: not there' }
        $dnscrypt = (Get-ChildItem C:\smuga\lab\dnscrypt-proxy -Recurse -Filter dnscrypt-proxy.exe -ErrorAction SilentlyContinue | Select-Object -First 1).DirectoryName
        if ($dnscrypt) {
            # As shipped: its own example, under the name it looks for.
            Copy-Item "$dnscrypt\example-dnscrypt-proxy.toml" "$dnscrypt\dnscrypt-proxy.toml" -Force
            $listen = (Select-String -Path "$dnscrypt\dnscrypt-proxy.toml" -Pattern '^listen_addresses' | Select-Object -First 1).Line
            $boot = (Select-String -Path "$dnscrypt\dnscrypt-proxy.toml" -Pattern '^bootstrap_resolvers' | Select-Object -First 1).Line
            "  dnscrypt-proxy: in $dnscrypt, its example settings as they are: $listen; $boot"
        } else { '  dnscrypt-proxy: not there' }
    } | ForEach-Object { Say $_ }

    Step 'Each in turn, put the same questions'
    Invoke-Command -Session $session {
        pktmon stop 2>&1 | Out-Null
        pktmon filter remove 2>&1 | Out-Null
        $started = pktmon start --capture --comp nics --pkt-size 0 --file-name C:\smuga\lab\wire.etl 2>&1
        if ($LASTEXITCODE -ne 0) { pktmon start --capture --pkt-size 0 --file-name C:\smuga\lab\wire.etl 2>&1 | Out-Null }
    }
    $unboundDir = Invoke-Command -Session $session { (Get-ChildItem C:\smuga\lab\unbound -Recurse -Filter unbound.exe -ErrorAction SilentlyContinue | Select-Object -First 1).DirectoryName }
    $dnscryptDir = Invoke-Command -Session $session { (Get-ChildItem C:\smuga\lab\dnscrypt-proxy -Recurse -Filter dnscrypt-proxy.exe -ErrorAction SilentlyContinue | Select-Object -First 1).DirectoryName }
    $turns = @(
        @{ Name = 'ours'; Process = 'resolvelab'; Folder = 'C:\smuga\lab\ours'; Start = { & C:\smuga\lab\ours\resolvelab.exe serve 127.0.0.1:53 100 'cloudflare,quad9,dnssb' check 2>&1 | Select-Object -Last 14 } }
    )
    if ($unboundDir) { $turns += @{ Name = 'unbound'; Process = 'unbound'; Folder = $unboundDir; Start = [scriptblock]::Create("& '$unboundDir\unbound.exe' -d -c '$unboundDir\lab.conf' 2>&1 | Select-Object -Last 6") } }
    if ($dnscryptDir) { $turns += @{ Name = 'dnscrypt-proxy'; Process = 'dnscrypt-proxy'; Folder = $dnscryptDir; Start = [scriptblock]::Create("Set-Location '$dnscryptDir'; & '$dnscryptDir\dnscrypt-proxy.exe' 2>&1 | Select-Object -Last 6") } }
    foreach ($turn in $turns) {
        Step "  $($turn.Name)"
        $job = Invoke-Command -Session $serving -AsJob -ScriptBlock $turn.Start
        Invoke-Command -Session $session -ArgumentList $turn.Name, $turn.Process, $turn.Folder {
            param($name, $process, $folder)
            function Mark($what) { "MARK {0} {1:F3}" -f $what, ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0) }
            Mark "$name begins"
            # Until it listens: thirty seconds at most (one of them fetches lists first).
            $deadline = (Get-Date).AddSeconds(30)
            $listening = $false
            while (-not $listening -and (Get-Date) -lt $deadline) {
                $listening = [bool](Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object LocalAddress -eq '127.0.0.1')
                if (-not $listening) { Start-Sleep -Milliseconds 500 }
            }
            "    listening on 127.0.0.1:53: $listening"
            if ($listening) {
                Start-Sleep -Seconds 2
                & C:\smuga\lab\probe\resolvelab.exe probe 127.0.0.1:53 2>&1 | ForEach-Object { "    $_" }
                $p = Get-Process -Name $process -ErrorAction SilentlyContinue | Select-Object -First 1
                $disk = (Get-ChildItem $folder -Recurse -File -Include *.exe, *.dll | Measure-Object Length -Sum).Sum
                "    in memory after that: $([math]::Round($p.WorkingSet64 / 1MB, 1)) MB (working set), $([math]::Round($p.PrivateMemorySize64 / 1MB, 1)) MB of its own; programs and libraries on disk: $([math]::Round($disk / 1MB, 2)) MB; threads $($p.Threads.Count)"
            }
            Mark "$name ends"
            Get-Process -Name $process -ErrorAction SilentlyContinue | Stop-Process -Force
            Start-Sleep -Seconds 2
        } | ForEach-Object { Say $_ }
        Wait-Job $job -Timeout 20 | Out-Null
        Receive-Job $job 2>&1 | ForEach-Object { Say "      (its own last words) $_" }
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    }

    Step 'Copy the recording out'
    Invoke-Command -Session $session {
        pktmon stop 2>&1 | Out-Null
        pktmon etl2pcap C:\smuga\lab\wire.etl --out C:\smuga\lab\wire.pcapng 2>&1 | Out-Null
    }
    New-Item -ItemType Directory -Force $Out | Out-Null
    Copy-Item -FromSession $session -Path 'C:\smuga\lab\wire.pcapng' -Destination (Join-Path $Out 'baseline-wire.pcapng') -Force
    Say ("  {0} bytes of recording" -f (Get-Item (Join-Path $Out 'baseline-wire.pcapng')).Length)
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($serving) { Remove-PSSession $serving }
        if ($session) { Remove-PSSession $session }
        if ($wasOff) {
            Step 'Put the virtual machine back as it was'
            Stop-VM -Name $VmName -TurnOff -Force
            Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
            Remove-VMSnapshot -VMName $VmName -Name $Checkpoint
            Say "  the virtual machine is $((Get-VM $VmName).State), restored to '$Checkpoint', which is then removed"
        } else {
            Say "`nThe guest was running when this began and is left running."
        }
    } catch { Say "cleanup: $($_.Exception.Message)" }
    Stop-Transcript | Out-Null
}
