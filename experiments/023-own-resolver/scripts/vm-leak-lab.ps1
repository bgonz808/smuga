# Experiment 023 in the clean virtual machine: what leaves the machine
# when Windows asks for names that must not leave it.
#
# The tests in harness/src watch what reaches a resolver, from inside
# the program. This watches the wire, from outside it: Windows' own
# packet monitor (pktmon) records every packet on the guest's network
# adapter while Windows' DNS Client, pointed at `resolvelab serve` on
# 127.0.0.1, is asked for names of every kind that stays here. Each
# such name carries a word found nowhere else (`zzleak7q`), so that the
# recording can be searched for it afterwards (scripts/wire_check.py).
#
#   A1  local names, asked of DNS alone (Resolve-DnsName -DnsOnly)
#   A2  the same names "the ordinary way", which also lets Windows try
#       its other ways of finding a name on the local network
#   B   public names: signed, not signed, signed wrongly on purpose
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed; the
# recording and the resolver's own list are copied out to -Out, which
# is under third_party (never committed: a recording holds addresses).
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-leak-lab.ps1 `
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
    [string] $Checkpoint = 'before-leak-lab'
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
    $exe = Join-Path $Repo 'experiments\024-native-checking\built\native\resolvelab.exe'
    Say ("  resolvelab.exe (validator, Windows' cryptography) SHA-256 {0}" -f (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\lab | Out-Null }
    Copy-Item -ToSession $session -Path $exe -Destination 'C:\smuga\lab\'
    Invoke-Command -Session $session {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        "  Windows $([Environment]::OSVersion.Version); the network answers"
    } | ForEach-Object { Say $_ }

    Step 'The resolver, and the recording of the wire'
    $job = Invoke-Command -Session $serving -AsJob { & C:\smuga\lab\resolvelab.exe serve 127.0.0.1:53 150 'cloudflare,quad9,dnssb' check 2>&1 }
    Start-Sleep -Seconds 3
    Invoke-Command -Session $session {
        # Marks in the guest's own clock, which is the recording's clock.
        function Mark($what) { "MARK {0} {1:F3}" -f $what, ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0) }
        function Try-It($what, [scriptblock] $do) {
            try { $r = & $do; "    $what -> $r" } catch { "    $what -> $($_.Exception.Message.Split("`n")[0])" }
        }
        $adapter = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
        $four = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4).ServerAddresses
        $six = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6).ServerAddresses
        "  the adapter's resolvers before: $($four.Count) by IPv4, $($six.Count) by IPv6; IPv4 is now 127.0.0.1 alone, IPv6 is left as it was"
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses 127.0.0.1
        Clear-DnsClientCache

        pktmon stop 2>&1 | Out-Null
        pktmon filter remove 2>&1 | Out-Null
        $started = pktmon start --capture --comp nics --pkt-size 0 --file-name C:\smuga\lab\wire.etl 2>&1
        if ($LASTEXITCODE -ne 0) { $started = pktmon start --capture --pkt-size 0 --file-name C:\smuga\lab\wire.etl 2>&1 }
        "  packet monitor: $(($started | Select-Object -First 1))"
        Start-Sleep -Seconds 2

        # Names that must stay here, each with a word found nowhere else.
        $local = @(
            'zzleak7q-printer', 'zzleak7q.local', 'zzleak7q.lan', 'zzleak7q.internal', 'zzleak7q.home', 'zzleak7q.corp',
            'zzleak7q.home.arpa', 'zzleak7q.onion', 'zzleak7q.alt', 'zzleak7q.test', 'zzleak7q.invalid', 'zzleak7q.localhost',
            'wpad.zzleak7q.example', 'zzleak7q.mshome.net', 'zzleak7q.resolver.arpa'
        )
        Mark 'A1 begins'
        foreach ($name in $local) {
            Try-It "DNS alone, A $name" { "$(@(Resolve-DnsName $name -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        }
        Try-It 'DNS alone, PTR 10.77.66.55 (a private address, backwards)' { "$(@(Resolve-DnsName 55.66.77.10.in-addr.arpa -Type PTR -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'DNS alone, SVCB _dns.resolver.arpa' { "$(@(Resolve-DnsName _dns.resolver.arpa -Type 64 -DnsOnly -ErrorAction Stop).Count) records" }
        Start-Sleep -Seconds 3
        Mark 'A1 ends'

        Clear-DnsClientCache
        Mark 'A2 begins'
        foreach ($name in $local) {
            Try-It "the ordinary way, $name" { "$(([System.Net.Dns]::GetHostAddresses($name)).Count) addresses" }
        }
        Start-Sleep -Seconds 5
        Mark 'A2 ends'

        Clear-DnsClientCache
        Mark 'B begins'
        Try-It 'the ordinary way, example.com' { "$(([System.Net.Dns]::GetHostAddresses('example.com')).Count) addresses" }
        Try-It 'A ietf.org (signed)' { "$(@(Resolve-DnsName ietf.org -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'A dnssec-failed.org (signed wrongly on purpose)' { "$(@(Resolve-DnsName dnssec-failed.org -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'A google.com (not signed)' { "$(@(Resolve-DnsName google.com -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'TXT google.com (a long answer)' { "$(@(Resolve-DnsName google.com -Type TXT -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'DNSKEY org (longer than one small packet)' { "$(@(Resolve-DnsName org -Type DNSKEY -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'HTTPS (kind 65) www.cloudflare.com' { "$(@(Resolve-DnsName www.cloudflare.com -Type 65 -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'a name that is not there' { "$(@(Resolve-DnsName no-such-name-zz9.ietf.org -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'a web page by name, https://example.com' { "HTTP $((Invoke-WebRequest https://example.com -UseBasicParsing -TimeoutSec 20).StatusCode)" }
        Start-Sleep -Seconds 3
        Mark 'B ends'

        "  packet monitor: $((pktmon stop 2>&1 | Select-Object -Last 1))"
        $made = pktmon etl2pcap C:\smuga\lab\wire.etl --out C:\smuga\lab\wire.pcapng 2>&1
        "  as a capture file: $(($made | Select-Object -Last 1)); $((Get-Item C:\smuga\lab\wire.pcapng -ErrorAction SilentlyContinue).Length) bytes"
    } | ForEach-Object { Say $_ }

    Step 'What the resolver saw and did'
    Wait-Job $job -Timeout 200 | Out-Null
    $list = Receive-Job $job 2>&1 | ForEach-Object { "$_" }
    $list | ForEach-Object { Say "    $_" }

    Step 'Copy the recording out'
    New-Item -ItemType Directory -Force $Out | Out-Null
    Copy-Item -FromSession $session -Path 'C:\smuga\lab\wire.pcapng' -Destination (Join-Path $Out 'leak-wire.pcapng') -Force
    $list | Set-Content -Path (Join-Path $Out 'leak-resolver.txt') -Encoding utf8
    Say ("  {0} bytes of recording, {1} lines of the resolver's list, in the folder given" -f (Get-Item (Join-Path $Out 'leak-wire.pcapng')).Length, $list.Count)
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
