# Experiment 022: a resolver of our own, and Windows' own DNS over HTTPS,
# tried in the experiment 013 virtual machine over PowerShell Direct
# (which does not use the guest's network). Run elevated on the host:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm-dns-lab.ps1 -Repo <repo> -PasswordFile <file> -Log <file>
#
# No smuga, no Nord and no key are involved. Nothing on the host is
# changed but the virtual machine's own state. The questions:
#
#   L. A toy resolver on a loopback address, the adapter's DNS pointed at
#      it. Who can ask it: Windows' DNS Client (a program that looks a
#      name up the ordinary way), nslookup (which asks by itself), a
#      socket opened by hand? Asked four times over: no lock; rules of
#      the Windows Filtering Platform that let only the DNS Client send
#      to it; the resolver itself checking who owns the asking port; a
#      rule on what arrives.
#   D. DNS over HTTPS set on the adapter by SetInterfaceDnsSettings,
#      with port 53 shut by the firewall so that an answer can only have
#      come over HTTPS. Once to a resolver Windows does not know of
#      (DNS.SB), once to one it does (Cloudflare).
#
# It reports what happened and judges nothing: read the report.
# If the machine was off, it is put back exactly as it was (a checkpoint
# taken first, restored and removed at the end). If it was running, the
# script undoes its own changes in the guest and leaves it running.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-dns-lab',
    [string] $Resolver = '127.53.0.1'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Say($text) { Write-Host $text }
function Step($text) { Say ("`n== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
$password = $null
$session = $null
# A session is busy while a job runs in it: the resolver gets its own.
$listening = $null
$wasOff = $false

# Three ways of asking, each for a name nobody has asked before, so that
# nothing comes out of a cache. Run in the guest.
$askers = {
    param($tag, $resolver)
    $out = @()
    try { $a = [System.Net.Dns]::GetHostAddresses("client-$tag.test") | ForEach-Object { "$_" }; $out += "  the ordinary way (through the DNS Client): $($a -join ', ')" }
    catch { $out += "  the ordinary way (through the DNS Client): NO ANSWER ($($_.Exception.InnerException.Message))" }
    $n = (& nslookup.exe -timeout=2 -retry=1 "nslookup-$tag.test" $resolver 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' | '
    $out += "  nslookup, asking the resolver itself: $n"
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 2000
        $name = "socket-$tag"
        [byte[]]$q = @(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) + @($name.Length) + @([Text.Encoding]::ASCII.GetBytes($name)) + @(4, 0x74, 0x65, 0x73, 0x74, 0, 0, 1, 0, 1)
        [void]$udp.Send($q, $q.Length, $resolver, 53)
        $from = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $r = $udp.Receive([ref]$from)
        $out += "  a socket opened by hand: answered, $($r.Length) bytes, ending $($r[-4..-1] -join '.')"
    } catch { $out += "  a socket opened by hand: NO ANSWER ($($_.Exception.Message))" }
    finally { $udp.Close() }
    $out
}

function Round([string] $title, [string] $modes) {
    Step "L. $title"
    $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $job = Invoke-Command -Session $listening -AsJob -ArgumentList $Resolver, $modes { param($r, $m) & C:\smuga\lab\dnslab.exe listen $r 25 ($m -split ' ' | Where-Object { $_ }) 2>&1 | ForEach-Object { "    [resolver] $_" } }
    Start-Sleep -Seconds 4
    Invoke-Command -Session $session { Clear-DnsClientCache }
    Invoke-Command -Session $session -ScriptBlock $askers -ArgumentList $tag, $Resolver | ForEach-Object { Say $_ }
    Receive-Job $job -Wait | ForEach-Object { Say $_ }
}

function Ask([string] $name) {
    Invoke-Command -Session $session -ArgumentList $name {
        param($n)
        Clear-DnsClientCache
        $took = Measure-Command { $r = Resolve-DnsName -Name $n -Type A -DnsOnly -ErrorAction SilentlyContinue -ErrorVariable e }
        if ($r) { "  ${n}: $((($r | Where-Object Type -eq 'A' | Select-Object -First 2).IPAddress) -join ', ') in $([int]$took.TotalMilliseconds) ms" }
        else { "  ${n}: NO ANSWER in $([int]$took.TotalMilliseconds) ms ($($e[0].Exception.Message))" }
    } | ForEach-Object { Say $_ }
}

function Https443([string] $address) {
    Invoke-Command -Session $session -ArgumentList $address {
        param($a)
        $client = (Get-CimInstance Win32_Service -Filter "Name='Dnscache'").ProcessId
        $c = @(Get-NetTCPConnection -RemoteAddress $a -RemotePort 443 -ErrorAction SilentlyContinue)
        "  TCP connections to ${a}:443: $($c.Count); owned by process(es) $(($c.OwningProcess | Sort-Object -Unique) -join ', '); the DNS Client is process $client"
        $u = @(Get-NetUDPEndpoint -OwningProcess $client -ErrorAction SilentlyContinue)
        "  UDP ports the DNS Client holds: $($u.Count)"
    } | ForEach-Object { Say $_ }
}

try {
    Step 'Prepare'
    Say ("  free on the host's C: {0:N1} GB" -f ((Get-PSDrive C).Free / 1GB))
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state; checkpoints: $((Get-VMSnapshot -VMName $VmName | ForEach-Object Name) -join ', ')"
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
    $listening = New-PSSession -VMName $VmName -Credential $cred
    $exe = Join-Path $Repo 'target\x86_64-pc-windows-msvc\release\dnslab.exe'
    Say ("  dnslab.exe SHA-256 {0}" -f (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\lab | Out-Null }
    Copy-Item -ToSession $session -Path $exe -Destination 'C:\smuga\lab\'
    $adapter = Invoke-Command -Session $session { (Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).InterfaceAlias }
    if (-not $adapter) { throw 'the guest has no adapter with a default route' }
    Invoke-Command -Session $session -ArgumentList $adapter {
        param($a)
        "  Windows build $([Environment]::OSVersion.Version); adapter '$a'"
        "  DNS servers before: $((Get-DnsClientServerAddress -InterfaceAlias $a | ForEach-Object { $_.ServerAddresses }) -join ', ')"
        "  the DNS Client: $((sc.exe qsidtype dnscache | Select-String SID_TYPE).Line.Trim()); process $((Get-CimInstance Win32_Service -Filter "Name='Dnscache'").ProcessId), alone in it: $(@(Get-CimInstance Win32_Service | Where-Object ProcessId -eq (Get-CimInstance Win32_Service -Filter "Name='Dnscache'").ProcessId).Count -eq 1)"
        "  resolvers Windows knows to speak HTTPS: $((Get-DnsClientDohServerAddress | ForEach-Object ServerAddress) -join ', ')"
        "  the internet from the guest: $([bool](Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded)"
    } | ForEach-Object { Say $_ }

    Step "L. The adapter's DNS is pointed at the toy resolver, $Resolver (IPv6 off on the adapter meanwhile)"
    Invoke-Command -Session $session -ArgumentList $adapter, $Resolver {
        param($a, $r)
        Disable-NetAdapterBinding -Name $a -ComponentID ms_tcpip6
        Set-DnsClientServerAddress -InterfaceAlias $a -ServerAddresses $r
        "  DNS servers now: $((Get-DnsClientServerAddress -InterfaceAlias $a | ForEach-Object { $_.ServerAddresses }) -join ', ')"
    } | ForEach-Object { Say $_ }
    Round 'No lock: everyone should be answered' ''
    Round 'Rules that let only the DNS Client send to it' 'wfp'
    Round 'The resolver checks who owns the asking port' 'pid'
    Round 'Both' 'wfp pid'
    Round 'A rule refusing whatever arrives at it (is arriving judged at all?)' 'wfpin'
    Step 'L. After the resolver has gone: are its rules gone too?'
    Invoke-Command -Session $session { "  filters named for the lab still in Windows: $(@(netsh wfp show filters file=- 2>$null | Select-String 'smuga dns lab').Count)" } | ForEach-Object { Say $_ }

    Step 'D. Plain DNS to 185.222.222.222 (DNS.SB), port 53 open'
    Invoke-Command -Session $session -ArgumentList $adapter { param($a) Set-DnsClientServerAddress -InterfaceAlias $a -ServerAddresses 185.222.222.222 }
    Ask 'example.com'
    Step 'D. Port 53 shut by the firewall, still plain: nothing should answer'
    Invoke-Command -Session $session {
        New-NetFirewallRule -DisplayName 'smuga dns lab: no UDP 53' -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 | Out-Null
        New-NetFirewallRule -DisplayName 'smuga dns lab: no TCP 53' -Direction Outbound -Action Block -Protocol TCP -RemotePort 53 | Out-Null
    }
    Ask 'example.org'
    Step 'D. The same server set to be asked over HTTPS, no falling back (flags 2); port 53 still shut'
    Invoke-Command -Session $session -ArgumentList $adapter { param($a) & C:\smuga\lab\dnslab.exe doh $a 185.222.222.222 'https://doh.dns.sb/dns-query' 2 2>&1 | ForEach-Object { "  [dnslab] $_" } } | ForEach-Object { Say $_ }
    foreach ($n in 'example.net', 'wikipedia.org', 'mozilla.org', 'kernel.org', 'debian.org', 'python.org') { Ask $n }
    Https443 '185.222.222.222'
    Step 'D. Cloudflare, which Windows knows of, the same way'
    Invoke-Command -Session $session -ArgumentList $adapter { param($a) & C:\smuga\lab\dnslab.exe doh $a 1.1.1.1 'https://cloudflare-dns.com/dns-query' 2 2>&1 | ForEach-Object { "  [dnslab] $_" } } | ForEach-Object { Say $_ }
    foreach ($n in 'rust-lang.org', 'ietf.org', 'gnu.org') { Ask $n }
    Https443 '1.1.1.1'
    Step 'D. What Windows wrote down'
    Invoke-Command -Session $session {
        "  resolvers Windows knows to speak HTTPS: $((Get-DnsClientDohServerAddress | ForEach-Object ServerAddress) -join ', ')"
        Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
            $k = $_; $v = ($k.GetValueNames() | ForEach-Object { "$_=$($k.GetValue($_))" }) -join '; '
            "  $($k.Name -replace '^.*InterfaceSpecificParameters', '...') $v"
        }
    } | ForEach-Object { Say $_ }
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($session) {
            Step 'Undo in the guest'
            Invoke-Command -Session $session {
                Get-NetFirewallRule -DisplayName 'smuga dns lab:*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
                Get-NetIPConfiguration | ForEach-Object { Set-DnsClientServerAddress -InterfaceAlias $_.InterfaceAlias -ResetServerAddresses -ErrorAction SilentlyContinue; Enable-NetAdapterBinding -Name $_.InterfaceAlias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue }
                "  firewall rules of the lab left: $(@(Get-NetFirewallRule -DisplayName 'smuga dns lab:*' -ErrorAction SilentlyContinue).Count)"
                "  DNS servers after: $((Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses | ForEach-Object { $_.ServerAddresses }) -join ', ')"
            } | ForEach-Object { Say $_ }
            Remove-PSSession $session
            if ($listening) { Remove-PSSession $listening }
        }
        if ($wasOff) {
            Step 'Put the virtual machine back as it was'
            Stop-VM -Name $VmName -TurnOff -Force
            Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
            Remove-VMSnapshot -VMName $VmName -Name $Checkpoint
            Say "  the virtual machine is $((Get-VM $VmName).State), restored to '$Checkpoint', which is then removed"
        } else {
            Say "`nThe guest was running when this began and is left running."
        }
        Say ("  free on the host's C: {0:N1} GB" -f ((Get-PSDrive C).Free / 1GB))
    } catch { Say "cleanup: $($_.Exception.Message)" }
    Stop-Transcript | Out-Null
}
