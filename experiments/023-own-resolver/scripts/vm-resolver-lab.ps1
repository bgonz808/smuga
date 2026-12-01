# Experiment 023 in the clean virtual machine (experiment 013's):
#
#   1. `resolvelab signals`: what a router that is itself behind another
#      (Hyper-V's own, then the real one) says, and the steps out.
#   2. Windows' own DNS Client pointed at `resolvelab serve` on
#      127.0.0.1, built with the validator and asked to check: names
#      looked up the ordinary way, several kinds of record, a name
#      signed wrongly on purpose, and a web page fetched.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after), so the change to its DNS setting
# does not outlive the run. Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-resolver-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# The password file is read here and nowhere printed.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-resolver-lab'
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
    # A second one: a session that is running a job takes nothing else.
    $serving = New-PSSession -VMName $VmName -Credential $cred
    $exe = Join-Path $Repo 'experiments\023-own-resolver\built\validate\resolvelab.exe'
    Say ("  resolvelab.exe (with the validator) SHA-256 {0}" -f (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\lab | Out-Null }
    Copy-Item -ToSession $session -Path $exe -Destination 'C:\smuga\lab\'
    Invoke-Command -Session $session {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        "  Windows $([Environment]::OSVersion.Version); the network answers"
    } | ForEach-Object { Say $_ }

    Step '1. Signals: the router and the steps out (no address is written)'
    Invoke-Command -Session $session { & C:\smuga\lab\resolvelab.exe signals 3 2>&1 | ForEach-Object { "    $_" } } | ForEach-Object { Say $_ }

    Step '2. Windows'' DNS Client asks our resolver'
    $job = Invoke-Command -Session $serving -AsJob { & C:\smuga\lab\resolvelab.exe serve 127.0.0.1:53 75 'cloudflare,quad9,dnssb' check 2>&1 }
    Start-Sleep -Seconds 3
    Invoke-Command -Session $session {
        $adapter = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
        $before = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4).ServerAddresses
        "  the adapter's resolvers before: $($before.Count) of them; now 127.0.0.1 alone"
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses 127.0.0.1
        Clear-DnsClientCache
        function Try-It($what, [scriptblock] $do) {
            $w = [Diagnostics.Stopwatch]::StartNew()
            try { $r = & $do; "    $what -> $r ($($w.ElapsedMilliseconds) ms)" } catch { "    $what -> FAILED: $($_.Exception.Message.Split("`n")[0]) ($($w.ElapsedMilliseconds) ms)" }
        }
        Try-It 'the ordinary way, example.com' { "$(([System.Net.Dns]::GetHostAddresses('example.com')).Count) addresses" }
        Try-It 'the ordinary way, example.com again' { "$(([System.Net.Dns]::GetHostAddresses('example.com')).Count) addresses" }
        Try-It 'A ietf.org (signed)' { "$(@(Resolve-DnsName ietf.org -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'AAAA ietf.org' { "$(@(Resolve-DnsName ietf.org -Type AAAA -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'A dnssec-failed.org (signed wrongly on purpose)' { "$(@(Resolve-DnsName dnssec-failed.org -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'A google.com (not signed)' { "$(@(Resolve-DnsName google.com -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'MX microsoft.com' { "$(@(Resolve-DnsName microsoft.com -Type MX -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'TXT google.com (a long answer)' { "$(@(Resolve-DnsName google.com -Type TXT -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'SRV _sip._tls.microsoft.com' { "$(@(Resolve-DnsName _sip._tls.microsoft.com -Type SRV -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'DNSKEY org (longer than one small packet)' { "$(@(Resolve-DnsName org -Type DNSKEY -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'a name that is not there' { "$(@(Resolve-DnsName no-such-name-zz9.ietf.org -Type A -DnsOnly -ErrorAction Stop).Count) records" }
        Try-It 'a web page by name, https://example.com' { "HTTP $((Invoke-WebRequest https://example.com -UseBasicParsing -TimeoutSec 20).StatusCode)" }
        Try-It 'a web page by name, https://www.wikipedia.org' { "HTTP $((Invoke-WebRequest https://www.wikipedia.org -UseBasicParsing -TimeoutSec 20).StatusCode)" }
        Start-Sleep -Seconds 20
        "  (twenty seconds of the guest's own lookups, with nothing asked by us, are in the resolver's list below)"
    } | ForEach-Object { Say $_ }
    Step 'What the resolver saw and did'
    Wait-Job $job -Timeout 120 | Out-Null
    Receive-Job $job 2>&1 | ForEach-Object { Say "    $_" }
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
