# Experiment 023 in the clean virtual machine: the resolver against a
# resolver that misbehaves on purpose (the owner, 2026-12-02: "oooh fun
# how to test?"; 2026-12-03: Python's standard library and h2, a
# lab-only switch, now).
#
#   1. Two test authorities are trusted, in the guest alone: the first's
#      key is the one the lab build was made to let through
#      (`./build.sh hostile`, RESOLVELAB_HOSTILE_KEY); the second's is not.
#   2. Interception: a server under the second authority. Refused, by
#      the very build that lets the first through.
#   3. Each way of misbehaving (scripts/hostile_doh.py), the resolver
#      asked through its listener (scripts/hostile_drive.py), checking
#      on: what the asker got, how long, what the resolver held after,
#      what it counted. Some again over HTTP/1.1, and some with Cloudflare
#      beside the liar.
#   4. HTTP/3 offered to the real resolvers, with UDP to port 443 open,
#      then shut for the resolver by a firewall rule in the guest: what
#      Windows does when HTTP/3 cannot get through.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after): the authorities, the rule and every
# file go with it. Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-hostile-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file> -Stage <folder>
#
# <folder> holds `python-embed` (Python's embeddable package with h2,
# hpack and hyperframe unpacked into its `lib`), and the test PKI:
# ca.cer, ca2.cer, server.crt, server.key, server2.crt, server2.key.
# The password file is read here and nowhere printed.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [Parameter(Mandatory)] [string] $Stage,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-hostile-lab'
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

# One run: the server in `mode` under `cert`, the resolver (`exe`) asked
# for `seconds` with `resolvers`, the asker's side, and what each said.
$run = {
    param($exe, $mode, $cert, $key, $resolvers, $http1, $check, $seconds, $http3)
    $lab = 'C:\smuga\lab'
    $py = "$lab\stage\python-embed\python.exe"
    $server = $null
    if ($mode) {
        $a = @('-I', '-B', "$lab\hostile_doh.py", $mode, "$lab\stage\$cert", "$lab\stage\$key", '--port', '443')
        if ($http1) { $a += '--http1' }
        $server = Start-Process $py -ArgumentList $a -RedirectStandardOutput "$lab\server.log" -RedirectStandardError "$lab\server.err" -PassThru
        if ($mode -eq 'bomb') { Start-Sleep -Seconds 10 } else { Start-Sleep -Seconds 2 }
    }
    if ($http3) { $env:RESOLVELAB_HTTP3 = '1' } else { Remove-Item Env:RESOLVELAB_HTTP3 -ErrorAction SilentlyContinue }
    $serveArgs = "serve 127.0.0.1:53535 $seconds $resolvers"
    if ($check) { $serveArgs += ' check' }
    $r = Start-Process $exe -ArgumentList $serveArgs -RedirectStandardOutput "$lab\serve.out" -RedirectStandardError "$lab\serve.err" -PassThru
    Remove-Item Env:RESOLVELAB_HTTP3 -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    $drive = & $py -I -B "$lab\hostile_drive.py" 53535 --burst 10 2>&1
    $p = Get-Process -Id $r.Id -ErrorAction SilentlyContinue
    if ($p) { $held = '  the resolver after the questions: private memory {0:N1} MB, threads {1}, handles {2}' -f ($p.PrivateMemorySize64 / 1MB), $p.Threads.Count, $p.HandleCount }
    else { $held = '  the resolver had ended before the questions did' }
    if (-not $r.WaitForExit(($seconds + 30) * 1000)) { Stop-Process -Id $r.Id -Force; $held += ' (it did not end in time and was stopped)' }
    if ($server) { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue }
    '  the asker got:'
    $drive | ForEach-Object { "  $_" }
    $held
    '  the resolver said at its end:'
    Get-Content "$lab\serve.out" | ForEach-Object { "    $_" }
    $err = @(Get-Content "$lab\serve.err")
    if ($err.Count) { "  and on its error stream ($($err.Count) lines, the first six, distinct):"; $err | Select-Object -Unique -First 6 | ForEach-Object { "    $_" } }
    if ($server) { '  the server, its last lines:'; Get-Content "$lab\server.log" -Tail 4 | ForEach-Object { "    $_" } }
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
    $hostile = Join-Path $Repo 'experiments\023-own-resolver\built\hostile\resolvelab.exe'
    $validate = Join-Path $Repo 'experiments\023-own-resolver\built\validate\resolvelab.exe'
    foreach ($f in @($hostile, $validate)) { Say ("  {0}: SHA-256 {1}" -f $f.Substring($Repo.Length), (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()) }
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\lab\hostile, C:\smuga\lab\validate | Out-Null }
    Copy-Item -ToSession $session -Path $hostile -Destination 'C:\smuga\lab\hostile\'
    Copy-Item -ToSession $session -Path $validate -Destination 'C:\smuga\lab\validate\'
    Copy-Item -ToSession $session -Path (Join-Path $Repo 'experiments\023-own-resolver\scripts\hostile_doh.py'), (Join-Path $Repo 'experiments\023-own-resolver\scripts\hostile_drive.py') -Destination 'C:\smuga\lab\'
    Copy-Item -ToSession $session -Path $Stage -Destination 'C:\smuga\lab\stage' -Recurse
    Invoke-Command -Session $session {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        "  Windows $([Environment]::OSVersion.Version); the network answers"
        "  Python: " + (& C:\smuga\lab\stage\python-embed\python.exe -I -c "import h2, ssl; print('h2', h2.__version__, ssl.OPENSSL_VERSION)" 2>&1)
        "  firewall profiles on: " + ((Get-NetFirewallProfile | Where-Object Enabled | ForEach-Object Name) -join ', ')
    } | ForEach-Object { Say $_ }

    Step 'The two test authorities, trusted in the guest alone'
    Invoke-Command -Session $session {
        foreach ($ca in 'ca.cer', 'ca2.cer') {
            $c = Import-Certificate -FilePath "C:\smuga\lab\stage\$ca" -CertStoreLocation Cert:\LocalMachine\Root
            "  $($c.Subject)"
        }
    } | ForEach-Object { Say $_ }

    $hx = 'C:\smuga\lab\hostile\resolvelab.exe'
    Step 'Interception: a server under the second authority (not pinned)'
    Invoke-Command -Session $session -ScriptBlock $run -ArgumentList $hx, 'good', 'server2.crt', 'server2.key', 'hostile', $false, $true, 15, $false | ForEach-Object { Say $_ }
    # What reached the interceptor: each request's headers, and its body
    # (the question) or not. Since 2026-12-03 the body is held back until
    # the chain is judged.
    Invoke-Command -Session $session {
        $log = Get-Content 'C:\smuga\lab\server.log'
        "  the interceptor saw: {0} requests' headers, {1} requests' bodies (the questions)" -f @($log | Select-String 'h2 headers').Count, @($log | Select-String 'h2 stream \d+ \d+ bytes').Count
    } | ForEach-Object { Say $_ }

    $modes = @(
        @('good', 15), @('silent', 60), @('slow', 60), @('endless', 30), @('bomb', 30), @('redirect', 15), @('html', 15),
        @('other', 15), @('private', 15), @('hugettl', 15), @('truncated', 15), @('many', 15), @('toobig', 15), @('nxdomain', 15)
    )
    foreach ($m in $modes) {
        Step "Misbehaving: $($m[0]) (HTTP/2, checking on)"
        Invoke-Command -Session $session -ScriptBlock $run -ArgumentList $hx, $m[0], 'server.crt', 'server.key', 'hostile', $false, $true, $m[1], $false | ForEach-Object { Say $_ }
    }
    foreach ($m in @(@('slow', 60), @('endless', 30), @('bomb', 30))) {
        Step "Misbehaving: $($m[0]) (HTTP/1.1, checking on)"
        Invoke-Command -Session $session -ScriptBlock $run -ArgumentList $hx, $m[0], 'server.crt', 'server.key', 'hostile', $true, $true, $m[1], $false | ForEach-Object { Say $_ }
    }
    foreach ($m in @(@('good', 20), @('private', 20), @('nxdomain', 20), @('silent', 40))) {
        Step "Misbehaving beside Cloudflare: $($m[0]) (checking on)"
        Invoke-Command -Session $session -ScriptBlock $run -ArgumentList $hx, $m[0], 'server.crt', 'server.key', 'hostile,cloudflare', $false, $true, $m[1], $false | ForEach-Object { Say $_ }
    }

    $vx = 'C:\smuga\lab\validate\resolvelab.exe'
    Step 'HTTP/3 offered to Cloudflare and Quad9, UDP 443 open (the ordinary build)'
    Invoke-Command -Session $session -ScriptBlock $run -ArgumentList $vx, $null, $null, $null, 'cloudflare,quad9', $false, $true, 25, $true | ForEach-Object { Say $_ }
    Step 'HTTP/3 offered, UDP 443 shut for the resolver (a rule in the guest)'
    Invoke-Command -Session $session {
        New-NetFirewallRule -DisplayName 'smuga test: no UDP 443 for resolvelab' -Direction Outbound -Protocol UDP -RemotePort 443 -Program 'C:\smuga\lab\validate\resolvelab.exe' -Action Block | Out-Null
        '  rule in place'
    } | ForEach-Object { Say $_ }
    Invoke-Command -Session $session -ScriptBlock $run -ArgumentList $vx, $null, $null, $null, 'cloudflare,quad9', $false, $true, 40, $true | ForEach-Object { Say $_ }
    Invoke-Command -Session $session { Remove-NetFirewallRule -DisplayName 'smuga test: no UDP 443 for resolvelab'; '  rule removed' } | ForEach-Object { Say $_ }

    Step 'HTTP/3: which process holds the UDP sockets while it is used'
    Invoke-Command -Session $session {
        $lab = 'C:\smuga\lab'
        $owners = { Get-NetUDPEndpoint | Group-Object OwningProcess | ForEach-Object { $p = Get-Process -Id ([int]$_.Name) -ErrorAction SilentlyContinue; [pscustomobject]@{ Id = [int]$_.Name; Name = $(if ($p) { $p.ProcessName } else { '?' }); Count = $_.Count } } }
        $before = & $owners
        $env:RESOLVELAB_HTTP3 = '1'
        $r = Start-Process "$lab\validate\resolvelab.exe" -ArgumentList 'serve 127.0.0.1:53535 15 cloudflare,quad9 check' -RedirectStandardOutput "$lab\serve.out" -RedirectStandardError "$lab\serve.err" -PassThru
        Remove-Item Env:RESOLVELAB_HTTP3
        Start-Sleep -Seconds 1
        & "$lab\stage\python-embed\python.exe" -I -B "$lab\hostile_drive.py" 53535 --burst 10 | Out-Null
        $during = & $owners
        "  the resolver's own UDP sockets while asking by HTTP/3: " + (@($during | Where-Object Id -eq $r.Id) | ForEach-Object Count)
        foreach ($d in $during) {
            $b = @($before | Where-Object Id -eq $d.Id)
            $was = if ($b.Count) { $b[0].Count } else { 0 }
            if ($d.Count -gt $was) { "  UDP sockets more than before: {0} (process {1}): {2} -> {3}" -f $d.Name, $d.Id, $was, $d.Count }
        }
        $r.WaitForExit(45000) | Out-Null
        Get-Content "$lab\serve.out" | Select-String 'replies by HTTP' | ForEach-Object { "  $_" }
    } | ForEach-Object { Say $_ }

    Step 'HTTP/3 offered, UDP 443 shut for every program (a rule in the guest)'
    Invoke-Command -Session $session {
        New-NetFirewallRule -DisplayName 'smuga test: no UDP 443 at all' -Direction Outbound -Protocol UDP -RemotePort 443 -Action Block | Out-Null
        '  rule in place'
    } | ForEach-Object { Say $_ }
    Invoke-Command -Session $session -ScriptBlock $run -ArgumentList $vx, $null, $null, $null, 'cloudflare,quad9', $false, $true, 40, $true | ForEach-Object { Say $_ }
    Invoke-Command -Session $session { Remove-NetFirewallRule -DisplayName 'smuga test: no UDP 443 at all'; '  rule removed' } | ForEach-Object { Say $_ }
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
        } else {
            Say "`nThe guest was running when this began and is left running: the authorities and files in it stay until it is put back by hand."
        }
    } catch { Say "cleanup: $($_.Exception.Message)" }
    Stop-Transcript | Out-Null
}
