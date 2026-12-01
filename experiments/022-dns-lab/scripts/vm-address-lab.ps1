# Experiment 022: what Windows' own guard (Defender) makes of a program
# that asks the internet which address it is seen by. In the experiment
# 013 virtual machine, over PowerShell Direct. Run elevated on the host:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm-address-lab.ps1 -Repo <repo> -PasswordFile <file> -Log <file>
#
# Why: on the development machine, 2026-11-30, a script run from a shell
# asked fifteen STUN servers and a web page of Cloudflare's for that
# address, and Defender removed the shell as
# Behavior:Win32/PFAppMultiStepRem.A. The service would ask the same
# question. Does the guard mind when it is asked the way the service
# would: by one program, started by Windows as SYSTEM with no shell
# round it, of one source or a few?
#
#   A. one STUN question (Cloudflare's server, by address)
#   B. one HTTPS request (Cloudflare's page, at 1.1.1.1)
#   C. the whole chain a service would fall through: two pages, two
#      STUN servers
#   D. C five times over, a few seconds apart
#   E. the control: what was done on the development machine, as near
#      as the guest allows (a shell starts a script; the script asks
#      many STUN servers and fetches the page by curl). If the guard
#      says nothing to this either, A to D prove little.
#
# The address is never written: the lab program says only whether a
# source answered and whether sources agree.
#
# The guest's Defender definitions are brought up to date first, by
# Windows' own updater, from Microsoft: an old set proves less.
# If the machine was off, it is put back exactly as it was.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-address-lab'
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

# What the guard has reported since a moment, in the guest.
function Reports([datetime] $since) {
    Invoke-Command -Session $session -ArgumentList $since {
        param($since)
        $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; StartTime = $since } -ErrorAction SilentlyContinue | Where-Object Id -in 1116, 1117, 1121, 1122)
        if (-not $found) { '  the guard: nothing reported' }
        foreach ($e in $found) {
            $lines = ($e.Message -split "`n") | Where-Object { $_ -match 'Name:|Path:|Action:' } | ForEach-Object { $_.Trim() }
            '  the guard, {0:HH:mm:ss}, event {1}: {2}' -f $e.TimeCreated, $e.Id, ($lines -join ' ; ')
        }
    } | ForEach-Object { Say $_ }
}

# The lab program, started by Windows' task scheduler as SYSTEM: no
# shell is its parent, as none is a service's.
function AsSystem([string] $name, [string[]] $sources, [int] $times = 1) {
    Invoke-Command -Session $session -ArgumentList $name, $sources, $times {
        param($name, $sources, $times)
        foreach ($n in 1..$times) {
            $out = "C:\smuga\lab\$name-$n.txt"
            Remove-Item $out -ErrorAction SilentlyContinue
            $action = New-ScheduledTaskAction -Execute 'C:\smuga\lab\dnslab.exe' -Argument ("address $out " + ($sources -join ' '))
            $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
            Register-ScheduledTask -TaskName 'smuga-address-lab' -Action $action -Principal $principal -Force | Out-Null
            Start-ScheduledTask -TaskName 'smuga-address-lab'
            $deadline = (Get-Date).AddSeconds(40)
            while (-not (Test-Path $out) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            Start-Sleep -Seconds 1
            if (Test-Path $out) { Get-Content $out | ForEach-Object { "    [$name $n] $_" } } else { "    [$name $n] the program wrote nothing (stopped, or never ran: task result $((Get-ScheduledTaskInfo -TaskName 'smuga-address-lab').LastTaskResult))" }
            Unregister-ScheduledTask -TaskName 'smuga-address-lab' -Confirm:$false
            if ($n -lt $times) { Start-Sleep -Seconds 4 }
        }
        "    dnslab.exe still there: $(Test-Path 'C:\smuga\lab\dnslab.exe')"
    } | ForEach-Object { Say $_ }
}

# The control: a script that does what the measurement on the
# development machine did.
$spray = @'
$servers = 'stun.cloudflare.com:3478','stun.l.google.com:19302','stun1.l.google.com:19302','stun2.l.google.com:19302','global.stun.twilio.com:3478','stun.nextcloud.com:3478','stun.sipgate.net:3478','stun.voip.blackberry.com:3478','stun.framasoft.org:3478','stun.1und1.de:3478','stun.t-online.de:3478','1.1.1.1:3478','1.0.0.1:3478','8.8.8.8:3478'
$answered = 0
foreach ($round in 1..5) {
    foreach ($server in $servers) {
        $name, $port = $server -split ':'
        try {
            $udp = New-Object System.Net.Sockets.UdpClient
            $udp.Client.ReceiveTimeout = 700
            [byte[]]$ask = @(0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42) + (1..12 | ForEach-Object { Get-Random -Maximum 256 })
            [void]$udp.Send($ask, $ask.Length, $name, [int]$port)
            $from = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            if ($udp.Receive([ref]$from).Length -ge 20) { $answered++ }
        } catch {} finally { $udp.Close() }
    }
}
$pages = 0
foreach ($url in 'https://1.1.1.1/cdn-cgi/trace', 'https://1.0.0.1/cdn-cgi/trace', 'https://cloudflare-dns.com/cdn-cgi/trace') {
    foreach ($round in 1..5) { if ((& curl.exe -s --max-time 5 $url) -match '^ip=') { $pages++ } }
}
"STUN answers: $answered of $($servers.Count * 5); pages that said an address: $pages of 15"
'@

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
    $exe = Join-Path $Repo 'target\x86_64-pc-windows-msvc\release\dnslab.exe'
    Say ("  dnslab.exe SHA-256 {0}" -f (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\lab | Out-Null }
    Copy-Item -ToSession $session -Path $exe -Destination 'C:\smuga\lab\'
    Invoke-Command -Session $session -ArgumentList $spray { param($text) Set-Content -Path 'C:\smuga\lab\spray.ps1' -Value $text -Encoding UTF8 }

    Step "The guest's guard"
    Invoke-Command -Session $session {
        # Wait for the network after a start, then bring the definitions up to date.
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        $before = (Get-MpComputerStatus).AntivirusSignatureLastUpdated
        try { Update-MpSignature -ErrorAction Stop; $updated = 'asked for and done' } catch { $updated = "not done: $($_.Exception.Message)" }
        $s = Get-MpComputerStatus
        $p = Get-MpPreference
        "  real-time protection: $($s.RealTimeProtectionEnabled); behaviour monitoring: $($s.BehaviorMonitorEnabled); on-access: $($s.OnAccessProtectionEnabled); tamper protection: $($s.IsTamperProtected)"
        "  definitions: version $($s.AntivirusSignatureVersion), of $($s.AntivirusSignatureLastUpdated) (before this run: $before); update: $updated"
        "  cloud protection (MAPS) level: $($p.MAPSReporting) (0 is off); cloud block level: $($p.CloudBlockLevel); samples sent: $($p.SubmitSamplesConsent)"
        "  engine $($s.AMEngineVersion), product $($s.AMProductVersion); Windows $([Environment]::OSVersion.Version)"
    } | ForEach-Object { Say $_ }

    $started = (Get-Date).AddSeconds(-5)
    Step 'A. One STUN question, as SYSTEM, no shell'
    AsSystem 'a' @('stun:162.159.207.0:3478')
    Start-Sleep -Seconds 8; Reports $started

    $mark = Get-Date
    Step 'B. One HTTPS request to the page at 1.1.1.1, as SYSTEM, no shell'
    AsSystem 'b' @('https:1.1.1.1')
    Start-Sleep -Seconds 8; Reports $mark

    $mark = Get-Date
    Step 'C. The whole chain: two pages, two STUN servers'
    AsSystem 'c' @('https:1.1.1.1', 'https:1.0.0.1', 'stun:162.159.207.0:3478', 'stun:74.125.250.129:19302')
    Start-Sleep -Seconds 8; Reports $mark

    $mark = Get-Date
    Step 'D. The chain five times over'
    AsSystem 'd' @('https:1.1.1.1', 'https:1.0.0.1', 'stun:162.159.207.0:3478', 'stun:74.125.250.129:19302') 5
    Start-Sleep -Seconds 10; Reports $mark

    $mark = Get-Date
    Step 'E. The control: a shell starts a script that asks fourteen STUN servers five times each and fetches the page by curl fifteen times'
    try {
        Invoke-Command -Session $session { & cmd.exe /c 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\smuga\lab\spray.ps1' 2>&1 | ForEach-Object { "    [spray] $_" } } | ForEach-Object { Say $_ }
    } catch { Say "    [spray] ended with: $($_.Exception.Message)" }
    Start-Sleep -Seconds 15; Reports $mark

    Step 'Everything the guard reported in this run'
    Reports $started
    Invoke-Command -Session $session { "  threats on record: $((Get-MpThreatDetection -ErrorAction SilentlyContinue | Measure-Object).Count); dnslab.exe still there: $(Test-Path 'C:\smuga\lab\dnslab.exe')" } | ForEach-Object { Say $_ }
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($session) {
            Invoke-Command -Session $session { Unregister-ScheduledTask -TaskName 'smuga-address-lab' -Confirm:$false -ErrorAction SilentlyContinue }
            Remove-PSSession $session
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
    } catch { Say "cleanup: $($_.Exception.Message)" }
    Stop-Transcript | Out-Null
}
