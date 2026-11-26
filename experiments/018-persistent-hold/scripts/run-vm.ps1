# Experiment 018 in the experiment 013 virtual machine: does the hold
# survive a power cut and a service that dies at every start, and do
# `unblock` and `uninstall` leave nothing behind? The guest has no Nord
# key, so it never connects: it holds and keeps trying, which is the
# state these checks need. Everything goes over PowerShell Direct, which
# does not use the guest's network. Run elevated.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-018'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
$report = New-Object System.Collections.Generic.List[string]
function Say($text) { Write-Host $text; $report.Add($text) }
function Step($text) { Say ("`n== " + $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
function Guest([scriptblock] $block, $arguments) {
    Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock $block -ArgumentList $arguments
}
function WaitForGuest {
    $deadline = (Get-Date).AddMinutes(10)
    while ($true) {
        try { Guest { $true } | Out-Null; return }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 3 }
    }
}
# Can the guest open a TCP connection to the outside? Three tries, 2 s each.
function Probe([string] $label) {
    $r = Guest {
        $ok = 0
        foreach ($i in 1..3) {
            $c = New-Object Net.Sockets.TcpClient
            try { if ($c.ConnectAsync('1.1.1.1', 443).Wait(2000) -and $c.Connected) { $ok++ } } catch {} finally { $c.Close() }
        }
        $ok
    }
    Say ("  probe ($label): $r of 3 connections to the outside succeeded")
}
# Our firewall objects, counted from Windows' own listing.
function Rules([string] $label) {
    $r = Guest {
        $f = Join-Path $env:TEMP 'wfp.xml'
        netsh wfp show filters file=$f | Out-Null
        $filters = (Select-String -Path $f -Pattern '<name>smuga: ' -SimpleMatch).Count
        netsh wfp show state file=$f | Out-Null
        $text = Get-Content $f -Raw
        $provider = [regex]::Matches($text, '5d1f6b2c0018').Count
        $sublayer = [regex]::Matches($text, '<subLayerKey>\{7d0c3a52-91b4-4e0e-a3a8-5d1f6b2c0008\}').Count
        Remove-Item $f
        "filters named smuga: $filters; mentions of our provider: $provider; of our sublayer key: $sublayer"
    }
    Say ("  rules ($label): $r")
}
function Service([string] $label) {
    $r = Guest {
        $s = Get-CimInstance Win32_Service -Filter "Name='smuga-poc'"
        if ($s) { "$($s.State), process $($s.ProcessId)" } else { 'not installed' }
    }
    Say ("  service ($label): $r")
}
# The service's log since a marker line count.
$script:seen = 0
function LogTail([int] $max = 14) {
    $lines = Guest { param($skip) $p = 'C:\Program Files\smuga-poc\data\service.log'; if (Test-Path $p) { @(Get-Content $p | Select-Object -Skip $skip) } else { @() } } $script:seen
    $script:seen += @($lines).Count
    foreach ($line in @($lines | Select-Object -Last $max)) { Say ("    | " + ($line -replace 'utc=\S+T', '' -replace 'tick_ms=\d+ ', '')) }
}
function Options([string] $text) {
    Guest { param($t) Set-Content -Path 'C:\Program Files\smuga-poc\data\options' -Value $t -Encoding ascii } $text
}

try {
    $build = Join-Path $Repo 'experiments\018-persistent-hold\harness\target\x86_64-pc-windows-msvc\release'
    Say ('service sha256: ' + (Get-FileHash (Join-Path $build 'smuga-service.exe') -Algorithm SHA256).Hash.ToLower())
    if ((Get-VM -Name $VmName).State -ne 'Off') { Stop-VM -Name $VmName -TurnOff }
    if (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) {
        Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
        Say "checkpoint '$Checkpoint' taken"
    }
    Start-VM -Name $VmName
    WaitForGuest
    $session = New-PSSession -VMName $VmName -Credential $cred
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga | Out-Null }
    foreach ($file in 'smuga-service.exe', 'smuga-tray.exe', 'wireguard.dll') {
        Copy-Item -ToSession $session -Path (Join-Path $build $file) -Destination C:\smuga\
    }
    Remove-PSSession $session
    Say ('guest: ' + (Guest { (Get-CimInstance Win32_OperatingSystem).Caption + ' build ' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild }))

    Step 'A. Baseline'
    Probe 'before install'; Rules 'before install'

    Step 'B. Install without a key; ask to connect by leaving a saved request and restarting'
    $r = Guest { & C:\smuga\smuga-service.exe install --without-key 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE" }
    foreach ($line in $r) { Say "  $line" }
    Guest {
        Stop-Service smuga-poc
        Set-Content -Path 'C:\Program Files\smuga-poc\data\secret\intent' -Value '["Fastest","the test"]' -Encoding ascii -NoNewline
        Start-Service smuga-poc
    }
    Start-Sleep -Seconds 15
    Service 'holding'; Probe 'holding, no tunnel'; Rules 'holding'; LogTail

    Step 'C. Power cut while holding (the machine is turned off, not shut down)'
    Stop-VM -Name $VmName -TurnOff
    $t = Get-Date
    Start-VM -Name $VmName
    WaitForGuest
    Say ("  guest answered {0:N0} s after power-on" -f ((Get-Date) - $t).TotalSeconds)
    Probe 'first answer after power-on'; Rules 'after power-on'
    Start-Sleep -Seconds 20
    Service 'after power-on'; Probe '20 s later'; LogTail

    Step 'D. A service that dies at every start'
    Options 'crash_at_start=1'
    Guest { $p = (Get-CimInstance Win32_Service -Filter "Name='smuga-poc'").ProcessId; if ($p) { Stop-Process -Id $p -Force } }
    foreach ($wait in 8, 8, 20, 35) {
        Start-Sleep -Seconds $wait
        Service "crash loop, +$wait s"; Probe "crash loop, +$wait s"
    }
    Rules 'crash loop'; LogTail 20

    Step 'E. The way out: unblock, with the service still dying'
    $r = Guest { & 'C:\Program Files\smuga-poc\smuga-service.exe' unblock 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE" }
    foreach ($line in $r) { Say "  $line" }
    Probe 'after unblock'; Rules 'after unblock'
    Start-Sleep -Seconds 40
    Service '40 s after unblock'; Probe '40 s after unblock (it must not block again)'; Rules '40 s after unblock'
    LogTail 12

    Step 'F. Stop crashing; orderly shutdown while holding; boot'
    Options 'crash_at_start=0'
    Guest {
        Set-Content -Path 'C:\Program Files\smuga-poc\data\secret\intent' -Value '["Fastest","the test"]' -Encoding ascii -NoNewline
        $p = (Get-CimInstance Win32_Service -Filter "Name='smuga-poc'").ProcessId; if ($p) { Stop-Process -Id $p -Force }
    }
    Start-Sleep -Seconds 45
    Service 'holding again'; Probe 'holding again'
    Stop-VM -Name $VmName
    Start-VM -Name $VmName
    WaitForGuest
    Start-Sleep -Seconds 15
    Service 'after an orderly restart'; Probe 'after an orderly restart (expected open and idle)'; Rules 'after an orderly restart'; LogTail 10

    Step 'G. Uninstall'
    Copy-Item -ToSession ($s2 = New-PSSession -VMName $VmName -Credential $cred) -Path (Join-Path $build 'smuga-service.exe') -Destination C:\smuga\ ; Remove-PSSession $s2
    $r = Guest { & C:\smuga\smuga-service.exe uninstall 2>&1 | ForEach-Object { "$_" }; "exit $LASTEXITCODE" }
    foreach ($line in $r) { Say "  $line" }
    Service 'after uninstall'; Probe 'after uninstall'; Rules 'after uninstall'
    Say ('  install folder present: ' + (Guest { Test-Path 'C:\Program Files\smuga-poc' }))

    Say "`nRUN COMPLETE"
}
catch {
    Say "`nRUN FAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    $out = Join-Path $Repo 'experiments\018-persistent-hold\out'
    New-Item -ItemType Directory -Force $out | Out-Null
    $report.Add("`nrun finished (UTC): " + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    $report | Set-Content -Path (Join-Path $out 'vm-result.txt') -Encoding UTF8
    # Leave the guest as it was found, whatever happened.
    Stop-VM -Name $VmName -TurnOff -ErrorAction SilentlyContinue
    Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
    Write-Host "`nDone. Result in experiments\018-persistent-hold\out\vm-result.txt. This window can be closed."
    Start-Sleep -Seconds 15
}
