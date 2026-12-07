# Experiment 033 in the clean virtual machine: is an MSIX package a way
# our service could arrive? Each run starts from the same checkpoint
# (the guest holds WireGuard's driver 0.10; the library in the test is
# 1.1, so making an adapter means installing a driver).
#
#   classic        the test service registered the ordinary way
#                  (sc create), told to make an adapter: shows the test
#                  service itself does what it is for
#   msix           the same as the service of a signed package: the
#                  certificate trusted in the guest, the package added,
#                  the service started, its report read, the package
#                  removed, and what is left looked at
#   drop           ordinary service; it first removes from its own token
#                  all but three privileges, then makes the adapter
#   msix-drop      the same, as the package's service
#   rules-unnamed  ordinary service adds a firewall rule that blocks all
#                  outgoing IPv4 connections, kept across restarts, under
#                  a provider that names no service (as the product's
#                  does today). The service is then deleted, Windows
#                  restarted: is the rule still in force?
#   rules-named    the same, the provider naming the service. Restart
#                  with the service there; with it set not to start by
#                  itself; with it deleted: in force each time?
#   rules-msix     the package's service adds the named rule. Restart;
#                  remove the package; restart: in force each time?
#   update         version 1.0.0.0's service running; 1.0.1.0 is offered
#                  by a web server in the guest that writes down which
#                  bytes are asked for. What is fetched, and what becomes
#                  of the running service?
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before, restored between the runs and after). Nothing on the
# host is changed. No tunnel is made and nothing of Nord's is involved:
# an adapter is made and closed again, with no peer. The blocking rule
# exists in the guest only, and goes with the checkpoint.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-msix-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file> [-Runs classic,msix]
#
# The password file is read here and nowhere printed.
# Give every path in full: the elevated window does not start in the
# folder it was asked from.
# 'classic' and 'msix' were run 2026-12-06 with an earlier form of this
# script (results/run-2026-12-06.txt); the other six the same day, with
# this form (results/run-2026-12-06-more.txt).
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-msix-lab',
    [string[]] $Runs = @('drop', 'msix-drop', 'rules-unnamed', 'rules-named', 'rules-msix', 'update')
)

$ErrorActionPreference = 'Stop'
# Started with -File, a list given as a,b arrives as one word.
$Runs = @($Runs | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
Start-Transcript -Path $Log -Force | Out-Null
function Mask([string] $text) {
    # A service run as LocalSystem is told the computer's own name as its account.
    [regex]::Replace($text, '(to the program: )\S+\$\s*$', '$1<the computer''s own account>')
}
function Say($text) { Write-Host (Mask "$text") }
function Step($text) { Say ("`n== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
$password = $null
$script:session = $null
$checkpointed = $false
$built = Join-Path $Repo 'experiments\033-msix-service\built'

$library = {
    $global:LabTool = 'C:\smuga\msixlab\classic\msixlab.exe'
    function Lab-Driver([string] $when) {
        $driver = Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'"
        $sys = "$env:WINDIR\System32\drivers\wireguard.sys"
        "  ${when}: WireGuard driver {0}, wireguard.sys {1}" -f $(if ($driver) { $driver.State } else { 'absent' }), $(if (Test-Path $sys) { 'v' + (Get-Item $sys).VersionInfo.FileVersion } else { 'absent' })
    }
    function Lab-Service {
        $service = Get-CimInstance Win32_Service -Filter "Name='smugamsixlab'"
        if ($service) { "  the service is registered: $($service.State), start $($service.StartMode), account $($service.StartName), program $($service.PathName)" }
        else { '  NO SERVICE named smugamsixlab is registered' }
    }
    # What the service is to do when next started.
    function Lab-Tell([string] $words) {
        New-Item -ItemType Directory -Force C:\ProgramData\smuga-msixlab | Out-Null
        Set-Content -Path C:\ProgramData\smuga-msixlab\do.txt -Value $words -Encoding Ascii
        "  told for its next start: " + $(if ($words) { $words } else { 'nothing' })
    }
    function Lab-Report {
        $report = 'C:\ProgramData\smuga-msixlab\report.txt', 'C:\Windows\Temp\smuga-msixlab-report.txt' | Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($report) { '  its report:'; Get-Content $report | ForEach-Object { "    $_" } } else { '  IT LEFT NO REPORT' }
    }
    # Start the service (stopping it first if it runs), wait for it to be
    # in the state it should reach, then its report.
    function Lab-Start([string] $reach = 'Stopped') {
        if ((Get-Service smugamsixlab -ErrorAction SilentlyContinue).Status -eq 'Running') { sc.exe stop smugamsixlab | Out-Null; Start-Sleep -Seconds 3 }
        Remove-Item C:\ProgramData\smuga-msixlab\report.txt, C:\Windows\Temp\smuga-msixlab-report.txt -ErrorAction SilentlyContinue
        $said = sc.exe start smugamsixlab | Where-Object { $_.Trim() }
        if ($LASTEXITCODE -ne 0) { "  sc start: " + (($said | Select-Object -First 3) -join ' | ') }
        $deadline = (Get-Date).AddSeconds(150)
        Start-Sleep -Seconds 2
        if ($reach -eq 'Stopped') { while ((Get-Service smugamsixlab -ErrorAction SilentlyContinue).Status -notin 'Stopped', $null -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 } }
        else { while (-not (Test-Path C:\ProgramData\smuga-msixlab\report.txt) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }; Start-Sleep -Seconds 2 }
        "  the service is now: $((Get-Service smugamsixlab -ErrorAction SilentlyContinue).Status)"
        Lab-Report
    }
    # Wait for the network card to be up with a way out; so that a
    # connection that is not made afterwards is one that was refused.
    function Lab-Network {
        $deadline = (Get-Date).AddSeconds(90)
        $ready = $false
        while (-not $ready -and (Get-Date) -lt $deadline) {
            $ready = [bool](Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { (Get-NetAdapter -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue).Status -eq 'Up' })
            if (-not $ready) { Start-Sleep -Seconds 3 }
        }
        "  the network card is up, with a way out: $ready"
    }
    function Lab-Out([string] $when) {
        $made = $false
        foreach ($try in 1..2) {
            $client = New-Object Net.Sockets.TcpClient
            try { $made = $client.ConnectAsync('1.1.1.1', 443).Wait(5000) -and $client.Connected } catch { } finally { $client.Close() }
            if ($made) { break }
        }
        "  ${when}: an outgoing connection is " + $(if ($made) { 'MADE' } else { 'NOT MADE' })
    }
    function Lab-Rules([string] $when) { & $global:LabTool rules 2>&1 | ForEach-Object { "  ${when}: $_" } }
    function Lab-AddPackage([string] $version) {
        Import-Certificate -FilePath C:\smuga\msixlab\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject)" }
        try { Add-AppxPackage -Path "C:\smuga\msixlab\lab-$version.msix" -ErrorAction Stop; "  Add-AppxPackage (from the file, $version): done" }
        catch { "  Add-AppxPackage: FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 6) -join ' | ') }
        Lab-Package
        Lab-Service
    }
    function Lab-Package {
        $package = @(Get-AppxPackage -AllUsers -Name SmugaMsixLab -ErrorAction SilentlyContinue)
        if ($package) { $package | ForEach-Object { "  package: $($_.PackageFullName), status $($_.Status), at $($_.InstallLocation)" } } else { '  NO PACKAGE of that name is on the computer' }
    }
    function Lab-RemovePackage {
        $package = @(Get-AppxPackage -AllUsers -Name SmugaMsixLab -ErrorAction SilentlyContinue)[0]
        if (-not $package) { '  no package to remove'; return }
        try { Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop; '  Remove-AppxPackage: done' }
        catch { "  Remove-AppxPackage: FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | ') }
        Start-Sleep -Seconds 5
        Lab-Package
        Lab-Service
    }
}

function Open-Guest {
    $deadline = (Get-Date).AddMinutes(10)
    $script:session = $null
    while (-not $script:session) {
        try { $script:session = New-PSSession -VMName $VmName -Credential $cred -ErrorAction Stop }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 5 }
    }
    Invoke-Command -Session $script:session -ScriptBlock $library
}
function Guest([scriptblock] $block, $arguments) { Invoke-Command -Session $script:session -ScriptBlock $block -ArgumentList $arguments | ForEach-Object { Say $_ } }
function Restart-Guest([string] $why) {
    Step "  restart Windows ($why)"
    try { Invoke-Command -Session $script:session { Restart-Computer -Force } } catch { }
    Remove-PSSession $script:session -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 25
    Open-Guest
    Guest { Lab-Network }
}

function Run-One([string] $label) {
    Step "Run '$label': start from the checkpoint"
    if (-not $script:fresh) {
        if ($script:session) { Remove-PSSession $script:session -ErrorAction SilentlyContinue; $script:session = $null }
        if ((Get-VM $VmName).State -ne 'Off') { Stop-VM -Name $VmName -TurnOff -Force }
        Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
    }
    $script:fresh = $false
    Start-VM $VmName
    Open-Guest
    Invoke-Command -Session $script:session { New-Item -ItemType Directory -Force C:\smuga\msixlab\classic, C:\smuga\msixlab\www | Out-Null }
    Copy-Item -ToSession $script:session -Path (Join-Path $built 'msixlab.exe'), (Join-Path $built 'package-1.0.0.0\wireguard.dll') -Destination 'C:\smuga\msixlab\classic\'
    Copy-Item -ToSession $script:session -Path (Join-Path $built 'lab-1.0.0.0.msix'), (Join-Path $built 'lab-1.0.1.0.msix'), (Join-Path $built 'lab.cer'), (Join-Path $PSScriptRoot 'guest-web-server.ps1') -Destination 'C:\smuga\msixlab\'
    Guest { "  Windows $([Environment]::OSVersion.Version.Build)"; Lab-Network; Lab-Driver 'before'; Lab-Out 'before' }
    $packaged = $label -in 'msix', 'msix-drop', 'rules-msix', 'update'
    if ($packaged) { Guest { Lab-AddPackage '1.0.0.0' } }
    else { Guest { param($start) sc.exe create smugamsixlab binPath= $global:LabTool start= $start | Where-Object { $_.Trim() } | ForEach-Object { "  sc create: $($_.Trim())" }; Lab-Service } @($(if ($label -like 'rules-*') { 'auto' } else { 'demand' })) }

    switch -Wildcard ($label) {
        { $_ -in 'classic', 'msix' } {
            Guest { Lab-Tell 'adapter'; Lab-Start; Lab-Driver 'after' }
            if ($packaged) { Guest { Lab-RemovePackage; Lab-Driver 'after removal'; "  after removal: what the service wrote under ProgramData is still there: " + (Test-Path C:\ProgramData\smuga-msixlab\report.txt) } }
        }
        '*drop' {
            Guest { Lab-Tell 'drop adapter'; Lab-Start; Lab-Driver 'after' }
        }
        'rules-unnamed' {
            Guest { Lab-Tell 'rules-unnamed'; Lab-Start; Lab-Rules 'rule added'; Lab-Out 'rule added'; Lab-Tell ''
                sc.exe delete smugamsixlab | Where-Object { $_.Trim() } | ForEach-Object { "  sc delete: $($_.Trim())" } }
            Restart-Guest 'the service is deleted'
            Guest { Lab-Service; Lab-Rules 'service deleted, after a restart'; Lab-Out 'service deleted, after a restart' }
        }
        'rules-named' {
            Guest { Lab-Tell 'rules-named'; Lab-Start; Lab-Rules 'rule added'; Lab-Out 'rule added'; Lab-Tell '' }
            Restart-Guest 'the service is there and starts with Windows'
            Guest { Lab-Service; Lab-Rules 'service starts with Windows, after a restart'; Lab-Out 'service starts with Windows, after a restart'
                sc.exe config smugamsixlab start= demand | Where-Object { $_.Trim() } | ForEach-Object { "  sc config (start by hand only): $($_.Trim())" } }
            Restart-Guest 'the service is there and no longer starts with Windows'
            Guest { Lab-Service; Lab-Rules 'service started by hand only, after a restart'; Lab-Out 'service started by hand only, after a restart'
                sc.exe delete smugamsixlab | Where-Object { $_.Trim() } | ForEach-Object { "  sc delete: $($_.Trim())" } }
            Restart-Guest 'the service is deleted'
            Guest { Lab-Service; Lab-Rules 'service deleted, after a restart'; Lab-Out 'service deleted, after a restart' }
        }
        'rules-msix' {
            Guest { Lab-Tell 'rules-named'; Lab-Start; Lab-Rules 'rule added'; Lab-Out 'rule added'; Lab-Tell '' }
            Restart-Guest 'the package is there'
            Guest { Lab-Service; Lab-Rules 'package there, after a restart'; Lab-Out 'package there, after a restart'
                Lab-RemovePackage; Lab-Rules 'package removed, no restart yet'; Lab-Out 'package removed, no restart yet' }
            Restart-Guest 'the package is removed'
            Guest { Lab-Service; Lab-Rules 'package removed, after a restart'; Lab-Out 'package removed, after a restart' }
        }
        'update' {
            Guest {
                Lab-Tell 'stay'; Lab-Start 'Running'
                Copy-Item C:\smuga\msixlab\lab-1.0.1.0.msix C:\smuga\msixlab\www\
                $installer = '<?xml version="1.0" encoding="utf-8"?><AppInstaller xmlns="http://schemas.microsoft.com/appx/appinstaller/2018" Version="1.0.1.0" Uri="http://127.0.0.1:8099/lab.appinstaller"><MainPackage Name="SmugaMsixLab" Publisher="CN=smuga msix lab" Version="1.0.1.0" ProcessorArchitecture="x64" Uri="http://127.0.0.1:8099/lab-1.0.1.0.msix" /></AppInstaller>'
                Set-Content -Path C:\smuga\msixlab\www\lab.appinstaller -Value $installer -Encoding UTF8
                Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\smuga\msixlab\guest-web-server.ps1' -WindowStyle Hidden
                $deadline = (Get-Date).AddSeconds(30)
                while (-not (Test-Path C:\smuga\msixlab\www.log) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
                "  the web server in the guest is listening: " + (Test-Path C:\smuga\msixlab\www.log)
                "  the second package is $((Get-Item C:\smuga\msixlab\www\lab-1.0.1.0.msix).Length) bytes"
                $done = $false
                foreach ($way in 'by its address', 'by an App Installer file at an address', 'from the file') {
                    try {
                        switch ($way) {
                            'by its address' { Add-AppxPackage -Path 'http://127.0.0.1:8099/lab-1.0.1.0.msix' -ErrorAction Stop }
                            'by an App Installer file at an address' { Add-AppxPackage -AppInstallerFile 'http://127.0.0.1:8099/lab.appinstaller' -ErrorAction Stop }
                            'from the file' { Add-AppxPackage -Path C:\smuga\msixlab\lab-1.0.1.0.msix -ErrorAction Stop }
                        }
                        "  Add-AppxPackage, the update $way`: done"; $done = $true
                    } catch { "  Add-AppxPackage, the update $way`: FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | ') }
                    if ($done) { break }
                }
                Start-Sleep -Seconds 8
                Lab-Package
                Lab-Service
                Lab-Report
                "  what the service was told is still there: " + (Test-Path C:\ProgramData\smuga-msixlab\do.txt)
                try { Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8099/stop' -TimeoutSec 5 | Out-Null } catch { }
                $asked = @(Get-Content C:\smuga\msixlab\www.log | Where-Object { $_ -ne 'listening' -and $_ -notmatch ' stop ' })
                "  the web server was asked $($asked.Count) times; bytes sent in all: $(($asked | ForEach-Object { if ($_ -match 'sent=(\d+)') { [int64]$Matches[1] } } | Measure-Object -Sum).Sum)"
                $asked | Select-Object -First 60 | ForEach-Object { "    $_" }
                if ($asked.Count -gt 60) { "    ... and $($asked.Count - 60) more" }
            }
        }
    }
}

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test installs a driver and a package in it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    foreach ($f in 'msixlab.exe', 'lab-1.0.0.0.msix', 'lab-1.0.1.0.msix', 'lab.cer', 'package-1.0.0.0\wireguard.dll') {
        $path = Join-Path $built $f
        if (-not (Test-Path $path)) { throw "$path is not there (experiments/033-msix-service/build.sh)" }
        Say ("  {0}: SHA-256 {1}" -f $f, (Get-FileHash $path -Algorithm SHA256).Hash.ToLower())
    }
    if (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue) { throw "a checkpoint named '$Checkpoint' is already there: an earlier run did not finish putting the guest back. Look at it before running again." }
    Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
    # A checkpoint asked for by name straight after it is made is not
    # always found (experiment 032): wait until it is.
    $deadline = (Get-Date).AddSeconds(90)
    while (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw "the checkpoint '$Checkpoint' was asked for and is not there after 90 s" }
        Start-Sleep -Seconds 2
    }
    $checkpointed = $true
    $script:fresh = $true
    foreach ($label in $Runs) {
        # One run's failure is written down and the next still runs.
        try { Run-One $label } catch { Say "  RUN '$label' STOPPED: $($_.Exception.Message)"; Say $_.ScriptStackTrace }
    }
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($script:session) { Remove-PSSession $script:session -ErrorAction SilentlyContinue }
        if ($checkpointed) {
            Step 'Put the virtual machine back as it was'
            if ((Get-VM $VmName).State -ne 'Off') { Stop-VM -Name $VmName -TurnOff -Force }
            Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
            Remove-VMSnapshot -VMName $VmName -Name $Checkpoint
            Say "  the virtual machine is $((Get-VM $VmName).State), restored to '$Checkpoint', which is then removed"
        }
    } catch { Say "cleanup: $($_.Exception.Message)" }
    Stop-Transcript | Out-Null
}
