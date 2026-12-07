# Experiment 038 in the clean virtual machine. Two questions.
#
# A. Where can a service that arrived in a package keep its data, so
#    that it outlives an update and goes with the package? A test
#    service (built/datalab.exe, LocalSystem, in a package of its own)
#    writes a marker in each candidate place and says at each start
#    what it finds:
#
#      1. the package (version 1.0.0.0) is added: the first start.
#      2. the next version (1.0.1.0) is added over it: which markers
#         does the new version find?
#      3. Windows is restarted.
#      4. the package is removed: which places and markers are left,
#         looked at from outside the package, as SYSTEM. And once more
#         after a restart.
#
# B. Do the product's tray and its names to type work for a person at a
#    desktop? Experiment 037 could not say: the test machine is reached
#    without one. Here the product's package is added, the guest is set
#    to sign its user in by itself, Windows is restarted, and then, in
#    that user's desktop session and without an administrator's rights:
#    `smuga status` and `smuga key` by the name to type; whether the
#    tray was started at sign-in; the tray started from the Start
#    menu's list.
#
# No tunnel is made and no key is given.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after), the sign-in setting with it.
# Nothing on the host is changed. The guest user's password goes from
# the password file to the guest's own registry and is nowhere printed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-data-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# Give every path in full: the elevated window does not start in the
# folder it was asked from.
#
# Run 2026-12-07 (results/run-2026-12-07.txt). A fault to mend before
# it is run again: a command stopped at its time limit (`smuga key`,
# which waits for typing) went on running and held the file the next
# commands write to, so their own words were lost.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-data-lab'
)

$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
$script:guestName = $null
function Mask([string] $text) {
    # Addresses (not the packages' versions, which are written the same
    # way), Nord's servers by name, and the guest's own name.
    $text = [regex]::Replace($text, '\b(?!1\.0\.[01]\.0\b)\d{1,3}(?:\.\d{1,3}){3}\b', '<address>')
    $text = [regex]::Replace($text, '\b[a-z]{2}\d+\.nordvpn\.com\b', '<server>')
    if ($script:guestName) { $text = $text -replace [regex]::Escape($script:guestName), '<guest>' }
    $text
}
function Say($text) { Write-Host (Mask "$text") }
function Step($text) { Say ("`n== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
$password = $null
$script:session = $null
$checkpointed = $false
$built = Join-Path $Repo 'experiments\038-package-data\built'
$files = 'datalab.exe', 'datalab-1.0.0.0.msix', 'datalab-1.0.1.0.msix', 'product-1.0.0.0.msix', 'lab.cer'

# What the guest needs to know how to do. Defined again in each new
# session (a restart ends the session).
$library = {
    $global:LabDir = 'C:\smuga\lab'
    New-Item -ItemType Directory -Force $global:LabDir, 'C:\smuga\datalab' | Out-Null

    # A program run to its end or to a time limit: "exit: N" and what it
    # said. As this session; as SYSTEM, by a task; or at the desktop of
    # whoever is signed in there, by a task that runs only there and
    # without an administrator's rights.
    function Lab-Run([string] $exe, [string] $arguments, [int] $seconds = 60, [string] $As = 'session') {
        $out = Join-Path $global:LabDir 'run-out.txt'
        $err = Join-Path $global:LabDir 'run-err.txt'
        Remove-Item $out, $err -ErrorAction SilentlyContinue
        if ($As -eq 'session') {
            try {
                $p = Start-Process -FilePath $exe -ArgumentList $arguments -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden -ErrorAction Stop
                $null = $p.Handle
                if (-not $p.WaitForExit($seconds * 1000)) { Stop-Process -Id $p.Id -Force; "exit: timed out after $seconds s" } else { "exit: $($p.ExitCode)" }
                foreach ($f in $out, $err) { if (Test-Path $f) { Get-Content $f } }
            } catch { "COULD NOT BE STARTED: $($_.Exception.Message)" }
            return
        }
        $line = '/v:on /c ""{0}" {1} > "{2}" 2>&1 & echo exit: !ERRORLEVEL! > "{3}""' -f $exe, $arguments, $out, $err
        $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $line
        if ($As -eq 'system') { Register-ScheduledTask -TaskName 'smuga-lab' -Action $action -User 'SYSTEM' -RunLevel Highest -Force | Out-Null }
        else {
            $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" -LogonType Interactive -RunLevel Limited
            Register-ScheduledTask -TaskName 'smuga-lab' -Action $action -Principal $principal -Force | Out-Null
        }
        try { Start-ScheduledTask -TaskName 'smuga-lab' -ErrorAction Stop } catch { Unregister-ScheduledTask -TaskName 'smuga-lab' -Confirm:$false; "COULD NOT BE STARTED: $($_.Exception.Message)"; return }
        $deadline = (Get-Date).AddSeconds($seconds)
        while (-not (Test-Path $err) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        Start-Sleep -Milliseconds 300
        if (Test-Path $err) { "$(Get-Content $err | Select-Object -First 1)".Trim() }
        else { Stop-ScheduledTask -TaskName 'smuga-lab' -ErrorAction SilentlyContinue; "exit: timed out after $seconds s (the task's last result: $((Get-ScheduledTaskInfo -TaskName 'smuga-lab').LastTaskResult))" }
        Unregister-ScheduledTask -TaskName 'smuga-lab' -Confirm:$false
        if (Test-Path $out) { Get-Content $out }
    }
    function Lab-Said($lines) { (@($lines) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() }) -join ' | ' }

    function Lab-Network {
        $deadline = (Get-Date).AddSeconds(90)
        $ok = $false
        while (-not $ok -and (Get-Date) -lt $deadline) {
            $client = New-Object Net.Sockets.TcpClient
            try { $ok = $client.ConnectAsync('1.1.1.1', 443).Wait(3000) -and $client.Connected } catch { $ok = $false } finally { $client.Close() }
            if (-not $ok) { Start-Sleep -Seconds 3 }
        }
        $ok
    }
    function Lab-Add([string] $file) {
        try { Add-AppxPackage -Path "C:\smuga\package\$file" -ErrorAction Stop; "  Add-AppxPackage ($file): done" }
        catch { "  Add-AppxPackage ($file): FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 6) -join ' | ') }
    }
    function Lab-Package([string] $name) {
        $package = @(Get-AppxPackage -AllUsers -Name $name -ErrorAction SilentlyContinue)
        if ($package) {
            $package | ForEach-Object { "  package: $($_.PackageFullName), status $($_.Status), at $($_.InstallLocation)" }
            $package[0].PackageFamilyName
        } else { "  NO PACKAGE named $name is on the computer" }
    }
    function Lab-Remove([string] $name) {
        $package = @(Get-AppxPackage -AllUsers -Name $name -ErrorAction SilentlyContinue)[0]
        if (-not $package) { return "  there was no package named $name to remove" }
        try { Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop; "  Remove-AppxPackage ($name): done" }
        catch { "  Remove-AppxPackage ($name): FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | ') }
    }
    function Lab-Service([string] $name) {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if (-not $service) { return "  the service $name is NOT REGISTERED" }
        "  the service ${name}: $($service.State), start mode $($service.StartMode), account $($service.StartName), process $($service.ProcessId)"
    }
    # What the test service wrote at its starts since this was last
    # asked; then taken away, so that the next asking shows only what
    # is new.
    function Lab-Report([int] $wait = 12) {
        $report = 'C:\smuga\datalab\report.txt'
        $deadline = (Get-Date).AddSeconds($wait)
        while (-not (Test-Path $report) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        Start-Sleep -Seconds 1
        if (Test-Path $report) { Get-Content $report | ForEach-Object { "    $_" }; Remove-Item $report -Force }
        elseif (Test-Path C:\Windows\Temp\smuga-datalab-report.txt) { '    (written to C:\Windows\Temp: the lab''s own folder refused it)'; Get-Content C:\Windows\Temp\smuga-datalab-report.txt | ForEach-Object { "    $_" } }
        else { '    NO REPORT: the service wrote nothing' }
    }
    # The places, looked at from outside the package, as SYSTEM.
    function Lab-Look([string] $when, [string] $family) {
        "  ${when}, the places as SYSTEM sees them from outside the package:"
        Lab-Run 'C:\smuga\package\datalab.exe' "look $family" 60 'system' | Select-Object -Skip 1 | ForEach-Object { "    $_" }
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
    $script:guestName = Invoke-Command -Session $script:session { $env:COMPUTERNAME }
}
function Guest([scriptblock] $block, $arguments) { Invoke-Command -Session $script:session -ScriptBlock $block -ArgumentList $arguments | ForEach-Object { Say $_ } }
function Restart-Guest([string] $why) {
    Step "Restart Windows ($why)"
    try { Invoke-Command -Session $script:session { Restart-Computer -Force } } catch { }
    Remove-PSSession $script:session -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 25
    Open-Guest
    Guest { "  Windows is up again; the way out is there: $(Lab-Network)" }
}

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test adds packages to it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    foreach ($file in $files) {
        $path = Join-Path $built $file
        if (-not (Test-Path $path)) { throw "$path is not there (experiments/038-package-data/build.sh)" }
        Say ("  {0}: {1} bytes, SHA-256 {2}" -f $file, (Get-Item $path).Length, (Get-FileHash $path -Algorithm SHA256).Hash.ToLower())
    }
    if (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue) { throw "a checkpoint named '$Checkpoint' is already there: an earlier run did not finish putting the guest back. Look at it before running again." }
    Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
    $deadline = (Get-Date).AddSeconds(90)
    while (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw "the checkpoint '$Checkpoint' was asked for and is not there after 90 s" }
        Start-Sleep -Seconds 2
    }
    $checkpointed = $true
    Start-VM $VmName
    Open-Guest
    Invoke-Command -Session $script:session { New-Item -ItemType Directory -Force C:\smuga\package | Out-Null }
    foreach ($file in $files) { Copy-Item -ToSession $script:session -Path (Join-Path $built $file) -Destination 'C:\smuga\package\' }

    Step 'A0. Before anything'
    Guest {
        "  Windows $([Environment]::OSVersion.Version.Build); the way out is there: $(Lab-Network)"
        "  the Windows App SDK, as packages on this computer: " + ((@(Get-AppxPackage -AllUsers -Name 'Microsoft.WindowsAppRuntime*' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.Version)" }) -join ', ') -replace '^$', 'none')
        Import-Certificate -FilePath C:\smuga\package\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject)" }
        Lab-Look 'before' ''
    }

    Step 'A1. The data lab''s package is added (version 1.0.0.0): the first start'
    $family = Invoke-Command -Session $script:session { Lab-Add 'datalab-1.0.0.0.msix' | Out-Null; @(Lab-Package 'SmugaDataLab')[-1] }
    Guest { param($family)
        Lab-Package 'SmugaDataLab' | Select-Object -First 1
        "  the package's family name: $family"
        Lab-Service 'smugadatalab'
        Lab-Report
        Lab-Look 'with version 1.0.0.0' $family
    } @($family)

    Step 'A2. The next version is added over it (1.0.1.0): what does it find'
    Guest { param($family)
        Lab-Add 'datalab-1.0.1.0.msix'
        Lab-Package 'SmugaDataLab' | Select-Object -First 1
        Lab-Service 'smugadatalab'
        Lab-Report
    } @($family)

    Restart-Guest 'the data lab, after a restart'
    Step 'A3. After the restart'
    Guest { Lab-Service 'smugadatalab'; Lab-Report 25 }

    Step 'A4. The data lab''s package is removed: what is left'
    Guest { param($family)
        Lab-Remove 'SmugaDataLab'
        Start-Sleep -Seconds 5
        Lab-Service 'smugadatalab'
        Lab-Look 'after the removal' $family
    } @($family)

    Step 'B1. The product''s package is added'
    $product = Invoke-Command -Session $script:session { Lab-Add 'product-1.0.0.0.msix' | Out-Null; @(Lab-Package 'SmugaProductLab')[-1] }
    Guest { param($product)
        Lab-Package 'SmugaProductLab' | Select-Object -First 1
        "  the package's family name: $product"
        Start-Sleep -Seconds 8
        Lab-Service 'smuga-poc'
    } @($product)

    Step 'B2. The guest is set to sign its user in by itself'
    Invoke-Command -Session $script:session { param($word)
        $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        Set-ItemProperty $winlogon AutoAdminLogon '1'
        Set-ItemProperty $winlogon DefaultUserName $env:USERNAME
        Set-ItemProperty $winlogon DefaultDomainName $env:COMPUTERNAME
        Set-ItemProperty $winlogon DefaultPassword $word
    } -ArgumentList $cred.GetNetworkCredential().Password
    Say '  set (in the guest''s registry; it goes when the guest is put back)'
    Restart-Guest 'to sign the user in at the desktop; and what is left of the data lab'

    Step 'A5. The data lab''s places after its removal and a restart'
    Guest { param($family) Lab-Look 'after the removal and a restart' $family } @($family)

    Step 'B3. At the desktop'
    Guest { param($product)
        # The sign-in takes a while after Windows answers.
        $deadline = (Get-Date).AddSeconds(120)
        do { $who = @(quser 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }); if ($who -match 'console') { break }; Start-Sleep -Seconds 5 } while ((Get-Date) -lt $deadline)
        "  at the desktop: " + (($who | Select-Object -Skip 1) -join ' | ' -replace '^$', 'NOBODY')
        Start-Sleep -Seconds 20
        Lab-Service 'smuga-poc'
        $trays = @(Get-Process smuga-tray -ErrorAction SilentlyContinue)
        "  the tray, after sign-in and before anything was started: $($trays.Count) processes" + $(if ($trays) { " (session $(($trays | ForEach-Object { $_.SessionId }) -join ', '))" })
        $key = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$product\smugaTray"
        "  the tray's start at sign-in, as Windows keeps it for this user: " + $(if (Test-Path $key) { "state $((Get-ItemProperty $key).State) (2 is on)" } else { 'no record where it was looked for' })
        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\smuga.exe'
        "  the name to type is there for this user: $(Test-Path $alias)"
        "  where.exe smuga, at the desktop: " + (Lab-Said (Lab-Run 'where.exe' 'smuga' 30 'desktop'))
        "  smuga status, by the name to type, at the desktop: " + (Lab-Said (Lab-Run $alias 'status' 40 'desktop'))
        "  smuga key, by the name to type, at the desktop (nothing is given it to read): " + (Lab-Said (Lab-Run $alias 'key' 40 'desktop'))
        if (-not $trays) {
            # By PowerShell, with the exclamation mark of the application's
            # name put together there: on the line the task runs, cmd
            # would take one for the start of a variable's name.
            $start = '-NoProfile -Command "Start-Process (''shell:AppsFolder\{0}'' + [char]33 + ''Tray'')"' -f $product
            "  the tray, started from the Start menu's list, at the desktop: " + (Lab-Said (Lab-Run 'powershell.exe' $start 40 'desktop'))
            Start-Sleep -Seconds 8
            $trays = @(Get-Process smuga-tray -ErrorAction SilentlyContinue)
            "  the tray, after that: $($trays.Count) processes" + $(if ($trays) { " (session $(($trays | ForEach-Object { $_.SessionId }) -join ', '); from $(($trays | ForEach-Object { $_.Path }) -join ', '))" })
        }
        $log = Join-Path $env:LOCALAPPDATA 'smuga\tray.log'
        if (Test-Path $log) { "  the tray's own log, its last lines:"; Get-Content $log -Tail 8 | ForEach-Object { "      $_" } } else { "  the tray's own log ($log): not there; in the user's smuga folder: " + ((Get-ChildItem (Join-Path $env:LOCALAPPDATA 'smuga') -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName.Replace($env:LOCALAPPDATA, '') }) -join ', ') }
        # Windows may keep a packaged program's writes to the user's
        # folder in a copy of that folder that belongs to the package.
        $inside = Join-Path $env:LOCALAPPDATA "Packages\$product\LocalCache\Local\smuga\tray.log"
        "  the tray's log in the package's own copy of the user's folder: $(Test-Path $inside)"
        if (Test-Path $inside) { Get-Content $inside -Tail 8 | ForEach-Object { "      $_" } }
        "  smuga status once more, at the desktop: " + (Lab-Said (Lab-Run $alias 'status' 40 'desktop'))
    } @($product)

    Step 'B4. The product''s package is removed'
    Guest {
        Lab-Remove 'SmugaProductLab'
        Start-Sleep -Seconds 5
        Lab-Service 'smuga-poc'
        "  the tray, still running: $(@(Get-Process smuga-tray -ErrorAction SilentlyContinue).Count) processes"
        "  the name to type, still there: $(Test-Path (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\smuga.exe'))"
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
