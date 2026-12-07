# Experiment 037 in the clean virtual machine: the product's programs,
# as built and unchanged, added to Windows as a package. What works, and
# what does not?
#
# One pass, in order:
#
#   1. before anything: the driver, rules of ours, the way out.
#   2. the package (version 1.0.0.0) is added. Is the service there and
#      running, from where, as what; what has it written beside itself;
#      what does its log say; does the command-line program reach it,
#      by the name to type and by its full path; is the tray set to
#      start at sign-in.
#   3. a file is put in the service's data folder, and the package's
#      next version (1.0.1.0, the same programs) is added over it. Is
#      the file still there?
#   4. the set-up program, by its name to type: `unblock`.
#   5. Windows is restarted. Does the service start?
#   6. the package is removed. What is left; does anything still block.
#      And once more after a restart.
#
# No tunnel is made and no key is given: the service is asked for its
# status and nothing else. (The guest may hold a key from earlier
# experiments, in the account of the user this runs as; the package has
# no step that would give it to the service.)
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-package-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# Give every path in full: the elevated window does not start in the
# folder it was asked from. The password file is read here and nowhere
# printed.
#
# Run 2026-12-07 (results/run-2026-12-07.txt). Since then: the file put
# in the data folder is made by a command whose output does not go
# astray (it was not made, that run), and the places looked at after
# the removal are looked at before the package is added too.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-package-lab'
)

$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
$script:guestName = $null
function Mask([string] $text) {
    # Addresses, and Nord's servers by name: what the service's log may
    # hold of them says nothing anyone needs here. The guest's own name
    # likewise.
    # (Not the packages' two versions, which are written the same way.)
    $text = [regex]::Replace($text, '\b(?!1\.0\.[01]\.0\b)\d{1,3}(?:\.\d{1,3}){3}\b', '<address>')
    $text = [regex]::Replace($text, '(?<![\w:.])(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}(?![\w:])', '<address>')
    $text = [regex]::Replace($text, '\b[a-z]{2}\d+\.nordvpn\.com\b', '<server>')
    $text = [regex]::Replace($text, '\b[a-z]{2}\d{3,6}\b', '<server>')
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
$built = Join-Path $Repo 'experiments\037-product-package\built'
$files = 'product-1.0.0.0.msix', 'product-1.0.1.0.msix', 'lab.cer'

# What the guest needs to know how to do. Defined again in each new
# session (a restart ends the session).
$library = {
    $global:LabDir = 'C:\smuga\lab'
    $global:LabName = 'SmugaProductLab'
    New-Item -ItemType Directory -Force $global:LabDir | Out-Null

    # A program run to its end or to a time limit: "exit: N" and what it
    # said. As SYSTEM, by a task, where this session will not do.
    function Lab-Run([string] $exe, [string] $arguments, [int] $seconds = 60, [switch] $AsSystem) {
        $out = Join-Path $global:LabDir 'run-out.txt'
        $err = Join-Path $global:LabDir 'run-err.txt'
        Remove-Item $out, $err -ErrorAction SilentlyContinue
        if ($AsSystem) {
            $line = '/v:on /c ""{0}" {1} > "{2}" 2>&1 & echo exit: !ERRORLEVEL! > "{3}""' -f $exe, $arguments, $out, $err
            $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $line
            Register-ScheduledTask -TaskName 'smuga-lab' -Action $action -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
            Start-ScheduledTask -TaskName 'smuga-lab'
            $deadline = (Get-Date).AddSeconds($seconds)
            while (-not (Test-Path $err) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            Start-Sleep -Milliseconds 300
            if (Test-Path $err) { "$(Get-Content $err | Select-Object -First 1)".Trim() }
            else { Stop-ScheduledTask -TaskName 'smuga-lab' -ErrorAction SilentlyContinue; "exit: timed out after $seconds s" }
            Unregister-ScheduledTask -TaskName 'smuga-lab' -Confirm:$false
            if (Test-Path $out) { Get-Content $out }
        } else {
            try {
                $p = Start-Process -FilePath $exe -ArgumentList $arguments -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden -ErrorAction Stop
                $null = $p.Handle
                if (-not $p.WaitForExit($seconds * 1000)) { Stop-Process -Id $p.Id -Force; "exit: timed out after $seconds s" } else { "exit: $($p.ExitCode)" }
                foreach ($f in $out, $err) { if (Test-Path $f) { Get-Content $f } }
            } catch { "COULD NOT BE STARTED: $($_.Exception.Message)" }
        }
    }
    # One line of what a run said.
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
    # The driver, rules of ours in Windows' filtering (by our provider's
    # identity), and whether anything passes.
    function Lab-State([string] $when) {
        $driver = Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'"
        "  ${when}: WireGuard driver {0}; adapters of ours: {1}" -f $(if ($driver) { $driver.State } else { 'absent' }),
            $(((Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -like '*WireGuard*' -or $_.Name -eq 'smuga' } | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join '; ') -replace '^$', 'none')
        $xml = Join-Path $global:LabDir 'filters.xml'
        Remove-Item $xml -ErrorAction SilentlyContinue
        netsh wfp show filters file=$xml | Out-Null
        $ours = if (Test-Path $xml) { @(Select-String -Path $xml -Pattern '7d0c3a52-91b4-4e0e-a3a8-5d1f6b2c0018' -AllMatches | ForEach-Object { $_.Matches }).Count } else { -1 }
        "  ${when}: rules of ours in Windows' filtering: $ours"
        $tcp = $false
        $client = New-Object Net.Sockets.TcpClient
        try { $tcp = $client.ConnectAsync('1.1.1.1', 443).Wait(4000) -and $client.Connected } catch { } finally { $client.Close() }
        "  ${when}: a TCP connection to port 443 outside: $tcp; a name found: $([bool](Resolve-DnsName example.com -Type A -DnsOnly -ErrorAction SilentlyContinue))"
    }
    function Lab-Package {
        $package = @(Get-AppxPackage -AllUsers -Name $global:LabName -ErrorAction SilentlyContinue)
        if ($package) {
            $global:LabAt = $package[0].InstallLocation
            $global:LabFamily = $package[0].PackageFamilyName
            $package | ForEach-Object { "  package: $($_.PackageFullName), status $($_.Status), at $($_.InstallLocation)" }
        } else { '  NO PACKAGE of that name is on the computer' }
    }
    function Lab-Service {
        $service = Get-CimInstance Win32_Service -Filter "Name='smuga-poc'"
        if (-not $service) { return '  the service smuga-poc is NOT REGISTERED' }
        "  the service smuga-poc: $($service.State), start mode $($service.StartMode), account $($service.StartName), process $($service.ProcessId), exit code $($service.ExitCode)"
        "    started as: $($service.PathName)"
        "    kind, as Windows lists it: $(((sc.exe query smuga-poc | Select-String 'TYPE') -replace '^\s*TYPE\s*:\s*', '').Trim())"
    }
    # What is in the package's folder, seen as SYSTEM (an administrator
    # is not let in): every file but the programs themselves, by name
    # and size.
    function Lab-Inside([string] $when) {
        if (-not $global:LabAt) { return "  ${when}: no package folder is known" }
        $said = @(Lab-Run 'cmd.exe' ('/c dir /s /b /a-d "{0}"' -f $global:LabAt) 60 -AsSystem)
        $names = @($said | Select-Object -Skip 1 | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Replace($global:LabAt, '').TrimStart('\') })
        $programs = 'smuga-service.exe', 'smuga-tray.exe', 'smuga.exe', 'smuga-setup.exe', 'wireguard.dll', 'AppxManifest.xml', 'AppxBlockMap.xml', 'AppxSignature.p7x', '[Content_Types].xml'
        $others = @($names | Where-Object { $_ -notin $programs -and $_ -notlike 'images\*' -and $_ -notlike 'AppxMetadata\*' })
        "  ${when}: in the package's folder, $($names.Count) files ($($said[0])); besides the package's own: " + $(if ($others) { $others -join ', ' } else { 'NONE' })
    }
    function Lab-Log([string] $when, [int] $lines) {
        if (-not $global:LabAt) { return }
        $said = @(Lab-Run 'cmd.exe' ('/c type "{0}\data\log\service.log"' -f $global:LabAt) 60 -AsSystem)
        $text = @($said | Select-Object -Skip 1)
        "  ${when}: the service's log beside it ($($said[0]), $($text.Count) lines); the last ${lines}:"
        $text | Select-Object -Last $lines | ForEach-Object { "      $_" }
    }
    # The command-line program three ways: by the name to type, by its
    # full path as this session, and by its full path as SYSTEM.
    function Lab-Cli([string] $arguments) {
        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\smuga.exe'
        "  the name to type is there for this user ($alias): $(Test-Path $alias)"
        if (Test-Path $alias) { "    smuga $arguments, by the name to type: " + (Lab-Said (Lab-Run $alias $arguments 30)) }
        if ($global:LabAt) {
            "    smuga $arguments, by its full path, as this session: " + (Lab-Said (Lab-Run (Join-Path $global:LabAt 'smuga.exe') $arguments 30))
            "    smuga $arguments, by its full path, as SYSTEM: " + (Lab-Said (Lab-Run (Join-Path $global:LabAt 'smuga.exe') $arguments 30 -AsSystem))
        }
    }
    function Lab-Startup {
        "  this session's kind: " + ((whoami /groups | Select-String 'INTERACTIVE|NETWORK|BATCH|REMOTE' | ForEach-Object { ($_.Line -split '\s{2,}')[0] }) -join ', ')
        "  anyone at the desktop: " + ((quser 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' | ')
        $key = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$($global:LabFamily)\smugaTray"
        "  the tray's start at sign-in, as Windows keeps it for this user: " + $(if (Test-Path $key) { "state $((Get-ItemProperty $key).State) (2 is on)" } else { 'no record where it was looked for' })
        "  the tray, running anywhere: $(@(Get-Process smuga-tray -ErrorAction SilentlyContinue).Count) processes"
    }
    function Lab-Left([string] $when) {
        $places = @($global:LabAt, "$env:ProgramFiles\smuga-poc", "$env:ProgramData\smuga", "$env:ProgramData\smuga-poc", "$env:LOCALAPPDATA\smuga", "$env:LOCALAPPDATA\Microsoft\WindowsApps\smuga.exe", "$env:LOCALAPPDATA\Microsoft\WindowsApps\smuga-setup.exe", $(if ($global:LabFamily) { "$env:LOCALAPPDATA\Packages\$($global:LabFamily)" })) | Where-Object { $_ }
        "  ${when}: still there: " + ((($places | Where-Object { Test-Path $_ }) -join ', ') -replace '^$', 'none of the places looked at')
        "  ${when}: looked at: " + ($places -join ', ')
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
# What the guest knew of the package before a restart is told again
# after it (a new session knows nothing).
function Restart-Guest([string] $why) {
    Step "Restart Windows ($why)"
    $known = Invoke-Command -Session $script:session { $global:LabAt, $global:LabFamily }
    try { Invoke-Command -Session $script:session { Restart-Computer -Force } } catch { }
    Remove-PSSession $script:session -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 25
    Open-Guest
    Invoke-Command -Session $script:session { param($at, $family) $global:LabAt = $at; $global:LabFamily = $family } -ArgumentList $known
    Guest { "  Windows is up again; the way out is there: $(Lab-Network)" }
}

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test adds a package to it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    foreach ($file in $files) {
        $path = Join-Path $built $file
        if (-not (Test-Path $path)) { throw "$path is not there (experiments/037-product-package/build.sh)" }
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

    Step '1. Before anything'
    Guest {
        "  Windows $([Environment]::OSVersion.Version.Build); the way out is there: $(Lab-Network)"
        "  a key of earlier experiments, kept for this user: " + (Test-Path (Join-Path $env:LOCALAPPDATA 'smuga\dev\nordlynx-key.dpapi'))
        Lab-Service
        Lab-Left 'before'
        Lab-State 'before'
    }

    Step '2. The package is added (version 1.0.0.0)'
    Guest {
        Import-Certificate -FilePath C:\smuga\package\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject)" }
        try { Add-AppxPackage -Path C:\smuga\package\product-1.0.0.0.msix -ErrorAction Stop; '  Add-AppxPackage (1.0.0.0): done' }
        catch { '  Add-AppxPackage: FAILED: ' + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 6) -join ' | ') }
        Lab-Package
        Start-Sleep -Seconds 12
        Lab-Service
        Lab-Inside 'with the package added'
        Lab-Log 'with the package added' 40
        Lab-Cli 'status'
        Lab-Startup
        Lab-State 'with the package added'
    }

    Step '2b. The key step, from the package (nothing is given it to read)'
    Guest {
        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\smuga.exe'
        if (Test-Path $alias) { '  smuga key, by the name to type: ' + (Lab-Said (Lab-Run $alias 'key' 30)) } else { '  the name to type is not there' }
    }

    Step '3. A file in the data folder, then the next version over it (1.0.1.0)'
    Guest {
        if ($global:LabAt) {
            '  a file put in the data folder, as SYSTEM: ' + (Lab-Said (Lab-Run 'cmd.exe' ('/c copy /y nul "{0}\data\lab-marker.txt"' -f $global:LabAt) 30 -AsSystem))
            Lab-Inside 'before the update'
        }
        try { Add-AppxPackage -Path C:\smuga\package\product-1.0.1.0.msix -ErrorAction Stop; '  Add-AppxPackage (1.0.1.0): done' }
        catch { '  Add-AppxPackage, the update: FAILED: ' + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 6) -join ' | ') }
        $old = $global:LabAt
        Lab-Package
        Start-Sleep -Seconds 12
        Lab-Service
        Lab-Inside 'after the update'
        "  the folder of the version before ($old) is still there: $(Test-Path $old)"
        Lab-Log 'after the update' 12
        Lab-Cli 'status'
    }

    Step '4. The set-up program, by its name to type: unblock'
    Guest {
        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\smuga-setup.exe'
        "  the name to type is there for this user ($alias): $(Test-Path $alias)"
        if (Test-Path $alias) { '    smuga-setup unblock: ' + (Lab-Said (Lab-Run $alias 'unblock' 60)) }
        if ($global:LabAt) { '    smuga-setup unblock, by its full path, as SYSTEM: ' + (Lab-Said (Lab-Run (Join-Path $global:LabAt 'smuga-setup.exe') 'unblock' 60 -AsSystem)) }
    }

    Restart-Guest 'does the service start with Windows'
    Step '5. After the restart'
    Guest {
        Start-Sleep -Seconds 10
        Lab-Package
        Lab-Service
        Lab-Inside 'after the restart'
        Lab-Log 'after the restart' 12
        Lab-Cli 'status'
        Lab-Startup
        Lab-State 'after the restart'
    }

    Step '6. The package is removed'
    Guest {
        $package = @(Get-AppxPackage -AllUsers -Name $global:LabName -ErrorAction SilentlyContinue)[0]
        if ($package) {
            try { Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop; '  Remove-AppxPackage: done' }
            catch { '  Remove-AppxPackage: FAILED: ' + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | ') }
        } else { '  there was no package to remove' }
        Start-Sleep -Seconds 5
        Lab-Package
        Lab-Service
        Lab-Left 'after the removal'
        Lab-State 'after the removal'
    }
    Restart-Guest 'what is left once Windows has started again'
    Step '6b. After the removal and a restart'
    Guest {
        Lab-Service
        Lab-Left 'after the removal and a restart'
        Lab-State 'after the removal and a restart'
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
