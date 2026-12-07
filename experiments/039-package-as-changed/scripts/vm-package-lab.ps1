# Experiment 039 in the clean virtual machine: the product's programs in
# a package, after they were changed for one. In order:
#
#   1. the package (1.0.0.0) is added. Where does the service keep its
#      data now; does its look at its own installation find anything;
#      does its status say it has no key.
#   2. a key is given it (a made-up one: 32 random bytes), straight, by
#      `smuga key --have` run as SYSTEM.
#   3. who can read the key as kept: SYSTEM, an administrator, and
#      (step 7) a user. Beside it, for comparison, a file in the form
#      the key was kept in until now (encrypted "to the machine").
#   4. who can change it: the same three.
#   5. the next version (1.0.1.0) is added over it: is the key still
#      there, does the log go on.
#   6. the guest is set to sign its user in by itself, and to raise a
#      program to an administrator's rights without asking; Windows is
#      restarted.
#   7. at that user's desktop, without an administrator's rights: is
#      the tray started at sign-in (watched for two and a half minutes);
#      `smuga status` by the name to type; reading and changing the key;
#      a second made-up key given by `smuga key --have`, which has to
#      start itself again elevated and pass the key on; the tray started
#      three ways if it is not running, and what Windows wrote down
#      about it.
#   8. the package is removed: is the key gone.
#
# No tunnel is made. The keys are made up in the guest and are nobody's.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after), the two settings of step 6 with it.
# Nothing on the host is changed. The guest user's password goes from
# the password file to the guest's own registry and is nowhere printed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-package-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# Give every path in full: the elevated window does not start in the
# folder it was asked from.
#
# Run 2026-12-07 (results/run-2026-12-07.txt); then mended (after the
# restart, runs were numbered from one again and took files left by the
# runs before the restart for their own) and run again the same day
# (results/run-2026-12-07-again.txt).
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-package-lab-2'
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
$built = Join-Path $Repo 'experiments\039-package-as-changed\built'
$files = 'product-1.0.0.0.msix', 'product-1.0.1.0.msix', 'lab.cer'

# What the guest needs to know how to do. Defined again in each new
# session (a restart ends the session).
$library = {
    $global:LabDir = 'C:\smuga\lab'
    $global:LabName = 'SmugaPackageLab'
    New-Item -ItemType Directory -Force $global:LabDir | Out-Null
    # Each session counts its own runs, under a name of its own: after a
    # restart the count begins again, and files left by the runs before
    # it must not be taken for a new run's (they were, 2026-12-07).
    $global:LabRuns = 0
    $global:LabSession = (Get-Date).ToString('HHmmss')

    # A program run to its end or to a time limit: "exit: N" and what it
    # said. As this session; as SYSTEM, by a task; or at the desktop of
    # whoever is signed in there, by a task that runs only there and
    # without an administrator's rights. `$In`: a file it reads as if
    # typed. Each run writes to files of its own; one that outlives its
    # time limit is ended (ours only: programs named smuga...).
    function Lab-Run([string] $exe, [string] $arguments, [int] $seconds = 60, [string] $As = 'session', [string] $In = '') {
        $global:LabRuns++
        $out = Join-Path $global:LabDir "run-$($global:LabSession)-$($global:LabRuns)-out.txt"
        $err = Join-Path $global:LabDir "run-$($global:LabSession)-$($global:LabRuns)-end.txt"
        Remove-Item $out, $err -Force -ErrorAction SilentlyContinue
        $leaf = [IO.Path]::GetFileNameWithoutExtension($exe)
        if ($As -eq 'session') {
            try {
                $how = @{ FilePath = $exe; ArgumentList = $arguments; RedirectStandardOutput = $out; RedirectStandardError = $err; PassThru = $true; WindowStyle = 'Hidden'; ErrorAction = 'Stop' }
                if ($In) { $how.RedirectStandardInput = $In }
                $p = Start-Process @how
                $null = $p.Handle
                if (-not $p.WaitForExit($seconds * 1000)) { Stop-Process -Id $p.Id -Force; "exit: timed out after $seconds s" } else { "exit: $($p.ExitCode)" }
                foreach ($f in $out, $err) { if (Test-Path $f) { Get-Content $f } }
            } catch { "COULD NOT BE STARTED: $($_.Exception.Message)" }
            return
        }
        $from = if ($In) { " < `"$In`"" } else { '' }
        $line = '/v:on /c ""{0}" {1}{4} > "{2}" 2>&1 & echo exit: !ERRORLEVEL! > "{3}""' -f $exe, $arguments, $out, $err, $from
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
        else {
            Stop-ScheduledTask -TaskName 'smuga-lab' -ErrorAction SilentlyContinue
            if ($leaf -like 'smuga*') { Get-Process -Name $leaf -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'smuga-service' } | Stop-Process -Force -ErrorAction SilentlyContinue }
            "exit: timed out after $seconds s (the task's last result: $((Get-ScheduledTaskInfo -TaskName 'smuga-lab').LastTaskResult))"
        }
        Unregister-ScheduledTask -TaskName 'smuga-lab' -Confirm:$false
        Start-Sleep -Milliseconds 300
        if (Test-Path $out) { try { Get-Content $out -ErrorAction Stop } catch { "(what it said could not be read: $($_.Exception.Message))" } }
    }
    function Lab-Said($lines) { (@($lines) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() }) -join ' | ' }
    # A PowerShell script of the lab's, run one of the three ways.
    function Lab-Script([string] $script, [string] $arguments, [string] $As) {
        Lab-Said (Lab-Run 'powershell.exe' "-NoProfile -ExecutionPolicy Bypass -File $global:LabDir\$script $arguments" 60 $As | Select-Object -Skip 1)
    }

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
    # Says what is there, and keeps where: the package's folder, its
    # family name, and the folder Windows keeps for its data.
    function Lab-Package {
        $package = @(Get-AppxPackage -AllUsers -Name $global:LabName -ErrorAction SilentlyContinue)
        if ($package) {
            $global:LabAt = $package[0].InstallLocation
            $global:LabFamily = $package[0].PackageFamilyName
            $global:LabData = "$env:ProgramData\Microsoft\Windows\AppRepository\Families\ApplicationData\$($global:LabFamily)\Machine"
            $global:LabKey = "$($global:LabData)\secret\nordlynx-key.own"
            $package | ForEach-Object { "  package: $($_.PackageFullName), status $($_.Status), at $($_.InstallLocation)" }
        } else { '  NO PACKAGE of that name is on the computer' }
    }
    function Lab-Service {
        $service = Get-CimInstance Win32_Service -Filter "Name='smuga-poc'"
        if (-not $service) { return '  the service smuga-poc is NOT REGISTERED' }
        "  the service smuga-poc: $($service.State), start mode $($service.StartMode), account $($service.StartName), process $($service.ProcessId)"
    }
    # Every file under a folder, as SYSTEM sees it.
    function Lab-Files([string] $folder) {
        $said = @(Lab-Run 'cmd.exe' ('/c dir /s /b /a-d "{0}"' -f $folder) 60 'system')
        $names = @($said | Select-Object -Skip 1 | Where-Object { "$_".Trim() -and "$_" -notmatch 'File Not Found|cannot find' } | ForEach-Object { "$_".Replace($folder, '').TrimStart('\') })
        if ($names) { $names -join ', ' } else { "nothing ($($said[0]))" }
    }
    function Lab-Data([string] $when) {
        "  ${when}: beside the program, as SYSTEM sees it, a folder 'data': " + (Lab-Said (Lab-Run 'cmd.exe' ('/c if exist "{0}\data\" (echo THERE) else (echo not there)' -f $global:LabAt) 30 'system' | Select-Object -Skip 1))
        "  ${when}: in the folder Windows keeps for the package's data ($($global:LabData)): " + (Lab-Files $global:LabData)
    }
    function Lab-Log([string] $when, [int] $lines) {
        $said = @(Lab-Run 'cmd.exe' ('/c type "{0}\log\service.log"' -f $global:LabData) 60 'system')
        $text = @($said | Select-Object -Skip 1)
        "  ${when}: the service's log ($($said[0]), $($text.Count) lines); the last ${lines}:"
        $text | Select-Object -Last $lines | ForEach-Object { "      $_" }
    }
    function Lab-Status([string] $when) { "  ${when}: smuga status, as SYSTEM: " + (Lab-Said (Lab-Run (Join-Path $global:LabAt 'smuga.exe') 'status' 30 'system')) }
}

# Two scripts of the lab's own, put in the guest. Neither prints what a
# file holds: only whether it could be read, decrypted, or written to.
$tryRead = @'
param([string] $Path, [switch] $Hash)
try { $bytes = [IO.File]::ReadAllBytes($Path) } catch { "the file could NOT BE READ: $($_.Exception.InnerException.Message)$(if (-not $_.Exception.InnerException) { $_.Exception.Message })"; exit }
Add-Type -AssemblyName System.Security
$with = [Text.Encoding]::ASCII.GetBytes('smuga experiment 007 nordlynx key')
try {
    $plain = [Security.Cryptography.ProtectedData]::Unprotect($bytes, $with, 'CurrentUser')
    $said = "the file was read ($($bytes.Length) bytes) and DECRYPTED: $($plain.Length) bytes"
    if ($Hash) { $said += "; SHA-256 of them " + (([Security.Cryptography.SHA256]::Create().ComputeHash($plain) | ForEach-Object { $_.ToString('x2') }) -join '') }
    $said
} catch { "the file was read ($($bytes.Length) bytes); decrypting it was REFUSED: $($_.Exception.InnerException.Message)$(if (-not $_.Exception.InnerException) { $_.Exception.Message })" }
'@
$tryWrite = @'
param([string] $Path)
try { $file = [IO.File]::Open($Path, 'Open', 'Write'); $file.Close(); $said = 'the file COULD BE OPENED FOR WRITING' } catch { $said = "opening the file for writing was refused: $($_.Exception.Message)" }
$beside = Join-Path (Split-Path $Path) 'put-here-by-the-lab.txt'
try { [IO.File]::WriteAllText($beside, 'x'); Remove-Item $beside -Force; $said += '; a file COULD BE MADE beside it' } catch { $said += "; making a file beside it was refused: $($_.Exception.Message)" }
$said
'@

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
    Guest { "  Windows is up again; the way out is there: $(Lab-Network)"; Lab-Package | Out-Null }
}

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test adds a package to it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    foreach ($file in $files) {
        $path = Join-Path $built $file
        if (-not (Test-Path $path)) { throw "$path is not there (experiments/039-package-as-changed/build.sh)" }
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
    Invoke-Command -Session $script:session { param($read, $write)
        Set-Content -Path "$global:LabDir\try-read.ps1" -Value $read -Encoding Ascii
        Set-Content -Path "$global:LabDir\try-write.ps1" -Value $write -Encoding Ascii
        # Two made-up keys, as Nord writes one: 32 bytes in base64. And
        # one of them in the form the key was kept in until now.
        Add-Type -AssemblyName System.Security
        foreach ($name in 'first', 'second') {
            $bytes = New-Object byte[] 32
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
            Set-Content -Path "$global:LabDir\made-up-key-$name.txt" -Value ([Convert]::ToBase64String($bytes)) -Encoding Ascii
            if ($name -eq 'first') { [IO.File]::WriteAllBytes("$global:LabDir\old-form.dpapi", [Security.Cryptography.ProtectedData]::Protect($bytes, [Text.Encoding]::ASCII.GetBytes('smuga experiment 007 nordlynx key'), 'LocalMachine')) }
        }
    } -ArgumentList $tryRead, $tryWrite

    Step '1. The package is added (version 1.0.0.0)'
    Guest {
        "  Windows $([Environment]::OSVersion.Version.Build); the way out is there: $(Lab-Network)"
        Import-Certificate -FilePath C:\smuga\package\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject)" }
        Lab-Add 'product-1.0.0.0.msix'
        Lab-Package
        Start-Sleep -Seconds 10
        Lab-Service
        Lab-Data 'with the package added'
        Lab-Log 'with the package added' 12
        Lab-Status 'with the package added'
    }

    Step '2. A made-up key is given the service, straight (smuga key --have, as SYSTEM)'
    Guest {
        '  smuga key --have, as SYSTEM: ' + (Lab-Said (Lab-Run (Join-Path $global:LabAt 'smuga.exe') 'key --have' 60 'system' "$global:LabDir\made-up-key-first.txt"))
        Lab-Data 'after the key was given'
        Lab-Log 'after the key was given' 3
        Lab-Status 'after the key was given'
    }

    Step '3. Who can read the key as the service keeps it'
    Guest {
        '  SYSTEM: ' + (Lab-Script 'try-read.ps1' "-Path $global:LabKey" 'system')
        '  an administrator (this session): ' + (Lab-Script 'try-read.ps1' "-Path $global:LabKey" 'session')
        '  for comparison, a file in the form the key was kept in until now (encrypted "to the machine"), in a folder anyone may read:'
        '    an administrator (this session): ' + (Lab-Script 'try-read.ps1' "-Path $global:LabDir\old-form.dpapi" 'session')
    }

    Step '4. Who can change it'
    Guest {
        '  SYSTEM: ' + (Lab-Script 'try-write.ps1' "-Path $global:LabKey" 'system')
        '  an administrator (this session): ' + (Lab-Script 'try-write.ps1' "-Path $global:LabKey" 'session')
    }

    Step '5. The next version is added over it (1.0.1.0)'
    Guest {
        Lab-Add 'product-1.0.1.0.msix'
        Lab-Package
        Start-Sleep -Seconds 10
        Lab-Service
        Lab-Data 'after the update'
        Lab-Log 'after the update' 14
        Lab-Status 'after the update'
        '  the key after the update, read as SYSTEM: ' + (Lab-Script 'try-read.ps1' "-Path $global:LabKey" 'system')
    }

    Step '6. The guest is set to sign its user in by itself, and to raise a program without asking'
    Invoke-Command -Session $script:session { param($word)
        $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        Set-ItemProperty $winlogon AutoAdminLogon '1'
        Set-ItemProperty $winlogon DefaultUserName $env:USERNAME
        Set-ItemProperty $winlogon DefaultDomainName $env:COMPUTERNAME
        Set-ItemProperty $winlogon DefaultPassword $word
        $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        Set-ItemProperty $policy ConsentPromptBehaviorAdmin 0 -Type DWord
        Set-ItemProperty $policy PromptOnSecureDesktop 0 -Type DWord
    } -ArgumentList $cred.GetNetworkCredential().Password
    Say '  set (in the guest''s registry; both go when the guest is put back)'
    Restart-Guest 'to sign the user in at the desktop'

    Step '7. At the desktop'
    Guest {
        $deadline = (Get-Date).AddSeconds(120)
        do { $who = @(quser 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }); if ($who -match 'console') { break }; Start-Sleep -Seconds 5 } while ((Get-Date) -lt $deadline)
        "  at the desktop: " + (($who | Select-Object -Skip 1) -join ' | ' -replace '^$', 'NOBODY')
        $signedIn = Get-Date
        Lab-Service
        $key = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$($global:LabFamily)\smugaTray"
        "  the tray's start at sign-in, as Windows keeps it for this user: " + $(if (Test-Path $key) { "state $((Get-ItemProperty $key).State) (2 is on)" } else { 'no record where it was looked for' })

        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\smuga.exe'
        "  smuga status, by the name to type: " + (Lab-Said (Lab-Run $alias 'status' 40 'desktop'))
        "  reading the service's key, as the user: " + (Lab-Script 'try-read.ps1' "-Path $global:LabKey" 'desktop')
        "  reading the file in the old form, as the user: " + (Lab-Script 'try-read.ps1' "-Path $global:LabDir\old-form.dpapi" 'desktop')
        "  changing the service's key, as the user: " + (Lab-Script 'try-write.ps1' "-Path $global:LabKey" 'desktop')

        "  the key before: " + (Lab-Script 'try-read.ps1' "-Path $global:LabKey -Hash" 'system')
        "  a second made-up key, given by smuga key --have by the name to type, as the user: " + (Lab-Said (Lab-Run $alias 'key --have' 120 'desktop' "$global:LabDir\made-up-key-second.txt"))
        "  the key after: " + (Lab-Script 'try-read.ps1' "-Path $global:LabKey -Hash" 'system')
        "  SHA-256 of the second made-up key: " + (([Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String((Get-Content "$global:LabDir\made-up-key-second.txt" -Raw).Trim())) | ForEach-Object { $_.ToString('x2') }) -join '')
        Lab-Log 'after the second key' 3

        # The tray: was it started at sign-in, given two and a half minutes?
        $seen = $null
        while (-not $seen -and (Get-Date) -lt $signedIn.AddSeconds(150)) {
            $trays = @(Get-Process smuga-tray -ErrorAction SilentlyContinue)
            if ($trays) { $seen = "running $([int]((Get-Date) - $signedIn).TotalSeconds) s after sign-in was seen (session $(($trays | ForEach-Object { $_.SessionId }) -join ', '))" } else { Start-Sleep -Seconds 5 }
        }
        "  the tray, started by Windows at sign-in: " + $(if ($seen) { $seen } else { 'NOT RUNNING 150 s after sign-in was seen' })
        function Trays { $t = @(Get-Process smuga-tray -ErrorAction SilentlyContinue); "$($t.Count) processes" + $(if ($t) { " (session $(($t | ForEach-Object { $_.SessionId }) -join ', '))" }) }
        if (-not $seen) {
            $tray = Join-Path $global:LabAt 'smuga-tray.exe'
            "  the tray asked only whether the service answers (--check), by its full path, as the user: " + (Lab-Said (Lab-Run $tray '--check' 30 'desktop'))
            # By PowerShell, with the exclamation mark of the application's
            # name put together there: on the line the task runs, cmd
            # would take one for the start of a variable's name.
            $start = '-NoProfile -Command "try {{ Start-Process (''shell:AppsFolder\{0}'' + [char]33 + ''Tray'') -ErrorAction Stop; ''asked for'' }} catch {{ ''REFUSED: '' + $_.Exception.Message }}"' -f $global:LabFamily
            "  the tray started from the app list, as the user: " + (Lab-Said (Lab-Run 'powershell.exe' $start 40 'desktop'))
            Start-Sleep -Seconds 10
            "  the tray after that: $(Trays)"
            if (-not (Get-Process smuga-tray -ErrorAction SilentlyContinue)) {
                "  the tray started by its full path, as the user (ended by the lab after 12 s if it stays): " + (Lab-Said (Lab-Run $tray '' 12 'desktop'))
            }
        }
        $log = Join-Path $env:LOCALAPPDATA 'smuga\tray.log'
        $inside = Join-Path $env:LOCALAPPDATA "Packages\$($global:LabFamily)\LocalCache\Local\smuga\tray.log"
        foreach ($where in $log, $inside) { if (Test-Path $where) { "  the tray's own log ($where), its last lines:"; Get-Content $where -Tail 8 | ForEach-Object { "      $_" } } else { "  the tray's own log is not at $where" } }
        "  what Windows wrote down that names the tray or the package, since sign-in:"
        $found = 0
        foreach ($name in 'Application', 'Microsoft-Windows-AppModel-Runtime/Admin', 'Microsoft-Windows-TWinUI/Operational', 'Microsoft-Windows-AppXDeploymentServer/Operational') {
            try {
                Get-WinEvent -FilterHashtable @{ LogName = $name; StartTime = $signedIn.AddSeconds(-30) } -ErrorAction Stop | Where-Object { $_.Message -match 'smuga-tray|SmugaPackageLab' } | Select-Object -First 6 | ForEach-Object {
                    $found++
                    "      [$name, $($_.ProviderName) $($_.Id), $($_.LevelDisplayName)] " + (("$($_.Message)" -replace '\s+', ' ').Substring(0, [Math]::Min(420, ("$($_.Message)" -replace '\s+', ' ').Length)))
                }
            } catch { if ("$($_.Exception.Message)" -notmatch 'No events were found') { "      ($name could not be read: $($_.Exception.Message))" } }
        }
        if (-not $found) { '      nothing' }
    }

    Step '8. The package is removed'
    Guest {
        $data = $global:LabData
        $package = @(Get-AppxPackage -AllUsers -Name $global:LabName -ErrorAction SilentlyContinue)[0]
        if ($package) {
            try { Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop; '  Remove-AppxPackage: done' }
            catch { '  Remove-AppxPackage: FAILED: ' + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | ') }
        } else { '  there was no package to remove' }
        Start-Sleep -Seconds 5
        Lab-Service
        "  the folder Windows kept for the package's data, as SYSTEM sees it now: " + (Lab-Said (Lab-Run 'cmd.exe' ('/c if exist "{0}\" (echo STILL THERE) else (echo gone)' -f $data) 30 'system' | Select-Object -Skip 1))
        "  what is under it: " + (Lab-Files $data)
        "  the tray, still running: $(@(Get-Process smuga-tray -ErrorAction SilentlyContinue).Count) processes"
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
