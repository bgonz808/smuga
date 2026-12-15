# Experiment 042 in the clean virtual machine: the product's own
# package, and the three things an administrator asks of it by the
# command-line program since 2026-12-08, each through to what Windows
# then shows.
#
#   A. WireGuard's driver. The service is given a made-up key and asked
#      to connect (the library makes its adapter, installing the driver
#      first if it must); disconnected; `smuga remove-driver`; asked to
#      connect again; and `smuga remove-driver` once more while the
#      adapter is there. After every step: the driver as Windows has it
#      (its packages in the driver store, its file, its entry among the
#      services, the WireGuard devices), and by the service's own clock
#      how long the adapter took to make.
#   B. A setting. `smuga option` sets one line of the service's options,
#      in the folder Windows keeps for the package's data, where an
#      administrator cannot write; takes it out again; and is refused
#      what is not a setting. The file is read after each.
#   D0, D1. No key at all, as on a computer where smuga has just been
#      installed, and the service is asked to connect: is anything held,
#      and is a connection out still made. D0 with the package kept in
#      built/before (from before the service refused such a request), D1
#      with the present one. The two together show that the test can
#      tell the difference.
#   E0, E1. An update. The package kept in built/before is added and
#      given a made-up key. E0: it is left idle, as on a computer where
#      smuga is installed and nothing is asked of it. E1: it is asked to
#      connect, so that it holds.
#      Then the present package is put over it: first as it comes, then,
#      if Windows refuses, with Windows told it may close what is
#      running. At once after, and twenty seconds on: our rules, a
#      connection out, the service, and how the old service ended by its
#      own log (asked to stop, or not).
#   F. An update as a package's own updater makes it. The package kept
#      in built/before is added from its file, given a made-up key and
#      left idle. The present one is put on a web server in the guest
#      (experiment 033's, which writes down which bytes are asked for)
#      with an App Installer file that names it, and added by that
#      file's address. Then: how much of the package Windows fetched,
#      and the service, our rules and a connection out.
#   G. The kill switch as it comes, which since decision 0017 is off.
#      The present package, a made-up key, and the service asked to
#      connect with nothing else set: are there rules, and is a
#      connection out made while it tries. Then the kill switch is
#      turned on while it tries, and off again.
#   C. The way out. The service holds (asked to connect, with a made-up
#      key), is ended by force, and `smuga unblock` is run: is a
#      connection out then made, and are our rules gone.
#
# -Runs names the ones to do, with commas (all of them if not given).
#
# How the adapter and the block are had without an account: the service
# is given a made-up key (32 random bytes, nobody's) and asked to
# connect. It holds from the request, makes its adapter, and no tunnel
# comes of it: a server does not answer a key it does not know.
#
# Each command is run as SYSTEM, which the service's administrators'
# pipe lets in as it does an elevated administrator. Windows' own
# question (may this run as an administrator?) is not met here: that
# `smuga unblock` waits for its answer is for a person to try.
#
# The package is experiment 040's (../040-block-after-removal/build.sh),
# which is the product's own, signed for the test machine.
#
# Elevated, on the host. The guest is put back as it was after each run
# (a checkpoint taken before the first and removed after the last).
# Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-commands-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# Give every path in full: the elevated window does not start in the
# folder it was asked from.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-commands-lab',
    [string] $Runs = 'A,B,C,D0,D1,E0,E1,F,G'
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell looks for its modules in the folders PSModulePath
# names. Started from a shell that was itself started under PowerShell 7
# (Git Bash in a PowerShell 7 terminal, say), it is handed PowerShell
# 7's folders, finds that one's Microsoft.PowerShell.Security first, and
# cannot load it: the run of 2026-12-14 ended at ConvertTo-SecureString,
# before the virtual machine was touched. So its own folders are named
# here, whatever was handed on.
if ($PSVersionTable.PSEdition -ne 'Core') {
    $env:PSModulePath = @(
        (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules'),
        (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'),
        (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules')
    ) -join ';'
}
Start-Transcript -Path $Log -Force | Out-Null
$script:guestName = $null
$built = Join-Path $Repo 'experiments\040-block-after-removal\built'
$files = 'smuga.msix', 'lab.cer'
# The packages' versions: the present one's, and that of the one kept
# from an earlier commit, if there is one.
$versions = @($built, (Join-Path $built 'before') | ForEach-Object { Join-Path $_ 'version.txt' } | Where-Object { Test-Path $_ } | ForEach-Object { (Get-Content $_ -Raw).Trim() } | Where-Object { $_ })
function Mask([string] $text) {
    # Addresses (not the packages' versions, which are written the same
    # way), Nord's servers by name, and the guest's own name.
    $spare = if ($versions) { '(?!(?:' + (($versions | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\b)' } else { '' }
    $text = [regex]::Replace($text, '\b' + $spare + '\d{1,3}(?:\.\d{1,3}){3}\b', '<address>')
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

# What the guest needs to know how to do. Defined again in each new
# session (a restart ends the session).
$library = {
    $global:LabDir = 'C:\smuga\lab'
    $global:LabName = 'smuga'
    New-Item -ItemType Directory -Force $global:LabDir | Out-Null
    # Each session counts its own runs, under a name of its own: after a
    # restart the count begins again, and files left by the runs before
    # it must not be taken for a new run's.
    $global:LabRuns = 0
    $global:LabSession = (Get-Date).ToString('HHmmss')

    # A program run to its end or to a time limit: "exit: N" and what it
    # said. As this session, or as SYSTEM by a task. `$In`: a file it
    # reads as if typed. Each run writes to files of its own; one that
    # outlives its time limit is ended (ours only: programs named
    # smuga..., and never the service).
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
        # Started on battery power too: by default Windows will not start a
        # task then, and a guest can be told its host is on battery (every
        # command timed out for that reason, 2026-12-07).
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName 'smuga-lab' -Action $action -User 'SYSTEM' -RunLevel Highest -Settings $settings -Force | Out-Null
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

    # One try at a connection out, to an address on the internet, by
    # this session's own PowerShell (a program the rules let through
    # nowhere).
    function Lab-Try {
        $client = New-Object Net.Sockets.TcpClient
        try { $client.ConnectAsync('1.1.1.1', 443).Wait(4000) -and $client.Connected } catch { $false } finally { $client.Close() }
    }
    # The same, and what it comes to. With `$wait`: tried for that many
    # seconds before "not made" is said (after a restart, a network
    # takes its time).
    function Lab-Out([string] $when, [int] $wait = 0) {
        $deadline = (Get-Date).AddSeconds($wait)
        $made = Lab-Try
        while (-not $made -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3; $made = Lab-Try }
        $has = [bool](Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })
        "  ${when}: a connection out: " + $(if ($made) { 'MADE' } else { 'not made' + $(if ($wait) { " (tried for $wait s)" }) }) + "; the guest has an address: $has"
    }
    # Our provider and our rules, as Windows lists them. Ours are the
    # ones that carry our provider's key (crates/shared/wfp_engine.rs).
    function Lab-Rules([string] $when) {
        $file = Join-Path $global:LabDir 'wfp-state.xml'
        Remove-Item $file -Force -ErrorAction SilentlyContinue
        $null = & netsh.exe wfp show state "file=$file" 2>&1
        if (-not (Test-Path $file)) { "  ${when}: Windows' list of firewall rules COULD NOT BE HAD"; return }
        # netsh writes several documents into the one file (taken for
        # one, 2026-12-07, and so not read): they are read together,
        # under a root of the lab's own.
        try { $xml = New-Object xml; $xml.LoadXml('<all>' + ([IO.File]::ReadAllText($file) -replace '<\?xml[^>]*\?>', '') + '</all>') } catch { "  ${when}: Windows' list of firewall rules could not be read: $($_.Exception.Message)"; return }
        $ours = '{7d0c3a52-91b4-4e0e-a3a8-5d1f6b2c0018}'
        $items = @($xml.SelectNodes("//*[local-name()='providerKey']") | Where-Object { $_.InnerText.Trim() -ieq $ours } | ForEach-Object { $_.ParentNode })
        $marks = { param($item) $m = @($item.SelectNodes("*[local-name()='flags']/*") | ForEach-Object { $_.InnerText.Trim() } | Where-Object { $_ }); if ($m) { $m -join '+' } else { 'nothing' } }
        $filters = @($items | Where-Object { $_.SelectSingleNode("*[local-name()='filterId']") })
        $provider = @($items | Where-Object { -not $_.SelectSingleNode("*[local-name()='filterId']") -and -not $_.SelectSingleNode("*[local-name()='subLayerKey']") })
        if ($provider) {
            $name = "$($provider[0].SelectSingleNode("*[local-name()='serviceName']").InnerText)".Trim()
            "  ${when}: our provider: there, " + $(if ($name) { "in the name of the service $name" } else { "in no service's name" }) + "; marked $(& $marks $provider[0])"
        } else { "  ${when}: our provider: not there" }
        if ($filters) {
            $kinds = @($filters | Group-Object { & $marks $_ } | ForEach-Object { "$($_.Count) marked $($_.Name)" })
            "  ${when}: our rules: $($filters.Count) ($($kinds -join '; '))"
        } else { "  ${when}: our rules: none" }
        Remove-Item $file -Force -ErrorAction SilentlyContinue
    }
    function Lab-Add([string] $file) {
        try { Add-AppxPackage -Path "C:\smuga\package\$file" -ErrorAction Stop; "  Add-AppxPackage ($file): done" }
        catch { "  Add-AppxPackage ($file): FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 6) -join ' | ') }
    }
    # A newer package put over the one that is there. `$force`: Windows is
    # told it may close what of the package is running. Says whether it
    # was done; the first two lines of Windows' reason if it was not.
    function Lab-Update([string] $file, [bool] $force) {
        $how = if ($force) { 'Add-AppxPackage -ForceApplicationShutdown' } else { 'Add-AppxPackage' }
        try {
            if ($force) { Add-AppxPackage -Path "C:\smuga\package\$file" -ForceApplicationShutdown -ErrorAction Stop } else { Add-AppxPackage -Path "C:\smuga\package\$file" -ErrorAction Stop }
            "  $how ($file): done"; $true
        }
        catch { "  $how ($file): FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' | '); $false }
    }
    # Says what is there, and keeps where: the package's folder, its
    # family name, and the folder Windows keeps for its data.
    function Lab-Package {
        $package = @(Get-AppxPackage -AllUsers -Name $global:LabName -ErrorAction SilentlyContinue)
        if ($package) {
            $global:LabAt = $package[0].InstallLocation
            $global:LabFamily = $package[0].PackageFamilyName
            $global:LabData = "$env:ProgramData\Microsoft\Windows\AppRepository\Families\ApplicationData\$($global:LabFamily)\Machine"
            $package | ForEach-Object { "  package: $($_.PackageFullName), status $($_.Status)" }
        } else { '  NO PACKAGE of that name is on the computer' }
    }
    function Lab-Service {
        $service = Get-CimInstance Win32_Service -Filter "Name='smuga-poc'"
        if (-not $service) { return '  the service smuga-poc is NOT REGISTERED' }
        "  the service smuga-poc: $($service.State), start mode $($service.StartMode), account $($service.StartName), process $($service.ProcessId)"
    }
    # The service's log, read as SYSTEM: only what it says of the kill
    # switch, of taking up after an earlier run, of its key and of its
    # installation. (Which server it tried is not what is asked here.)
    function Lab-Lines([string] $when, [int] $last = 8) {
        $said = @(Lab-Run 'cmd.exe' ('/c type "{0}\log\service.log"' -f $global:LabData) 60 'system')
        $text = @($said | Select-Object -Skip 1 | Where-Object { "$_" -match ' (kill-switch|resume|installation|key|user|asked): | attempt \d+ given up ' })
        "  ${when}: the service's log ($($said[0])), of the kill switch, its key and taking up again; the last ${last} of $($text.Count):"
        $text | Select-Object -Last $last | ForEach-Object { "      $_" }
    }
    function Lab-Cli([string] $arguments, [int] $seconds = 30) { Lab-Run (Join-Path $global:LabAt 'smuga.exe') $arguments $seconds 'system' }
    # By the service's own clock: from its line that says it was asked to
    # disconnect to its line that says the rules were released.
    function Lab-Took {
        $said = @(Lab-Run 'cmd.exe' ('/c type "{0}\log\service.log"' -f $global:LabData) 60 'system' | Select-Object -Skip 1)
        $asked = @($said | Where-Object { "$_" -match ' asked: to disconnect' }) | Select-Object -Last 1
        if (-not $asked) { return "  by the service's own clock: it has no line for when it was asked (a version before that line was written)" }
        $after = $false
        $released = $null
        foreach ($line in $said) { if ($line -eq $asked) { $after = $true; continue }; if ($after -and "$line" -match ' kill-switch: released') { $released = $line; break } }
        if (-not $released) { return "  by the service's own clock: asked, and no release after it yet" }
        $stamp = { param($l) if ("$l" -match 'utc=(\S+)') { [datetime]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) } }
        "  by the service's own clock: from asked to released, $([int]((& $stamp $released) - (& $stamp $asked)).TotalMilliseconds) ms"
    }
    function Lab-Status([string] $when) { "  ${when}: smuga status, as SYSTEM: " + (Lab-Said (Lab-Cli 'status')) }
    # WireGuard's driver, as Windows has it: the packages in its driver
    # store that came as wireguard.inf, the driver's file, its entry
    # among the services, and the WireGuard devices (those there now,
    # and those Windows only remembers).
    function Lab-Driver([string] $when) {
        $listed = @(& pnputil.exe /enum-drivers 2>&1)
        $packages = @($listed | Where-Object { "$_" -match ':\s*wireguard\.inf\s*$' }).Count
        $file = Test-Path "$env:SystemRoot\System32\drivers\wireguard.sys"
        $entry = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\WireGuard'
        $devices = @(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'SWD\WIREGUARD\*' -or $_.InstanceId -like 'ROOT\WIREGUARD\*' })
        $there = @($devices | Where-Object { $_.Present }).Count
        "  ${when}: WireGuard's driver: $packages package(s) in Windows' driver store; wireguard.sys there: $file; listed among the services: $entry; WireGuard devices: $there there, $($devices.Count - $there) only remembered"
    }
    # By the service's own clock: its last pair of lines for making the
    # adapter, and the time between them.
    function Lab-Adapter([string] $when) {
        $said = @(Lab-Run 'cmd.exe' ('/c type "{0}\log\service.log"' -f $global:LabData) 60 'system' | Select-Object -Skip 1)
        $stamp = { param($l) if ("$l" -match 'utc=(\S+)') { [datetime]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) } }
        $making = @($said | Where-Object { "$_" -match ' adapter: conn=\d+ making ' }) | Select-Object -Last 1
        if (-not $making) { return "  ${when}: the service has no line for making an adapter" }
        $after = $false
        $made = $null
        foreach ($line in $said) { if ($line -eq $making) { $after = $true; continue }; if ($after -and "$line" -match ' adapter: conn=\d+ created ') { $made = $line; break } }
        if (-not $made) { return "  ${when}: by the service's own clock: it began to make an adapter, and has no line for one made" }
        "  ${when}: by the service's own clock: the adapter took $([int]((& $stamp $made) - (& $stamp $making)).TotalMilliseconds) ms to make"
    }
    # The service's log, read as SYSTEM: only what it says of the driver,
    # of a setting and of what it refused.
    function Lab-Asked([string] $when, [int] $last = 6) {
        $said = @(Lab-Run 'cmd.exe' ('/c type "{0}\log\service.log"' -f $global:LabData) 60 'system')
        $text = @($said | Select-Object -Skip 1 | Where-Object { "$_" -match ' (driver|option|refused): ' })
        "  ${when}: the service's log ($($said[0])), of the driver, a setting and what it refused; the last ${last} of $($text.Count):"
        $text | Select-Object -Last $last | ForEach-Object { "      $_" }
    }
    # The service's options, read as SYSTEM.
    function Lab-Options([string] $when) {
        $said = @(Lab-Run 'cmd.exe' ('/c if exist "{0}\options" (type "{0}\options") else (echo [there is no such file])' -f $global:LabData) 60 'system')
        "  ${when}: the options file ($($said[0])): " + $(if ($said.Count -gt 1) { Lab-Said ($said | Select-Object -Skip 1) } else { '[empty]' })
    }
    function Lab-Ask([string] $arguments, [int] $seconds = 40) { "  smuga $arguments, as SYSTEM: " + (Lab-Said (Lab-Cli $arguments $seconds)) }
    # What the program says back to "connect" names a place, so only
    # how it ended is kept. No tunnel will come: it is not waited for.
    function Lab-Connect { '  smuga connect fastest --no-wait, as SYSTEM: ' + (Lab-Cli 'connect fastest --no-wait' 20 | Select-Object -First 1); Start-Sleep -Seconds 12 }
    function Lab-Disconnect { '  smuga disconnect, as SYSTEM: ' + (Lab-Cli 'disconnect' 40 | Select-Object -First 1); Start-Sleep -Seconds 4 }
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
function Restart-Guest {
    Step 'Windows is restarted'
    try { Invoke-Command -Session $script:session { Restart-Computer -Force } } catch { }
    Remove-PSSession $script:session -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 25
    Open-Guest
    Guest { '  Windows is up again'; Lab-Package }
    Start-Sleep -Seconds 20
}
function Back-To-Checkpoint {
    if ($script:session) { Remove-PSSession $script:session -ErrorAction SilentlyContinue; $script:session = $null }
    if ((Get-VM $VmName).State -ne 'Off') { Stop-VM -Name $VmName -TurnOff -Force }
    Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
}

# One run: the package is added and the service given a made-up key,
# then what the run is for.
function Run([string] $label, [string] $what, [string] $from = '', [bool] $withKey = $true) {
    Step "Run ${label}: $what"
    Start-VM $VmName
    Open-Guest
    Invoke-Command -Session $script:session { New-Item -ItemType Directory -Force C:\smuga\package | Out-Null }
    foreach ($file in $files) { Copy-Item -ToSession $script:session -Path (Join-Path (Join-Path $built $from) $file) -Destination 'C:\smuga\package\' }
    # For a run that puts the present package over an earlier one: the
    # present one beside it, under names of its own, with its certificate
    # (each package is signed by a certificate made for it alone).
    if ($label -like 'E*' -or $label -eq 'F') {
        Copy-Item -ToSession $script:session -Path (Join-Path $built 'smuga.msix') -Destination 'C:\smuga\package\newer.msix'
        Copy-Item -ToSession $script:session -Path (Join-Path $built 'lab.cer') -Destination 'C:\smuga\package\newer.cer'
    }
    # For the update fetched from an address: experiment 033's web
    # server, which writes down which bytes of a file were asked for.
    if ($label -eq 'F') {
        Copy-Item -ToSession $script:session -Path (Join-Path $Repo 'experiments\033-msix-service\scripts\guest-web-server.ps1') -Destination 'C:\smuga\lab\'
    }
    Invoke-Command -Session $script:session {
        # A made-up key, as Nord writes one: 32 bytes in base64.
        $bytes = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        Set-Content -Path "$global:LabDir\made-up-key.txt" -Value ([Convert]::ToBase64String($bytes)) -Encoding Ascii
    }

    Step "Run ${label}: the package is added$(if ($withKey) { ', and the service given a made-up key' } else { ', and the service given no key' })"
    Guest { param($withKey)
        "  Windows $([Environment]::OSVersion.Version.Build)"
        Lab-Driver 'before the package is added'
        Import-Certificate -FilePath C:\smuga\package\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject)" }
        Lab-Add 'smuga.msix'
        Lab-Package
        Start-Sleep -Seconds 10
        Lab-Service
        # The key is read from a file, as if typed.
        if ($withKey) { '  smuga key --have, as SYSTEM: ' + (Lab-Said (Lab-Run (Join-Path $global:LabAt 'smuga.exe') 'key --have' 60 'system' "$global:LabDir\made-up-key.txt")) }
        Lab-Status $(if ($withKey) { 'with the key' } else { 'with no key' })
        Lab-Out 'before anything is asked' 60
    } $withKey

    if ($label -eq 'A') {
        Step 'Run A: the driver asked away before anything has connected'
        Guest {
            Lab-Driver 'the package added, nothing asked'
            Lab-Ask 'remove-driver'
            Lab-Driver 'after remove-driver'
        }
        Step 'Run A: the service is asked to connect, the first time'
        Guest {
            Lab-Connect
            Lab-Adapter 'the first connection'
            Lab-Driver 'while its adapter is there'
            Lab-Ask 'remove-driver'
            Lab-Driver 'after remove-driver, asked while the adapter is there'
        }
        Step 'Run A: disconnected, and the driver asked away'
        Guest {
            Lab-Disconnect
            Lab-Driver 'disconnected'
            Lab-Ask 'remove-driver'
            Lab-Driver 'after remove-driver'
            Lab-Out 'after remove-driver' 30
        }
        Step 'Run A: asked to connect again, the driver gone'
        Guest {
            Lab-Connect
            Lab-Adapter 'the connection after the driver was removed'
            Lab-Driver 'while its adapter is there'
            Lab-Disconnect
            Lab-Driver 'disconnected, the driver left this time'
        }
        Step 'Run A: asked to connect once more, the driver there'
        Guest {
            Lab-Connect
            Lab-Adapter 'a connection with the driver already there'
            Lab-Disconnect
            Lab-Asked 'at the end' 8
            Lab-Status 'at the end'
        }
    }

    if ($label -eq 'B') {
        Step 'Run B: the settings, and one set'
        Guest {
            Lab-Options 'as installed'
            Lab-Ask 'option'
            Lab-Ask 'option block_outlives_service=1'
            Lab-Options 'after one was set'
            Lab-Ask 'option post_quantum=0'
            Lab-Options 'after a second'
            Lab-Ask 'option block_outlives_service='
            Lab-Options 'after the first was taken out'
        }
        Step 'Run B: what is not a setting'
        Guest {
            Lab-Ask 'option anything=1'
            Lab-Ask 'option post_quantum=2'
            Lab-Ask 'option log_readers=users'
            Lab-Options 'after three that are refused'
        }
        Step 'Run B: a resolver of our own, set and taken out'
        Guest {
            Lab-Ask 'option dns_over_https=9.9.9.9,149.112.112.112 https://dns.quad9.net/dns-query'
            Lab-Options 'with it'
            Lab-Status 'with it'
            Lab-Ask 'option dns_over_https=192.168.1.1 https://dns.example/dns-query'
            Lab-Ask 'option dns_over_https='
            Lab-Options 'with it taken out'
        }
        Step 'Run B: the same file, written to directly by an administrator'
        Guest {
            # This session is an administrator's, with all of its rights.
            try { Add-Content -Path "$global:LabData\options" -Value 'post_quantum=1' -ErrorAction Stop; '  written directly: YES' } catch { '  written directly: refused (' + (($_.Exception.Message -split "`n")[0]).Trim() + ')' }
            Lab-Options 'at the end'
            Lab-Asked 'at the end' 12
        }
    }

    if ($label -like 'E*') {
        if ($label -eq 'E0') {
            # As on a computer where smuga is installed and idle: nothing
            # asked of it, nothing held.
            Step "Run ${label}: the service is left idle"
            Guest {
                Lab-Rules 'idle'
                Lab-Out 'idle'
                Lab-Status 'idle'
            }
        } else {
            Step "Run ${label}: the service is asked to connect, and holds"
            Guest {
                Lab-Ask 'kill-switch on'
                Lab-Connect
                Lab-Rules 'holding'
                Lab-Out 'holding'
                Lab-Status 'holding'
            }
        }
        Step "Run ${label}: the newer package is put over it, Windows not told it may close anything"
        Invoke-Command -Session $script:session {
            Import-Certificate -FilePath C:\smuga\package\newer.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject), thumbprint $($_.Thumbprint.Substring(0, 8))" }
            $out = @(Lab-Update 'newer.msix' $false)
            $out | Where-Object { $_ -is [string] }
            $global:LabUpdated = [bool]($out | Where-Object { $_ -is [bool] } | Select-Object -Last 1)
        } | ForEach-Object { Say $_ }
        Guest {
            Lab-Package
            Lab-Service
            Lab-Rules 'after the first try'
            Lab-Out 'after the first try'
            if (-not $global:LabUpdated) {
                '  so, with Windows told it may close what is running:'
                $out = @(Lab-Update 'newer.msix' $true)
                $out | Where-Object { $_ -is [string] }
                $global:LabUpdated = [bool]($out | Where-Object { $_ -is [bool] } | Select-Object -Last 1)
                Lab-Package
            }
        }
        Step "Run ${label}: at once after the newer package is there"
        Guest {
            Lab-Service
            Lab-Rules 'at once'
            Lab-Out 'at once'
            Lab-Status 'at once'
        }
        Step "Run ${label}: twenty seconds on"
        Guest {
            Start-Sleep -Seconds 20
            Lab-Service
            Lab-Rules 'twenty seconds on'
            Lab-Out 'twenty seconds on'
            Lab-Status 'twenty seconds on'
            # How the old service ended and what the new one made of it:
            # "user: quit" is an orderly stop; "resume" is taking up
            # after a run that ended without one.
            Lab-Lines 'twenty seconds on' 14
            Lab-Disconnect
            Lab-Rules 'after disconnect'
            Lab-Out 'after disconnect' 30
        }
    }

    if ($label -eq 'G') {
        Step 'Run G: as it comes, the kill switch not turned on, the service is asked to connect'
        Guest {
            Lab-Ask 'kill-switch'
            Lab-Connect
            Lab-Rules 'while it tries'
            Lab-Out 'while it tries'
            Lab-Status 'while it tries'
            Lab-Lines 'while it tries' 8
        }
        Step 'Run G: the kill switch turned on while it tries, and off again'
        Guest {
            Lab-Ask 'kill-switch on'
            Start-Sleep -Seconds 3
            Lab-Rules 'turned on'
            Lab-Out 'turned on'
            Lab-Status 'turned on'
            Lab-Ask 'kill-switch off'
            Start-Sleep -Seconds 3
            Lab-Rules 'turned off again'
            Lab-Out 'turned off again'
            Lab-Disconnect
            Lab-Rules 'after disconnect'
            Lab-Out 'after disconnect' 30
        }
    }

    if ($label -eq 'F') {
        $newer = (Get-Content (Join-Path $built 'version.txt') -Raw).Trim()
        Step 'Run F: the service is left idle, and the newer package is offered at an address by an App Installer file'
        Guest { param($newer)
            Lab-Rules 'idle'
            Lab-Out 'idle'
            Lab-Status 'idle'
            Import-Certificate -FilePath C:\smuga\package\newer.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject), thumbprint $($_.Thumbprint.Substring(0, 8))" }
            New-Item -ItemType Directory -Force C:\smuga\www | Out-Null
            Copy-Item C:\smuga\package\newer.msix C:\smuga\www\smuga.msix
            # What a package's own updater reads: where the newest package
            # is, and which version it is.
            $installer = '<?xml version="1.0" encoding="utf-8"?><AppInstaller xmlns="http://schemas.microsoft.com/appx/appinstaller/2018" Version="' + $newer + '" Uri="http://127.0.0.1:8099/smuga.appinstaller"><MainPackage Name="smuga" Publisher="CN=smuga msix lab" Version="' + $newer + '" ProcessorArchitecture="x64" Uri="http://127.0.0.1:8099/smuga.msix" /><UpdateSettings><OnLaunch HoursBetweenUpdateChecks="0" /></UpdateSettings></AppInstaller>'
            Set-Content -Path C:\smuga\www\smuga.appinstaller -Value $installer -Encoding UTF8
            Remove-Item C:\smuga\www.log -Force -ErrorAction SilentlyContinue
            Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\smuga\lab\guest-web-server.ps1', '-Root', 'C:\smuga\www', '-LogFile', 'C:\smuga\www.log' -WindowStyle Hidden
            $deadline = (Get-Date).AddSeconds(30)
            while (-not (Test-Path C:\smuga\www.log) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            "  the web server in the guest is listening: " + (Test-Path C:\smuga\www.log)
            $size = (Get-Item C:\smuga\www\smuga.msix).Length
            "  the newer package ($newer) is $size bytes"
            $done = $false
            foreach ($force in $false, $true) {
                $how = 'Add-AppxPackage -AppInstallerFile' + $(if ($force) { ' -ForceApplicationShutdown' } else { '' })
                try {
                    if ($force) { Add-AppxPackage -AppInstallerFile 'http://127.0.0.1:8099/smuga.appinstaller' -ForceApplicationShutdown -ErrorAction Stop } else { Add-AppxPackage -AppInstallerFile 'http://127.0.0.1:8099/smuga.appinstaller' -ErrorAction Stop }
                    "  $how`: done"; $done = $true
                } catch { "  $how`: FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' | ') }
                if ($done) { break }
            }
            Start-Sleep -Seconds 8
            Lab-Package
            Lab-Service
            Lab-Rules 'after the update'
            Lab-Out 'after the update'
            Lab-Status 'after the update'
            # What Windows asked the server for.
            $asked = @(Get-Content C:\smuga\www.log -ErrorAction SilentlyContinue | Select-Object -Skip 1)
            "  asked of the web server, $($asked.Count) requests:"
            $asked | ForEach-Object { "      $_" }
            $sent = 0
            foreach ($line in $asked) { if ("$line" -match '^GET smuga\.msix .* sent=(\d+) ') { $sent += [int64]$Matches[1] } }
            "  of the package's $size bytes, sent: $sent ($([math]::Round(100 * $sent / $size))%)"
            Lab-Lines 'after the update' 8
            try { $null = Invoke-WebRequest -Uri 'http://127.0.0.1:8099/stop' -UseBasicParsing -TimeoutSec 5 } catch { }
        } $newer
    }

    if ($label -like 'D*') {
        Step "Run ${label}: with no key, the service is asked to connect"
        Guest {
            # The kill switch is off as it comes (decision 0017): on, for
            # this is about what it would hold. A package from before the
            # command existed says so and has it on already.
            Lab-Ask 'kill-switch on'
            Lab-Rules 'before'
            '  smuga connect fastest --no-wait, as SYSTEM: ' + (Lab-Said (Lab-Cli 'connect fastest --no-wait' 20))
            Start-Sleep -Seconds 8
            Lab-Rules 'after connect was asked'
            Lab-Out 'after connect was asked'
            Lab-Status 'after connect was asked'
            Lab-Lines 'after connect was asked' 8
            Lab-Asked 'after connect was asked' 4
            '  smuga disconnect, as SYSTEM: ' + (Lab-Cli 'disconnect' 40 | Select-Object -First 1)
            Start-Sleep -Seconds 3
            Lab-Rules 'after disconnect'
            Lab-Out 'after disconnect' 30
        }
    }

    if ($label -eq 'C') {
        Step 'Run C: the service is asked to connect, and holds'
        Guest {
            Lab-Ask 'kill-switch on'
            Lab-Connect
            Lab-Rules 'holding'
            Lab-Out 'holding'
        }
        Step 'Run C: the service is ended by force'
        Guest {
            '  taskkill /f, as SYSTEM: ' + (Lab-Said (Lab-Run 'taskkill.exe' '/f /im smuga-service.exe' 30 'system'))
            Start-Sleep -Seconds 3
            Lab-Service
            Lab-Rules 'the service ended'
            Lab-Out 'the service ended'
        }
        Step 'Run C: smuga unblock'
        Guest {
            Lab-Ask 'unblock' 60
            Lab-Service
            Lab-Rules 'after unblock'
            Lab-Out 'after unblock' 30
        }
        Restart-Guest
        Step 'Run C: after the restart: what the service made of what it had been asked, and the ordinary way out'
        Guest {
            Lab-Service
            Lab-Rules 'after the restart'
            Lab-Out 'after the restart' 90
            Lab-Lines 'after the restart' 10
            Lab-Status 'after the restart'
            Lab-Disconnect
            Lab-Rules 'after disconnect'
            Lab-Out 'after disconnect' 30
        }
    }
}

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test adds a package to it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    $all = @(
        @{ Label = 'A'; What = "WireGuard's driver: asked away, installed again by the next connection, and left while an adapter is there" },
        @{ Label = 'B'; What = 'a setting set and taken out by smuga option, where only the service can write' },
        @{ Label = 'C'; What = 'the service ended by force while it holds, and smuga unblock' },
        @{ Label = 'D0'; What = 'no key, and asked to connect: the package from before the service refused that (built\before)'; From = 'before'; NoKey = $true },
        @{ Label = 'D1'; What = 'no key, and asked to connect: the present package'; NoKey = $true },
        @{ Label = 'E0'; What = 'the present package put over the one before it while that one is idle, with a key and nothing asked of it'; From = 'before' },
        @{ Label = 'E1'; What = 'the present package put over the one before it while that one holds: what becomes of the block, and of what it was asked'; From = 'before' },
        @{ Label = 'F'; What = 'the present package fetched over the one before it from an address, by an App Installer file: what is asked of the server, and what becomes of the service'; From = 'before' },
        @{ Label = 'G'; What = 'the kill switch as it comes (off): asked to connect, is anything held; then turned on, and off again' }
    )
    # (Not kept under the name $runs: to PowerShell that is the
    # parameter -Runs, which is text; 2026-12-07.)
    $asked = @($Runs -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $unknown = @($asked | Where-Object { $_ -notin $all.Label })
    if ($unknown) { throw "no run is named $($unknown -join ', '): there are $($all.Label -join ', ')" }
    $todo = @($all | Where-Object { $_.Label -in $asked })
    Say "  the runs: $(($todo | ForEach-Object { $_.Label }) -join ', ')"
    foreach ($from in @($todo | ForEach-Object { "$($_.From)" } | Select-Object -Unique)) { foreach ($file in $files + 'version.txt') {
        $path = Join-Path (Join-Path $built $from) $file
        if (-not (Test-Path $path)) { throw "$path is not there (experiments/040-block-after-removal/build.sh)" }
        if ($file -eq 'version.txt') { Say ("  {0}: version {1}" -f $(if ($from) { "the package kept in built\$from" } else { 'the present package' }), (Get-Content $path -Raw).Trim()) }
        else { Say ("  {0}{1}: {2} bytes, SHA-256 {3}" -f $(if ($from) { "$from\" } else { '' }), $file, (Get-Item $path).Length, (Get-FileHash $path -Algorithm SHA256).Hash.ToLower()) }
    } }
    if (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue) { throw "a checkpoint named '$Checkpoint' is already there: an earlier run did not finish putting the guest back. Look at it before running again." }
    Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
    $deadline = (Get-Date).AddSeconds(90)
    while (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw "the checkpoint '$Checkpoint' was asked for and is not there after 90 s" }
        Start-Sleep -Seconds 2
    }
    $checkpointed = $true

    $ended = 0
    foreach ($run in $todo) {
        try { Run $run.Label $run.What "$($run.From)" (-not [bool] $run.NoKey); $ended++ }
        catch { Say "`nRun $($run.Label) FAILED: $($_.Exception.Message)"; Say $_.ScriptStackTrace }
        Step "Run $($run.Label): the virtual machine is put back"
        Back-To-Checkpoint
        Say "  the virtual machine is $((Get-VM $VmName).State), as at '$Checkpoint'"
    }
    Say "`nRAN TO THE END ($ended of $($todo.Count) runs without a failure of the lab's own)"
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
