# Experiment 040 in the clean virtual machine: the product's own package,
# its kill switch holding, and what becomes of the block when the
# product is no longer there. Four runs, each from the same checkpoint:
#
#   A. the service is ended by force, the package removed, Windows
#      restarted. As the product is now: the rules are in the service's
#      name.
#   B. the same, with `block_outlives_service=1` in the service's
#      options: the rules in no service's name, as they were until
#      2026-12-07.
#   C. the package is removed while the service runs and holds.
#   D. the service is ended by force, the package left, Windows
#      restarted: does the block still hold when the product is there;
#      then `smuga disconnect`.
#   E0, E1. the service is asked to connect and, 8 s on, while it waits
#      for a server that will not answer, to disconnect: how long until
#      a connection out is made. E0 with the package of an earlier
#      commit (built/before, see build.sh), E1 with the present one.
#   F0, F1. the same, asked while the service waits for Nord's API,
#      which does not answer: the addresses it keeps for the API are
#      first set to four from the range kept for documents (192.0.2.0/24,
#      which leads nowhere), so that it waits out their time limit.
#      F0 with the package kept in built/before, F1 with the present one.
#
# -Runs names the ones to do, with commas (all of them if not given).
#
# In each, after every step: is a connection out made; and our provider
# and our rules as Windows lists them (netsh wfp show state).
#
# How the block is had: the service is given a made-up key (32 random
# bytes, nobody's) and asked to connect. It holds from the request,
# before any tunnel. No tunnel comes of it: a server does not answer a
# key it does not know. What goes out is what the service sends while
# trying (requests to Nord's API; handshakes no server answers).
#
# Elevated, on the host. The guest is put back as it was after each run
# (a checkpoint taken before the first and removed after the last).
# Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-block-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# Give every path in full: the elevated window does not start in the
# folder it was asked from.
#
# Run 2026-12-07 (results/run-2026-12-07.txt). Mended since: Windows'
# list of our rules was not read (see Lab-Rules). Runs E0 and E1 added,
# and run with A the same day (results/run-2026-12-07-more.txt). Runs F0
# and F1 added, and run with E1 (results/run-2026-12-07-faster.txt).
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-block-lab',
    [string] $Runs = 'A,B,C,D,E0,E1,F0,F1'
)

$ErrorActionPreference = 'Stop'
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
}

$putOption = @'
param([string] $Path, [string] $Line)
# Several lines are given as one, with semicolons between.
try { Set-Content -Path $Path -Value ($Line -split ';') -Encoding Ascii -ErrorAction Stop; "written: $Line" } catch { "COULD NOT BE WRITTEN: $($_.Exception.Message)" }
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

# One run. $lever: the option is set before the connection is asked for.
# $kill: the service is ended by force. $remove: the package is removed.
# $disconnect: the service is asked to disconnect while it waits for a
# server. $from: the folder under built/ the package is taken from.
# $deadApi: the addresses the service keeps for Nord's API are first set
# to ones that lead nowhere, so that the wait it is in is for the API.
function Run([string] $label, [string] $what, [bool] $lever, [bool] $kill, [bool] $remove, [bool] $disconnect, [string] $from, [bool] $deadApi) {
    Step "Run ${label}: $what"
    Start-VM $VmName
    Open-Guest
    Invoke-Command -Session $script:session { New-Item -ItemType Directory -Force C:\smuga\package | Out-Null }
    foreach ($file in $files) { Copy-Item -ToSession $script:session -Path (Join-Path (Join-Path $built $from) $file) -Destination 'C:\smuga\package\' }
    Invoke-Command -Session $script:session { param($put)
        Set-Content -Path "$global:LabDir\put-option.ps1" -Value $put -Encoding Ascii
        # A made-up key, as Nord writes one: 32 bytes in base64.
        $bytes = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        Set-Content -Path "$global:LabDir\made-up-key.txt" -Value ([Convert]::ToBase64String($bytes)) -Encoding Ascii
    } -ArgumentList $putOption

    Step "Run ${label}: the package is added, and the service given a made-up key"
    Guest {
        "  Windows $([Environment]::OSVersion.Version.Build)"
        Import-Certificate -FilePath C:\smuga\package\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject)" }
        Lab-Add 'smuga.msix'
        Lab-Package
        Start-Sleep -Seconds 10
        Lab-Service
        # The key is read from a file, as if typed.
        '  smuga key --have, as SYSTEM: ' + (Lab-Said (Lab-Run (Join-Path $global:LabAt 'smuga.exe') 'key --have' 60 'system' "$global:LabDir\made-up-key.txt"))
        Lab-Status 'with the key'
        Lab-Out 'before anything is asked' 60
        Lab-Rules 'before anything is asked'
    }
    if ($lever) {
        Step "Run ${label}: block_outlives_service=1 is put in the service's options"
        Guest { '  as SYSTEM: ' + (Lab-Said (Lab-Run 'powershell.exe' "-NoProfile -ExecutionPolicy Bypass -File $global:LabDir\put-option.ps1 -Path $global:LabData\options -Line block_outlives_service=1" 60 'system' | Select-Object -Skip 1)) }
    }

    if ($deadApi) {
        Step "Run ${label}: the addresses kept for Nord's API are set to four that lead nowhere"
        Guest { '  as SYSTEM: ' + (Lab-Said (Lab-Run 'powershell.exe' "-NoProfile -ExecutionPolicy Bypass -File $global:LabDir\put-option.ps1 -Path $global:LabData\api-addresses -Line 192.0.2.1;192.0.2.2;192.0.2.3;192.0.2.4" 60 'system' | Select-Object -Skip 1)) }
    }

    Step "Run ${label}: the service is asked to connect"
    Guest { param($brief, $dead)
        # What the program says back names a place, so only how it ended
        # is kept. It is not waited for long: no tunnel will come. Brief,
        # where a disconnect is to find the service in its first wait
        # for a server (45 s from about the first second).
        '  smuga connect fastest, as SYSTEM: ' + (Lab-Cli 'connect fastest' $(if ($dead) { 2 } elseif ($brief) { 4 } else { 20 }) | Select-Object -First 1)
        if (-not $brief) { Start-Sleep -Seconds 6 }
        # With the API not answering, the wait to be met is short (about
        # ten seconds): nothing is looked at first.
        if (-not $dead) { Lab-Lines 'holding' }
        if (-not $brief) { Lab-Rules 'holding' }
        Lab-Out 'holding'
    } @($disconnect, $deadApi)

    if ($disconnect) {
        Step "Run ${label}: the service is asked to disconnect, while it waits for $(if ($deadApi) { "Nord's API" } else { 'a server' })"
        Guest { param($dead)
            if (-not $dead) { Lab-Status 'before disconnect' }
            # From the moment the program that asks is started: a try at
            # a connection out four times a second, for a minute.
            $asked = Get-Date
            '  smuga disconnect, as SYSTEM: ' + (Lab-Cli 'disconnect' 40 | Select-Object -First 1)
            "  the program that asked was started and had ended within $([math]::Round(((Get-Date) - $asked).TotalSeconds, 1)) s"
            $made = Lab-Try
            while (-not $made -and ((Get-Date) - $asked).TotalSeconds -lt 60) { Start-Sleep -Milliseconds 250; $made = Lab-Try }
            '  after disconnect was asked: a connection out: ' + $(if ($made) { "MADE, $([math]::Round(((Get-Date) - $asked).TotalSeconds, 1)) s after" } else { 'not made in 60 s' })
            Lab-Took
            Lab-Lines 'after disconnect' 8
            Lab-Rules 'after disconnect'
            Lab-Status 'after disconnect'
        } $deadApi
    }

    if ($kill) {
        Step "Run ${label}: the service is ended by force"
        Guest {
            '  taskkill /f, as SYSTEM: ' + (Lab-Said (Lab-Run 'taskkill.exe' '/f /im smuga-service.exe' 30 'system'))
            Start-Sleep -Seconds 3
            Lab-Service
            Lab-Rules 'the service ended'
            Lab-Out 'the service ended'
        }
    }
    if ($remove) {
        Step "Run ${label}: the package is removed"
        Guest {
            $package = @(Get-AppxPackage -AllUsers -Name $global:LabName -ErrorAction SilentlyContinue)[0]
            if ($package) {
                try { Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop; '  Remove-AppxPackage: done' }
                catch { '  Remove-AppxPackage: FAILED: ' + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | ') }
            } else { '  there was no package to remove' }
            Start-Sleep -Seconds 5
            Lab-Service
            Lab-Rules 'the package removed, no restart yet'
            Lab-Out 'the package removed, no restart yet'
        }
    }
    if ($kill) {
        Restart-Guest
        Guest {
            Lab-Service
            Lab-Rules 'after the restart'
            Lab-Out 'after the restart' 90
        }
        if (-not $remove) {
            Step "Run ${label}: the product still there: what the service made of it, and the way out"
            Guest {
                Lab-Lines 'after the restart' 10
                Lab-Status 'after the restart'
                '  smuga disconnect, as SYSTEM: ' + (Lab-Cli 'disconnect' 40 | Select-Object -First 1)
                Start-Sleep -Seconds 3
                Lab-Lines 'after disconnect' 4
                Lab-Rules 'after disconnect'
                Lab-Out 'after disconnect' 30
            }
        }
    }
}

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test adds a package to it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    $all = @(
        @{ Label = 'A'; What = 'as the product is now. The service ended by force, the package removed, Windows restarted'; Lever = $false; Kill = $true; Remove = $true; Disconnect = $false; From = '' },
        @{ Label = 'B'; What = 'the same, with block_outlives_service=1 (as the rules were until 2026-12-07)'; Lever = $true; Kill = $true; Remove = $true; Disconnect = $false; From = '' },
        @{ Label = 'C'; What = 'the package removed while the service runs and holds'; Lever = $false; Kill = $false; Remove = $true; Disconnect = $false; From = '' },
        @{ Label = 'D'; What = 'the service ended by force, the package left, Windows restarted'; Lever = $false; Kill = $true; Remove = $false; Disconnect = $false; From = '' },
        @{ Label = 'E0'; What = 'disconnect while waiting for a server, with the package of an earlier commit'; Lever = $false; Kill = $false; Remove = $false; Disconnect = $true; From = 'before' },
        @{ Label = 'E1'; What = 'disconnect while waiting for a server, with the present package'; Lever = $false; Kill = $false; Remove = $false; Disconnect = $true; From = '' },
        @{ Label = 'F0'; What = "disconnect while waiting for Nord's API, with the package of an earlier commit"; Lever = $false; Kill = $false; Remove = $false; Disconnect = $true; From = 'before'; DeadApi = $true },
        @{ Label = 'F1'; What = "disconnect while waiting for Nord's API, with the present package"; Lever = $false; Kill = $false; Remove = $false; Disconnect = $true; From = ''; DeadApi = $true }
    )
    # (Not kept under the name $runs: to PowerShell that is the
    # parameter -Runs, which is text; 2026-12-07.)
    $asked = @($Runs -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $unknown = @($asked | Where-Object { $_ -notin $all.Label })
    if ($unknown) { throw "no run is named $($unknown -join ', '): there are $($all.Label -join ', ')" }
    $todo = @($all | Where-Object { $_.Label -in $asked })
    Say "  the runs: $(($todo | ForEach-Object { $_.Label }) -join ', ')"
    foreach ($from in @($todo | ForEach-Object { $_.From } | Select-Object -Unique)) {
        foreach ($file in $files + 'version.txt') {
            $path = Join-Path (Join-Path $built $from) $file
            if (-not (Test-Path $path)) { throw "$path is not there (experiments/040-block-after-removal/build.sh)" }
            if ($file -eq 'version.txt') { Say ("  {0}: version {1}" -f $(if ($from) { "the package kept in built\$from" } else { 'the present package' }), (Get-Content $path -Raw).Trim()) }
            else { Say ("  {0}{1}: {2} bytes, SHA-256 {3}" -f $(if ($from) { "$from\" } else { '' }), $file, (Get-Item $path).Length, (Get-FileHash $path -Algorithm SHA256).Hash.ToLower()) }
        }
    }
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
        try { Run $run.Label $run.What $run.Lever $run.Kill $run.Remove $run.Disconnect $run.From ([bool] $run.DeadApi); $ended++ }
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
