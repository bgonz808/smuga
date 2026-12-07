# Experiment 041 in the clean virtual machine: when the kill switch's
# block goes on, how much still leaves, counted in packets at the
# network card.
#
# A sender in the guest sends small UDP packets at a steady rate from
# before the service is asked to connect until after everything is over:
# three in four on one socket opened at the start (a flow that is
# already open), one in four on a socket made for that packet (a new
# flow each time). Windows' own packet monitor, at the guest's network
# card and so below the firewall, writes down each one that really left.
# The service's log says when it was asked and when it held. All three
# read the guest's one clock.
#
# In order: the packets flow; the service is asked to connect (it holds,
# and no tunnel comes: its key is made up); the service is ended by
# force; it is started again; it is asked to disconnect.
#
# Where the packets go: nowhere. They are addressed to 192.0.2.55 (the
# range kept for documents), which the guest is told to reach by way of
# a neighbour that does not exist, with a hardware address made up for
# it. They leave the guest's card, which is where they are counted, and
# no computer takes them: not the host's own network, not the internet.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after), its route, its neighbour and the
# packet monitor's settings with it. Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-packets-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# Give every path in full: the elevated window does not start in the
# folder it was asked from.
#
# The package is experiment 040's (its build.sh).
#
# Run twice, 2026-12-07, and nothing measured. First the host was on
# battery, the guest was told so, and Windows would not start the tasks
# this script runs its commands by. Then all went as meant but the
# reading: the reader was started as a script in the guest's session,
# which that guest does not allow, and what had been recorded went when
# the guest was put back. Both mended: the reader is run as a program
# of its own, and what was recorded is brought out of the guest first.
# The third run measured (results/run-2026-12-07.txt).
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-packets-lab',
    [int] $Rate = 2000
)

$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
$script:guestName = $null
$built = Join-Path $Repo 'experiments\040-block-after-removal\built'
$files = 'smuga.msix', 'lab.cer'
$version = if (Test-Path (Join-Path $built 'version.txt')) { (Get-Content (Join-Path $built 'version.txt') -Raw).Trim() } else { '' }
function Mask([string] $text) {
    # Addresses (not the package's version, which is written the same
    # way), Nord's servers by name, and the guest's own name.
    $spare = if ($version) { '(?!' + [regex]::Escape($version) + '\b)' } else { '' }
    $text = [regex]::Replace($text, '\b' + $spare + '\d{1,3}(?:\.\d{1,3}){3}\b', '<address>')
    $text = [regex]::Replace($text, '\b[a-z]{2}\d+\.nordvpn\.com\b', '<server>')
    # Hardware addresses: the packet monitor writes each packet's.
    $text = [regex]::Replace($text, '\b[0-9A-Fa-f]{2}([-:])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}\b', '<hardware address>')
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

# The sender. One loop, kept to its rate by looking at a clock that
# counts in fractions of a microsecond (Windows will not sleep for half
# a millisecond). It writes, for every tenth of a second, how many
# sends Windows took and how many it refused, by kind.
$sender = @'
param([string] $To, [int] $Rate, [int] $Seconds, [string] $Out)
$open = New-Object Net.Sockets.UdpClient
$open.Connect($To, 40999)
$payload = New-Object byte[] 18
$every = [Diagnostics.Stopwatch]::Frequency / $Rate
$began = [DateTime]::UtcNow
$watch = [Diagnostics.Stopwatch]::StartNew()
$tally = @{}
$n = 0
$limit = $Seconds * [Diagnostics.Stopwatch]::Frequency
while ($watch.ElapsedTicks -lt $limit) {
    $due = $n * $every
    while ($watch.ElapsedTicks -lt $due) { }
    $bucket = [int]($watch.ElapsedMilliseconds / 100)
    if (-not $tally.ContainsKey($bucket)) { $tally[$bucket] = @(0, 0, 0, 0, '') }
    $t = $tally[$bucket]
    if ($n % 4 -eq 3) {
        try { $new = New-Object Net.Sockets.UdpClient; $new.Connect($To, 40998); [void] $new.Send($payload, 18); $t[2]++ } catch { $t[3]++; if (-not $t[4]) { $t[4] = "$($_.Exception.InnerException.SocketErrorCode)" } } finally { if ($new) { $new.Close() } }
    } else {
        try { [void] $open.Send($payload, 18); $t[0]++ } catch { $t[1]++; if (-not $t[4]) { $t[4] = "$($_.Exception.InnerException.SocketErrorCode)" } }
    }
    $n++
}
$lines = @("began $($began.ToString('o'))")
foreach ($bucket in ($tally.Keys | Sort-Object)) { $t = $tally[$bucket]; $lines += "$($bucket * 100) $($t[0]) $($t[1]) $($t[2]) $($t[3]) $($t[4])" }
Set-Content -Path $Out -Value $lines -Encoding Ascii
'@

# What is made of it all, in the guest: the packets the monitor saw
# leave, set against the moments the service's log gives.
$reader = @'
param([string] $Capture, [string] $Tally, [string] $ServiceLog, [string] $Killed, [string] $Started)
$culture = [Globalization.CultureInfo]::InvariantCulture
$day = (Get-Date).Date
# The monitor's text: a line with the time and what kind of sighting,
# then a line with the packet. Times are the guest's local time.
# One packet is written once for every place in the card's driver it
# passes: the first sighting of each is kept, as it is read (the text
# is in the order of time).
$packets = New-Object Collections.Generic.List[object]
$known = New-Object 'Collections.Generic.HashSet[string]'
$time = $null; $group = ''; $shape = @{}; $sightings = 0
$first = @()
foreach ($line in [IO.File]::ReadLines($Capture)) {
    if ($first.Count -lt 4 -and $line.Trim()) { $first += $line }
    if ($line -match '(\d\d):(\d\d):(\d\d)\.(\d+)') {
        $frac = $Matches[4].PadRight(7, '0').Substring(0, 7)
        $time = $day.AddHours([int] $Matches[1]).AddMinutes([int] $Matches[2]).AddSeconds([int] $Matches[3]).AddTicks([long] $frac)
        $group = if ($line -match 'PktGroupId\s+(\d+)') { $Matches[1] } else { '' }
        if ($line -match 'Appearance\s+(\d+)') { $shape["appearance $($Matches[1])"] = 1 + [int] $shape["appearance $($Matches[1])"] }
    }
    if ($line -match '\.(40999|40998):\s*UDP' -and $time) {
        $sightings++
        if (-not $group -or $known.Add($group)) { $packets.Add([pscustomobject] @{ At = $time; Port = [int] $Matches[1] }) }
    }
}
"  the monitor's text: $sightings sightings of our packets; how often each appearance number was written: $(($shape.Keys | Sort-Object | ForEach-Object { "$_ x$($shape[$_])" }) -join ', ')"
if (-not $sightings) { "  THE MONITOR SAW NONE OF OUR PACKETS. Its first lines:"; $first | ForEach-Object { "      $_" }; return }
"  the first of them, as the monitor writes it:"
$first | Select-Object -First 2 | ForEach-Object { "      $_" }
$packets = @($packets | Sort-Object At)
"  packets seen leaving the card: $($packets.Count) (of them on the open flow: $(@($packets | Where-Object Port -eq 40999).Count); each a new flow: $(@($packets | Where-Object Port -eq 40998).Count))" + $(if (-not $known.Count) { ' (sightings, not told apart by packet)' })

# The service's moments, in the guest's local time.
$moment = @{}
if (-not $ServiceLog -or -not (Test-Path $ServiceLog)) { "  the service's log is not there: nothing to set the packets against"; return }
foreach ($line in [IO.File]::ReadLines($ServiceLog)) {
    if ($line -notmatch 'utc=(\S+)') { continue }
    $at = [datetime]::Parse($Matches[1], $culture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
    if ($line -match ' user: connect' -and -not $moment.asked) { $moment.asked = $at }
    if ($line -match ' kill-switch: holding' -and -not $moment.held) { $moment.held = $at }
    if ($line -match ' kill-switch: holding') { $moment.heldLast = $at }
    if ($line -match ' asked: to disconnect') { $moment.disconnect = $at }
    if ($line -match ' kill-switch: released') { $moment.released = $at }
}
if ($Killed) { $moment.killed = [datetime]::Parse($Killed, $culture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() }
if ($Started) { $moment.started = [datetime]::Parse($Started, $culture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() }
if (-not $moment.asked -or -not $moment.held) { "  the service's log has no request to connect, or no holding: nothing to set the packets against"; return }
$ms = { param($a, $b) [math]::Round(($a - $b).TotalMilliseconds, 1) }
$between = { param($from, $to, $port) @($packets | Where-Object { $_.At -ge $from -and $_.At -lt $to -and ($port -eq 0 -or $_.Port -eq $port) }).Count }

"  the service: asked to connect; holding $(& $ms $moment.held $moment.asked) ms later (when it wrote so)"
$before = $moment.asked.AddSeconds(-2)
"  in the two seconds before it was asked: $(& $between $before $moment.asked 40999) on the open flow, $(& $between $before $moment.asked 40998) new flows left the card"
"  FROM THE ASKING TO THE HOLDING: $(& $between $moment.asked $moment.held 40999) on the open flow, $(& $between $moment.asked $moment.held 40998) new flows left the card"
foreach ($port in 40999, 40998) {
    $name = if ($port -eq 40999) { 'the open flow' } else { 'new flows' }
    $end = if ($moment.released) { $moment.released } else { $moment.held.AddSeconds(30) }
    $last = @($packets | Where-Object { $_.Port -eq $port -and $_.At -lt $end -and $_.At -ge $before }) | Select-Object -Last 1
    $lastBefore = @($packets | Where-Object { $_.Port -eq $port -and $_.At -lt $moment.held.AddSeconds(2) }) | Select-Object -Last 1
    if ($lastBefore) { "  ${name}: the last packet to leave was $(& $ms $lastBefore.At $moment.asked) ms after the asking, $(& $ms $lastBefore.At $moment.held) ms after the holding was written" }
}
$until = if ($moment.released) { $moment.released } else { ($packets | Select-Object -Last 1).At.AddSeconds(1) }
"  WHILE IT HELD (from the holding written, to the release): $(& $between $moment.held $until 40999) on the open flow, $(& $between $moment.held $until 40998) new flows left the card"
if ($moment.killed) {
    $to = if ($moment.started) { $moment.started } else { $until }
    "  with the service ended by force (until it was started again): $(& $between $moment.killed $to 0) packets left the card"
}
if ($moment.released) {
    $after = @($packets | Where-Object { $_.At -ge $moment.released }) | Select-Object -First 1
    "  after the release: " + $(if ($after) { "the first packet left $(& $ms $after.At $moment.released) ms after it was written; $(@($packets | Where-Object { $_.At -ge $moment.released }).Count) in all" } else { 'none left (the sender may have ended)' })
    if ($moment.disconnect) { "  the service: asked to disconnect; released $(& $ms $moment.released $moment.disconnect) ms later" }
}

# The sender's own account: what Windows took from it and what it refused.
# (Not kept under the name $tally: to PowerShell that is the parameter
# -Tally, which is text.)
$account = @(Get-Content $Tally)
$began = [datetime]::Parse(($account[0] -replace '^began ', ''), $culture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
$rows = $account | Select-Object -Skip 1 | ForEach-Object { $f = $_ -split ' '; [pscustomobject] @{ At = $began.AddMilliseconds([int] $f[0]); Ok = [int] $f[1]; No = [int] $f[2]; NewOk = [int] $f[3]; NewNo = [int] $f[4]; Why = "$($f[5])" } }
$sum = { param($from, $to, $what) ($rows | Where-Object { $_.At -ge $from -and $_.At -lt $to } | Measure-Object $what -Sum).Sum }
"  the sender, by tenths of a second. Before the asking (2 s): taken $(& $sum $before $moment.asked 'Ok') and $(& $sum $before $moment.asked 'NewOk') new; refused $(& $sum $before $moment.asked 'No') and $(& $sum $before $moment.asked 'NewNo') new"
"  the sender, while it held: taken $(& $sum $moment.held.AddMilliseconds(200) $until 'Ok') on the open flow and $(& $sum $moment.held.AddMilliseconds(200) $until 'NewOk') new; refused $(& $sum $moment.held.AddMilliseconds(200) $until 'No') and $(& $sum $moment.held.AddMilliseconds(200) $until 'NewNo') new; how Windows refused: $((@($rows | Where-Object Why | ForEach-Object Why | Sort-Object -Unique) -join ', '))"
'@

$library = {
    $global:LabDir = 'C:\smuga\lab'
    $global:LabName = 'smuga'
    New-Item -ItemType Directory -Force $global:LabDir | Out-Null
    $global:LabRuns = 0
    $global:LabSession = (Get-Date).ToString('HHmmss')
    # A program run as SYSTEM by a task, to its end or to a time limit:
    # "exit: N" and what it said.
    function Lab-Run([string] $exe, [string] $arguments, [int] $seconds = 60, [string] $In = '') {
        $global:LabRuns++
        $out = Join-Path $global:LabDir "run-$($global:LabSession)-$($global:LabRuns)-out.txt"
        $err = Join-Path $global:LabDir "run-$($global:LabSession)-$($global:LabRuns)-end.txt"
        Remove-Item $out, $err -Force -ErrorAction SilentlyContinue
        $leaf = [IO.Path]::GetFileNameWithoutExtension($exe)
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
        while (-not (Test-Path $err) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
        Start-Sleep -Milliseconds 200
        if (Test-Path $err) { "$(Get-Content $err | Select-Object -First 1)".Trim() }
        else {
            Stop-ScheduledTask -TaskName 'smuga-lab' -ErrorAction SilentlyContinue
            if ($leaf -like 'smuga*') { Get-Process -Name $leaf -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'smuga-service' } | Stop-Process -Force -ErrorAction SilentlyContinue }
            "exit: timed out after $seconds s (the task's last result: $((Get-ScheduledTaskInfo -TaskName 'smuga-lab').LastTaskResult); 267011 means it never started)"
        }
        Unregister-ScheduledTask -TaskName 'smuga-lab' -Confirm:$false
        if (Test-Path $out) { try { Get-Content $out -ErrorAction Stop } catch { "(what it said could not be read: $($_.Exception.Message))" } }
    }
    function Lab-Said($lines) { (@($lines) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() }) -join ' | ' }
    function Lab-Package {
        $package = @(Get-AppxPackage -AllUsers -Name $global:LabName -ErrorAction SilentlyContinue)
        if ($package) {
            $global:LabAt = $package[0].InstallLocation
            $global:LabData = "$env:ProgramData\Microsoft\Windows\AppRepository\Families\ApplicationData\$($package[0].PackageFamilyName)\Machine"
            "  package: $($package[0].PackageFullName), status $($package[0].Status)"
        } else { '  NO PACKAGE of that name is on the computer' }
    }
    function Lab-Service {
        $service = Get-CimInstance Win32_Service -Filter "Name='smuga-poc'"
        if (-not $service) { return '  the service smuga-poc is NOT REGISTERED' }
        "  the service smuga-poc: $($service.State), process $($service.ProcessId)"
    }
    function Lab-Cli([string] $arguments, [int] $seconds = 30) { Lab-Run (Join-Path $global:LabAt 'smuga.exe') $arguments $seconds }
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

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test adds a package to it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    foreach ($file in $files) {
        $path = Join-Path $built $file
        if (-not (Test-Path $path)) { throw "$path is not there (experiments/040-block-after-removal/build.sh)" }
        Say ("  {0}: {1} bytes, SHA-256 {2}" -f $file, (Get-Item $path).Length, (Get-FileHash $path -Algorithm SHA256).Hash.ToLower())
    }
    Say "  the package's version: $version; the sender's rate: $Rate packets a second"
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
    Invoke-Command -Session $script:session { param($sender, $reader)
        Set-Content -Path "$global:LabDir\sender.ps1" -Value $sender -Encoding Ascii
        Set-Content -Path "$global:LabDir\reader.ps1" -Value $reader -Encoding Ascii
        $bytes = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        Set-Content -Path "$global:LabDir\made-up-key.txt" -Value ([Convert]::ToBase64String($bytes)) -Encoding Ascii
    } -ArgumentList $sender, $reader

    Step '1. The package is added, and the service given a made-up key'
    Guest {
        "  Windows $([Environment]::OSVersion.Version.Build); processors: $env:NUMBER_OF_PROCESSORS"
        Import-Certificate -FilePath C:\smuga\package\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject)" }
        try { Add-AppxPackage -Path C:\smuga\package\smuga.msix -ErrorAction Stop; '  Add-AppxPackage: done' } catch { "  Add-AppxPackage: FAILED: $($_.Exception.Message)" }
        Lab-Package
        Start-Sleep -Seconds 10
        Lab-Service
        '  smuga key --have, as SYSTEM: ' + (Lab-Said (Lab-Run (Join-Path $global:LabAt 'smuga.exe') 'key --have' 60 "$global:LabDir\made-up-key.txt" | Select-Object -First 2))
    }

    Step '2. Where the packets are to go: a neighbour that does not exist'
    Guest {
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
        $own = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 | Select-Object -First 1
        $parts = $own.IPAddress -split '\.'
        $last = if ([int] $parts[3] -eq 250 -or "$($route.NextHop)" -like '*.250') { 251 } else { 250 }
        $fake = ($parts[0..2] + $last) -join '.'
        New-NetNeighbor -InterfaceIndex $route.InterfaceIndex -IPAddress $fake -LinkLayerAddress '02005E005301' -State Permanent -ErrorAction Stop | Out-Null
        New-NetRoute -DestinationPrefix '192.0.2.0/24' -InterfaceIndex $route.InterfaceIndex -NextHop $fake -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
        $way = Find-NetRoute -RemoteIPAddress '192.0.2.55' | Where-Object NextHop | Select-Object -First 1
        "  packets for the documents' range go by way of the made-up neighbour: $("$($way.NextHop)" -eq $fake) (with a hardware address made up for it, on the guest's own network of $($own.PrefixLength) bits)"
    }

    Step '3. The packet monitor is started at the network card, for our two ports only'
    Guest {
        $null = pktmon stop 2>&1
        $null = pktmon filter remove 2>&1
        '  ' + (Lab-Said (pktmon filter add open -t UDP -p 40999 2>&1))
        '  ' + (Lab-Said (pktmon filter add new -t UDP -p 40998 2>&1))
        Remove-Item "$global:LabDir\capture.etl", "$global:LabDir\capture.txt", "$global:LabDir\tally.txt" -Force -ErrorAction SilentlyContinue
        '  ' + (Lab-Said (pktmon start --capture --comp nics --pkt-size 64 --file-name "$global:LabDir\capture.etl" --file-size 256 2>&1 | Select-Object -First 4))
    }

    Step '4. The sender is started; then the service is asked to connect, ended by force, started again, and asked to disconnect'
    Guest { param($rate)
        $global:LabSender = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $global:LabDir\sender.ps1 -To 192.0.2.55 -Rate $rate -Seconds 44 -Out $global:LabDir\tally.txt" -WindowStyle Hidden -PassThru
        "  the sender is running (process $($global:LabSender.Id)): three in four on one open socket, one in four on a new socket each"
        Start-Sleep -Seconds 5
        '  smuga connect fastest, as SYSTEM: ' + (Lab-Cli 'connect fastest' 3 | Select-Object -First 1)
        Start-Sleep -Seconds 4
        $global:LabKilled = [DateTime]::UtcNow.ToString('o')
        '  the service ended by force (taskkill, as SYSTEM): ' + (Lab-Said (Lab-Run 'taskkill.exe' '/f /im smuga-service.exe' 30))
        Start-Sleep -Seconds 5
        $global:LabStarted = [DateTime]::UtcNow.ToString('o')
        '  the service started again (sc start, as SYSTEM): ' + (Lab-Said (Lab-Run 'sc.exe' 'start smuga-poc' 30 | Select-Object -First 1))
        Start-Sleep -Seconds 6
        Lab-Service
        '  smuga disconnect, as SYSTEM: ' + (Lab-Cli 'disconnect' 30 | Select-Object -First 1)
        Start-Sleep -Seconds 4
        if (-not $global:LabSender.WaitForExit(40000)) { '  the sender did not end by itself: ended'; $global:LabSender | Stop-Process -Force } else { '  the sender has ended' }
    } $Rate

    Step '5. What left, set against what the service says of when'
    Guest {
        '  ' + (Lab-Said (pktmon stop 2>&1 | Select-Object -First 3))
        $null = pktmon etl2txt "$global:LabDir\capture.etl" --out "$global:LabDir\capture.txt" --timestamp 2>&1
        if (Test-Path "$global:LabDir\capture.txt") { "  the monitor's text: $([int]((Get-Item "$global:LabDir\capture.txt").Length / 1024)) KB" } else { '  the monitor wrote no text' }
        # The service's log is SYSTEM's to read: a copy is taken.
        $null = Lab-Run 'cmd.exe' ('/c copy /y "{0}\log\service.log" "{1}\service.log"' -f $global:LabData, $global:LabDir) 30
        if (-not (Test-Path "$global:LabDir\service.log")) { "  the service's log could not be had" }
        else { Get-Content "$global:LabDir\service.log" | Where-Object { $_ -match ' (kill-switch|resume|user|asked): | attempt \d+ given up ' } | ForEach-Object { "      $_" } }
        Set-Content -Path "$global:LabDir\moments.txt" -Value @("killed $global:LabKilled", "started $global:LabStarted") -Encoding Ascii
    }
    # First of all, what was recorded is brought out of the guest, which
    # is about to be put back: whatever goes wrong with the reading, it
    # can be read again here. (It was lost once, 2026-12-07.) It stays
    # under out/raw, which is not committed: it has the guest's addresses.
    $kept = Join-Path (Split-Path $Log) ([IO.Path]::GetFileNameWithoutExtension($Log))
    foreach ($name in 'capture.txt', 'tally.txt', 'service.log', 'moments.txt') {
        try { Copy-Item -FromSession $script:session -Path "C:\smuga\lab\$name" -Destination "$kept-$name" -Force -ErrorAction Stop; Say "  brought out of the guest: $name ($([int]((Get-Item "$kept-$name").Length / 1024)) KB)" }
        catch { Say "  $name could NOT be brought out of the guest: $($_.Exception.Message)" }
    }
    Guest {
        # As a program of its own, told to run the script whatever this
        # guest's policy on scripts (the session's own refuses them).
        $how = "-NoProfile -ExecutionPolicy Bypass -File $global:LabDir\reader.ps1 -Capture $global:LabDir\capture.txt -Tally $global:LabDir\tally.txt -ServiceLog $global:LabDir\service.log -Killed $global:LabKilled -Started $global:LabStarted"
        $read = Start-Process powershell.exe -ArgumentList $how -RedirectStandardOutput "$global:LabDir\read.txt" -RedirectStandardError "$global:LabDir\read-errors.txt" -WindowStyle Hidden -PassThru
        if (-not $read.WaitForExit(600000)) { $read | Stop-Process -Force; '  the reading did not end in ten minutes' }
        Get-Content "$global:LabDir\read.txt" -ErrorAction SilentlyContinue
        Get-Content "$global:LabDir\read-errors.txt" -ErrorAction SilentlyContinue | Where-Object { "$_".Trim() } | Select-Object -First 12 | ForEach-Object { "  (the reader said: $_)" }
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
