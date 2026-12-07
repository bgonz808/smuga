# Experiment 035 in the clean virtual machine: the part of the service
# that reads from the internet, started as a child inside an
# AppContainer. Do the product's requests still go through, and what is
# it kept from?
#
# The test service is experiment 034's (built/fetchlab.exe there), with
# a role added: `launch`. Registered as a service of one account or
# another, it starts the same program again as `inside`, and experiment
# 026's resolver, each as a child inside an AppContainer with the
# capabilities the run names, their output on a pipe of its own. What
# they said is the report.
#
#   outside-system        LocalSystem starts the children with no
#                         container at all. The control: what a container
#                         is meant to refuse must be seen to succeed.
#   outside-own           the same, the launcher an account of the
#                         service's own with one privilege.
#   system-none           LocalSystem; a container with no capabilities.
#                         The other control: the network must be refused.
#   system-internet       LocalSystem; internetClient.
#   own-none              own account, one privilege; no capabilities.
#   own-internet          own account, one privilege; internetClient.
#   own-internet-server   the same, and internetClientServer and
#                         privateNetworkClientServer.
#   own-less              own account; the less privileged kind of
#                         container; internetClient.
#   own-less-more         the same, and four named capabilities
#                         (lpacCryptoServices, lpacIdentityServices,
#                         registryRead, lpacCom).
#   own-internet-profile  own account; internetClient; the container's
#                         profile made first (and removed after).
#   own-internet-limits   own account; internetClient; the child places
#                         on itself every limit of experiment 034's last
#                         run.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed. No
# tunnel is made. The guest asks Nord's API for one server and public
# resolvers for one name, as the product does; of the replies only the
# length and the count are written down.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-container-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file> [-Runs outside-system,own-internet]
#
# Give every path in full: the elevated window does not start in the
# folder it was asked from. The password file is read here and nowhere
# printed.
#
# Run 2026-12-07 (results/run-2026-12-07.txt): only the run whose
# container had its profile made first could start its program.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-container-lab',
    [string[]] $Runs = @('outside-system', 'system-none', 'system-internet', 'outside-own', 'own-none', 'own-internet', 'own-internet-server', 'own-less', 'own-less-more', 'own-internet-profile', 'own-internet-limits')
)

$ErrorActionPreference = 'Stop'
# Started with -File, a list given as a,b arrives as one word.
$Runs = @($Runs | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
Start-Transcript -Path $Log -Force | Out-Null
$script:guestName = $null
function Mask([string] $text) {
    # The guest's own name says nothing anyone needs.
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
$program = Join-Path $Repo 'experiments\034-fetch-account\built\fetchlab.exe'
# Built earlier, by other experiments, and used here as they are: the
# resolver of experiment 026 with QUIC of its own on aws-lc, the same
# with HTTP/3 of its own (on ring), and WireGuard's library, as one that
# is signed and not by Microsoft. Each under the name it has in the guest.
$others = [ordered]@{
    'resolvelab.exe'    = Join-Path $Repo 'experiments\026-doq\built\aws-lc\resolvelab.exe'
    'resolvelab-h3.exe' = Join-Path $Repo 'experiments\026-doq\built\ring-h3\resolvelab.exe'
    'wireguard.dll'     = Join-Path $Repo 'built\winhttp\wireguard.dll'
}

$library = {
    $global:Install = 'C:\Program Files\smuga-fetchlab'
    $global:Folder = 'C:\ProgramData\smuga-fetchlab'
    $global:Under = 'smugafetchlab'
    # sc.exe from a file that cmd reads: PowerShell does not pass on
    # quotes inside an argument, and a path with a space needs them.
    function Lab-Sc([string] $line) {
        $file = "$env:TEMP\lab-sc.cmd"
        Set-Content -Path $file -Value "@sc.exe $line" -Encoding Ascii
        $out = (& cmd.exe /c $file 2>&1 | Where-Object { "$_".Trim() }) -join ' | '
        "  sc $line"
        "    -> $out"
    }
    function Lab-Network {
        $deadline = (Get-Date).AddSeconds(90)
        $ok = $false
        while (-not $ok -and (Get-Date) -lt $deadline) {
            $client = New-Object Net.Sockets.TcpClient
            try { $ok = $client.ConnectAsync('1.1.1.1', 443).Wait(3000) -and $client.Connected } catch { $ok = $false } finally { $client.Close() }
            if (-not $ok) { Start-Sleep -Seconds 3 }
        }
        "  the guest reaches the internet (TCP to 1.1.1.1:443): $ok"
    }
    function Lab-Wait([string] $name, [string] $state, [int] $seconds) {
        $deadline = (Get-Date).AddSeconds($seconds)
        while ((Get-Service $name).Status -ne $state) {
            if ((Get-Date) -gt $deadline) { return $false }
            Start-Sleep -Milliseconds 500
        }
        $true
    }
    function Lab-Listing([string] $path) {
        "  who may do what in ${path}: $((icacls.exe $path | Where-Object { "$_".Trim() -and "$_" -notmatch 'Successfully' } | ForEach-Object { "$_".Replace($path, '').Trim() }) -join '; ')"
    }
    function Lab-Prepare {
        New-Item -ItemType Directory -Force $Install, $Folder, "$Folder\account-only", "$Folder\container-low", "$Folder\container-unmarked" | Out-Null
        Copy-Item C:\smuga\fetchlab.exe, C:\smuga\resolvelab.exe, C:\smuga\resolvelab-h3.exe, C:\smuga\wireguard.dll $Install -Force
        "  the program, in $Install, as $(& "$Install\fetchlab.exe" say)"
        # The resolver once more under another name, and for that name
        # the guest is told: Microsoft-signed libraries only.
        Copy-Item "$Install\resolvelab.exe" "$Install\resolvelab-signed.exe" -Force
        try {
            Set-ProcessMitigation -Name resolvelab-signed.exe -Enable MicrosoftSignedOnly
            "  for any program named resolvelab-signed.exe, Microsoft-signed libraries only: $((Get-ProcessMitigation -Name resolvelab-signed.exe).BinarySignature.MicrosoftSignedOnly)"
        } catch { "  THE LIMIT FOR resolvelab-signed.exe WAS NOT SET: $($_.Exception.Message)" }
        Lab-Listing $Install
        # The identity Windows gives a service of this name, and the one
        # it derives from the container's name.
        $global:Sid = ((sc.exe showsid $Under) -match 'SERVICE SID') -replace '.*:\s*', ''
        "  the identity of a service named ${Under}: $Sid"
        $global:Box = "$(& "$Install\fetchlab.exe" sid)".Trim()
        if ($Box -notmatch '^S-1-15-2-') { throw "the container's identity could not be had: '$Box'" }
        "  the identity of the container: $Box"
        Lab-Sc "create $Under-up binPath= `"\`"$Install\fetchlab.exe\`" up $Sid $Box`" obj= LocalSystem start= demand"
        Lab-Sc "create $Under-peer binPath= `"\`"$Install\fetchlab.exe\`" peer`" obj= `"NT AUTHORITY\LocalService`" password= `"`" start= demand"
        Lab-Sc "create $Under binPath= `"\`"$Install\fetchlab.exe\`" launch none outside`" obj= LocalSystem start= demand"
        # The folder for reports: SYSTEM, administrators, LocalService
        # and the service's identity; the container is not named there.
        # After the services are registered: before, icacls knows no name
        # for the identity and refuses it (experiment 034's first try).
        $said = (icacls.exe $Folder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' "*${Sid}:(OI)(CI)M" 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' | '
        if ($LASTEXITCODE -ne 0) { throw "icacls on ${Folder}: $said" }
        $said = (icacls.exe "$Folder\account-only" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' | '
        if ($LASTEXITCODE -ne 0) { throw "icacls on $Folder\account-only: $said" }
        # Two folders the container's identity is named on, with the
        # service's (the account must be allowed as well as the
        # container). Set by their written form: icacls wants a name for
        # every identity, and a container without a profile has none.
        # One of the two is then marked writable from low integrity.
        foreach ($name in 'container-low', 'container-unmarked') {
            $security = New-Object Security.AccessControl.DirectorySecurity
            $security.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;$Sid)(A;OICI;0x1301bf;;;$Box)", 'Access')
            [IO.Directory]::SetAccessControl("$Folder\$name", $security)
        }
        $said = (icacls.exe "$Folder\container-low" /setintegritylevel '(OI)(CI)L' 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' | '
        if ($LASTEXITCODE -ne 0) { throw "icacls /setintegritylevel on $Folder\container-low: $said" }
        foreach ($f in $Folder, "$Folder\container-low", "$Folder\container-unmarked") { Lab-Listing $f }
        foreach ($name in "$Under-up", "$Under-peer") {
            Start-Service $name
            "  $name is $((Get-Service $name).Status), process $((Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId), as $((Get-CimInstance Win32_Service -Filter "Name='$name'").StartName)"
        }
        Start-Sleep -Seconds 1
        "  written by them: $((Get-ChildItem $Folder -File).Name -join ', ')"
    }
    function Lab-Run([string] $run) {
        $own = "NT SERVICE\$Under"
        $account, $how, $limits = switch ($run) {
            'outside-system'       { 'LocalSystem', 'outside', '' }
            'system-none'          { 'LocalSystem', 'none', '' }
            'system-internet'      { 'LocalSystem', 'internet', '' }
            'outside-own'          { $own, 'outside', '' }
            'own-none'             { $own, 'none', '' }
            'own-internet'         { $own, 'internet', '' }
            'own-internet-server'  { $own, 'internet,server,private', '' }
            'own-less'             { $own, 'less,internet', '' }
            'own-less-more'        { $own, 'less,internet,name:lpacCryptoServices,name:lpacIdentityServices,name:registryRead,name:lpacCom', '' }
            'own-internet-profile' { $own, 'internet,profile', '' }
            'own-internet-limits'  { $own, 'internet', 'all' }
            default                { throw "no run named '$run'" }
        }
        Remove-Item "$Folder\report.txt" -ErrorAction SilentlyContinue
        $told = ("launch $run $how $limits").Trim()
        Lab-Sc "config $Under binPath= `"\`"$Install\fetchlab.exe\`" $told`" obj= `"$account`""
        # The service's own account with one privilege: the list, once
        # set, stays for the runs after it, so the LocalSystem runs come
        # first. What each run really had is in its report.
        if ($account -eq $own) {
            Lab-Sc "sidtype $Under unrestricted"
            Lab-Sc "privs $Under SeChangeNotifyPrivilege"
        }
        Lab-Sc "qprivs $Under"
        try { Start-Service $Under -ErrorAction Stop; "  started" } catch { "  START FAILED: $($_.Exception.Message)" }
        # While it runs: a contained program, once one is there, as
        # Windows lists it; and the resolver's copy under the limited
        # name, asked of Windows what limit it runs under.
        $seen = $null
        $inside = $null
        $deadline = (Get-Date).AddSeconds(600)
        while ((Get-Service $Under).Status -ne 'Stopped' -and (Get-Date) -lt $deadline -and -not ($seen -and $inside)) {
            if (-not $inside) {
                $launcher = (Get-CimInstance Win32_Service -Filter "Name='$Under'").ProcessId
                $child = if ($launcher) { Get-CimInstance Win32_Process -Filter "ParentProcessId=$launcher" | Select-Object -First 1 }
                if ($child) { $inside = "$($child.Name), process $($child.ProcessId), session $($child.SessionId)" }
            }
            if (-not $seen) {
                $copy = Get-Process resolvelab-signed -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($copy) { try { $seen = "Microsoft-signed libraries only: $((Get-ProcessMitigation -Id $copy.Id).BinarySignature.MicrosoftSignedOnly)" } catch { $seen = "could not be asked: $($_.Exception.Message)" } }
            }
            Start-Sleep -Milliseconds 200
        }
        "  a child of the launcher, as Windows lists it: $(if ($inside) { $inside } else { 'none seen' })"
        "  the running resolvelab-signed.exe, asked of Windows: $(if ($seen) { $seen } else { 'never seen running' })"
        if (-not (Lab-Wait $Under 'Stopped' 900)) {
            "  STILL RUNNING after 900 s more: ended by force"
            $id = (Get-CimInstance Win32_Service -Filter "Name='$Under'").ProcessId
            if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
            Get-Process fetchlab, resolvelab, resolvelab-h3, resolvelab-signed -ErrorAction SilentlyContinue | Where-Object { $_.Id -notin @((Get-CimInstance Win32_Service -Filter "Name='$Under-up'").ProcessId, (Get-CimInstance Win32_Service -Filter "Name='$Under-peer'").ProcessId) } | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
        $service = Get-CimInstance Win32_Service -Filter "Name='$Under'"
        "  it stopped with exit code $($service.ExitCode), its own code $($service.ServiceSpecificExitCode) (0: the report was written to the end; 2: the report could not be made)"
        if (Test-Path "$Folder\report.txt") { Get-Content "$Folder\report.txt" | ForEach-Object { "    $_" } } else { '    NO REPORT' }
        "  left behind in the registry by it: $(@('HKLM:\SOFTWARE\smuga-fetchlab-own', 'HKLM:\SOFTWARE\smuga-fetchlab-as-client' | Where-Object { Test-Path $_ }).Count) keys"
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

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test registers services in it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    if (-not (Test-Path $program)) { throw "$program is not there (experiments/034-fetch-account/build.sh)" }
    Say ("  fetchlab.exe: SHA-256 {0}" -f (Get-FileHash $program -Algorithm SHA256).Hash.ToLower())
    foreach ($other in $others.GetEnumerator()) {
        if (-not (Test-Path $other.Value)) { throw "$($other.Value) is not there (see the experiment that builds it)" }
        Say ("  {0}: SHA-256 {1}" -f $other.Key, (Get-FileHash $other.Value -Algorithm SHA256).Hash.ToLower())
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
    Start-VM $VmName
    Open-Guest
    Invoke-Command -Session $script:session { New-Item -ItemType Directory -Force C:\smuga | Out-Null }
    Copy-Item -ToSession $script:session -Path $program -Destination 'C:\smuga\'
    foreach ($other in $others.GetEnumerator()) { Copy-Item -ToSession $script:session -Path $other.Value -Destination "C:\smuga\$($other.Key)" }
    Guest { "  Windows $([Environment]::OSVersion.Version.Build)"; Lab-Network; Lab-Prepare }
    foreach ($label in $Runs) {
        Step "Run '$label'"
        # One run's failure is written down and the next still runs.
        try { Guest { param($run) Lab-Run $run } $label } catch { Say "  RUN '$label' STOPPED: $($_.Exception.Message)"; Say $_.ScriptStackTrace }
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
