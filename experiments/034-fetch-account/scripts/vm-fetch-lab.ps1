# Experiment 034 in the clean virtual machine: can the product's own
# requests to the internet be made by a service of a lesser account, and
# what is such a service then refused?
#
# One test service (built/fetchlab.exe) is registered three times in the
# guest: as LocalSystem, standing in for our service; as LocalService,
# doing nothing; and as the one under test, which is set up six ways in
# turn and each time says what its token is, makes the requests, tries
# what it should be refused, and stops:
#
#   system            LocalSystem. The control: here the things a lesser
#                     account is refused must be seen to succeed.
#   localservice      LocalService, as Windows gives it.
#   sid               the same, with an identity of its own in its token
#                     (sc sidtype unrestricted).
#   restricted-only   its own identity, restricted (sc sidtype
#                     restricted): it may write only where that identity
#                     is named.
#   one-privilege     own identity, unrestricted, and one privilege
#                     (sc privs SeChangeNotifyPrivilege).
#   restricted        own identity, restricted, and one privilege: what
#                     is proposed.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed. No
# tunnel is made. The guest asks Nord's API for one server and a public
# resolver for one name, as the product does; of the replies only the
# length and the count are written down.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\vm-fetch-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file> [-Runs system,restricted]
#
# Give every path in full: the elevated window does not start in the
# folder it was asked from. The password file is read here and nowhere
# printed.
#
# Run 2026-12-06 (results/run-2026-12-06.txt).
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-fetch-lab',
    [string[]] $Runs = @('system', 'localservice', 'sid', 'restricted-only', 'one-privilege', 'restricted')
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
    function Lab-Prepare {
        New-Item -ItemType Directory -Force $Install, $Folder, "$Folder\account-only" | Out-Null
        Copy-Item C:\smuga\fetchlab.exe $Install -Force
        "  the program, in $Install, as $(& "$Install\fetchlab.exe" say)"
        "  who may do what there: $((icacls.exe $Install | Where-Object { "$_".Trim() -and "$_" -notmatch 'Successfully' } | ForEach-Object { "$_".Replace($Install, '').Trim() }) -join '; ')"
        # The identity Windows gives a service of this name, whether or
        # not the service exists yet.
        $global:Sid = ((sc.exe showsid $Under) -match 'SERVICE SID') -replace '.*:\s*', ''
        "  the identity of a service named ${Under}: $Sid"
        Lab-Sc "create $Under-up binPath= `"\`"$Install\fetchlab.exe\`" up $Sid`" obj= LocalSystem start= demand"
        Lab-Sc "create $Under-peer binPath= `"\`"$Install\fetchlab.exe\`" peer`" obj= `"NT AUTHORITY\LocalService`" password= `"`" start= demand"
        Lab-Sc "create $Under binPath= `"\`"$Install\fetchlab.exe\`" fetch none`" obj= LocalSystem start= demand"
        # The folder for reports: SYSTEM, administrators, the account
        # LocalService, and that identity. The folder inside it: the
        # account, and not the identity. After the services are
        # registered: before, Windows knows no name for the identity and
        # icacls refuses it (the first try, 2026-12-06).
        $said = (icacls.exe $Folder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' "*${Sid}:(OI)(CI)M" 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' | '
        if ($LASTEXITCODE -ne 0) { throw "icacls on ${Folder}: $said" }
        $said = (icacls.exe "$Folder\account-only" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' | '
        if ($LASTEXITCODE -ne 0) { throw "icacls on $Folder\account-only: $said" }
        foreach ($f in $Folder, "$Folder\account-only") {
            "  who may do what in ${f}: $((icacls.exe $f | Where-Object { "$_".Trim() -and "$_" -notmatch 'Successfully' } | ForEach-Object { "$_".Replace($f, '').Trim() }) -join '; ')"
        }
        foreach ($name in "$Under-up", "$Under-peer") {
            Start-Service $name
            "  $name is $((Get-Service $name).Status), process $((Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId), as $((Get-CimInstance Win32_Service -Filter "Name='$name'").StartName)"
        }
        Start-Sleep -Seconds 1
        "  written by them: $((Get-ChildItem $Folder -File).Name -join ', ')"
    }
    function Lab-Run([string] $run) {
        $account, $sidtype, $privileges = switch ($run) {
            'system'          { 'LocalSystem', 'none', '' }
            'localservice'    { 'NT AUTHORITY\LocalService', 'none', '' }
            'sid'             { 'NT AUTHORITY\LocalService', 'unrestricted', '' }
            'restricted-only' { 'NT AUTHORITY\LocalService', 'restricted', '' }
            'one-privilege'   { 'NT AUTHORITY\LocalService', 'unrestricted', 'SeChangeNotifyPrivilege' }
            'restricted'      { 'NT AUTHORITY\LocalService', 'restricted', 'SeChangeNotifyPrivilege' }
            default           { throw "no run named '$run'" }
        }
        # The list of privileges, once set, stays for the runs after it:
        # the order above is the order to run them in. What each run
        # really had is in its report (the token's own list).
        Remove-Item "$Folder\report.txt" -ErrorAction SilentlyContinue
        if ($account -eq 'LocalSystem') { Lab-Sc "config $Under binPath= `"\`"$Install\fetchlab.exe\`" fetch $run`" obj= LocalSystem" }
        else { Lab-Sc "config $Under binPath= `"\`"$Install\fetchlab.exe\`" fetch $run`" obj= `"$account`" password= `"`"" }
        Lab-Sc "sidtype $Under $sidtype"
        if ($privileges) { Lab-Sc "privs $Under $privileges" }
        Lab-Sc "qsidtype $Under"
        Lab-Sc "qprivs $Under"
        try { Start-Service $Under -ErrorAction Stop; "  started" } catch { "  START FAILED: $($_.Exception.Message)" }
        if (-not (Lab-Wait $Under 'Stopped' 150)) {
            "  STILL RUNNING after 150 s: ended by force"
            $id = (Get-CimInstance Win32_Service -Filter "Name='$Under'").ProcessId
            if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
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
