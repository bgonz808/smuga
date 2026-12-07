# Experiment 032 in the clean virtual machine: does the product work when
# Windows starts its service with three privileges in place of all that
# SYSTEM has (`smuga-setup install --few-privileges`)?
#
# Two runs, each from the same checkpoint, so that each has to bring the
# driver in for itself:
#   all   `smuga-setup install`: the service as it is installed today
#   few   `smuga-setup install --few-privileges`
# In each: install; the privileges in the running service's token (read
# from the token, not from what was asked for); connect; is the outside
# address another one; restart Windows; the same again; disconnect;
# what the service's log says of errors; uninstall, and what is left.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before, restored between the runs and after). Nothing on the
# host is changed. The tunnel is the guest's; the host's is not touched.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-few-privileges-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# The password file is read here and nowhere printed. The guest needs
# the key experiment 007 caches for its user; this script only looks
# whether the file is there. Addresses are masked in all that is
# written.
#
# Written 2026-12-06; NOT YET RUN (the elevation was not approved when
# it was first started, so nothing ran and the guest was not touched).
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-few-privileges-lab',
    [string[]] $Runs = @('all', 'few')
)

$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Mask([string] $text) {
    $text = [regex]::Replace($text, '\b\d{1,3}(?:\.\d{1,3}){3}\b', '<address>')
    $text = [regex]::Replace($text, '(?<![\w:.])(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}(?![\w:])', '<address>')
    $text = [regex]::Replace($text, '(?<![\w:.])(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?(?![\w])', '<address>')
    [regex]::Replace($text, '\b[a-z]{2}\d+\.nordvpn\.com\b', '<server>')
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
    $global:LabInstalled = Join-Path $env:ProgramFiles 'smuga-poc'
    New-Item -ItemType Directory -Force $global:LabDir | Out-Null

    # A program run to its end or to a time limit: "exit: N" and what it said.
    function Lab-Run([string] $exe, [string] $arguments, [int] $seconds = 60, [switch] $AsSystem) {
        $out = Join-Path $global:LabDir 'run-out.txt'
        $err = Join-Path $global:LabDir 'run-err.txt'
        Remove-Item $out, $err -ErrorAction SilentlyContinue
        if ($AsSystem) {
            # As SYSTEM, by a task: a session opened from the host may
            # not count as a person at the desktop, and the service's
            # pipe answers only those and SYSTEM.
            $line = '/v:on /c ""{0}" {1} > "{2}" 2>&1 & echo exit: !ERRORLEVEL! > "{3}""' -f $exe, $arguments, $out, $err
            $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $line
            Register-ScheduledTask -TaskName 'smuga-lab' -Action $action -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
            Start-ScheduledTask -TaskName 'smuga-lab'
            # The line that says how it ended is written last: wait for it.
            $deadline = (Get-Date).AddSeconds($seconds)
            while (-not (Test-Path $err) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            Start-Sleep -Milliseconds 300
            if (Test-Path $err) { "$(Get-Content $err | Select-Object -First 1)".Trim() }
            else { Stop-ScheduledTask -TaskName 'smuga-lab' -ErrorAction SilentlyContinue; "exit: timed out after $seconds s" }
            Unregister-ScheduledTask -TaskName 'smuga-lab' -Confirm:$false
            if (Test-Path $out) { Get-Content $out }
        } else {
            $p = Start-Process -FilePath $exe -ArgumentList $arguments -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden
            $null = $p.Handle
            if (-not $p.WaitForExit($seconds * 1000)) { Stop-Process -Id $p.Id -Force; "exit: timed out after $seconds s" } else { "exit: $($p.ExitCode)" }
            foreach ($f in $out, $err) { if (Test-Path $f) { Get-Content $f } }
        }
    }

    # The command-line program, as this session if the service answers
    # it, as SYSTEM if not (settled by the first `status`).
    function Lab-Cli([string] $arguments, [int] $seconds = 60) {
        $exe = Join-Path $global:LabInstalled 'smuga.exe'
        if ($null -eq $global:LabCliAsSystem) {
            $first = @(Lab-Run $exe 'status' 30)
            $global:LabCliAsSystem = ($first[0] -ne 'exit: 0')
            "  (the command-line program is run as " + $(if ($global:LabCliAsSystem) { "SYSTEM: as this session, status gave '$($first -join ' | ')'" } else { 'this session' }) + ')'
        }
        if ($global:LabCliAsSystem) { Lab-Run $exe $arguments $seconds -AsSystem } else { Lab-Run $exe $arguments $seconds }
    }

    # This computer's address as the outside sees it. Kept, never printed.
    function Lab-Outside {
        try { ((Invoke-WebRequest -UseBasicParsing -Uri 'https://1.1.1.1/cdn-cgi/trace' -TimeoutSec 15).Content -split "`n" | Where-Object { $_ -like 'ip=*' } | Select-Object -First 1) -replace '^ip=', '' }
        catch { $null }
    }

    if (-not ('Lab.Token' -as [type])) {
        Add-Type -Namespace Lab -Name Token -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
[DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
[DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr info, int length, out int needed);
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeNameW(string system, IntPtr luid, System.Text.StringBuilder name, ref int length);
// The privileges in a process's token: each name, and "(off)" if it is held but not switched on.
public static string[] Privileges(int pid) {
    IntPtr process = OpenProcess(0x1000, false, pid);
    if (process == IntPtr.Zero) throw new Exception("the process cannot be opened: error " + Marshal.GetLastWin32Error());
    IntPtr token;
    if (!OpenProcessToken(process, 8, out token)) throw new Exception("its token cannot be opened: error " + Marshal.GetLastWin32Error());
    int needed;
    GetTokenInformation(token, 3, IntPtr.Zero, 0, out needed);
    IntPtr info = Marshal.AllocHGlobal(needed);
    if (!GetTokenInformation(token, 3, info, needed, out needed)) throw new Exception("its privileges cannot be read: error " + Marshal.GetLastWin32Error());
    int count = Marshal.ReadInt32(info);
    string[] names = new string[count];
    for (int i = 0; i < count; i++) {
        IntPtr entry = IntPtr.Add(info, 4 + i * 12);
        System.Text.StringBuilder name = new System.Text.StringBuilder(128);
        int length = name.Capacity;
        LookupPrivilegeNameW(null, entry, name, ref length);
        names[i] = name.ToString() + ((Marshal.ReadInt32(entry, 8) & 2) != 0 ? "" : " (off)");
    }
    Marshal.FreeHGlobal(info); CloseHandle(token); CloseHandle(process);
    return names;
}
'@
    }

    function Lab-Privileges {
        $service = Get-CimInstance Win32_Service -Filter "Name='smuga-poc'"
        if (-not $service) { return '  the service is not registered' }
        "  the service is $($service.State), start mode $($service.StartMode), account $($service.StartName), process $($service.ProcessId)"
        "  asked for at registration: " + ((sc.exe qprivs smuga-poc | Where-Object { $_ -match 'PRIVILEGES|^\s+:\s|Se\w+Privilege' } | ForEach-Object { ($_ -replace '^.*:\s*', '').Trim() } | Where-Object { $_ }) -join ', ')
        if ($service.ProcessId) {
            try {
                $held = [Lab.Token]::Privileges([int]$service.ProcessId)
                "  in the running service's token: $($held.Count) privileges: " + (($held | Sort-Object) -join ', ')
            } catch { "  the token could not be read: $($_.Exception.Message)" }
        }
    }

    function Lab-State([string] $when) {
        $driver = Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'"
        $sys = "$env:WINDIR\System32\drivers\wireguard.sys"
        "  ${when}: WireGuard driver {0}, wireguard.sys {1}; adapters: {2}" -f $(if ($driver) { $driver.State } else { 'absent' }),
            $(if (Test-Path $sys) { 'v' + (Get-Item $sys).VersionInfo.FileVersion } else { 'absent' }),
            $(((Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object InterfaceDescription -like 'WireGuard*' | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ', ') -replace '^$', 'none')
        $xml = Join-Path $global:LabDir 'filters.xml'
        Remove-Item $xml -ErrorAction SilentlyContinue
        netsh wfp show filters file=$xml | Out-Null
        $ours = if (Test-Path $xml) { @(Select-String -Path $xml -Pattern '7d0c3a52-91b4-4e0e-a3a8-5d1f6b2c0018' -AllMatches | ForEach-Object { $_.Matches }).Count } else { -1 }
        "  ${when}: rules of ours in Windows' filtering: $ours"
        $now = Lab-Outside
        "  ${when}: the outside answers: {0}; the address it sees is {1}" -f [bool]$now, $(if (-not $now) { 'not known' } elseif (-not $global:LabOutsideBefore) { 'not comparable (none was kept)' } elseif ($now -eq $global:LabOutsideBefore) { 'THE SAME as before installing' } else { 'ANOTHER than before installing' })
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

function Run-One([string] $label) {
    $option = if ($label -eq 'few') { '--few-privileges' } else { '' }
    Step "Run '$label': start from the checkpoint"
    if ((Get-VM $VmName).State -ne 'Off') { Stop-VM -Name $VmName -TurnOff -Force }
    Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
    Start-VM $VmName
    Open-Guest
    Invoke-Command -Session $script:session { New-Item -ItemType Directory -Force C:\smuga\pkg | Out-Null }
    Copy-Item -ToSession $script:session -Path ($files | ForEach-Object { Join-Path $Repo "built\winhttp\$_" }) -Destination 'C:\smuga\pkg\'
    Guest {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        "  Windows $([Environment]::OSVersion.Version.Build); this session's kind: " + ((whoami /groups | Select-String 'INTERACTIVE|NETWORK|BATCH|REMOTE' | ForEach-Object { ($_.Line -split '\s{2,}')[0] }) -join ', ')
        "  the key experiment 007 caches for this user is there: " + (Test-Path (Join-Path $env:LOCALAPPDATA 'smuga\dev\nordlynx-key.dpapi'))
        $global:LabOutsideBefore = Lab-Outside
        Lab-State 'before installing'
    }

    Step "Run '$label': smuga-setup install $option"
    Guest { param($option) Lab-Run 'C:\smuga\pkg\smuga-setup.exe' "install $option".Trim() 120 | ForEach-Object { "  $_" } } @($option)
    Start-Sleep -Seconds 5
    Guest { Lab-Privileges }

    Step "Run '$label': connect"
    Guest {
        Lab-Cli 'status' | ForEach-Object { "  status: $_" }
        Lab-Cli 'connect fastest' 180 | ForEach-Object { "  connect: $_" }
        Start-Sleep -Seconds 3
        Lab-Cli 'status' | ForEach-Object { "  status: $_" }
        Lab-State 'connected'
    }

    Step "Run '$label': restart Windows"
    $kept = Invoke-Command -Session $script:session { $global:LabOutsideBefore }
    $asSystem = Invoke-Command -Session $script:session { $global:LabCliAsSystem }
    try { Invoke-Command -Session $script:session { Restart-Computer -Force } } catch { }
    Remove-PSSession $script:session -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 25
    Open-Guest
    Invoke-Command -Session $script:session -ArgumentList $kept, $asSystem { param($kept, $asSystem) $global:LabOutsideBefore = $kept; $global:LabCliAsSystem = $asSystem }
    Start-Sleep -Seconds 20
    Guest {
        Lab-Privileges
        Lab-Cli 'status' | ForEach-Object { "  status: $_" }
        Lab-State 'after the restart'
        Lab-Cli 'connect fastest' 180 | ForEach-Object { "  connect: $_" }
        Start-Sleep -Seconds 3
        Lab-Cli 'status' | ForEach-Object { "  status: $_" }
        Lab-State 'connected again'
    }

    Step "Run '$label': disconnect"
    Guest {
        Lab-Cli 'disconnect' 60 | ForEach-Object { "  disconnect: $_" }
        Start-Sleep -Seconds 3
        Lab-Cli 'status' | ForEach-Object { "  status: $_" }
        Lab-State 'disconnected'
    }

    Step "Run '$label': what the service's log says"
    Guest {
        $log = Join-Path $global:LabInstalled 'data\log\service.log'
        if (Test-Path $log) {
            $lines = Get-Content $log
            "  $($lines.Count) lines; those that speak of trouble, privileges, the driver or the adapter (the last 60):"
            $lines | Select-String -Pattern 'error|fail|denied|refus|cannot|could not|privilege|driver|adapter|warning' | Select-Object -Last 60 | ForEach-Object { "    $($_.Line)" }
        } else { '  there is no service log' }
    }

    Step "Run '$label': smuga-setup uninstall"
    Guest {
        Lab-Run 'C:\smuga\pkg\smuga-setup.exe' 'uninstall' 120 | ForEach-Object { "  $_" }
        Start-Sleep -Seconds 3
        "  the service is registered: " + [bool](Get-CimInstance Win32_Service -Filter "Name='smuga-poc'")
        "  the install folder is there: " + (Test-Path $global:LabInstalled)
        Lab-State 'uninstalled'
    }
}

$files = 'smuga-service.exe', 'smuga-tray.exe', 'smuga.exe', 'smuga-setup.exe', 'wireguard.dll'
try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test installs a driver and a service in it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    if (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue) { throw "a checkpoint named '$Checkpoint' is already there: an earlier run did not finish putting the guest back. Look at it before running again." }
    Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
    $checkpointed = $true
    foreach ($f in $files) { Say ("  {0}: SHA-256 {1}" -f $f, (Get-FileHash (Join-Path $Repo "built\winhttp\$f") -Algorithm SHA256).Hash.ToLower()) }
    foreach ($label in $Runs) { Run-One $label }
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($script:session) {
            # Whatever happened, the guest's tunnel is not left up.
            try { Invoke-Command -Session $script:session { if (Get-Command Lab-Cli -ErrorAction SilentlyContinue) { Lab-Cli 'disconnect' 30 | Out-Null } } } catch { }
            Remove-PSSession $script:session -ErrorAction SilentlyContinue
        }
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
