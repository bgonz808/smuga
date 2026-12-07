# Experiment 033 in the clean virtual machine: may a service that
# arrives inside an MSIX package, run as LocalSystem, have WireGuard's
# library bring its driver in and make an adapter?
#
# Two runs, each from the same checkpoint (the guest holds WireGuard's
# driver 0.10; the library in the test is 1.1, so making an adapter
# means installing a driver):
#   classic   the test service registered the ordinary way (sc create):
#             shows the test service itself does what it is for
#   msix      the same program as the service of a signed package:
#             the certificate trusted in the guest, the package added,
#             the service started, its report read, the package removed,
#             and what is left looked at
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before, restored between the runs and after). Nothing on the
# host is changed. No tunnel is made and nothing of Nord's is involved:
# the adapter is made and closed again, with no peer.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-msix-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
#
# The password file is read here and nowhere printed.
# Run 2026-12-06 (results/run-2026-12-06.txt).
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-msix-lab',
    [string[]] $Runs = @('classic', 'msix')
)

$ErrorActionPreference = 'Stop'
# Started with -File, a list given as a,b arrives as one word.
$Runs = @($Runs | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
Start-Transcript -Path $Log -Force | Out-Null
function Mask([string] $text) {
    $text = [regex]::Replace($text, '\b\d{1,3}(?:\.\d{1,3}){3}\b', '<address>')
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
    function Lab-Driver([string] $when) {
        $driver = Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'"
        $sys = "$env:WINDIR\System32\drivers\wireguard.sys"
        "  ${when}: WireGuard driver {0}, wireguard.sys {1}; adapters: {2}" -f $(if ($driver) { $driver.State } else { 'absent' }),
            $(if (Test-Path $sys) { 'v' + (Get-Item $sys).VersionInfo.FileVersion } else { 'absent' }),
            $(((Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -like '*WireGuard*' -or $_.InterfaceDescription -like '*msixlab*' -or $_.Name -eq 'msixlab' } | ForEach-Object { "$($_.Name)=$($_.Status), '$($_.InterfaceDescription)'" }) -join '; ') -replace '^$', 'none')
    }
    function Lab-Service {
        $service = Get-CimInstance Win32_Service -Filter "Name='smugamsixlab'"
        if ($service) { "  the service is registered: $($service.State), start $($service.StartMode), account $($service.StartName), program $($service.PathName)" }
        else { '  NO SERVICE named smugamsixlab is registered' }
    }
    # Start the service and wait for it to have stopped again; then its report.
    function Lab-StartAndReport {
        foreach ($f in 'C:\ProgramData\smuga-msixlab\report.txt', 'C:\Windows\Temp\smuga-msixlab-report.txt') { Remove-Item $f -ErrorAction SilentlyContinue }
        sc.exe start smugamsixlab | Where-Object { $_.Trim() } | Select-Object -First 4 | ForEach-Object { "  sc start: $($_.Trim())" }
        $deadline = (Get-Date).AddSeconds(150)
        Start-Sleep -Seconds 2
        while ((Get-Service smugamsixlab -ErrorAction SilentlyContinue).Status -notin 'Stopped', $null -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
        "  the service is now: $((Get-Service smugamsixlab -ErrorAction SilentlyContinue).Status)"
        $report = 'C:\ProgramData\smuga-msixlab\report.txt', 'C:\Windows\Temp\smuga-msixlab-report.txt' | Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($report) { "  its report ($report):"; Get-Content $report | ForEach-Object { "    $_" } }
        else { '  IT LEFT NO REPORT' }
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-3) } -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match 'smugamsixlab' } | Select-Object -First 4 | ForEach-Object { "  Windows' service manager: " + ($_.Message -split "`n")[0].Trim() }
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
    Step "Run '$label': start from the checkpoint"
    if (-not $script:fresh) {
        if ($script:session) { Remove-PSSession $script:session -ErrorAction SilentlyContinue; $script:session = $null }
        if ((Get-VM $VmName).State -ne 'Off') { Stop-VM -Name $VmName -TurnOff -Force }
        Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
    }
    $script:fresh = $false
    Start-VM $VmName
    Open-Guest
    Invoke-Command -Session $script:session { New-Item -ItemType Directory -Force C:\smuga\msixlab\classic | Out-Null }
    Guest { "  Windows $([Environment]::OSVersion.Version.Build)"; Lab-Driver 'before' }

    if ($label -eq 'classic') {
        Copy-Item -ToSession $script:session -Path (Join-Path $built 'msixlab.exe'), (Join-Path $built 'package\wireguard.dll') -Destination 'C:\smuga\msixlab\classic\'
        Step "Run '$label': the test service, registered the ordinary way"
        Guest {
            sc.exe create smugamsixlab binPath= 'C:\smuga\msixlab\classic\msixlab.exe' start= demand | Where-Object { $_.Trim() } | ForEach-Object { "  sc create: $($_.Trim())" }
            Lab-Service
            Lab-StartAndReport
            Lab-Driver 'after'
            sc.exe delete smugamsixlab | Where-Object { $_.Trim() } | ForEach-Object { "  sc delete: $($_.Trim())" }
        }
        return
    }

    Copy-Item -ToSession $script:session -Path (Join-Path $built 'lab.msix'), (Join-Path $built 'lab.cer') -Destination 'C:\smuga\msixlab\'
    Step "Run '$label': trust the certificate in the guest, add the package"
    Guest {
        Import-Certificate -FilePath C:\smuga\msixlab\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | ForEach-Object { "  trusted in this guest (machine, Trusted People): $($_.Subject)" }
        $since = Get-Date
        $added = $false
        try { Add-AppxPackage -Path C:\smuga\msixlab\lab.msix -ErrorAction Stop; $added = $true; '  Add-AppxPackage: done' }
        catch { "  Add-AppxPackage: FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 6) -join ' | ') }
        if (-not $added) {
            # For the whole computer, by Windows' servicing: the other way a package is put on.
            try { Add-AppxProvisionedPackage -Online -PackagePath C:\smuga\msixlab\lab.msix -SkipLicense -ErrorAction Stop | Out-Null; '  Add-AppxProvisionedPackage: done' }
            catch { "  Add-AppxProvisionedPackage: FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | ') }
        }
        Get-WinEvent -LogName 'Microsoft-Windows-AppXDeploymentServer/Operational' -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $since -and $_.Level -le 3 } |
            Select-Object -First 10 | ForEach-Object { "  deployment log, $($_.LevelDisplayName) $($_.Id): " + (($_.Message -split "`n")[0].Trim()) }
        $package = @(Get-AppxPackage -AllUsers -Name SmugaMsixLab -ErrorAction SilentlyContinue)[0]
        if ($package) { "  package: $($package.PackageFullName), status $($package.Status), at $($package.InstallLocation)" } else { '  NO PACKAGE of that name is on the computer' }
        Lab-Service
    }

    Step "Run '$label': start the packaged service"
    Guest {
        if (Get-Service smugamsixlab -ErrorAction SilentlyContinue) { Lab-StartAndReport } else { '  no service to start' }
        Lab-Driver 'after'
    }

    Step "Run '$label': remove the package"
    Guest {
        $package = @(Get-AppxPackage -AllUsers -Name SmugaMsixLab -ErrorAction SilentlyContinue)[0]
        if (-not $package) { '  no package to remove'; return }
        $where = $package.InstallLocation
        try { Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop; '  Remove-AppxPackage: done' }
        catch { "  Remove-AppxPackage: FAILED: " + (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | ') }
        Start-Sleep -Seconds 5
        "  after removal: the package is on the computer: " + [bool](Get-AppxPackage -AllUsers -Name SmugaMsixLab -ErrorAction SilentlyContinue) + "; its folder is there: " + $(if ($where) { Test-Path $where } else { 'unknown' })
        Lab-Service
        Lab-Driver 'after removal'
        "  after removal: the report is still there: " + [bool]('C:\ProgramData\smuga-msixlab\report.txt', 'C:\Windows\Temp\smuga-msixlab-report.txt' | Where-Object { Test-Path $_ })
    }
}

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test installs a driver and a package in it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    foreach ($f in 'msixlab.exe', 'lab.msix', 'lab.cer', 'package\wireguard.dll') {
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
    foreach ($label in $Runs) { Run-One $label }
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
