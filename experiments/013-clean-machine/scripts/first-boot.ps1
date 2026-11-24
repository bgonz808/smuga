# Experiment 013: start the virtual machine made by build-vm.ps1, wait for
# Windows to finish its first boot, apply the settings that only work on a
# running system, report the machine's state, and checkpoint it as "clean".
# Run elevated.
param(
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [int] $WaitMinutes = 30
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Step($text) { Write-Host ("`n=== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }

try {
    Step 'Start the virtual machine'
    $password = (Get-Content -Path $PasswordFile -Raw).Trim()
    $cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
    # See build-vm.ps1: a virtual TPM cannot start on this host.
    if ((Get-VMSecurity -VMName $VmName).TpmEnabled) { Disable-VMTPM -VMName $VmName; 'virtual TPM switched off' }
    if ((Get-VM -Name $VmName).State -ne 'Running') { Start-VM -Name $VmName }
    "state: $((Get-VM -Name $VmName).State)"

    Step "Wait for first boot to finish (up to $WaitMinutes minutes)"
    $ready = $false
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    while ((Get-Date) -lt $deadline) {
        try {
            $who = Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock { whoami } -ErrorAction Stop
            "guest answered as $who"; $ready = $true; break
        } catch { Start-Sleep -Seconds 20 }
    }
    if (-not $ready) { throw "the guest did not accept PowerShell Direct within $WaitMinutes minutes; setup may be waiting on a screen" }
    # Let first-logon work settle.
    Start-Sleep -Seconds 90

    Step 'Inside the guest: hibernation and reserved storage off; report state'
    Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock {
        powercfg /h off
        dism /Online /Set-ReservedStorageState /State:Disabled /English | Select-String 'success|Error'
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        'windows: ' + (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + $cv.DisplayVersion + ' build ' + $cv.CurrentBuild + '.' + $cv.UBR
        'services: ' + ((Get-Service BFE, mpssvc, WinDefend, vmicvmsession | ForEach-Object { $_.Name + '=' + $_.Status }) -join ', ')
        'secure boot: ' + (Confirm-SecureBootUEFI)
        'tpm present: ' + (Get-Tpm).TpmPresent
        'wireguard driver registered: ' + [bool](Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'")
        'wireguard.sys present: ' + (Test-Path "$env:WINDIR\System32\drivers\wireguard.sys")
        'nord software present: ' + (Test-Path "$env:ProgramFiles\NordVPN")
        'network: ' + [bool](Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
        ((compact /CompactOS:Query | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' ')
        'used on C: {0:N1} GB' -f ((Get-PSDrive C).Used / 1GB)
        'answer file still holds a password: ' + [bool](Select-String -Path "$env:WINDIR\Panther\unattend.xml" -Pattern '<PlainText>true' -Quiet -ErrorAction SilentlyContinue)
    }

    Step 'Shut down and checkpoint'
    Stop-VM -Name $VmName
    Checkpoint-VM -Name $VmName -SnapshotName 'clean'
    $vhd = (Get-VMHardDiskDrive -VMName $VmName | Select-Object -First 1).Path
    "virtual machine files: {0:N1} GB" -f ((Get-ChildItem (Split-Path $vhd) -Recurse -File | Where-Object Extension -in '.vhdx', '.avhdx' | Measure-Object Length -Sum).Sum / 1GB)
    "free on C: {0:N1} GB" -f ((Get-PSDrive C).Free / 1GB)
    Write-Host "`nFIRST BOOT OK"
}
catch {
    Write-Host "`nFIRST BOOT FAILED: $($_.Exception.Message)"
    Write-Host $_.ScriptStackTrace
}
finally {
    Stop-Transcript | Out-Null
}
