# Experiment 013: build a small, clean Windows 11 Pro virtual machine on
# Hyper-V directly from Microsoft's installer image. Run elevated.
#
# Uses only tools that ship with Windows (DISM, bcdboot, reg, the Storage
# and Hyper-V cmdlets). Nothing is downloaded. The recipe and its sources
# are in ../README.md.
#
# The local account's password is read from -PasswordFile, which must not
# be tracked by git. It is written into the answer file inside the virtual
# disk; Windows Setup removes it from there after first boot.
param(
    [Parameter(Mandatory)] [string] $Iso,
    [Parameter(Mandatory)] [string] $VmDir,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [int] $Index = 6            # Windows 11 Pro in this image
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null

function Step($text) { Write-Host ("`n=== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }
function Run($exe, [string[]] $arguments) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "$exe exited with $LASTEXITCODE" }
}
function FreeLetter {
    foreach ($l in 'R','S','T','U','V','W','X','Y') {
        if (-not (Test-Path "${l}:\") -and $l -notin $script:taken) { $script:taken += $l; return $l }
    }
    throw 'no free drive letter'
}
$script:taken = @()

# Consumer apps to remove. Exact names; anything not listed is kept,
# including the Store, App Installer, the Windows Security app and every
# shared framework (VCLibs, UI.Xaml, .NET Native, WindowsAppRuntime).
$removeApps = @(
    'Clipchamp.Clipchamp', 'Microsoft.BingNews', 'Microsoft.BingSearch', 'Microsoft.BingWeather',
    'Microsoft.Copilot', 'Microsoft.GamingApp', 'Microsoft.GetHelp', 'Microsoft.Getstarted',
    'Microsoft.MicrosoftOfficeHub', 'Microsoft.MicrosoftSolitaireCollection',
    'Microsoft.MicrosoftStickyNotes', 'Microsoft.OutlookForWindows', 'Microsoft.Paint',
    'Microsoft.People', 'Microsoft.PowerAutomateDesktop', 'Microsoft.ScreenSketch', 'Microsoft.Todos',
    'Microsoft.Windows.DevHome', 'Microsoft.Windows.Photos', 'Microsoft.WindowsAlarms',
    'Microsoft.WindowsCamera', 'Microsoft.WindowsFeedbackHub', 'Microsoft.WindowsSoundRecorder',
    'Microsoft.Xbox.TCUI', 'Microsoft.XboxGamingOverlay', 'Microsoft.XboxIdentityProvider',
    'Microsoft.XboxSpeechToTextOverlay', 'Microsoft.YourPhone', 'Microsoft.ZuneMusic',
    'Microsoft.ZuneVideo', 'MicrosoftCorporationII.QuickAssist', 'MicrosoftTeams', 'MSTeams',
    'microsoft.windowscommunicationsapps', 'Microsoft.549981C3F5F10', 'Microsoft.BingSports',
    'Microsoft.BingFinance', 'Microsoft.WindowsMaps', 'Microsoft.MixedReality.Portal',
    'Microsoft.StartExperiencesApp', 'Microsoft.M365Companions', 'Microsoft.Edge.GameAssist'
)

$vhd = Join-Path $VmDir "$VmName.vhdx"
$attached = $false
$isoMounted = $false
try {
    Step 'Preconditions'
    if (Get-VM -Name $VmName -ErrorAction SilentlyContinue) { throw "a virtual machine named $VmName already exists" }
    if (Test-Path $vhd) { throw "$vhd already exists" }
    $password = (Get-Content -Path $PasswordFile -Raw).Trim()
    if ($password.Length -lt 12) { throw 'password file is empty or too short' }
    New-Item -ItemType Directory -Force -Path $VmDir | Out-Null
    "free on C: {0:N1} GB" -f ((Get-PSDrive C).Free / 1GB)

    Step 'Mount the installer image'
    $image = Mount-DiskImage -ImagePath $Iso -PassThru
    $isoMounted = $true
    $wim = "{0}:\sources\install.wim" -f ($image | Get-Volume).DriveLetter
    Get-WindowsImage -ImagePath $wim -Index $Index | Select-Object ImageName, EditionId, Version | Format-List

    Step 'Create and partition the virtual disk'
    New-VHD -Path $vhd -SizeBytes 64GB -Dynamic | Out-Null
    $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
    $attached = $true
    # Initialising as GPT creates the 16 MB reserved partition.
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $s = FreeLetter
    $w = FreeLetter
    # The system partition is created as ordinary data so it can be
    # formatted and given a letter, then retyped as EFI once it is filled.
    $sys = New-Partition -DiskNumber $disk.Number -Size 200MB -DriveLetter $s
    Format-Volume -Partition $sys -FileSystem FAT32 -NewFileSystemLabel 'System' -Confirm:$false | Out-Null
    $win = New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $w
    Format-Volume -Partition $win -FileSystem NTFS -NewFileSystemLabel 'Windows' -Confirm:$false | Out-Null

    Step 'Apply Windows 11 Pro, compressed'
    Run dism.exe @('/Apply-Image', "/ImageFile:$wim", "/Index:$Index", "/ApplyDir:${w}:\", '/Compact', '/English')

    Step 'Write boot files'
    Run bcdboot.exe @("${w}:\Windows", '/s', "${s}:", '/f', 'UEFI')

    Step 'Remove consumer apps'
    $before = Get-AppxProvisionedPackage -Path "${w}:\"
    "provisioned packages before: $($before.Count)"
    foreach ($p in $before) {
        if ($p.DisplayName -in $removeApps) {
            try {
                Remove-AppxProvisionedPackage -Path "${w}:\" -PackageName $p.PackageName | Out-Null
                "removed  $($p.DisplayName)"
            } catch { "FAILED   $($p.DisplayName): $($_.Exception.Message)" }
        }
    }
    $after = Get-AppxProvisionedPackage -Path "${w}:\"
    "provisioned packages after: $($after.Count)"
    "kept: " + (($after.DisplayName | Sort-Object) -join ', ')

    Step 'Answer file'
    $component = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"'
    $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $component>
      <ComputerName>$VmName</ComputerName>
      <TimeZone>Pacific Standard Time</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $component>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $component>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>$User</Name>
            <Group>Administrators</Group>
            <Password><Value>$password</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>$User</Username>
        <Password><Value>$password</Value><PlainText>true</PlainText></Password>
      </AutoLogon>
    </component>
  </settings>
</unattend>
"@
    New-Item -ItemType Directory -Force -Path "${w}:\Windows\Panther" | Out-Null
    [IO.File]::WriteAllText("${w}:\Windows\Panther\unattend.xml", $xml, (New-Object Text.UTF8Encoding($false)))
    'written'

    Step 'Offline settings: hold Windows Update, no automatic app installs'
    Run reg.exe @('load', 'HKLM\SMUGA_SOFT', "${w}:\Windows\System32\config\SOFTWARE")
    try {
        Run reg.exe @('add', 'HKLM\SMUGA_SOFT\Policies\Microsoft\Windows\WindowsUpdate\AU', '/v', 'NoAutoUpdate', '/t', 'REG_DWORD', '/d', '1', '/f')
        Run reg.exe @('add', 'HKLM\SMUGA_SOFT\Microsoft\Windows\CurrentVersion\OOBE', '/v', 'BypassNRO', '/t', 'REG_DWORD', '/d', '1', '/f')
    } finally {
        [gc]::Collect(); Run reg.exe @('unload', 'HKLM\SMUGA_SOFT')
    }
    Run reg.exe @('load', 'HKLM\SMUGA_USER', "${w}:\Users\Default\NTUSER.DAT")
    try {
        $cdm = 'HKLM\SMUGA_USER\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
        foreach ($v in 'SilentInstalledAppsEnabled', 'ContentDeliveryAllowed', 'OemPreInstalledAppsEnabled', 'PreInstalledAppsEnabled') {
            Run reg.exe @('add', $cdm, '/v', $v, '/t', 'REG_DWORD', '/d', '0', '/f')
        }
    } finally {
        [gc]::Collect(); Run reg.exe @('unload', 'HKLM\SMUGA_USER')
    }

    Step 'Finish the disk'
    "used on the Windows partition: {0:N1} GB" -f (((Get-Volume -DriveLetter $w).Size - (Get-Volume -DriveLetter $w).SizeRemaining) / 1GB)
    Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $sys.PartitionNumber -AccessPath "${s}:\"
    Set-Partition -DiskNumber $disk.Number -PartitionNumber $sys.PartitionNumber -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
    Dismount-VHD -Path $vhd
    $attached = $false
    Dismount-DiskImage -ImagePath $Iso | Out-Null
    $isoMounted = $false
    "virtual disk file: {0:N1} GB" -f ((Get-Item $vhd).Length / 1GB)

    Step 'Create the virtual machine'
    New-VM -Name $VmName -Generation 2 -MemoryStartupBytes 8GB -VHDPath $vhd -SwitchName 'Default Switch' -Path $VmDir | Out-Null
    Set-VMProcessor -VMName $VmName -Count 4
    Set-VMMemory -VMName $VmName -DynamicMemoryEnabled $true -MinimumBytes 2GB -MaximumBytes 8GB
    Set-VMFirmware -VMName $VmName -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
    Set-VMKeyProtector -VMName $VmName -NewLocalKeyProtector
    Enable-VMTPM -VMName $VmName
    Set-VM -Name $VmName -AutomaticCheckpointsEnabled $false -CheckpointType Standard -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    Enable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface'
    Start-VM -Name $VmName

    Step 'Wait for first boot to finish (up to 30 minutes)'
    $cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
    $ready = $false
    $deadline = (Get-Date).AddMinutes(30)
    while ((Get-Date) -lt $deadline) {
        try {
            $who = Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock { whoami } -ErrorAction Stop
            "guest answered as $who"; $ready = $true; break
        } catch { Start-Sleep -Seconds 20 }
    }
    if (-not $ready) { throw 'the guest did not accept PowerShell Direct within 30 minutes; setup may be waiting on a screen' }
    # Let first-logon work settle.
    Start-Sleep -Seconds 90

    Step 'Inside the guest: hibernation and reserved storage off; report state'
    Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock {
        powercfg /h off
        dism /Online /Set-ReservedStorageState /State:Disabled /English | Select-String 'success|Error'
        'windows: ' + (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').DisplayVersion + ' build ' + [Environment]::OSVersion.Version.Build + '.' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
        'services: ' + ((Get-Service BFE, mpssvc, WinDefend, vmicvmsession | ForEach-Object { $_.Name + '=' + $_.Status }) -join ', ')
        'secure boot: ' + (Confirm-SecureBootUEFI)
        'tpm present: ' + (Get-Tpm).TpmPresent
        'wireguard driver present: ' + [bool](Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'")
        'wireguard.sys present: ' + (Test-Path "$env:WINDIR\System32\drivers\wireguard.sys")
        'nord software present: ' + (Test-Path "$env:ProgramFiles\NordVPN")
        (compact /CompactOS:Query | Select-Object -First 2) -join ' '
        'used on C: {0:N1} GB' -f ((Get-PSDrive C).Used / 1GB)
        'answer file still holds a password: ' + [bool](Select-String -Path "$env:WINDIR\Panther\unattend.xml" -Pattern '<PlainText>true' -Quiet -ErrorAction SilentlyContinue)
    }

    Step 'Shut down and checkpoint'
    Stop-VM -Name $VmName
    Checkpoint-VM -Name $VmName -SnapshotName 'clean'
    "virtual disk file: {0:N1} GB" -f ((Get-Item $vhd).Length / 1GB)
    "free on C: {0:N1} GB" -f ((Get-PSDrive C).Free / 1GB)
    Write-Host "`nBUILD OK"
}
catch {
    Write-Host "`nBUILD FAILED: $($_.Exception.Message)"
    Write-Host $_.ScriptStackTrace
    if ($attached) { try { Dismount-VHD -Path $vhd } catch {} }
    if ($isoMounted) { try { Dismount-DiskImage -ImagePath $Iso | Out-Null } catch {} }
}
finally {
    Stop-Transcript | Out-Null
}
