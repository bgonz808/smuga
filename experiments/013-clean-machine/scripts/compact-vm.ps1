# Experiment 013: shrink the virtual disk file back to what the guest uses.
# The file grows while the image is written and does not shrink by itself.
# A checkpoint puts a differencing disk on top of the base disk, and the base
# must not be changed underneath it, so the "clean" checkpoint is merged
# first and taken again afterwards. Run elevated, with the machine off.
param(
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $Checkpoint = 'clean',
    # When given, the guest is started first to report what occupies its disk.
    [string] $PasswordFile,
    [string] $User = 'smuga',
    [int] $PageFileMB = 1024
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Step($text) { Write-Host ("`n=== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }
function DiskFiles($dir) { Get-ChildItem $dir -Recurse -File | Where-Object Extension -in '.vhdx', '.avhdx' }

try {
    Step 'Preconditions'
    $vm = Get-VM -Name $VmName
    if ($vm.State -ne 'Off') { throw "the virtual machine is $($vm.State); shut it down first" }
    # Checkpoint disks are written beside the disk they sit on.
    $dir = Split-Path (Get-VMHardDiskDrive -VMName $VmName | Select-Object -First 1).Path
    "disk files before: {0:N1} GB" -f ((DiskFiles $dir | Measure-Object Length -Sum).Sum / 1GB)

    if ($PasswordFile) {
        Step 'Inside the guest: what occupies the disk'
        $password = (Get-Content -Path $PasswordFile -Raw).Trim()
        $cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
        function StartAndWait {
            Start-VM -Name $VmName
            $deadline = (Get-Date).AddMinutes(10)
            while ((Get-Date) -lt $deadline) {
                try { Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock { $true } -ErrorAction Stop | Out-Null; return }
                catch { Start-Sleep -Seconds 15 }
            }
            throw 'the guest did not answer within 10 minutes'
        }
        StartAndWait
        Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock {
            'used on C: {0:N1} GB' -f ((Get-PSDrive C).Used / 1GB)
            foreach ($f in 'pagefile.sys', 'swapfile.sys', 'hiberfil.sys') {
                $i = Get-Item "C:/$f" -Force -ErrorAction SilentlyContinue
                if ($i) { '{0}: {1:N1} GB' -f $f, ($i.Length / 1GB) } else { "${f}: absent" }
            }
            (dism /Online /Get-ReservedStorageState /English | Out-String).Trim() -split "`n" | Select-Object -Last 3
            (fsutil storagereserve query C: | Out-String).Trim()
            foreach ($d in 'Windows', 'Windows/WinSxS', 'Windows/System32', 'Windows/SoftwareDistribution', 'Program Files', 'Program Files (x86)', 'Program Files/WindowsApps', 'ProgramData', 'Users') {
                $sum = (Get-ChildItem "C:/$d" -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
                '{0}: {1:N1} GB (apparent size)' -f $d, ($sum / 1GB)
            }
        }

        Step "Inside the guest: fixed $PageFileMB MB page file, hibernation off"
        Invoke-Command -VMName $VmName -Credential $cred -ArgumentList $PageFileMB -ScriptBlock {
            param($mb)
            powercfg /h off
            Get-CimInstance Win32_ComputerSystem | Set-CimInstance -Property @{ AutomaticManagedPagefile = $false }
            Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name PagingFiles -Type MultiString -Value "C:\pagefile.sys $mb $mb"
            'page file setting: ' + ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management').PagingFiles -join '; ')
        }
        # The page file is resized at the next boot.
        Stop-VM -Name $VmName
        StartAndWait
        Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock {
            foreach ($f in 'pagefile.sys', 'hiberfil.sys') {
                $i = Get-Item "C:/$f" -Force -ErrorAction SilentlyContinue
                if ($i) { '{0}: {1:N1} GB' -f $f, ($i.Length / 1GB) } else { "${f}: absent" }
            }
            'used on C: {0:N1} GB' -f ((Get-PSDrive C).Used / 1GB)
        }
        Stop-VM -Name $VmName
    }

    Step 'Merge the checkpoint into the base disk'
    if (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue) {
        Remove-VMSnapshot -VMName $VmName -Name $Checkpoint
    }
    $deadline = (Get-Date).AddMinutes(20)
    while ((DiskFiles $dir | Where-Object Extension -eq '.avhdx') -or (Get-VM -Name $VmName).Status -ne 'Operating normally') {
        if ((Get-Date) -gt $deadline) { throw 'the merge did not finish within 20 minutes' }
        Start-Sleep -Seconds 5
    }
    $vhd = (Get-VMHardDiskDrive -VMName $VmName | Select-Object -First 1).Path
    "base disk: $(Split-Path $vhd -Leaf)"

    Step 'Compact'
    # Full mode needs the disk attached read-only so free space in the file
    # system can be found.
    Mount-VHD -Path $vhd -ReadOnly
    try { Optimize-VHD -Path $vhd -Mode Full } finally { Dismount-VHD -Path $vhd }

    Step 'Checkpoint again'
    Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
    "disk files after: {0:N1} GB" -f ((DiskFiles $dir | Measure-Object Length -Sum).Sum / 1GB)
    "free on C: {0:N1} GB" -f ((Get-PSDrive C).Free / 1GB)
    Write-Host "`nCOMPACT OK"
}
catch {
    Write-Host "`nCOMPACT FAILED: $($_.Exception.Message)"
    Write-Host $_.ScriptStackTrace
}
finally {
    Stop-Transcript | Out-Null
}
