# Experiment 028 in the clean virtual machine: the product's DNS-over-HTTPS
# call on a WireGuard-NT adapter, brought up as libtelio does. On the owner's
# computer it failed at every
# connection attempt with Windows error 1021 ("Cannot create a stable subkey
# under a volatile parent key"). dohlab.exe makes an adapter as libtelio
# does (the product's own wireguard.dll), makes the product's call, three
# ways: as-is; with the adapter's key in Dnscache made a lasting one before
# the adapter exists; with it deleted and made again a lasting one.
#
# Elevated, on the host. The guest is put back as it was (a checkpoint
# taken before and restored after). Nothing on the host is changed.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-doh-wgnt-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-doh-wgnt-lab'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Say($text) { Write-Host $text }
function Step($text) { Say ("`n== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }
$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
$password = $null
$session = $null
$wasOff = $false
try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -ne 'Off') { throw 'the guest is running: this test installs a driver in it, so it runs only on a guest that was off (to be put back by its checkpoint)' }
    $wasOff = $true
    if (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) { Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint }
    Start-VM $VmName
    $deadline = (Get-Date).AddMinutes(10)
    while (-not $session) {
        try { $session = New-PSSession -VMName $VmName -Credential $cred -ErrorAction Stop }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 5 }
    }
    $dohlab = Join-Path $Repo 'experiments\028-doh-on-wireguard-nt\dohlab\target\release\dohlab.exe'
    $dll = Join-Path $Repo 'experiments\021-own-glue\built\winhttp\wireguard.dll'
    foreach ($f in @($dohlab, $dll)) { Say ("  {0}: SHA-256 {1}" -f $f.Substring($Repo.Length), (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()) }
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\doh | Out-Null }
    Copy-Item -ToSession $session -Path $dohlab, $dll -Destination 'C:\smuga\doh\'
    Invoke-Command -Session $session { "  Windows $([Environment]::OSVersion.Version)" } | ForEach-Object { Say $_ }
    # Each run: a variant (its own adapter identity) and its steps (dohlab.exe's header).
    $runs = @(
        @(1, "the owner's state, made by hand: a volatile key left by an earlier connection; no remedy", 'create up address close makevolatile report create up address report call close'),
        @(2, "the owner's state; the product's remedy; then a network change", 'create up address close makevolatile report create up address report productcall nicrestart tree close'),
        @(3, "the key made volatile while the adapter is up; the product's remedy; then a network change", 'create up address makevolatile report productcall nicrestart tree close'),
        @(4, "nothing wrong: the product's remedy must do nothing", 'create up address report productcall tree close')
    )
    foreach ($r in $runs) {
        Step "Run $($r[0]): $($r[1])"
        Invoke-Command -Session $session -ArgumentList $r[0], $r[2] {
            param($variant, $steps)
            $out = & C:\smuga\doh\dohlab.exe C:\smuga\doh\wireguard.dll $variant ($steps -split ' ') 2>&1
            "  exit $LASTEXITCODE"
            $out | ForEach-Object { "  $_" }
        } | ForEach-Object { Say $_ }
    }
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($session) { Remove-PSSession $session }
        if ($wasOff) {
            Step 'Put the virtual machine back as it was'
            Stop-VM -Name $VmName -TurnOff -Force
            Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
            Remove-VMSnapshot -VMName $VmName -Name $Checkpoint
            Say "  the virtual machine is $((Get-VM $VmName).State), restored to '$Checkpoint', which is then removed"
        }
    } catch { Say "cleanup: $($_.Exception.Message)" }
    Stop-Transcript | Out-Null
}
