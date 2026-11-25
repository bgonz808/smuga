# Experiment 015: run the persistence tool inside the experiment 013
# virtual machine, rebooting it between steps. Everything goes over
# PowerShell Direct, which does not use the guest's network, so the guest
# stays controllable while its traffic is blocked. Run elevated.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    # Taken before anything is changed, to return to if recovery fails.
    [string] $Checkpoint = 'before-015'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
$report = New-Object System.Collections.Generic.List[string]
function Say($text) { Write-Host $text; $report.Add($text) }
function Step($text) { Say ("`n== " + $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))

function Guest([scriptblock] $block, $arguments) {
    Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock $block -ArgumentList $arguments
}
function WaitForGuest {
    $deadline = (Get-Date).AddMinutes(10)
    while ($true) {
        try { Guest { $true } | Out-Null; return }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 5 }
    }
}
# Run the tool in the guest with the given arguments; record its output.
function Tool([string[]] $arguments) {
    $r = Guest { param($a) $o = & C:\smuga\smuga-exp-015.exe @a 2>&1 | ForEach-Object { "$_" }; @{ code = $LASTEXITCODE; out = $o } } (, $arguments)
    foreach ($line in $r.out) { Say "  $line" }
    if ($r.code -ne 0) { Say ("  exit code 0x{0:X}" -f $r.code) }
}
function Reboot {
    $t = Get-Date
    Stop-VM -Name $VmName
    Start-VM -Name $VmName
    WaitForGuest
    Say ("  rebooted; guest answered after {0:N0} s" -f ((Get-Date) - $t).TotalSeconds)
}
# How long until the outside world is reachable again, up to two minutes.
function WaitForNetwork {
    $t = Get-Date
    while (((Get-Date) - $t).TotalSeconds -lt 120) {
        $o = Guest { (& C:\smuga\smuga-exp-015.exe probe) -join ' ' }
        if ($o -match 'outside=true') { Say ("  network back after {0:N0} s" -f ((Get-Date) - $t).TotalSeconds); return }
        Start-Sleep -Seconds 3
    }
    Say '  network NOT back after 120 s'
}

try {
    $exe = Join-Path $Repo 'experiments\015-kill-switch-persistence\harness\target\x86_64-pc-windows-msvc\release\smuga-exp-015.exe'
    Say ('tool sha256: ' + (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())

    if ((Get-VM -Name $VmName).State -eq 'Off' -and -not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) {
        Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
        Say "checkpoint '$Checkpoint' taken"
    }
    if ((Get-VM -Name $VmName).State -ne 'Running') { Start-VM -Name $VmName }
    WaitForGuest
    $session = New-PSSession -VMName $VmName -Credential $cred
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga | Out-Null }
    Copy-Item -ToSession $session -Path $exe -Destination C:\smuga\
    Remove-PSSession $session
    Say ('guest: ' + (Guest { (Get-CimInstance Win32_OperatingSystem).Caption + ' build ' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild }))

    Step 'A. Baseline'
    Tool 'status'; Tool 'probe'

    Step 'B. Static filters: added, then the process exits'
    Tool 'engage', 'static'; Tool 'status'; Tool 'probe'
    Step 'B. Static filters after a reboot'
    Reboot; Tool 'status'; Tool 'probe'
    Tool 'off'; Tool 'status'

    Step 'C. Boot-time filters only: added, then the process exits'
    Tool 'engage', 'boot'; Tool 'status'; Tool 'probe'
    Step 'C. Boot-time filters only, after a reboot'
    Reboot; Tool 'status'; Tool 'probe'
    Tool 'off'; Tool 'status'; WaitForNetwork

    Step 'D. Persistent and boot-time filters: added, then the process exits'
    Tool 'engage', 'persistent+boot'; Tool 'status'; Tool 'probe'
    Step 'D. Persistent and boot-time filters after a reboot'
    Reboot; Tool 'status'; Tool 'probe'
    Step 'D. Recovery: off, from a separate process'
    Tool 'off'; Tool 'status'; WaitForNetwork
    Step 'D. Recovery: off a second time'
    Tool 'off'
    Step 'D. After recovery and another reboot'
    Reboot; Tool 'status'; WaitForNetwork

    Say "`nRUN COMPLETE"
}
catch {
    Say "`nRUN FAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
    Say "If the guest is left blocked: Restore-VMSnapshot -VMName $VmName -Name $Checkpoint"
}
finally {
    $out = Join-Path $Repo 'experiments\015-kill-switch-persistence\out'
    New-Item -ItemType Directory -Force $out | Out-Null
    $report.Add("`nrun finished (UTC): " + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    $report | Set-Content -Path (Join-Path $out 'result.txt') -Encoding UTF8
    Stop-VM -Name $VmName -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
    Write-Host "`nDone. This window can be closed."
    Start-Sleep -Seconds 15
}
