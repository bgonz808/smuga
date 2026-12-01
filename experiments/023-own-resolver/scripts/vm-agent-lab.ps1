# Experiment 023 in the clean virtual machine: what name our HTTPS
# requests give the server (`resolvelab agent`). Cloudflare's page
# says back the User-Agent it was sent; only that line is shown.
#
# Elevated, on the host; the guest is put back as it was.
#
#   sudo powershell -NoProfile -ExecutionPolicy Bypass -File vm-agent-lab.ps1 `
#       -Repo <repository> -PasswordFile <file> -Log <file>
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $Checkpoint = 'before-agent-lab'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Say($text) { Write-Host $text }
function Step($text) { Say ("`n== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }

$password = (Get-Content -Path $PasswordFile -Raw).Trim()
$cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
$password = $null
$session = $null
$serving = $null
$wasOff = $false

try {
    Step 'Prepare'
    $state = (Get-VM $VmName).State
    Say "  the virtual machine is $state"
    if ($state -eq 'Off') {
        $wasOff = $true
        if (-not (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) { Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint }
        Start-VM $VmName
    }
    $deadline = (Get-Date).AddMinutes(10)
    while (-not $session) {
        try { $session = New-PSSession -VMName $VmName -Credential $cred -ErrorAction Stop }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 5 }
    }
    # A second one: a session that is running a job takes nothing else.
    $serving = New-PSSession -VMName $VmName -Credential $cred
    $exe = Join-Path $Repo 'experiments\023-own-resolver\built\validate\resolvelab.exe'
    Say ("  resolvelab.exe SHA-256 {0}" -f (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\lab | Out-Null }
    Copy-Item -ToSession $session -Path $exe -Destination 'C:\smuga\lab\'
    Invoke-Command -Session $session {
        $deadline = (Get-Date).AddMinutes(2)
        while (-not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        "  Windows $([Environment]::OSVersion.Version); the network answers"
    } | ForEach-Object { Say $_ }

    Step 'The name our requests give'
    Invoke-Command -Session $session { & C:\smuga\lab\resolvelab.exe agent 2>&1 | ForEach-Object { "    $_" } } | ForEach-Object { Say $_ }
    Say "`nRAN TO THE END"
}
catch {
    Say "`nFAILED: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    try {
        if ($serving) { Remove-PSSession $serving }
        if ($session) { Remove-PSSession $session }
        if ($wasOff) {
            Step 'Put the virtual machine back as it was'
            Stop-VM -Name $VmName -TurnOff -Force
            Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
            Remove-VMSnapshot -VMName $VmName -Name $Checkpoint
            Say "  the virtual machine is $((Get-VM $VmName).State), restored to '$Checkpoint', which is then removed"
        } else {
            Say "`nThe guest was running when this began and is left running."
        }
    } catch { Say "cleanup: $($_.Exception.Message)" }
    Stop-Transcript | Out-Null
}
