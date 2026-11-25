# Experiment 013: the test itself. Copies the harnesses and the upstream
# wireguard.dll into the clean virtual machine and runs them there over
# PowerShell Direct, which reaches the guest without using its network, so
# a guest whose traffic is blocked stays controllable.
#
# The Nord access token is entered by the owner in a small window. It is held
# in memory, handed to the guest process as an environment variable, and
# never written to disk, to the log or to the result files. Run elevated.
param(
    [Parameter(Mandatory)] [string] $Repo,
    [Parameter(Mandatory)] [string] $PasswordFile,
    [Parameter(Mandatory)] [string] $Log,
    [string] $VmName = 'smuga-clean',
    [string] $User = 'smuga',
    [string] $DllZip = 'third_party\wireguard-nt-upstream\wireguard-nt-0.10.1.zip',
    [string] $DllSha256 = 'd2ad6ce25634776f5067fd9d5750a5e3d2add1adde98eb1f56a2df194d0e9cbb',
    [int] $HoldSecs = 60,
    # Where each harness was built, under its harness folder. The default is
    # the build with the C runtime linked in: a clean Windows has no
    # VCRUNTIME140.dll, and the ordinary build fails there with 0xC0000135.
    [string] $BuildDir = 'target\static\x86_64-pc-windows-msvc\release'
)
$ErrorActionPreference = 'Stop'
Start-Transcript -Path $Log -Force | Out-Null
function Step($text) { Write-Host ("`n=== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }
$session = $null
$passed = $false
# A small window with a masked box. Ctrl+V works in it, unlike in a console,
# and the clipboard is left alone. Asked for first, so the slow steps that
# follow need nobody at the keyboard.
function Read-Token {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $form = New-Object Windows.Forms.Form -Property @{
        Text = 'smuga experiment 013'; ClientSize = New-Object Drawing.Size(460, 150); TopMost = $true
        StartPosition = 'CenterScreen'; FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false }
    $label = New-Object Windows.Forms.Label -Property @{
        Text = 'Nord access token (64 hex characters). It is kept in memory only.'
        Location = New-Object Drawing.Point(12, 12); Size = New-Object Drawing.Size(436, 20) }
    $box = New-Object Windows.Forms.TextBox -Property @{
        UseSystemPasswordChar = $true; Location = New-Object Drawing.Point(12, 40); Size = New-Object Drawing.Size(436, 24) }
    $note = New-Object Windows.Forms.Label -Property @{
        ForeColor = 'Firebrick'; Location = New-Object Drawing.Point(12, 72); Size = New-Object Drawing.Size(436, 20) }
    $ok = New-Object Windows.Forms.Button -Property @{ Text = 'Run the test'; Location = New-Object Drawing.Point(240, 104); Size = New-Object Drawing.Size(110, 30) }
    $cancel = New-Object Windows.Forms.Button -Property @{ Text = 'Cancel'; Location = New-Object Drawing.Point(358, 104); Size = New-Object Drawing.Size(90, 30); DialogResult = 'Cancel' }
    $ok.Add_Click({
        $t = $box.Text.Trim()
        if ($t -match '^[0-9a-fA-F]{64}$') { $form.Tag = $t; $form.DialogResult = 'OK' }
        else { $note.Text = "That is $($t.Length) characters, not 64 hex characters. Try again." }
    })
    $form.Controls.AddRange(@($label, $box, $note, $ok, $cancel))
    $form.AcceptButton = $ok; $form.CancelButton = $cancel
    $form.Add_Shown({ $form.Activate(); $box.Focus() })
    try {
        if ($form.ShowDialog() -ne 'OK') { throw 'no token was given' }
        return [string]$form.Tag
    } finally { $box.Text = ''; $form.Dispose() }
}

$scratch = Join-Path $env:TEMP ("smuga-013-" + [guid]::NewGuid().ToString('N'))

try {
    Step 'Collect the files'
    $rel = Join-Path 'harness' $BuildDir
    $exe007 = Join-Path $Repo "experiments\007-live-tunnel\$rel\smuga-exp-007.exe"
    $exe011 = Join-Path $Repo "experiments\011-full-tunnel-dns\$rel\smuga-exp-011.exe"
    New-Item -ItemType Directory -Path $scratch | Out-Null
    Expand-Archive -Path (Join-Path $Repo $DllZip) -DestinationPath $scratch
    $dll = Join-Path $scratch 'wireguard-nt\bin\amd64\wireguard.dll'
    $hash = (Get-FileHash $dll -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $DllSha256) { throw "wireguard.dll from the upstream archive has hash $hash, not the expected one" }
    foreach ($f in $exe007, $exe011, $dll) { '{0}  {1}' -f (Get-FileHash $f -Algorithm SHA256).Hash.ToLower(), (Split-Path $f -Leaf) }

    Step 'Ask for the Nord access token'
    # Checked with Nord now, from this machine, so a mistyped or expired token
    # fails in seconds rather than after the guest has booted. It is the same
    # request the harness makes; the response holds the key and is discarded.
    $token = $null
    foreach ($try in 1..3) {
        $candidate = Read-Token
        $auth = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("token:$candidate"))
        try {
            $null = Invoke-WebRequest -UseBasicParsing -Uri 'https://api.nordvpn.com/v1/users/services/credentials' -Headers @{ Authorization = $auth } -TimeoutSec 20
            $token = $candidate; break
        } catch {
            $status = [int]$_.Exception.Response.StatusCode
            if ($status) { Write-Host "Nord refused the token (HTTP $status); asking again" }
            else { throw "could not reach Nord to check the token: $($_.Exception.GetType().Name)" }
        } finally { $auth = $null; $candidate = $null }
    }
    if (-not $token) { throw 'Nord refused the token three times' }
    'token accepted by Nord'

    Step 'Start the virtual machine'
    $password = (Get-Content -Path $PasswordFile -Raw).Trim()
    $cred = New-Object pscredential($User, (ConvertTo-SecureString $password -AsPlainText -Force))
    if ((Get-VM -Name $VmName).State -ne 'Running') { Start-VM -Name $VmName }
    $deadline = (Get-Date).AddMinutes(10)
    while (-not $session) {
        try { $session = New-PSSession -VMName $VmName -Credential $cred -ErrorAction Stop }
        catch { if ((Get-Date) -gt $deadline) { throw 'the guest did not answer within 10 minutes' }; Start-Sleep -Seconds 15 }
    }

    Step 'Copy into the guest'
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\smuga\out | Out-Null }
    foreach ($f in $exe007, $exe011, $dll) { Copy-Item -ToSession $session -Path $f -Destination C:\smuga\ }
    Invoke-Command -Session $session {
        'visual c++ runtime in System32: ' + (Test-Path "$env:WINDIR\System32\vcruntime140.dll")
        'wireguard driver before: ' + [bool](Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'")
        'reserved storage: ' + ((dism /Online /Set-ReservedStorageState /State:Disabled /English | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' | ')
    }

    Step 'Experiment 007 harness: exchange the token for the key, bring a tunnel up'
    try {
        $run007 = Invoke-Command -Session $session -ArgumentList $token {
            param($t)
            $env:NORD_TOKEN = $t
            try { $o = & C:\smuga\smuga-exp-007.exe --out C:\smuga\out\result-007.txt --log C:\smuga\out\telio-007.log 2>&1 | ForEach-Object { "$_" } }
            finally { Remove-Item Env:NORD_TOKEN -ErrorAction SilentlyContinue }
            @{ code = $LASTEXITCODE; out = $o }
        }
    } finally {
        $token = $null
    }
    $run007.out
    'exit code: 0x{0:X}' -f $run007.code
    if ($run007.code -ne 0) { throw 'the experiment 007 harness failed; see above' }

    Step "Experiment 011 harness: full-traffic tunnel and DNS, $HoldSecs s hold"
    $run011 = Invoke-Command -Session $session -ArgumentList $HoldSecs {
        param($hold)
        $o = & C:\smuga\smuga-exp-011.exe --hold $hold --out C:\smuga\out\result-011.txt --log C:\smuga\out\telio-011.log 2>&1 | ForEach-Object { "$_" }
        @{ code = $LASTEXITCODE; out = $o }
    }
    $run011.out
    'exit code: 0x{0:X}' -f $run011.code
    $passed = $true

    Step 'State afterwards'
    Invoke-Command -Session $session {
        'wireguard driver after: ' + [bool](Get-CimInstance Win32_SystemDriver -Filter "Name='WireGuard'")
        'wireguard.sys present: ' + (Test-Path "$env:WINDIR\System32\drivers\wireguard.sys")
        'network after: ' + [bool](Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
    }
    Write-Host "`nTEST RAN"
}
catch {
    Write-Host "`nTEST FAILED: $($_.Exception.Message)"
    Write-Host $_.ScriptStackTrace
}
finally {
    # Bring back whatever results exist, then shut the guest down.
    try {
        if ($session) {
            $dest = Join-Path $Repo 'experiments\013-clean-machine\out'
            New-Item -ItemType Directory -Force (Join-Path $dest 'raw') | Out-Null
            foreach ($n in 'result-007.txt', 'result-011.txt') {
                if (Invoke-Command -Session $session -ArgumentList $n { param($n) Test-Path "C:\smuga\out\$n" }) {
                    Copy-Item -FromSession $session -Path "C:\smuga\out\$n" -Destination $dest
                }
            }
            foreach ($n in 'telio-007.log', 'telio-011.log') {
                if (Invoke-Command -Session $session -ArgumentList $n { param($n) Test-Path "C:\smuga\out\$n" }) {
                    Copy-Item -FromSession $session -Path "C:\smuga\out\$n" -Destination (Join-Path $dest 'raw')
                }
            }
            Remove-PSSession $session
        }
        # After a failure the guest is left running so a retry does not wait for a boot.
        if ($passed) { Stop-VM -Name $VmName -ErrorAction SilentlyContinue } else { Write-Host 'guest left running' }
    } catch { Write-Host "cleanup: $($_.Exception.Message)" }
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
    Write-Host "`nDone. This window can be closed."
    Start-Sleep -Seconds 20
}
