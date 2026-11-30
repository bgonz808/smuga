# A tamper test, from outside the service: take the allowed addresses
# off our adapter's peer, as a newer WireGuard library was seen to do
# when it replaced the shared driver under an adapter that was up
# (README, "WireGuard-NT 1.1 beside 0.10.1"). Then watch how long the
# adapter stays that way.
#
#     pwsh -NoProfile -File scripts\tamper-allowed.ps1          (elevated, while connected)
#
# With no allowed address the tunnel is "connected" and carries nothing,
# so expect the internet to stop until the service puts the address
# back. The service looks at its adapter every ten seconds
# (`client.rs`); its log should then say "adapter: the server's entry no
# longer had the allowed addresses we set ... set again".
#
# Never part of what is installed. It uses the installed wireguard.dll,
# through the interface in wireguard.h (layouts as in wgnt-guest.ps1).
param(
    [string] $Name = 'smuga',
    [string] $Folder = "$env:ProgramFiles\smuga-poc",
    [int] $WatchSeconds = 40
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')) {
    throw 'run from an elevated prompt: opening the adapter needs it'
}
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class WgT {
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);
    [DllImport("wireguard.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr WireGuardOpenAdapter(string name);
    [DllImport("wireguard.dll")] public static extern void WireGuardCloseAdapter(IntPtr adapter);
    [DllImport("wireguard.dll", SetLastError = true)] public static extern bool WireGuardSetConfiguration(IntPtr adapter, byte[] config, uint bytes);
    [DllImport("wireguard.dll", SetLastError = true)] public static extern bool WireGuardGetConfiguration(IntPtr adapter, byte[] config, ref uint bytes);
}
'@
$dll = Join-Path $Folder 'wireguard.dll'
if ([WgT]::LoadLibraryExW($dll, [IntPtr]::Zero, 0) -eq [IntPtr]::Zero) { throw "cannot load $dll" }
$adapter = [WgT]::WireGuardOpenAdapter($Name)
if ($adapter -eq [IntPtr]::Zero) { throw "no adapter named '$Name' (is smuga connected?)" }

# Peers and how many allowed addresses each has. Keys are not shown.
function Read-Config {
    $size = [uint32]8192; $b = New-Object byte[] $size
    if (-not [WgT]::WireGuardGetConfiguration($adapter, $b, [ref]$size)) { throw "configuration could not be read (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
    $peers = [BitConverter]::ToUInt32($b, 72); $p = 80; $list = @()
    for ($i = 0; $i -lt $peers; $i++) {
        $count = [BitConverter]::ToUInt32($b, $p + 128)
        $key = New-Object byte[] 32; [Array]::Copy($b, $p + 8, $key, 0, 32)
        $list += [pscustomobject]@{ Key = $key; Allowed = $count }
        $p += 136 + 24 * $count
    }
    , $list
}
try {
    $before = Read-Config
    "before: $($before.Count) peer(s), allowed addresses per peer: $(($before | ForEach-Object Allowed) -join ', ')"
    if ($before.Count -ne 1) { throw 'expected exactly one peer (the server)' }

    # The same peer (by its public key), told to replace its allowed
    # addresses with none, and not to be added if it is not there.
    $b = New-Object byte[] (80 + 136)
    [BitConverter]::GetBytes([uint32]1).CopyTo($b, 72)                      # one peer
    [BitConverter]::GetBytes([uint32](1 -bor 32 -bor 128)).CopyTo($b, 80)   # has public key, replace allowed addresses, update only
    [Array]::Copy($before[0].Key, 0, $b, 80 + 8, 32)
    if (-not [WgT]::WireGuardSetConfiguration($adapter, $b, [uint32]$b.Length)) { throw "the change was refused (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
    $at = Get-Date
    "removed at $($at.ToString('HH:mm:ss.fff')): allowed addresses now $((Read-Config)[0].Allowed)"

    $back = $null
    while (((Get-Date) - $at).TotalSeconds -lt $WatchSeconds) {
        Start-Sleep -Milliseconds 250
        $now = Read-Config
        if ($now.Count -eq 1 -and $now[0].Allowed -gt 0) { $back = Get-Date; break }
    }
    if ($back) { "put back after {0:N1} s (allowed addresses: {1})" -f ($back - $at).TotalSeconds, (Read-Config)[0].Allowed }
    else { "NOT put back within $WatchSeconds s: the tunnel is up and carries nothing. Disconnect and connect again." }
}
finally { [WgT]::WireGuardCloseAdapter($adapter) }
"`nthe service's log since:"
Get-Content (Join-Path $Folder 'data\log\service.log') -Tail 12 | Where-Object { $_ -match 'adapter|warning|tunnel|connected' } | ForEach-Object { '  ' + ($_ -replace '(key=|ip=)\S+', '$1(masked)') }
