# Runs INSIDE the test virtual machine, started by vm-wgnt-upgrade.ps1.
# Drives one copy of WireGuard's own wireguard.dll directly (no smuga, no
# Nord, no key), to see what the library and the shared kernel driver do
# when an older and a newer library are used on one computer.
#
# One process loads one wireguard.dll: Windows keeps a library by its
# name, so the older and the newer need a process each. That is why this
# is a script taking the library's folder, run once per step.
#
#   -Action version              the running driver's version, or "none"
#   -Action hold  -Name N        create adapter N with a listening port and
#                                one peer with one allowed address, bring
#                                it up, write "ready", and keep it until
#                                the file <Signal> appears; then report
#                                what its configuration is by then
#   -Action make  -Name N        create, configure, read back, close
#   -Action delete-driver        WireGuardDeleteDriver
#
# Layouts and flag values are those of wireguard.h (0.10.1 and 1.1 agree
# on them; the sizes are also the ones Nord's wrapper's generated
# bindings assert: interface 80 bytes, peer 136, allowed address 24).
param(
    [Parameter(Mandatory)] [string] $DllFolder,
    [Parameter(Mandatory)] [ValidateSet('version', 'hold', 'make', 'delete-driver')] [string] $Action,
    [string] $Name = 'wgnt-test',
    [int] $Port = 51999,
    [string] $Signal = 'C:\smuga\release-hold'
)
$ErrorActionPreference = 'Stop'
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Wg {
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);
    [DllImport("wireguard.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr WireGuardCreateAdapter(string name, string tunnelType, IntPtr guid);
    [DllImport("wireguard.dll")] public static extern void WireGuardCloseAdapter(IntPtr adapter);
    [DllImport("wireguard.dll", SetLastError = true)] public static extern uint WireGuardGetRunningDriverVersion();
    [DllImport("wireguard.dll", SetLastError = true)] public static extern bool WireGuardDeleteDriver();
    [DllImport("wireguard.dll", SetLastError = true)] public static extern bool WireGuardSetConfiguration(IntPtr adapter, byte[] config, uint bytes);
    [DllImport("wireguard.dll", SetLastError = true)] public static extern bool WireGuardGetConfiguration(IntPtr adapter, byte[] config, ref uint bytes);
    [DllImport("wireguard.dll", SetLastError = true)] public static extern bool WireGuardSetAdapterState(IntPtr adapter, int state);
}
'@
# By its full path, before anything asks for it by name.
$dll = Join-Path $DllFolder 'wireguard.dll'
if ([Wg]::LoadLibraryExW($dll, [IntPtr]::Zero, 0) -eq [IntPtr]::Zero) { throw "cannot load $dll" }
$library = (Get-Item $dll).VersionInfo.FileVersion

function Running {
    $v = [Wg]::WireGuardGetRunningDriverVersion()
    if ($v -eq 0) { 'none' } else { '{0}.{1}' -f ($v -shr 16), ($v -band 0xffff) }
}
# An interface with a listening port and a private key, and one peer
# with one allowed address (198.18.0.0/24). Every byte not set is zero,
# which is what Nord's wrapper sends too: the bytes that 1.1 reads as
# the allowed address's flags are zero, meaning "add".
function Config {
    $b = New-Object byte[] (80 + 136 + 24)
    [BitConverter]::GetBytes([uint32](2 -bor 4 -bor 8)).CopyTo($b, 0)       # has private key, has port, replace peers
    [BitConverter]::GetBytes([uint16]$Port).CopyTo($b, 4)
    for ($i = 0; $i -lt 32; $i++) { $b[6 + $i] = 0x40 + ($i % 8) }          # a private key: any 32 bytes
    [BitConverter]::GetBytes([uint32]1).CopyTo($b, 72)                      # one peer
    $p = 80
    [BitConverter]::GetBytes([uint32](1 -bor 32)).CopyTo($b, $p)            # has public key, replace allowed addresses
    for ($i = 0; $i -lt 32; $i++) { $b[$p + 8 + $i] = 0x11 }                # the peer's public key: any 32 bytes
    [BitConverter]::GetBytes([uint32]1).CopyTo($b, $p + 128)                # one allowed address
    $a = $p + 136
    $b[$a] = 198; $b[$a + 1] = 18; $b[$a + 2] = 0; $b[$a + 3] = 0
    [BitConverter]::GetBytes([uint16]2).CopyTo($b, $a + 16)                 # AF_INET
    $b[$a + 18] = 24
    , $b
}
# What the adapter says its configuration is: port, peers, and each
# peer's allowed addresses.
function Describe($adapter) {
    $size = [uint32]4096; $b = New-Object byte[] $size
    if (-not [Wg]::WireGuardGetConfiguration($adapter, $b, [ref]$size)) { return "configuration could not be read (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
    $port = [BitConverter]::ToUInt16($b, 4); $peers = [BitConverter]::ToUInt32($b, 72)
    $text = "port $port, peers $peers"
    $p = 80
    for ($i = 0; $i -lt $peers; $i++) {
        $count = [BitConverter]::ToUInt32($b, $p + 128); $p += 136
        for ($j = 0; $j -lt $count; $j++) { $text += (", allowed {0}.{1}.{2}.{3}/{4}" -f $b[$p], $b[$p + 1], $b[$p + 2], $b[$p + 3], $b[$p + 18]); $p += 24 }
    }
    $text
}
function Make {
    $adapter = [Wg]::WireGuardCreateAdapter($Name, 'smuga-test', [IntPtr]::Zero)
    if ($adapter -eq [IntPtr]::Zero) { throw "WireGuardCreateAdapter failed (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
    $config = Config
    if (-not [Wg]::WireGuardSetConfiguration($adapter, $config, [uint32]$config.Length)) { throw "WireGuardSetConfiguration failed (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
    [void][Wg]::WireGuardSetAdapterState($adapter, 1)
    $adapter
}

"library $library; driver running before: $(Running)"
switch ($Action) {
    'version' { }
    'delete-driver' {
        $ok = [Wg]::WireGuardDeleteDriver()
        "WireGuardDeleteDriver: $ok (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()) if false)"
    }
    'make' {
        $adapter = Make
        "adapter ${Name}: $(Describe $adapter)"
        "driver running with it: $(Running)"
        [Wg]::WireGuardCloseAdapter($adapter)
    }
    'hold' {
        Remove-Item $Signal -ErrorAction SilentlyContinue
        $adapter = Make
        "adapter ${Name}: $(Describe $adapter)"
        "driver running with it: $(Running)"
        'ready' | Set-Content "$Signal.ready"
        $deadline = (Get-Date).AddMinutes(15)
        while (-not (Test-Path $Signal) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        $up = (Get-NetAdapter -Name $Name -ErrorAction SilentlyContinue).Status
        "at release: adapter ${Name} is '$up'; $(Describe $adapter); driver running: $(Running)"
        [Wg]::WireGuardCloseAdapter($adapter)
        Remove-Item "$Signal.ready", $Signal -ErrorAction SilentlyContinue
    }
}
"driver running after: $(Running)"
