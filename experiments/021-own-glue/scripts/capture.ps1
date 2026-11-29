# What leaves and reaches this computer while smuga does something: a
# development and test tool. Never part of what is installed or run on
# a user's computer.
#
#     pwsh -NoProfile -File scripts/capture.ps1 -Seconds 120 -Note "connect, idle, disconnect"
#
# Needs an elevated prompt (Windows' own packet monitor, pktmon, does).
# Start it, then do the thing to be watched (connect, wait, change
# network, disconnect, end the service hard) within the time given.
#
# What it keeps, in out\raw\capture-<time>\ (never committed):
#   capture.etl / .pcapng   every packet's first 128 bytes: addresses,
#                           ports and the start of the payload (enough
#                           to see a TLS server name or a DNS question),
#                           not the contents
#   summary.txt             one line per (direction, protocol, remote
#                           address and port, adapter) with a count, and
#                           the questions below answered from it
#
# The questions a run is for:
#   - which outside addresses were talked to at all, and is each one
#     expected (Nord's API, the VPN server, the local network's own)?
#   - did any name lookup (port 53, 853, or 5353) leave by a real
#     adapter while the kill switch held or the tunnel was up?
#   - did anything leave by a real adapter, other than to the VPN
#     server, while the tunnel was up?
#   - which names appear in the clear (TLS server names, DNS questions)?
#
# It answers "what was on the wire", for every program on the computer,
# not only ours: other software's traffic is in it too, which is the
# point when the question is whether the kill switch held.
#
# To read an earlier capture again (no elevation needed):
#     pwsh -NoProfile -File scripts/capture.ps1 -Summarise out\raw\capture-<time>
param(
    [int] $Seconds = 60,
    [string] $Note = "",
    [string] $Summarise = ""
)
$ErrorActionPreference = 'Stop'
if (-not $Summarise -and -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')) {
    throw 'run from an elevated prompt: pktmon needs it'
}
$out = if ($Summarise) { (Resolve-Path $Summarise).Path } else { Join-Path (Split-Path $PSScriptRoot -Parent) ("out\raw\capture-" + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
New-Item -ItemType Directory -Force $out | Out-Null
$etl = Join-Path $out 'capture.etl'
$text = Join-Path $out 'packets.txt'
if (-not $Summarise) {

# Adapters as they are now, to tell the tunnel from the real ones later.
$adapters = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' |
    ForEach-Object { '{0,-4} {1,-28} {2}' -f $_.ifIndex, $_.Name, $_.InterfaceDescription }

pktmon stop 2>&1 | Out-Null
pktmon filter remove 2>&1 | Out-Null
# Network adapters only (not every layer of the stack, which would show
# each packet several times); 128 bytes of each packet.
pktmon start --capture --comp nics --pkt-size 128 --file-name $etl --file-size 256 | Out-Null
"capturing for $Seconds s into $out ..."
Start-Sleep -Seconds $Seconds
pktmon stop | Out-Null
pktmon etl2pcap $etl --out (Join-Path $out 'capture.pcapng') | Out-Null
pktmon etl2txt $etl --out $text | Out-Null
Set-Content (Join-Path $out 'adapters.txt') $adapters
Set-Content (Join-Path $out 'components.txt') (pktmon list --all 2>$null)
Set-Content (Join-Path $out 'note.txt') "$Seconds s. $Note"
}
$adapters = Get-Content (Join-Path $out 'adapters.txt') -ErrorAction SilentlyContinue
$Note = Get-Content (Join-Path $out 'note.txt') -ErrorAction SilentlyContinue

# pktmon's own names for the places it watched (adapters and the layers
# around them), by the number it prints on each packet.
# packets.txt has two lines per packet: where pktmon saw it (direction,
# component), then the packet as tcpdump would print it. One record per
# packet that carries addresses and ports.
$local = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|22[4-9]\.|23\d\.|255\.|0\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|fe80|ff0|::1)'
$seen = $null
$rows = foreach ($line in [IO.File]::ReadLines($text, [Text.Encoding]::Unicode)) {
    if ($line -match 'Direction (Rx|Tx) .*?Component (\d+)') {
        $seen = @($Matches[1], $Matches[2])
    } elseif ($seen -and $line -match '^\t(Drop: )?.*?([0-9a-fA-F:.]+)\.(\d+) > ([0-9a-fA-F:.]+)\.(\d+): (\S+)') {
        # Taken out of $Matches at once: the next -match (or a switch
        # -Regex) would overwrite it.
        $drop, $from, $fromPort, $to, $toPort, $kind = $Matches[1], $Matches[2], $Matches[3], $Matches[4], $Matches[5], $Matches[6]
        $sent = $seen[0] -eq 'Tx'
        [pscustomobject]@{
            Way     = if ($sent) { 'out' } else { 'in ' }
            Dropped = [bool]$drop
            Proto   = if ($kind.StartsWith('UDP')) { 'UDP' } elseif ($kind.StartsWith('Flags')) { 'TCP' } else { 'UDP?' }
            Remote  = if ($sent) { $to } else { $from }
            Port    = [int]$(if ($sent) { $toPort } else { $fromPort })
            Via     = $seen[1]
        }
        $seen = $null
    }
}
$flows = $rows | Group-Object Way, Dropped, Proto, Remote, Port, Via | Sort-Object Count -Descending
$show = { param($g) $r = $g.Group[0]; '{0,7}  {1} {2,-4} {3}:{4}  via component {5}{6}' -f $g.Count, $r.Way, $r.Proto, $r.Remote, $r.Port, $r.Via, $(if ($r.Dropped) { '  DROPPED' }) }

$summary = Join-Path $out 'summary.txt'
& {
    "capture in $out"
    if ($Note) { "what was done: $Note" }
    "packets with addresses and ports: $(@($rows).Count)"
    ''
    'adapters up at the start (index, name, description):'
    $adapters
    ''
    'by direction, protocol, remote address and port, and where pktmon saw it (components.txt names the numbers).'
    'A packet is counted once for each place it passed, so one sent through a virtual switch appears more than once:'
    $flows | ForEach-Object { & $show $_ }
    ''
    'dropped (by a filter such as the kill switch, or by an adapter):'
    $dropped = $flows | Where-Object { $_.Group[0].Dropped }
    if ($dropped) { $dropped | ForEach-Object { & $show $_ } } else { '  none seen' }
    ''
    'name lookups (remote port 53, 853 or 5353):'
    $dns = $flows | Where-Object { $_.Group[0].Port -in 53, 853, 5353 }
    if ($dns) { $dns | ForEach-Object { & $show $_ } } else { '  none' }
    ''
    'outside addresses talked to (not local, not multicast), with the ports and the packets counted:'
    $flows | Where-Object { $_.Group[0].Remote -notmatch $local } | Group-Object { $_.Group[0].Remote } |
        ForEach-Object { '{0,7}  {1}  ports {2}' -f ($_.Group | Measure-Object Count -Sum).Sum, $_.Name, (($_.Group | ForEach-Object { $_.Group[0].Port } | Sort-Object -Unique) -join ',') }
    ''
    'names in the clear (TLS server names and DNS questions found in the first 128 bytes): see packets.txt;'
    'a capture opened in Wireshark shows them under tls.handshake.extensions_server_name and dns.qry.name.'
} | Set-Content $summary
Get-Content $summary
