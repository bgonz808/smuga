# 027: checks with the tunnel up

Status: **both run to the end on 2026-12-05**, on the owner's word,
on `c9ea4c7` (results below). The speed run's first try, 2026-12-04,
failed to connect (experiment 028's cause). After the run the speed
script's measuring was redone: its figures were below a 1 Gbit/s line
both ways, and part of that was the method ("After the run", below).
Next: a run on Ethernet, on the owner's word ("Try me on Ethernet
later"). Both
scripts connect and disconnect the VPN through the installed product
(`smuga-poc`), so each runs only on the owner's word. With
`-AsConnected` they do neither (below).

## Questions

- **How fast is the tunnel?** The owner: "Curious if the VPN tunnel
  itself is maximally performant vs hamstrung by some poor transport or
  layer weaknesses?" The product's tunnel carries its packets in the
  kernel's WireGuard driver (wireguard-nt), Windows' fastest WireGuard.
  Nord's key exchange (NepTUN, cut to that part) only sets it up. No
  throughput had been measured.
- **Does anything leave by IPv6 while connected?** Nord's tunnel is
  IPv4. The kill switch blocks IPv6 at the same layers as IPv4, but for
  address discovery. To be proved on a network that gives IPv6 (the
  owner's LAN, once Prefix Delegation is on for it).

## Scripts

- **`scripts/tunnel_speed.ps1`:** the same measurements without and with
  the tunnel:
  - the round trip: by ICMP; to the test server, the name lookup and the
    TCP handshake apart (one figure, "TCP connect", until 2026-12-05);
  - download and upload, each one stream and four at once (Cloudflare's
    speed test endpoint, by Windows' own `curl.exe`); each rate from
    curl's own clock, "body" (what the line carries) and "whole"
    (handshakes included);
  - processor time while downloading: the System process, where the
    driver works, and our service;
  - through the tunnel, the largest packet that passes unfragmented.

  Refuses to start while connected. The measuring is in
  `scripts/speed_lib.ps1`, which has no connect or disconnect in it:
  `scripts/speed_lib_test.ps1` tests it against
  `scripts/fake_speed_server.py` on 127.0.0.1, with no internet and no
  VPN.
- **`scripts/ipv6_leak.ps1`:**
  - checks that the network gives IPv6 (a global address and a default
    route) and that IPv6 reaches three resolvers without the tunnel;
  - connects, and the same must fail while IPv4 works;
  - disconnects, and IPv6 must work again.

  It prints a verdict and no address.

## Found before running (2026-12-05)

Both scripts' guard against starting while connected looked for
"connected to", which status never says ("Connected: <place>"). Run
while connected, either would have measured through the tunnel as
"without the tunnel" and then **disconnected the owner** in its
`finally`. Found by reading them while the owner was connected, before
any run. Both now take status's first line: the full run starts only
from "Not connected".

Added `-AsConnected`: measures a connection the owner made, and only
that. No connect, no disconnect (the parser shows those calls only in
the full run's path); refuses unless status says "Connected:" (and, for
IPv6, the kill switch on); says if status changed during the run. It
cannot show the baseline without the tunnel; the IPv6 verdict says so.
The speed run's processor times are hidden unless elevated, and now say
so instead of 0.

The owner's network gives this computer IPv6 now: global addresses and
an IPv6 default route, by Wi-Fi.

## Found while running (2026-12-05)

- `smuga disconnect` only asks the service and returns; `smuga connect`
  waits for the result. Each script read status at once after its
  disconnect and printed "Connected"; status a moment later said "Not
  connected", the adapter gone. Both now wait up to 15 s for "Not
  connected", and say loudly if it does not come.
- The IPv6 script's ping column held the replies themselves when two
  came back, not True, so the verdict's `-eq $true` would have missed a
  leak by ping alone (shown with a made-up row). Not this run: every
  "connected" row was plain False. Now `[bool]`.

## Results (2026-12-05, the owner's computer, Wi-Fi)

The owner disconnected; each script then connected (fastest: San
Francisco, us13947, kill switch on) and disconnected itself once.
Raw output in `results/`; no address of this computer's.

### Does anything leave by IPv6? No.

| | TCP 443 and ping to Quad9, Cloudflare and Google over IPv6 | IPv4 to 1.1.1.1 |
|---|---|---|
| Without the tunnel | all reached (ping 3 to 5 ms) | reached |
| Connected, kill switch on | **none reached**, by either | reached, through the tunnel |
| Disconnected again | all reached | reached |

The network gives this computer IPv6 (global addresses, a default
route), and the same probes that reach it before and after reach
nothing while connected. Not tried: connected with the kill switch off.

### How fast is the tunnel? As fast as the line.

Medians of three (two for upload); Cloudflare's speed-test endpoint;
the run elevated, for the processor times.

| | Without the tunnel | Through the tunnel |
|---|---|---|
| Round trip, ICMP to 1.1.1.1 | 5 ms | 5 ms |
| TCP connect to the test server | 19.4 ms | 30.3 ms |
| Download, 1 stream | 656 Mbit/s | 700 Mbit/s |
| Download, 4 streams | 730 Mbit/s | 749 Mbit/s |
| Upload, 1 stream | 98 Mbit/s | 114 Mbit/s |
| Processor, System process, while downloading 450 MiB | 1.3 s | 5.9 s |
| Processor, our service, the same | 0.0 s | 0.0 s |
| Largest packet through unfragmented | | 1,420 bytes |

- **Not hamstrung, against the same path without it.** Through the
  tunnel, downloads and uploads match the figures without it; the small
  differences either way are within what two runs a minute apart on
  Wi-Fi give. What held both down is not the tunnel; it is not the line
  or the Wi-Fi link either, which are faster (see "After the run").
- **The cost is processor time, in the kernel.** The System process,
  where wireguard-nt encrypts, used 4.6 s more for the same 450 MiB:
  roughly one core's worth while running at about 700 Mbit/s (the
  download took about 5 s). Our service used none: no packet passes
  through it.
- **The tunnel's packet size is WireGuard's own.** 1,420 bytes, the
  adapter's MTU: nothing narrower on the way to Nord's server.
- **Not explained:** TCP connect 11 ms slower through the tunnel, with
  the ICMP round trip the same. curl's `time_connect` includes the name
  lookup (through the tunnel, DNS over HTTPS); or Nord's address may
  reach another Cloudflare site. Most of that figure turned out not to
  be the network at all (below); the next run has the two apart.

## After the run (2026-12-05)

**The line is faster than both figures.** The owner: "I have 1gbps
up/down WAN". The Wi-Fi link, read from Windows the same morning: Wi-Fi
7, signal 99%, receive rate 2,882 Mbit/s, transmit 1,441 Mbit/s. So
neither the line nor the link explains about 730 Mbit/s down, still
less about 100 up. Possible: the method (below), the computer's Wi-Fi
in practice, the router, Cloudflare's endpoint. A run on Ethernet,
when the owner says, takes the Wi-Fi out; the router's own speed test
from the gateway, if the owner runs one, takes the computer out.

**The method took part of it.** The download rates were bytes over a
stopwatch held around `Start-Process curl.exe`: the figure took in
starting the process, the name lookup, the TCP and TLS handshakes and
the wait for the first byte, against 0.45 s for 50 MiB at 940 Mbit/s.
Starting the process alone, timed on 127.0.0.1: 26 to 71 ms where
curl's own clock said 4.4. How much the handshakes added over the
internet was not measured apart then. The upload rate was curl's own
`speed_upload` already (process start out, handshakes in), and 10 MiB
is 0.08 s of sending at 1 Gbit/s: the method does not explain 100
Mbit/s up.

**The "TCP connect" figure was mostly name lookup, and the lookup
mostly not the network.** Ten requests for nothing, without the tunnel,
the name in Windows' cache: lookup 29 to 48 ms (median 39), TCP
handshake 7 to 9 ms. In one curl process, the first name looked up took
25 to 35 ms, a second name 9; .NET's lookup in a warm process, 2 ms.
Each `curl.exe` is a new process, and its first lookup pays Windows'
and curl's own setup. So the 19.4 and 30.3 ms of the run were mostly
that; which part the tunnel's 11 ms is in, the next run shows.

**Redone:**

- `speed_lib.ps1` holds the measuring, with no connect or disconnect in
  it (the parser shows smuga's `connect` only in `tunnel_speed.ps1`'s
  full run, inside the `try` whose `finally` disconnects).
- All the streams of a measurement run in one curl (`--parallel
  --parallel-immediate`); each rate comes from curl's times for each
  transfer: "body" from the first byte (download) or the end of the
  handshakes (upload) to the end, and "whole" from the start.
- Upload four streams as well as one; 50 MiB a round, not 10.
- Name lookup and TCP handshake apart.
- `--fail`, and every transfer's byte count checked: an error page, or
  a server keeping quietly to fewer bytes than asked, fails the run
  instead of passing as a rate.
- `speed_lib_test.ps1`, against `fake_speed_server.py` on 127.0.0.1:
  15 checks pass. With `--fail` taken out, "an upload answered with an
  error page throws" fails (the 404's bytes counted as sent); with the
  byte count taken out, "one byte over a limit the server keeps quietly,
  it throws" fails. Each fails alone.
- Cloudflare's endpoints answer under `--fail` (1 MiB each way, one and
  two streams, 2026-12-05, without the tunnel).

Figures from the redone script are not directly comparable with the
table above for downloads (no process start in them now) or for
"TCP connect" (now apart); within one run, without against through,
they are.
