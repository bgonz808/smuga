# 016: can the proven pieces be assembled into a usable tray program?

Code removed 2026-12-06: what it grew into is in `crates/`. This file and
the results stay; paths below are as they were. The code as it last
stood: `git checkout 539247e -- experiments/016-tray-poc`.

Status: first version run by the owner on 2026-11-25: it connected and
switched server. A second version (regions, cities, map, held kill
switch on switching) is built and not yet run. 6.4 MB with the C runtime
linked in; `wireguard.dll` is another 1.3 MB.

## Question

Experiments 007 to 014 each proved one piece with a command-line
harness. Do they assemble into something a person can use from the
notification area in place of Nord's client, and how big is it?

## What it is

`harness/` builds `smuga-tray-poc.exe`: one program, no service, no
installer. It needs `wireguard.dll` (upstream, experiment 013) beside
it.

- An icon in the notification area: grey not connected, amber
  connecting or reconnecting, green connected, red failed.
- A menu drawn by Windows: status, Quick connect, Recent (last five),
  the four regions, each listing its countries, Double VPN, Onion over
  VPN, Map, Kill switch (checked by default), Disconnect, Open log,
  Quit. A country with more than one city opens a list of its cities;
  a mouse click on the country itself connects to Nord's recommended
  server there (the keyboard only opens the list).
- The region, country and city in use are ticked. A Double VPN or Onion
  connection ticks its own entry instead.
- libtelio runs `netsh.exe` to set and clear the adapter's resolvers. A
  program without a console gets a console window for each run, which
  flashed on Disconnect. At start we now ask Windows for a console with
  no window (`AllocConsoleWithOptions`, Windows 11 24H2 and later) for
  those runs to inherit; the start of the log says whether that worked.
- Regions are ours: Nord tags servers with regions, not countries, and
  the tags overlap. The rule is in `net.rs`, `fetch_countries`.
- A map window (`map.rs`): a dot per city. A click offers the cities
  within 400 km, nearest first; the radius doubles up to 3,200 km until
  it holds one. Distances are great-circle, so the 180th meridian and
  the poles need no special case, and the radius is drawn in its true
  shape on the map.
- The land outline is 2,438 bytes, made by `scripts/make_map.py` from
  Natural Earth's public-domain 1:110m land file (138 KB, SHA-256
  `9e0729ee...2835d9`), kept in `third_party/natural-earth/`.
- Changing server keeps the adapter, its routes and the kill switch: a
  permit for the new server is added and libtelio is pointed at it.
- Connecting asks Nord's API for its recommended server, brings the
  tunnel up with libtelio, sends all traffic and DNS through it
  (experiment 011), then engages the kill switch with the Tailscale
  permits of experiment 011.
- If the tunnel stops answering, the kill switch stays and a
  notification says the internet is paused; libtelio keeps retrying.
- "If the server stops answering" has two settings. "Keep trying the
  same server" does only the above. "Move to a similar server after
  30 s" (the default) then tries the similar servers from the last
  sample, one at a time, 10 s each, on the same adapter with the kill
  switch held. Similar means the same city, topped up from the same
  country, and never another country. The list has to be fetched in
  advance: once the server is silent, Nord's API cannot be reached
  without leaving the tunnel.
- A sample every five minutes while connected (first one after 5 s):
  the server's load as Nord's recommendations report it, the time to
  open a TCP connection to Nord's resolver through the tunnel, and the
  similar servers. It is logged as `sample:` and nothing acts on it; it
  is there to learn how load and round trip move before any rule for
  moving off a working server is written.
- Everything runs in one elevated process: menu, map, web requests and
  JSON parsing beside the adapter and firewall work. That is a shortcut
  of this experiment, not the design; see "What it is not".
- It asks for elevation at start (one UAC prompt): creating the adapter
  and the firewall rules need it.
- No GUI library and no new dependencies: the tray is about 250 lines
  on `windows-sys`, which the tree already had.

## What it is not

| Missing | Why it matters |
|---|---|
| Sign-in | It uses the NordLynx key that experiment 007 cached for this Windows user. Without that file it cannot connect |
| A service | The whole program is elevated. The product's tray is not (decision 0004) |
| Persistent rules | The kill switch is a dynamic session: if the program is killed, the rules go and the network opens. Decision 0010's modes need the service |
| Favourites, profiles, Dedicated IP, post-quantum | Not written |
| Sharp drawing on high-resolution screens | The program does not declare itself DPI-aware, so Windows scales the map |
| IPv6 | As in experiment 011 |
| Detection of other VPN clients | Design only |
| A protected log | The log and its state file sit in the user's own folder while the program writing them is elevated, so any program running as the user can alter or redirect them. The product's log belongs to the service, in a folder only administrators can write. "Open log" starts Windows' Notepad by full path, elevated |

## The log

`%LOCALAPPDATA%\smuga\tray-poc.log`, one line per event: what the user
asked for, API answers, adapter, tunnel, routes, kill switch, errors.

Each line has a sequence number, the computer's clock in UTC, and
`tick_ms`, the milliseconds since Windows started, which a user cannot
set. `start` lines carry Windows' boot counter.

An outside clock is read from the `Date` header of Nord's API, which we
contact over TLS anyway, and logged as an offset from ours. It is read
again when the last reading is over six hours old (by tick, not by the
clock) or was taken in an earlier boot. This is one source, accurate to
a second, from the party we already trust for the tunnel. It is a
placeholder for a real answer; see the open questions.

Not logged: keys, the token, the user's addresses, or other programs'
traffic.

## Reproduce

```bash
cd experiments/016-tray-poc/harness
BYPASS_LLT_SECRETS=1 LIBCLANG_PATH=<llvm bin> PATH=<protoc and go>:$PATH \
  cargo auditable build --locked --offline --release --target x86_64-pc-windows-msvc
```

Copy upstream `wireguard.dll` 0.10.1 beside the exe and start it.

## Result

Size beside the official client on the owner's machine, 2026-11-25
(NordVPN 8.16.1 installed, its window closed, not connected):

| | Official client | This experiment |
|---|---|---|
| Installed files | 796 MB in `Program Files\NordVPN` (1,276 files), 908 MB with its updater and data folders | 7.4 MB: the program 6.1 MB, `wireguard.dll` 1.3 MB |
| Of which | Threat Protection 296 MB; two versions kept, 212 MB and 211 MB; diagnostics 59 MB | |
| Background processes | `nordvpn-service` 272 MB working set (131 MB private), `NordUpdateService` 67 MB (77 MB private) | 20 MB working set before connecting |
| Services running as LocalSystem | two running at boot, one more installed | none; one process, elevated, started by the user |

Not like for like: the official client does far more (Threat
Protection, meshnet, updater, a full window), and its figures are with
its window closed. Ours while connected has not been measured.

Recovery and sampling are built and have not been seen working: no
server has gone silent yet.

First version, from the owner's log (`conn` numbers did not exist yet):

| Step | Time |
|---|---|
| Quick connect: click to kill switch engaged | 0.9 s |
| Switch to another country | 2.5 s, of which about 1.5 s with no kill switch |
| Memory before connecting | 23 MB working set |

Later versions, from the owner's log of 2026-11-25:

| Step | Time |
|---|---|
| Connect (Mongolia, Tokyo, Osaka): click to kill switch engaged | 1.9 s, 1.9 s, 1.0 s |
| Switch Tokyo to San Juan on the same adapter | 1.1 s |

The switch line reads "kill switch held throughout". That is the
program reporting that it never removed its rules, not a measurement of
traffic: nobody has captured packets during a switch yet.

Each connection now writes one summary line: server name, address,
WireGuard public key, place, load and how long it took.
