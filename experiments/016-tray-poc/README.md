# 016: can the proven pieces be assembled into a usable tray program?

Status: built on 2026-11-25 (6.3 MB, C runtime linked in; `wireguard.dll` is another 1.3 MB). Not yet run by anyone.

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
- A menu drawn by Windows: status, Quick connect, Countries (Nord's
  list, fetched at start), Kill switch (checked by default), Disconnect,
  Open log, Quit.
- Connecting asks Nord's API for its recommended server, brings the
  tunnel up with libtelio, sends all traffic and DNS through it
  (experiment 011), then engages the kill switch with the Tailscale
  permits of experiment 011.
- If the tunnel stops answering, the kill switch stays and a
  notification says the internet is paused; libtelio keeps retrying.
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
| Protection while switching server | The old tunnel and its rules are removed before the new one is up |
| Cities, recents, favourites, profiles, specialty servers, post-quantum | Menu and selection logic not written |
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

Not run yet.
