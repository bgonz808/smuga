# Nord's Windows app beside ours, measured

Each row is one run of `scripts/nord-compare.sh record`. Anything said
elsewhere about Nord's size or age should name a row here.

`scripts/check.sh updates` fails when Nord ships a version newer than
the last row, until a new row is added.

## What a row holds

- **Nord's side:** the newest version in winget's manifest, its release
  date, and its installer's length and SHA-256 (first 16 digits; the
  whole is in the manifest). The installer is not downloaded by the
  script.
- **Our side:** the four programs of `scripts/build.sh winhttp`, and
  the same with `wireguard.dll` (WireGuard's own, not ours), at the
  commit named.

An installer is compressed and our programs are not, so a row compares
unlike things, in Nord's favour. The next section is like for like.

## What the installer unpacks to

Listed on a GitHub runner (`.github/workflows/nord-files.yml`, which
runs `scripts/nord-compare.sh files`): the installer fetched there,
checked against winget's SHA-256, and unpacked by innoextract built
from a pinned commit. Nothing of Nord's is run, and nothing of it
reaches a development computer. `scripts/nord-compare.sh keep <run>`
puts the run's summary in `nord-files/`. The run also prints the
settings the installer ships for libtelio, into its log only.

| Nord version | Files | Unpacked, bytes | Driver files (`.sys`) | WireGuard-NT | Summary |
|---|---|---|---|---|---|
| 8.17.2.0 | 806 | 439960802 | 12 (8 different) | WireGuard's own 0.10.1 by SHA-256, inside `NordSecurity.Telio.dll` | [nord-files/8.17.2.0.txt](nord-files/8.17.2.0.txt) |
| 8.17.3.0 | 806 | 440227848 | 12 (8 different) | WireGuard's own 0.10.1 by SHA-256, inside `NordSecurity.Telio.dll` | [nord-files/8.17.3.0.txt](nord-files/8.17.3.0.txt) |
| 8.18.3.0 | 817 | 413675995 | 13 (9 different) | WireGuard's own 0.10.1 by SHA-256, inside `NordSecurity.Telio.dll` | [nord-files/8.18.3.0.txt](nord-files/8.18.3.0.txt) |

- **Against ours:** 8.18.3.0's 413,675,995 bytes to 3,772,000 (with
  `wireguard.dll`, at `a96d4c5`), about 110 times. It was about 120
  times for 8.17.2.0 (439,960,802 to 3,654,240).
- **Unpacked is not installed.** The installer holds drivers for more
  than one Windows, and a second copy of many libraries under
  `Diagnostics`. What lands on one computer, and what it adds outside
  its own folder (services, drivers in Windows' store, the registry),
  is seen only by installing. Not done.
- **WireGuard-NT, how it is known:**
  - 8.16.1.0, as installed on 2026-11-21: a file `wireguard.dll`, by
    SHA-256 the one in WireGuard's own 0.10.1 (experiment 021).
  - 8.17.2.0: no file of that name. `NordSecurity.Telio.dll` holds it
    whole: 1,340,728 bytes starting at byte 14,301,028, by SHA-256
    (`d2ad6ce25634776f...`) WireGuard's own 0.10.1 for x64, its
    signature included. Found and hashed on the runner by
    `scripts/inside.py` (run 47711840521).
  - 8.17.3.0 and 8.18.3.0: held the same way, the same bytes.
  - So in every version looked at the library is WireGuard's as
    published: an old one (October 2021), not a changed one.
  - The same file holds `telio.dll` 7.0.10 whole (13,984,072 bytes,
    SHA-256 `fccad1b2e84c2d51...`): the very file 8.16.1.0 installed
    under its own name. Between the two versions the packing changed,
    not the tunnel code.
  - libtelio's public source opens `wireguard.dll` by that name
    (`crates/telio-wg/src/adapter/windows_native_wg.rs`), so a copy
    held inside another file has to be written out before it is used.
    Where to, is seen only by running the app. Not done.
- **What each does.** Nord's app does more than ours. The numbers say
  how much there is, not whether it is needed.

## 8.17.2.0 to 8.17.3.0

Released five days apart (2026-12-03, 2026-12-08). The two lists of
files compared (runs 47711840521 and 49483649329: the whole lists are
in the runs' logs, the summaries in `nord-files/`), with the folder
that is named for the version counted as one:

- **The same 806 files**: none added, none gone. 41 changed length,
  267,046 bytes more in all.
- **24 of the 41 are translations**: `NordVpn.Resources.resources.dll`
  in twelve languages, each held twice (once more under
  `Modules/ThreatProtection`), each about 10,000 bytes longer. That is
  251,904 of the 267,046 bytes.
- **The other 17**: the two lists of servers; eight files of settings
  under `commonappdata/NordVPN/FeatureConfigs` (`Connection.json` the
  most, 1,162 bytes longer); five of the app's own .NET libraries, 512
  to 2,048 bytes longer; `NordVpn.Resources.dll`, held twice, 512
  shorter.
- **Drivers and the tunnel: the same bytes.** All 12 driver files have
  the SHA-256 they had. Inside `NordSecurity.Telio.dll`, `telio.dll`
  7.0.10 and WireGuard's 0.10.1 are the same bytes at the same places.
  The file around them has another SHA-256 at the same length, and so
  have three of the libraries listed with it: built again, and what
  else changed in them the list does not say.
- **The tunnel library states 7.0.10 still**, as in 8.16.1.0. The
  newest tag of libtelio's public source was v8.1.2 when 8.17.3.0 was
  released.
- **What the list cannot say.** It gives every file's length, and a
  SHA-256 only for drivers and tunnel libraries. A file changed at the
  same length (four are known, above) counts here as unchanged, so 41
  is the least that changed. What the new text and the new settings
  are is not read: contents are not listed.

## 8.17.3.0 to 8.18.3.0

Released 2026-12-21 and listed that day (run 50879280527). The
installer is 93,790,840 bytes, 4,710,280 fewer. Unpacked: 817 files,
413,675,995 bytes; 11 files more and 26,551,853 bytes fewer.

- **One file is most of the difference**: `pdfium.dll`, under
  `NordSec ThreatProtection`, is 7,842,064 bytes where it was
  47,149,840.
- **16 files are new** (11,614,202 bytes):
  - a second `openvpn-nordvpn.exe`, in a folder `BrandedDco`, with a
    second copy of the three libraries that lie beside the first (the
    same lengths), and a driver, `nordvpn-dco.sys` 2.8.15, for Windows
    10 and for 11, each with its `.cat` and `.inf`;
  - `ens.dll` (2,984,384 bytes) and three .NET libraries named for an
    error notification service. libtelio's public source has a part of
    that name, in crates we do not build (`telio-core`, `telio-proto`);
  - `NordSecurity.NordVpn.Infrastructure.ResourcesMonitoring.dll`, and
    `tp-agentsec-hook.exe` under `NordSec ThreatProtection`.
- **5 are gone** (579,501 bytes): the NAT driver (`NordNat.sys`, its
  `.cat` and `.inf`, and `NordVPN.NAT.Driver.dll`), and
  `NordSecurity.NordVpn.Connection.ServerListPayload.Validation.dll`.
- **117 changed length**: the 24 translations, 80 other `.dll` files,
  6 files of settings and 7 more.
- **Drivers**: 13 files, 9 different. The seven that stayed have the
  SHA-256 they had.
- **The tunnel library is a new one.** `telio.dll` inside
  `NordSecurity.Telio.dll` states 7.0.11 (14,005,064 bytes, SHA-256
  `ce4df724c722d91e...`). The three versions before it held one and
  the same 7.0.10. WireGuard's library beside it is the same 0.10.1,
  by SHA-256.
- **Nord's settings for libtelio changed with it**:
  `commonappdata/NordVPN/FeatureConfigs/LibTelio.json` is 2,321 bytes
  where it was 1,553. What it holds is read below.
- The same limits as above: a length for every file, a SHA-256 for
  few.

## What Nord's app asks of libtelio (8.18.3.0)

`commonappdata/NordVPN/FeatureConfigs/LibTelio.json`: each name in it
and its value was printed into the log of run 51123719213 (at
`b20e033`), and is not kept here, the file being Nord's. This is what
we make of it.

It is libtelio's own settings (the names are those of
`telio-model/src/features.rs`) three times over, each for a range of
the app's versions: below 8.10.0, from 8.10.0, and from 8.18.0. The
third is new in this release, which is why the file grew, and differs
from the second in one setting. Against what we give the same library
(`crates/service/src/client.rs`):

| Setting | Nord's app, from 8.18.0 | Ours |
| --- | --- | --- |
| Post-quantum exchange, `post_quantum_vpn.version` | 2 | 1, libtelio's default |
| Post-quantum renewal, and retry | not set: 90 s, 8 s | the same defaults |
| Keepalive to a VPN server | not set: 25 s | 25 s |
| Link detection | on, 15 s | on unless turned off, 15 s |
| How often WireGuard is asked its state | not set: 1 s | the same default |
| The adapter with nothing connected, `wireguard.enable_dynamic_wg_nt_control` | on from 8.10.0: kept, and taken down | none: made for a connection, removed after |

- **Version 2 of the post-quantum exchange is the one difference to
  weigh.** Both versions are in `telio-pq`, which we build. In
  version 2:
  - the first request is signed with a key drawn from two key
    agreements with the server, the session's key and the account's
    own, where version 1 uses the session's alone;
  - a renewal carries the time and a tag made with the shared key in
    use. In version 1 a renewal is eight bytes with no tag, and rests
    on being sent inside the tunnel;
  - the server's answer says which request it answers, and can carry
    an error's number.

  The same file leaves Nord's apps before 8.18.0 on version 1. For us
  it is a setting since 2026-12-29, `post_quantum_version=2`, and 1 as
  it comes (`crates/service/src/client.rs`, `exchange_version`, says
  why). Whether version 2 works for us shows only on a real
  connection, and none has been made with it.
- **Everything else we share is the same**, by Nord's not setting it
  or setting the default.
- **The adapter is a difference of design, not of a number.** Nord's
  app keeps its adapter and takes it down while nothing is connected.
  We have none then.
- **Not ours**: the keepalives for meshnet's peers and relays, the
  library's reports of its own state, and the error notification
  service (on, at its defaults), which is in crates we do not build.

What this does not show: the file is what the installer ships, and
the app may be given other values once it runs. That the app picks
among the three by its version is our reading of two names
(`AppVersion`, `Weight`), not something seen.

## Rows

8.17.3.0 has no row: on no day that a row was added was it the newest.
Its installer's length and SHA-256 are in its summary.

| Measured | Nord version | Released | Nord's installer, bytes | Its SHA-256 | Our four programs, bytes | With wireguard.dll | Our commit |
|---|---|---|---|---|---|---|---|
| 2026-12-06 | 8.17.2.0 | 2026-12-03 | 98448136 | `442ebe27b343a85a` | 2301440 | 3654240 | `b4394fc` |
| 2026-12-22 | 8.18.3.0 | 2026-12-21 | 93790840 | `add7b184e38a58d7` | 2419200 | 3772000 | `a96d4c5` |
