# Experiment 021: our own glue in place of `telio-core`

Status: installed and run once on the owner's machine. The product grew
here; on 2026-12-06 it moved out to `crates/` (the workspace, from
`harness/`) and `scripts/` (`build.sh`, `check.sh`, `slim.py` and the
scripts they use), with `rules.toml` in `crates/`. Paths below are as
they were then. What stays here is the experiment's record and its own
lab scripts.

## Question

libtelio's `telio-core` is Nord's whole client. We use one path through
it: a VPN connection to one server, optionally with the post-quantum
key exchange. Experiments 019 and 020 cut unused parts out of it by
rules and could not reach all of them, and its runtime starts a thread
per processor. Can the service use the two crates underneath directly
(`telio-wg`, the WireGuard adapter; `telio-pq`, the exchange) with our
own glue between them, on a tagged libtelio?

## What is here

The harness is a copy of experiment 020's, with:

| Change | Where |
|---|---|
| libtelio v8.1.1 (tag, 2026-11-10), checked out beside the copy the earlier experiments build from | `third_party/libtelio-v8.1.1` (not committed, as all of `third_party`) |
| `telio-core` no longer a dependency; `telio-wg`, `telio-pq`, `telio-sockets`, `telio-task`, `telio-crypto`, `telio-model` used directly | `harness/service/Cargo.toml` |
| The glue | `harness/service/src/client.rs`, 238 lines with comments |
| `Tunnel` uses it | `harness/service/src/net.rs` |
| No rules applied to libtelio: it is used as tagged | `build.sh` |

`Cargo.lock` started as libtelio v8.1.1's own, so shared crates are at
the versions Nord built and tested that tag with.

## What the glue does

One task on a two-thread runtime. It takes requests (connect,
disconnect, stop), hears from the adapter (peer state) and from the
exchange (keys fetched, key renewed), and after each makes the
adapter's private key and its one peer what they should be. The rules
follow `telio-core`'s `wg_controller.rs` at v8.1.1:

| Situation | Adapter key | Peer |
|---|---|---|
| Not connected | Ours | None |
| Connected, exchange not asked for | Ours | The server, no preshared key |
| Exchange asked for, no keys yet | Ours | None: no tunnel without the extra key |
| Keys fetched | The fresh key from the exchange | The server, with the shared secret as preshared key |
| Secret renewed (every 90 s) | Unchanged | Updated with the new secret |
| No keys for 180 s | | The exchange is started again |

The exchange itself (its packets, Kyber768, the authentication) is
`telio-pq`'s, untouched. So is link detection (`telio-wg`).

Not carried over from `telio-core`, because we never used it: meshnet,
relay, NAT traversal, the DNS server, multicast, telemetry, libtelio's
firewall, and its handling of network changes (the service has its
own).

## Result (2026-11-27, built only)

| Service build | File |
|---|---|
| Experiment 018 | 5,602,304 bytes |
| Experiment 020, `winhttp` | 2,581,504 bytes |
| Experiment 021, `winhttp` | 1,209,856 bytes |

The tray is unchanged (512,512 bytes).

## First run (2026-11-27, owner's machine)

```
kill-switch: holding from the request, before any tunnel: 41 filters
adapter: conn=1 created 'smuga'
post-quantum: keys agreed with the server; tunnel key and preshared key set
connected: conn=1 host=us12573.nordvpn.com ... took_ms=2062 attempt=1 post_quantum=yes
post-quantum: preshared key renewed        (13:49)
post-quantum: preshared key renewed        (13:51)
user: disconnect
tunnel: down; adapter and routes removed
```

Keys were agreed before the server was added, the connection held
through two renewals, and the disconnect was clean. This is what the
glue asked for and what the adapter reported; it is not yet a capture
of the packets.

Audit (`scripts/audit.py`, windows of about 69 s), service:

| State | Threads (that ran), 020 | 021 | Context switches, 020 | 021 | Private working set, 020 | 021 |
|---|---|---|---|---|---|---|
| Idle | 13 (2) | 13 (1) | 16 | 15 | 1.8 MB | 3.3 MB |
| Connected, nobody looking | 40 (9) | 20 (7) | 453 | 395 | 4.3 MB | 3.9 MB |
| Connected, asked every second | 41 (13) | 20 (12) | 1,122 | 1,096 | 4.5 MB | 3.7 MB |
| After disconnect | 19 (3) | 17 (3) | 23 | 17 | 3.6 MB | 3.3 MB |

- Threads while connected halved, as intended. Context switches fell
  by an eighth only: the threads that went were mostly asleep.
- Of the 395 switches a minute that remain, about 140 are our own
  worker, which wakes every half second while a tunnel is up to look
  for news; the adapter's own polling (once a second) is most of the
  rest. The first is ours to remove.
- The idle figure here was taken after a session; 020's 1.8 MB was
  before any.

The tray was at 0 context switches in three of four windows, 2.3 to
5.8 MB working set, 0.9 to 1.4 MB private.

## The worker waits instead of polling (2026-11-27, later)

The service's worker used to wake every half second with a tunnel up
(every 5 s without) to look for news and for timed jobs falling due.
Now it sleeps until a command, a `Wake` (sent by the tunnel task when
the server's state changes, and by Windows' address-change callback), or
the moment its next timed job is due. Every 30 s with a tunnel up or a
connection wanted it wakes regardless, and logs a warning if it then
finds news that no wake announced. It never loops faster than 200 ms.

Service, context switches per window of about 69 s:

| State | Before | Now |
|---|---|---|
| Idle | 15 | 2 |
| Connected, nobody looking | 395 | 265 |
| Connected, asked every second | 1,096 | 1,023 |
| After disconnect | 17 | 9 |

No backstop warning in the log over this run (connect, one key renewal,
three minutes, disconnect). Not yet run with this worker: a server going
silent, a change of network while waiting to connect, the kill test.

What remains while connected is mostly the adapter's own polling, once
a second, in Nord's `telio-wg`.

## To check when it runs

| Check | Why |
|---|---|
| Connect, with "post-quantum: keys agreed" in the log before "connected" | The glue's main path |
| "post-quantum: preshared key renewed" about every 90 s while connected | Renewal reaches the adapter |
| Switch, disconnect, reconnect | Peer removed and replaced cleanly |
| Kill the service while connected | Resume as in 018 and 020 |
| Threads and context switches while connected (`scripts/audit.py`) | The reason for doing this: 020 had 40 threads and about 450 switches a minute |
| A server silent for 15 s (link detection) | Wired by us now; never yet seen to fire in any experiment |
| A packet capture showing the handshake uses a preshared key | The log says what we asked for; a capture says what happened. Needs an administrator |

## Reproduce

```
./build.sh winhttp
```

## Kill test on this build (2026-11-27)

The user ended `smuga-service.exe` twice, the second time while connected
to Des Moines. From `service.log` and `tray.log`:

- Windows started the service again 5 s after the first kill and 30 s
  after the second.
- The second start found 50 of the previous run's rules still in place,
  held again from the saved request, and was connected 5 s after starting
  (post-quantum keys agreed).
- For those 30 s the tray's menu read "No service / The system cannot
  find the file specified. (os error 2)".

Two changes followed, neither yet seen on screen:

- **Restart delays** are 2 s, 5 s, then every 10 s (were 5 s, 5 s, 30 s),
  and the failure count resets after an hour (was a day). While the
  service is dead and the rules hold, the internet is blocked, so the
  wait is the outage.
- **The menu** says "Service not running / Windows restarts it if it
  crashed", and "Internet: blocked until it returns" when the last status
  it heard had the rules holding. That last row is the last known state,
  not a fresh reading. The tray looks for the service every second for
  the first half minute, then every five seconds.

## Guarding what other programs can undo (built 2026-11-27, not yet run)

Three things of ours can be removed or changed by any program with
administrator rights. For each, Windows reports the change and the
service puts ours back; a check every 5 minutes finds what was not
reported.

| What | How the service is told | Repair | Test command |
|---|---|---|---|
| Kill switch rules | `FwpmFilterSubscribeChanges0`, removals only, matched against the ids this process added | whole set replaced in one transaction | `smuga-service drop-rule` |
| The tunnel's two routes | `NotifyRouteChange2`, removals on our adapter only | the missing route added | `smuga-service drop-route` |
| Resolvers on the adapter | `RegNotifyChangeKeyValue` on the adapter's key under `Tcpip\Parameters\Interfaces` | Nord's set again | `smuga-service change-dns` (sets 192.0.2.53, a documentation address) |

- **After a failed repair** the next try is 10 s later, not at the next
  5-minute check. The user is told at the first failure only.
- **Our own removals do not count.** A rule's id leaves the list before
  we delete it; the adapter is "not watched" before it is removed.
- **`no_reports=1` in `data\options`** makes the service ask for no
  reports, so the 5-minute checks can be tested by themselves.
- **At each connect** the resolvers just set are read back and a warning
  is logged if they differ: the repair relies on the two agreeing.

Not known until it runs:

- Whether the filter subscription reports removals made by another
  session without a template (it is given none, because a template wants
  one layer and ours are on four).
- Whether `SetInterfaceDnsSettings` changes the registry key watched.
  No adapter on this computer had resolvers set by hand to check against.

Not covered:

- A program that adds its own higher-priority permit rule, instead of
  removing ours.
- IPv6 resolvers set on the adapter (the tunnel carries IPv4 only).
- More specific routes added by others. Tailscale adds its own, and
  they are wanted.

## Tests owed (as of 2026-11-27, build `8e57b2f` installed)

Kept here so they are not lost while other work goes on. Tick each off
with the date and what the log showed.

Needing the user (elevation or hands):

- [x] `drop-rule` while connected, kill switch on. 2026-11-27, build `8697cb5`: "1 of 50 rules had been removed, not by us (Windows reported it); set replaced: 46 filters". The balloon was not confirmed on screen. 46, not 50: the replacement set is the one for a tunnel already up, without the four rules that let the service itself out before there is one.
- [x] `drop-route`, kill switch on. 2026-11-27: "1 of the tunnel's 2 routes had been removed, not by us (Windows reported it); put back".
- [ ] `drop-route` with the kill switch off: the balloon's last sentence differs.
- [x] `change-dns` while connected. 2026-11-27: "the adapter's resolvers had been changed, not by us, to 192.0.2.53 (Windows reported it); Nord's set again". So the registry key watched is the one the setting lives in.
- [ ] Kill the service while connected: menu rows "Service not running" and "Internet: blocked until it returns"; back in about 7 s.
- [ ] Wi-Fi off and on while connected with the hold.
- [ ] Q and D keys in the menu; the "service restarted" balloon.
- [ ] `no_reports=1` in `C:\Program Files\smuga-poc\data\options`, restart the service, then each of the three test commands: repaired within 5 minutes, log says "no report of it came".
- [ ] Packet capture showing the preshared key in use.

Then, without the user:

- [ ] Read the logs for each of the above; any backstop warning.
- [ ] Audit again: the three subscriptions should add no wake-ups.

No way to cause yet:

- [ ] A server going silent (recovery with the waiting worker).
- [ ] Link detection firing.
- [ ] A repair that fails (the 10 s retry and its single notice).

## Security and size changes of 2026-11-27 (built, not yet installed)

Checked on the installed copy first: only administrators and SYSTEM can
change the install folder, the programs, `data` and `data\secret`;
every user can read all of it except `data\secret`. The ordinary pipe's
live permissions match the code (interactive users may read and write
but not create instances; network logons denied); the admin pipe cannot
even be opened to read its permissions without elevation.

Changed:

- **No program started by bare name.** The boot counter is read from
  the registry directly; it used to run `reg query`.
- **Imports from System32 only** (`/DEPENDENTLOADFLAG:0x800` on both
  programs; verified in each file's load configuration). `wireguard.dll`
  is still loaded by the service itself, by full path.
- **The service has its own identity** beside SYSTEM (service SID type
  "unrestricted"). It changes nothing today; it lets later permissions
  name this service.
- **`data\secret`'s permissions are re-applied at every install**, not
  only when the folder is created.
- **The log no longer holds the user's folder name** (the install
  source path).
- **`small` build feature**: blake3 without its processor-specific
  versions. `pure` alone saved 13 KB, because it keeps the same four
  versions written in Rust; switching each off by name as well brought
  it to 46 KB. Service: 1,224,192 to 1,177,088 bytes.
- **The worker's main loop** (one function of about 560 lines, 39 KB of
  code) is now a `Worker` struct with one method per stage of a pass.
  The logic was moved, not changed; it has not run yet.

Not done:

- **Dropping unused SYSTEM privileges.** Which ones the WireGuard
  driver, the firewall calls and the pipe need has to be established by
  test, not from memory; a wrong list leaves a service that cannot
  connect.
- **The standard library's program launcher is still linked** (about
  30 KB): Nord's WireGuard crate calls `netsh` to flush the DNS cache.
- **The log is still readable by every user.** Kept for now, by choice.

## Library search and control-flow guard (built 2026-11-27, not yet installed)

- **Library search is System32 only** in both programs, for anything
  asked for by name at run time; our own folder is no longer searched.
  This covers what `wireguard.dll` brings in later by itself
  (`version.dll`, `nci.dll`, `iphlpapi.dll`, `cfgmgr32.dll` and others).
  Tried outside the service with this setting: `wireguard.dll` by bare
  name fails before the preload (error 126) and returns the preloaded
  module after it, which is how libtelio asks for it.
- **Control-flow guard is on** in both programs (the bit is set in each
  file). Cost: service 1,177,088 to 1,189,376 bytes, tray 513,536 to
  518,144. The prebuilt standard library is not instrumented.

### WireGuard's driver: what was found

- This computer has driver 0.10.0 installed (`System32\drivers` and
  the driver store); our `wireguard.dll` is 0.10.1; no WireGuard
  application is installed; Tailscale uses `wintun.dll`, a different
  driver.
- The driver is one per computer, shared by every program that uses
  wireguard-nt. From `api/driver.c` in wireguard-nt: the DLL installs
  its embedded driver only if no installed one is as new (date, then
  version); it never downgrades; it does remove an older one, first
  disabling WireGuard adapters and waiting for the old driver to
  unload.
- wireguard-nt's README: "Install the wireguard.dll file side-by-side
  with your application."

First connect on build `8697cb5` (the reworked worker, blake3 without its
processor-specific versions, System32-only library search, control-flow
guard): connected in 2.4 s, post-quantum keys agreed, a renewal 90 s
later, no warnings, and the resolvers read back as set.

`scripts/dns_parity.py` has been run: see "netsh replaced by a native call".

Owed as well: a connect and a disconnect on the build with that rule,
and how long the disconnect takes (it was 1.5 to 1.8 s with netsh).

## netsh replaced by a native call (2026-11-27; built, not yet installed)

At every disconnect libtelio ran `netsh.exe` twice, by bare name, from
the SYSTEM service, to clear the adapter's DNS servers.

**What netsh's command leaves** (`scripts/dns_parity.py`, run elevated
on the live tunnel adapter, every value under the adapter's keys in
`Tcpip` and `Tcpip6` recorded):

- IPv6: the name-server value goes from the test address to empty.
  Nothing else changes. Seen directly.
- IPv4: nothing else changes either. The name-server value itself could
  not be read in time: the service's own watcher had set Nord's
  resolvers again before the record was taken. The service log shows it
  finding "none" there twice, once after each way of clearing.
- `register=both` did not change the two registration values: they were
  set to 0 beforehand and were 0 afterwards.

So parity is: set the name servers to empty and touch nothing else. My
first native version also set the two registration values to 1, and
the script reported DIFFERENT for that reason; the rule does not.

**The rules** (`rules.toml`, applied by `build.sh` with experiment
019's tool and taken off again after the build): the call to
`netsh::flush_dns` becomes one call to `SetInterfaceDnsSettings`, and
the `netsh` module is no longer compiled.

**Result:** service 1,189,376 to 1,124,864 bytes (64 KB, twice the
estimate: the standard library's program launcher and what it pulls in
go too). The strings "netsh" and "dnsservers" are no longer in the
file. Nothing in the service starts another program now.

**Not yet seen:** a disconnect on this build. The clearing happens just
before the adapter is removed; if the call failed, libtelio ignores the
result, as it did with netsh's.

**What the test left behind:** putting things back, the script set the
two registration values to 1 and an empty IPv6 name-server value where
there had been none. The adapter has since been removed and no adapter
key on the computer has those values now.

## Limits the service places on itself (run 2026-11-27, one connect)

`harness/service/src/harden.rs`, applied at service start, after
`wireguard.dll` is loaded and before anything from outside is read.
Each is a Windows process mitigation policy and cannot be taken off
again for the life of the process. For that life the service:

| Limit | What it stops |
|---|---|
| cannot start programs | someone steering the service into launching anything, as SYSTEM |
| cannot run code made at run time | injected or generated machine code |
| loads no libraries from network shares or low-integrity files; System32 first | a planted library |
| accepts no injected extension libraries | other software loading itself into us through Windows' extension points |
| follows no folder links made by non-administrators | being tricked into reading or writing somewhere else |
| loads no outside fonts | a font parser bug (we draw nothing) |

- **Tried first in throwaway processes** (not in the service): each
  could be set by a process on itself, and with the first in place
  starting a program failed with Windows error 367.
- **The install half is not limited**: `install`, `uninstall` and
  `unblock` raise the elevation prompt and start the tray.
- **The way back** for an administrator: `hardening=0` in
  `data\options`, then restart the service.
- **The log** says at each start which limits are in place and which
  could not be set.

Left out: "Microsoft-signed libraries only" (`wireguard.dll` is signed
by WireGuard); "no window-system calls" (refused once `user32` is
loaded, which the install half imports: it would need the installer to
be a separate program); "strict handle checks" (a stale handle becomes
a crash, with no audit mode to find such uses first).

Known consequence: `wireguard.dll` contains a path that installs the
driver through `rundll32` when the process is not the computer's native
kind (an x64 program on Windows for ARM). On x64 Windows it is not
taken. An ARM build would have to be native.

Not done, and needing the virtual machine: declaring the few SYSTEM
privileges the service needs so Windows removes the rest. Which ones a
first-time driver install needs has to be found by test on a computer
without the driver; this one has it already.

**Seen on build `fa958a7`:** all six set at start, none refused. One
connect (2.1 s, post-quantum keys agreed, adapter created by
`wireguard.dll`, API calls through the Windows HTTP client) and one
disconnect, 9 s later, with no warning in the log. The disconnect took
0.72 s, against 1.43 s on the build before the netsh call was replaced:
one measurement each, so a direction, not a figure.

Not exercised in those 9 s: the post-quantum key renewal (every 90 s),
a repair by any of the three guards, a network change.

Owed: a longer session with the limits on (renewal, the guard tests);
a first-time driver install with them on, in the virtual machine.

## Dependency advisories and a smaller standard library (2026-11-27)

**`cargo audit`** over the lock file (350 crates, 1,571 advisories):
one finding, RUSTSEC-2026-0592 in `url` 2.5.8 (stack overflow in
`Url::origin()` on nested `blob:` addresses; fixed in 2.5.9, published
2026-11-20). `url` comes in through `reqwest` only, so it is in the
default (own TLS) build and not in the WinHTTP build, which is the one
installed, nor in the tray. Our code does not call `origin()`. Not yet
updated: owed before the own-TLS build is used again.

**Standard library rebuilt for size** (`./build.sh small-std`, a trial;
nightly-2026-10-09, `-Z build-std=std,panic_abort` with
`optimize_for_size`): service 1,127,424 to 1,023,488 bytes, 104 KB
less. Built, not run. Not a like-for-like figure to the last few KB:
the trial is built without `cargo auditable`, which embeds the
dependency list in the program. Using it for real means building
releases on a pinned nightly compiler.

The compiler also reported `tracing-subscriber` as an unused dependency
of the service.

## Random tests of the pipe, and a dependency policy (2026-11-27)

**The pipe.** It is the one place where a program without administrator
rights hands bytes to the SYSTEM service. `./build.sh test` runs
`harness/service/src/pipe_tests.rs`: valid requests of every kind,
damaged at random (bits flipped, pieces of JSON spliced in, numbers past
their limits, bytes that are not text, long runs to cross the length
and nesting limits), given to the same two functions the service uses.

- 10.3 million cases over three seeds, 2.2 million of them accepted as
  requests: no panic, no crash; everything accepted could be written out
  and read back to the same request.
- 343,000 cases through a real Windows pipe, a quarter of them ending
  within two bytes of the length limit, compared with the rule written
  out plainly.
- This is random testing from valid examples, not coverage-guided
  fuzzing: nothing steers it towards code not yet reached. The surface
  is small (one line of at most 1,024 bytes, seven kinds of request).

Found and fixed:

- **A line could be up to 255 bytes longer than the limit** if its
  newline arrived in the same chunk that crossed it. Harmless in effect
  (the parser took it or refused it as any other line) but not what the
  constant says. The test fails with the fix taken out
  ("1027 bytes, newline at 1026").
- **Hidden characters in a label.** A label is shown in the menu and
  written to the log. Control characters were already removed; the ones
  that print nothing or reverse reading direction (U+202E and the like)
  were not, and could make a log line or menu row read as something
  else. Now removed too.

Seen, not changed: any signed-in user's program chooses the label (80
visible characters) that the log and every user's tray then show for
that connection. The service could make the label itself from the
target's number instead.

**Dependency policy.** `harness/deny.toml`, checked with
`cargo deny check` from `harness/`: all four checks pass.

- Sources: crates.io and Nord's own GitHub repositories only.
- Kept out of this build: OpenSSL and aws-lc. Not a ban on either: one
  cryptography library per build (decision 0014), so TLS must not bring
  a second.
- Licences: the 14 present today are listed; any other fails.
- Advisories: the one `url` finding above is listed as an exception,
  with the reason, until the lock file is updated.
- Reported, not failed: 17 crates present in two or three versions.

Cackle (per-crate limits on what a dependency may use) was looked at:
its README says Linux only.

## One build folder for the repository (2026-11-27)

Each experiment had its own folder of cargo's working files, and this
one had four (one per kind of build): 37 GB over the old experiments,
deleted today, and 5 GB here. Now:

- **`<repo>/target/`** holds cargo's working files for every experiment
  built this way (`build.sh` sets it; `harness/.cargo/config.toml` says
  the same for cargo run by hand). Safe to delete at any time.
- **`built/<variant>/`** (not committed) holds the finished programs and
  `wireguard.dll`, copied there by `build.sh` and by nothing else. The
  installer is run from there:

      experiments/021-own-glue/built/winhttp/smuga-setup.exe install

  (`smuga-service.exe install` until 2026-11-28, when installing became
  a program of its own.)

Why the second folder: the kinds of build share one cargo folder, so
each overwrites the last one's program there. And earlier today a cargo
command run by hand for a size report replaced the program waiting to
be installed with one built without the changes in `rules.toml`.

`wireguard.dll` is now copied from `third_party/nord-bins/` at each
build. Before, the only copy the installer could reach sat inside a
build folder, where a clean-up would have removed it.

## This computer's paths taken out of the programs (2026-11-27)

The compiler writes the full path of each source file into a program,
for panic messages. The service held this computer's user-folder path
135 times and the tray 8: anyone given the programs could read the
Windows user name. `build.sh` now shortens them (the repository to
`smuga`, cargo's folder to `cargo`); none is left. Both programs were
checked afterwards to still have control-flow guard on and the C
runtime linked in, since the flag is added beside the others.

Also checked: `cargo audit bin` reads the dependency list embedded in
each built program (service 216 crates, tray 15) and finds no advisory
in either.

## Supply chain work of 2026-11-27 (evening)

**`wireguard.dll` is checked before it is trusted.**
`harness/service/src/verify.rs` holds the SHA-256 of the one file we
chose (0.10.1, x64). `install` checks the file it is about to copy; the
service checks the installed file before loading it, and refuses to
start on any other. The hash is narrower than "signed by WireGuard" on
purpose: an older signed file with a known flaw would pass a signature
check. The signature (valid, WireGuard LLC, timestamped) is checked by
`build.sh`, which also refuses to build if `third_party`'s copy is not
the file the constant names. Tested: the hash function against the
standard value for "abc"; another file is refused. Not yet run as
installed.

**Reviews of dependencies (`cargo vet`)**, in `harness/supply-chain/`.
With the published reviews of Mozilla, Google, the Bytecode Alliance,
ISRG, Zcash and Embark imported: 70 crates fully reviewed by one of
them, 1 partly, 267 recorded as exemptions (unread, accepted as the
starting point). How new versions are taken from here on is
`docs/dev/decisions/0011-dependency-updates.md`, with `url` 2.5.9 read
as its worked example.

**One script for the checks**: `./check.sh` (`deps`, `test`,
`programs`). GitHub runs the same script on every push and each Monday
(`.github/workflows/checks.yml`, which defines no check of its own).
Today it runs `deps` there, on Linux; first run passed. `test` and
`programs` need the Windows build on the runner, not yet set up.

**Two builds give the same file.** Built twice, the second time from
nothing in another folder: the service differed in 20 bytes and the tray
in 23, the build time and an identifier the linker stamps in. With
`/Brepro` (in `harness/.cargo/config.toml`) both programs are
byte-identical across the two builds. Tried on this computer only, with
both builds at the same folder path; another computer is the real test,
which the path shortening above was needed for.

## The Windows build on GitHub's runner (2026-11-27)

`.github/workflows/checks.yml` now has a second job, on a Windows
runner: fetch libtelio at its commit and `wireguard.dll` from
WireGuard's site, run the tests, build as `./build.sh winhttp` does,
check the built programs' dependency lists for advisories, and keep the
programs for 7 days (unsigned). First run passed, in 5.5 minutes. It
needed none of `.tools/` (protoc, Go): this build uses only the C
compiler the runner has. Pushes that change documentation alone do not
start it.

- **`wireguard.dll` from WireGuard's own site is our file.** The runner
  downloaded `wireguard-nt-0.10.1.zip` (SHA-256 `772c0b14...b81605`) and
  the x64 library in it has the SHA-256 pinned in `verify.rs`. So the
  copy we took from Nord's installer is WireGuard's release, unchanged.
- **The runner's programs are not the same bytes as ours.** Built from
  the same commit: service 1,124,864 bytes there against 1,125,888
  here, tray 516,096 against 518,144, and different throughout. Two
  builds on one computer match (above); two computers do not. Not yet
  looked into. The likely cause is a different version of Microsoft's
  compiler and linker, whose C runtime is linked into both programs.
  Until that is pinned, "anyone can rebuild and compare" holds only for
  someone with the runner's exact tools; the runner's build is the
  reference.

## Independent review of the unsafe code, and the API reply tested (2026-11-27)

Two reviewers that had not seen the code before read every `unsafe`
block: 100 in the service (with 6 callbacks) and 36 in the tray (with 7
`unsafe fn` and 4 callbacks). Neither found memory unsafety that a
user's program or the network can reach. What they found, and what was
done:

Fixed in the service:

- **Who counts as an administrator** (rated high, not demonstrated).
  The kill switch could be changed on the users' pipe if the caller's
  token showed an elevated administrator. A client can present a token
  that only identifies someone without being them, so that test can in
  principle be passed with a borrowed identity. Now decided by the pipe
  alone: a request is an administrator's if it arrived on the
  administrators' pipe, which Windows will not open for anyone else.
  The service no longer impersonates anyone. The tray's elevated copy
  already used that pipe.
- **A pipe that could not be created was only logged.** If another
  program holds the name when the service starts (possible in the 2 s
  after a crash), the service ran on without that pipe. It now tries
  again every 5 s.
- **The ping reply was read through a misaligned reference** (correct
  on x64 in practice, undefined by the language, a crash in a debug
  build). Copied out instead.
- Smaller: a table read through a pointer that formally covers one row
  (two places); a null check before reading DPAPI's output; a leak on a
  path that cannot be reached in a release build; an oversize file
  refused before hashing.

Fixed in the tray:

- **A second menu could start inside the first** (a second click, or
  the same message posted by another program of the user's), replacing
  the first one's lists under it. One at a time now.
- **A lock was held across the call that updates the icon**, which goes
  to Explorer and can take seconds. Copied out first.
- **A city position off the globe** overflowed the map's arithmetic.
  Clamped.

Reported and not changed (all rated low unless said):

- The service's per-program and per-session limits on the users' pipe
  rest on ids the client may be able to set (medium at most: denial of
  that pipe only).
- After a failed rebuild of the rules, the list of our rule ids is out
  of step until the next successful one; the 5-minute recount still
  catches a removal.
- The tray believes it is talking to the service because the pipe's
  server process id equals the service's. No way to forge that is
  published; the tray opens the pipe so the other end can identify it
  but not act as it.
- The tray calls two undocumented theme functions without checking the
  Windows build (right since Windows 10 1903).
- A click on a city might be read as a click on the country under it
  where a cities list overlaps its parent menu: needs a look on screen.
- Texts from the service reach the tray's menu unfiltered; several
  results of Windows calls go unchecked where failure only costs a
  clearer error; instances left unserved if creating a later one fails.

**The reply from Nord's API** (`harness/service/src/net_tests.rs`). It
decides where the tunnel goes and which address the kill switch opens
towards. 6.3 million damaged replies and 6.3 million damaged `Date`
headers over three seeds: no panic. Changed on the way, from reading:

- a server address must be a public one: loopback, the local network,
  a tailnet (100.64.0.0/10), link-local, multicast and reserved
  addresses are refused;
- host, country and city names are cut to length and to printable
  characters before they reach the log or a menu;
- a position must be on the globe, a load at most 100;
- a `Date` header with numbers outside a real date is refused (a year
  of nineteen digits would have overflowed).

None of this has been run as installed yet.

## Build scripts, and two dependencies dropped (2026-11-27)

A crate's `build.rs` is a program run on the build computer with the
builder's rights. `scripts/build_scripts.py` lists every one among the
crates the two programs are built from and sorts them by pattern (starts
programs, network, files, environment, encoded data). It is a first
sorting to say which need reading; a hostile script could hide from it.

Of 214 crates, 24 have a build script and 20 are macro crates (which
also run at build time, inside the compiler, and were not examined).

- 10 of the 24 match no pattern.
- 11 start a program, and for each the command line was read: it is the
  compiler itself, asked for its version or to try compiling a few
  lines (`anyhow`, `libc`, `proc-macro2`, `quote`, `rustversion`,
  `serde`, `serde_core`, `syn`, `thiserror` twice, `zmij`).
- `ring` and `blake3` compile C or assembly through Microsoft's
  compiler (`blake3` not in our `small` build, though its script runs).
- **`neptun` (Nord's, from git) runs `git log`**, by bare name from
  PATH, to put its commit into the program. Harmless in what it asks,
  but it is the one script that starts a program other than the
  compiler. A candidate for a rule in `rules.toml`.
- The one "network" match is an address in an error message.

Not done: reading all 24 in full, and the 20 macro crates.

**Dropped:** `tracing` and `tracing-subscriber` as direct dependencies
of the service. Nothing in our code used either. Six crates left the
lock file (`tracing-subscriber`, `tracing-log`, `nu-ansi-term`,
`sharded-slab`, `thread_local`, `valuable`); the service is built from
211 crates, was 216. `tracing` itself stays: libtelio's crates use it.

## First carve of libtelio, and build scripts on an allowlist (2026-11-27)

**`telio-crypto` without the meshnet encryption library.** Four rules
in `rules.toml` ("crypto-box-*") stop two modules from being compiled
(`chachabox`, `encryption`: how meshnet peers encrypt to each other,
which nothing we build calls) and remove the `crypto_box` library.

- One rule touches code we do use: the public key for a private key was
  derived through `crypto_box`. It is now the same X25519 multiplication
  through `x25519-dalek`, which the crate already used. A test against
  the published values of RFC 7748 was written first and passes before
  the change and after it.
- Three crates left the lock file: `crypto_box`, `crypto_secretbox`,
  `salsa20`. The service is built from 208 crates (was 211) and is
  1,125,888 bytes (was 1,127,936). An earlier guess of 28 crates was
  wrong: most of what `crypto_box` uses, other crates use too.
- The lock file now describes libtelio as patched. So `check.sh deps`
  puts the rules on before it runs and takes them off after, as the
  build does.
- Not yet run as installed.

What a carve does and does not give: the code is not in the program and
the crate is not in its dependency list. A crate we still link, with
part of it cut out, stays on the list, and its build script still runs.

**Build scripts are on an allowlist** (`[bans.build]` in
`harness/deny.toml`, so part of `cargo deny check` and of every push).
Only the 28 crates named there may have a build script: the 23 in the
winhttp build (read as described above), the Windows import libraries,
and four that only the own-TLS build has (listed, not yet read). A new
dependency with a build script, or one that gains a build script in an
update, fails the check until its name is added by hand. Native programs
shipped inside a crate are refused (there are none). Script files
shipped inside crates are reported, not refused: 47 today, 40 of them
the Perl that generated `ring`'s assembly; cargo runs none of them.

What this does not do: it does not notice an allowed crate's build
script changing in an update (the update policy's reading of the
difference is what covers that), and it does not confine a script while
it runs.

## Second cut: libraries Windows never uses (2026-11-27)

`telio-wg` and `telio-sockets` name, for every system, libraries that
only their Unix code uses. A Windows build downloaded and compiled them,
and ran their build scripts, to use nothing from them. Five rules in
`rules.toml` ("wg-*", "sockets-nix") take the names out of the two
manifests. No code compiled for Windows changes except one unused
import.

- Gone from the lock file: `slog`, `slog-scope`, `slog-stdlog`,
  `arc-swap`, `erased-serde`. No longer compiled for Windows, though
  still listed for other systems: `nix` and what only it needed.
- The service is built from 199 crates (was 208), and the two programs
  together from 197 with 21 build scripts (was 214 and 24). Two names
  came off the build-script allowlist (`slog`, `nix`).
- Size is all but unchanged (1,125,376 bytes): unused code was already
  left out by the linker. What this reduces is what is fetched,
  compiled and run on the build computer, and what the dependency list
  has to answer for.
- The patched tree no longer builds for other systems.

What `telio-wg` is, for the record (8,700 lines): the WireGuard
interface the rest of libtelio talks to (`wg.rs`, `uapi.rs`); three
kinds of adapter behind it, of which Windows compiles one, the
WireGuardNT one (`adapter/windows_native_wg.rs`, with driver and
service handling in `windows/`); address, route, DNS and MTU set-up for
the adapter (`windows/tunnel/`); and link detection. Of its Windows
code we use the adapter and link detection; we set addresses, routes
and DNS ourselves.

Since the first carve: counts by crate for the service, 216 at the
start of the day, 199 now. Not yet run as installed.

## Where the bytes are now, what the adapter code does unasked, and a VEX document (2026-11-27)

**Size by crate** (`./build.sh bloat`, and `./build.sh bloat fn` by
function; both under the rules, and neither touches `built/`). Code
section 822 KB of a 1,125,376-byte file:

| | KB |
|---|---|
| Rust's standard library | 236 |
| our own code | 139 |
| tokio | 55 |
| telio-wg | 48 |
| telio-pq, Kyber, blake3, neptun | 59 |
| link detection (telio-pinger, surge-ping) | 12 |

The first report this morning (874 KB of code, standard library 285 KB)
was of a build made without the rules, so the two are not a clean
before and after. Seen in the by-function list: 12.6 KB of the standard
library is number formatting and parsing for decimals (we format and
read positions as decimals); 3 KB is upper-casing; our largest
functions are `Worker::attempt` (23 KB) and the client task (20 KB).
`blake3` still carries an SSE4.1 routine although the `small` feature
asks for none: to be looked at.

**Connection figures do not depend on libtelio.** The round trip, the
tunnel ping and the server load in the menu and the log come from our
own code (`helpers::ping`, a TCP connect, Nord's API). libtelio's pinger
is used only by its link detection.

**The adapter set-up code in telio-wg is not dead.** Read to see whether
it could be cut. It cannot be, as it stands:

- starting the WireGuardNT adapter starts an "interface watcher", and
  that starts a monitor that keeps the adapter's MTU in step with the
  network's;
- when Windows reports the adapter's IP interface as added and a peer
  has been set, the watcher runs `configure_interface`, which adds a
  route for each of the peer's allowed addresses (for us that is
  0.0.0.0/0, at metric 0) and sets the interface's own metric to 0;
- removing the adapter flushes its routes, addresses and DNS (where the
  netsh call replaced earlier lives).

So libtelio may be adding a route of its own beside our two. Whether it
does depends on the order of events at connect, which reading does not
settle. **Owed at the next connect:** list every route on the adapter
and its metric, and compare with what the service set. It bears on what
"one of our two routes was removed" means.

**A VEX document** (`scripts/vex.py`, written by `build.sh` beside the
programs as `smuga.openvex.json`). One statement per advisory listed as
an exception in `deny.toml`, so that file stays the one place a
decision is written. For the winhttp build today: RUSTSEC-2026-0592,
"not affected, component not present". For a build that does contain
the crate the script says "under investigation" and gives the reason:
"not affected" there is a person's judgement. OpenVEX 0.2.0 as I
understand the specification; not yet checked with a validator.

## Build scripts and macro crates read; libtelio's messages heard; what "compiled in" costs (2026-11-27)

**The 21 build scripts and 20 macro crates** were examined by a
reviewer that had not seen them. Nothing was rated a concern: no network
use, no downloads, no encoded data, nothing unrelated to building. All
21 build scripts were read in full; the 20 macro crates (34,000 lines)
were searched by pattern and the hits read, not read line by line. For
all 38 crates from crates.io the downloaded archive matches the lock
file's checksum and the unpacked files match the archive. Four notes:

- **`libc`'s build script runs `emcc.bat` from PATH** on every Windows
  build, to ask a compiler we do not have for its version. Harmless
  unless something by that name is on PATH.
- **`neptun`'s runs `git` from PATH** (known).
- **A helper of `num_enum`'s macro starts `cargo locate-project`** from
  inside the compiler and reads the workspace's Cargo.toml. It is what
  the helper is for; it is the one macro path that does more than
  rewrite code.
- **`ring` links 13 prebuilt object files**; their assembly sources sit
  beside them but nothing checks that they match.

Not examined: the helper crates `cc` and `find-msvc-tools` (which find
and start Microsoft's compiler), and the C and assembly that `ring` and
`blake3` compile.

**libtelio's warnings and errors now reach our log**
(`harness/service/src/telio_log.rs`, about 60 lines of logic): a
listener on the `tracing` interface, in place of the six-crate
`tracing-subscriber`. Keys and private addresses are replaced before
writing, lines are cut to 300 characters, and at most 30 a minute are
written. `telio_log=0` in `data\options` switches it off. Tested on
made-up events; what libtelio really says has not been seen yet.

**What that costs, and what it showed.** Service size:

| | bytes |
|---|---|
| no listener (before) | 1,125,376 |
| listener, no messages compiled in | 1,135,104 |
| errors only | 1,160,192 |
| warnings and errors (chosen for now) | 1,203,712 |
| every level | 1,252,352 |

With no listener the compiler had been removing all of libtelio's
message formatting, having worked out that no message could ever be
delivered. That was 127 KB we were not paying for by accident, not by
decision, and any change that registered a listener would have brought
it back. The level is now fixed in the manifest
(`release_max_level_warn`): messages below a warning are not compiled
into a release build, in our code or libtelio's.

**Plain versions of two ciphers** (`chacha20_force_soft`,
`poly1305_force_soft`): 13 KB less. They otherwise carry AVX2 and SSE2
versions and choose at run time; the program encrypts a handful of
packets per key exchange, the tunnel's traffic being the kernel
driver's. Service now 1,189,888 bytes. This changes which code performs
the exchange's encryption: not yet run.

**Standard library rebuilt for size** (`./build.sh small-std`), measured
again before the listener went in: 1,021,440 against 1,125,376, so
still 104 KB.

**"Not compiled in" against "never run"**, for what has been called out:

| | State |
|---|---|
| Meshnet encryption (`crypto_box`) | not compiled: removed by rule |
| netsh | not compiled: removed by rule |
| slog, nix and the rest of the Unix-only libraries | not built for Windows: removed by rule |
| The in-program WireGuard adapter in telio-wg | not compiled on Windows: libtelio's own condition |
| Messages below a warning | not compiled: manifest setting |
| `url` | not in this build |
| telio-model's meshnet types, telio-network-monitors | no function of theirs is in the program, by the linker's choice, not by a rule |
| Adapter set-up in telio-wg (routes, metric, MTU monitor) | compiled in and running |
| Link detection | compiled in and running, wanted |

A caution learned while checking this: a list of the functions in the
program can mislead. `configure_interface` does not appear in it, and is
there all the same, merged into its one caller.

## Two "the linker left it out" items made into rules (2026-11-27)

The last section listed two things as absent from the program only
because the linker found nothing calling them. Both are now cut in the
source (rules.toml, 22 rules).

| Rule group | What goes | Crates no longer built |
|---|---|---|
| `wg-monitor-*` (4) | telio-wg's one use of the network monitor: a trait with one method | `telio-network-monitors`, `if-addrs` |
| `model-*` (6) | three derives on two meshnet enums in telio-model | `num_enum`, `num_enum_derive`, `proc-macro-crate`, `toml_edit`, `toml_datetime`, `toml_parser`, `winnow`, `indexmap`, `hashbrown`, `equivalent`, `rustversion`, `strum`, `strum_macros`, `heck` |

Measured after the change (winhttp build, commit of this section):

- service: 184 crates (was 199), 1,187,328 bytes (was 1,189,888);
- both programs: 182 crates, 20 build scripts (was 21), 17 macro crates
  (was 20);
- lock file: 484 lines shorter; `cargo vet`: 234 exemptions (was 257);
- 12 tests pass; `check.sh deps` and `check.sh programs` pass.

The size hardly moves, as expected: this code was not in the program.
What changes is what runs on the build computer. The helper that started
`cargo locate-project` from inside the compiler (noted in the build
script review) is gone with `num_enum`.

Not run: this build has not been installed or connected.

### Found on the way: link detection's network-change trigger was never connected

On Windows, WireGuard's driver does not count sent packets while the
adapter is disabled, so libtelio's link detection cannot see that case
from counters alone. Its workaround: when the network changes, a flag
(`LinkDetectionObserver::occurred`) is set, and at the next poll link
detection starts its countdown and sends one ping.

The flag is set by `LocalInterfacesObserver::notify`, called by the
network monitor, which telio-core starts. We do not use telio-core, so
in our service nothing has ever set the flag. This was so before these
rules; the rules only made it visible. The rest of link detection
(counters: sent but nothing received within the allowed time) is
unaffected.

The flag is still public. Our own address-change watcher (`net.rs`,
`NotifyUnicastIpAddressChange`) could set it, which would give the
behaviour libtelio's own client has. Not done: it changes when the
tunnel is declared down, and that wants a test with the adapter disabled
by hand first. Added to the tests owed.

### Not cut

- `modifier` (telio-model's event builder): telio-wg uses it in running
  code, to report "Interface gone".
- The rest of telio-model's meshnet settings (`features.rs`, 1,288
  lines of structures): cutting them drops no crate and no build step,
  and the rules would be many. Left to the linker, and said so.
- `neptun`'s build script (runs `git`): neptun comes from Nord's
  repository, not from the vendored tree, so rules.toml cannot reach
  it. It would need its own vendored copy.

## NepTUN brought into third_party, and cut to the key exchange's part (2026-11-27)

NepTUN (Nord's WireGuard in Rust) was fetched by cargo from Nord's
repository, where rules.toml could not reach it. On Windows the only
thing compiled from it is `noise`, the WireGuard handshake and
encryption under which telio-pq fetches the post-quantum key. Its
other half, a whole WireGuard running in the program, is for Unix.

- `scripts/fetch-neptun.sh` puts the commit libtelio's tag named
  (`ce185155`) in `third_party/neptun-v3.0.6`. `check.sh` and the
  GitHub workflow call it.
- `slim.py` takes rules for more than one tree (`tree = "neptun"`).
- Four rules: libtelio uses the copy, without the `device` feature; the
  build script is off; six libraries of the `device` part are not
  named.

Measured (winhttp build):

- service: 179 crates (was 184), 1,186,816 bytes (was 1,187,328);
- both programs: 177 crates, 18 build scripts (was 20);
- gone: `crossbeam-channel`, `crossbeam-utils` (a build script),
  `ip_network`, `ip_network_table` and its helper; NepTUN's own build
  script, the one that started `git`;
- `cargo vet`: 229 exemptions (was 234); 12 tests pass; both checks
  pass.

No source file compiled for Windows changed: manifests only. Not run:
the key exchange has not been tried with this build.

**The allowlist earned its keep.** My first version of the rule removed
the line `build = "build.rs"`. cargo runs a `build.rs` it finds beside
the manifest whether or not it is named, so the script would still have
run. `cargo deny` refused the build ("has a build script but is not
allowed to have one") because I had taken NepTUN off the allowlist in
the same change. The rule now says `build = false`.

### Still there, and why

- `libc`: telio-sockets uses it on Windows (`setsockopt`). Its build
  script's `emcc.bat` note stands.
- `ring`: NepTUN's handshake and session use it for ChaCha20-Poly1305,
  and nothing else in the service uses `ring`. NepTUN also carries the
  RustCrypto `chacha20poly1305` crate (for its cookie messages).
  Moving the handshake to that crate would drop `ring`, `untrusted`,
  and `ring`'s build (C and assembly compiled, 13 prebuilt objects
  linked). It would also replace the most-reviewed cipher code in the
  program with another implementation, in the key exchange. Not done:
  the owner's decision.

### Review of our own code for reductions

A separate read of the service's sources (tests and the tray not read;
no sizes measured). Its judgement: close to minimal for what it does;
all it found comes to about 200 lines of 5,500 and perhaps 5 to 8 KB.
Worth doing for the kill switch's readability more than for size:

1. `Policy::outbound_only` is never set: the field and six branches in
   wfp.rs can go.
2. `KillSwitch::install` writes out rules that `permit_endpoint` and the
   adapter conditions already build; `engage` hand-writes a transaction
   that `transaction()` covers.
3. helpers.rs has unused items under `#![allow(dead_code)]`.
4. "Is the kill switch engaged" is worked out in six places in
   worker.rs.
5. About 90 `log::event(kind, &format!(..))` sites format twice and
   write the file in several small pieces.
6. `wide()` is defined four times; LUID-to-GUID three times; security
   descriptor set-up three times.

Done so far, each checked against the code first (12 tests pass, both
feature sets build; not installed or run):

- item 1: the `outbound_only` option, the `inbound` field and their
  branches are gone from wfp.rs. The rules installed, their names,
  weights, layers and order are the same as before: the option was
  never set, so every branch was always taken.
- item 3: helpers.rs no longer silences unused-code warnings; the seven
  unused items the compiler then named are removed (60 lines), and
  `API_BASE` is compiled only for the build that uses it.

Service after these: 1,185,792 bytes (was 1,186,816). Items 2, 4, 5
and 6 are not done.

## ring taken out of NepTUN (2026-11-28)

Asked for by the owner ("Sure drop ring then. See what we save too").

NepTUN encrypted its handshake and packets with `ring` and carried the
RustCrypto `chacha20poly1305` crate as well. Five rules
(`neptun-cipher-*`, `neptun-handshake-*`, `neptun-ring`) define the five
names NepTUN took from ring over the RustCrypto cipher, in
`noise/session.rs`. NepTUN's own handshake and packet code is not
edited: its eleven call sites compile against the new definitions.

| `winhttp` build | before | after |
|---|---|---|
| service, bytes | 1,185,792 | 1,127,936 (56.5 KB less) |
| crates in the two programs | 177 | 175 (`ring`, `untrusted`) |
| build scripts | 18 | 17 |

Gone with it from that build: ring's build script, which compiled C and
assembly, and the 13 prebuilt objects in its package that nothing here
checked.

Checked (`service/src/neptun_tests.rs`, in `./build.sh test`):

- the test vector of RFC 8439, section 2.8.2, through the new
  definitions themselves: encrypting gives the published text and tag,
  decrypting gives the plain text back, and a changed bit in the text,
  the tag or the extra data is refused, as are a 15-byte input and a
  31-byte key;
- two NepTUN tunnels shake hands (with a preshared key) and pass a
  packet each way; a damaged packet and a replayed one are refused.

Not yet shown: a connection to Nord with this build. Both ends of the
second test are this code; the RFC vector is the evidence for the other
end. The first key exchange after installing is the proof, and its
failure would show as "no post-quantum key" in the log, with the tunnel
not coming up.

What this does not do:

- the `own-tls` build still has ring, because rustls uses it there. So
  ring stays in `Cargo.lock` and in the cargo-vet list.
- `cc` is still compiled: blake3 names it as a build dependency, though
  with our `small` feature its build script compiles nothing.

## Link detection's network-change trigger connected, behind a switch (2026-11-28)

What it is for. Link detection reports the link down when we have sent
and nothing has come back. A disabled adapter sends nothing: its
counters stand still and the link looks up for ever. libtelio's answer
(its issue LLT-5073) is to treat any change of network as a reason to
check: start the countdown as if something had been sent, and ping the
server's two inner addresses through the tunnel. A reply stops the
countdown. With none, the link is reported down after about 25 s
(10 + 15) and 3 more, and our service then reconnects as for any other
lost link.

In Nord's client the flag is set by the network monitor of libtelio's
core. We do not run the core, so nothing set it. Now our own address
watcher (`net.rs`, `NotifyUnicastIpAddressChange`) does, through
`Client::network_changed`, when there is a tunnel.

Off unless `link_on_network_change=1` is in `data\options`. Reason: it
changes when a working tunnel can be declared down, and an address
changes on some adapter more often than one would think (a lease
renewed, Tailscale). If the ping were not answered on a tunnel that is
idle but in order, a good connection would be dropped. Two runs decide
whether it becomes the default:

- [ ] tunnel up and idle, switch on, change an address on another
      adapter: the log says link detection will check, and the tunnel
      stays up (the ping was answered);
- [ ] tunnel up, switch on, disable the `smuga` adapter by hand: the
      link is reported down within about half a minute and the service
      reconnects. Then the same with the switch off, to see what
      happens today.

Changes of address during our own connection attempt are not passed on
(the worker discards them, as before).

## The standard library compiled with the programs (2026-11-28)

Asked for by the owner. Release builds now pass
`-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size`,
and `rust-toolchain.toml` names `nightly-2026-10-09` with `rust-src`
in place of stable 1.99.1. `./build.sh small-std` (the trial) is gone.

| `winhttp` build, bytes | ready-made std | compiled here |
|---|---|---|
| service | 1,128,448 | 1,014,272 (111 KB less) |
| tray | 518,144 | 434,688 (81 KB less) |

Same day's source for both columns. Tests (14), `check.sh deps` and
`check.sh programs` pass with the new compiler; the `own-tls` build
compiles too (service 2,395,136). Built, not run.

What comes with it, said plainly:

- a nightly compiler has had less testing than a stable one. It is
  pinned to one day, and moving the day is a deliberate change;
- some crates' build scripts ask the compiler what it can do and turn on
  code that uses unstable features when it is a nightly. Which of ours
  do has not been listed;
- the tests still run against the ready-made library (they need
  unwinding panics), so they do not exercise the library as shipped;
- the standard library now gets our compiler flags, control-flow guard
  among them. Not checked in the built file.

**After the first push of the above** (same day). Two things it had not
covered:

- GitHub's build failed: "no matching package named `wasip1`". The
  standard library has dependencies of its own (50 packages in the lock
  file that comes with its source), and an offline build needs them
  downloaded first. They were on this computer from the trial.
  `./build.sh fetch` now fetches them too. They are the crates the
  ready-made library was built from, at the versions the compiler's
  authors locked; they are not in our `Cargo.lock`, so cargo-deny and
  cargo-vet do not see them, and the list inside each program
  (`cargo audit bin`) does not name them.
- Which build scripts behave differently for a nightly compiler, by
  searching the ones in the two programs: anyhow, proc-macro2, thiserror
  (1 and 2), libc, parking_lot_core, syn 1 and curve25519-dalek mention
  it. Read so far: curve25519-dalek only. For a nightly it also compiles
  an AVX-512 version of its point arithmetic, written with unstable
  compiler features, beside the AVX2 and plain ones, and picks at run
  time. `--cfg curve25519_dalek_backend="serial"` (harness/.cargo/
  config.toml) now keeps the plain one alone, as for the two ciphers.
  The build script's output confirms the setting took (and that it had
  seen a nightly). The programs' sizes did not change by a byte, so the
  linker had already left that code out; now it is not compiled. The
  RFC 7748 test of our public key passes as before. The other seven are
  owed a reading.

## First connection with ring gone and the standard library rebuilt (2026-11-28)

Installed as commit `2b93ac7` and connected by the owner (fastest
server, Chicago): adapter created, "post-quantum: keys agreed with the
server" 141 ms later, connected in 2.3 s on the first attempt, kill
switch held from the request. So Nord's server accepts the handshake
made with the RustCrypto cipher, and the programs built with the
rebuilt standard library run. Disconnected after 4 s: no key renewal
seen yet, and the routes on the adapter were not listed.

The listener's first catch, at the disconnect:
`libtelio: WARN telio_task::task: Task [Wg] was not stopped.` Cause, in
our code: `Client`'s end sent "stop" to the task and then shut the
runtime down, which does not wait for a task but drops it where it
stands. The adapter was removed all the same (by libtelio's clean-up
when its objects are dropped, 1.2 s later), but not by the orderly stop
we meant. Almost certainly so since experiment 021 began; nothing
showed it. `Client` now waits for the task (up to 10 s) before shutting
the runtime down. Built and tests pass; not yet installed.

- [ ] after the next install: a disconnect without that warning
- [ ] a session long enough for a key renewal

## Live tests done and still owed (2026-11-28)

Installed as `a991032` (service 1,019,904 bytes, tray 434,688).

Done today, on this computer, by the owner connecting:

- [x] key exchange and connection with ring gone and the standard
      library rebuilt (three sessions; no warning or error)
- [x] key renewals: every 90 s, three in a five-minute session
- [x] routes on the adapter: our two `/1` routes (metric 0) and only
      Windows' own beside them; interface metric 5, MTU 1420
- [x] disconnect without "Task [Wg] was not stopped" (07:51:58 UTC; down
      in 1.1 s)
- [x] install started elevated (`sudo`): tray closed, replaced and
      started again in the user's session, token not elevated

Owed. The owner cannot disturb the network now; the first two interrupt
it and each needs elevation, so warn before starting:

- [ ] link detection, healthy tunnel: `link_on_network_change=1` in
      `data\options`, connect, change an address on another adapter
      (Tailscale off and on): the log says link detection will check,
      and the tunnel is still up a minute later. A libtelio "Failed to
      ping peer" warning would mean the ping itself does not work.
      Weaker than it sounds: any traffic coming in stops the countdown
      as the ping's reply would.
- [ ] link detection, adapter disabled by hand: reported down within
      about half a minute and reconnected. Then the same with the
      switch off, to learn what happens today.
- [ ] install by a standard user who gives an administrator's password
      (needs a second account: the VM): the tray comes back as the
      standard user.
- [ ] an ordinary unelevated install (our own prompt), which now takes
      the same path for the tray.
- [ ] `drop-rule`, `drop-route`, `change-dns`, from before.

## Code tidied, and four sets of Windows declarations found (2026-11-28)

Readability, no behaviour meant to change (tests pass; the programs'
sizes moved by under 2 KB in all, and not at all for the pure moves):
the kill switch's rule builder in named steps; "engaged" written once
for each of its two meanings; the installer in `install.rs`; service
start-up, the answer to a request, and the pipe server's three loops as
functions of their own; the tray's menu built by named parts. The menu
has been compiled, not looked at: check the country click-through and
the ticks after the next install.

The tray declared ten Windows functions by hand "so the build needs no
further Windows features". A feature of windows-sys costs compile time
and nothing in the program; a hand-written signature that is wrong is
undefined behaviour nobody is told about. Replaced by windows-sys's own.

**Windows declarations in the service, by who brings them:**

| Crate | Brought by | Note |
|---|---|---|
| `windows-sys` 0.61 | us, tokio, mio, socket2, winreg, wireguard-nt | plain declarations; 18 MB of source |
| `windows` 0.62 | telio-wg (2 files), telio-sockets (1 call) | 111 MB of source, and nine more crates with it |
| `winapi` 0.3 | telio-wg, telio-sockets, wireguard-nt | the older generation; has a build script |
| `winreg` | telio-wg | registry, over windows-sys |

With `windows` come windows-core, -result, -strings, -collections,
-future, -numerics, -threading and two macro crates (windows-implement,
windows-interface). The last six serve COM and WinRT, which nothing
here uses; `windows` names them whatever features are asked for.

Where libtelio uses `windows`: `telio-wg/src/windows/service.rs` (562
lines: is the driver's device present and started, its registry key,
the service's status), `adapter/windows_native_wg.rs` (notice of the
device arriving; removing a device), and one `setsockopt` in
`telio-sockets/src/socket_params.rs`. All three are compiled in and at
least the first two run at every connect.

Not done. Moving those three files to windows-sys by rule would take
`windows` and its nine out of the service, but it is a rewrite of some
sixty call sites in the code that creates the adapter (the two crates
differ in how handles, strings and errors are typed), so it wants its
own plan and a connect test, not a quick rule.

**The `windows` crate, measured, and left in** (same day). Asked whether
taking it out is worth the risk of rewriting adapter code:

- downloaded: 114 MB for `windows`, under 1 MB for its nine companions;
- at build time: none of the ten has a build script or a prebuilt file;
  two are macro crates (windows-implement, windows-interface), which are
  compiled, and run only where their macros are used (not checked);
- in the program: 78 bytes attributed to `windows` and 949 to
  windows-result, by cargo bloat. Code the compiler merged into
  telio-wg's functions is counted there instead.

So the cost is review surface and two macro crates, not code in a SYSTEM
service. Not worth changing the code that creates the adapter for. Left
as it is, by decision.

Seen on the way: the `wireguard-nt` wrapper crate (Nord's, from git)
carries three copies of `wireguard.dll` in its package. They are
downloaded and not used: the program loads the one build.sh copies from
`third_party/nord-bins`, after checking its hash.

The list inside each program (`cargo audit bin`) names every crate in
the dependency tree, these included. It says what could have influenced
the build, not what code is in it: it cannot show "not compiled in".

## What each program can ask Windows for, recorded and checked (2026-11-28)

`scripts/imports.py` reads a built program's import table and
`./check.sh programs` compares it with `harness/imports-service.txt`
(273 functions from 18 libraries) and `harness/imports-tray.txt` (212).
A function that appears or goes fails the check until a person records
the new list. So a libtelio update that made the service able to do a
new kind of thing would be seen. The script's own notes say what the
table cannot show. Its reading was compared with `llvm-readobj` on the
service: the same 273.

The service's table, by kind (it holds the installer too, which is the
same file run another way):

| Kind | Functions | Whose |
|---|---|---|
| start a program, open or end another process | CreateProcessWithTokenW, ShellExecuteExW, OpenProcess, TerminateProcess | the installer (tray restart, elevation, closing the tray). The running service forbids itself child processes (`harden.rs`) |
| tokens | OpenProcessToken, DuplicateTokenEx | the installer; the caller check |
| load code | LoadLibraryExW, LoadLibraryA, LoadLibraryExA, GetProcAddress, SetDefaultDllDirectories | ours (wireguard.dll by full path) and the wireguard-nt wrapper |
| registry | 5 to read; RegDeleteTreeW to write | libtelio's adapter code |
| services, devices, drivers | 27 | the installer (service registration) and libtelio's adapter set-up (SetupDi*, CM_*) |
| firewall | 18 Fwpm* | ours |
| addresses, routes, DNS | 24 | ours and libtelio's |
| sockets | 16; no `listen`, no `accept` | tokio, libtelio. The service accepts no network connections |
| HTTP | 10 WinHttp* | ours |
| ICMP | 3 | ours (ping) |
| secrets and random numbers | CryptProtectData, CryptUnprotectData, BCrypt*, ProcessPrng | ours and the crypto crates |
| pipes | 5 | ours |

Two things learned from it:

- the `windows` crate does cost something at run time, which the size
  table above did not show: its error type makes the service import
  `oleaut32.dll` (GetErrorInfo, SysFreeString, SysStringLen) and
  `RoOriginateErrorW`. So Windows loads the COM automation library into
  the SYSTEM service at every start, to report errors. Loaded from
  System32 only (our link flag). This is a reason to revisit the
  decision above, not yet a change to it.
- `RegDeleteTreeW`, `SetupDiCallClassInstaller` (removing a device) and
  `VirtualProtect` are there and I cannot yet say from where and when
  each is called. Owed.

**The three imports, traced** (same day).

- `SetupDiCallClassInstaller`: libtelio, `WindowsNativeWg::
  cleanup_orphaned_devices` (`adapter/windows_native_wg.rs:348`), called
  at every adapter start, before the adapter is created. It lists every
  device made by the WireGuard software enumerator (`SWD\WireGuard`) on
  the computer and removes each one that has the "has a problem" flag,
  or whose status cannot be read. Its own comment calls it a port of
  WireGuard-NT's `AdapterCleanupOrphanedDevices`. **It is not limited to
  our adapter.** Any product that uses the WireGuard-NT driver makes its
  devices under the same enumerator. This is against the project's rule
  (we report other products' adapters and never remove them). Not yet
  changed: see below.
- `RegDeleteTreeW`: the `winreg` crate, for libtelio's
  `cleanup_pool_guid_netcfg` (same file, line 499), called from the
  function above. It deletes four registry keys of network settings for
  each of seven identifiers derived from our adapter's name, and only
  when the key's own `PnpInstanceID` begins `SWD\WIREGUARD\`. Bounded to
  ours.
- `VirtualProtect`: not libtelio. It is in the tray's table too (no
  libtelio there), and nowhere in the Rust standard library's source or
  in ours. By elimination the C runtime that is linked in; not traced to
  the object file.

Open, for the owner: what to do about the first. Not known here: whether
a device the user has disabled carries that flag (Microsoft's
documentation says a disabled device has problem code 22; no disabled
device on this computer to look at), and how often another product's
WireGuard device is in a problem state in practice. A narrower version
is possible by rule: libtelio derives our adapter's identifiers from its
name (a pool of eight), and a device's instance id contains its
identifier, so the removal could be kept to those eight.

## libtelio's device clean-up kept to our own (2026-11-28)

Decided by the owner: narrow it, keep the wider behaviour obtainable.
How: at compile time. Rule `wg-cleanup-only-ours` makes
`cleanup_orphaned_devices` remove a problem device only when its
instance id is one of the eight that libtelio derives from our
adapter's name; code that removes another product's device is then not
in the program. Any other WireGuard device in a problem state is left
alone and named in a libtelio warning, which reaches our log at every
connect while it lasts. If a device's id cannot be read it is not
removed. Taking the rule out of `rules.toml` gives libtelio's original
behaviour back.

Evidence that the id is what the rule expects. For the name `smuga` the
first of the eight works out as
`SWD\WIREGUARD\{0260FD2C-752B-E792-71F2-A8760F26B62E}` (SHA-256 of the
name, first 16 bytes, as Windows writes a GUID). Windows' own record of
device installs on this computer (`C:\Windows\INF\setupapi.dev.log`)
names exactly that id 42 times. It also names five other WireGuard
device ids, from other adapter names and products used here: the kind
of device the unpatched code could have removed.

The import check caught the change as it should: one new function,
`setupapi.dll!SetupDiGetDeviceInstanceIdW`, to read the id. Recorded
(274 now).

Built; tests pass. Not installed, and not exercised: there is no
problem device here to try it on.

- [ ] a connect with this build (the clean-up runs before the adapter
      is made);
- [ ] our own adapter left in a problem state (disable `smuga`, or end
      the service hard while connected): removed and recreated at the
      next connect;
- [ ] another product's WireGuard device in a problem state: left
      alone, and the warning appears in the log. Needs such a device:
      the VM.

## What the running programs hold open (2026-11-28)

`scripts/handles.ps1`, run elevated once (it only reads), service
`f4d8cd8` idle and not connected: 179 handles.

| Type | Count | Named ones |
|---|---|---|
| type 56 (no name obtainable; cannot be copied, as ETW registrations cannot) | 70 | |
| Event | 36 | none |
| File | 13 | `data\service.log`; the System32 folder; 11 pipes or devices (not asked their names: asking a pipe can wait for ever) |
| Thread pool and timers (WaitCompletionPacket, IRTimer, IoCompletion, TpWorkerFactory) | 25 | |
| Registry key | 8 | `HKLM` twice; `...\Microsoft\Ole`; `Image File Execution Options`; `Nls\Sorting\Versions`; `Session Manager`; `.DEFAULT\...\Classes\Local Settings` and `...\Software\Microsoft` under it |
| Semaphore, Mutant | 12 | `SM0:<pid>:304:WilStaging_02` and its two semaphores, in the global namespace |
| Thread | 4 | |
| ALPC Port | 4 | |
| Directory, WindowStation, Desktop, SchedulerSharedData | 6 | `\BaseNamedObjects`, `\KnownDlls` |
| Token | 1 | (tokens have no name) |

What this says:

- no handle to another process, and no section (shared memory);
- the only file of ours held open is the log;
- every named object is one Windows' own libraries make. None is ours,
  so there is none of ours for another program to open or to create
  first. (The pipes are ours; their permissions are set in `pipe.rs`.)
- not explained: the one token. Our service code opens none while
  running.
- a guess, not checked: the `Ole` key, the `Classes\Local Settings` keys
  and the `WilStaging` objects are what COM's libraries open, and COM's
  libraries are in the service because of the `windows` crate's error
  type (see the import table). The list of libraries loaded in the
  service would settle it; it needs another elevated read.

The tray (248 handles, readable without elevation): about a dozen of
its 21 registry keys are certificate stores and network settings, held
by the libraries behind its one HTTPS request (the country list).

**The libraries loaded in the running service** (elevated read, same
build, idle): 34, of which 32 from System32 and two from our folder
(the program and `wireguard.dll`). 11 threads.

Who brings what, set against the import table:

| Loaded | Size mapped | Because of |
|---|---|---|
| shell32.dll | 8.0 MB (the largest of all) | `ShellExecuteExW`, `IsUserAnAdmin`: the installer's elevation step |
| user32.dll, gdi32.dll, gdi32full.dll, win32u.dll | 3.4 MB | `FindWindowW`, `PostMessageW`, `GetWindowThreadProcessId`, `GetShellWindow`: the installer finding and closing the tray |
| userenv.dll | 0.2 MB | the installer starting the tray as the user |
| oleaut32.dll, combase.dll | 4.6 MB | the `windows` crate's error type (libtelio). The guess above is confirmed: COM's runtime is in the service |
| setupapi.dll, cfgmgr32.dll, devobj.dll | 5.2 MB | libtelio's adapter set-up |
| wintrust.dll, msasn1.dll, crypt32.dll | 2.1 MB | DPAPI for the key (crypt32); the others come with it or with wireguard.dll |
| the rest | | the C runtime, RPC, sockets, WinHTTP, the firewall API, ntdll, kernel32 |

So the service, which runs as SYSTEM all day, has the Windows shell and
the window system loaded for six functions that only the installer ever
calls, because the installer is the same file. A separate installer
program would take shell32, user32, the three gdi/win32u libraries and
userenv out of the service, and is also what the "no window-system
calls" restriction on the service's process needs (on the hardening
list since experiment 019). That is the largest reduction in sight, and
the code is already in a file of its own (`install.rs`).

## The installer is a program of its own (2026-11-28)

Asked for by the owner, after the read of the service's loaded
libraries. Three programs now:

| Program | Bytes | What it is | Crates |
|---|---|---|---|
| `smuga-service.exe` | 999,936 (was 1,019,904) | the service; takes `run` and nothing else | 176 |
| `smuga-setup.exe` | 257,536 | `install`, `uninstall`, `unblock`; elevates itself; runs for a second or two | 4 |
| `smuga-tray.exe` | 434,688 | unchanged | 15 |

What left the service's import table (26 functions; 248 remain), as
the import check listed it: everything from shell32, user32 and
userenv; `CreateProcessWithTokenW`, `DuplicateTokenEx`,
`OpenProcessToken`, `OpenProcess`; `CreateServiceW`, `DeleteService`,
`StartServiceW`, `ControlService`, `ChangeServiceConfig2W`; the calls
that set a folder's permissions; `CryptProtectData` (the service only
ever decrypts the key); deleting the firewall provider. So the service
can no longer start a program by any function in its table, open
another process, touch a token or register a service.

How the source is laid out:

- `harness/setup/` is the new program: `main.rs` and `install.rs`
  (moved, not rewritten).
- `harness/shared/` gained what both need: `place.rs` (names and
  folders), `keys.rs` (the key at rest, as 32 bytes; the service wraps
  it in libtelio's type), `wfp_engine.rs` (finding and removing our
  firewall rules; the service's `wfp.rs` builds the rules on top).
- the set-up program also compiles the service's `log.rs` and
  `verify.rs` from where they are.

Two things changed in behaviour, both in set-up:

- `install` copies `smuga-setup.exe` to the install folder too, as the
  way to remove the product and for `unblock`. Run from that installed
  copy, `install` refuses (there is nothing beside it to install).
- `uninstall` run from the installed copy cannot delete its own file:
  it removes everything else and has Windows delete the file and the
  folder at the next restart.

**Fault injection is a build feature now.** `drop-rule`, `drop-route`
and `change-dns` break one thing the service looks after, from outside
it. They are compiled only with the cargo feature `fault-injection`,
which no release build has: a program that ships must not carry a
ready-made way to weaken the kill switch. To retest:
`cargo build -p smuga-service --features fault-injection ...` (under
the rules; see build.sh), and run the result elevated.

Not done in this step, on purpose:

- the "no window-system calls" restriction on the service's process,
  which this makes possible. It can break a library that expects the
  window system, in the tunnel's path, so it wants its own switch and a
  connect test.
- "requires administrator" in the set-up program's manifest, which
  would let Windows raise the prompt and our own elevation code go.

Built; tests and all checks pass. Not installed, so none of this has
run.

- [ ] install with `smuga-setup.exe`, from an unelevated and an
      elevated start; the tray comes back
- [ ] the loaded-libraries read again: no shell32, user32, gdi32,
      win32u or userenv in the service
- [ ] connect and disconnect
- [ ] `smuga-setup unblock`
- [ ] uninstall from the built copy, and from the installed copy (VM)

**Renamed** (same day, the owner's question): the feature is
`tamper-test`, not `fault-injection`. The commands act as an outside
program with administrator rights that removes a rule, a route or the
resolver; that is interference, not a fault, and "fault injection" also
means glitching hardware. Where this file says `fault-injection` above,
read `tamper-test`.

Decided with it: the service repairs what it manages (rules, routes,
resolver, tunnel) and never its own installation (files, registration,
folder permissions). For that it is to detect and report, as it already
does for `wireguard.dll`, and a person starts the set-up program. Being
restarted if it dies is Windows' job (set at install). To build: the
service reporting a damaged installation in its status, and the tray
offering the set-up program for it.

## Eight things that needed no network (2026-11-28)

**Bans** (`harness/deny.toml`). The crates the rules took out
(telio-core, telio-network-monitors, if-addrs, crypto_box, slog,
num_enum, proc-macro-crate, strum, tracing-subscriber,
crossbeam-channel, ip_network_table) are banned, and `ring` is allowed
only under rustls. An update of libtelio, or a rule that stops
matching, now fails `./check.sh deps` instead of bringing one back
unseen. Tried: a ban on a crate that is in the tree failed the check.

**The standard library's own dependencies.** `./check.sh programs` now
runs `cargo audit` on the lock file that comes with the compiler's
source: 50 crates, no advisory today. Advisories only: they are still
outside cargo-deny's source and licence checks and cargo-vet.

**An update watch** (`./check.sh updates`, `scripts/updates.sh`; weekly
on GitHub, where a failure is the notice). First run:

- libtelio: v8.1.1 is the newest tag;
- NepTUN: **v3.0.8 exists**; we build from v3.0.6, the one libtelio
  v8.1.1 names;
- the WireGuard-NT wrapper: **v1.6.0 exists**; we build from v1.5.0,
  likewise;
- 76 changes to the lock file on offer from crates.io.

What changed in those two has not been read. Moving ahead of what
libtelio itself pins is a decision.

**"No window-system calls"** (`harden.rs`), on only with
`no_window_system=1` in `data\options`. Why not by default, from the
import tables of Windows' own files (read with `scripts/imports.py`):
setupapi.dll names user32 (27 functions) and gdi32 among the libraries
it loads at first use, newdev.dll user32 (43) and the shell, and
wireguard.dll loads setupapi, ole32 and the shell at first use. That is
the path that installs the driver and creates the adapter, and what
those do when the window system is refused has not been seen.

**Fewer privileges** (`smuga-setup install --few-privileges`), a trial.
Tells Windows to start the service with three privileges
(SeChangeNotify, SeLoadDriver, SeCreateGlobal) in place of everything
SYSTEM has. The three are a first guess. The way back is uninstall and
install.

**The service looks at its installation** (`intact.rs`) at start: the
key folder's permissions are SYSTEM and administrators only with
nothing inherited, and the set-up program is beside it. It says so in
the log either way, and if something is wrong, once as a notice in the
tray, telling the person to run the set-up program. It repairs
nothing. The comparison is against what Windows itself writes for such
a folder (a test makes one with `icacls` and reads it back): Windows
writes `D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)`, not the
`D:P(...SY)(...BA)` the set-up program passes in, so an exact
comparison would have reported every sound installation as damaged.
Two imports added to the service, both for reading (250 now).

**What uninstall leaves** (read, and looked at on this computer; no
uninstall was run):

| Left behind | Whose | Note |
|---|---|---|
| `%LOCALAPPDATA%\smuga\dev\nordlynx-key.dpapi` | each user who set it up | **a second copy of the private key**, protected to the user and not to SYSTEM and administrators: any program running as that user can ask Windows to decrypt it. `install` copies it to the service's folder and leaves it. It is how a reinstall finds the key |
| `%LOCALAPPDATA%\smuga\` (tray log, recent places, country list) | each user | says where the user has connected |
| the "start at sign-in" entry | each user who turned it on | points at a program that is gone |
| the WireGuard kernel driver (`wireguard.sys`, service `WireGuard`) | Windows, shared | installed by wireguard.dll at first use. Other WireGuard-NT products use the same driver, so removing it is not ours to do unasked |
| Windows' own records (device-install log) | Windows | |

Removed by uninstall: the service's registration, every firewall rule
with the sublayer and provider, and the install folder with the log,
settings and the service's copy of the key. An elevated uninstall runs
as one user and cannot simply reach the others' folders and settings.

**The one token in the service.** Not answered. `scripts/handles.ps1`
now says of a token whose it is and whether it is the process's own or
one standing in for somebody else; that takes an elevated run.

Seen while at it: the service's handles went from 179 to 265 between
two reads, with no connection in between. One HTTPS request had been
made (the six-hourly clock check), and the growth is in semaphores,
registry keys and one section: what the tray shows for the same reason,
Windows' HTTP and certificate libraries staying open after first use.
Expected to stay there and not grow; a third read would show.

## Waiting for the owner (kept in one place)

Each needs a prompt, the network, or a second computer:

- [ ] install with `smuga-setup.exe`; then the loaded-libraries and
      handles reads again, elevated (shell and window system gone from
      the service? whose is the token? do the handles stay at about 265?)
- [ ] connect and disconnect on that build: 41 and 50 filters; the menu
      (country click-through, ticks); "installation: as the set-up
      program left it" in the log; no libtelio warning about a device
      that is not ours
- [ ] link detection: the two runs (`link_on_network_change=1`)
- [ ] a traced session: everything the service touches over a connect,
      an idle stretch and a disconnect
- [ ] `no_window_system=1`, then a connect; and on a computer without
      the driver (VM)
- [ ] `install --few-privileges`, then a connect (VM first)
- [ ] damage the installation on purpose (open the key folder to
      users): the warning and the notice appear (VM)
- [ ] tamper tests again with a `tamper-test` build
- [ ] VM: install by a standard user with an administrator's password;
      uninstall from the built and from the installed copy; another
      product's WireGuard device in a problem state

## How much we change, what is licensed how, and what idling costs (2026-11-29)

**How much of upstream the rules change** (`git diff` in each tree with
the 32 rules applied):

| Tree | Files touched | Lines | Of |
|---|---|---|---|
| libtelio v8.1.1 | 13 (8 source, 5 manifests) | +102 −83 | 78,607 lines of Rust |
| NepTUN v3.0.6 | 4 | +87 −12 | 12,357 |

**Licences of what goes into the programs**, as their own files say:

| Part | Licence | In which program |
|---|---|---|
| libtelio's crates | GPL-3.0-only | service |
| NepTUN | BSD-3-Clause | service |
| wireguard-nt wrapper, wireguard-uapi | MIT | service |
| `wireguard.dll` | WireGuard LLC's "Prebuilt Binaries License" (not an open-source licence); its source is GPL-2.0 | loaded by the service |
| the crates.io crates | mostly MIT or Apache-2.0 (cargo-deny holds the list) | all three |

`wireguard.dll` as Nord ships it is, by SHA-256, the file in WireGuard's
own `wireguard-nt-0.10.1.zip` (amd64). That licence allows passing the
file on only alongside software that uses it through its published
interface, and defines the file as the one downloaded from
download.wireguard.com. Also seen: `third_party/wireguard-nt-upstream`
holds a `wireguard-nt-1.1.zip`, a newer release than the 0.10.1 we use.

The repository has no LICENSE file yet. Not legal advice; the owner's
decision.

**Idle cost**, service `f4d8cd8` and tray, 23.0 hours after install,
never connected in that time:

| | CPU used in 23 h | In a 20 s window | Threads | Handles | Private memory |
|---|---|---|---|---|---|
| service | 0.22 s | 0 ms | 12 | 270 | (not readable unelevated) |
| tray | 0.14 s | 0 ms | 4 | 243 | 2.8 MB |

The service's handles: 179 at start, 265 after its first HTTPS request,
270 a day later. The one thing it did in those 23 hours, by its log: a
request to Nord's API every six hours, to compare clocks. That happens
whether or not there is a tunnel. Not measured on this build: the cost
while connected (libtelio reads the adapter's counters every second;
the key is renewed every 90 s; a sample every five minutes).

## WireGuard-NT 1.1, the clock check, and what lists we keep (2026-11-29)

**WireGuard-NT 1.1 against the 0.10.1 we ship** (both zips downloaded
from download.wireguard.com in experiment 013; nothing new downloaded):

| | 0.10.1 (in use) | 1.1 |
|---|---|---|
| `wireguard.dll` (amd64) SHA-256 | `d2ad6ce2…0e9cbb` | `b1b85e07…6461d3` |
| dated | 2021-10-16 | 2026-05-07 |
| signature | valid, WireGuard LLC, DigiCert EV (certificate 2018 to 2021), timestamped | valid, WireGuard LLC, Sectigo EV (2026 to 2027), timestamped |
| imports | 176 | 169 |
| licence text | | identical |

What 1.1 can ask Windows for, against 0.10.1: it no longer imports
`OpenProcess`, `GetProcessTimes`, `RtlGetNtVersionNumbers` or five
`SetupDi*` functions; it adds `InitializeCriticalSectionEx`. Fewer
capabilities, none added of note.

VirusTotal, looked up by hash (nothing uploaded; the file was already
known there): 1.1 is flagged by no vendor, last analysed about two
months before today. The 0.10.1 page did not load in the automated
browser; not checked.

**It cannot be swapped in.** `wireguard.h` changed: the allowed-IP
record has a new `Flags` field, so the record is a different size. A
program built against the old header would read and write the adapter's
configuration wrongly. The Rust wrapper we use is v1.5.0 (libtelio's
pin); v1.6.0 exists, and whether it is the one for the new header is
not known: its changelog file stops at 0.3.0. Windows 7, 8 and 32-bit
ARM are dropped in 1.1. No changelog is published beside the download,
so "more secure" is not something that can be read off; the source
history at git.zx2c4.com would say.

**The six-hourly clock check** exists for the log and nothing else.
Each log line has three clocks (a counter, the computer's clock, time
since Windows started), and the `Date` header of a reply from Nord is
written as one outside reference. If the clocks are far apart, nothing
happens except that the difference is logged. When no request to Nord
is due for another reason, the service makes one (a server
recommendation it throws away) just to read that header. To change:
take the reference only when Nord is being asked anyway.

**The lists we keep.** There is no list of VPN servers.

| What | Where | Size | Who can change it | If forged |
|---|---|---|---|---|
| Places (countries, cities, ids, coordinates): the menu | compiled into the tray | 6,472 bytes for all of them | nobody | n/a |
| The same, refreshed | the user's folder, JSON | 28,985 bytes | the user | a wrong menu; the service still asks Nord for the server |
| Addresses of Nord's API | compiled in (2) and `data\api-addresses` | 30 bytes | administrators | nothing: TLS still requires Nord's certificate |
| The last server that worked, per place (address and public key), 30 kept | `data\secret\last-servers` | under 5 KB | SYSTEM and administrators | **this one chooses where traffic goes** |

The server for a connection comes from Nord's API over TLS at the
moment of connecting. The remembered server is used only when the API
cannot be asked and a route to that server exists. Its protection is
the folder's permissions (now also looked at by `intact.rs`); it has no
signature and no age limit. Tightened today: a remembered address is
refused unless it is a public one, the same rule as for Nord's replies.

The tray fetches the places once per start, until it succeeds.

## Three decisions carried out; what changed upstream (2026-11-29)

**The clock reference is taken only at a connect** (owner's decision).
The six-hourly request to Nord made for nothing else is gone
(`worker.rs`, `note_clock`). With it went the worker's last standing
timer: it used to wake every ten minutes to see whether the reference
was due. With no tunnel, nothing held and nothing asked for, the worker
now waits for a command or a report from Windows and has no timer at
all. Found while removing it: with no job due, the loop's fallback was
"now", which would have made the worker turn five times a second; it is
a day. Not run yet.

**Licence** (owner's decision): our code is GPL-3.0-or-later, with an
additional permission to combine it with `wireguard.dll`. `LICENSE`
and `LICENSING.md` at the top of the repository; the manifests and the
licence allowlist say the same. `LICENSING.md` also carries the
statement that the project is independent of Nord and WireGuard.

**Refer to `wireguard.dll` or bundle it.** Its licence allows the
unmodified file to be passed on "alongside other software that uses
the Software only via the Permitted API", and defines the file as the
one from download.wireguard.com. So both are open to us: ship it
beside our programs, or have the set-up program fetch the official
archive. Either way the file is the known one: the build and the
service refuse any other SHA-256. `fetch-wireguard.sh` already takes
it from WireGuard's site and not from Nord's installer. It may not be
modified, and WireGuard's name may not be used to promote us.

**When each release is from** (GitHub's commit dates; WireGuard's
source history at git.zx2c4.com):

| | Date | Note |
|---|---|---|
| WireGuard-NT 0.10.1 (what we ship) | 2021-10-16 | |
| WireGuard-NT 0.11 | 2026-04-11 | |
| WireGuard-NT 1.0 | 2026-04-16 | |
| WireGuard-NT 1.1 | 2026-05-07 | newest release |
| Nord's wrapper v1.5.0 (what we build) | 2026-10-02 | |
| NepTUN v3.0.6 (what we build) | 2026-10-06 | |
| libtelio v8.1.1 (what we build) | 2026-11-10 | newest tag |
| Nord's wrapper v1.6.0 | 2026-11-13 | |
| NepTUN v3.0.7, v3.0.8 | 2026-11-25, 2026-11-27 | |

**WireGuard-NT 0.10.1 to 1.1: 73 commits**, read by their subject
lines only, not their code. Most are in the kernel driver. Among them:

- receiving: "require exact header lengths"; "don't increment both
  discards and errors";
- the driver's control interface: "do not leak socket owner process";
  "set allowedips flags to 0"; "mark the unsafe allowedip pointer as
  volatile";
- cryptography: "zero state on MDL failure";
- sockets and timers: "free table if mem allocation fails"; "reset
  event object before reuse"; "set pending false before executing
  callback";
- how it learns of network changes: "filter \Device\Nsi instead of
  polling in thread", then three fixes to that just before 1.1;
- the library: "do not close invalid handle value"; "check
  CommandLineToArgvW return for NULL";
- the interface: the flag to remove an allowed address (the changed
  record), a renamed constant, Windows 7 and 8 and 32-bit ARM dropped.

Five more commits are on the main branch after 1.1 and in no release,
the latest (2026-10-06) "noise: reject response consumption after
intermediate initiation", and one that cleans up "phantom devices added
by windows updates".

**Nord's wrapper v1.5.0 to v1.6.0: one commit**, one line: a newer
`wireguard-uapi`. The header it carries is still WireGuard-NT 0.10.1's
(copyright 2018-2021, the old constant name). So Nord's wrapper does
not support WireGuard-NT 1.1, six months after its release, and
libtelio cannot use the 1.1 library through it.

**NepTUN v3.0.6 to v3.0.8: 21 commits.** The handshake code we use was
reworked ("Refactor noise module to allow for off-lock crypto":
`noise/mod.rs` +389 −141), dependencies were raised (among them
`chacha20poly1305` and `aead`, which our cipher rule is written
against), and two advisories were addressed: RUSTSEC-2026-0386 (tokio)
and RUSTSEC-2026-0596 (etherparse). Neither concerns our build: our
tokio is 1.54.1, past the fix, and etherparse is not in our tree.

## A correction on WireGuard-NT 1.1, and what moving to it takes (2026-11-29)

**Corrected.** The section before last said the allowed-IP record "is
a different size" in 1.1 and that the library "cannot be swapped in".
Both were wrong; I had read the header's diff and not worked out the
layout.

- The record is 24 bytes in both. In 0.10.1 it is a 16-byte address, a
  2-byte family and a 1-byte prefix length, padded to 24 (it is
  declared aligned to 8). In 1.1 the new 4-byte `Flags` sits at bytes
  20 to 23, inside what was padding.
- Nord's wrapper fills its buffer with zeros before writing records
  into it (`util.rs`, `StructWriter::new`), so what it sends has
  `Flags` = 0, which in 1.1 means "add": what was meant. Had the wrapper
  not zeroed the buffer, 1.1 would have read leftover memory as flags,
  and one set bit means "remove this address".
- The two libraries export the same twelve functions, by name
  (`llvm-readobj`).
- The other change to the interface is a constant's name
  (`WIREGUARD_PEER_UPDATE` to `..._UPDATE_ONLY`), same value.

So, by its interface, the 1.1 library should work with the wrapper as
it is, and moving to it is: the version in `fetch-wireguard.sh` and the
SHA-256 in `verify.rs`. No rule for the wrapper is needed. That is a
reading of headers and tables, not a test.

**What is not known, and why it is not just tried here:**

- the driver is shared. `wireguard.dll` installs its kernel driver for
  the whole computer, and every WireGuard-NT product uses the one
  installed. After ours installs 1.1, another product's older library
  talks to the newer driver. Whether WireGuard keeps that working is
  not something read yet. `WireGuardDeleteDriver` exists (removes the
  driver when no adapter uses it), which may be the way back.
- libtelio has never been run against 1.1 by us, and by the wrapper's
  bundled header not by Nord either.

To do, in the VM: the official WireGuard client (or Nord's) installed
beside ours, then ours with 1.1; both connect, before and after; then
the way back.

**Is Nord on 2021's WireGuard-NT too?** In what we have, yes. The
files in `third_party/nord-bins` were copied from NordVPN 8.16.1.0 as
installed here on 2026-11-21: its `wireguard.dll` is 0.10.1, and its
`telio.dll` says 7.0.10, older than the libtelio v8.1.1 they publish.
Their newest wrapper (v1.6.0, two weeks old) still carries the 0.10.1
header. A later NordVPN release was not looked at.

**Is there anything newer than 1.1?** No release: the download page
offers 1.1 only. Five commits are on the main branch after it.

**NepTUN v3.0.8, read as a diff** (what is compiled for us is `noise/`):

- `noise/mod.rs` is reworked (+389 −141): incoming packets are parsed
  into a new type before use, a decrypted packet is cut to the length
  its own header declares with explicit checks for too-short and
  mis-declared lengths, and a session cleared while a packet is in
  flight is refused. New tests for each.
- `handshake.rs`, `rate_limiter.rs`: adapted to RustCrypto's newer
  interface (`aead` 0.6, `chacha20poly1305` 0.11, `blake2` 0.11,
  `hmac` 0.13); no change of logic seen.
- `session.rs`, `timers.rs`: two cosmetic lines.
- It still names `ring`. Our rule that replaces ring would still find
  its lines, but its replacement text is written against `aead` 0.5
  and would need rewriting for 0.6.
- libtelio v8.1.1 pins v3.0.6 and has not been built against v3.0.8
  by Nord's own tag.

Judgement: the parsing changes are improvements, and they concern
packets from a peer; our only peer for NepTUN is Nord's server during
the key exchange. Not worth going ahead of the combination Nord
tested; take it when libtelio does.

**The update watch** now also asks WireGuard's download page, and
`harness/updates-seen.txt` records releases that were looked at and
what was decided, so that staying behind on purpose does not leave the
check failing for ever, and the next release is news again. Tried both
ways: with the three entries it passes; with one changed it fails and
names the release.

## NepTUN v3.0.8 integrated; what is said about the 2021 driver (2026-11-29)

**NepTUN is now v3.0.8** (commit `2a8f5bea`), ahead of the v3.0.6 that
libtelio v8.1.1 names. The owner's decision, after the diff was read.

- libtelio v8.1.1 builds against it with no change: of NepTUN it uses
  `Tunn::new`, `encapsulate` and `decapsulate` and nothing else, and
  those kept their form.
- Two rules changed: the manifest rule (parking_lot 0.13) and the
  cipher rule, rewritten for RustCrypto's newer interface (`AeadInOut`,
  `encrypt_inout_detached`). The RFC 8439 vector passes through the
  rewritten glue.
- A third NepTUN test, started the way the key exchange starts it: a
  packet is handed over with no session, NepTUN answers with the
  handshake's first message, and the packet arrives once after it.
  17 tests pass.
- Cost: both generations of the cipher crates are now in the build
  (libtelio's own crates still use the older), 184 crates in the
  service (was 176), 240 unreviewed (was 229), service 1,008,640 bytes
  (was 1,002,496). The newer chacha20 and poly1305 read different
  setting names for "plain version only"; without them the service
  was 16 KB larger again and carried AVX2 and AVX-512 versions.

Not shown: the exchange with Nord's server. The first connect on this
build is that test; "post-quantum: keys agreed" in the log is the
answer.

**What is published about WireGuard-NT 0.10.1 and its successors**
(searched 2026-11-29; sources in the conversation, not all read in
full):

- WireGuard's own announcements (mailing list, April 2026) describe
  0.11 as "lots of accumulated bug fixes, performance improvements"
  after years without a Windows release, and 1.0 as "a pile of bug
  fixes", "42 bug and correctness fixes". One change is called out:
  the driver used a stored pointer its author called "a ticking time
  bomb", replaced by a supported lookup. Neither announcement calls
  anything a security fix, mentions compatibility between a newer
  driver and an older library, or addresses vendors who ship the
  library.
- CVE-2026-19380: "wireguard.sys 0.10.1", in the driver's control
  interface (function `AdapterState`): "improper update of reference
  count". Rated low (CVSS 3.1: 2.3): local, needs high privileges,
  affects availability. An exploit is said to be public. The entry
  names Mullvad as the vendor; 0.10.1 is the version of the driver we
  ship. Whether it is the same file and whether 1.x fixes it is not
  stated there and not established here.
- No CVE was found that names WireGuard-NT as the product. The older
  CVEs found (2021-46873, 2023-35838) concern the WireGuard client
  application or how any VPN client sets up routes, not the driver.

**For the record, asked the same day:**

- NordLynx is what this service already speaks: Nord's name for
  WireGuard with their own handling of addresses on the server side.
  We ask Nord's API for servers of technology 35 and use the account's
  NordLynx key; the key exchange on top (the preshared key) is Nord's
  post-quantum addition.
- TLS to Nord's API (WinHTTP): TLS 1.2 and 1.3 are allowed and nothing
  older; Windows picks the newest both ends have. 1.3 is not required,
  and which was used is not logged. No Encrypted Client Hello: the name
  `api.nordvpn.com` is readable in each connection's first message, as
  is the name lookup before it.
- Packet capture is a development and testing tool only (owner): never
  part of what runs on a user's computer.

## TLS 1.3 only; WireGuard-NT 1.1 as a trial build; a capture tool; ECH (2026-11-29)

**TLS 1.3 and nothing else** (owner's decision), for every request the
service and the tray make to Nord (`shared/http.rs`). Before, 1.2 was
allowed too and a failure to set the option was ignored; now the
request is not made if Windows will not take the setting. The
`own-tls` build drops rustls's TLS 1.2 as well. Checked here: the
built tray fetched Nord's country list with the setting in force
(`smuga-tray --write-countries`, exit 0), and `curl` restricted to 1.3
gets an answer from the API. A Windows without TLS 1.3 (Windows 10)
can no longer reach Nord's API with these programs.

**WireGuard-NT 1.1 as a trial**: `WG_NT=1.1 ./build.sh winhttp` builds
into `built/winhttp-wgnt-1.1/`, with the 1.1 library taken from
WireGuard's own archive and its signature checked, and programs that
accept that library and no other (cargo feature `wireguard-nt-1-1`;
`verify.rs` names both hashes and a build takes one). Looked at in the
built files: the ordinary service and set-up program contain the
0.10.1 hash and not the other; the trial pair the reverse. Not
installed: installing it replaces the WireGuard driver for the whole
computer. For the VM.

**A capture tool** (`scripts/capture.ps1`), for development and tests
only. Windows' own `pktmon`, elevated, for a number of seconds: the
first 128 bytes of every packet at every adapter, kept under `out/raw/`
(never committed), and a summary: what was talked to, by which
adapter, what was dropped, every name lookup, every outside address.
Tried: three six-second runs to learn pktmon's output and to see the
whole thing run; those captures were deleted. The summary's reading of
packets was then corrected and tested against made-up packets in
pktmon's own line format (`-Summarise`), not yet against a real
capture.

**Encrypted Client Hello (ECH, RFC 9849, March 2026), looked up:**

- Nord's API offers it. The HTTPS record of `api.nordvpn.com` carries
  an ECH configuration whose public name is `cloudflare-ech.com`
  (asked of Cloudflare's resolver, 2026-11-29). With ECH a watcher sees
  that name, and the real one is encrypted.
- Windows' own TLS (Schannel, which WinHTTP uses) does not do ECH, as
  far as could be found: no Microsoft documentation says it does, a
  third party says it does not, and Edge's ECH is the browser's own.
  Not verified on this build of Windows.
- rustls does, as a client (the version in our lock file, 0.23.46,
  cites RFC 9849), but only with an HPKE implementation, which rustls
  ships for its aws-lc provider and not for ring. aws-lc is in the
  opt-in build only (one cryptography library per build, decision
  0014).
- So ECH for us means the `own-tls` build (rustls) plus an HPKE
  library, plus fetching the HTTPS record ourselves over an encrypted
  resolver, since an ordinary lookup of that record names the host in
  the clear. The `own-tls` service is 2.4 MB against 1.0 MB.
- What it would hide: that this computer contacts Nord's API. What
  stays visible either way: UDP to a Nord server on WireGuard's port,
  in WireGuard's message sizes.

## WireGuard-NT's own library, read: how a newer driver arrives, and a correction (2026-11-29)

From WireGuard-NT's source at tags 1.1 and 0.10.1 (`api/driver.c`,
`api/adapter.c`, `driver/ioctl.c`, as GitHub's mirror serves them;
read through a summarising tool, so each point wants checking against
the file before it is relied on).

**How the driver is chosen.** A library installs the driver it carries
only if that is newer than every one installed (by date, then
version). If a newer or equal one is there it says "Using existing
driver" and uses it. So:

- our trial build with 1.1 would replace 0.10.1's driver for the whole
  computer at its first adapter;
- afterwards, any other product's 0.10.1 library uses the 1.1 driver.
  There is no version negotiation between a library and the driver.
  What an old library sends has no `Flags` in its allowed-address
  record; the 1.1 driver reads those bytes and acts on one bit
  ("remove"). A caller that leaves them zero is fine (Nord's wrapper
  does). Whether every other product does is not known.

**What an upgrade does to adapters that exist.** Before replacing an
older driver the library disables every WireGuard adapter present, of
any product, having saved each one's configuration; waits for the old
driver to unload (and logs that a restart will probably be needed if
it does not); then enables them and restores the configurations. So a
tunnel of another product that is up at that moment is interrupted.
Once the older driver package is removed it is not put back if the
installation then fails.

**The way back.** `WireGuardDeleteDriver` removes the driver packages
(not by force). A product with an older library would then install its
own again at its next use.

**CVE-2026-19380 and 1.x.** The driver's `AdapterState` takes a
reference on the socket's owning process when an adapter is brought up
and releases it when it is brought down; 1.0's history has "ioctl: do
not leak socket owner process". That looks like the fix for the
reference-count flaw the CVE names in 0.10.1. Likely, not confirmed.

**Correction to "libtelio's device clean-up kept to our own".** That
section said that with our rule "code that removes another product's
device is then not in the program". True of our program file, and not
the whole truth: `wireguard.dll` itself, 0.10.1 and 1.1 alike, has the
function libtelio's was ported from (`AdapterCleanupOrphanedDevices`:
every device of the WireGuard enumerator that has the problem flag or
whose status cannot be read, with no check of whose it is) and queues
it in the background whenever an adapter is created, opened or closed.
The library is signed and its licence forbids changing it. So while
our service uses WireGuard-NT, problem devices of other WireGuard-NT
products can still be removed, by WireGuard's library, as they can by
any other program that uses it. Our rule removed libtelio's second,
synchronous pass and added the report; it did not and cannot remove
the library's. The project's rule (report other products' adapters,
never remove them) holds for our code and not for this library.

## Nord's API pinned to its certificate authority; kept addresses first; the 1.1 test for the VM (2026-11-29)

**The pin** (owner's decision; `shared/http.rs`, used by the service
and the tray). On top of Windows' own check, the chain Windows built
for each reply is looked at before the reply is read, with three
outcomes:

| Verdict | Means | Then |
|---|---|---|
| pinned | a certificate in the chain carries a key we list: Sectigo's issuing authority or its root, which Nord uses today | used |
| public | none does, but the root is one of Microsoft's public programme | used, with a warning in the log and a notice in the tray: Nord has probably changed authority; update |
| local | the root is on this computer and not in the public programme | refused, always: HTTPS is being intercepted here |

Why the middle one is not refused: Nord can change authority without
telling us, and every copy of the program would lose the API until
updated. The interception that happens in practice (a root added to
the computer by an employer, a product or malware) is refused either
way. What it costs to keep up: when the "public" warning appears, read
the new chain and add its authority. Nord's own certificate (replaced
about twice a year) is not pinned, so its renewal needs nothing.

Tried: the three verdicts as logic (a test); and against the real
services (`./build.sh test live_ --ignored`): Nord's API comes out
pinned, which also shows the keys are computed here as they were when
read with other tools, and example.com comes out public. The built tray
fetched Nord's list with the pin in force. **Not tried: "local".** It
needs a root added to a computer: the VM.

Six imports added to the tray and four to the service, all for reading
certificates (lists updated).

**Where Nord's API is looked for** (`net.rs`, `api_get`): addresses
that answered before, then the two compiled in, and only if none
answers, and Windows can look names up at all, what the system's
resolver says. Before, the resolver was asked first at every request,
in the clear. A stale kept address costs one time limit (8 s) and is
then passed over; it cannot mislead, because of the pin. An encrypted
lookup in place of the last resort is not built; Windows' own (see
experiment 014, and `DnsQueryEx` with a resolver the program names) is
the candidate, being no new code of ours to parse replies.

**Two build tools on GitHub now have versions** (cargo-auditable
0.7.7, cargo-audit 0.22.2), as the other two had.

**The WireGuard-NT 1.1 test for the VM**: `scripts/vm-wgnt-upgrade.ps1`
(host) and `scripts/wgnt-guest.ps1` (guest). It involves no smuga, no
Nord and no key: the guest script calls WireGuard's own library
directly, the old one and the new one in a process each, and the host
script asks four things in order: 0.10.1 alone; 1.1 arriving while a
0.10.1 program holds an adapter up; a 0.10.1 program afterwards on the
newer driver (is the allowed address it set still there?); and the way
back. It reports and judges nothing. **Not yet run.** Checked so far:
both scripts parse, and on this computer the guest script loads each
library and reads the running driver's version ("none": no adapter
here now).

**Also noted** (owner): the build and check tooling here overlaps with
another of the owner's repositories and is wanted shareable one day;
scripts are to be kept free of this repository's particulars where
that costs nothing.

- [ ] VM: `vm-wgnt-upgrade.ps1`
- [ ] VM: a root certificate added, then a request to Nord: refused,
      and said so
- [ ] the "this network blocks WireGuard" diagnosis: not built yet

## WireGuard-NT 1.1 beside 0.10.1, run in the VM (2026-11-29)

`scripts/vm-wgnt-upgrade.ps1`, first run, in the experiment 013
machine (Windows build 26100; it had 0.10.1's driver from earlier
experiments). The log is `out/raw/vm-wgnt-upgrade.log` (not
committed). One run; nothing repeated.

| Step | Seen |
|---|---|
| A. 0.10.1 alone | adapter made; configuration read back as set (port, one peer, allowed 198.18.0.0/24); driver running 0.10 |
| B. a 1.1 program makes an adapter while a 0.10.1 program holds one up | driver running becomes 1.1, `wireguard.sys` 1.1. The held adapter is "Up" afterwards and still has its port and its peer, **but the peer's allowed address is gone** |
| C. a 0.10.1 program afterwards, on the 1.1 driver | adapter made; the allowed address it sets is there when read back |
| D. the way back | `WireGuardDeleteDriver` (from the 1.1 library, no adapter open) returns true; the next 0.10.1 program brings 0.10's driver back: running 0.10, `wireguard.sys` 0.10 |

What follows:

- **An older library works on the newer driver** (C), at least for a
  caller that sends zeros where 1.1 has its new flag, which is what
  this test and Nord's wrapper do.
- **The upgrade is not harmless to a tunnel that is up** (B). The
  library saves and restores the configuration of adapters that exist,
  and here what came back lacked the allowed address. An adapter with a
  peer and no allowed addresses sends that peer nothing. So if smuga
  with 1.1 were installed while another WireGuard-NT product had a
  tunnel up, that tunnel would by this result stop passing traffic
  until its owner set it up again. Seen once; why (the old driver's
  answer when the new library asks for the configuration, or the
  restore) was not looked into.
- **The way back works** (D), when no adapter is in use.
- 1.1's library and driver installed and ran on this Windows without a
  restart.

What the run does not show: any of it with smuga's own service, or
with a real peer. And the lines meant to list the adapters between
steps came out empty (the script's filter on the adapter's description
matched nothing): the adapter states above are the guest script's own.

For the decision to move to 1.1: nothing here speaks against it on a
computer where smuga is the only WireGuard-NT product, or where the
others are not connected at the moment of the first connect. The case
in B needs either a warning at install or a check before the first
adapter is made ("another WireGuard adapter is up; its tunnel will be
interrupted").

## WireGuard-NT 1.1 is the default, with a look before the first adapter (2026-11-29)

Owner's decision: "1.1 for sure, let's use, and let's do things safe."

**The default build ships 1.1's `wireguard.dll`** and accepts no
other. `WG_NT=0.10.1 ./build.sh winhttp` builds the October 2021 one
into `built/winhttp-wgnt-0.10.1/`, for comparison. Looked at in the
built files: each service contains one of the two hashes and the
library beside it is the matching one. `fetch-wireguard.sh` now fetches
WireGuard's 1.1 archive; `build.sh` takes the library out of it and
checks hash and signature as before.

**The look before the first adapter** (`shared_driver.rs`, called from
the worker before anything is held or made). The question it answers:
would making our adapter now replace a driver that somebody else's
tunnel is running on?

| Running driver | WireGuard devices that are not ours | Then |
|---|---|---|
| none | (there can be none) | go on |
| as new as ours, or newer | any | go on: the library uses the driver as it is |
| older | none | go on: this is when the driver is replaced, with nobody to interrupt |
| older | one or more | stop. Tell the user which, that connecting will make it stop working until it reconnects, and that asking to connect again within two minutes goes ahead |

- "Ours" is by device identifier: the eight libtelio derives from the
  adapter's name, computed here the same way. A test holds that
  computation to the identifier Windows itself recorded for our adapter
  on this computer.
- The running driver's version is asked of `wireguard.dll` by the
  function's name. That is the one place our code calls that library
  itself; the form is the header's, the same in both versions.
- Traffic is not measured, on purpose: a tunnel is never silent, and an
  idle one is still what protects the user's next connection.
- A retry by the service never counts as the user's answer; only a
  Connect from a client does. The stop comes before the kill switch is
  engaged, so declining leaves the computer as it was.
- No new import in any of the three programs.

Not built: replacing the driver ahead of time when nobody else is
connected (it would mean making a throwaway adapter at service start,
with effects of its own, to avoid a question that can only arise
once). And not built yet: the test for the reverse, where another
product's newer library replaces the driver under our tunnel and our
peer loses its allowed address. Our own code compares the adapter with
what it should be and sets it again when they differ; whether it gets
the chance soon enough is what a tamper test would show.

21 tests pass. Not run: any of it with a driver actually running, and
the question being asked and answered.

- [ ] this computer: first connect on 1.1 (driver replaced, nobody
      else connected); "post-quantum: keys agreed"
- [ ] VM: our service with another WireGuard-NT program's adapter up on
      0.10: the stop, the message, then "connect again" going ahead
- [ ] a `tamper-test` command that removes our peer's allowed address,
      and what the service does about it

## The reverse case: our adapter changed under us (2026-11-29)

If another product's newer WireGuard library replaces the shared driver
while our tunnel is up, our peer can lose its allowed address, as the
held adapter did in the test machine. Two changes, and a test to run:

- **The service looks at its adapter every ten seconds whenever there
  should be a tunnel** (`client.rs`). It already compared the adapter's
  peer with what it should be (endpoint, allowed addresses, preshared
  key, keepalive) and set it again on a difference, but only when
  something else prompted it, and on a timer only while the key
  exchange was renewing keys. A tunnel made without the key exchange
  (every second attempt falls back to that) was never looked at again.
- **It says so when the allowed addresses were what differed**, in the
  log as a warning: that is the mark of something else having changed
  the adapter.
- **`scripts/tamper-allowed.ps1`** (elevated, while connected; never
  installed): takes the allowed addresses off our peer through the
  installed `wireguard.dll`, as that upgrade did, then reads the
  adapter four times a second and reports how long until they are back.

Not known until that is run: whether libtelio reports the adapter's
real allowed addresses to our comparison or its own record of what it
last set. If the second, the comparison sees nothing wrong and the
script will say "NOT put back".

- [ ] connected, elevated: `scripts\tamper-allowed.ps1`. Expect the
      internet to stop for up to ten seconds, then the warning line.
      Once with the key exchange on (the usual case) and once on a
      connection made without it.

## A live session on the new build, captured (2026-11-29)

Installed as `99ef421` with `smuga-setup.exe install` (unelevated
start, its own prompt): 1.1's `wireguard.dll`, the installation check
"as the set-up program left it", the tray started again. Then, under a
170-second packet capture: connect (fastest), the tamper test,
disconnect. Driven from here through the users' pipe with the project's
own test client. (A client asking for more access than the pipe grants
was refused, "Access to the path is denied": the pipe's permissions
doing their job.)

**In the service, idle after install** (elevated read): 27 libraries
and 31.1 MB mapped (34 and 42.9 before the installer left). Not loaded
any more: shell32, user32, gdi32, gdi32full, win32u, userenv. Still
loaded: oleaut32 and combase (the `windows` crate). 171 handles. The
one token is the process's own (SYSTEM, primary), not a client's.

**The connect** (15:06:58 UTC): 41 filters held, adapter created 3.2 s
later, "post-quantum: keys agreed with the server", 50 filters,
connected in 4.1 s on the first attempt. That is the first handshake
with Nord through NepTUN 3.0.8 and its rewritten cipher glue, on
WireGuard-NT 1.1, over TLS 1.3 only, with the certificate pin, and
with Nord's API reached by a kept address. `wireguard.sys` on this
computer is 1.1 afterwards (it was 0.10.1): no other WireGuard device
was present, so the look before the first adapter let it through. The
adapter took longer to appear than on earlier connects (about 1 s
then); the driver being replaced is the likely reason, not measured.

**The tamper test** (`tamper-allowed.ps1`): allowed address removed at
15:07:32.5; back 9.8 s later; the log has the warning ("the server's
entry no longer had the allowed addresses we set ... set again"). So
libtelio does report the adapter's real state to our comparison, and
the ten-second look repairs it. Run once, with the key exchange on; not
yet on a connection made without it.

**The disconnect**: down in 1.05 s, no libtelio warning.

**The capture** (193,053 packets with addresses; Wi-Fi, the Tailscale
adapter, our tunnel adapter and Hyper-V's switches). From the moment
the rules were in place to the disconnect, what left by the Wi-Fi
adapter:

| To | What | Whose |
|---|---|---|
| the VPN server, UDP 51820 | the tunnel | ours |
| Nord's API, TCP 443 | 14 packets, while holding, before the tunnel | ours |
| one address, UDP from port 41641 | 16,829 packets both ways | Tailscale's tunnel to a peer (permitted by the policy) |
| five addresses, UDP port 3478 | 28 | Tailscale's STUN |
| four addresses, TCP 443 | 72 packets out | each is one of Tailscale's relays or has a connection owned by `tailscaled.exe` (looked up while still open) |

Nothing else left by it. Eight other outside addresses appear on Wi-Fi
in that time with packets coming in only and none going out: servers
of other programs' earlier connections sending again to a computer
that no longer answers them, which is the kill switch seen from
outside. No name lookup left by Wi-Fi from the hold to the disconnect:
port 53 appears on the tunnel adapter (to Nord's resolvers), on the
Tailscale adapter (its own resolver), and nowhere else.

Seen besides: before the connect, one lookup on port 53 and three
packets to Nord's API on Wi-Fi with no tunnel: the tray, which still
asks the system's resolver (only the service's order was changed).
After the disconnect the VPN server sent 61 more packets to a tunnel
that was gone.

What the capture cannot say: which program sent a packet. The
attribution to Tailscale is by its port, its relay list, and the
owner of connections still open afterwards. IPv6 was not looked at
separately. The 180 MB text form was deleted; the capture itself
(40 MB) is in `out/raw/`, not committed.

**Idle afterwards**: 0.94 s of CPU for the whole life of the service
including the session; 0.000 s over 30 idle seconds, so the worker
with no timer does not turn. Handles 298 after a session (171 before
any request).

Checked off by this: install by `smuga-setup`; shell and window system
gone from the service; whose the token is; connect on 1.1, NepTUN
3.0.8, TLS 1.3 and the pin; 41 and 50 filters after the rule builder
was rewritten; the tamper test; a clean disconnect; the capture tool
against a real capture; nothing leaving but what the policy allows.

Still owed: the menu looked at by a person; link detection's two runs;
the tamper test on a connection without the key exchange; `no_window_system`;
`--few-privileges`; and in the VM: the stop-and-ask with another
WireGuard adapter up, a local root against the pin, a damaged
installation, install by a standard user, uninstall both ways.

**The tray no longer asks by name either** (same day, after the
capture showed its lookup). `tray/src/net.rs` tries the addresses the
service keeps (`data\api-addresses`, readable by every user, changeable
only by administrators), then the two compiled in (now one constant in
`shared/http.rs` for both programs), each with a five-second limit, and
only then asks by name. Tried: the built tray fetched Nord's list (150
countries) and did not write its "found by name" line. Not captured
again; not installed.

What a stale address costs: nothing unsafe, since the name and the
certificate authority are still checked. A dead one costs its time
limit (8 s in the service, 5 s in the tray) before the next is tried,
at most four of them, and then the name is asked as before. What is
left over: the kept file names Nord's API addresses to anyone who
reads the folder (they are public); and if Nord moved its API off
every address we know while lookups are blocked (the kill switch
holding with no tunnel), the service could not reach the API at all
and would fall back on the server it remembers for the place.

**Where Tailscale's traffic goes while our tunnel is up** (from the
capture): outside Nord. Traffic for the tailnet goes into Tailscale's
own adapter, Tailscale encrypts it, and `tailscaled.exe` sends the
result by the real network adapter, which the kill switch lets that one
program do. 16,829 of its packets were on Wi-Fi during the session,
none in our tunnel. So Tailscale peers and relays see this computer's
real address, not Nord's, and the local network sees that Tailscale is
in use; the contents are Tailscale's own encryption. That is the
coexistence chosen in experiment 008, here seen on the wire.

## Four items built without the network, and COM gone (2026-11-29)

**"This network probably blocks WireGuard"** (`worker.rs`, `blocked`).
When three servers in a row that Nord's API had just named do not
answer a handshake, the service says so once, in the log and as a
notice: the API answers, the servers do not, WireGuard is the only way
this program connects, Nord's own app has others. It goes on trying.
A server tried from memory (the API not answering) does not count, and
a connection that works clears the count. With the handshake's
45-second limit that is said after a little over two minutes. Not seen
in action: it needs such a network.

**A public resolver over HTTPS, as the last resort but one**
(`shared/http.rs`, `lookup`; used by the service and the tray). After
the kept addresses and the compiled-in ones, and before the network's
own resolver:

- it is one more GET through the code that already talks to Nord, to
  the resolver's JSON form of DNS over HTTPS, at the resolver's own
  address written in the program (Cloudflare's 1.1.1.1, then Google's
  8.8.8.8), so nothing is looked up to do the looking up;
- the reply is read by the JSON library both programs already use.
  No reader of DNS messages was written, no library added, no import
  added;
- the reply is trusted for nothing. It is a list of addresses to try,
  each of which must then present Nord's name and Nord's authority. So
  the resolvers are not pinned, only refused if their certificate comes
  from a root of this computer's own;
- it works while our rules hold the internet closed, since they let
  this program out, which the system's resolver does not.

Tried: a made-up reply with an alias, a private address, a loopback
address, an IPv6 record and rubbish gives the one usable address; and
against the real resolvers (`./build.sh test live_ --ignored`) it finds
two addresses for Nord's API. Who learns what: the resolver's operator
sees this computer's address and the name asked. Both are American
companies, and both are blocked in some countries; the network's own
resolver still follows as the last resort.

**Uninstall cleans up after the tray** (`smuga-setup uninstall`,
`smuga-tray --forget`). The set-up program, elevated, starts the tray
once more as the person at the desktop with `--forget`, waits for it,
and the tray removes its start-at-sign-in entry and that person's
`smuga` folder: the tray's log, the recent places, the country list
and, if it is still there from setting up, their copy of the Nord key.
`--keep-user-data` skips it. Uninstall then says what it does not
remove and why: the same in other users' accounts, the WireGuard driver
(shared), Windows' own records. Tried: `--forget` with the user's
folder pointed at a made-up one: the `smuga` folder went, the one
beside it stayed, the real one was untouched. No uninstall was run.
Not changed: `install` still copies the user's key and leaves the
original where it was.

**The build scripts that mention a nightly compiler, read** (ours is
one, for the standard library):

| Crate | What a nightly changes |
|---|---|
| anyhow; thiserror 1 and 2 | they try compiling a snippet and, as it compiles, use std's unstable way of handing a backtrace from one error to another. In all three programs. No setting turns it off short of pretending to be the compiler's own build |
| proc-macro2 | unstable span features, inside the compiler at build time only |
| curve25519-dalek | an AVX-512 version; already switched off |
| libc | reads whether it is a nightly and does not use the answer |
| parking_lot_core | only with a sanitizer, which we do not use |
| syn 1 | only which of its own tests are compiled |

So one real difference from a stable compiler remains in the programs:
anyhow's and thiserror's use of an unstable std interface.

**COM is out of the service.** libtelio's use of the `windows` crate
brought Microsoft's `windows-result`, whose error type by default
carries COM's extended description and imports `oleaut32.dll` and
`RoOriginateErrorW` for it. That crate has a documented setting,
`--cfg windows_slim_errors`, which makes an error its code and nothing
more. With it set (`harness/.cargo/config.toml`): four imports gone
(250 now), and the service names 13 libraries, none of them COM's. No
change to libtelio. Whether `combase.dll` still gets loaded by
something else is for the next read of the running service.

## Five resolvers, tries that overlap, and where COM can still come from (2026-11-29)

**Five public resolvers, not two** (`shared/http.rs`), each asked
today at its own address and by its own name, each answering in the
JSON form (`./build.sh test live_ --ignored`): Cloudflare and Google
(United States), DNS.SB (Germany), AdGuard (Cyprus), Alibaba (China),
in that order. Different operators under different laws; the last is
there for a network that shuts the others out. Left out because they
answer only in DNS's binary form, which we do not read: Quad9, Mullvad,
CIRA, Digitale Gesellschaft. Their replies differ slightly (one gives
"Question" as an object, one leaves "Status" out) and a test holds the
reader to each form seen.

**Overlapping tries** (`first_of`). Several ways of getting the same
thing are started one after another, each a fixed time after the one
before unless an answer has come, and at once if the one before has
already failed; the first to succeed is the answer.

- Nord's API at the known addresses: half a second apart. A dead
  address costs half a second, where it cost eight.
- The resolvers: 1.2 seconds apart. When the first answers promptly the
  others are never asked, so they are never told what we looked up.

Why not all at once: for the resolvers, every one of five operators
would learn at every lookup that this address asked for Nord's API; and
five connections to five DNS providers in the same instant is a
pattern of its own on the wire. For Nord's addresses nothing of that
kind is lost (they are all Nord), only requests that turn out not to
have been needed, which the half second mostly avoids.

"First to match the pin" is what decides for Nord's API: a reply that
fails the certificate check is a failure, and the next one in flight
can still win. The resolvers have no pin to match, by design; what they
return is only ever tried against Nord's.

Those that lose are not cut off: they finish or time out on their own
(8 s at most) and what they bring is dropped.

**COM, followed further.** By the import tables alone (ours, then each
library's own, recursively) the service now starts with 16 libraries,
and neither COM's nor the window system's are among them. What can
still bring them in later, at first use:

| Library | Can load at first use | Whose |
|---|---|---|
| `wireguard.dll` | ole32 (COM), shell32 | WireGuard's signed library: not ours to change |
| winhttp.dll, kernelbase.dll | oleaut32 | Windows' own |
| setupapi.dll, advapi32.dll | user32 | Windows' own |

So COM is no longer loaded because of anything in our program. Whether
it arrives at the first connect through `wireguard.dll` is for the next
read of the running service, before and after a connect.

## What the service loads, and when, watched through a connect (2026-11-29)

Installed as `3b74cdb`. An elevated watcher read the service's list of
loaded libraries every 0.4 s through an idle stretch, a connect and a
disconnect (connect asked 16:25:47 UTC, connected 16:25:50,
disconnected 16:26:05).

| When | Loaded | Mapped |
|---|---|---|
| idle, before any request | 23 libraries. No COM, no window system | 25 MB |
| 16:25:48.4, the first HTTPS request to Nord | `combase.dll` (COM's runtime) with webio, schannel, ncrypt, mswsock, sspicli and three more: Windows' HTTP and TLS | |
| 16:25:48.9 to 49.1, the adapter being made | devobj, wintrust, drvstore, spinf, `ole32.dll`, `gdi32`, `gdi32full`, `win32u`, `user32.dll` | |
| 16:25:49.5 on | nci, netsetupapi, dnsapi, dsparse | |
| at the end, and after the disconnect | 48 libraries | 42 MB |

So:

- `oleaut32.dll` is never loaded now, and `shell32.dll` never.
- COM's runtime does come in, at the first HTTPS request, brought by
  Windows' own HTTP client, not by `wireguard.dll` as guessed.
- The window system comes in when the adapter is made, through
  WireGuard's library and Windows' device set-up.
- Nothing is unloaded at the disconnect. A service that has connected
  once carries all 48 until it is restarted.

The connect itself: 41 and 50 filters, keys agreed, 2.5 s (the adapter
appeared in 1.0 s; the 3.2 s of the previous session was the driver
being replaced), disconnect clean.

Not done: `no_window_system=1`. I started to switch it on and restart
the service to see what the adapter's set-up does when the window
system is refused; that was not something the owner had asked for in
this step, and it was stopped before anything changed.

## "No window-system calls" tried: it is fatal, and it looped (2026-11-29)

Asked for by the owner ("Try 3"; "dropping user32 would be nice").
`no_window_system=1` was put in `data\options`, the service restarted
(the log then listed seven limits, the seventh "makes no window-system
calls"), and a connect was asked for at 16:31:53 UTC.

**What happened.** The service process ended, with no line in its log
and no panic, each time it got to making the adapter. Windows restarted
it; it found the saved request and the 41 rules still in place, held
them, tried again and ended again: 50 starts between 16:31:47 and
16:38:03. For those six minutes the internet was held closed with no
tunnel. The owner got out with `smuga-setup unblock` (and twice tried
`install` from cargo's own folder, which was refused because the
`wireguard.dll` there is the old one: the hash check doing its job).
The switch was then taken out of the options file and the service
restarted; the internet answered again.

**The answer to the question:** the limit can be set, and it cannot be
lived with. WireGuard's library and Windows' device set-up load user32
when an adapter is made, and with win32k refused that kills the
process. user32 stays in a process that makes the adapter. The switch
is gone from the code (`harden.rs` keeps the account).

**Whose fault the six minutes were:** mine. I ran a test I had said
might be fatal on the path that makes the adapter, on the owner's
working computer, with a request that the service is built to take up
again after dying, and then did not look at the result for six
minutes. It belonged in the test machine, or at least with the saved
request removed first.

**Three faults of the product that it showed:**

1. A service that dies while connecting was restarted and took the
   connection up again without end. Fixed: it now counts, in a file,
   the attempts in a row it started and did not live to see end; at the
   third it stops connecting by itself, leaves the rules as they are,
   and says so in the status ("The service stopped 3 times in a row
   while connecting ... Choose Connect to try again, or Disconnect").
   A Connect from a person, any attempt that ends with the service
   alive, a Disconnect and `unblock` each start the count again.
2. `unblock` left no line in the log: the set-up program wrote it
   before opening the log. Fixed.
3. While it looped, the pipe was there only between deaths, so the tray
   could not reliably be used to disconnect. Not fixed; the stop at the
   third death is what makes this short now.

Built; 23 tests pass. Not installed. The stop at the third death has
not been seen working: it wants a way of dying on purpose in the test
machine.

## HTTP/2, DNS's own message form, and the step a death happened at (2026-11-29)

**HTTP/2 is offered at every request** (owner: "we should be using
h2"). Windows' client offers only HTTP/1.1 unless told. Seen
(`./build.sh test live_ --ignored`): Nord's API and all seven resolvers
answer over HTTP/2. The test now fails if Nord's API does not.

**Resolvers that speak only DNS's binary form can be asked**
(`shared/http.rs`, about ninety lines with their comments): the
question as a DNS message, sent with a POST (so nothing has to be
encoded for a URL), and a reader for the answer. The reader steps over
names, in full or compressed (a two-byte pointer, which it does not
follow, so nothing can make it loop), and takes address records of the
right kind and length. No other part of DNS. Tried: a message of a real
answer's shape gives its one usable address; cut short at every length
it reads nothing past the end; 200,000 messages damaged at random never
bring it down and never yield an unusable address.

With it, two more resolvers, both non-profits: Quad9 (Switzerland) and
Mullvad (Sweden). Seven in all now, each asked live today and each
answering: Cloudflare, Google, Quad9, DNS.SB, AdGuard, Mullvad,
Alibaba.

**The stop after three deaths also says where.** Before each step of
an attempt the service writes the step beside its count ("asking Nord
which server", "making the adapter", "waiting for the server's
handshake"), because a process Windows ends says nothing afterwards. On
the next start the log says how many in a row and what the last was
doing, and the notice at the third names it and points to Open log.
Had this been there on the day, each of the fifty restarts would have
logged "the last was making the adapter", and there would have been
three.

25 tests pass.

## A short list of servers kept per place, tried before asking Nord (2026-11-29)

Asked by the owner: can "fastest" be had from a reduced copy of Nord's
list? Yes, and it removes the largest thing Nord's API learnt about us:
until now every connect began with a request to `api.nordvpn.com` from
our own address, before any tunnel.

**What is kept.** For each place asked for ("fastest", a country, a
city, a group), up to five servers; for at most twelve places. One line
of text each (name, address, public key, ids, coordinates, and when it
was last listed by Nord or worked): eight kilobytes at the very most,
in `data\secret\last-servers`, which only SYSTEM and administrators can
open. It is the file that held the one remembered server per place;
its old lines still read.

**Where the entries come from.** Only from replies that passed the
certificate pin, or from a server that just worked. Every five minutes
while connected the service already asked Nord, through the tunnel,
for the servers like the one in use; that listing is now kept (the one
in use first, then the least loaded) where before it was dropped at
disconnect.

**How a connect goes now.**

1. A server kept for the place within the last seven days, with a ten
   second wait for its handshake. Nord's API is not asked.
2. If it does not answer, Nord is asked as before, and if Nord cannot
   be reached, the next kept server of any age.
3. Five seconds after the tunnel is up the list is brought up to date
   through it.

`ask_nord_first=1` in `data\options` puts it back as it was.

**What is given up.**

- "Fastest" is "what was near and lightly loaded when last listed".
  Load changes by the hour; nearness does not.
- After travelling, "fastest" is still the old city for up to a week,
  or until asked again. There is no menu row for asking again yet.
- A retired server costs ten seconds once. A kept entry cannot be
  impersonated: only the holder of that server's private key completes
  the handshake.
- The comparison of our clock with Nord's came with the API's reply at
  connect, so a connect from the kept list makes none.

26 tests pass (the new one: order, the limits per place and of places,
old lines, local addresses and damaged lines passed over). Not
installed; not yet seen on the wire.

### The same day, after the owner read it: add to the list, never replace it; ask far less often

Three faults the owner named in the above, each right.

1. **A listing replaced what was kept.** Nord's listings are "the best
   few by load", so a server absent from one has not gone. Now a
   listing goes in front (at most five of the eight kept per place)
   and what it does not name stays behind it. A server leaves by age
   (thirty days neither listed nor seen to work) or by being pushed
   off the end.
2. **A kept server that did not answer was tried first again next
   time.** It is now moved to the end of its place: tried last, not
   removed, since one silence may be the network's.
3. **The listing was asked for every five minutes**, 288 requests a
   day through the tunnel, to log a load figure and hold a list of
   alternatives that was thrown away at disconnect. Now: once five
   seconds after connecting, then hourly. The five-minute sample of
   round-trip times stays; it asks Nord nothing.

26 tests pass. Not installed.

### Owed, noted 2026-11-29 (the owner was using the internet)

- [ ] one handshake attempt, with the ordinary key, to a server Nord
      marks dedicated-IP only (group `legacy_dedicated_ip`; 1,517 of
      the 6,723 WireGuard servers; Nord's recommendations never name
      one). Answer or silence within ten seconds decides whether a
      full-list store keeps or skips them.
- [ ] a connect from the kept list (`b01f908`, `1e9cb87`): not
      installed, not seen.

## The installation closed to administrators too; what was installed, written down; the disk asked about (2026-11-29)

Asked by the owner: "ACL and hard to write as unprivileged or even
general admin".

**What the product relies on, said plainly.** smuga keeps other users
and programs on a running computer away from the key and its own
files. Against someone who has the disk itself it relies on disk
encryption (BitLocker or device encryption). Without that, permissions
mean nothing, for the programs as much as for the data, and nothing a
program does for itself changes it.

**Sealed.** Until now the install folder had what Program Files gave
it: administrators could write everything. As the set-up program now
leaves it:

| Folder | SYSTEM | Administrators | Users |
|---|---|---|---|
| install folder, `data` | everything | nothing of their own (read and run, as users) | read and run |
| `data\secret` | everything | nothing | nothing |

The set-up program opens the folders to administrators while it
works (install, uninstall, unblock) and seals them after.

**What that is worth, and what it is not.** Windows gives no wall
against an administrator: the files' owner is the administrators
group, and an owner may always change permissions. What is gained:
nothing writes to the installation by ordinary means however elevated,
and whoever does must first change the permissions, which is seen.
Protected-process status, which does stop administrators, is for
vendors holding Microsoft's anti-malware certificate.

**Seen at the service's start** (`intact.rs`, one notice and the log):
the key folder open to anyone but SYSTEM; the install folder writable
by anyone but SYSTEM; any installed file whose SHA-256 is not the one
the set-up program wrote down beside the key (`data\secret\installed`)
when it copied it; the set-up program missing. Not seen: someone who
restores the permissions and rewrites the record as well.

**The disk, asked about once at install** (`setup/src/encryption.rs`).
If Windows says it is not protected, the person installing is told
what that means, in two sentences, and the log has it. Windows has no
plain function for this; the answer is a property in the shell's
property system, read through one COM object by hand (two new imports
in the set-up program, none in the service). On this computer it gave
7 while the key lay unprotected on the disk and 1 once protection was
on; only 1 counts as protected. The test run here says "protected".

**Side effects.** `data\options` can no longer be edited by an
administrator directly; nor can the log be removed. A failed install
leaves the folders open, and the service says so.

27 tests of the service and 3 of the set-up program pass
(`./build.sh test` now runs both). **Not installed, and none of the
set-up program's opening and sealing has run for real**: it needs an
elevated install, then unblock, a second install over the first, and
uninstall.

- [x] install over the present one; the service's start says the
      installation is as left (2026-11-29, `cd84aa6`: "installed files
      recorded (SHA-256); the folders are now writable by SYSTEM
      alone"; "the Windows disk is protected by encryption";
      "installation: as the set-up program left it")
- [x] as administrator, try to write into the install folder: refused
      (a new file in the install folder, one in `data`, and
      `data\options`: each refused; listing `data\secret`: refused)
- [x] `unblock`, then the folders are sealed again (SYSTEM full, users
      read and run, nothing else; `data\secret` not readable)
- [x] `smuga-setup option list_refresh_days=7`: written and logged; an
      unknown name: refused (it got as far as asking for elevation
      first; now refused before)
- [ ] change a file after taking the permissions: named at next start
- [ ] uninstall
- [ ] a failed install leaves the folders open, and the service says so

### Keeping the private key from a copied disk: what was found out

Research only (primary sources where there were any). The key is
encrypted to the machine with DPAPI, whose own keys are on the same
disk. The smallest sound improvement: one RSA key that cannot leave
the TPM (Windows' "Microsoft Platform Crypto Provider", `ncrypt.dll`,
already in windows-sys), used to wrap the 32 bytes, with DPAPI and the
folder kept around it. Perhaps 150 lines, one new library in the
service, no new crate.

Known: such a key exists only in that TPM; clearing the TPM loses it;
a key without a PIN is not subject to the TPM's lockout; on this
computer the provider opens and offers RSA only for encryption.
**Not established from Microsoft's own pages:** which paddings it
takes; that the key is not tied to the boot state by default (if it
were, a firmware update would lose it); what error a computer without
a TPM gives; whether SYSTEM can use it before anyone signs in; how
long a decryption takes (third parties say slow: once per start).
Microsoft warns against calling it while a service is starting.

Losing the TPM key is recoverable: the set-up program stores the key
again from the user's copy. Not built; the owner's to decide.

## Five small things with nothing given up (2026-11-29)

The owner: "target the strict wins, but for anything that feels like
policy, make sane defaults, but give flexibility."

1. **A reply from Nord yields at most 64 servers**, however many it
   holds (the most asked for is twenty; the reply is already limited
   to 1 MB).
2. **The tray asks Nord for the country list when its saved copy is
   more than seven days old**, not at every start. It was three
   requests from the computer's own address at each sign-in, connected
   or not. `list_refresh_days` changes it; 0 is every start.
3. **Virtual locations are marked, and a server really in the place is
   preferred.** Nord flags servers that are registered in a country
   and run in another: all servers of 95 of its 150 countries, and
   some in two more (United States, Albania). Such a place now reads
   "Bahamas, Nassau (virtual)" wherever a place is shown. For a place
   asked for by name the service asks for five and takes a physical
   one first. `virtual_locations=refuse` makes it decline instead.
   Not done: marking countries in the menu before connecting; the
   country list does not carry the flag.
4. **A connection made from the kept list is confirmed with Nord**,
   through the tunnel, with the first sample: asked by the server's
   own number (now kept with it) whether it still has that key and
   address. The same: logged. No longer listed: the connection stays
   and the server goes last. A different key or address: the entry is
   dropped, a notice says so, and Nord is asked for a server. This is
   the nearest thing WireGuard allows to revocation.
5. **`smuga-setup option name=value`** sets a line of `data\options`,
   which an administrator can no longer edit directly. Only known
   names and values: `ask_nord_first`, `virtual_locations`,
   `list_refresh_days`, `post_quantum`, `link_on_network_change`,
   `no_reports`.

Seen against Nord's API (`./build.sh test live_a_server --ignored`):
servers come with numbers; one asked about by number is confirmed;
with another server's key it is said to differ; an unknown number is
"not listed"; the Bahamas' servers read as virtual. 27 and 3 tests
pass. Not installed.

## A command-line client; asking Nord again; the log for administrators (2026-11-29)

**`smuga.exe`**, the fourth program (`harness/cli`): the requests the
tray makes, typed. Unprivileged like the tray and held to the same
rule: it names a place, never a server. It uses the tray's own pipe
code and the tray's saved or built-in country list, and asks Nord
nothing. 304,640 bytes; it imports from kernel32, advapi32 and ntdll
only.

    smuga status
    smuga connect [fastest | COUNTRY [CITY]] [--refresh] [--no-wait]
    smuga disconnect
    smuga countries [TEXT]

COUNTRY is a name, the start of one, or the two-letter code ("us dal",
"united states dallas", "germany"). `connect` says each change until
connected (leaves 0) or failed (1), for ninety seconds at most. It
asks the status twice a second while it waits and does not take the
tray's place as the watcher. Tried against the installed service:
`status`, `countries bah`, an unknown place, an ambiguous one, a
command that does not exist. Not yet: a connect.

**Asking again.** The connect request has a new field, `fresh`
(absent means no, so an older tray still works). With it the service
passes over what is kept for the place and asks Nord's API. In the
tray: "Find fastest again", under Quick connect (first worded "Quick connect, asking Nord afresh", which the owner found too wide). At the
prompt: `--refresh` (first `--afresh`, a word the owner found means nothing to anyone). For after travelling.

**The log is for administrators.** It says where and when the VPN was
used, and every user of the computer could read it. It now lives in
`data\log`, which SYSTEM writes and administrators read; the set-up
program moves the old file there. The tray's "Open log" opens it as
the user when the user may read it, and otherwise through Windows'
elevation prompt. `smuga-setup option log_readers=users` puts it back
as it was; `admins` is the default.

27, 3 and 6 tests pass. Built; **not installed**.

- [ ] install; the old log is in `data\log`; an ordinary user cannot
      read it and an administrator can
- [ ] "Open log" from the tray asks for elevation and shows it
- [ ] `smuga connect`, then `smuga connect --refresh`: the log shows
      the kept server passed over

## Nord's whole list, kept small, for when Nord cannot be asked (2026-11-29)

Installed first: `0739e24` (the client, asking again, the log folder). The
old log was moved to `data\log`; an ordinary process is refused there
and an administrator reads it; `smuga status` from the install folder
answers.

**The list** (`service/src/store.rs`). Nord's API gives every online
WireGuard server (6,730 today) in 25 MB; asked for field by field, in
4.5 MB. It is fetched 700 servers at a time, so each reply (about half
a megabyte) fits the 1 MB limit every reply is held to, and is read by
the reader every reply goes through. No longer reply is ever read, and
no second reader was written.

Kept as `data\secret\servers.bin`: 45 bytes and its name for each
server (address, key, Nord's number, place, load, kind), places stored
once. One page of 700, fetched live, packs to 36 KB, so the whole list
is about 350 KB. Two thirds of that is public keys.

**When it is fetched.** While connected and the server answers, if the
copy is more than seven days old, on a thread of its own; it stops if
the tunnel goes down, so no page is asked for from our own address.
After a failure, not again within the hour. `server_list_days` (0, 1,
7, 30) changes it; 0 keeps none up to date.

**What it is used for.**
- Connecting when Nord's API does not answer and no server is kept
  for the place: the list's servers for it, one really there before a
  virtual one, then the least loaded when the list was made. Servers
  for dedicated addresses are left out (untried; see the owed test).
  "Fastest" only if the city Nord last chose for us is known.
- `data\virtual-countries`, readable by all: the countries served
  virtually, wholly or in part, for the tray and the client to mark.
  **Written, not yet read by either.**

Tried: a list survives packing; the order for a place; 200,000 lists
damaged at random are refused or give only servers on the internet; a
live page reads whole (700 listed, 700 read, 173 of them dedicated).
30, 3 and 6 tests pass. **Not installed; the fetch itself and the
fallback have not run.**

- [ ] connected for a few minutes: "Nord's list of servers renewed
      through the tunnel: N servers, N KB kept"
- [ ] with Nord's API unreachable, a place never used: connects from
      the copy

## The map: virtual places hollow, country codes, finding by typing (2026-11-29)

Installed first: `3e3dede` (the server list); the start-up check
passes. No connection since, so the list has not been fetched and
`data\virtual-countries` does not exist yet: until it does, nothing
below is marked virtual.

- **Menu:** a country all of whose servers are virtual reads
  "Bahamas (virtual)", before it is chosen.
- **Map:** such a country's cities are hollow dots, and the bar says
  "virtual: registered there, running elsewhere" under the pointer.
- **Country codes** are written on the map until the zoom at which
  city names appear; each at the city of its country nearest the
  middle of them, and left out where it would overlap another.
- **Typing finds:** what is typed shows in the bar with the places it
  could mean (the text within "Country, City", or a country's code);
  they are ringed; Enter goes to the first; Backspace; Esc clears what
  was typed, and closes the map when nothing is.

No new data in the program. The tray is 480,768 bytes, 18 KB more.
Built, tests pass. **Not installed; not looked at.**

**What more outline would cost, measured** on the 1:110m land already
used (4,427 points north of 58° S). The outline in the program now is
2,438 bytes, far more simplified than its source:

| Form | Bytes |
|---|---|
| in the program now | 2,438 |
| the source on a half-degree grid, simplified to a quarter degree, steps as 1-2 byte differences | 5,230 |
| a quarter-degree grid, simplified to an eighth | 7,284 |
| a tenth-degree grid, everything the source has | 9,304 |

So this source is used up at about 9 KB: beyond that, more zoom shows
no more coast. Finer needs the 1:50m data, and borders the boundary
lines; neither is on this computer.

## The map: a finer coast, borders, zoom to 8x (2026-11-29)

Asked for: borders, more detail, slightly more zoom. The data is
Natural Earth's 1:50m land and land borders, public domain, fetched
from nvkelso/natural-earth-vector at release v5.1.2 (commit
`f1890d9f`) into `third_party/natural-earth/`, which is not committed.
The 1:110m land file fetched from the same commit is byte for byte the
one already there, so the earlier outline has the same origin.

| File | Bytes | SHA-256 |
|---|---|---|
| `ne_50m_land.geojson` | 1,636,166 | `e874b27a...2f9826b` |
| `ne_50m_admin_0_boundary_lines_land.geojson` | 760,189 | `2faac4f6...147fa48` |

`scripts/make_map.py` checks both hashes in full and makes
`harness/tray/src/land.bin`; `scripts/preview_map.py` draws that file
to a PNG, which is how the choices below were looked at.

**What was measured, and what was chosen.** Land of at least a quarter
of a square degree, with borders, simplified to within an eighth of a
degree unless said:

| Source | Grid | Bytes |
|---|---|---|
| 1:110m land alone, as before | half a degree | 2,438 |
| 1:50m, simplified to a quarter of a degree | half a degree | about 8,900 |
| 1:50m | a quarter of a degree | 12,330 |
| **1:50m** | **an eighth of a degree** | **15,923** |
| 1:50m, simplified to 0.09 of a degree | an eighth of a degree | 17,874 |

The quarter-degree grid was 3.6 KB less and looked blocky at 8x:
Denmark's islands and the Philippines came out as rectangles, because
shapes that small were moved onto grid points too far apart. The
eighth-degree grid has the same number of points, placed better.

What makes it small:

- **A step is one byte** when both of its differences are within 7
  grid points, which most are; otherwise three. Two bytes always, as
  before, would be 22 KB.
- **Borders are joined end to end.** Natural Earth has a line per pair
  of countries, 389 here, and each costs a header; joined they are 168.
- **Small land is left out:** under a quarter of a square degree it is
  smaller, at 8x, than the dot of a city drawn on it. 204 rings of the
  source's 1,421 remain. Singapore, Malta, Bahrain and Bermuda are
  therefore dots on the sea.
- **Nothing south of 58° S**, which the map does not show.

What keeps it right:

- **A border ends on its coast.** A border's end within a tenth of a
  degree of a point of a coast is moved onto that point, and the point
  is kept whatever the simplification: 165 ends. Without this the two
  were simplified apart and borders stopped short of the sea or ran
  into it.
- **A border on land left out is left out:** 4 lines.
- **The Caspian** is the one inland sea in the land file; it is drawn
  as sea over the land. Lakes are another Natural Earth file, not
  fetched: the Great Lakes are land here, as they were.
- **Disputed borders** (35 of the source's lines are marked disputed,
  indefinite or a line of control) are drawn like any other. Natural
  Earth draws who controls what; the map says nothing more than that.

**Zoom stops at 8x**, twice what it was. An eighth of a degree is then
a pixel and a half at 96 dots per inch, and three on a screen scaled to
200%. The old outline was simplified to 0.6 of a degree, nearly four
pixels at its 4x, so by the old standard this data would bear 16x; it
would look as angular there as the old one did at 4x. Borders are a
pixel wide in a colour between land and sea, at every zoom.

The tray is 495,104 bytes, 14 KB more; one more import,
`gdi32.dll!Polyline`. The tray's tests now run with `./build.sh test`:
the outline read in Rust has the shapes and points the script counted
(204, 1 and 168 shapes; 7,332, 61 and 2,624 points), and a file cut
short anywhere is read as far as it goes.

**Seen only as the preview script draws it, not in the tray's window.
Not installed.**

- [ ] in the tray: the world view with borders; 8x over Europe and
      south-east Asia; dragging at 8x stays smooth
- [ ] whether borders at the world view crowd Europe under the
      country codes

## The map: lakes, states' lines once zoomed in; two simplifiers compared (2026-11-30)

Installed first: `d3c9df2` (the finer coast and borders).

Asked for: lakes and states' lines, the latter only at some zooms; and
Visvalingam-Whyatt tried against Douglas-Peucker. Two more Natural
Earth files, same release and commit as before, into
`third_party/natural-earth/`; `scripts/make_map.py` checks both hashes
in full:

| File | Bytes | SHA-256 |
|---|---|---|
| `ne_50m_lakes.geojson` | 876,018 | `d350b759...df9378a52` |
| `ne_50m_admin_1_states_provinces_lines.geojson` | 882,513 | `72cca93c...73f0fdcf` |

(The 1:110m states' file was fetched too and is not used: it has the
United States alone.)

**Lakes:** the 88 of the file's 412 that are at least a quarter of a
square degree, the rule the land already had. With the Caspian they
are one section, "water", drawn as sea after the lines, so a border or
a state's line that crosses a lake is covered by it. 1,863 bytes.

**States' lines:** the 1:50m file has nine countries and no others.
Kept: the seven where Nord has servers (Australia, Brazil, Canada,
India, Indonesia, South Africa, the United States), 2,484 bytes. Left
out: China and Russia, 876 and 2,104 bytes; `STATE_COUNTRIES` in the
script is the list. Each country alone:

| Country | Bytes | | Country | Bytes |
|---|---|---|---|---|
| United States | 717 | | Indonesia | 224 |
| India | 572 | | Canada | 193 |
| Brazil | 536 | | South Africa | 155 |
| Australia | 99 | | | |

They are drawn from 2.5x up, where cities' names appear, in a colour
nearer the land's than a border's. A state's line ends on a point of
the coast or of the border it meets, as borders do on coasts (150
ends), and the border keeps that point through its simplification.

The file's `ADM0_A3` has India's and Indonesia's codes exchanged
(66 lines marked IDN whose `ADM0_NAME` is India, 31 the other way);
the script goes by the name.

**The two simplifiers,** on everything (all nine countries' states),
set to keep about the same number of points:

| | Douglas-Peucker, 0.125° | Visvalingam-Whyatt, 0.04 sq° |
|---|---|---|
| points kept, of 85,336 | 14,690 | 14,817 |
| bytes | 23,217 | 22,163 |
| a source point's distance from the result: mean | 0.032° | 0.046° |
| 95% within | 0.095° | 0.160° |
| 99% within | 0.116° | 0.388° |
| worst | 0.125° | 1.524° |
| source points further than 0.125° | 0 | 6,319 |

Drawn side by side at 8x (Scandinavia, the Great Lakes, the
Philippines) they are hard to tell apart; Visvalingam's is slightly
rounder and 1 KB smaller, because its points are more evenly spaced
and more steps fit one byte. But it gets there by removing narrow
things whole (a thin peninsula or inlet has little area), and a city
on one would then be drawn in the sea. Douglas-Peucker cannot move
the coast more than the tolerance. **Kept: Douglas-Peucker.** The
other is in the script: `make_map.py <folder> <out> vw 0.04`.

The map data is now 20,224 bytes (12,666 points), 4,301 more; the
tray 500,224 bytes, 5 KB more. No new imports. Tests pass, the
outline's with the new counts.

**Seen only as the preview script draws it. Not installed.**

- [ ] in the tray: the Great Lakes at any zoom; states' lines
      appearing at 2.5x and gone below it

## The map's data: other ways to write it and to simplify it, measured (2026-11-30)

Asked for: procedural coasts, shape primitives, low-bit forms, mu-law
differences, more simplifiers. Each was measured on the map as it
stood (20,224 bytes: 3,086 of headers, 17,138 of steps). Two were
worth having and are in; the map data is now **15,307 bytes** and the
tray 495,616, 4.6 KB less. The reader in the tray is unchanged.

**In: a step of 8 to 14 grid points as two short steps.** 79% of steps
fit one byte, 16% were 8 to 14 and cost three. Two one-byte steps
through a grid point on or beside the line cost two. 1,894 bytes less,
at the price of a point in memory for each.

**In: a simplifier that looks for the fewest bytes.** Douglas-Peucker
promises that no point left out is further than the tolerance from the
line that replaces it, and takes the first way it finds of keeping the
promise. `fewest_bytes` in `scripts/make_map.py` tries every way (a
line may replace up to 40 points of the source; 80 gains 11 bytes) and
keeps the one this file's format writes smallest:

| At 0.125°, steps split | Points | Bytes | Mean distance | 99% within | Worst |
|---|---|---|---|---|---|
| Douglas-Peucker | 14,560 | 18,330 | 0.032° | 0.115° | 0.125° |
| fewest bytes | 11,469 | 15,307 | 0.048° | 0.122° | 0.125° |

The promise is the same and is kept (no source point beyond 0.125°,
of 78,345). What is given up is the slack Douglas-Peucker left unused:
the mean distance is half as much again, 0.6 of a pixel at 8x and
96 dots per inch against 0.4. Drawn side by side at 8x the two are
alike, the new one a little more angular. Tightening it instead costs
16,166 bytes at 0.11°, 16,820 at 0.1°, 17,655 at 0.09°.

**Out: mu-law differences.** A table of seven magnitudes for the four
bits each way, spaced by the mu-law instead of evenly, with long steps
made of two table steps:

| Table | Bytes of steps |
|---|---|
| even, 0 to 7 (ours) | 15,244 |
| mu-law, mu 255, to 127: 0 1 2 5 11 26 57 127 | 21,196 |
| mu-law, mu 15, to 40: 0 1 3 6 10 17 26 40 | 22,045 |
| mu-law, mu 4, to 28 | 26,651 |

A search over tables, changing one magnitude at a time, ends at the
even one. Companding pays when a few values are large and most tiny;
here the steps are spread evenly up to 7 and rare beyond, because the
simplifier already made them so. Used lossily, one byte for every step
and the writer aiming from where the reader will be, the mu-255 table
gives 12,052 bytes of steps and a mean error of 0.16°, worst 3.9°:
more error than the simplification itself allows.

**Out: three bits each way,** packed across bytes: 18,373 at best.

**Out: a procedural coast.** A coarse coast (simplified to 0.5°) with
each line replaced by a wiggle made from a seed by midpoint
displacement, against the 1:50m land:

| | Bytes | Mean distance | Worst |
|---|---|---|---|
| the coarse coast alone | 5,727 | 0.136° | 0.500° |
| a wiggle from a fixed seed | 5,727 | 0.240° | 3.285° |
| the best of 64 wiggles for each line, a byte each to say which | 7,922 | 0.078° | 0.613° |
| real points for those bytes (fewest bytes, 0.2° and 0.125°) | 6,700 / 8,445 | 0.086° / 0.056° | 0.200° / 0.125° |

Invented detail is uncorrelated with the real coast, so it nearly
doubles the error of having none. Choosing among invented wiggles is
vector quantisation with a made-up codebook: it helps, and real points
still beat it at the same size, with a bound on the worst case and no
generator in the tray. The wiggles also cross themselves.

**Out: primitives for straight lines.** 2,269 steps run exactly along
a parallel or meridian, but only 389 of them were longer than 7 grid
points, and a straight line is already two points. After the new
simplifier 130 remain.

What is left: 93.7% of steps are one byte; 683 long ones cost 2,049
bytes; headers are 3,086 bytes, a fifth of the file.

**Seen only as the preview script draws it. Not installed.**

**Islands and lakes as circles or ellipses** (asked next). A circle is
the ring's centre and area (5 bytes); an ellipse adds the direction
and the two widths of its spread (7 bytes). Against the ring's own
points in the source:

| Ring's size, square degrees | Rings | Bytes now | Circle within 0.125° / 0.25° | Ellipse within 0.125° / 0.25° |
|---|---|---|---|---|
| 0.25 to 0.5 | 111 | 1,077 | 5 / 24 | 38 / 83 |
| 0.5 to 1 | 77 | 1,031 | 1 / 6 | 11 / 32 |
| 1 to 2 | 27 | 436 | 0 / 0 | 1 / 5 |
| 2 to 5 | 27 | 522 | 0 / 0 | 1 / 3 |
| over 5 | 50 | 6,446 | 0 / 0 | 0 / 0 |

Used wherever it keeps the map's promise of 0.125°, a circle or an
ellipse replaces 51 rings and saves 132 bytes; at 0.25°, 123 rings and
411 bytes. A small island is already about ten bytes as a polygon, so
there is little to take. In between, the same small rings (under 2
square degrees) as polygons to a looser 0.25° are 1,957 bytes against
2,544: 587 less.

Where a circle does pay is **land the map leaves out**. Under a
quarter of a square degree a polygon held to 0.125° collapses to
nothing; a circle of the island's area at its centre is 4 bytes (the
centre in 23 bits, the radius in the rest):

| Island's size, square degrees | Islands | Bytes as circles | Radius at 8x, 96 dots per inch |
|---|---|---|---|
| 0.1 to 0.25 | 135 | 540 | 2.9 pixels |
| 0.05 to 0.1 | 137 | 548 | 1.9 |
| 0.02 to 0.05 | 278 | 1,112 | 1.3 |
| 0.01 to 0.02 | 249 | 996 | 0.9 |

The place and the area would be true and the shape not. Not built.

**Where shapes start** is the cost that clustering does cut: 614
shapes, 2,456 bytes as two 16-bit numbers each. In 23 bits (the grid
needs 12 and 11): 1,842. As differences from the shape before, each
shape following its nearest neighbour: 1,433, which is 1,023 less and
loses nothing. Not built; it changes the reader.

## The map lab: the simplification and its bytes, live (2026-11-30)

Asked for: an interactive version of the simplifications and their
bytes, with the real map and the reference one above the other.

    python -I -B scripts/map_lab.py ../../third_party/natural-earth built/map-lab/index.html

writes one page, 2.6 MB, which is opened as a file: it holds Natural
Earth's points and fetches nothing. It is made where it is wanted and
not kept in the repository.

- **Top:** smuga's map as the tray reads it back from the bytes.
  **Bottom:** Natural Earth's 1:50m, every point (111,085). They zoom
  and move as one, to the tray's 8x or, ticked, past it.
- **Settings:** the method (fewest bytes, Douglas-Peucker,
  Visvalingam-Whyatt) and its amount, the grid, the smallest land and
  lake kept, steps split or not, lakes, borders, and each country's
  states' lines.
- **Shown for each choice:** the bytes, in all and by section, by
  headers and by kind of step, and against what the tray has now; how
  far the source's points are from the result (mean, 95%, 99%, worst,
  in degrees and in pixels at 8x).
- **The two things not built** can be tried: land left out brought
  back as circles (drawn, and their bytes), and what cheaper starting
  points would save.
- **To look closer:** the source's coast over the map in orange; the
  map's own points.

`scripts/map_lab.js` is the simplifiers and the format again, in
JavaScript, in the same order as `make_map.py`. `map_lab.py` runs it
under node with `make_map.py`'s settings and refuses to write the page
unless each section comes to `make_map.py`'s bytes: 8,282, 1,414,
3,490 and 2,120, 15,307 in all. Python rounds a half to the even
number and JavaScript rounds it up; the page rounds as Python does.

Checked in Chrome: it draws; Douglas-Peucker at 0.125° reads 18,330
bytes and Visvalingam-Whyatt's worst distance 1.524°, as measured by
the scripts above; circles down to 0.05 square degrees are 272 and
1,088 bytes.

**The lab also paints a grid** (asked: "fun glitchy ways to make the
map simpler ... the shapes can paint parts of a grid, the grid from
latitude and longitude in the current projection"). The source's own
shapes, not simplified, are painted onto cells of latitude and
longitude, and each cell knows how much of it is land. Drawn as
blocks, as dots sized by the land in the cell, or as scanlines;
borders and states' lines stay lines over it. Bytes for the cells
that are at least half land, four ways of keeping them:

| Cell | Cells | A bit each | Each row's changes | Each row against the one above | Squares cut in four |
|---|---|---|---|---|---|
| 1° | 360 × 142 | 6,390 | 1,848 | 2,547 | 1,563 |
| 0.75° | 480 × 190 | 11,400 | 2,739 | 3,770 | 2,386 |
| 0.5° | 720 × 284 | 25,560 | 4,839 | 6,563 | 4,180 |
| 0.25° | 1,440 × 568 | 102,240 | 12,613 | 16,595 | 11,044 |

Land and water as lines are 9,696 bytes, true to 0.125°. A grid that
fine would be far larger than its lines: the lines' bytes grow with
the length of the coast, the grid's with the coast's length times how
finely it is cut. Coarse, a grid is small: the world in 1° cells is
1.6 KB. (The row-against-the-row-above form is a plain difference; a
fax machine's coding of the same idea places each change relative to
the change above it and would do better. Not tried.)

**Lines on the grid too** (asked: "I'd want lines, states, and
borders to also be griddable"). Two ways, from the source's own
points, chosen in the lab beside the land's:

- **The cells a line crosses**, coloured as the line. Coarse, they eat
  the land: Belgium is two cells of one degree.
- **The edges between cells** nearest the line: a staircase that takes
  no cell from the land. Kept as a bit an edge, or as paths (where
  each starts, then two bits a step).

| Cell | Borders: cells | States: cells | Borders: edges as paths | States: edges as paths | Borders: a bit an edge |
|---|---|---|---|---|---|
| 1° | 1,211 | 656 | 2,235 | 1,596 | 3,367 |
| 0.5° | 2,840 | 1,535 | 2,973 | 2,070 | 8,007 |
| 0.25° | 6,385 | 3,432 | 4,346 | 2,811 | 16,942 |

As lines they are 3,490 and 2,120 bytes. The paths here are one for
each of Natural Earth's lines, 389 and 325, each with four bytes of
header: joined end to end as the lines are, they would be less. The
whole map on a half-degree grid, land as squares cut in four and lines
as paths of edges, is 9.2 KB against 15.3 KB as lines; on a
one-degree grid with lines as cells, 3.4 KB.

Checked in Chrome: blocks with edges over Europe at half a degree
draw as a staircase map, and states' edges come and go at 2.5x.

**Map work deferred (2026-11-30).** Installed: `d3c9df2` (the finer coast and
borders). Built and not installed: lakes, states' lines, the
fewest-bytes simplifier (15,307 bytes of map). Left undecided, each
measured above and to be tried in the lab:

- [ ] land left out brought back as circles (272 islands, 1.1 KB)
- [ ] shapes' starts as differences from a neighbour (1 KB less, no
      loss; changes the reader)
- [ ] a grid look in the tray, and at what cell; how many of Nord's
      cities would then be drawn off the land is not measured
- [ ] disputed borders drawn differently; China's and Russia's states

## "Fastest" belongs to a network: a moved laptop, a walk through the kept servers (2026-11-30)

**What Nord's "fastest" is made of.** Not a measurement. A ranking by
two things: a point on the map, and each server's load. The point is
where Nord takes the asking address to be, unless it is given:
`coordinates[latitude]` and `coordinates[longitude]` on the
recommendations request work. Asked today from one address: plain gave
San Francisco; Tokyo's coordinates gave Tokyo; Lisbon's gave Lisbon; a
point in the mid-Atlantic (30°N 40°W) gave New York, so it is not
simply the nearest city. The formula is Nord's and not known here.

**The fault.** Servers kept for "fastest" were kept under the one word,
whatever network the computer was on. Carried from San Francisco to
Lisbon, it would go on using San Francisco: the server answers, only
slowly, so nothing fails; and the hourly look through the tunnel asks
for the same city. That held for as long as it connected once a week.
The tray's "Find fastest again" row was the remedy by hand.

**Now** (`service/src/position.rs`, and `choose` in `worker.rs`):

- "Fastest" is two questions. Which city is near changes when the
  computer moves and only Nord, asked from our own address, answers
  it. Which server in that city changes by the hour and is asked
  through the tunnel. Kept servers answer the second only.
- A network is told by its router's hardware address, read from
  Windows' table of neighbours (two imports new to the service:
  `GetIpNetEntry2`, and `ResolveIpNetEntry2` for when the table has
  no entry yet). What is written down is a hash of it with a salt made
  on this computer (`data\secret\network-salt`), since a router's
  address can be looked up to a street. A network with no router to
  read (a mobile modem) has the empty name; all such share one.
- `data\secret\home` has a line for each network Nord has been asked
  from (twelve at most): the city Nord chose there, and the usual
  delay to it. Servers for "fastest" are kept under
  `fastest@<network>`. A kept one is tried without asking Nord only on
  a network that has its line. On a new network Nord is asked, from
  our own address, as it always was for a place never used.
- A router that travels (a phone sharing its connection) keeps its
  address. So the delay is a second sign: each sample's echo through
  the tunnel, on a connection to the network's own city, is set
  against the lowest seen there. More than twice that and 40 ms
  besides (the lowest of three echoes, and not while our own router
  is slow to answer) drops the network's line and puts a notice in
  the tray. The next connection asks Nord. If Nord names the same
  city, the delay was the network's doing and is learnt again from
  nothing.
- A tunnel that is up cannot be moved to a nearer city by asking
  through it: Nord would see the exit. So the notice says to
  disconnect and connect again. Not automatic.
- Three kept servers are tried, one straight after another, before
  Nord is asked (it was one, then Nord after three seconds). Each
  gets ten seconds.
- If Nord cannot be asked on a new network, a server kept for
  "fastest" on another network is tried before the copy of Nord's
  list: it works from anywhere, only not as fast. Connecting that way
  gives the network no line.
- The kept servers were already brought up to date five seconds after
  every connection, and hourly; nothing to add there.

The tray's "Find fastest again" row is gone. `smuga connect --refresh`
and the `ask_nord_first` option remain. The first connection on each
network after this version asks Nord once: the old `home` file held
one city and is read as empty.

Tests (`position.rs`, `net_tests.rs`): a network's line; the old file;
twelve networks kept; a delay far above the usual; how far is far; a
network's name is not its router's address; "fastest" kept for each
network, and another network's as the last resort. 37 in the service.

Not tried: any of it on a real change of network. That needs the
computer carried, or a second network to join, and a connection made
on each.

**Left open.** A strict way, for a network where Nord's API should not
be seen being asked: connect to a server kept from anywhere, then find
the near city from inside. From inside, Nord can be asked for the
fastest at given coordinates, but ours are not known. They could be
found by timing handshakes with a few far-apart servers (the packets a
connection sends anyway), nearest first. Not built, not measured.

## Encrypted DNS for the whole computer: what was looked up, nothing built (2026-11-30)

The owner asked how lookups could be kept from both the network
outside and Nord, with something exceedingly light.

**Where lookups go today.** The service's own (Nord's API's name) go
by kept addresses, then compiled-in ones, then seven public resolvers
over HTTPS, the system's resolver last (above). Everybody else's,
while connected, go in the clear to Nord's two resolvers through the
tunnel: the network outside sees none, Nord sees all. All seven
resolvers answered today (`./build.sh test live_ --ignored`); Mullvad
is reported to have announced the end of its public resolver for this
month, which I did not confirm.

**Looked up** (a research pass with sources; "unverified" is its word):

- Windows' own DNS client does DNS over HTTPS for one adapter, set by
  the documented `SetInterfaceDnsSettings` with `DNS_INTERFACE_SETTINGS3`
  and `DNS_DOH_SERVER_SETTINGS` (a template, and whether it may fall
  back to the clear). The service already imports that function. DNS
  over TLS is in `netsh dnsclient` and shows as enabled on this
  computer (build 26300), with no notice found of its general
  release. Nothing on DNS over QUIC or HTTP/3 in Windows' client.
  Unverified: whether it works when the resolver is reached only
  through a VPN's adapter. (Wrong, corrected the same day: experiment
  014 showed exactly that on 2026-11-24, and decision 0009 and
  `docs/dev/design/dns.md` rest on it. I had not reread them.
  Experiment 022 adds that it works for a resolver Windows does not
  already know.)
  <https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-dns_interface_settings3>
  <https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-dns_doh_server_settings>
  <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-dnsclient>
- WinHTTP, which we use, has `WINHTTP_PROTOCOL_FLAG_HTTP3`: QUIC
  without a QUIC library of ours. Whether it can be forced without
  first finding the server over HTTP/2 is not documented.
  <https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags>
- Windows ships QUIC for the kernel only. On this computer:
  `drivers\msquic.sys`, no `msquic.dll`. MsQuic's own answers say
  there is no plan to ship the latter.
  <https://raw.githubusercontent.com/microsoft/msquic/main/docs/FAQ.md>
- Rust: nothing both small and proven. hickory is proven (audited
  2024, in use at ISRG) and large: an async runtime, and for QUIC
  quinn, rustls and a crypto library. simple-dns reads and writes
  messages and no more, with one dependency.
  <https://x41-dsec.de/security/research/job/news/2025/03/10/hickory-review-2025/>
- Who offers what: HTTPS and TLS, all of Cloudflare, Google, Quad9,
  AdGuard, DNS.SB, ControlD. HTTP/3: Cloudflare, Google, Quad9,
  ControlD. QUIC proper: Quad9 (since 2026-03-31), AdGuard, ControlD.
  <https://quad9.net/news/blog/quad9-enables-dns-over-http-3-and-dns-over-quic/>
- Nord: resolvers 103.86.96.100 and 103.86.99.100, as we use. Reports
  from users, not from Nord and not all agreeing, that port 53 to
  anyone else inside the tunnel is answered by Nord's resolver.
  <https://support.nordvpn.com/hc/en-us/articles/19587726859793>
- Speed: the measured gaps between the kinds are in setting up a
  connection (medians of 156 ms for TCP, 235 ms for QUIC, about 322 ms
  for TLS and HTTPS, one study, a new connection each time). None
  found for a connection kept open, which is our case.
  <https://arxiv.org/abs/2202.02987> <https://arxiv.org/abs/2305.00790>

**Two ways, neither chosen.** Windows' own client pointed at a
resolver over HTTPS on our adapter: no listener, no reader of
strangers' packets in a SYSTEM service, almost no code; and no QUIC,
no say over the cache, no filtering. Or a resolver of our own beside
the service: everything can be decided there, and it is a new thing
that every program on the computer sends packets to.

## A kept connection, HTTP/3, pinging for the near city, who may use a resolver of ours: measured (2026-11-30)

The owner asked to try the WinHTTP way, whether a connection kept open
or resumed answers faster, whether finding the near city by timing
needs servers that are where they say, and whether a resolver of ours
could be locked more tightly than "Windows' DNS client only". Nothing
here touched an adapter or the tunnel, and nothing here is in any
program: `shared/http.rs` gained a session that can be kept (`Session`;
`get` opens one for each request, as before), and the rest is tests
and a script.

### What a kept connection saves

`./build.sh test-one smuga-tray live_what_a_kept --ignored`, twice, and
`live_http3_only_at_the_very_first_request` and `live_http3_or_2_...`,
each in a process of its own. From this computer on its home network,
no tunnel. One question (`example.com`) in DNS's own message form, in
ms; "later" is the ten questions after the first in the same session.

| Resolver | plain DNS, port 53 | first, HTTP/2 | first, HTTP/3 | later, either |
|---|---|---|---|---|
| Cloudflare | 4-6 | 27-36 | 26-43 | 4-11 |
| Google | 4-17 | 44-119 | 47-117 | 5-14, or 41-45 |
| Quad9 | 3 | 14-18 | 16-24 | 2-3 |
| AdGuard | 68-72 | 212-222 | 150-225 | 67-70 |
| DNS.SB | 4-5 | 22-26 | 25-38 | 4-7 |

- **On a kept connection a question costs what plain DNS costs**: one
  trip there and back. HTTP/2 or HTTP/3 makes no difference then.
- **The first question costs 10 to 30 ms more to a resolver that is
  near, 80 to 150 ms more to one that is far** (AdGuard answers from
  another continent here). That is the whole price of a connection not
  kept.
- **HTTP/3 worked through WinHTTP by setting the flag and nothing
  else**: all five resolvers, also when no other version was allowed
  (`WINHTTP_OPTION_HTTP_PROTOCOL_REQUIRED`), also at the first request
  of a process that had asked nothing, also to an address we give so
  that nothing is looked up. This answers what the section above left
  open. With 2 and 3 both offered Windows used 3 from the first
  request; how it knows the server speaks it is not documented, and I
  did not find out. AdGuard and DNS.SB answered by HTTP/3 too, which
  the research pass had not listed.
- **HTTP/3's first question was not reliably sooner than HTTP/2's**
  from here. Its gain is one trip, and the trips are short.
- Google's later questions took 5-14 ms on some connections and 41-45
  on others, by HTTP/2 in one run and HTTP/3 in the next. A guess, not
  established: a connection lands on one of several machines.
- The question in the URL (a GET) or in a body (a POST): no difference.

**How long an idle connection is kept**
(`live_how_long_an_idle_connection_is_kept`, about nine minutes): after
5, 15, 30 and 60 s idle the next question was as quick as on a kept
connection; after 120 s and after 300 s it cost a new connection (16
to 34 ms to the near ones, 150 to 220 to the far one). The same for all
five resolvers and for HTTP/2 and HTTP/3 alike, which points at our
side: Windows drops an idle connection somewhere between one and two
minutes. A new connection then was a little cheaper than the very
first (Quad9: 16-28 ms against 27-33); why was not looked into.

**The ping Windows offers did not keep it**
(`live_a_ping_keeps_an_idle_connection`): with
`WINHTTP_OPTION_HTTP2_KEEPALIVE` and `..._HTTP3_KEEPALIVE` set to 30 s,
both accepted, the question after 150 s idle still cost a new
connection, on all five. So a connection is kept by asking something
at least once a minute, or the first question after a quiet two
minutes pays 15 to 30 ms (near) and is no worse than that.

Looked up, to go with it:

- "Resumed" buys less on Windows than elsewhere. Windows' TLS does not
  do TLS 1.3's 0-RTT (Microsoft's protocol notes, updated 2026-09-25:
  "0-RTT resumption mode is not supported"), so a resumed connection
  still costs its trips; whether WinHTTP resumes at all I did not find
  stated.
  <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tlsp/55bb474d-3770-4037-8798-81b2fedf578a>
- No resolver was found to publish how long it keeps an idle
  connection, or to ask for short ones. The standards say the
  opposite of short: DNS over TLS "SHOULD reuse a single TCP
  connection", either side may close at any time, and the client must
  cope (RFC 7858, 3.4). One study found every resolver it measured
  resumed TLS 1.3 sessions and none took 0-RTT, and that with the
  connection up the kinds answer alike (Kosek and others, measured
  2022), which is what the table shows.
  <https://www.rfc-editor.org/rfc/rfc7858.html> <https://arxiv.org/abs/2305.00790>
- How long WinHTTP keeps an idle connection is not documented, and no
  option sets it. The two ping options are documented as a ping after
  so many ms idle, 5000 at least; measured above, they did not hold a
  connection past two minutes.
  <https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags>

### Finding the near city by pinging

`python -I -B scripts/ping_cities.py`: Nord's public list (no account),
one server in each city, three echoes each, the lowest kept.

- Nord's servers answer echoes from the internet: all 96 cities where
  Nord has machines did, in 39 s with 32 at a time. No account, no
  handshake and no tunnel is needed to time them.
- **The city that answered soonest was the city Nord recommends from
  here** (4 ms; the next 12 ms).
- Delay follows the map closely enough to search by it: about 1.7 to
  2.1 ms for each 100 km beyond the first few hundred. Played back from
  the delays measured, a search in two rounds found the same city with
  14 pings: 8 cities far from one another, then the 6 nearest the best
  of those.
- **Only servers that are where they say can be used.** 129 of the
  225 cities are served from elsewhere (`virtual_location` among a
  server's specifications; the place given is the advertised one). None
  of those answered an echo. All opened a TCP connection to port 443,
  and five did so sooner than light in fibre could reach where the map
  puts them: one advertised 3,850 km away answered in 32 ms, where 38
  is the least possible. The list we keep (`store.rs`) already marks
  them and has every city's place, so a search needs nothing fetched.
- What it would not give: Nord's choice also counts load. Pinging finds
  the city; which server there is still Nord's to say, and that can be
  asked through the tunnel, as now.
- What the network outside would see: echoes to some fourteen Nord
  addresses, and no name. It sees packets to a Nord address in any
  case.

One vantage, one evening. Not tried from a network far from any Nord
city, where the lowest delays are close together.

### Locking a resolver of ours to Windows' DNS client

Read on this computer: the DNS client (`Dnscache`) runs in a process
of its own (`svchost.exe -k NetworkService -p`, the only service in
it), as NetworkService, with a service identity of its own
(`sc qsidtype`: UNRESTRICTED). So it can be named exactly.

- Windows' firewall, for a rule limited to a service, writes two
  conditions: the program (`FWPM_CONDITION_ALE_APP_ID`, svchost) and
  the service's identity (`FWPM_CONDITION_ALE_USER_ID`, a security
  descriptor naming `NT SERVICE\Dnscache`). Seen in dumps of its
  filters, not in Microsoft's reference. We would write the same pair,
  and a block for everyone else, for the one address and port.
  <https://learn.microsoft.com/en-us/archive/msdn-technet-forums/f2bf0f58-6332-44ec-81c9-61e2b42097dd>
- Traffic to this computer itself does pass those layers
  (`FWP_CONDITION_FLAG_IS_LOOPBACK`); for UDP only the first packet to
  each address and port is judged. Cloudflare's client documents that
  other products' rules on port 53 to its local address break it,
  which shows such rules do bite. Not found: anything on UDP to
  oneself in particular. It would have to be tried.
  <https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers>
- A second lock that needs no firewall: the resolver can ask Windows
  which process owns the port a question came from
  (`GetExtendedUdpTable`) and answer only the DNS client's. A snapshot,
  so not proof against a port that changes hands in between; a second
  lock, not the first.
- No local resolver looked at (dnscrypt-proxy, Cloudflare's client,
  Tailscale, AdGuard) documents limiting who may ask it.
- **What the lock would cut off**: whatever does its own lookups and
  does not go through Windows' client. `nslookup` (Microsoft says so),
  browsers with their own secure DNS switched on, programs told to use
  their own resolver. Those would get no answer from ours; whether
  that is wanted, or they should be let through to Nord's resolver as
  now, is a choice.
  <https://techcommunity.microsoft.com/blog/networkingblog/resolve-dnsname-vs-nslookup-in-windows/4483858>

## The near city found by timing: `find_city=timing`, off unless set (2026-11-30)

The owner said yes to building the measurement above into the
service, as the "strict" way: Nord's API is not asked from our own
address for "fastest". `service/src/locate.rs`; its own top says how
it works and why. In short:

- **When**: Quick connect, on a network with no city of its own yet (or
  after `--refresh`), with `find_city=timing` in `data\options`. Without
  that line nothing here runs and Nord is asked as before.
- **What is timed**: how long a TCP connection to port 443 of a server
  takes to open, not an echo. All 96 cities answered both ways and the
  soonest was the same; the kill switch already lets the service's own
  connections out, which for echoes is not known.
- **From what**: the copy of Nord's list (`store.rs`), which says where
  each server is and which are virtual. Only ordinary servers that are
  where they say. No copy yet (it is fetched through a tunnel, so not
  before the first connection): Nord is asked.
- **How it ends**: a delay limits distance (light in glass, 100 km for
  each ms there and back), so each answer rules cities out untimed. It
  stops when no untimed city could be sooner, and says so; or at 40
  cities, and says that.
- **Then**: the city becomes the network's (`position.rs`), and a server
  there is taken from the copy of the list, least loaded when the copy
  was made. Which server is put right through the tunnel, as always.
- **If it cannot**: nothing answers, or the answers cannot be true,
  or the list's servers there were all tried: Nord is asked. A network
  where that must never happen would need a further setting; there is
  none.

Three things came from the owner's questions while it was being
written:

- "Pings are a floor": the quickest of the tries counts, from two
  servers in each city.
- "Negative testing": something on the network that answers port 443
  itself makes every server look next door. Two cities far apart that
  both answer at once cannot be; the first round is cities far apart,
  so it is the test, and timing is given up when it fails.
- "Geodetic coords": the distance is made short on purpose (through
  the earth, least radius, 50 km off each end for a server not being at
  its city's centre), because short costs a wasted probe and long could
  rule out the right city. The earth's shape is under 1% of a distance;
  the 50 km is more than that wherever it matters.

**To see what it did**: the service's log, kind `locate`, a line for
each round with every city timed and its delay, then the verdict. The
log is administrators' only. Without installing anything:
`./build.sh test live_the_near_city --ignored` fetches Nord's list as
the service does and prints the same lines.

Measured from here, twice: 15 cities timed in three rounds, 1.0 s; 12
in two rounds, 1.2 s (the opening differs each time). Both the city
Nord recommends, both proven. On a made-up world of 96 cities, from
seven places, with and without slow paths: always the soonest city, 23
timed on average, 31 at most.

Tests: service 46 (9 new), set-up 3, command line 7, tray 8. The
service is 1,104,896 bytes, 22 KB more than before this; imports as
recorded. Sine and cosine are a few terms written out in `locate.rs`:
the C library's, with its arcsine, were another 7 KB.

**Not tried**: any connection made this way. Nothing is installed. The
log lines name cities, as the log already does for every connection.

## Timing again: many tries a host, a guess at where we are; and DNS over HTTPS as a choice (2026-11-30)

### One try says little (owner: "don't just assume the first ping you get characterizes it fully")

`./build.sh test live_how_many_tries --ignored`: forty connections to
one server in each of twelve cities (the six nearest, six far apart),
and ten echoes to the same servers. How far the quickest of k tries,
one after another, was above the quickest of all forty:

| Tries | Middle | Nine in ten under | Worst |
|---|---|---|---|
| 1 | 3.4 ms | 53 ms | 146 ms |
| 2 | 2.0 | 9.5 | 106 |
| 3 | 1.6 | 6.8 | 105 |
| 5 | 1.1 | 5.7 | 101 |
| 8 | 0.7 | 2.3 | 11 |
| 12 | 0.5 | 1.8 | 5.7 |

- The owner was right, and the first version (two tries to each of
  two servers) was not enough: one time in ten, two tries were 10 ms
  off, which is the whole gap between this city and the next.
- **Two far servers had two delays, a hundred ms apart**, try by try
  (136 or 236 ms; 177 or 241). Each new connection is a new flow, and
  the networks between put a flow on one path or another. Their echoes
  all took one path (240 ms for the first, the slow one; 179 for the
  second, the quick one).
- **The kind of packet matters** (owner: "does it matter what
  transport is being used?"). Quickest connection against quickest
  echo, same server: 5.3 against 3 ms, 12.7 against 12, 22.5 against
  32, 26.1 against 37, 136 against 240. Neither is always the lower.
  The tunnel is neither: it is UDP, and one flow for as long as it is
  up, so it gets one of the paths and keeps it. What timing finds is
  the floor, the best the tunnel could get. What it got is measured
  once it is up, through it, as before (`sample` in `worker.rs`).

So now (`locate.rs`): a city is tried up to **eight** times, over both
its servers turn about, while its quickest is within twice the soonest
city's and 10 ms; a city whose first try is already far above that is
not tried again, since too high a delay only makes its circle too wide.
Far cities cost one trip; near ones get all eight, which is cheap
because they are near. The middle and the worst try go to the log
beside the floor.

### Getting there quickly (owner: "how rapidly do we converge, versus how long we spend?")

One run opened with no city near here and then walked the continent a
city at a time: 5 rounds, 32 cities, 3.0 s. What may still be sooner
was being timed in order of least possible delay, which says where we
cannot be and not where we are. Now each candidate is tried as "suppose
we are there": the delays so far should then be its distances to the
cities timed, times some one number (how roundabout paths are; the
best-fitting is taken). Those that fit best are timed first
(`misfit`). The proof is unchanged; this only chooses the order.

| Opening | Before | Now |
|---|---|---|
| a city near here in the first round | 12-15 cities, 1.0-1.2 s | 10-14 cities, 0.4-0.5 s |
| none nearer than 4000 km | 32 cities, 5 rounds, 3.0 s | 16 cities, 3 rounds, 1.5 s |

The made-up world: 20 cities timed on average, 27 at most (23 and 31
before). The time is now mostly one trip to the farthest city of the
first round (about 0.3 s from here to anywhere).

### DNS over HTTPS as a choice (`service/src/dns.rs`)

Decision 0009's encrypted option, built; the owner chose it over a
resolver of our own. A line in `data\options`:

    dns_over_https=9.9.9.9,149.112.112.112 https://dns.quad9.net/dns-query

- The adapter gets those servers (one or two), and Windows' DNS client
  is told to ask them over HTTPS and no other way
  (`SetInterfaceDnsSettings`, flags 2). Through the tunnel, as all else.
- Port 53 is then opened to nobody, on any adapter. Before, it was
  opened to Nord's two through the tunnel.
- **A line that cannot be understood stops the connection**, saying
  why. Falling back on Nord's servers would do quietly what the line
  is there to prevent.
- What Windows keeps in the registry for the adapter is removed when
  the connection ends, at the next start if the service died, and at
  uninstall (`shared/dns_https.rs`; experiment 014 found it outlives
  the adapter). Also before every connection, whichever way DNS is
  then asked.
- After connecting, Windows is asked for a name; if none comes, the
  tray says the resolver does not answer and which line to look at.
- The check that the adapter's servers are still ours, and the repair,
  go by what was chosen.
- No line: Nord's servers in the clear, exactly as before.

**Not tried in a connection.** The pieces are: the call (experiments
014 and 022), the rules (as before, with the port-53 permits left
out), the registry removal (new; its name check is tested, the removal
itself is not). Nothing is installed.

**Tried on the owner's computer, 2026-12-04: it failed** (experiment
028). Installed as `7240df2`, every connection attempt, 90 in a row,
was torn down a second after the handshake: Windows refused the
setting with error 1021, "Cannot create a stable subkey under a
volatile parent key". When the laptop woke from sleep that morning,
the adapter's own key under `Dnscache\InterfaceSpecificParameters` had
been made volatile (with nine other adapters'), and stays so until a
restart. Remedy, 2026-12-05: on 1021 the service makes that key a
lasting one (`dns_https::make_parent_lasting`) and calls again once,
and logs it. Proved in the virtual machine with the key made volatile
by hand; not yet tried in a connection.

Looked up for choosing a resolver (each from the operator's own pages,
2026-11-30): Cloudflare and DNS.SB say they do not pass the asker's
network on to the servers they ask (RFC 7871), and Quad9's 9.9.9.9
likewise (its 9.9.9.11 does); Google does; AdGuard passes a stand-in.
All of these say they validate DNSSEC. Windows' client does not
validate ("nonvalidating security-aware stub resolvers", Microsoft).
Whether Windows' client pads its questions (RFC 8467), and whether
any of these pad their answers: not found. Through the tunnel the
network a resolver could pass on is Nord's exit, not ours.

Tests: service 50, set-up 4, command line 7, tray 8. Service
1,116,672 bytes, set-up 276,992 (one new import, `RegDeleteTreeW`).

## The search on the map, `smuga locate`, and what a search gives away (2026-11-30)

The owner asked for the search to be seen on the map, kept, askable
from the command line, and asked whether a candidate could be cut too
soon and what running it on an untrusted network costs.

### A candidate could be cut too soon, and now cannot that way

Yes, in the version before this. A city stopped being tried once its
quickest answer was far above the soonest city's. One try in ten is
far above what the path allows (the table two sections up), so the
nearest city, unlucky on its first try, was left with one bad number
and lost to its neighbour. Ruling a city out by distance is sound
whatever the tries do; ruling it out by its own answer needs enough
tries. So now: a city not ruled out by distance, that has had fewer
than four tries, is tried again once, properly, before the search
ends (`ENOUGH`; test
`one_slow_answer_does_not_count_the_nearest_city_out`).

More cities: how many are timed is not a number chosen. It is every
city that could still be sooner, up to 40. More tries: eight for a
city in the running is where the measured curve flattens; twelve
would take the nine-in-ten miss from 2.3 ms to 1.8.

What still can go wrong, and how:

- **A server that is not where the list says**, and is not marked
  virtual. Its circle is drawn about the wrong place, and cities could
  be ruled out by it wrongly. Two delays that cannot both be true end
  the search; a server misplaced by less than that would not be
  caught.
- **Someone on the path slowing the answers of the near cities.**
  Nothing is forged, so nothing looks wrong: a farther city is found.
  See the next section.
- Two cities within a ms or two of each other: either may win, and
  either is as good.

### What it costs on a network that is not trusted

What the network sees of a search: connections opened and closed, with
nothing sent, to port 443 of ten to sixteen addresses, all of them in
ranges known to be Nord's, in under two seconds. That is plainly
somebody measuring a VPN provider's servers.

| | Seen by the network | Can the network steer it? |
|---|---|---|
| A kept server (the usual case on a known network) | WireGuard to one Nord address | No |
| Asking Nord's API | The name `api.nordvpn.com` in a TLS greeting to an address of Cloudflare's, then WireGuard to one Nord address | No: the reply is signed for by Nord's certificate authority. It can be stopped |
| Timing | No name. A dozen Nord addresses touched, then WireGuard to one | **Yes** |

- **Neither hides that a VPN is in use.** The tunnel itself is
  WireGuard to a Nord address, recognisable by its packets' form.
  Where that must not be seen, nothing here helps: it needs another
  kind of tunnel (decision on travel mode, `docs/dev/design/travel-mode.md`).
- Against a watcher of names (a filter, a resolver's log, a TLS
  inspector), timing is quieter. Against a watcher of addresses, it
  is louder than the API by a dozen addresses.
- **Timing can be steered.** Whoever carries the packets can make the
  near cities answer late and so have a city of their choosing found.
  They cannot make a city answer sooner than it does without answering
  in its place, and the tunnel then shows the lie: the delay through
  it, which cannot be forged, is held against what timing claimed
  (`position::found`; far above it, the network's city is dropped and
  the tray says so). Slowing honest answers leaves no such trace. What
  it gets them is the choice of which Nord city the traffic leaves
  from, not the traffic: the tunnel comes up only with the holder of
  that server's key. The tray shows the city.
- So on a network that may be hostile, the quiet and unsteerable way
  is a kept server, or asking Nord; timing is for a network that is
  merely not to be shown Nord's name.

**Inside and outside the tunnel.** A search is made only while
disconnected. Through the tunnel every city would be timed from
Nord's server, which says where the server is. Timing from outside
while a tunnel is up would mean sending past the tunnel on purpose;
it is not done. While connected, what is kept for the network is
shown.

### What was built

- **Kept.** The last search on each network, in
  `data\secret\located` (SYSTEM's alone, a line a network, twelve
  networks): every city timed, where the list puts it, its quickest
  answer, its tries. Delays to a dozen cities say where a computer is
  to within a city.
- **Asked for over the pipe**: a new request, `Locate`, in three
  strengths. The asker names nothing to time. What comes back, in the
  status, is numbers: Nord's number for each city, its place, its
  delay. The longest status there can be is 6,045 bytes of the 8,192 a
  client reads (tested). At most one search every twenty seconds,
  whoever asks. **This is new across the boundary**: a program run by
  the signed-in user can now learn those delays, where before they
  were in the administrators' log only.
- **`smuga locate`**: what is kept for this network, or a search now
  if nothing is; `--again` for a search whatever is kept. Prints the
  verdict and every city timed, soonest first, with its tries and how
  far its delay allows it to be.
- **The map**: each city timed in the colour of its delay (under 10
  ms, under 30, under 100, more), and a circle about each near one:
  this computer is inside every circle. The soonest city's is thick.
  Circles wider than 6000 km are left out. The bar says the nearest
  city and how near that puts us; over a timed city, its delay and
  tries. **F5** has the cities timed.
- **Opening the map** asks the service what it has for this network.
  It times nothing for a window merely opened, unless the owner has
  set `find_city=timing` and nothing is kept. This is the answer to
  "upon opening the map should we run the locate": only where timing
  was already chosen. Otherwise opening a window on a hotel's network
  would touch a dozen of Nord's addresses unasked.
- Not built: playing the rounds back one by one (a search is over in a
  second; what is shown is how it ended), and shading the region
  inside all circles.

The pictures the tests draw (`a_search_is_drawn_on_the_map`, with
`SMUGA_MAP_PICTURES` naming a folder) were looked at: the first had
the bar's text running off the edge, and it was shortened.

Tests: service 53, set-up 4, command line 8, tray 10. Service
1,135,616 bytes, tray 506,880, command line 317,952 (one new import,
the clock). **Nothing of this has been run against a service**: the
one installed is older and does not know the request.

**Installed as `27cfb0b`** on the owner's machine, 2026-11-30 17:10, with
`smuga-setup.exe install` (started unelevated; its own prompt). Checked
after: the four programs and `wireguard.dll` in the install folder are
byte for byte the built ones, the service is running, the tray is
running, and the new command-line program reads the new service's
status ("Not connected"). Nothing else was run: no connection, no
search, and the administrators' log was not read.

## What the programs say in plain text: looked at, and a check for it (2026-11-30)

The owner asked whether the strings of the programs should ever be
audited. They had not been. `scripts/strings.py`, in the manner of
`imports.py`:

    python -I -B scripts/strings.py check built/winhttp/smuga-service.exe built/winhttp/smuga-tray.exe built/winhttp/smuga-setup.exe built/winhttp/smuga.exe harness/strings-allowed.txt

- **Must not be there**, whatever the recorded list says: the name of
  the account that built it, a path into a user's folders, an e-mail
  address (a library's own published one apart), a private key in
  text, a private, tailnet or link-local address. **None found** in
  the four programs as installed (`27cfb0b`).
- **Recorded, and compared** (`harness/strings-allowed.txt`, 16 lines):
  every host name, web address and IPv4 address written out. They
  are: `api.nordvpn.com`; the seven resolvers' names; `127.0.0.1` and
  `128.0.0.0` (the second half of the two routes); `index.crates.io`,
  which is in the shortened source paths kept for panic messages
  (`cargo\registry\src\index.crates.io-...\tokio-1.54.1\...`: they
  name each library and its version, and the compiler's date); a
  `docs.rs` address in a library's error text; and `https://name/path`
  from our own message about `dns_over_https`.
- A program's texts lie end to end, so names are found run together
  (`dns-messagecloudflare-dns.com`) and are recorded as found.
- **What it cannot see**: an address kept as four bytes and not as
  text. All of ours are: the resolvers', Nord's two, the API's two.
  Those are in the source (`shared/http.rs`, `net.rs`), not in this
  list.

One false alarm on the way, worth knowing: the `strings` on this
computer's path is Sysinternals', and given an option it does not know
it prints its own usage, with its own full path under the user's
folder. That line was the tool's, not the programs'.

### How long Nord's servers last (for the question of building some in)

From Nord's public list today, the 4,631 ordinary servers that are
where they say, by the date each was made (`created_at`; whether an
address or a key outlives that record is not known):

| Older than | Share |
|---|---|
| 30 days | 99% |
| 90 days | 98% |
| 180 days | 22% |
| 1 year | 18% |
| 3 years | 10% |

Half were made within 124 days; three quarters within 140. In 75 of
the 96 cities even the oldest server is under a year old; 21 cities
have one older. So a list built into the program would be mostly dead
in half a year unless it is picked from the servers that have already
lasted years, and remade at each release. Nothing is built in.

## A few servers built in; fetching the list from here when asked; what the list weighs on the wire (2026-11-30)

### Corrections first

- **"4.5 MB of transfer" was wrong** (owner: "even with transport
  compression?"). That is the list's size unpacked. The service asks
  for gzip, and one page of 700 servers is 515,900 bytes plain,
  44,554 with gzip and 41,728 with Brotli (which Windows' client does
  not ask for). The whole list, ten pages, is about **0.44 MB on the
  wire**.
- **"Pick the servers that have lasted years" was wrong**, on the
  evidence. A copy of Nord's list from 2026-11-22
  (`experiments/004`) against today's, the ordinary servers that are
  where they say, by when each was made:

  | Made, before 11-22 | Servers | Gone 8 days later |
  |---|---|---|
  | under 90 days | 81 | 0 |
  | 90 to 180 days | 3,581 | 82 (2.3%) |
  | 180 days to a year | 177 | 8 (4.5%) |
  | one to three years | 358 | 14 (3.9%) |
  | over three years | 533 | 25 (4.7%) |

  Three quarters of the fleet was made in July and August 2026. The
  older servers are what is left of the fleet before, and they went at
  twice the rate. "Gone" is "not online with WireGuard at that address
  today", so it counts a server down for a day. One week; the old
  groups are small. But nothing here says old is safe, and something
  says it is not.

### The servers built in (`service/bootstrap.bin`, 3,136 bytes)

48 servers, two in each of 24 cities far from one another, made by
`scripts/make_bootstrap.py` from one anonymous request to Nord's API;
`service/bootstrap.txt` names them. Chosen: in each city, servers made
between three months and a year ago first (106 to 361 days, here), a
second network where the city has one of the right age, then by
Nord's number.

**What is kept of each** (owner: "what fields would we keep? pubkey
too?"): the address, the public key, Nord's number, the name, and the
city (Nord's numbers, the place on the map, the name): 45 bytes and the
name, the form of the list on disk, read by the same reader
(`store::unpack`; test `the_servers_built_in_are_sound`). The key is
the point of it. A handshake needs it; and the tunnel comes up only
with whoever holds the key that matches, so a server built in is
vouched for by the program, not by a network. That is worth what the
program's own integrity is worth: today the install folder's
permissions, later a signature.

**When they are used.** They are what `store::whole()` gives until
there is a copy of Nord's own list. So:

- `smuga locate` and F5 work before any connection, among 24 cities.
  The answer is rough, and says so; once Nord's list is here (four
  times the cities) a Quick connect by timing looks again
  (`by_timing`).
- With `find_city=timing`, a first connection needs nothing from
  Nord's API outside the tunnel: time the 24, connect to the soonest,
  and the list comes through the tunnel.
- Without it nothing changes while Nord's API answers. When it does
  not, and nothing is kept and no city is known, any built-in server
  is tried before giving up: it carries traffic from anywhere.
- They go stale: at 2.3% a week, half in about seven months. One that
  is gone does not answer the timing and is passed over, or costs a
  ten-second wait, and Nord is asked as before there was a list.
  Remake at each release.

What it saves: the name `api.nordvpn.com` on the network outside, at
the first connection. What it does not: the tunnel is still WireGuard
to an address of Nord's.

### `smuga locate --fetch-list`

Before a first connection, `smuga locate` now times the built-in
cities and says what would do better: connect once, or
`--fetch-list`, which has the service fetch Nord's whole list from
this computer's own address (the pinned request, as ever; 0.44 MB)
and then time. It is the one way the list is ever fetched outside a
tunnel, and only on that word: the map and F5 never do it. The
message says what it shows the network.

Tests: service 54, set-up 4, command line 8, tray 10. Service
1,142,272 bytes (6.6 KB more: the list is 3.1 of it). Imports and the
strings check as recorded. **Built, not installed; not run against a
service.**

**The list fetch needs an administrator (same day).** An automated
review of the commit above pointed out that `Locate` with its `list`
flag was accepted from anyone on the users' pipe: any program run by
the signed-in user could have had the SYSTEM service ask Nord's API
from our own address, which is what an owner who sets
`find_city=timing` sets it to prevent. It was right, and decision 0008
already says so: what weakens a protection needs elevation. Now the
service refuses the flag unless the request came by the
administrators' pipe (`answer` in `service/src/main.rs`; test
`only_an_administrator_may_have_the_list_fetched_from_here`), the
client sends such a request by that pipe, and `smuga locate
--fetch-list` from an ordinary prompt says it needs an elevated one.
Timing alone stays anyone's to ask for. What an unprivileged program
can still cause, as before: a connection to a place never used asks
Nord's API from our own address, whatever `find_city` says; that
setting covers "fastest" only.

**Installed as `529d5de`**, 2026-11-30 evening, by `smuga-setup.exe
install` (its own prompt; two earlier tries ran out while the owner was
away from the keyboard, and said so). Checked after as before: the
programs in the install folder are the built ones, service and tray
running, status read.

## The owner's first search found Los Angeles from beside San Francisco; DNS in the menu (2026-11-30)

### Every city is built in now

The owner ran a search on the installed build, before any connection,
and sent the map: Los Angeles ringed at 12.7 ms, San Francisco a plain
dot. Not a fault of the search: the list built in had 24 cities, and
San Francisco was not one. But the picture said "nearest", and it was
not. So `bootstrap.bin` now has **a server in every city where Nord
has machines** (96), and a second in the 24 far-apart ones, for the
first connection: 120 servers, 8,905 bytes (it was 48 and 3,136). A
search before any connection now has every city to find.

### DNS in the menu

A **DNS** row in the tray's menu, with a list under it:

    Nord's own (not encrypted)
    Cloudflare, over HTTPS
    Quad9, over HTTPS (blocks known-bad names)
    DNS.SB, over HTTPS
    ---
    Asked over HTTPS only: 9.9.9.9, 149.112.112.112
    Port 53: shut everywhere
    Resolver reached in 12 ms
    Names are found: yes
    Forged answers refused (DNSSEC): yes

and `smuga dns [nord | cloudflare | quad9 | dnssb]`; `smuga status`
says the same lines.

**Who may choose: an administrator.** Each choice carries the shield
and goes by the administrators' pipe, as the kill switch does. The
design note (`docs/dev/design/dns.md`) had these choices open to any
user. Built otherwise, for three reasons: it is every lookup of every
user of the computer; Windows itself asks an administrator of whoever
changes an adapter's DNS servers; and the same day's review had just
found the service taking a request's word where it should have asked
who sent it. To be reconsidered by the owner; it is one condition in
`answer`.

**A request names a word, never a resolver.** The words are in
`shared/proto.rs`; what each means in addresses is in the service
(`dns.rs`) and nowhere a client reaches. An address of one's own is
still only the administrator's line in `data\options`, which wins over
the menu and shows there as "Set in data\options".

**Three resolvers are now named**, which decision 0009 held back from
("listing one is vouching for it"). Named for what each operator says
of itself in its own pages, read today, and for answering our own
test at both addresses (`live_the_resolvers_offered_answer`): all
three say they check DNSSEC and do not pass the asker's network on;
Quad9 also refuses names on its list of harmful ones. Google is left
out because it passes the network on. An operator can change what it
does: to be read again at each release.

**Chosen while connected, it takes effect at once**: the adapter is
given the servers and the kill switch's rules are replaced in one
transaction (`KillSwitch::rebuild`, the same call that repairs
tampering), so port 53 is opened to the new ones or to nobody without
a gap. If that fails the choice is kept and the tray says to
reconnect.

**The figures**, and where each comes from:

| Line | From |
|---|---|
| Asked how, and whom | what the adapter was given |
| Port 53 | the kill switch's rules as built: shut everywhere, or open to the plain servers only, through the VPN |
| Resolver reached in | a TCP connection to the resolver through the tunnel (port 443 or 53), timed at each sample: one trip |
| Names are found | Windows asked for a name the ordinary way, after connecting or changing |
| Forged answers refused | Windows asked for `dnssec-failed.org`, which is signed wrongly on purpose: no answer means the resolver checks |

**What is not there, and why**: how many lookups, how many answered
from memory, how many different names. Windows' own client does the
lookups and tells us none of that. It would take a resolver of our
own, or listening to Windows' record of its DNS client's events, which
needs to be tried elevated before it is trusted in a SYSTEM service.
Either would put every name looked up in the service's hands: to be
counted, never kept or written down.

Tests: service 58, set-up 4, command line 9, tray 10; the six
addresses answered. Service 1,156,608 bytes (14 KB more, 5.8 of it the
longer list), tray 514,048, command line 326,144. Imports as recorded;
the strings check named the five new names (the three resolvers'
addresses, `dnssec-failed.org`), which are recorded. **Built, not
installed. The menu has not been seen: it was not drawn in a test as
the map was.**

**Installed as `a909f0d`**, 2026-11-30, by `smuga-setup.exe install`
(its own prompt). Checked after: the programs in the install folder are
the built ones, service and tray running, and `smuga status` now ends
"DNS: Nord's own (not encrypted) [nord]; Not connected: no names are
asked through the VPN", which is the new command-line program reading
the new service's new field. Nothing else was run.

## What makes a search stale, and whether a server's reputation can be checked (2026-11-30)

The owner's search on the installed `a909f0d` found San Francisco, and
the owner asked what then invalidates a result, and whether the
address we land on should be looked up for bad reputation.

**What is remembered, and what ends it** (read from the code, not from
memory of it):

| Kept, for each network | Ended by |
|---|---|
| The network's city and its usual delay (`data\secret\home`, 12 networks) | A delay through the tunnel far above the usual (more than twice and 40 ms): the line is dropped. Nord answering "fastest" from our own address. A new search. **Not by time**: the line carries when it was written, and nothing reads it |
| The last search, city by city (`data\secret\located`, 12 networks) | A new search on that network, and nothing else. A delay that drops the city above leaves this picture as it was |
| Servers kept for a place | Seven days before Nord is asked again; thirty before they are dropped |

A network is told by its router's hardware address, so another network
is another line, and the same router carried elsewhere is caught only
by the delay. **The gap: age.** A search made in March is shown and
used in November as if made today, and the map does not say how old it
is (`smuga locate` does). Not changed yet; the owner to say how old is
too old.

**Reputation** (`scripts/reputation.py`): the 120 servers built in,
asked of five lists of abusive addresses (by DNS, through Cloudflare's
resolver) and of Stop Forum Spam. 119 are on none, one is on one
(DroneBL), and Stop Forum Spam has never seen any of them. In the 24
cities with two servers, the two never differed.

That is too clean to be the addresses web sites see a VPN's users come
from: those are shared by thousands and are reported daily. It reads as
**the address we connect to is not the address traffic leaves by**, so
looking it up before connecting says nothing. What a site sees is only
known once connected, by asking through the tunnel; a check would have
to be made then, on that address. Not built; whether the two addresses
differ has not been looked at on a live connection.

## A search grows old; two operators for DNS; the resolvers looked at; and what a resolver of our own would be for (2026-11-30)

### A search grows old (owner: "good UX please")

- **Good for thirty days** (`locate_days` in `data\options`; 0 for
  ever). After that a kept search is still shown, marked old: its
  circles dotted and thin, and the bar says "Timed 41 days ago and may
  be out of date: nearest San Francisco, 3.5 ms. F5: time again".
- **Its age is always said**: "Nearest, timed 3 days ago: ...".
- **Acted on, an old search counts as none.** `smuga locate` makes a
  new one. Where the city is found by timing (`find_city=timing`), the
  next Quick connect times again before using anything kept for the
  old city, and opening the map times again. Elsewhere nothing
  changes: there Nord says the city, at least weekly.
- **The delay that says "moved" now takes the picture with it**: the
  search is forgotten for that network and the map stops showing it.
- The pictures were drawn by the test and looked at, old and new.

### Two operators (owner: "multiple concurrent trusted resolvers whether parallel or failover is fine by me")

Two more choices under DNS: "Quad9, and Cloudflare if it is silent",
and the other way about. The adapter gets the first address of each,
each asked over HTTPS at its own operator's address
(`set_dns_https` now takes one for each server).

What Windows does with two (Microsoft's pages, and a Microsoft answer
on its forum that is not documentation): it asks the first, and the
next only when the first does not respond; it does not spread
questions or ask both; "no such name" is an answer and ends it. So
this is a spare for an outage. It is not a second opinion, the second
operator sees nothing while the first answers, and a name Quad9
refuses as harmful stays refused.
<https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/dns-client-resolution-timeouts>

Not tried: an adapter given two servers with two different HTTPS
addresses. Experiment 022 tried one server; the call takes a list.

### The resolvers, looked at from outside (`scripts/resolvers.py`)

Each asked the same questions over HTTPS (HTTP/2; by PowerShell's
client, since neither curl here speaks it and several resolvers take
nothing older), 2026-11-30, from this network:

| Resolver | Checks DNSSEC | Passes no network on | Asks each server only what it needs | Pads answers |
|---|---|---|---|---|
| Cloudflare | yes | yes | yes | yes |
| Quad9 (and its unfiltered address) | yes | yes | yes | no |
| DNS.SB | yes (one run gave no reading) | yes | yes | no |
| Mullvad | yes | yes | yes | yes |
| AdGuard, unfiltered | yes | no | yes | no |
| ControlD, unfiltered | yes | yes | yes | no |
| DNS4EU, unfiltered | yes | yes | yes | yes |
| Digitale Gesellschaft | yes | yes | yes | no |
| Applied Privacy | yes | yes | yes | yes |
| Google | yes | no | yes | yes |
| OpenDNS | yes | no | yes | yes |

"Passes no network on": a name of Google's answers with what the
resolver told it. "No" means some network was passed on, ours or a
stand-in (AdGuard says it sends a stand-in; this does not tell them
apart). "Pads": the answer to a padded question came back a whole
number of 468 bytes (RFC 8467).

**What each says of itself** (its own pages, read the same day by a
research pass that quoted through a summarising tool: to be checked
before any of it is repeated as fact):

- Cloudflare: a company. Logs deleted within 25 hours, the address
  not written to disk; examined by an accounting firm once, for 2019.
- Quad9: a Swiss foundation. "Does not collect or record user IP
  addresses." No outside audit found. 9.9.9.9 refuses harmful names;
  9.9.9.10 does not.
- DNS.SB: a German company. Says logging is off. No audit stated.
- Mullvad: said its public resolver would end on 2026-11-02 and
  pointed its users to Quad9. It answered today all the same. Not to
  be offered.
- dns0.eu: gone (late 2025, by press reports).
- DNS4EU: a Czech company, with European funding. Court-ordered
  blocks apply to every variant, the unfiltered one too.
- Digitale Gesellschaft, Applied Privacy: small associations (Swiss,
  Austrian) that say they keep no questions; the second calls its
  service best effort.
- Google keeps the address a day or two and passes the network on;
  OpenDNS's own statement for its resolver was not found.

So of the three in the menu: Cloudflare is the only one that pads and
the only one examined from outside; Quad9 and DNS.SB do not pad.
Applied Privacy and DNS4EU measure as well as Cloudflare and are not
offered: one is best effort by its own word, the other blocks by court
order on every variant. Not changed here; the owner to say.

### Asked by the owner, answered, not built

**Key the kept search on the address the internet sees us by (found
by STUN)?** It would tell a carried hotspot before connecting, which
the router's address cannot, and only the delay tells after. Against
it: that address changes on many home lines every few days, so
searches would be thrown away for nothing; and finding it is one more
packet to a third party before every connection. As a second sign
beside the router's address (a changed address makes a search old, no
more) it would be cheap: a question of twenty bytes, an answer of
thirty-two. Cloudflare says its STUN server is "free and unlimited";
no statement of Google's was found.

**How good is Windows' resolver?** It costs nothing: it is already
running. It keeps answers for as long as they say, asks over HTTPS,
and is what every program on the computer already uses. It does not
check DNSSEC ("nonvalidating"), does not ask two servers at once or
compare, counts nothing for us, and speaks neither QUIC nor HTTP/3.

**Can we race two resolvers through it?** Not for the computer's
lookups: it chooses, and it takes them in turn. A program can ask
Windows to put one question to a server of the program's choosing,
over HTTPS (`DnsQueryEx` with `DNS_CUSTOM_SERVER`, Windows 11), and so
could race its own questions; but the rest of the computer's lookups
go to whatever the adapter names. To race those, the adapter must name
us: a resolver of our own.

**Should we ship one, and in which program?** Not in the service: it
would read every program's questions as SYSTEM. A fifth program,
running as an account with no rights, that only the DNS Client can
send to (experiment 022 showed how) and that can itself send only to
the resolvers. It need not understand DNS beyond a question's name and
an answer's lifetimes: DNS over HTTPS carries the message as it is, so
it passes the bytes along. That is the reader we already have and
have thrown 200,000 damaged messages at, the HTTPS we already have,
and a table to remember answers in: my estimate, a few hundred lines
and a program the size of the command line's (0.3 MB), not measured.

**What is there to build it from?** Nothing both small and proven
(the earlier research stands): hickory is proven and brings an async
runtime, and for QUIC a TLS library; NLnet's `domain` likewise; the C
ones (unbound, getdns) are whole resolvers. None is needed for passing
messages along. One would be needed to check DNSSEC ourselves, and
that is the heavy part of any of them.

**When is it worth it?** When something is wanted that Windows'
client cannot do: asking two at once, sending each name always to the
same one of several so that none sees all, padding, HTTP/3, deciding
by name what goes inside the tunnel and what outside, counting. With
"a spare is fine" and three resolvers that check DNSSEC, none of that
is needed yet.

**Inside the tunnel or outside?** Inside, always, for the computer's
lookups: the network outside then sees neither the names nor that
anything was asked, and the resolver sees Nord's address. Outside only
what cannot be inside: our own search for Nord's API before there is a
tunnel (done, over HTTPS, pinned); the names of things on the local
network, a hotel's sign-in page among them (a named exception that
needs an administrator, decision 0009; not built); Tailscale's own.
Speed is not a reason to go outside: a resolver places us by where the
question enters its network, which through the tunnel is beside
Nord's exit, where our traffic leaves.

Tests: service 58, set-up 4, command line 9, tray 10. Service
1,159,680 bytes, tray 515,584, command line 326,656. **Built, not
installed.**

**Installed as `c30cc05`**, 2026-11-30 19:25, by `smuga-setup.exe
install`; checked after as before.

## Who can say what address we are seen by; and Windows' own guard took it for an attack (2026-11-30)

For the owner's "WAN address signal", `scripts/wan_address.py` asked
fifteen STUN servers and three HTTPS pages of Cloudflare's, five times
each, for the address this computer is seen by. The address is never
printed; sources are compared.

| Source | Answered | Quickest |
|---|---|---|
| stun.cloudflare.com:3478 | 5 of 5 | 5 ms |
| stun.l.google.com:19302 (and stun1, stun2) | 5 of 5 | 12-13 ms |
| global.stun.twilio.com:3478 | 5 of 5 | 23 ms |
| stun.voip.blackberry.com:3478 | 5 of 5 | 42 ms |
| six in Europe (Nextcloud, sipgate, Framasoft, 1und1, T-Online) | 5 of 5 | 144-176 ms |
| `https://1.1.1.1/cdn-cgi/trace`, and at 1.0.0.1 | 5 of 5 | 36-39 ms (a new connection each) |
| stun.ekiga.net; three whose names no longer exist | none | |

- **All fourteen that answered said the same address.**
- STUN is one packet each way and is not vouched for: whoever carries
  the packets can write the answer. The HTTPS page is vouched for as
  any page is, comes from addresses the service already asks its DNS
  questions of, and needs no name looked up. It also says which of
  Cloudflare's sites answered, which is a rough "where".
- No STUN server answers at an address we already hold: each needs
  its name looked up first (Cloudflare's gave one address, Google's
  one, Twilio's one).

**Then Windows Defender stopped the shell.** At 19:31:18 it reported
`Behavior:Win32/PFAppMultiStepRem.A`, severe, "executes commands from
an attacker", on Git's `bash.exe`, and removed the process. That shell
was this session's own: the assistant's commands run in it. What it
had just run, in the two commands before: a Python script sending STUN
packets to fifteen servers, then to port 3478 of three resolvers'
addresses, and `curl` fetching "what is my address" pages by bare IP
address. Nothing was fetched and run; no attacker was involved. But
the pattern is one malware has too: a shell starts a script, the
script finds out the computer's public address from several places.
The guard judged the behaviour, and the behaviour was as it saw it.

**What it means for the signal**, which is not built: the service
would do the same thing, as SYSTEM, from a program nobody has signed.
Which step set the guard off is not known (it names a chain, not a
step). Before the service asks anyone for its address, that should be
known: tried in the virtual machine, with Defender on, in the form the
service would do it (one request, from a service, not a script
spraying fifteen servers).

## An earlier search is checked, not thrown away; and the address we are seen by is asked (2026-11-30)

### Checking (owner: "can we use the old results to validate our current position for error?")

`locate::check`: the city an earlier search found nearest, and the
three it found next nearest, are timed again, properly. If the nearest
still answers, not far above what it did (twice and 40 ms, the rule
for "moved"), and is still the soonest of the four, the search stands,
with today's date and today's delays for those four. Four cities and
about a fifth of a second, where a search is a dozen or more.

Used wherever a search is old or in doubt and nobody asked outright
for a new one: a Quick connect by timing with a search past its thirty
days, or on a network seen from a new address (below); the map opened;
`smuga locate`. F5 and `smuga locate --again` time everything, as
asked. If the check fails, a search is made as if there had been none.

### The address we are seen by (`service/src/wan.rs`)

At a Quick connect on a network whose city is known, the service asks
which address the internet sees it by, and compares with what it kept
for that network. Changed: what is kept for the city is put in doubt,
which with `find_city=timing` means the check above, and otherwise
that Nord is asked. `wan_check=0` in `data\options` turns it off.

- **Asked of**: Cloudflare's page at 1.1.1.1, then at 1.0.0.1, by
  HTTPS (addresses we already ask our own DNS questions of; no name
  looked up; the answer vouched for). Only if neither answers: STUN
  to Cloudflare's server and Google's, and only an address both say.
- **Kept**: never the address. A salted mark of its first three
  numbers, so that a new address in the same block is no change.
- **Costs**: one HTTPS request, about 40 ms, before such a connection.
  It is one more thing sent outside the tunnel before it is up, to a
  party that then knows this address is about to do something.
- **Windows' guard**: experiment 022's README, added today. In the
  form the service uses, nothing was reported.

Tests: service 63, set-up 4, command line 9, tray 10. Service
1,168,384 bytes. **Built, not installed. The asking itself has been
run only in the virtual machine, by the lab program; the service's own
copy of it has not been run at all** (running it from a shell here is
what the guard objected to).

### What there is to bundle in place of a resolver of our own

Read from each project's own pages by a research pass (2026-11-30; to
be checked before any of it is repeated as fact):

| | Language, size for Windows | Asks several | Checks DNSSEC itself | Pads | Listens for management | Advisories lately |
|---|---|---|---|---|---|---|
| dnscrypt-proxy | Go, 5 MB | by speed, by name | no | no | off by default | none published |
| AdGuard dnsproxy | Go, 5 MB | in parallel, fastest, spare | no (asks for the records only) | not found | no | five in 2026 |
| AdGuard Home | Go, 11 MB | as above | no | not found | a web page on every address, port 3000 then 80 | three in 2026, one critical |
| RouteDNS | Go, 26 MB | every way, by name | yes | yes | only if asked | none published |
| Technitium | C#, needs .NET, 6 MB | at once, by speed | yes | not found | web console and API, port 5380 | several |
| Unbound | C, 29 MB | TLS only to others | yes | yes | localhost | 43 in 2026 |
| Acrylic | Delphi, 0.8 MB | at once | not found | not found | no | not found |
| YogaDNS | closed, 8 MB | pools, by name | yes | not found | not found | not found |
| smartdns-rs | Rust, 3.7 MB | fastest address | not found | not found | not found | says "not for production" |

(Stubby speaks TLS only and was last released in 2022; Knot Resolver,
dnsdist and pymumu's smartdns have no Windows build; cloudflared's
resolver was removed in 2026; hickory ships no program. "DNSMonster"
watches DNS traffic and resolves nothing.)

**What none of them does**, by their own pages: say which program on
a Windows computer may ask (they bind to an address, or allow by IP);
tie what they keep and whom they ask to a tunnel going up and down.
Several open a port for managing them, or look up their own resolvers'
names in the clear, unless told not to.

**What some do and a pass-through of ours would not**: check DNSSEC
themselves (RouteDNS, Technitium, Unbound); pad (RouteDNS, Unbound);
DoT, DoQ, DNSCrypt; choose by speed or by name.

The owner's question, "why ours would be better": it would not be a
better resolver. It would be smaller by a factor of ten to a hundred,
have nothing listening but its one port, open only to Windows' DNS
client, and speak only through the tunnel while there is one; and it
would be ours to keep that way. If what is wanted is what RouteDNS
does (ask several, check DNSSEC, pad), then RouteDNS run behind the
same lock is the honest alternative: 26 MB of Go, and somebody else's
to keep right. Not decided.

### Installed as fce28d7

2026-11-30, by `smuga-setup.exe install` (its own elevation). The four
installed files match the build by SHA-256; the service runs; not
connected. Nothing of the build has yet been tried on a connection.

### Taking somebody's resolver and cutting it down, and WinHTTP under it

The owner (2026-11-30): "can we take an option but vendor/patch/carve
out pieces to reduce size? ... could any of them be built around
winhttp so it's not as large a binary? or is that not wise?" Read from
the projects' own sources this day; no size below is measured, because
measuring means fetching crates, which has not been asked for.

**Where the size of the others comes from.** Three things: the
language's own runtime (a Go program starts at a megabyte or two before
it does anything: from memory, not measured here); their own TLS, HTTP/2 and QUIC, since none of them
uses the system's; and what they can do besides. RouteDNS's list of
what it is built from shows the third plainly: quic-go, a DTLS
library, a Lua interpreter, a Redis client, a reader for MaxMind's
databases, Oblivious DoH with its own cryptography. It has build tags
for leaving out Lua (`nolua`) and Redis (`noredis`), and none for QUIC
or DTLS; those would be a patch of ours to carry.

**Cutting a Go one down** (dnscrypt-proxy, dnsproxy, RouteDNS): the
runtime stays, the TLS stays (Go's own; putting WinHTTP under Go means
writing its HTTP transport over again by raw calls to the DLL), and we would keep a fork in a second language with a second
toolchain to fetch, pin and audit. How much comes off is a guess until one is built; the runtime and the
TLS are a floor. Not wise for what it buys.

**hickory (Rust), in pieces.** As of 0.26 it is split so that this is
possible without a fork: `hickory-proto` is the messages alone (no
network, no async runtime), and `hickory-net` holds a DNSSEC validator,
`DnssecDnsHandle<H>`, that wraps anything implementing its `DnsHandle`
trait: a thing that takes a question and gives back answers. Its own
HTTPS is a feature (`https-ring`: rustls, h2) that can be left off. So
the shape "their validator, our WinHTTP session underneath" is one
trait to implement. What it would add to the winhttp build: `ring`
(for the signatures: the winhttp build has none today, it comes only
with rustls), `time`, the futures crates, and hickory's two. The
validator carries limits against the 2024 attacks on validators (its
NSEC3 iteration limits are in the source). tokio is already in the
service for libtelio. NLnet Labs' `domain` has a validator too, behind
a feature named `unstable-validator`, and needs ring or OpenSSL.

**A validator of our own over Windows' cryptography** would add no
crate at all, and is the one thing here that should not be done: the
widely used validators were all caught by the same two flaws in 2024 (KeyTrap,
CVE-2023-50387, and the NSEC3 one, CVE-2023-50868), and those were
written by people who do nothing else. (Whether Windows' CNG verifies
Ed25519 was looked for and not found documented; RSA and the P-256 and
P-384 curves it does.)

**Is WinHTTP under a resolver wise?** For DoH, yes, and it is already
there: `shared/http.rs` keeps a session, a later question costs one
round trip (measured), HTTP/3 comes by a flag. What it costs: Windows
decides whom to trust (its root store, so a root that an antivirus or
an employer installed is believed, unless we also check the server's
key ourselves, which WinHTTP allows); it drops an idle connection
after one to two minutes (measured) and has no 0-RTT; it is HTTP only,
so no DoT and no DoQ; and how it packs requests into the connection is
not ours to shape. Padding is not lost by it: RFC 8467 pads the DNS
message itself, which is ours to write.

**So the choices, smallest first:**

1. Windows' client, as now. Nothing added. Asks one resolver, the next
   on silence. No counts, no racing, nothing checked here.
2. Our pass-through over WinHTTP, messages forwarded as bytes: asks
   two or three at once, compares, pads, counts, keeps what TTLs
   allow. Trusts the resolvers' own DNSSEC checking (two operators
   both saying "checked" is the quorum). Expected size: of the order
   of what the timing search cost (26 KB before trimming).
3. 2, with hickory's validator on top: checks signatures here. Adds
   ring and hickory's two crates; size unmeasured.
4. RouteDNS, built with `nolua noredis`, as a fifth program behind the
   lock: everything, at some 20 MB of Go that is not ours.

Not decided.

### Other ways to learn the address we are seen by

The owner (2026-11-30): "Also STUN, are there any other ways to get
WAN IP or is that also OPSEC?" What each tells whom:

| Way | Who learns something | What it is worth |
|---|---|---|
| Cloudflare's page by HTTPS (what the service does first) | Cloudflare: that this address asked. The network: a TLS connection to 1.1.1.1, as DNS over HTTPS makes | vouched for by TLS |
| STUN (the spare) | the STUN operator: this address. The network: a STUN packet in the clear, as any video call makes | nothing vouches for it, hence two operators |
| The router: NAT-PMP or PCP (one packet to the gateway, port 5351), or UPnP | nobody outside the local network | only what the router knows: its own outer address, which behind a carrier's NAT is not the public one. Many routers have it off |
| A DNS name that answers with the asker's address | the resolver and the name's owner | gives the resolver's address unless the name's own server is asked directly, in the clear |
| An IPv6 address on the adapter | nobody; it is read, not asked | its first half names the network, where there is IPv6 at all |
| The first routers on the way out (a packet made to expire two or three steps away) | the provider's own routers, which carry everything anyway | not our address, but a mark of whose network we are on; changes with the provider, not with the address |
| Nord's own API | Nord, who learns the address at the connection anyway. The network: Nord's name, before the tunnel | what the kill switch exists to avoid showing |

For what the service wants (has this network's place in the world
changed), the router's answer and the first routers out are signals
that tell nobody outside anything. Neither is built or measured.

### What experiment 023 found, and what it leaves for here

2026-11-30. The pass-through (choice 2) and hickory's validator over it
(choice 3) were built and run: `experiments/023-own-resolver/README.md`
has the sizes (296 KB; 559 KB more for checking), the speeds, the
supply-chain checks (cackle among them) and what Windows' DNS Client
made of it in the virtual machine. Neither is in the service.

Found on the way, about this experiment's own code:

- **Our HTTPS requests give their name as "smuga".** `shared/http.rs`
  opens its session with `WinHttpOpen("smuga", ...)`, and Microsoft's
  documentation of that call says the string is sent as the
  `User-Agent` of every request. Inside TLS, so only the server reads
  it: Nord's API, and Cloudflare when the address is asked. It tells
  Cloudflare which program is asking, which nothing needs. Not yet
  seen on the wire (the page at Cloudflare echoes it, and could be
  asked in the virtual machine). Not changed.
- **Edition.** Every crate of ours is on the 2021 edition, with a
  compiler of October 2026 (1.101 nightly); 2024 has been there since
  1.85. Experiment 023's crate is on 2024 and includes `shared/http.rs`
  as it is: it compiles, with one kind of warning (operations inside
  an `unsafe fn` wanting an `unsafe` block of their own). Moving this
  experiment over is mostly that, by `cargo fix --edition`; a change
  of its own, with the tests after.
- **The address by HTTPS is not better than STUN in every way.**
  Better: the answer is vouched for, so one source is enough; and what
  the network sees is a TLS connection to 1.1.1.1, as DNS over HTTPS
  makes. Not better: a new connection costs three round trips where
  STUN costs one (the same once a connection is kept); it is one
  operator, where STUN has many; and the request says more of us (the
  name above, and how this Windows speaks TLS).
- **Whether the address is needed at all.** What `choose()` asks is
  whether the network's place in the world is what it was when the
  search was made. The first public router on the way out answers
  that, on the network tried, without asking anyone outside
  (experiment 023, "Signs of the network"). Not built.

What a resolver of ours would have to keep to, so as not to be a
lesser copy of one. For a forwarder, which is what it is (it asks
resolvers; it does not walk from the root as Unbound does):

| | RFC | In experiment 023 |
|---|---|---|
| The message format, and its clarifications | 1034, 1035, 2181 | read as far as a pass-through needs |
| Guidelines for exactly this, a DNS proxy | 5625 | followed in part: passes unknown records and flags, does not cut answers |
| Unknown kinds of record carried untouched | 3597 | yes, by construction |
| EDNS | 6891 | the asker's kept; ours added and removed |
| TCP beside UDP | 7766 | yes, since the first run failed without it |
| DNS over HTTPS | 8484 | yes (POST, number zero) |
| Padding | 7830, 8467 | questions padded to 128; Cloudflare then pads its answers to 468 |
| Keeping "no such name" | 2308 | yes, five minutes at most |
| Names never to be sent out | 6761, 6762, 7686, 8375, 6303 | **no**: seen leaking in the run |
| DNSSEC | 4033 to 4035, 5155, 6840, 9276 | hickory's, with its limits against the 2024 attacks |
| The asker's subnet never passed on | 7871 | never added; an asker's own is not yet removed |
| "ANY" answered short | 8482 | no |
| Serving a kept answer when nobody answers | 8767 | no |
| Why a resolver refused (extended errors) | 8914 | passed on, not read |
| HTTPS and SVCB records | 9460 | carried like any other |
| Not ours to do: QNAME minimisation (9156), aggressive use of NSEC (8198), cookies (7873) | | a forwarder over TLS has no use for them |

Against what to measure it: not Unbound walking from the root, which
is another job, but Unbound told to forward, dnscrypt-proxy, and
Windows' own client with DNS over HTTPS, all in the virtual machine,
the same questions, the same broken zones, and a resolver of our
making that answers wrongly on purpose. Not done; fetching those
programs has not been asked for.

**Since then (2026-12-02; the table is as written on 2026-11-30).** In
experiment 023, not yet here: names never to be sent out are answered
there as missing (6761 and the rest, and `wpad`); "ANY" is declined
there and nobody asked (8482, 4.1); a kept answer is served for up to a
day past its time when nobody answers (8767); nothing of the asker's
EDNS goes on, its subnet included (7871): questions leave with our own
record only; and it gives reasons of its own (8914: 3 stale, 15
blocked, 21 not supported). Measured beside Unbound and dnscrypt-proxy
in the virtual machine (023's README, "Beside Unbound and
dnscrypt-proxy"). Still not done: a resolver that answers wrongly on
purpose, over HTTPS.

### The first public router as the sign of a move; our name to Nord alone; edition 2024

2026-11-30, after experiment 023. **Built, tests pass (66 in the
service), not installed, none of it tried on a connection.** The
service is 1,177,088 bytes (8,704 more).

- **`wan.rs` asks the routers first.** The first router on the way out
  that has a public address (five packets made to die 1 to 5 routers
  away, all at once; whichever routers they die at say so) is compared
  with those this network was seen through before, up to four of them,
  kept as salted marks. The same: nothing else is asked. Another: the
  earlier search is checked, as a changed address had it checked. Only
  where no router answers is Cloudflare's page asked, then STUN, as
  before. `wan_check=routers` never asks anyone outside;
  `wan_check=0` is all of it off. Tried on this network by the
  ignored test: a public router answered in 7 to 79 ms, the same one
  each time (the longer times are the 60 ms allowed for a nearer
  router that had not yet answered). When a search is found not to
  hold, what the network was known by is forgotten with it
  (`wan::forget`), so that the routers of where it was are not taken
  for where it is.
- **Who is told what**, for each way of knowing:

  | | Who learns something | What they learn |
  |---|---|---|
  | The routers on the way out | the provider's own routers; whoever watches the local network sees five pings that look like `tracert` | nothing they did not carry already |
  | Cloudflare's page | Cloudflare; the local network sees TLS to 1.1.1.1 | our address, the time, and how this Windows speaks TLS (no longer our name) |
  | STUN | Cloudflare and Google; the local network reads the question and the answer | our address and the time |

- **Our name goes to Nord's API and nobody else.** The session has no
  name; `User-Agent: smuga` is added to a request whose authority is
  pinned, which is Nord's API. Seen on the wire in the virtual
  machine (experiment 023, `resolvelab agent`): none to anyone,
  `smuga` to the pinned. Nord's API has always been told and might
  turn away a request with no name; that request has not been made
  since the change.
- **The DNS menu shows which choice is in force**: that row has the
  tick, no shield, and does nothing when clicked; the others have the
  shield (owner: "can't tell which items are selected"). Not seen
  drawn; the owner's to look at.
- **Edition 2024** (commit af19f77): the workspace, with cargo's
  resolver 3. The earlier experiments (007 to 020) are records of
  what was run and stay as they were.

What was answered beside, for the record:

- **`ring` or `aws-lc-rs`** under hickory's validator: hickory offers
  both. `aws-lc-rs` is Amazon's library in C, larger, with more
  algorithms and a FIPS build; this project's `deny.toml` refuses
  `aws-lc-sys` so as not to carry a second cryptography library. Not
  measured.
- **`ring`'s curve tables** (172 KiB) go only if the checking of
  signatures is done by Windows' own cryptography instead, which
  needs a change inside hickory; or if the commonest kind of signature
  (ECDSA P-256, which Cloudflare signs every zone it hosts with) is
  left unchecked, which would make the validator pointless.
- **International names** (`xn--`): resolvers everywhere treat them as
  names like any other, and so does this. Whether a name that looks
  like another is shown as such is the browser's business. Refusing
  them all would break every site in a script that is not Latin.
  Counted in experiment 023; nothing else is done.
- **How much to keep**: an answer is 60 to 500 bytes, so 2,048 of them
  are under a megabyte. What limits it is not memory: it is that
  every entry is a name somebody here looked up, held in a SYSTEM
  process, and that nothing is kept past an hour anyway.
- **Asking ahead of need**: asking again shortly before an answer runs
  out, if it was used lately (Unbound's "prefetch"); serving an answer
  past its time while asking again (RFC 8767); learning what is asked
  at what hour and asking it beforehand (Knot's "predict"). Each
  makes the next answer faster by asking questions nobody put. The
  cost is that a resolver then sees a name asked for at times when
  nobody at this computer wanted it: the first only for a name in
  use, the last for habits, on a schedule, with nobody there. For
  this program: the second only, when nobody answers; the rest not.

### Installed as 7240df2

2026-12-01 early, by `smuga-setup.exe install` (its own elevation; it
waited some while at its prompt). The four installed files match the
build by SHA-256; the service runs; not connected. Not yet tried on a
connection, and so still owed: the first public router as the sign
that a network has moved, our name at Nord's API and at nobody else's,
and the owner's look at the DNS menu (the tick on the choice in force,
the shield on the others).

### An advisory against the curve library, and what it does not touch (2026-12-01)

`./check.sh` began to fail today, with nothing of ours changed:
RUSTSEC-2026-0620, published since the last run. `curve25519-dalek`
up to 5.0.0 can multiply wrongly in its AVX-512 code; in our 4.1.3
that code is built in by a nightly compiler (ours is one) and picked
at run time on a processor that has it.

Not affected, twice over, and neither by luck of the day:

- `harness/.cargo/config.toml` has set
  `curve25519_dalek_backend="serial"` since 2026-11-28 (commit
  152b8e7; so that the code that runs does not depend on the processor
  or the compiler's channel). That is the advisory's own workaround for
  4.0.0 to 4.1.3. The AVX-512 code is not in the programs.
- The one use here is WireGuard's key agreement (x25519), which the
  advisory says is not affected on any setting.

Written into `harness/deny.toml` with its reason, to come out when the
lock file has 5.1.0 or later (x25519-dalek 2.0.1 asks for 4.x, so
that is not a one-line update). `check.sh programs` now passes
`cargo audit` the advisories `deny.toml` lists as decided, so that the
decision is in one place: the one advisory decided before today is in
the own-TLS build only, not in the programs that are audited, so the
audit of the programs had never needed telling. Both checks pass again; the programs
are byte for byte the installed ones (nothing was rebuilt).

Experiment 024 (Windows' own cryptography under a DNSSEC validator)
would use the multiplication the advisory is about, for Ed25519, and
so refuses to compile without the setting.

## 2026-12-04: the hold's permit for the service, narrowed

The owner: "narrowing ... test as needed" and, of a newly found address
for Nord's API, "is there pareto optimal considering security AND
usability?"

- **Before:** the hold (the rules from the moment of asking to connect,
  before any tunnel) let this program reach anything. Experiment 026,
  in the virtual machine, saw DoH over HTTP/2 and DoQ leave by it.
- **The rule now** (`worker::hold_policy`, `wfp::Policy::narrow_apps`):
  - this program only, outbound, by TCP to port 443, at the addresses it
    reaches Nord's API by (`net::api_reach`: kept, built in, and the
    seven resolvers of `http::lookup_resolvers`);
  - one filter, the addresses as alternatives.
- **Widening, for usability:** a lookup that finds the API elsewhere
  while the hold stands adds those addresses by the same narrow means
  (`wfp::widen`):
  - at most 8 while one set of rules is in force;
  - counted in `missing`, so that one cannot stand in for a removed
    rule;
  - removed with the rest.

  Nothing is lost to security: the addresses come from our own pinned
  lookups, and the connection still has to show Nord's name and
  authority.
- **The proof:** 026's `scripts/vm-narrowing-lab.ps1`, run with this
  `wfp.rs` compiled unchanged (`026-doq/kslab`). Every one of 32 probes
  was as it should be:
  - the old hold let through seven things the narrowed one stops:
    other addresses by TCP 443, port 80, DoQ and QUIC;
  - the narrowed hold reached the API and the resolvers;
  - widening opened exactly the address added.

  On the way, a UDP datagram is "sent" even when the rules drop it, so
  UDP probes are judged by Windows' own audit of its filtering. The
  product's tests pass (67, 4, 10, 11).

## 2026-12-04: strict DNS, port 853 blocked as port 53 is

The owner chose "Strict" for programs that bring their own DNS.

- **The rule** (`wfp::Policy::strict_dns`, on in the hold and in the
  engaged rules): DNS over TLS and over QUIC, port 853, TCP and UDP, is
  blocked as port 53 is. That means every adapter, the tunnel's too,
  and every program; only loopback is let through.
- **Programs that bring their own DNS** fall back to Windows' resolver,
  or fail where it can be seen. Nothing is rerouted: Windows has no
  address translation for its own traffic without a kernel driver (see
  `docs/dev/design/resolver-of-our-own.md`).
- **The proof:** 026's `scripts/vm-strict-dns-lab.ps1`, with this
  `wfp.rs` compiled unchanged. The engaged rules were built with the
  guest's own adapter in the tunnel's place and 9.9.9.9 its resolver.
  Every one of 24 probes was as it should be:
  - before the change, DoT and DoQ went through;
  - strict, both were stopped, to the tunnel's resolver and elsewhere,
    by TCP and by UDP;
  - HTTPS through the tunnel and port 53 to the tunnel's resolver still
    went through;
  - port 53 elsewhere stayed blocked.

  It costs 8 more rules (33 to 41). The product's tests pass (67, 4, 10,
  11).


### Installed as 8e95c89 (2026-12-05)

`smuga-setup.exe install` (started unelevated; its own prompt), with
the owner's word ("install it once the build passes, no connecting").
Before: not connected, kill switch off, no saved request to connect
(Disconnect clears it), no tunnel adapter, so the restart could not
connect or hold anything. Changed: the service (experiment 028's
remedy for error 1021) and the tray (the import from `710b5b9`); the
set-up program, the command-line program and `wireguard.dll` are
byte for byte as before. After: the five installed files match the
build by SHA-256, the service and the tray run, status "Not
connected", kill switch off. Checks before: `./check.sh` passes,
strings clean. **Not yet tried on a connection**; the owner decides
when.

Seen before installing, not changed: `smuga status` went on showing
the last message of the failed attempts ("Internet is paused and I
keep trying; Disconnect to stop") after Disconnect, since Disconnect
does not clear the last message. A restart of the service clears it.
To fix with the next change.

### Installed as c9ea4c7 (2026-12-05)

The stale message above, fixed at the owner's word ("fix the stale
note too in this build"): Disconnect now leaves in status only a
message about the computer or the program (the installation needs
attention; Nord's API changed its authority), under its older number
so no tray shows it again, and otherwise none. Unit test
`worker::tests::disconnect_takes_away_what_was_said_of_the_connection_only`;
it fails with the one line removed.

Built after the commit, so the service is stamped `c9ea4c7` (a first
build, before the commit, would have been stamped `978ecd1`, and was
not installed). `smuga-setup.exe install`, not connected before or
after. Only the service changed; the tray, set-up program,
command-line program and `wireguard.dll` are byte for byte as
installed at 8e95c89. The five installed files match the build by
SHA-256; service and tray run; status "Not connected", kill switch
off; no `smuga` adapter. `./check.sh` passes, import lists as
recorded; strings clean. Still **not tried on a connection**: the
1021 remedy of 028 and this fix wait for the owner's word.

A message about a connection also stays while a later attempt
succeeds (for example "Not connected yet ... I keep trying" while
Connected), since nothing but Disconnect clears it now. Not changed:
left for the owner to decide.

#### First connection on c9ea4c7

The owner connected from the tray (2026-12-05 12:47 UTC: fastest
server, then the kill switch, the DNS of `data\options`). Experiment
028's remedy ran once, as its log line says, and the connection came
up at the first attempt; details in 028. `smuga status`: connected,
kill switch on, DNS over HTTPS only, port 53 shut, DNSSEC refusing a
forged answer.

Its note was stale in another way: "there is no copy of Nord's own
list yet", left from a timing at 11:03, while the log shows the list
renewed through the tunnel at 12:47:20. A message about the list,
not the connection; Disconnect now clears it (seen so on the owner's
computer, after the owner's Disconnect).

Fixed for the next build, at the owner's word ("Clear the stale list
note too in the next build"): a fetch that puts Nord's list on disk,
through the tunnel or by `smuga locate --fetch-list`, sets
`store::RENEWED` and wakes the worker, which withdraws that message if
it is still the one shown (`worker::withdraw`, the lasting message, if
any, back in its place). Unit test
`worker::tests::the_list_coming_withdraws_the_message_that_it_had_not`;
it fails with the withdrawing removed. Not built for release or
installed yet.

## 2026-12-07: libtelio v8.1.2 read; `url` 2.5.9 taken; two advisories against `serde_json` set aside

**libtelio v8.1.1 to v8.1.2** (last commit 2026-12-02): five commits,
eleven files, read whole. No line of source changed in any crate. What
changed: the version number; `smoltcp` 0.12 to 0.14; Nord's fork of
hickory, v3.0.3 to v3.0.5, which `telio-dns` alone asks for; the lock
file; one advisory more set aside in their `deny.toml`; changelog
notes. Nothing under the eight crates we build from (`telio-wg`, `-pq`,
`-sockets`, `-task`, `-crypto`, `-model`, `-utils`, `-pinger`). What we
compile is the same from either tag, so we stay on v8.1.1
(`crates/updates-seen.txt`).

The advisories their release note names, and where each stands for us:

| Advisory | Crate | Theirs | Ours |
|---|---|---|---|
| RUSTSEC-2026-0592 | `url` | to 2.5.9 | in the own-TLS build only; taken, below |
| RUSTSEC-2026-0620 | `curve25519-dalek` | set aside ("we build on stable") | set aside since 2026-12-01: we build on a nightly, and force the plain backend, which is the advisory's own way round it |
| RUSTSEC-2026-0582 | `heapless` | to 0.9.4, with `smoltcp` | not in our lock file |
| RUSTSEC-2026-0486 | `rustix` | to 1.1.6 | not in our lock file |
| RUSTSEC-2026-0491, -0119 | `hickory-proto` | their fork's newer tag | not in our lock file |

**`url` 2.5.8 to 2.5.9**, by decision 0011.

- *Needed?* Only the own-TLS build has the crate (`reqwest` and
  `tower-http` ask for it); our code does not call `Url::origin()`. So
  not urgent, and the 14 days apply: published 2026-11-20, taken
  2026-12-07.
- *The difference*, every changed line outside `tests/`
  (`cargo vet diff url 2.5.8 2.5.9 --mode local`). The fix: the origin
  of a `blob:` URL is taken from the URL inside it only when that is
  `http`, `https` or `file`, so `Url::origin()` no longer calls itself
  without limit. Besides the fix: `^` is now percent-encoded in paths;
  a `file:` URL with a host and a drive-letter path keeps its host; a
  backslash after a port is refused unless the scheme is a special one;
  the search for the slash before a `..` looks in the path only
  (parsing was quadratic); two rewrites that change no meaning;
  documentation. No build script, no `unsafe`, nothing of files,
  network, processes or environment, no new dependency.
- *What it pulls in*: `form_urlencoded` 1.2.2 to 1.2.3, read whole:
  `Serializer::for_suffix` sets a start position beyond the target's
  length to that length, where it used to panic. Nothing else moved:
  the lock file differs in those two crates' four lines, and their
  checksums are the ones in libtelio v8.1.2's own lock file.
- *Written down*: `crates/supply-chain/audits.toml`, two entries.
- *Tests and a real run*: the service's tests on its own HTTP and TLS
  (`scripts/build.sh test-own-tls`, new: `test` runs the WinHTTP build
  only), 62 passed; and `net::tests::live_a_server_is_confirmed_by_number`
  on that build, against Nord's API, passed. That test had never run on
  that build: it stopped inside `reqwest` for want of a cryptography
  provider, which the service names at its start and the test did not.
  The other live tests have not been run on that build. A release
  build of the own-TLS programs was not made.

The line for RUSTSEC-2026-0592 is out of `crates/deny.toml`.

**RUSTSEC-2026-0649 and -0650, `serde_json` 1.0.151**, published
2026-12-07; from then the checks failed on every push. 0649: a
`RawValue` read out of a `Map` is not checked to be one JSON value.
0650: input that names serde_json's private key for a `RawValue` gets
past the limit on nesting and can overflow the stack.

- Both are in the code for `RawValue`. In 1.0.151 every line that names
  that key is behind `#[cfg(feature = "raw_value")]` (`src/de.rs`,
  `src/value/de.rs`).
- No build of ours has the feature: `cargo tree -e features -i
  serde_json` gives `default` and `std`, for the own-TLS build and the
  WinHTTP one. Our code reads JSON into types of its own, never into
  `Value` or `RawValue`.
- So the installed programs do not hold the code, and by decision 0011
  the fixed version (1.0.157, published 2026-12-07) waits its 14 days,
  to 2026-12-21. The two are set aside in `crates/deny.toml` with that
  reason.
- `scripts/check.sh deps` now fails if anything in the tree asks
  serde_json for `raw_value`. Tried: with the feature asked for in the
  command line program's manifest it failed, naming the two advisories;
  without, it passes.

**Seen and not looked into:** `pin-project-lite` 0.2.16, 0.2.17 (ours)
and 0.2.18 are withdrawn at crates.io, with no reason given there;
0.2.19 is of 2026-12-02. `cargo deny` warns and does not fail.

## 2026-12-21: libtelio v8.1.3 taken

**libtelio v8.1.1 to v8.1.3** (commit `13aad06e`, last commit
2026-12-14; eight commits since v8.1.2). Fetched by commit beside the
old tree, and the two compared file by file. In the eight crates we
build from, three files differ, read whole:

- `telio-pq/src/entity.rs` (171 lines added, 35 removed).
  `maybe_restart` does one thing more. It already began the exchange
  again when the last keys were older than 180 s. Now, before that, it
  asks for a renewal that is overdue: not done within 98 s of the last
  (the 90 s between renewals and the 8 s between tries), asked for
  once for each set of keys. `restart_rotation`, which began the
  renewing task again on a change of network, is gone.
- `telio-pq/src/conn.rs` (59 added, 1 removed). The renewing task
  wakes for that request as well as for its timer; after a renewal it
  starts the timer anew and drops a request that came meanwhile.
- `telio-model/src/mesh.rs` (3 added). `ExitNode` gains
  `supported_ciphers`.

About 140 of the 233 added lines are tests. Nothing of the kinds
decision 0011 names: no build script, no `unsafe`, nothing of files,
processes or environment, no new dependency. No packet and no
cryptography is changed: only when a renewal is asked for.

**Why**, from the code: the timer that asks for a renewal counts the
time a computer sleeps by looking at such a clock at most a minute
apart (`telio-utils`, `CHECK_PERIOD`), so after a wake it can be up to
60 s late. That is enough to carry keys that were about to be renewed
past 180 s, and then the exchange was begun again for nothing.

**For us.** The service calls `maybe_restart` every ten seconds while
the exchange runs (`client.rs`), so the request is made with no change
of ours: our code compiles as it was. It never called
`restart_rotation` and builds no `ExitNode`. A sleep that leaves the
keys older than 180 s goes as before: the exchange is begun again.

**Outside what we build** (`telio-core`): it no longer begins the
renewing task again when the network changes; and a second request to
connect to the server a post-quantum connection is already being made
to is passed over, because several handshakes in a short time are
refused by the server. Our glue stops and starts the exchange at every
request to connect (`client.rs`). Whether the worker can ask twice for
one server that quickly: to be looked at.

**Their lock file** moves `serde_json` to 1.0.157, which ours has, with
the same checksum. Ours did not move.

**What was run**, on the new tree:

- `scripts/slim.py apply`: all 32 rules of `crates/rules.toml` found
  their text exactly once (24 in libtelio, 8 in NepTUN).
- The tests of the four programs (`scripts/build.sh test`: 98, 10, 25
  and 14 passed) and the service's on its own HTTP and TLS (89 passed).
- `scripts/check.sh`, whole: passes. What each program can ask Windows
  for is as recorded (the service: 258).
- Release builds of both kinds. The WinHTTP service is 1,214,464 bytes,
  1,536 more than the build of 2026-12-14, which was of the same source
  of ours on v8.1.1. The other three programs are the length they were.

**Not done:**

- libtelio's seven new tests were not run. They need crates we do not
  have (`mockall`, `proptest`), and so libtelio's own workspace.
- No connection has been made on this build, and a renewal after a
  sleep has not been seen. That takes a real key, so not the test
  machine.
- Installed nowhere.

**Decision 0011** speaks of crate versions and their 14 days. This is a
tag of Nord's repository, taken seven days after its last commit, on
our decision of 2026-12-21, with every changed line of what we compile
read. The one real run its rule 2 asks for is owed (above).

`crates/updates-seen.txt` loses its line for v8.1.2, which is behind us
now.

## 2026-12-29: which version of the exchange is asked for is a setting

`telio-pq` holds two versions of the post-quantum exchange, and we
asked for libtelio's default, 1. Nord's own Windows app asks for 2 from
its 8.18.0 (`docs/dev/nord-compare.md`, where the two are set side by
side). Now `post_quantum_version=2` in `data\options` (set by `smuga
option`, like the others) has the service ask for version 2. As it
comes, it is 1, and that is said by us (`client.rs`,
`exchange_version`), not left to libtelio's default.

**Why 1 as it comes.** Version 1 is what has been seen to work.
`telio-pq` does not fall back from one version to the other: it asks
again in the same one. The worker asks for the exchange on the first
attempt and makes the next without it, so with a server that did not
answer version 2 every connection would wait out its first attempt and
then be made with no exchange at all.

**What changed**: the setting's name and its two values
(`shared/settings.rs`); the version given to `telio-pq` when the
adapter is made (`net.rs`, `client.rs`), so a change takes hold at the
next connection; and the log's line for keys agreed now says the
version ("exchange version 1").

**Not done:** no connection has been made with version 2. Like the
real run owed for v8.1.3 (above), that takes a real key.
