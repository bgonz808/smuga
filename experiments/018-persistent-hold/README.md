# Experiment 018: rules that outlive the service

Status: installed and run on the owner's machine 2026-11-26. The kill
and resume case is measured (see Result); the other planned checks are
not run.

## Question

With the kill switch on, does the internet stay closed when the
service dies, and does the service pick up where it left off when
Windows starts it again?

Experiments 016 and 017 used a dynamic firewall session: Windows
deletes the rules the moment the process ends, so a crash opened the
internet. Experiment 015 measured, in a virtual machine, that
persistent filters keep blocking after their process exits and from the
start of the filtering service at boot.

## What changed from experiment 017

The harness is 017's (service, tray, pipe protocol unchanged). It
installs over 017 under the same service name.

| Part | 017 | 018 |
|---|---|---|
| Firewall session | Dynamic | Ordinary; every filter and the sublayer are persistent |
| Marking | Sublayer GUID only | A provider named "smuga" (GUID ending `0018`) on the sublayer and every filter; filter names start "smuga:" |
| Installing rules | Add | One transaction: delete everything carrying our provider, then add. Rules left by a dead run are replaced with no moment in between |
| Releasing | Process end | Deliberate: Disconnect, kill switch off, or an orderly stop. Not on a panic |
| The request in force | In memory | Also written to `data\secret\intent` (administrators and SYSTEM only), removed on Disconnect and on an orderly stop |
| Service start | Idle | Looks for rules of ours. With a saved request and the kill switch on: keeps holding and connects again. Otherwise removes them |
| Worker thread panics | Service stays up, doing nothing | Process ends, rules stay, Windows restarts it |
| Restart after failure | 5 s, 5 s, then never | 5 s, 5 s, then every 30 s |
| Uninstall | Service and folder | Also the rules, sublayer and provider |
| `smuga-service unblock` | | New: removes our rules and the saved request without needing the service |

## What stays open on purpose

- **An orderly stop releases.** Stopping the service, installing over
  it, or shutting Windows down removes the rules and the saved request,
  so the computer starts open and idle as before. Only a run that dies
  (crash, kill, power loss) leaves them. What to do at boot is the
  owner's decision in `docs/dev/decisions/0010-before-login.md`.
- **Power loss while connected** therefore does leave the rules: the
  computer starts with the internet closed until the service is up and
  has connected again.

## If the internet stays blocked

In order:

1. Tray, Disconnect. Works whenever the service is running.
2. `smuga-service.exe unblock` (asks for an administrator). Works
   without the service.
3. `smuga-service.exe uninstall`.

All three remove by provider, not by a remembered list.

## Reproduce

Build as experiment 017 (`harness/`), then `smuga-service.exe install`.

Planned checks, none run yet:

| Check | Expected |
|---|---|
| Connect, switch, disconnect | As 017; log shows the same filter counts |
| Connected, then kill the service from an administrator's terminal: `taskkill /F /FI "SERVICES eq smuga-poc"` | Requests to the internet fail until the service is back; log line `resume: … rules are still in place`; reconnects without being asked |
| Same, kill switch off | Rules absent; reconnects; internet open in between |
| Disconnect after a resume | Internet open; `netsh wfp show filters` shows nothing of ours |
| `unblock` while held with the service stopped | Internet open; service start does not block again |
| Uninstall | No filter, sublayer or provider of ours left |
| Reboot while connected (orderly) | Starts open and idle |

## Result (2026-11-26, owner's machine)

Answer so far: yes. Connected to Uzbekistan with the kill switch on,
the service was killed from an administrator's terminal
(`taskkill /F /FI "SERVICES eq smuga-poc"`), twice.

Second kill, with a probe running beside it (`out/kill-probe.txt`: an
HTTPS request to `1.1.1.1` with a one-second limit and the service's
process id, about once a second):

| Time (UTC) | Service process | Requests |
|---|---|---|
| to 11:05:31.6 | 2328 | Succeed, through the tunnel |
| 11:05:33.0 to 11:05:36.4 | none | 4 of 4 fail |
| 11:05:37.4 to 11:05:42.8 | 2152 (restarted) | 6 of 6 fail |
| from 11:05:44.4 | 2152 | Succeed |

- **No request got out while the service was gone or reconnecting.**
  About 12 seconds from the last success to the next.
- **The service log agrees**: `resume: the last run ended while asked
  to connect to Uzbekistan; 50 of its rules are still in place`, then
  the hold set (41 filters) in one transaction, then connected 6.3 s
  after the process started. It did not need to be asked.
- The probe resolves about one second, on IPv4, to one address. It is
  not a packet capture: a leak shorter than that, on another protocol,
  or of DNS, would not show.
- One request failed at 11:07:12 while connected, with the service
  running; the next succeeded. Not explained; a one-second limit to a
  server in Tashkent is tight.
- Installing the first hold took 386 ms here, against about 15 ms with
  the dynamic session in experiment 017.
- The first install attempt failed: the stopped service still held its
  file. The installer now retries the copy for five seconds.

Not run: Disconnect after a resume leaving nothing behind (checked
elevated), kill switch off, `unblock`, uninstall, power loss, a second
tray message after restart.

## Link detection and post-quantum (built 2026-11-26, not installed)

Two libtelio features that were off, because the service used
libtelio's defaults. Both are now on unless `data\options` (writable by
administrators only) has a line `link_detection=0` or `post_quantum=0`.

| Feature | What changes | Not known yet |
|---|---|---|
| Link detection | libtelio reports the link down after about 15 s of sending with nothing coming back. The service now counts that as "not connected", which starts the 30 s recovery clock sooner | How much sooner than WireGuard's own handshake ageing; whether it reports false downs on an idle tunnel |
| Post-quantum | `connect_vpn_post_quantum` instead of `connect_exit_node`: a second key exchange (Round-3 Kyber768) whose result becomes WireGuard's preshared key, renewed every 90 s by default | Connect time; whether every server accepts it; whether "connected" proves the exchange happened (libtelio has no call to ask) |

Post-quantum is asked for on the first attempt and every other one
after, so a server that does not offer it costs one failed attempt (up
to the 45 s handshake limit) and not the connection. The log's
`connected:` line says `post_quantum=yes` or `no`, meaning what was
asked for on that attempt.

First run of both (2026-11-26, commit 59ded52): Philippines connected
in 4.3 s and a switch to Honduras took 1.6 s, both `post_quantum=yes`
on the first attempt. That is no slower than connects without it
earlier the same day (4.1 s, 1.0 to 1.2 s). libtelio's own log is not
captured, so there is no "keys fetched" line; the evidence that the
exchange happened is in its source: with post-quantum asked for, the
server is not added as a peer until the keys exist
(`wg_controller.rs`, "PQ not ready to insert exit node peer"). Link
detection has not been exercised: no server went silent.

## Measurements with a bound (built 2026-11-26, not installed)

Checked first: is the sample's round trip a measure of the server?
Connected to hn4 (Honduras), an echo to the server's own address
inside the tunnel (`10.5.0.1`) took 40 to 44 ms; the TCP connection to
Nord's resolver through the tunnel took 40 to 46 ms. They agree, so the
resolver is answered at the server and the earlier figures were real.
The near-equal 105 ms and 111 ms for Peru and Uzbekistan are then most
likely servers that are not physically in those countries; not checked.

`service/src/history.rs` keeps one 20-byte record per measurement:
time, server, kind, value, and a flag.

| Kind | What it covers | Round trips |
|---|---|---|
| Load | Nord's own percentage for the server | none of ours |
| Tunnel ping | Echo to the server's address inside the tunnel | 1 |
| Resolver connect | TCP connection to Nord's resolver through the tunnel | 1 |
| Gateway ping | Echo to our own router: our link alone | 1, local |
| Handshake | From asking libtelio to connect until it says connected. Coarse: libtelio looks about once a second | 1 or more |
| API request | One request to Nord's API | several, plus Nord's time |
| Connect, Switch | The whole action as the user sees it | mostly local work |

- **Bounds.** 4,096 records in memory (80 KB), oldest dropped. The file
  (`data\secret\history`, administrators only) is rewritten from memory
  when it reaches twice that, so at most 160 KB. `service.log` is now
  moved to `service.log.1` at start once past 2 MB, replacing the
  previous one.
- **Our own link.** Each sample pings the router first. If it does not
  answer, or takes over 30 ms, the sample's records carry a
  "local link suspect" flag.
- `scripts/history.py` prints the file.
- Nothing reads the history yet: no decision and no drawing is based
  on it.

Not known: whether the router answers the service's echo while the
rules are in place (the service's program is permitted, but this path
has not run).

## Menu columns and condensed names (tray, 2026-11-26)

- Columns: one if the list fits three quarters of the screen height,
  otherwise the fewest that fit, filled evenly. Seen on the owner's
  machine: Americas in one column, 55 US cities as 28 and 27.
- Condensing: in a menu that is split into columns, we draw the rows.
  Each column is as wide as its third-longest name, or 80% of its
  longest if that is more; longer names are drawn in the same font with
  narrower characters. Built and started, not yet seen by anyone.
  Single-column menus are untouched and keep the Windows 11 style.
  Lost in the rows we draw: pressing a letter to jump to a name.

## Known gaps

- The tray does not show the "service restarted" message if it was
  already running: message numbers start again with the service.
- The tunnel adapter's permit names an adapter that no longer exists
  after a crash; it matches nothing until replaced.
- Not tried in a virtual machine first, unlike experiment 015.
