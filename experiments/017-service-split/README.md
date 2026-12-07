# Experiment 017: service and tray, split by privilege

Code removed 2026-12-06: what it grew into is in `crates/`. This file and
the results stay; paths below are as they were. The code as it last
stood: `git checkout 539247e -- experiments/017-service-split`.

Status: installed and running on the owner's machine; pipe checks pass; no connection made through it yet.

## Question

Experiment 016 is one elevated program: the menu, the map, the web
requests and the JSON parsing run with the same rights as the adapter
and firewall work. Can the same features run as two programs, a
privileged service that does only the privileged work and a tray with
no elevation, with no UAC prompt in daily use?

## What it is

`harness/` is one workspace that builds two programs.

| Program | Runs as | Size | Does |
|---|---|---|---|
| `smuga-service.exe` | LocalSystem, a Windows service that starts with Windows | 6.1 MB | Tunnel (libtelio), routes, firewall rules, the key, recovery, sampling, the log |
| `smuga-tray.exe` | The signed-in user, not elevated | 2.9 MB | Icon, menu, map, the country list, recent places |

They talk over a named pipe, `\\.\pipe\smuga-poc`: one line of JSON
each way per connection. A second pipe, `\\.\pipe\smuga-poc-admin`,
takes the same requests from administrators and SYSTEM only. The messages are in `harness/shared/proto.rs`,
compiled into both.

### What the unprivileged side can ask

| Request | Who may send it |
|---|---|
| Status | Any signed-in user |
| Connect to: fastest, a country number, a city number, Double VPN or Onion over VPN | Any signed-in user |
| Disconnect | Any signed-in user |
| Move to a similar server when this one stops, on or off | Any signed-in user |
| Kill switch on or off | An elevated administrator only |

The tray can name a place, never a server. The service asks Nord which
server that is and what its key is. A program running as the user
therefore cannot point the computer's traffic at a server of its own
choosing; it can choose among Nord's.

The kill switch entry starts an elevated copy of the tray (one UAC
prompt) that sends the one request. The service does not take the
tray's word for it: it checks the caller's token itself.

Disconnect is open to any signed-in user and it releases the kill
switch, as the Standard preset in `docs/dev/design/protection-settings.md`
has it. The stricter presets are not built here.

### How each side checks the other

- **Service checks client.** The pipe admits SYSTEM, administrators and
  interactive users, and refuses network clients. Users get read and
  write of data only. The permission is spelled out bit by bit because
  the usual "generic write" also grants creating further instances of
  the pipe, with which a user's program could answer in the service's
  place. For the kill switch request the service identifies the caller
  (the client allows identification, not impersonation) and tests for
  the enabled Administrators group.
- **Client checks service.** If the service is not running, any program
  can create a pipe of that name and report "Connected". Before
  believing a reply the tray asks Windows which process owns the pipe
  and compares it with the process the service manager is running as
  our service. Any user may ask the service manager that, and only
  administrators can register or change a service.
- **A stuck client** is cut after five seconds, and at most eight
  connections are open at once on each pipe.
- **Crowding.** On the ordinary pipe one program may hold two
  connections and one sign-in session four; more are turned away at
  once. So one program cannot take all eight, and one user's session
  cannot shut out another's. Programs running as the same user can
  still crowd each other, the tray included.
- **A way in for administrators.** The kill switch request goes by the
  administrators' pipe, which users cannot open at all, so nothing a
  user's program does to the ordinary pipe can block it.
- **Network logons** are denied in both pipes' permissions, on top of
  the pipes rejecting remote clients themselves.
- **Not done: checking which program is calling.** Worth doing once the
  programs are signed, when Windows can vouch for the file; a path
  check alone says little. It would not stop code injected into the
  tray.

### Where things live

Everything is under `C:\Program Files\smuga-poc`, which only
administrators can change:

| Path | Who can read it |
|---|---|
| `smuga-service.exe`, `smuga-tray.exe`, `wireguard.dll` | Everyone |
| `data\service.log`, `data\settings` | Everyone (the log names servers and addresses) |
| `data\secret\nordlynx-key.dpapi` | SYSTEM and administrators only |

The key is encrypted to the machine, not to a user, so that SYSTEM can
read it. Any program on the computer could decrypt that file if it
could read it, so the folder's permissions are the protection.
`install` makes it from the user-encrypted key experiment 007 cached.

The tray's recent places stay in the user's own folder: they are the
user's, and the service never reads them. So does `tray.log`, a short
note of each request the tray sent and what came back, kept so that a
click that never reached the service can be told from one it refused.

"Start at sign-in" in the menu adds or removes this program in the
signed-in user's own Run key. It is that user's setting alone, so it
asks for no elevation. Built, not yet installed or tried.

## What it is not

| Missing | Note |
|---|---|
| A least-privilege service account | LocalSystem. The product should drop what it does not need |
| Web requests outside the privileged process | The service still fetches and parses Nord's recommendations as SYSTEM. A separate low-privilege fetcher is the next step if we want it |
| Persistent firewall rules | Still a dynamic session: if the service dies, the rules go |
| The stricter presets | Disconnect and Recover are open to any user |
| Per-user separation | Any signed-in user controls the one connection |
| Push | The tray asks for status once a second; each ask is a new pipe connection and two short-lived threads in the service |
| A log only administrators can read | Users can read the service log |
| An installer | `smuga-service install` copies files and registers the service |
| Sign-in | The key comes from experiment 007's cache |

## Reproduce

Build, in `harness/` (as experiment 016, without a package name):

```
cargo auditable build --locked --offline --release --target x86_64-pc-windows-msvc
```

Put `wireguard.dll` (experiment 013) beside the two programs, then:

```
smuga-service.exe install      # one UAC prompt
"C:\Program Files\smuga-poc\smuga-tray.exe"
smuga-service.exe uninstall    # one UAC prompt; removes the folder and the key copy
```

Quit experiment 016's tray first: both name their adapter `smuga`.

The service is registered to restart itself five seconds after dying,
twice a day at most. With the service unreachable the tray greys the
entries that need it.

## Result

Installed 2026-11-25 with one UAC prompt. The service started as
LocalSystem and reached Nord's API; the tray started with no prompt.

`scripts/pipe_checks.py`, run as the owner without elevation, 12 of 12
as expected (`out/pipe-checks.txt`):

| Check | Result |
|---|---|
| Status request | Answered |
| Open the ordinary pipe with generic read/write | Access denied |
| Open the administrators' pipe | Access denied |
| Create an instance of either pipe | Access denied, both |
| Kill switch off | Refused, and logged as refused |
| Unknown server group; an extra field naming a server; not JSON | Refused, all three |
| 5,000 bytes with no newline | No reply |
| Connect and send nothing | Cut after 5.0 s |
| Third connection from one program | Cut without a reply |
| Read the key file | Not readable |

Memory at idle, not connected: service 16 MB working set (3 MB
private), tray 18 MB (4 MB private). Experiment 016's single program
was 20 MB.

One fault found by the owner on first use: the tray reported "cannot
look at the program that owns the pipe". The first owner check opened
the service's process to read its path, and Windows does not let an
unelevated program open a SYSTEM process. The pipe checks had passed
because the script did not use the tray's own code. The check now goes
through the service manager, and `smuga-tray --check` runs the tray's
own path (exit 0 when the service answers and is believed); it returns
0 from an unelevated shell against the installed service.

First connection through the service, by the owner from the unelevated
tray, no UAC prompt (service log, 2026-11-25):

| Step | Result |
|---|---|
| Connect to Luxembourg: click to kill switch engaged | 1.8 s, 46 filters |
| First sample, 6 s in | load 8%, round trip 148 ms, 9 similar servers known |
| Disconnect | 1.2 s; adapter, routes and rules removed |
| Memory afterwards | service 19 MB working set (5 MB private), tray 22 MB (4 MB private) |

The owner also switched server; the log has no second connection, so
that click did not reach the service. Not explained, and not seen
again.

Second run, with the tray's own log beside the service's: three
requests sent, the same three received.

| Step | Result |
|---|---|
| Connect to Mauritius | 2.2 s |
| Switch to Italy, by clicking the country (it has several cities) | 1.9 s on the same adapter; Nord chose Palermo |
| Disconnect | 2.3 s |

The switch line says the kill switch was held throughout; as in
experiment 016 that is the program's own report, not a packet capture.

"Start at sign-in" worked across a real sign-in (tray started
2026-11-26 05:52 UTC without being asked).

### A failed connect leaves the internet open (owner, 2026-11-25)

With Wi-Fi off, the owner asked to connect twice (22:19 UTC). Both
failed in 3 ms: Nord's API could not be looked up. Wi-Fi came back
hours later. Nothing tried again, the kill switch setting was on, and
browsing went out unprotected with only a red dot to say so.

This is the program doing what it was written to do, and the wrong
thing. The rules are installed only after a tunnel is up, so a connect
that never gets that far protects nothing, and a failure is final.
What the owner expected, and what the setting's name promises: once
asked to connect, hold the internet closed and keep trying until
connected or told to Disconnect.

What that needs:

| Piece | Note |
|---|---|
| A remembered intent ("be connected to X") in the service | Kept until Disconnect; survives a failed attempt |
| Rules installed at the request, before any tunnel | The tunnel's adapter and server are then added to the same session; today the session is created only after the tunnel |
| A way for the service to reach Nord's API while everything else is blocked | Permit the service program itself; name lookups are done by Windows' DNS service, not by us, so either permit DNS in this state or keep the API's last known addresses |
| Retries, and a retry when the network changes | Backing off; told to the tray as "Waiting for network" |
| Honest wording | "Kill switch" ticked while nothing is held misleads; the status line should say which it is |

Built 2026-11-26, not yet installed or run:

- **Intent.** A connect request is remembered until Disconnect. A
  failed attempt is retried after 5, 10, 20, 40, then every 60 s. The
  status is "Waiting to connect" (amber), and Disconnect is available.
  A failed switch between servers is still not retried.
- **Hold from the request.** With the kill switch on, the rules are
  installed before the first request to Nord: everything blocked,
  port 53 included, except this service program, DHCP and Tailscale.
  The server is let through for the handshake (and taken out again if
  the handshake fails); the tunnel's adapter and Nord's resolvers are
  admitted once it is up, into the same rule session.
- **Reaching Nord's API while held.** No name lookup: the request goes
  to an address that answered before (kept in `data\api-addresses`),
  or one of two built in, with the name still checked by TLS. A wrong
  or stale address therefore fails; it cannot mislead.
- **Wording.** The menu's second line now reads "Internet held to the
  VPN" or "Nothing held: not asked to connect".

Limits: the intent is not kept across a service restart or a reboot;
retries are on a timer, not on a network change; with no address that
answers, it waits (held) until Disconnect; the country list for the
menu is fetched by the tray and cannot load while held with no tunnel.

### The country list without Nord (built 2026-11-26, not installed)

The tray shows the list at once from, in order: a cache in the user's
folder (`countries.json`, the fields we use as compact JSON, about
13 KB, rewritten after each successful fetch), or a copy compiled in
(`tray/src/countries.bin`, 6,098 bytes for 150 countries and 225
cities, written by `smuga-tray --write-countries`). Nord's reply
replaces it when it arrives. So the menu and map work offline and
while the internet is held. A stale entry fails safely: the service
asks Nord for a server there and reports that there is none.

### Where the bytes are (`cargo bloat --crates`, 2026-11-26)

The tool calls its own figures guesswork; read them as proportions.

| Tray, 2.9 MB file, 1.9 MB code | KiB |
|---|---|
| Rust standard library | 378 |
| HTTPS: rustls 305, aws_lc_sys 152, hyper and hyper_util 130, reqwest 87, tokio 53, webpki 44, http 37, url 23 | about 830 |
| Our code, map and both lists included | 92 |

| Service, 6.1 MB file, 4.2 MB code | KiB |
|---|---|
| Rust standard library | 761 |
| libtelio crates named in the top sixteen (core, nurse, traversal, wg) | 543 |
| HTTPS: rustls 332, aws_lc_sys 148, hyper and hyper_util 190, reqwest 107 | about 780 |
| tokio | 192 |
| Our code | 157 |
| 165 smaller crates | about 1,000 |

The tray carries the HTTPS stack only to fetch the country list. If
the service handed the list over the pipe, the tray could drop about
0.8 MB of code. Not done: it would move that parsing into the
privileged process, the opposite of what the split is for, unless the
service passed the bytes through unparsed.

First run of the hold, by the owner (2026-11-26, Wi-Fi off, then on):

| Time | Event |
|---|---|
| 0 s | Asked for Detroit. 41 filters installed before the first request to Nord |
| 0.4, 5.5, 15.8 s | Attempts 1 to 3 fail at once: no network. Waits of 5, 10, 20 s |
| 36 s | Attempt 4: Nord's API answered at a remembered address with name lookups blocked; tunnel up in 3.3 s; tunnel admitted, 50 filters |
| 39 s | Connected, "kill switch held from the request" |

The owner saw amber throughout and no browsing until green. "Took a
while" was the 20 s wait, not the network: Wi-Fi came back during it.
Changed since (built, not installed): an attempt that fails within
half a second is taken as "no network" and tried again every 3 s.
Still a timer; reacting to Windows' network-change notice is the
proper fix.

### Quicker to come back, and the map (built 2026-11-26, not installed)

Service:

- **Told when the network changes.** Windows notifies the service when
  any adapter gains or loses an address; a waiting connect then tries
  again within a second. The timer is only the fallback: every 3 s with
  no network, and 3, 5, 10, 20, 30 s when a network is there but Nord or
  the server does not answer.
- **The server that worked last time.** For each place connected to,
  the service keeps the last good server's address and public key
  (`data\last-servers`, thirty places). If Nord's API does not answer
  but a route to that server exists, it connects there, waiting 10 s
  for the handshake. Trusting the file is safe: WireGuard proves the
  server holds that key, and a retired or re-keyed server simply does
  not answer.

Tray map:

- The list of nearby cities opens beside the radius, not over it.
- Scroll to zoom about the pointer, up to 4x (a touchpad pinch arrives
  as Ctrl plus scroll); drag to move, wrapping east and west.
- Double-click on or near a dot connects to that city. A single click
  near a dot waits up to 0.35 s to see whether a second follows.
- City names from 2.5x zoom, skipping any that would overlap; a ring
  round recent places.
- Drawn at the screen's real resolution (the tray declares itself
  DPI-aware; sizes follow the system scale).

The owner tried the map (2026-11-26): zoom, pan and the list beside
the radius work, including a radius that wraps the 180th meridian.

### States and provinces (built 2026-11-26, not installed)

Nord's API gives a level between country and city for five countries:
the United States (50, and 55 cities), Australia (5), Canada (4),
Germany (3) and the United Kingdom (2). Each city carries a
`subdivision_id`, each country a `subdivisions` list with a short code,
and a recommended server names its subdivision.

Used for display only: cities read "Dallas, TX" in the menu, the map
list and the status. No extra menu level, since no state has more than
three cities. The United States' list breaks into columns of thirty.
The compiled-in list grew from 6,098 to 6,472 bytes.

### The remembered servers file moved

An automated review flagged `last-servers`: whoever can write it
chooses the server all traffic goes to, address and key together, so
"WireGuard proves the key" does not protect against a forged file.
Checked: the data folder was already not writable by users (an
unelevated write is refused). But it was readable by every user, and
it lists where the owner has connected. It now lives in `data\secret`,
which only SYSTEM and administrators can open. The folder's
permissions remain the whole protection; the file is not signed.

Not yet done: a packet capture during the hold, the kill switch from
the menu, the fake-pipe case, a second user, low-integrity and
app-container callers, killing the service. They are listed in
`docs/dev/design/hardening.md` with the work and decisions filed for
later.

### Paring down (built 2026-11-26, not installed)

Two changes, measured by file size of the release build.

| Program | Before | After | What changed |
|---|---|---|---|
| `smuga-tray.exe` | 3,080,192 | 577,536 | Its one web request (Nord's country list) goes through Windows' own client, WinHTTP (`tray/src/http.rs`). `reqwest`, `hyper`, `tokio`, `rustls` and `aws-lc` are gone from it |
| `smuga-service.exe` | 6,453,248 | about 5,541,000 | TLS uses `ring`, which libtelio's WireGuard already links, instead of bringing in `aws-lc` as a second cryptography library |

Checked: the slimmed tray fetched the list from Nord through the tunnel
and packed it to the same 6,472 bytes as before. Not checked: the
service's web requests with `ring`; that needs an install. The trade
there is that `aws-lc` offers post-quantum key exchange for TLS and
`ring` does not; the API requests carry no secrets, and the tunnel's
own key exchange is libtelio's and is unchanged.

What is left in the tray (`cargo bloat --crates`, 376 KiB of code):
Rust's standard library 154 KiB, our code 82 KiB, JSON 31 KiB.

Tried and not adopted, tray only:

| Setting | Size | Note |
|---|---|---|
| As built (`opt-level = "z"`, LTO, one codegen unit) | 577,024 | |
| `panic = "abort"` | 487,936 | Cannot be set for one program in a workspace; needs its own profile and output folder. Not wanted in the service without thought: a panic in any libtelio task would end the process, and with it the firewall session |
| `strip = true` | 577,024 | No effect: MSVC keeps symbols in a separate file already |
| `opt-level = "s"` with abort | 510,976 | Larger than "z" |
| `opt-level = 3` with abort | 595,968 | |

Not tried: rebuilding the standard library for size (needs a nightly
compiler; the toolchain is pinned), and removing the web client from
the service, which waits on the decision in
`docs/dev/design/hardening.md` to move web requests out of the
privileged process.

Seen in passing, while connected on a network that has IPv6: a request
forced over IPv6 failed and one over IPv4 succeeded. Consistent with
the hold blocking IPv6; not a packet capture.

### Idle activity (2026-11-26)

Measured over 30 seconds, not connected, nobody touching the tray, from
Windows' per-process and per-thread counters
(`Win32_PerfRawData_PerfProc_Process` and `_Thread`).

| | Context switches | Page faults | I/O operations |
|---|---|---|---|
| Service, tray asking every second | 162 | 370 | 370 |
| Service, tray asking every five seconds | 117 | 70 | 70 |
| Tray, asking every second | 540 | 9 | 185 |
| Tray, asking every five seconds | 82 | 2 | 35 |

All of it was the tray's status question. Each one is a new pipe
connection, and the service starts two threads to answer it (the page
faults are their stacks). The tray now asks every second only while
something is changing or for 15 seconds after a request, every five
seconds otherwise, and at once when the pointer reaches the icon. It
also stops redrawing when the answer is the same as the last.

Built, not installed: the service's own loop wakes every five seconds
instead of twice a second when nothing is connected or asked for. The
service figures above still include those wakes (60 of the 117).

Pushing status to the tray, in `docs/dev/design/hardening.md`, would
remove the question altogether.

Installed (commit f551f2f) and measured again, 30 seconds each:

| | Threads | Context switches | Page faults | CPU time | Memory |
|---|---|---|---|---|---|
| Service, not connected | 7 | 22 | 70 | 0 ms | 10 MB |
| Service, connected, no traffic of ours | 38 | 351 | 81 | 47 ms | 19 MB |
| Tray, not connected | 10 | 70 | 15 | 0 ms | 16 MB |
| Tray, connected | 5 | not read (a thread ended mid-measurement) | 7 | 0 ms | 21 MB |

Connected, two service threads account for 263 of the 351 context
switches (about nine a second together); the rest are near idle.

The 38 threads are libtelio's: `telio-core/src/device.rs` builds its
task runtime with one worker per processor core
(`worker_threads(num_cpus::get())`), and this machine has 20. They
sleep when there is nothing to do, so the cost is memory, not
processor time. There is no setting for it; changing it means a patch
to libtelio or a request upstream.

