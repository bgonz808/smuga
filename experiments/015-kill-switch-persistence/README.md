# 015: which kill-switch filters outlive the process and a reboot?

Status: run on 2026-11-24 in the experiment 013 virtual machine. The
filters behaved as [the research](../../docs/dev/design/kill-switch-wfp-research.md)
said, and a separate process removed them. A second run looked at early
boot: in this virtual machine nothing could leave before the persistent
filters were loaded, with or without boot-time filters. A third run, on
2026-11-25, booted into Safe Mode: with networking the persistent filters
were loaded and nothing connected; without networking there was no
network, and no filtering service for the recovery command to use.

## Question

Every kill switch so far used a dynamic session, which Windows clears
when the process ends. The product needs the opposite: rules that hold
through a crash and a reboot, and a recovery command that removes them
without the service. Do static, persistent and boot-time filters behave
as documented, and does deletion by provider work from another process?

## Method

`harness/` is a small tool with no libtelio (260 KB, C runtime linked
in). `engage` opens an ordinary session, registers a provider and a
sublayer with fixed identifiers, adds "block all" and "permit loopback"
at the four layers used since experiment 008, and exits. `off` opens its
own session, finds every filter carrying our provider, deletes them, then
the sublayer, then the provider. `probe` tries a TCP connection to
`1.1.1.1:443` and one over loopback.

`scripts/run.ps1` drives it inside the virtual machine over PowerShell
Direct, which does not use the guest's network, and reboots the guest
between steps. It first takes a checkpoint, `before-015`, to return to if
recovery fails.

No DHCP permit is installed: the policy is the bare minimum, to test the
objects and not the policy.

## Result

Full output: `out/result.txt`.

| Filters added | After the process exits | After a reboot |
|---|---|---|
| Static (8) | Blocking | Gone, with their sublayer and provider; network open |
| Boot-time only (4) | Present, **not blocking** | Present, not blocking |
| Persistent (8) and boot-time (4) | Blocking | Present, blocking |

- **Static filters survive the process and not a reboot.** After the
  reboot `off` found nothing: sublayer `0x80320007` (not found), provider
  `0x80320005` (not found).
- **Boot-time filters do nothing once the filtering service is running.**
  They stay in the store across a reboot. Whether they blocked traffic
  before the service started was not measured: the first probe came
  about 40 s after the reboot began, long after that window.
- **Persistent filters hold across a reboot.** The guest came back with
  all 12 filters and no outside connectivity; loopback worked throughout.
- **Recovery works from a separate process.** `off` deleted all 12, then
  the sublayer and provider. Outside connectivity returned 27 s later;
  our reading is that the guest had to obtain an address again, since
  DHCP was blocked too, but that was not checked. After the boot-time
  case, where nothing was blocked, it was back within 1 s.
- **`off` is safe to run twice**: the second run deleted nothing and
  reported the sublayer and provider as not found.
- After recovery and one more reboot: no filters, network open.

## Early boot (second run, same day)

`harness/src/bootprobe.rs` is a service registered in the first
load-order group, so it starts before the filtering service (BFE, in
group 63 of 70). About ten times a second it records BFE's state and the
result of a connection to `1.1.1.1:443`. The guest was given a fixed
address so that it had one as early as possible. `scripts/run-boot.ps1`
rebooted the guest once per variant. Output: `out/result-boot.txt`; raw
logs in `out/raw/`.

Times are milliseconds since the kernel started. Error 10065 is "host
unreachable"; 10013 is "refused by a firewall filter".

| Filters | Probe starts | BFE running | First reachable sample | What it showed |
|---|---|---|---|---|
| None | 2093 | 2515 | 4093 | connected |
| Boot-time only | 2109 | 2640 | 4000 | connected |
| Persistent only | 2140 | 2578 | 4093 | refused (10013) |
| Persistent and boot-time | 1578 | 2093 | 4031 | refused (10013) |

- **The network became usable about 1.5 s after BFE was running**, in
  all four boots. Until then every attempt failed as unreachable, fixed
  address or not.
- **With persistent filters alone, the first attempt that could have
  left was refused.** No sample connected. Within the probe's resolution
  (about 100 ms) there was no gap for boot-time filters to close.
- **Boot-time filters were never seen to act.** Before BFE ran, attempts
  failed as unreachable whether or not they were installed, so this run
  cannot say whether they work.
- Before the probe started (the first 1.6 to 2.1 s) nothing was
  observed. The network was unreachable when the probe began.

This is one virtual machine with Hyper-V's network adapter. A physical
machine whose adapter is ready sooner, or whose BFE starts later, could
differ; that is not tested.

## Safe Mode (third run, 2026-11-25)

The probe service was allowed to start in Safe Mode by adding it under
`SafeBoot\Minimal` and `SafeBoot\Network`. `scripts/run-safemode.ps1`
set the guest to boot into Safe Mode once per variant; the probe sampled
for 40 s (120 s when the filtering service never ran), counted our
filters, cleared the Safe Mode option and restarted the guest. Its log
was read once the guest was back in normal mode. The guest's address
came from DHCP in this run. Output: `out/result-safemode.txt`.

What Windows lists to start in Safe Mode, before we changed anything:

| Service | Safe Mode | Safe Mode with Networking |
|---|---|---|
| BFE (filtering service), mpssvc (Windows Firewall), Dhcp, Tcpip | No | Yes |
| WinDefend | Yes | Yes |
| vmicvmsession (PowerShell Direct) | No | No |

Error 10051 is "network unreachable"; 10050 is "network down".

| Variant | BFE | Connection attempts | Our filters, counted in Safe Mode |
|---|---|---|---|
| With Networking, no filters | Running from 1.7 s | Connected from 1.6 s; 358 of 363 connected | 0 |
| With Networking, persistent and boot-time | Running from 1.75 s | None of 351 connected (10051) | 12 |
| Minimal, persistent and boot-time | Never started (120 s) | None of 1181 connected (10050) | Engine could not be opened (`0x6D9`) |

- **Safe Mode with Networking does not open a blocked machine.** The
  filtering service ran, our 12 filters were in it, and no attempt
  connected in 40 s. Without the filters the same boot connected at
  1.6 s. Nothing of ours ran apart from the probe: the filters loaded
  because the provider names no service.
- **The failures there were "network unreachable", not "refused by a
  filter"** as in the early-boot run. Our reading: this policy also
  blocks DHCP, so the guest never got an address; in the early-boot run
  the address was fixed. Not checked.
- **Minimal Safe Mode has no network and no filtering service.** Nothing
  can leave, filters or not. The recovery command cannot work there: it
  needs the filtering service. The filters stayed in the store and were
  deleted later in normal mode.
- With no filters, three isolated attempts timed out, about 11 s apart.
  Not explained.
- PowerShell Direct did not answer in either Safe Mode, as the registry
  listing predicts.
- WinDefend is listed for both modes. Whether it runs there was not
  checked.

### The WireGuard driver in Safe Mode with Networking (fourth run)

`harness/src/wg.rs` loads upstream `wireguard.dll` 0.10.1, creates an
adapter, brings it up and removes it. No keys and no peer: it tests the
driver, not a tunnel. `scripts/run-safemode-wg.ps1` ran it in normal
mode as a control, then from the probe service (as SYSTEM) in two Safe
Mode boots. No kill-switch filters were installed. Output:
`out/result-safemode-wg.txt`.

| Where | Driver loaded before | Create adapter | Bring up | Driver version after |
|---|---|---|---|---|
| Normal mode (control) | No | ok | ok | 0.10 |
| Safe Mode with Networking, as Windows is | No | ok | ok | 0.10 |
| Safe Mode with Networking, driver added to the Safe Mode list | No | ok | ok | 0.10 |

- **The driver loads and an adapter comes up in Safe Mode with
  Networking, with no change to the Safe Mode list.** The network
  adapter class is already in that list, which may be why; not checked.
- Adding the driver's own entry made no visible difference. The driver
  is start-on-demand, so it was not loaded before the test in any boot.
- Not shown: a handshake or traffic through the adapter in Safe Mode.
  That needs a key the service can read with nobody signed in.

Not tested: running `off` inside Safe Mode with Networking (the probe
opened the engine and listed the filters there, so it should work);
a full tunnel in Safe Mode; whether
boot-time filters act in minimal Safe Mode, where no network exists to
show it; how Safe Mode is reached from the lock screen.

## Not covered

- Early boot on physical hardware, and any evidence that boot-time
  filters work.
- A crash as distinct from an exit. Neither closes a non-dynamic
  session's objects, so the difference should not matter; not shown.
- A provider that names a service (the research found Microsoft's pages
  disagreeing on it). The provider here names none.
- Who may delete the objects. `status` fails with access denied
  (`0x00000005`) when not elevated; nothing stops another elevated
  process.
- Combining persistence with the real policy (adapter, server and DHCP
  permits), whose adapter identifiers change between runs.

## Reproduce

```bash
cd experiments/015-kill-switch-persistence/harness
cargo auditable build --locked --offline --release --target x86_64-pc-windows-msvc
```

Then, elevated, with the experiment 013 virtual machine built:

```
powershell -File experiments/015-kill-switch-persistence/scripts/run.ps1 -Repo <repo> -PasswordFile <file> -Log <file>
```
