# Experiment 018: rules that outlive the service

Status: built 2026-11-26, not installed, not run. Nothing below is
verified on a machine yet except that it compiles.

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

## Known gaps

- The tray does not show the "service restarted" message if it was
  already running: message numbers start again with the service.
- The tunnel adapter's permit names an adapter that no longer exists
  after a crash; it matches nothing until replaced.
- Not tried in a virtual machine first, unlike experiment 015.
