# Hardening: what is filed for later

Status: a list, not a design. Started 2026-11-25 after experiment 017
split the proof of concept into a service and a tray. Each row is work
or a decision that was deliberately not done yet. Nothing here is
verified unless an experiment is cited.

What exists today is in `experiments/016-tray-poc` (one elevated
program, runs) and `experiments/017-service-split` (service and tray,
built, not yet run).

## Checks to run first (experiment 017, once installed)

These cost nothing to decide; they only need the service installed.

| Check | Expected |
|---|---|
| Connect, switch, disconnect from the unelevated tray | Works with no UAC prompt |
| Kill switch request from an unelevated program | Refused, and logged as refused |
| Kill switch from the menu | One UAC prompt, then accepted |
| A user's program creating an instance of either pipe | Access denied |
| A user's program opening the administrators' pipe | Access denied |
| A low-integrity process and an app-container process opening the ordinary pipe | Access denied (unverified assumption) |
| A second signed-in user opening the ordinary pipe | Allowed today; see "Who may control" |
| A client that connects and sends nothing | Cut after five seconds |
| One program opening more than two connections | Third turned away |
| A request over 1 KB, with unknown fields, or not JSON | Refused |
| Service stopped, fake pipe of the same name | Tray reports the pipe belongs to another program |
| Service killed while connected | Restarts in five seconds; what traffic does meanwhile is recorded |
| Memory of both programs, idle and connected | Recorded beside experiment 016's figures |

## Work

| Item | Why | Size |
|---|---|---|
| Persistent firewall rules owned by the service | Today the rules vanish if the service dies, so a crash opens the internet. Experiment 015 measured persistent rules | Medium |
| Service account with only the rights it needs | It runs as full LocalSystem. Options: a service SID with a required-privileges list, or LocalService plus specific rights. Needs an experiment: adapter creation and WFP have to keep working | Medium |
| Web requests out of the privileged process | The service fetches and parses Nord's replies as SYSTEM. A low-privilege helper could do it and hand back a small checked result | Medium |
| Accept requests only from our signed programs, and have the tray check the service's signature | Owner, 2026-11-25: yes, once we sign. Raises the bar; does not stop code injected into the tray | Small, after signing |
| Pin Nord's API by public key, log the key hash | A wrong server answer chooses where all traffic goes | Small |
| Push status to the tray | The tray asks once a second; each ask is a connection and two threads in the service | Small |
| Data under ProgramData with owner and permissions set explicitly | Program Files was used because users cannot create folders there; ProgramData is the conventional place but any user can pre-create a folder in it | Small |
| Call `netsh.exe` by full path, or replace it | libtelio starts it by bare name. Safe only while our folder is administrator-only | Small, upstream or patch |
| An installer, signed, with uninstall | `smuga-service install` copies files | Medium |
| Tray starts at sign-in | Today it is started by hand or from the Start menu | Small |
| Command-line client | Same pipe, same requests | Small |
| Packet capture during a server switch | "Kill switch held throughout" is the program's own report | Small |
| IPv6, DPI awareness, sign-in | Carried over from experiment 016 | Varies |

## Decisions for the owner

| Decision | Options | Today |
|---|---|---|
| Who may control the one tunnel on a shared computer | Any signed-in user; named users; administrators only. A preset question (`protection-settings.md`) | Any signed-in user |
| May a non-administrator Disconnect while the kill switch is on | Yes (Standard); no (stricter presets) | Yes |
| Who may read the service log | Everyone; administrators only, with the tray showing a short summary | Everyone |
| Does the tray start at sign-in by default | Yes; no; asked at install | No |
| Does the service start with Windows | Yes; only on demand, which then needs elevation at each start | Yes |
| What the service does before anyone signs in | Open, blocked or connected (`decisions/0010-before-login.md`) | Nothing: idle until asked |
| Moving off a working server (the "eager" level) | Thresholds need a few days of `sample:` lines first | Not built |

## Related

- `kill-switch-safe-mode.md`: what an administrator can always do.
- `protection-settings.md`: presets and which requests each allows.
- `open-questions.md`: the full list, including these.
