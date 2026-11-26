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

Done 2026-11-25 (experiment 017, `out/pipe-checks.txt`): the refusal
of the kill switch, of instance creation, of the administrators' pipe,
of malformed and oversized requests, the five-second cut and the
per-program limit. The rest are open.

## Finding and removing what we add

Everything smuga creates has to be findable later without remembering
what was created, so that uninstall, a change of setting, or a start
after a crash can remove exactly ours and nothing else.

| What we add | How it is marked today | How it should be marked |
|---|---|---|
| Firewall filters | Experiments 016 and 017: one sublayer with a fixed GUID in a dynamic session, so Windows deletes them when the session closes. No provider. Experiment 015: a provider GUID on every filter, found again by enumerating on it | A persistent provider with a fixed GUID, named "smuga", set on the sublayer and on every filter. Each filter also gets a fixed key (GUID) derived from what it is for, so adding twice is harmless and one rule can be replaced by name |
| Firewall sublayer | Fixed GUID | Same, with the provider set |
| Adapter | Named `smuga`, created through `wireguard.dll` | Same, plus a fixed adapter GUID so a leftover is recognisable after a rename |
| Routes, resolvers, address | On our adapter, so they go with it. One exception: if another idle adapter held the tunnel address we move it aside and put it back (experiment 011); a crash in between leaves it moved | Record the borrowed address before moving it, restore at next start |
| Service, files, key copy | Service name, one folder | Same; uninstall removes all three |
| Settings in the user's folder | Recent places | Left on uninstall unless asked |

Removal is then one routine, used by uninstall, by "repair", and at
every service start before anything is added: in one transaction,
enumerate filters by our provider and delete them, delete our
sublayer, and (uninstall only) delete the provider; then remove an
adapter with our GUID if one is left. Because it goes by the provider
and not by a list we kept, it also clears rules from an older version
whose rule set was different. `netsh wfp show filters` lists the
provider on each filter, so the owner can check by hand.

Built in experiment 018 for filters and sublayer (not yet run); 016 and
017 rely on the dynamic session instead. The adapter GUID and the
borrowed-address record are not built.

## Work

| Item | Why | Size |
|---|---|---|
| Hold from the moment the user asks to connect, and keep trying | Found by the owner, 2026-11-25: a connect that fails (Wi-Fi off) leaves the internet open with the kill switch setting on, and nothing retries. See experiment 017's README | Medium; first |
| Persistent firewall rules owned by the service | In 016 and 017 the rules vanish if the service dies, so a crash opens the internet. Experiment 015 measured persistent rules; experiment 018 builds them into the service with a provider, removal by provider, and resume after a crash. Built 2026-11-26, not run | Medium; in progress |
| Service account with only the rights it needs | It runs as full LocalSystem. Options: a service SID with a required-privileges list, or LocalService plus specific rights. Needs an experiment: adapter creation and WFP have to keep working | Medium |
| Web requests out of the privileged process | The service fetches and parses Nord's replies as SYSTEM. A low-privilege helper could do it and hand back a small checked result | Medium |
| Accept requests only from our signed programs, and have the tray check the service's signature | Owner, 2026-11-25: yes, once we sign. Raises the bar; does not stop code injected into the tray | Small, after signing |
| Pin Nord's API by public key, log the key hash | A wrong server answer chooses where all traffic goes | Small |
| Push status to the tray | The tray asks once a second; each ask is a connection and two threads in the service | Small |
| Data under ProgramData with owner and permissions set explicitly | Program Files was used because users cannot create folders there; ProgramData is the conventional place but any user can pre-create a folder in it | Small |
| Call `netsh.exe` by full path, or replace it | libtelio starts it by bare name. Safe only while our folder is administrator-only | Small, upstream or patch |
| An installer, signed, with uninstall | `smuga-service install` copies files | Medium |
| Tray starts at sign-in | A menu option, per user, no elevation: built in experiment 017, not yet tried. Connecting at boot is separate and not built | Small |
| Fewer libtelio threads | It starts one task thread per processor core (38 threads in the service on a 20-core machine, measured in experiment 017). A tunnel to one server needs two or three. No setting exists | Small patch to libtelio, or ask upstream |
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
