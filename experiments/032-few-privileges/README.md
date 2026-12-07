# Experiment 032: the service on three privileges

Asked 2026-12-06. `smuga-setup install --few-privileges` has Windows
start the service with three privileges in place of all that SYSTEM
has. The three were a first guess (experiment 021) and had never been
tried. Does the product work that way?

## What was run

`scripts/vm-few-privileges-lab.ps1`, in the test virtual machine
(Windows build 26300), with the programs of `scripts/build.sh winhttp`
at `b4394fc`.

Two runs, each from the same checkpoint, so that each has to bring
WireGuard's driver from 0.10 (what the guest holds) to 1.1 for itself:

- `all`: `smuga-setup install`, the service as it is installed today;
- `few`: `smuga-setup install --few-privileges`.

In each: install; the privileges in the running service's token, read
from the token and not from what was asked for; connect; restart
Windows; connect again; disconnect; the service's log; uninstall.

## Results

Whole output: `results/run-2026-12-06.txt`.

| | As installed today | `--few-privileges` |
|---|---|---|
| Privileges in the service's token | 28 | 3 |
| Install | done | done |
| Driver brought from 0.10 to 1.1 at the first connection | yes | yes |
| Connected (46 rules of ours in place) | yes | yes |
| After a restart: the service runs, with the same privileges | yes, 28 | yes, 3 |
| Connected again | yes | yes |
| Disconnected | yes | yes |
| Uninstall leaves no rule, no service, no folder | yes | yes |
| Trouble in the service's log | none | none |

- **The three:** pass through folders (`SeChangeNotifyPrivilege`), make
  objects all sessions can see (`SeCreateGlobalPrivilege`), load a
  driver (`SeLoadDriverPrivilege`; held, and switched off until used).
- **Gone with the list,** among the other 25: debug any program, act as
  part of the operating system, impersonate, back up and restore any
  file, take ownership of anything.
- **The first guess was enough** for all that was tried.

## What this does not show

- **Traffic through the tunnel, by a check of the script's own.** Its
  one check, a web page from 1.1.1.1, got no answer while connected in
  either run, the unchanged service's included; before installing and
  after disconnecting it answered. Why was not found (the guest's
  tunnel runs inside the host's). What speaks for traffic: in run
  `few`, on the second connection, the service's own check found names
  through Nord's DNS servers and saw a wrongly signed one refused.
- **The adapter, by the script.** It said "adapters: none" while
  connected. Its way of looking was wrong: the service's log says the
  adapter was made.
- **A first install of the driver.** The guest already had 0.10.
- **DNS over HTTPS** (the service then writes more settings),
  locating, repairs after the network changes, sleep, the tray, a hold
  across a restart. Each connection was held for seconds.

The script has since been given more checks and two runs with DNS over
HTTPS (`all-doh`, `few-doh`). As changed, it has not been run.

## To repeat

Elevated, on the host; the guest must be off, and is put back by its
checkpoint. The guest needs the key experiment 007 caches for its user.

```
sudo powershell -NoProfile -ExecutionPolicy Bypass -File experiments\032-few-privileges\scripts\vm-few-privileges-lab.ps1 `
    -Repo <repository> -PasswordFile <file> -Log <file> [-Runs all-doh,few-doh]
```
