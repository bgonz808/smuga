# Experiment 032: the service on three privileges

Asked 2026-12-06. `smuga-setup install --few-privileges` has Windows
start the service with three privileges in place of all that SYSTEM
has. The three were a first guess (experiment 021) and had never been
tried. Does the product work that way?

## What was run

`scripts/vm-few-privileges-lab.ps1`, in the test virtual machine
(Windows build 26300), with the programs of `scripts/build.sh winhttp`
at `b4394fc`.

Four runs, each from the same checkpoint, so that each has to bring
WireGuard's driver from 0.10 (what the guest holds) to 1.1 for itself:

- `all`: `smuga-setup install`, the service as it is installed today;
- `few`: `smuga-setup install --few-privileges`;
- `all-doh`, `few-doh`: the same, with DNS over HTTPS chosen
  (`smuga dns cloudflare`), for which the service writes settings the
  plain choice does not.

In each: install; the privileges in the running service's token, read
from the token and not from what was asked for; connect; restart
Windows; connect again; disconnect; the service's log; uninstall. The
two runs with DNS over HTTPS also hold the first connection for 45 s,
and try what passes through the tunnel three ways.

## Results

Whole output: `results/run-2026-12-06.txt` (`all`, `few`) and
`results/run-2026-12-06-doh.txt` (`all-doh`, `few-doh`).

| | As installed today | `--few-privileges` |
|---|---|---|
| Privileges in the service's token | 28 | 3 |
| Install | done | done |
| Driver brought from 0.10 to 1.1 at the first connection | yes | yes |
| Connected: 46 rules of ours with Nord's DNS, 42 with DNS over HTTPS | yes | yes |
| The adapter is up (packets up to 1,420 bytes) | yes | yes |
| 45 s on: the server answers, the resolver is reached, names are found, a wrongly signed name is refused | yes | yes |
| 45 s on: a web page is fetched, and the outside sees another address than before | yes | yes |
| After a restart: the service runs, with the same privileges | yes, 28 | yes, 3 |
| Connected again, then disconnected | yes | yes |
| Uninstall leaves no rule, no service, no folder | yes | yes |
| Trouble in the service's log | none | none |

- **The three:** pass through folders (`SeChangeNotifyPrivilege`), make
  objects all sessions can see (`SeCreateGlobalPrivilege`), load a
  driver (`SeLoadDriverPrivilege`; held, and switched off until used).
- **Gone with the list,** among the other 25: debug any program, act as
  part of the operating system, impersonate, back up and restore any
  file, take ownership of anything.
- **The first guess was enough** for all that was tried, DNS over
  HTTPS included.
- **In the first seconds of a connection a web page is not fetched,**
  though a TCP connection is made and a name found. Seen 3 s after
  connecting in seven of the eight connections, the unchanged
  service's among them; 45 s on, it is fetched. Probably the size of
  packets in a tunnel that itself runs inside the host's tunnel. Not
  looked into.

## What this does not show

- **A first install of the driver.** The guest already had 0.10.
- **Longer use.** The longest connection was held for a minute.
- **The rest of what the service does:** locating, repairs after the
  network changes, sleep, the tray, a hold across a restart.

## What went wrong on the way

- The first start stopped before the guest was started: the checkpoint
  just made was not found by name two seconds later. The script now
  waits until it is.
- In the first two runs the script reported no adapter and no answer
  from outside while connected. Both were the script's: it looked for
  the adapter by the wrong description, and asked three seconds after
  connecting (see above).

## To repeat

Elevated, on the host; the guest must be off, and is put back by its
checkpoint. The guest needs the key experiment 007 caches for its user.

```
sudo powershell -NoProfile -ExecutionPolicy Bypass -File experiments\032-few-privileges\scripts\vm-few-privileges-lab.ps1 `
    -Repo <repository> -PasswordFile <file> -Log <file> [-Runs all-doh,few-doh]
```
