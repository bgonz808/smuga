# Experiment 042: what an administrator asks of the packaged product

Asked 2026-12-08. In a package there is no set-up program: Windows puts
the files in place and takes them away. Three things the set-up program
did, or nothing did, are the command-line program's since today:

| Command | What it does | Who does the work |
|---|---|---|
| `smuga option NAME=VALUE` | Sets one line of the service's settings; `NAME=` takes a line out | The service, for an administrator: in a package nobody else can write there |
| `smuga unblock` | Removes the kill switch's rules when the service cannot run | The program itself, as an administrator |
| `smuga remove-driver` | Has WireGuard's library take its driver off the computer | The service, for an administrator, while it has no tunnel |

Does each do in the test machine what it says, as far as Windows then
shows?

Run in the test machine, 2026-12-08: **each does.** With two things
the run showed that the commands did not say:

- **"Removed" is the driver's package in Windows' driver store.** The
  file `wireguard.sys` and the driver's entry among the services stay
  after it. The next connection puts the package back.
- **`smuga status` went on naming Nord's resolvers** after a resolver
  of our own had been set, until the next connection.

Both are mended in the product since (the wording of the first; the
status of the second).

Two more questions were put to the same lab on 2026-12-09 (D and E
below):

- **With no key, Connect used to close the computer to the internet**
  for a tunnel that could not come. Seen with the package from before;
  with the present one the request is refused and nothing is held.
- **An update under a block opens the computer and leaves it open**,
  the VPN off. That is not mended: it is what a hand-over between
  versions has to be built for.

## What is known before the run

- **Whether the driver may go is Windows' to say.** WireGuard's library
  asks for the driver's package to be removed without forcing it
  (`SetupUninstallOEMInfW` with no flags, in `WireGuardDeleteDriver`:
  read in its source, 2026-12-08). Microsoft's page for that call: if a
  device installed from the package is found, the package "is not
  removed".
- **Nobody needs to know who else uses WireGuard.** Each program carries
  the driver in its own `wireguard.dll`, which installs it when it next
  makes an adapter. Seen of ours on a clean machine (013) and from a
  package (033).
- **WireGuard's own client does the same, and only when it is
  uninstalled**: its installer runs `wireguard /removedriver`, which is
  that one call. On disconnect it closes its adapter and leaves the
  driver. Read in its source, 2026-12-08.
- **The service looks first** for WireGuard devices of anyone's and does
  not ask while there is one, so that its reply can say what is using
  the driver. The safety is still Windows'.

## What is tried

`scripts/vm-commands-lab.ps1`, in the test virtual machine, with the
product's own package (experiment 040's, signed for the test machine).
The service is given a made-up key; no tunnel comes of it, but it holds
and makes its adapter. Each command is run as SYSTEM.

| Run | What is done | What is looked at |
|---|---|---|
| A | `remove-driver` before any connection; connect; `remove-driver` while the adapter is there; disconnect; `remove-driver`; connect again; disconnect; connect once more | After each step, the driver as Windows has it (packages in the driver store, `wireguard.sys`, its entry among the services, WireGuard devices). By the service's own clock, how long the adapter took to make: with the driver gone, and with it there |
| B | `option` sets a line, a second, takes the first out; three that are not settings; a resolver of our own set and taken out; then the same file written to directly by an administrator | The options file, read as SYSTEM after each; what the program said; the service's log |
| C | The service is asked to connect and holds; is ended by force; `unblock`; Windows restarted; `smuga disconnect` | A connection out, made or not; our rules as Windows lists them; what the service made of its saved request after the restart |

## Results

Whole output: `results/run-2026-12-08.txt`. The package: version
0.0.0.412, built from commit `06ca41c`. The guest had WireGuard's
driver from earlier tests (one package in the driver store, no
device).

### A. The driver

| Step | The driver's package in the store | WireGuard devices | The adapter took |
|---|---|---|---|
| The package added, nothing asked | 1 | 0 | |
| `remove-driver` | **0** | 0 | |
| Connect | 1 | 1 | **1036 ms** |
| `remove-driver`, the adapter there | 1: "left: smuga is connected or connecting: disconnect first" | 1 | |
| Disconnect | 1 | 0 | |
| `remove-driver` | **0** | 0 | |
| Connect | 1 | 1 | **579 ms** |
| Disconnect, the driver left | 1 | 0 | |
| Connect | 1 | 1 | **150 ms** |

- **The driver goes when nothing uses it, and is left when something
  does.** The refusal here was the service's own (it was connecting);
  Windows' refusal, for an adapter of another product, was not met.
- **The next connection installs it again**, by itself. That costs
  about 0.4 to 0.9 s on top of the 150 ms an adapter takes with the
  driver there.
- **`wireguard.sys` and the driver's entry among the services were
  there after every step**, the removals included.
- A connection out was made after the removal: taking the driver away
  touched nothing else.

### B. A setting

| Asked | Said | The options file after |
|---|---|---|
| (as installed) | | no such file |
| `option block_outlives_service=1` | set | `block_outlives_service=1` |
| `option post_quantum=0` | set | both lines |
| `option block_outlives_service=` | "is as it comes" | `post_quantum=0` |
| `option anything=1`, `option post_quantum=2` | not a setting, or not a value it takes | unchanged |
| `option log_readers=users` | refused: Windows' to say, in a package | unchanged |
| `option dns_over_https=` two addresses and Quad9's | set | that line added |
| `option dns_over_https=` a private address | refused: not an address on the internet | unchanged |
| `option dns_over_https=` | "is as it comes" | `post_quantum=0` |
| The same file, written directly by an administrator | **access denied** | unchanged |

- **The service is the only way in**: an administrator with all of an
  administrator's rights could not write the file.
- `smuga status` named Nord's own resolvers with the resolver of our
  own set (see above).

### C. The way out

| Step | Our rules | A connection out |
|---|---|---|
| Before anything is asked | none | made |
| Asked to connect: holding | 37 | **not made** |
| The service ended by force | 37 | not made |
| `smuga unblock`: "37 rules found and removed" | none | **made** |
| Windows restarted: the service started, found its saved request, held and tried again | 37 | not made (90 s) |
| `smuga disconnect` | none | made |

- **`unblock` opens the way with the service dead.**
- **After a restart the service took up what it had been asked and
  blocked again**, as `unblock` had said it would: in a package the
  saved request is where only the service can reach.
- Our provider stayed throughout, in the service's name: `unblock`
  removes rules, not the provider.

### D. No key at all, and asked to connect (2026-12-09)

Asked after the three commands: what does someone meet who has just
installed smuga, has given it no key, and chooses Connect? Whole
output: `results/run-2026-12-09.txt`.

| | The package before (0.0.0.414) | The present one (0.0.0.417) |
|---|---|---|
| What `smuga connect` said | "asked to connect" | **refused**: no key yet, nothing was changed, and how to give one |
| Our rules after | **36** | none |
| A connection out | **not made** | made |
| `smuga status` | "Waiting to connect", "internet is allowed only through the VPN" | "Not connected" |
| The service's log | "holding from the request", then every three seconds "the service has no key" | "refused: connect: the service has no key, so nothing is begun and nothing is held" |

- **Before, a new installation lost its internet at the first
  Connect**, and kept trying for a tunnel that could not come. It stayed
  so until `smuga disconnect`.
- **Now the request is refused at the door** and nothing is held. The
  two runs differ in nothing but the package.

### E. A newer package put over a running one (2026-12-09)

0.0.0.417 over 0.0.0.414, by `Add-AppxPackage` with nothing more said.

| | E0: the old one idle, with a key | E1: the old one holding (37 rules, no connection out) |
|---|---|---|
| The update | done | done |
| How the old service ended, by its own log | "user: quit": asked to stop | asked to stop: the attempt given up, "user: quit", **"kill-switch: released"** |
| The new service | running 2.2 s after | running 1.2 s after |
| Our rules after | none | **none** |
| A connection out after | made | **made** |
| `smuga status` after | "Not connected"; the key is there | **"Not connected"** |

- **Windows asks the service to stop, and does not end it by force.**
  So what the service does at an orderly stop is what an update does.
- **An update under a block opens the computer and leaves it open.** At
  an orderly stop the service disconnects, releases the rules and
  forgets what it was asked. Nothing is closed in between, and the new
  version does not connect again. Not a fault of the update: it is how
  a stop is written. It is what a hand-over from one version to the
  next has to change.
- **An idle service is replaced in about two seconds**, with its key
  kept and nothing held before or after.
- On a computer in daily use the same update was refused the same day
  (`0x80073D02`: Windows named the package's app as running, with only
  the service running). Here it was not. **Why the two differ is not
  known.**

### F. An update fetched from an address, by an App Installer file (2026-12-14)

Whole output for F and G: `results/run-2026-12-14.txt`. 0.0.0.417 added
from its file, given a made-up key and left idle; 0.0.0.422 on a web
server in the guest (experiment 033's), with an App Installer file that
names it; added by that file's address.

| | |
|---|---|
| The update | done, with nothing more said to Windows |
| The service | asked to stop; the new one running about a second later |
| The key | kept |
| Our rules, a connection out | none; made |
| The kill switch | "on" before (as 0.0.0.417 came), **"off" after**: no setting had been saved, so the new version's own was taken |

What Windows asked the server for, of the package's 1,628,383 bytes:

| Asked for | Bytes |
|---|---|
| The App Installer file | 418 |
| The package's first two bytes, five times | 10 |
| Its last 66,560 bytes (the list of files, the signature, the block list, the manifest), twice | 133,120 |
| Three runs of blocks: the service, the tray and the command-line program, each whole | 1,143,866 |
| `wireguard.dll` | **none** |
| **Of the package, in all** | **1,276,996 (78%)** |

- **Windows fetches what differs, by itself**: nothing was made for it
  but a server that answers for a range of bytes. What did not differ
  was `wireguard.dll`, as experiment 033 reckoned: an optimised build
  changes every block of our own three programs.
- **An App Installer file is all an update needs to be found**, where
  033 had added the new package by its own address.

### G. The kill switch as it comes (2026-12-14)

0.0.0.422, a made-up key, nothing else set.

| Step | Our rules | A connection out | `smuga status` |
|---|---|---|---|
| `smuga kill-switch` | | | "kill switch off" |
| Asked to connect; while it tries | none, and no provider | **made** | "Connecting", "kill switch off" |
| `smuga kill-switch on`, three seconds on | **none** | **made** | **"kill switch off"** |
| `smuga kill-switch off`, three seconds on | none | made | |
| `smuga disconnect` | none | made | |

- **As it comes, a connection being tried closes nothing** (decision
  0017).
- **Turned on while a connection was being tried, the kill switch was
  not on three seconds later**, though the command had said so. The
  service reads a request between the steps of an attempt, and with a
  server that does not answer an attempt runs for most of a minute; a
  request to turn the kill switch off, to disconnect or to stop ended
  that wait, one to turn it on did not. Mended in the product since:
  it ends the wait too.

The same run again that day, with 0.0.0.426, which has the mend
(`results/run-2026-12-14-again.txt`):

| Step | Our rules | A connection out | `smuga status` |
|---|---|---|---|
| Asked to connect; while it tries | none, and no provider | made | "kill switch off" |
| `smuga kill-switch on`, three seconds on | **37** | **not made** | **"kill switch on: internet is allowed only through the VPN"** |
| `smuga kill-switch off`, three seconds on | none | made | |
| `smuga disconnect` | none | made | |

- **Turned on, the kill switch is on at once**, also while a connection
  is being tried; turned off, it is off at once.

## What this does not show

- **An update that Windows finds by itself**: the App Installer file was
  added by a command. That a package installed from one looks there
  again without being asked, and when, was not waited for.
- **An update with Windows told it may close what is running**
  (`-ForceApplicationShutdown`): the lab's updates went through without
  it, so that way was not taken.
- **Windows' own question** (may this run as an administrator?): the
  commands are run as SYSTEM, which is already one. That `unblock`
  waits for the answer, and what it does at "no", is for a person to
  try.
- **Whether Windows ever clears `wireguard.sys` and the driver's entry
  among the services** once the package is gone from its store: they
  were there at every look, and no restart followed a removal.
- **Another product's WireGuard adapter beside ours**: the guest has
  none. That the driver is left while one is there is seen only with
  our own.
- **A real connection.**
- **Where the set-up program installed the product**: there `unblock`
  hands the work to it, as before.

## To run

    scripts/build.sh winhttp
    ../040-block-after-removal/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-commands-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.
