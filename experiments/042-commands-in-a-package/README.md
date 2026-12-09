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

**Built, not yet run.**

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

## What this will not show

- **Windows' own question** (may this run as an administrator?): the
  commands are run as SYSTEM, which is already one. That `unblock`
  waits for the answer, and what it does at "no", is for a person to
  try.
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
