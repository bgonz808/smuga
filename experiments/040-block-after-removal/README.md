# Experiment 040: the block, after the product is gone

Asked 2026-12-07. The kill switch's rules are kept by Windows across
restarts. Until now they were in no service's name, and held whatever
became of the service. A package is removed by Windows with no program
of ours running, so a block left by one would have had nothing left on
the computer to lift it.

The product was changed (f75c4c2): the rules are in the service's name,
and by experiment 033 Windows should let them go at the restart after
the service is gone. `block_outlives_service=1` in the service's
options keeps them as they were. Does the product do that, in its own
package, in the test machine? And does the block still hold through a
restart while the product is there?

This is also the first time the product's own package
(`scripts/package.sh`, `crates/package/AppxManifest.xml`) is added to a
Windows.

**Built, not yet run.**

## What was built

- `build.sh`: the product's package from `scripts/package.sh`, signed
  with a certificate made here for the test machine alone.
- `scripts/vm-block-lab.ps1`: in the test virtual machine, four runs,
  each from the same checkpoint.

## How the block is had

The service is given a made-up key (32 random bytes, nobody's) and
asked to connect. It holds from the request, before any tunnel. No
tunnel comes of it: a server does not answer a key it does not know.
What leaves the guest is what the service sends while trying: requests
to Nord's API, and handshakes no server answers.

## The runs

| Run | The rules | What is done | Asked |
|---|---|---|---|
| A | in the service's name (as the product is now) | the service ended by force; the package removed; Windows restarted | Does the block hold until the restart, and go at it |
| B | in no service's name (`block_outlives_service=1`) | the same | Does the block hold after the restart, as it would have before the change |
| C | in the service's name | the package removed while the service runs and holds | What Windows does to the service, and what becomes of the block |
| D | in the service's name | the service ended by force; the package left; Windows restarted; then `smuga disconnect` | Does the block still hold through a restart while the product is there; does disconnect open it |

After every step: whether a connection out is made (by the lab's own
PowerShell, a program the rules let through nowhere), and our provider
and our rules as Windows lists them (`netsh wfp show state`): whose
name the provider is in, and how each is marked.

B is the run that says what the change is worth: the same steps, on the
rules as they were.

## What this will not show

- **A real tunnel.** The block is the one held before a tunnel; the
  rules that admit a tunnel are not installed here.
- **A set-up installation.** `smuga-setup uninstall` removes the rules
  itself, as before.
- **A service kept from starting by an administrator** (set to start by
  hand, or disabled). By experiment 033 the rules go at the next restart
  then too: the cost of the default.

## Seen while building

- `makeappx` made two different files from the same folder, minutes
  apart (the packages' SHA-256 differ; the files in them do not). So a
  package is not yet made the same twice.

## To run

    scripts/build.sh winhttp
    experiments/040-block-after-removal/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-block-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The package is for the test machine. It is not passed on to anyone.
