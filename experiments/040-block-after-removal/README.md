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

Run in the test machine, 2026-12-07. In short: **yes to both.**

- **In the service's name, the block went at the restart after the
  product was gone**, and held until then.
- **In no service's name, it held after the restart**, with nothing of
  ours left on the computer: what the change is for.
- **While the product is there, the block held through the service
  being ended by force and a restart**; `smuga disconnect` opened it.
- **A package removed while the service runs: the block went at
  once.** (The service releases on an orderly stop; that Windows gave
  it one is concluded from this, not read: the log went with the
  package.)
- **The product's own package was added by Windows**, the service in
  it ran, took a key and held.
- Windows' own list of our rules was not read: a fault of the lab's
  script. What is said here is from connections made or not made.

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

## Results

Whole output: `results/run-2026-12-07.txt`.

A connection out, tried by the lab's own PowerShell. In every run it
was made before anything was asked, and not made once the service held
(36 rules, by its log).

| Run | The service ended by force | The package removed, no restart yet | After the restart |
|---|---|---|---|
| A: in the service's name | not made | not made | **made** |
| B: in no service's name | not made | not made | **not made** (tried for 90 s; the guest had its address) |
| C: in the service's name, the service running | | **made** | |
| D: in the service's name, the package left | not made | | **not made** (tried for 90 s); after `smuga disconnect`: made |

- **A and B differ in the one line of the options and in nothing
  else**, and in the end: with the rules in the service's name the
  computer had its internet back after a restart; without, it did not,
  and nothing of ours was on it any more.
- **The service said whose name the rules were in**, each time, in its
  log: "in the name of the service smuga-poc: Windows lets them go at
  the restart after smuga is removed ..." and, in B, "in no service's
  name (block_outlives_service=1): they hold whatever becomes of
  smuga ...".
- **D: the default does not give the block up to a crash or a
  restart.** The service was started by Windows, found 37 of its rules
  still in place and the request it had been given, and held again
  ("Internet is paused and I keep trying; Disconnect to stop").
- **C: with the service running, the block went the moment the
  package was removed.** Nothing but the service removes its rules, and
  it does so on an orderly stop; so Windows stopped it in order. That
  is concluded, not read: the service's log went with the package. So
  a block is left behind only when the service is not running at that
  moment: it died, or was ended.
- **The product's own package**: `smuga_0.0.0.389_x64__...`, added by
  Windows four times. A version that begins 0.0.0 is accepted.

Two faults of the lab's script:

- **Windows' own list of our provider and rules was not read**, at any
  step. `netsh wfp show state` writes several documents into one file,
  and the script took it for one. So that the rules were listed as
  disabled after the restart in A (as experiment 033 saw of its own
  rule) is not seen here; that they no longer blocked is. Mended in the
  script, not run again.
- **In D the service's log was read 3 s after `smuga disconnect` and
  did not yet have it.** The connection out was made within the 30 s it
  was then tried for. How long the service took to act on the
  disconnect while waiting for a handshake is therefore not known, and
  worth a look.

## What this does not show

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
