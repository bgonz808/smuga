# Experiment 037: the product's programs, unchanged, in a package

Asked 2026-12-07. Experiment 033 showed a package can carry a
LocalSystem service that brings in WireGuard's driver. The product's
programs know nothing of packages: they keep their data beside
themselves, expect the set-up program to have prepared the folders and
the key, and look for each other in `C:\Program Files\smuga-poc`. Put
in a package as they are, what works and what does not? The answer is
the list of what has to change before the product can be one.

**Built, not yet run.**

## What was built

- `package/AppxManifest.xml`: the service as 033 found a package can
  carry one, under the name the other programs look for it by
  (`smuga-poc`), started with the word set-up starts it with (`run`);
  the tray as the application, set to start at sign-in; the
  command-line program and the set-up program each with a name to
  type.
- `build.sh`: packs and signs two versions, 1.0.0.0 and 1.0.1.0, from
  the programs in `built/winhttp`, byte for byte. They differ in the
  manifest's version alone. The certificate is made for the test, as
  in 033.
- `scripts/vm-package-lab.ps1`: in the test virtual machine, one pass.

Found while building, before any run:

- **A package may give a name to type once for each application.**
  `makeappx` refused two in one application ("must only be declared
  once"). So the command-line program and the set-up program are each
  an application of their own in the manifest, hidden from the Start
  menu.
- **The package is 1,743,488 bytes**, against 1,017,220 for the
  single-file set-up of decision 0016 (measured with an earlier build)
  and 1,701,003 for the same files in a zip.

## What the pass looks at

| Step | Looked at |
|---|---|
| The package is added | Is the service registered and running: from where, as what, started how. What it has written beside itself in the package's folder. The last of its log. Does the command-line program reach it: by the name to type, by its full path, as SYSTEM. Is the tray set to start at sign-in. Rules of ours; the way out |
| The key step, from the package | `smuga key` with nothing given it to read: does it run from there |
| A file is put in the data folder, and version 1.0.1.0 added over 1.0.0.0 | Is the file still there. Is the old version's folder. Does the service run again, and from where |
| The set-up program, by its name to type | `unblock`: does it run from a package, and what does it find |
| Windows is restarted | Does the service start with it |
| The package is removed, and Windows restarted once more | What is left of ours: folders, names to type, rules. Does anything still block |

No tunnel is made and no key is given: the service is asked for its
status and nothing else.

## What this will not show

- **The tray at a desktop.** The test machine is reached without one.
- **A connection**, and so the kill switch after a removal (experiment
  033 has that for a rule of the test service's).
- **An update fetched by address**, which 033 has.

## To run

    scripts/build.sh winhttp
    experiments/037-product-package/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-package-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The packages are for the test machine. They are not passed on to
anyone.
