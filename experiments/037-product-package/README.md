# Experiment 037: the product's programs, unchanged, in a package

Asked 2026-12-07. Experiment 033 showed a package can carry a
LocalSystem service that brings in WireGuard's driver. The product's
programs know nothing of packages: they keep their data beside
themselves, expect the set-up program to have prepared the folders and
the key, and look for each other in `C:\Program Files\smuga-poc`. Put
in a package as they are, what works and what does not? The answer is
the list of what has to change before the product can be one.

Run in the test machine, 2026-12-07. In short:

- **The service runs from a package as it is.** Windows registered it
  from the manifest, started it as LocalSystem, started it again after
  an update and after a restart, and it answered `smuga status`.
- **What it keeps beside itself does not survive an update.** The new
  version came in a new folder, the old folder went, and the service's
  log began again from its first line.
- **The package's folder is not the service's to seal.** Windows gives
  it to SYSTEM and to its own installer to write, and to users to
  read, and what the service makes there inherits that: a key kept
  there would be readable by every user.
- **The service's look at its own installation finds three faults**,
  each a thing the set-up program does and a package has no step for.
- **The set-up program looks in the wrong place**: `unblock` went to
  `C:\Program Files\smuga-poc`.
- **The names to type were made and could not be started** from the
  session the test machine is reached by. Whether they start for a
  person at a desktop is not shown; nor is the tray.
- **Removal took the package and the service**, and nothing blocked
  afterwards (nothing had ever connected).

So the first thing to change is where the data lives.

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

## Results

Whole output: `results/run-2026-12-07.txt`.

| | Seen |
|---|---|
| The package added | done; at `C:\Program Files\WindowsApps\SmugaProductLab_1.0.0.0_x64__...` |
| The service | registered by Windows; running, starts with Windows, LocalSystem; started as `"...\smuga-service.exe" run`; kind `WIN32_PACKAGED_PROCESS` |
| The limits it places on itself | all six set, as when installed by set-up |
| What it wrote beside itself | `data\log\service.log`, in the package's folder |
| `smuga status`, by its full path, as SYSTEM | answered: not connected, kill switch on, and a note that the installation needs attention |
| `smuga status`, by the name to type | **not started**: "The file cannot be accessed by the system" |
| `smuga status`, by its full path, as the session's administrator | **not started**: "Access is denied" |
| `smuga key`, by the name to type | **not started**, the same |
| The next version added over it | done; a new folder, the old one gone; the service running again, from the new one |
| The service's log after the update | **begins again**: the lines of before are gone with the old folder |
| `smuga-setup unblock`, as SYSTEM | failed: it looked for `C:\Program Files\smuga-poc\data\secret` |
| After a restart | the service running; its log went on from before the restart |
| The tray's start at sign-in | no record found where it was looked for; nobody was at a desktop |
| The package removed | the package and the service gone; no rules of ours; the way out as before, also after a restart |

- **Who may do what in the package's folder**, as the service itself
  read it: SYSTEM and Windows' installer (TrustedInstaller) may write;
  users may read, and run with the package's identity; administrators,
  as such, may list its folders and no more. So Windows keeps the
  programs from administrators, which the set-up program does by its
  own sealing;
  and it lets users read whatever lies there, the service's `data`
  with it, since that inherits.
- **The three faults the service finds** (`intact.rs`): the folder
  that holds the key is not there; the install folder "can be written
  by more than SYSTEM" (Windows' installer); there is no record of
  what was installed. Each is right about what it sees and wrong for a
  package: none is damage.
- **The session the test machine is reached by is not a desktop.**
  Windows counted it as an interactive one, and the names to type were
  there for its user; started, each gave "The file cannot be accessed
  by the system". An administrator starting the program by its full
  path was refused: the folder lets administrators read folders, and
  run programs only with the package's identity.
- **A fault in the test:** the file meant to be put in the data folder
  before the update was not made (the command's own output went to
  the wrong place). What the update does to the folder is shown by the
  service's log instead.
- **Of what was there after the removal** (`C:\Program Files\smuga-poc`
  and the user's own `smuga` folder), the user's folder was there
  before the test. Whether the other was is not known: it was not
  looked for before. `unblock` may have made it.

## What follows for the product

1. **The data moves out from beside the program**, to a folder of its
   own that the service makes and seals: it must outlive an update,
   and must not inherit the package's permissions.
2. **The look at the installation needs a form for a package**: the
   programs are Windows' to guard there, and there is no set-up to
   have written anything down.
3. **Everything that names `C:\Program Files\smuga-poc`** (the set-up
   program's `unblock`, the tray's and the command-line program's
   reading of what the service keeps for them) must find the data
   where it now is.
4. **A home for what set-up does after installing**: `unblock`,
   `option`, giving the service the key.

## What this does not show

- **The tray, and the names to type, at a desktop.** The test machine
  is reached without one.
- **A connection**, and so the kill switch after a removal (experiment
  033 has that for a rule of the test service's).
- **An update fetched by address**, which 033 has.
- **What the removal leaves in the user's own account**, beyond the
  places looked at.

## To run

    scripts/build.sh winhttp
    experiments/037-product-package/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-package-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The packages are for the test machine. They are not passed on to
anyone.
