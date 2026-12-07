# Experiment 038: where a packaged service can keep its data; the tray and the names to type at a desktop

Asked 2026-12-07, after experiment 037: the product's service runs from
a package, and what it keeps beside itself is lost at every update and
readable by users. Two things 037 left open.

**A. Where can the data live?** It should outlive an update and go
with the package: a key left on a computer after its program is gone
is the worst thing to leave. A folder under `C:\ProgramData` would
outlive the update and the package both, since nothing of ours runs
when a package is removed.

Windows has a place made for this, by the Windows App SDK's written
design (read 2026-12-07): a package can ask in its manifest for a
folder for the whole computer,
`%ProgramData%\Microsoft\Windows\AppRepository\Families\ApplicationData\<family>\Machine`,
which is made when the package is installed, removed with the last
package of its family, writable by SYSTEM and Windows' installer
alone, and which "processes running as LocalSystem (e.g.
`<desktop6:Extension Category="windows.service">`) can use". The
element is in the Windows SDK's own schema
(`AppDataManifestSchema.xsd`, in the SDKs for builds 26100 and 28000).
The Windows App SDK's release notes tie the making of the folder to
that SDK being on the computer. Is it made on a clean Windows, without
it? If the service makes the folder itself, is it still removed with
the package?

**B. Do the tray and the names to type work for a person at a
desktop?** In 037 they would not start from the session the test
machine is reached by.

Run in the test machine, 2026-12-07. In short:

- **The folder a manifest asks for is the one.** Windows had made it
  before the service first started; the next version found what the
  first had written; and when the package was removed, the folder went
  with it, at once. SYSTEM and Windows' installer may write there,
  administrators may read, and nobody else may do anything.
- **Every other place outlives the package**: `C:\ProgramData`, the
  service account's own folder, the package's data folder in that
  account (which Windows had not made and did not take away), and the
  registry. Only `data` beside the program goes with it, and that is
  lost at every update too.
- **A packaged service's writes land where it writes them.** Nothing
  was kept apart for the package, in files or in the registry.
- **The names to type work at a desktop.** `smuga status`, typed by a
  signed-in user without an administrator's rights, reached the
  service and answered; `smuga key` asked for the token.
- **The tray was not seen running**, neither after sign-in (Windows had
  it marked to start) nor after it was started from the app list. Why
  is not known, and two lines of the lab's own output there were
  spoiled.
- **The test machine already had the Windows App SDK's packages**, some
  as parts of Windows. So this does not show a Windows without them.

## What was built

- `service/main.rs`: a test service, with no crates. As the package's
  LocalSystem service it goes through six places. In each it says
  whether the folder and a marker of an earlier start were there; if no
  marker was, it makes the folder and writes one, naming its version.
  It also says where the marker really lies and who may do what in the
  folder.
- `package/AppxManifest.xml`: that service, and the request for the
  folder for the whole computer.
- `build.sh`: two versions of that package, and the product's programs
  in a package as in 037, all under one certificate made for the test.
- `scripts/vm-data-lab.ps1`: in the test virtual machine.

| Place | |
|---|---|
| `beside` | `data` beside the program: where the product keeps its own today (037: lost at an update) |
| `programdata` | `C:\ProgramData\smuga-datalab` |
| `local` | the service account's own `%LOCALAPPDATA%` |
| `localstate` | the package's own data folder for that account: `%LOCALAPPDATA%\Packages\<family>\LocalState` |
| `machine` | the package's folder for the whole computer, asked for in the manifest |
| `registry` | `HKLM\SOFTWARE\smuga-datalab` |

## The pass

| Step | Looked at |
|---|---|
| The data lab's package is added | at the service's first start: which folders Windows had made, where each marker really lies, who may do what there |
| The next version is added over it | which markers the new version finds |
| Windows is restarted | the same |
| The package is removed, and Windows restarted | which places and markers are left, seen from outside the package as SYSTEM |
| The product's package is added; the guest is set to sign its user in by itself; Windows is restarted | at that user's desktop, without an administrator's rights: `smuga status` and `smuga key` by the name to type; whether the tray was started at sign-in; the tray started from the Start menu's list |

No tunnel is made and no key is given.

## Results

Whole output: `results/run-2026-12-07.txt`.

### A. Where the data can live

| Place | Made by Windows | After the update, the new version found the old marker | After the removal | Who may do what there |
|---|---|---|---|---|
| `beside` | no | **no**: a new folder | gone with the package | SYSTEM and Windows' installer write; users read |
| `programdata` | no | yes | **still there** | SYSTEM and administrators write; **users read, and may make files** |
| `local` | no | yes | **still there** | SYSTEM and administrators |
| `localstate` | **no** | yes | **still there** | SYSTEM and administrators |
| `machine` | **yes** | yes | **gone**, at once | SYSTEM and Windows' installer write; administrators read; nobody else anything |
| `registry` | | yes | **still there** | |

- The same after a restart in each state.
- **Nothing was kept apart for the package.** Each marker lay at the
  path it was written to, and SYSTEM saw each from outside the
  package, the registry's too.
- **The package's own data folder in the service's account was not
  Windows' doing**: it was not there, the service made it, and it
  stayed when the package went.
- **A plain folder under `C:\ProgramData` takes its permissions from
  above**: users may read it and make files in it. A program that
  keeps anything there has to seal the folder itself, and has to mind
  that a user can have made the folder first.
- **The folder for the whole computer** is sealed by Windows:
  permissions of its own, taking nothing from above; administrators
  read and no more. Users cannot read it, so what the tray and the
  command-line program read from the service's data today (the
  addresses that last answered) cannot be kept there for them.
- **Before the test, the machine held** the Windows App SDK's runtime
  as packages, two of them of the kind that is part of Windows (their
  names end in `CBS`). The design ties the making of the folder to
  that runtime. What a Windows without it does, or an older one, is
  not shown.

### B. At a desktop

The guest signed its user in by itself (`quser`: at the console,
active). Everything below was run in that session, without an
administrator's rights.

| | Seen |
|---|---|
| `where.exe smuga` | found: the name to type, in the user's own `WindowsApps` folder |
| `smuga status`, typed | **answered** by the service: not connected, kill switch on, and the note about the installation (037) |
| `smuga key`, typed | **started**: said what it is for, asked for the token, and waited (nobody typed; stopped after 40 s) |
| The tray's start at sign-in, as Windows keeps it | on |
| The tray, within a minute of sign-in | **not running** |
| The tray, started from the app list | **not running** 8 s later; no log of its own anywhere it would write one |
| After the package's removal | the service gone, the name to type gone |

- **The tray is the open question.** Its first act when it starts is a
  line in its own log, and no log was made: it never got that far. The
  command that started it left no word here (see the next point), so
  whether Windows refused it, or it ended at once, is not known.
- **A fault of the test:** `smuga key`, stopped at its time limit, went
  on running and held the file the next commands write to. The two
  lines after it that repeat its words (the tray's start, the second
  `smuga status`) are not those commands' own.

## What follows for the product

1. **In a package, the service keeps its data in the folder the
   manifest asks for.** It is the only place found that outlives an
   update and goes with the package; Windows makes and seals it. The
   key goes in a folder inside it that the service closes to all but
   SYSTEM, as set-up does today.
2. **What users' programs read from the service's data** has to reach
   them another way: over the pipe, or in a place of its own.
3. **Installed by set-up**, the data can stay where it is: set-up's own
   removal takes it away.
4. **If Windows has not made the folder** (an older Windows, perhaps),
   the service has to say so and not quietly keep a key somewhere that
   outlives it. To be decided.

## What this does not show

- **A Windows without the Windows App SDK's runtime**, or older than
  this one.
- **Why the tray did not run.**
- **The folder with more than one package of the family on the
  computer.**

## To run

    scripts/build.sh winhttp
    experiments/038-package-data/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-data-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The packages are for the test machine. They are not passed on to
anyone.
