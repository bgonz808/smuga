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

**Built, not yet run.**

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

## To run

    scripts/build.sh winhttp
    experiments/038-package-data/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-data-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The packages are for the test machine. They are not passed on to
anyone.
