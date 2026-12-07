# Experiment 033: a service inside an MSIX package, and WireGuard's driver

Asked 2026-12-06. By Microsoft's pages an MSIX package carries no
driver, and may carry a service run as LocalSystem. Our driver is not
carried: `wireguard.dll` brings it in at run time, when the service
first asks for an adapter. May a service that arrived in a package do
that?

## What was built

- `service/main.rs`: a test service, with no crates. Started by
  Windows' service manager, it does what a file tells it, writes down
  what happened, and stops:
  - `adapter`: asks the `wireguard.dll` beside it for an adapter;
  - `drop`: first removes from its own token every privilege but three;
  - `rules-unnamed`, `rules-named`: adds a firewall rule that blocks
    every outgoing IPv4 connection and is kept across restarts, under a
    provider that names no service, or names this one;
  - `stay`: keeps running.

  At a prompt it does nothing but say where it is.
- `package/AppxManifest.xml`: a package whose one purpose is that
  service, as LocalSystem, by Microsoft's schema pages
  (`desktop6:Service`, the capabilities `packagedServices` and
  `localSystemServices`).
- `build.sh`: compiles, packs (`makeappx`) and signs (`signtool`) two
  versions of the package, 1.0.0.0 and 1.0.1.0, with a certificate made
  for the test by OpenSSL. Its key is a file under `built/`, in no
  certificate store.
- `scripts/guest-web-server.ps1`: a web server for the guest's own
  address that writes down which bytes of a file are asked for.
- `scripts/vm-msix-lab.ps1`: in the test virtual machine, eight runs,
  each from the same checkpoint. The guest holds WireGuard's driver 0.10
  and the library is 1.1, so making an adapter means installing a
  driver.

## Results

Whole output: `results/run-2026-12-06.txt`.

| | Registered the ordinary way | As the package's service |
|---|---|---|
| Registered by | `sc create` | Windows, from the manifest, when the package was added |
| Runs from | `C:\smuga\msixlab\classic` | `C:\Program Files\WindowsApps\SmugaMsixLab_...` |
| Kind, as Windows lists it | `WIN32_OWN_PROCESS` | `WIN32_PACKAGED_PROCESS` |
| Account; privileges in its token | LocalSystem; 28 | LocalSystem; 28 |
| `wireguard.dll` loaded from beside it | yes | yes |
| Driver 0.10 removed, 1.1 installed | yes | yes |
| Adapter made | yes | yes |
| Can write to its own folder | yes | yes |

- **Yes.** A LocalSystem service that arrived in a package had the
  library remove the old driver, install the new one and make an
  adapter, exactly as the same program did when registered the ordinary
  way.
- **Adding the package took** the certificate in the guest's Trusted
  People store (the machine's), an administrator's session, and
  `Add-AppxPackage`. Windows registered the service from the manifest.
- **Removing the package** took the package, its folder and the
  service's registration. Left behind: the driver (1.1), and the file
  the service had written under `C:\ProgramData`. Nothing of ours ran
  at removal.
- **The package's folder is not closed to the service itself.** As
  SYSTEM it wrote a file there (and removed it).

## Results of the later runs

Whole output: `results/run-2026-12-06-more.txt`.

### A service that removes its own privileges

Registered the ordinary way, and as the package's service: started with
28 privileges, it removed 25 from its own token (kept:
`SeChangeNotifyPrivilege`, `SeCreateGlobalPrivilege`,
`SeLoadDriverPrivilege`), and then had the library remove driver 0.10,
install 1.1 and make an adapter. The same in both.

So a packaged service, for which the manifest has no list of
privileges, can still come down to three by its own hand.

### Firewall rules after the service is gone

One rule, blocking every outgoing IPv4 connection, kept across restarts.
After each restart: is the rule in force, and is an outgoing connection
made?

| Provider | The service, at the restart | Rule | Connection |
|---|---|---|---|
| names no service (as the product's today) | deleted | in force | not made |
| names the service | there, starts with Windows | in force | not made |
| names the service | there, started by hand only | marked disabled by Windows | made |
| names the service | deleted | marked disabled by Windows | made |
| names the service, a package's | package there | in force | not made |
| names the service, a package's | package removed, no restart yet | in force | not made |
| names the service, a package's | package removed | marked disabled by Windows | made |

- **A provider that names no service holds whatever becomes of the
  service.** Microsoft's two pages disagree on this case; this is what
  Windows build 26300 does.
- **A provider that names a service holds only while that service is
  registered to start with Windows.** Otherwise, at the next start,
  Windows marks provider and rule disabled (flags 0x10 and 0x20). They
  are still listed; they no longer block.
- **Removing a package takes its service at once and nothing else.** A
  named rule goes on blocking until the next restart, and lets go then.
- **Not run:** an unnamed rule left by a package. From the first row and
  the last three it would go on blocking after the package is removed,
  with nothing of ours left on the computer to lift it.
- **Not tried:** whether a disabled rule comes back when the service is
  started by hand or set to start with Windows again.

### An update, fetched over HTTP

Version 1.0.0.0's service running; version 1.0.1.0 (633,795 bytes)
offered by the guest's own web server and added by its address. The two
differ in the manifest and in two of the test service's five blocks;
`wireguard.dll` is the same in both.

| Asked for (by `Microsoft-Delivery-Optimization/10.1`) | Bytes |
|---|---|
| The first two bytes, three times | 6 |
| The last 66,560 bytes: the list of files, the signature, the block list, the manifest | 66,560 |
| The test service's first block, as packed | 34,971 |
| The test service's fourth block, as packed | 26,991 |
| **In all** | **128,528 (20%)** |

- **Only the changed blocks were fetched.** Exactly the two blocks of
  the test service whose hashes differ, and none of `wireguard.dll`'s
  21.
- **The running service was replaced.** After the update the service was
  running again, as version 1.0.1.0, from the new package's folder. What
  it had been told (a file under `C:\ProgramData`) was still there.
- **It took** a web server that answers requests for a range of bytes,
  and nothing else of ours.

### What that would be worth for our own programs

Measured on this computer, not in the guest: two builds of the product a
week apart (99ef421 and the present one), packed as a package would be.

| | Blocks the same in both |
|---|---|
| Service, tray, command line | none |
| `wireguard.dll` | all |

- With `wireguard.dll` unchanged, 72% of the package would still be
  fetched: about 1,226,000 bytes, against 1,017,220 for the whole
  single-file setup of decision 0016.
- An optimised build moves code about, so a small change in the source
  changes every 64 KB block. The saving is in the files that do not
  change, and we have one.

## What this does not show

- **The product as a package.** What its set-up program does (the key,
  the folders' permissions, the firewall provider) would have to be
  done by the service or not at all.
- **A certificate that computers already trust,** and whatever a store
  asks before it accepts the two capabilities.
- **An update offered by an `.appinstaller` file,** which is how a
  package finds its own updates. Here the new package was added by its
  address.
- **The product on fewer privileges inside a package.** The test service
  removed its own; the product does not yet (experiment 032 gave it the
  list at registration, which a manifest has no place for).

## To repeat

```
scripts/build.sh winhttp
experiments/033-msix-service/build.sh
```

then, elevated, on the host, with the guest off (it is put back by its
checkpoint):

```
sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-msix-lab.ps1 `
    -Repo <repository> -PasswordFile <file> -Log <full path of a file> [-Runs classic,msix]
```

Every path in full: the elevated window does not start in the folder it
was asked from, and a script given by a path from here is not found
(nothing runs, and nothing says so).
