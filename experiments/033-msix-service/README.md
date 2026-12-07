# Experiment 033: a service inside an MSIX package, and WireGuard's driver

Asked 2026-12-06. By Microsoft's pages an MSIX package carries no
driver, and may carry a service run as LocalSystem. Our driver is not
carried: `wireguard.dll` brings it in at run time, when the service
first asks for an adapter. May a service that arrived in a package do
that?

## What was built

- `service/main.rs`: a test service, with no crates. Started by
  Windows' service manager, it asks the `wireguard.dll` beside it for an
  adapter, writes down what happened (where it runs from, its
  privileges, the driver before and after, what the library said), and
  stops. At a prompt it does nothing but say where it is.
- `package/AppxManifest.xml`: a package whose one purpose is that
  service, as LocalSystem, by Microsoft's schema pages
  (`desktop6:Service`, the capabilities `packagedServices` and
  `localSystemServices`).
- `build.sh`: compiles, packs (`makeappx`) and signs (`signtool`) with
  a certificate made for the test by OpenSSL. Its key is a file under
  `built/`, in no certificate store.
- `scripts/vm-msix-lab.ps1`: in the test virtual machine, two runs from
  one checkpoint. The guest holds WireGuard's driver 0.10 and the
  library is 1.1, so making an adapter means installing a driver.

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

## What this does not show

- **The product as a package.** What its set-up program does (the key,
  the folders' permissions, the firewall provider) would have to be
  done by the service or not at all.
- **Rules of ours after a removal.** None were made here. A rule that
  outlives the service would be left as the driver was.
- **A certificate that computers already trust,** and whatever a store
  asks before it accepts the two capabilities.
- **A new version of the package arriving while the service runs.**
- **The service on fewer privileges** (experiment 032). The manifest
  has no place for the list.

## To repeat

```
scripts/build.sh winhttp
experiments/033-msix-service/build.sh
```

then, elevated, on the host, with the guest off (it is put back by its
checkpoint):

```
sudo powershell -NoProfile -ExecutionPolicy Bypass -File experiments\033-msix-service\scripts\vm-msix-lab.ps1 `
    -Repo <repository> -PasswordFile <file> -Log <file>
```
