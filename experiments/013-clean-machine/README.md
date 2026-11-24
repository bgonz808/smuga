# 013: does smuga's tunnel work on a machine that never had Nord's client?

Status: planned. One input checked on 2026-11-24; the test itself needs a
virtual machine that does not exist yet.

## Question

Every run so far was on a machine where Nord's client had already
installed the WireGuard kernel driver, and used a `wireguard.dll` copied
from that client. On a clean Windows 11 install, with the WireGuard
project's own `wireguard.dll`, does the harness from
`experiments/011-full-tunnel-dns` bring up a tunnel?

The same virtual machine is where kill-switch persistence across a crash
and a reboot will be tested, because that can leave a machine offline.

## Checked so far: where `wireguard.dll` comes from

Downloaded from `https://download.wireguard.com/wireguard-nt/` into
`third_party/wireguard-nt-upstream/` (not tracked).

| File | SHA-256 |
|---|---|
| `wireguard-nt-0.10.1.zip` | `772c0b1463d8d2212716f43f06f4594d880dea4f735165bd68e388fc41b81605` |
| its `bin/amd64/wireguard.dll` | `d2ad6ce25634776f5067fd9d5750a5e3d2add1adde98eb1f56a2df194d0e9cbb` |
| `wireguard-nt-1.1.zip` | `dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace` |
| its `bin/amd64/wireguard.dll` | `b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3` |

- **The copy inside Nord's client is byte-for-byte the WireGuard
  project's 0.10.1 release.** Same hash as the file used in experiments
  007, 008 and 011. Nothing of Nord's is needed to obtain it.
- The release's `LICENSE.txt` ("Prebuilt Binaries License") forbids
  redistribution without consent "except insofar as the Software is
  distributed alongside other software that uses the Software only via
  the Permitted API", the API being `wireguard.h`. `libtelio` uses it
  through that API. This reads as permitting us to ship the unmodified
  DLL beside our program; it is our reading, not legal advice.
- The download page now lists only version 1.1. Version 0.10.1 is still
  downloadable by name. 1.1 has not been tried with `libtelio`.

## Plan

Hyper-V is present on the development machine (`vmms` running, `Get-VM`
available), although it reports Windows 11 Home, where Microsoft says
Client Hyper-V is not offered.

Installer image, verified against the hash on Microsoft's download page:
`Windows11_Client_x64_en-us_26300_9457.iso`, SHA-256
`bd4307df32bc8af33b39ccecb1174aeb345386630f89a2b86c7a4e36b55ea650`.
Build 26300 is Windows 11 version 26H2. Edition: Pro (index 6 of 11;
24.9 GB uncompressed).

The disk is built directly from the image with Microsoft's own tools; no
interactive setup and no third-party scripts. Recipe, from research on
2026-11-24 (sources are Microsoft's documentation unless marked):

| Step | Action | Standing |
|---|---|---|
| 1 | Dynamic VHDX, GPT: EFI 200 MB FAT32, MSR 16 MB, NTFS for Windows. No recovery partition | Layout documented; omitting recovery is community practice |
| 2 | `DISM /Apply-Image ... /Index:6 /Compact` | Documented |
| 3 | `bcdboot W:\Windows /s S: /f UEFI` | Documented |
| 4 | Remove consumer apps with `/Remove-ProvisionedAppxPackage` from an explicit list. Keep the Store, App Installer, the Windows Security app and all frameworks. Leave Edge and WebView2 | Commands documented; the list is community practice |
| 5 | Answer file at `\Windows\Panther\unattend.xml`: locale, one local administrator, hide the EULA, online-account and wireless pages | Documented; full suppression of setup pages on this build is untested |
| 6 | Offline registry: defer Windows Update by policy; switch off app auto-install in the default user profile | Update policy documented; the rest community practice |
| 7 | Create the VM: generation 2, Secure Boot, virtual TPM, 4 processors, 8 GB | Documented requirements |
| 8 | First boot, over PowerShell Direct: `powercfg /h off`, `DISM /Online /Set-ReservedStorageState /State:Disabled` | Documented. Reserved storage cannot be set offline |
| 9 | Verify the firewall services and Defender are running, then checkpoint "clean" | |

Deliberately not done, because the tests need a normal machine: removing
or disabling Defender, the firewall, Windows Update's services, Edge or
WebView2; deleting from the component store; bypassing hardware checks or
driver signing. That rules out tiny11 Core, MicroWin's removal options and
AtlasOS-style playbooks. Research found no trojanised official release of
those projects, but did find impersonation sites and untrustworthy
prebuilt images; none of their code is used here.

Then:

1. Copy in the experiment 011 harness and the upstream `wireguard.dll`.
2. Owner enters the Nord token once inside the virtual machine; the key
   is cached there as on the host.
3. Run the harness through PowerShell Direct, which reaches the guest
   from the host without using the guest's network, so a blocked guest
   stays controllable.
4. Revert to the checkpoint between destructive tests.

## Not yet decided

- Pro or Pro N: research gave no reason to prefer N beyond about 0.7 GB
  and fewer media apps to remove, so Pro, as the owner chose.
- Which version of `wireguard.dll` to ship: 0.10.1 (tested, same as
  Nord's) or 1.1 (current upstream, untested).
