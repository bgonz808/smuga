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
available), although it is Windows 11 Home.

1. Owner downloads a Windows 11 installer image from Microsoft.
2. Create a generation 2 virtual machine with a virtual TPM, on the
   existing "Default Switch". Needs elevation; does not touch the host's
   network.
3. Owner installs Windows in the virtual machine's console with a local
   account.
4. Checkpoint "clean".
5. Copy in the experiment 011 harness and the upstream `wireguard.dll`.
6. Owner enters the Nord token once inside the virtual machine; the key
   is cached there as on the host.
7. Run the harness through PowerShell Direct, which reaches the guest
   from the host without using the guest's network, so a blocked guest
   stays controllable.
8. Revert to the checkpoint between destructive tests.

## Not yet decided

- Which version of `wireguard.dll` to ship: 0.10.1 (tested, same as
  Nord's) or 1.1 (current upstream, untested).
