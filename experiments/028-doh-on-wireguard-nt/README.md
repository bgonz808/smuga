# 028: why the product could not connect on the owner's computer

Status: run on 2026-12-05. **Cause found, remedy in the product, proved
in the virtual machine, and on the owner's computer in a real
connection** (installed as `c9ea4c7`; see the end).

## Question

On 2026-12-04 the installed product (`7240df2`) never finished
connecting: experiment 027's speed run gave up after 90 s, saying the
handshakes to two US servers never completed. Why?

## What the service's log said (the owner's computer)

Read once, elevated, addresses masked; nothing else touched. Every
attempt, 90 in a row, went the same way:

- the tunnel's post-quantum key exchange was agreed with the server;
- about a second later the attempt failed:
  `SetInterfaceDnsSettings (DNS over HTTPS) failed with Windows error 1021`.

So the handshakes worked. The product tore each connection down because
Windows refused its DNS-over-HTTPS setting for the tunnel adapter (the
owner's choice in `data\options`, decision 0009). Error 1021 is
ERROR_CHILD_MUST_BE_VOLATILE: "Cannot create a stable subkey under a
volatile parent key".

## Where (the owner's computer, read only)

Windows keeps an adapter's DNS-over-HTTPS setting as a lasting key,
`DohInterfaceSettings`, under the adapter's own key:
`HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{adapter GUID}`.
Windows will not put a lasting key under a volatile one.

Whether a key is volatile was read with `NtQueryKey`'s flags class
(undocumented; checked first against `HKCU\Volatile Environment`, which
it reports volatile, and `HKCU\Environment`, lasting). Under
`InterfaceSpecificParameters`:

| Keys | Kind |
|---|---|
| The Wi-Fi card's three, and four of absent adapters, each with `DohProfileSettings` (written by Settings) | lasting |
| One of an absent adapter, with `DohInterfaceSettings` | lasting |
| Tailscale's, OpenVPN Connect's two, and seven of absent adapters, all empty | **volatile** |

Two of the absent ones were matched to their adapters by the identity
libtelio derives from the adapter's name (`shared_driver.rs`,
`identifier`): `{0260FD2C…}` is **smuga's** (name `smuga`, first try),
`{FC01FCD5…}` is NordLynx's, Nord's own app's.

**All ten volatile keys were last written in the same second,
2026-12-04 17:24:32 UTC**, absent adapters' included. Windows had been
running since 2026-11-24. In that second Windows logged "The system is
exiting Modern Standby" and a network state change: the laptop woke
from sleep. Something then gave every interface Windows remembers that
had no key of its own a volatile one. A volatile key lasts until a
restart, so every connection after it failed.

Who wrote them is **not established**: Windows' own resume path, or one
of the VPN programs running there (Tailscale, OpenVPN Connect).

## Method (the virtual machine)

`dohlab/` (Rust; `main.rs` says it all) makes a WireGuard-NT adapter as
libtelio makes the product's, with the product's own `wireguard.dll`
(1.1, as installed on the owner's computer), and runs the steps given:
create, up, address (10.5.0.2/32), report, the product's call
(`helpers::set_dns_https` copied), network changes, and the remedies.
It compiles the product's `shared/dns_https.rs` unchanged.
`scripts/vm-doh-wgnt-lab.ps1` runs it in the clean guest, from a
checkpoint restored afterwards.

## Results (the virtual machine)

**First pass, as the guest comes** (WireGuard-NT 1.1). The call works,
with the adapter made only, or brought up and given an address. The
adapter's key does not exist until the call makes it, lasting. So the
driver version is not the cause.

**Second pass, network changes.** Neither a restart of the guest's
network card nor a change of its DNS servers made a key for the
adapter, present or gone; the call works after both. Waking from sleep
could not be tried in the guest. So the owner's state was made by hand
for the third pass.

**Third pass, the owner's state made by hand** (`results/vm-third-pass.txt`;
the second pass is `results/vm-second-pass.txt`):

| Run | State | Result |
|---|---|---|
| 1 | A volatile key left by an earlier adapter of the same identity; no remedy | **Windows error 1021**, as on the owner's computer |
| 2 | The same; the product's remedy | first call 1021; key made lasting; second call done. The setting kept through a network-card restart |
| 3 | The key made volatile while the adapter is up; the product's remedy | the same |
| 4 | Nothing wrong; the product's remedy | first call done; nothing replaced |

The failure is reproduced, the product's own code (compiled from
`shared/dns_https.rs`) gets past it, and does nothing when nothing is
wrong. The retry around it in `helpers.rs` is four lines and is not
itself run here: that needs a connection, in the guest with the owner's
Nord account, or on the owner's computer with the owner's yes.

## Remedy (the product)

`shared/dns_https.rs`: `PARENT_VOLATILE` (1021) and
`make_parent_lasting(key)`, which deletes the adapter's key, with
anything under it (only volatile keys can be), and makes it again a
lasting one. Only the parent of a name `key_of` could have made: the
same guard as `delete`, and the unit test now holds both to it.

`service/src/helpers.rs`, `set_dns_https`: if Windows answers 1021, the
key is made lasting, the event logged ("Windows held the adapter's DNS
settings key as a volatile one (error 1021); made it a lasting one"),
and the call made once more. Nothing changes when Windows does not
answer 1021.

The resolver of our own (decision 0013) does not need this call: it
points Windows at 127.0.0.1 with plain settings, kept elsewhere.

## On the owner's computer (2026-12-05, `c9ea4c7`)

The owner connected from the tray (fastest server, then the kill switch
on), with the adapter's key still volatile from the wake of 2026-12-04:
no restart since 2026-11-23. Read afterwards, nothing changed; the log
read elevated, addresses masked:

- 12:47:10 UTC, Connect; 1.4 s later the adapter made and the
  post-quantum key agreed;
- 12:47:12.235, `dns: Windows held the adapter's DNS settings key as a
  volatile one (error 1021); made it a lasting one`;
- 18 ms later DNS over HTTPS set (Quad9, then Cloudflare, nothing
  else), and connected at the first attempt (1,588 ms);
- 12:47:23, Windows finds names over HTTPS only, and a name signed
  wrongly on purpose is refused.

The adapter's key and `DohInterfaceSettings` under it now read lasting
(`NtQueryKey`, with `HKCU\Volatile Environment` and `HKCU\Environment`
as the controls), both last written at 12:47:12 UTC, and hold both
servers. Only deleting and making it again turns a volatile key
lasting without a restart. So the four lines in `helpers.rs` ran
once and did what the virtual machine showed.
