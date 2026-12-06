# Experiments

Each folder answers one feasibility question. Numbers are assigned in order
and never reused.

| # | Question | Answer |
|---|---|---|
| 001 | How large is the dependency tree of `nordvpnlite` and `libtelio`? | 404 crates on Windows; no known vulnerabilities |
| 002 | What is inside Nord's closed `quench.dll`, and how current is it? | QUIC/HTTP3 tunnel on early-2025 TLS libraries; 18 advisories, all fixed upstream |
| 003 | Is capa useful on `quench.dll`, and which backend is better? | Modestly useful. Ghidra backend: 6 min versus 19, and far fewer false-positive candidates |
| 004 | How big is a server-list cache, and does the format matter? | About 250 KB compressed, near the floor set by one random key per server. Field selection matters; compressor barely does |
| 005 | Does Nord's core build on Windows, and what blocks `nordvpnlite`? | `telio` builds in under 5 min to a 9.2 MB DLL with no analytics linked. `nordvpnlite` needs its network setup and daemon code replaced |
| 006 | Can a release prove its own dependency and audit claims? | Yes. An embedded manifest costs 5.6 KB and makes the binary fully auditable. Audits expire: a new advisory appeared within a day |
| 007 | Does a source-built `libtelio` bring up a real tunnel on Windows, and what does it cost in memory? | Yes, classic and post-quantum. About 22 MB working set idle, against 336 MB for the official client. Collides with an installed Nord client on `10.5.0.2` |
| 008 | Does a WFP kill switch hold when the tunnel drops? | Yes, in a prototype: outbound blocked, loopback and Tailscale's resolver unaffected. Held 196 s across a rekey, inbound and outbound, and the tunnel connects with it already on. The server permit and the Tailscale program permit are both needed |
| 009 | Can a bare-name DLL load be made safe without patching `libtelio`? | Yes: restrict the search path and preload by full path. Without either, a planted copy loads when the DLL is missing |
| 010 | What stops `nordvpnlite`'s own source compiling on Windows? | Very little: 63 changed lines and it builds and lists countries. Network setup, file and pipe protection, and the service wrapper remain |
| 011 | Does the tunnel carry all traffic, and does DNS stay inside it? | Yes to both. The driver keeps its own packets out of the tunnel. A DNS permit must name its adapter, or queries leak when the tunnel is down |
| 012 | What do Nord's resolvers do? | They do not validate DNSSEC. They offer TLS on ports 853 and 443 as `dns1.nordvpn.com`. Probed from outside the VPN only |
| 013 | Does the tunnel work on a machine that never had Nord's client? | Yes, on a clean Windows 11 Pro virtual machine with the WireGuard project's own `wireguard.dll`, once the harness is built with the C runtime linked in; a clean Windows lacks `VCRUNTIME140.dll`. The driver stays installed after the adapter is removed |
| 014 | Can Windows' own encrypted DNS be switched on for the tunnel adapter? | Yes, for DoH: with port 53 blocked, names resolve when the resolver is set as DoH and fail when it is set as plain. Windows keeps the settings after the adapter is gone, so they must be cleaned up |
| 015 | Which kill-switch filters outlive the process and a reboot, and can another process remove them? | In a virtual machine: static filters survive the process but not a reboot; persistent ones survive both; boot-time ones do nothing once the filtering service runs. A separate process removed everything by provider. In that machine the network was not usable until about 1.5 s after the filtering service was running, so persistent filters alone left no gap; boot-time filters were never seen to act. Safe Mode with Networking loaded the persistent filters and nothing connected; minimal Safe Mode had no network and no filtering service |
| 016 | Can the proven pieces be assembled into a usable tray program? | Yes: 6.1 MB, connects in 1 to 2 s from a native menu, switches server in 1.1 s on the same adapter. Regions, cities, a 2.4 KB world map, recovery and sampling (the last two not yet seen working). One elevated process, which 017 splits |
| 017 | Can the same features run as a SYSTEM service plus a tray with no elevation? | Yes: one UAC prompt to install, none after. Service 5.5 MB, tray 578 KB. Holds from the request and retries; 12 of 12 pipe checks. Rules vanish if the service dies |
| 018 | Does the internet stay closed when the service dies, and does it resume? | Yes, on the owner's machine: service killed while connected, every request failed for about 12 s, then it reconnected to the same place unasked. In a virtual machine: rules survive a power cut and the service resumes; with a service that dies at every start nothing gets out until `unblock`, which works; uninstall leaves nothing |
| 019 | Can a rules file cut the unused meshnet parts out of libtelio at build time? | Partly: fifteen rules save 390 KB (7%) and remove UPnP; about 410 KiB survives for a reason not yet found. Slim build connects, switches and disconnects. Side findings: abort-on-panic saves 1.8 MB on stable; WinHTTP can pin an address (under the kill switch: see 020) |
| 020 | Do abort-on-panic, Windows' own HTTP client and the libtelio cuts work together? | Yes. Service 2.58 MB against 018's 5.60 MB. Windows' HTTP client works under the kill switch once a bug of ours was fixed. Pipe served by fixed threads and status pushed to the tray: the idle service takes no page faults, the tray holds 4 MB. Menu reworked |
| 021 | Can the service use libtelio's WireGuard and post-quantum crates directly, with our own glue, on a tagged libtelio? | Yes, on v8.1.1 without `telio-core`: service 1.21 MB; connected with the post-quantum exchange and held through two key renewals; threads while connected 40 to 20. Not yet: a packet capture, the kill test, link detection. The product grew here and moved out to `crates/` and `scripts/` on 2026-12-06 |
| 022 | Can a resolver of our own be kept to Windows' DNS Client alone, and does Windows' own DNS over HTTPS work for a resolver it does not know? | Yes to both, in the virtual machine: rules naming the service's program and identity stopped every other asker's questions arriving, on loopback; one call set DoH on an adapter for DNS.SB, with port 53 shut |
| 023 | How small is a resolver of our own over Windows' HTTP client, what does checking DNSSEC here (hickory's validator over our asking) add, and can a network be known without asking anyone outside it? | The pass-through is 296 KB as a program by itself and answered Windows' DNS Client in the virtual machine, every kind of record tried, once it also listened on TCP; checking here adds 559 KB (a third of it two tables of ring's) and judged four of four broken zones wrong; the first public router on the way out is a stable mark of the network, learnt in 5 ms from the provider alone. Since (2026-12-01): every RFC about the DNS taken from the RFC Editor's index and sorted, the 92 that bind such a resolver each with a standing (`RFCS.md`); RFC 5625 for DNS proxies kept point by point, with a test for each; nothing local reaches a resolver, tested through the whole path (the first such test found 3,180 questions that did); eleven real chains of signatures recorded, checked again offline and tampered with, 249,283 changes of one bit and none let through; the answer given to the asker is the very message that was judged; 29 fixes each seen to fail its test when taken out |
| 024 | Can Windows' own cryptography check DNSSEC's signatures under hickory's validator in place of `ring`, what does it save, and does it judge the same? | Yes: a crate of ours named `ring` (hashing, ECDSA and RSA by `bcrypt.dll`, Ed25519 by the curve library the product already carries, since Windows has none) put in by one `[patch]` line, hickory unchanged. 588 KB against 864 KB. It and the real `ring` said the same of some 10,300 good and damaged inputs and of 18 real test zones. No C is compiled any more. Found on the way: Windows' own check of RSA padding is more forgiving than `ring`'s (so only the arithmetic is Windows'), and a new advisory against the curve library that the product's existing setting already avoids |
| 025 | RFC 9905 retires SHA-1 from DNSSEC, and hickory decides which algorithms count at build time: what does following it change, and what does carrying a changed hickory cost? | One rule on one function, applied to hickory-proto unpacked from its checksummed crate: whether SHA-1 signatures count is a setting. With it off (the RFC's way) SHA-1 zones are unsigned whether their signatures fit or not; with it on they are signed or refused as before. 512 bytes. The RFC's way is the more honest and, today, the less protective; a third way (checked, not vouched for) is described and not built |
| 026 | What does DNS over QUIC (RFC 9250), by hickory's own client on quinn and rustls, cost and gain beside 023's DNS over HTTPS through Windows' HTTP client? | For smuga as it is, a lot for little: 914 KB more (91%), a second TLS stack and a QUIC library to keep current, and on this network no quicker than DoH over HTTP/2 to the same resolver. Not offered in the product. The lab was then used, through 2026-12-04, for more questions, each in its README under its date: ring or aws-lc one at a time, DoH/2 against DoH/3 against DoQ under loss, HTTP/3 kept off the hot path, whether HTTP/3 or DoQ get past the kill switch, the kill switch's hold narrowed, strict DNS, Windows' TLS with its post-quantum group |
| 027 | With the tunnel up: how fast is it, and does anything leave by IPv6? | On the owner's computer, on Wi-Fi (2026-12-05): as fast as the same path without it (about 700 Mbit/s down either way), at the cost of about one core in the kernel's WireGuard driver and nothing in our service; nothing reached over IPv6 while connected with the kill switch on, everything before and after. The speed script was then found to have measured part of itself, and was redone. Not yet: a run on Ethernet; IPv6 with the kill switch off |
| 028 | Why could the installed product not connect on the owner's computer on 2026-12-04? | The handshakes worked; Windows then refused the DNS-over-HTTPS setting for the tunnel adapter (error 1021: it held the adapter's settings key as a volatile one), and the product tore each connection down for it. The service now makes that key a lasting one and asks once more. Proved in the virtual machine, and in a real connection on the owner's computer |
| 029 | Two Rust speed tests (cfspeedtest, cf_speedtest): what do they bring in, who checked it, and is anything in them hostile? Audited without building or running them | No sign of malice: each package is byte for byte its repository at the commit it names, neither runs code of its own at build. cfspeedtest: 152 crates for Windows (AWS's C crypto among them), no advisories, release four days old. cf_speedtest: 53 crates, but its default server since 0.8.0 is a privately run domain, not Cloudflare's, and its lockfile pins six fixed TLS advisories. SBOMs (CycloneDX 1.7, valid against the official schema) limited to what is built; the SBOM tool audited against the version installed before updating it. cackle waits: it builds |

## Folder shape

```
NNN-short-name/
  README.md    question, method, result, caveats
  scripts/     anything needed to reproduce
  harness/     optional: a standalone crate, when the experiment needs compiled code
  out/         small text results (tracked)
  out/raw/     large or binary-derived output (not tracked)
```

## Conventions

- Scripts take input paths as arguments and never run from inside
  `third_party/`. Python that reads untrusted binaries runs with `-I`.
- Inputs come from `third_party/` and tools from `.tools/`; neither is
  committed, so each README states the versions and hashes used.
- Cargo's working files go to one folder shared by the experiments
  that build (`target/` at the top, set in each `.cargo/config.toml`),
  and always with `--target` named, so that nothing is compiled twice
  into two places. That folder only grows: `scripts/clean-build-files.sh`
  empties it (and any other like it), to be run after a stretch of
  building. On 2026-12-01 it had reached 20.8 GB.
- When an experiment's conclusion feeds the design, the decision is recorded
  in `docs/dev/decisions/`, not here.
