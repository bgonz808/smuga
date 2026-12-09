# Open questions

Undecided items, roughly in the order they block work. When one is settled
it moves to a decision record and is deleted from here.

## Blocking the first build

| Question | How to settle it |
|---|---|
| `nordvpnlite` builds on Windows with 63 changed lines (`experiments/010`). Carry it as a fork, copy the files we need, or offer the `cfg` gates upstream? | Our call; affects licence handling (GPL-3.0) and how updates are tracked |
| Is the 404-crate tree acceptable, or is a lighter engine worth losing ready-made post-quantum? | Our call. The measurements are in: tunnel and post-quantum work, about 22 MB idle (`experiments/007`) |

## Ours to decide

| Question | Notes |
|---|---|
| If the kill switch and Tailscale conflict in testing, which wins? | No conflict at Tailscale's resolver in `experiments/008`; peer traffic not yet tested |
| Is loading Nord's closed `quench.dll` acceptable for travel mode? | See [travel mode](design/travel-mode.md) |
| Which networks must travel mode handle: port filtering only, or national filtering? | "TBD, could be China" as of 2026-11-22 |
| Should the stale dependencies in `quench.dll` be reported to Nord, and under whose name? | Channels: HackerOne, `security@nordsec.com` |
| Rename the local working folder from `nord-lite`? | Cosmetic |

## Design

| Question | How to settle it |
|---|---|
| An installed Nord client keeps `10.5.0.2` on its idle adapter, and Windows allows it on one adapter only. Borrow and return it, as `experiments/007` does, or require Nord's client to be uninstalled? | Our call; borrowing is proven to work |
| Which sockets make Windows Firewall prompt, and can they be turned off for a VPN-only client? From the source, the candidates are UDP sockets bound to all addresses in `telio-core/src/device.rs` (lines 1598 and 1639, only with meshnet direct connections enabled) and in the STUN, UPnP and post-quantum code. None is confirmed as the cause | List the harness's sockets while it runs, then match them to these |
| Does a phone hotspot drop a client that the kill switch has made nearly silent? Two drops, 47 to 49 s after engaging | Hold the kill switch on a stationary hotspot with good signal |
| With the kill switch on, can the machine join a new network (Ethernet to hotspot) and the tunnel recover? In `experiments/008` neither happened within 160 s, cause unknown | Experiment: switch networks on purpose, with and without the kill switch |
| Is there, on physical hardware, a time in boot when traffic can leave before persistent filters load, and do boot-time filters close it? In the `experiments/015` virtual machine there was none: the network became usable about 1.5 s after the filtering service was running. Boot-time filters were never seen to act | Run the `experiments/015` boot probe on a spare physical machine |
| Does the recovery command work inside Safe Mode with Networking? `experiments/015` showed the block holds there and the filter engine can be opened; deletion there was not tried. In minimal Safe Mode it cannot work ([Safe Mode notes](design/kill-switch-safe-mode.md)) | Run `off` from the probe in Safe Mode with Networking |
| Should our service be allowed to start in Safe Mode with Networking, so a blocked machine can connect there? `experiments/015` showed the WireGuard driver loads and an adapter comes up there; a full tunnel was not tried, and needs the machine-wide key | Ours to decide |
| Other tunnels beside Nord, raised on 2026-11-25; two of these are liked: a kill-switch permit so Ubiquiti's WiFiman (Teleport) keeps working, as for Tailscale; and setting up plain WireGuard profiles, which covers UniFi's WireGuard server. Speaking Teleport ourselves is not planned: it is WireGuard, but invitations work only through WiFiman and no description of the exchange was found (one search, 2026-11-25). Also open: what we do when another VPN client is running | Ours to decide, on scope. Research done: [other VPN clients and detecting them](design/other-vpn-detection.md). Next: connect Teleport with our kill switch on, at a UniFi site; check which WireGuard driver version WiFiman's bundled client installs |
| Should the product notice that the machine was last started in Safe Mode, or that its rules were removed while it was not running, and say so? | Design; ours to decide |
| Does Windows sign-in fail for online-checked accounts when the network is blocked before login, as decision 0010 assumes? | Test in the virtual machine with a Microsoft account |
| How does a persistent kill switch carry the real policy? Adapter identifiers and the server's address change between runs, and `experiments/015` persisted only "block all, permit loopback" | Design, then extend `experiments/015` |
| A machine with no Tailscale of its own can sit behind one that has it (a virtual machine on a host, a travel router). Once all traffic is tunnelled, tailnet addresses stop answering; seen in `experiments/013`, cause inferred. Detect it and say so? Offer to leave `100.64.0.0/10` out of the tunnel, which sends that range to the local gateway unprotected? | Our call on the setting (suggested default: off). Detection: no local Tailscale adapter, yet `100.100.100.100` answers before connecting |
| Do the IPv6 discovery and DHCPv6 permits work, and can the machine join a new network with the kill switch on? The extended prototype has them, but the test network had no IPv6 and nothing roamed | Run `experiments/008` on a network with IPv6, and switch networks during a hold |
| Who may change kill-switch settings: any local user with per-request checks, or a named group? | Our call; examples in the research note |
| If a tailnet sets global resolvers ("override local DNS"), Windows sends every query to Tailscale's resolver, and `tailscaled.exe` forwards them from its own sockets, which our rules permit on any adapter. Do those queries leave outside the tunnel? On the development computer Tailscale handles only `ts.net` names, so `experiments/011` did not exercise this | Experiment with a tailnet that overrides DNS; if they leak, narrow the Tailscale program permit |
| Tailscale exit nodes beside Nord. Raised on 2026-11-29 and deferred. Today the tailnet (100.x) runs beside our tunnel: `tailscaled.exe` is let out by the real adapter and its own adapter is permitted whole (seen in a capture, experiment 021). An exit node is another matter: it also wants all traffic. Unexamined: (a) both switched on at once without anyone meaning to: our IPv4 routes are the more specific, but we set no IPv6 routes and permit everything on Tailscale's adapter, so IPv6 could leave by the exit node while IPv4 leaves by Nord (a prediction, not seen); (b) Tailscale inside Nord, with or without an exit node, to hide the real address from tailnet peers and Tailscale from the local network: slower, probably relayed, and the tailnet then depends on Nord; (c) this computer as a tailnet's exit node, sending the others' traffic into Nord: the kill switch governs what this computer connects to and accepts, not what it forwards | Decide which of these the product supports. First, a test of (a) and a line in the status when Tailscale has an exit node selected while we are connected; (b) is a change to the kill switch's exceptions; (c) needs rules and leak tests of its own |
| What does Nord's official Windows app do with DNS: which resolvers, plain or encrypted, and how it prevents leaks? | Inspect the installed client while connected |
| Travel engine: OpenVPN TCP, `quench.dll`, sing-box, or a VPS relay? | Experiments against Nord for each candidate |
| Can sing-box provide per-application routing on Windows well enough to skip a kernel driver? | Experiment |
| Write zstd (C library binding) or only read it (pure Rust)? | Depends on whether the client or a build step produces snapshots |
| How fast do server keys and addresses change? | A second catalogue snapshot some days after 2026-11-22 |
| Which of the remaining capa matches in `quench.dll` are real? | Inspect about five sites in Ghidra |
| Are the AWS-LC advisories reachable in `quench.dll`? | Match a reference build's function signatures in Ghidra |
| Signing and updates for our own binaries | Not yet explored |
| What does the product log? Decided 2026-11-25: every network event we cause (adapter, routes, firewall rules, tunnel state) and those that affect us (network change, another tunnel taking routes, our rules removed). Each entry needs a clock the user cannot set beside the computer's clock, the boot it belongs to, and a way to tell a new boot from the previous one. `experiments/016` logs a first version. Open: where the log lives, how long it is kept, who may read it, and that it must never hold keys, tokens or other programs' traffic | Design note, then ours to decide |
| How do we get time we can trust, to place log entries and to notice a wrong clock (which also breaks TLS)? We want several independent sources, authenticated, agreeing by quorum, refreshed when stale or after a restart. Candidates named, none researched yet: NTS (authenticated NTP), a recent secure-time RFC (to identify), signed timestamps from timestamping authorities; a full chrony-style daemon is probably too heavy. `experiments/016` reads one HTTPS `Date` header from Nord's API as a placeholder | Research, then an experiment |
| Which settings are per user and which are for the whole computer? Draft, 2026-11-25: the tunnel, kill switch and anything that applies before sign-in are one per computer, stored where only administrators can write, changed with elevation. Recent places, favourites and display choices are per user, no elevation. Connect, Disconnect and choice of server are in between: one tunnel serves every signed-in user, so on a shared computer one user changes it for all. Who may do those is a preset question | Ours to decide; experiment 017 lets any signed-in user do them |
| Should the service accept requests only from our own signed programs? Decided 2026-11-25: yes once we sign, so Windows vouches for the file | Waits on signing |
| How do we keep libtelio and its crates current? Decided 2026-11-25: wants a bumping pipeline. Draft: a pin to an upstream release in a tracked file; a bot proposes bumps as pull requests after a waiting period (Renovate can follow tags and wait; Dependabot follows a branch, unverified); a scheduled `cargo audit` on our lock file and GitHub alerts for advisories; a written note for each advisory that does not apply. Never merged without a build and a tunnel test. One search found no advisory feed for libtelio itself. Checked on GitHub, 2026-11-25: version tags exist (v8.1.1 on 2026-11-10, v8.1.0 on 2026-10-27, v8.0.0 on 2026-09-17), with no GitHub releases, binaries, SBOM or attestations. The tags are annotated but unsigned; the tagged commit is a signed merge. A tag is not a point on `main`: v8.1.1 is 7 commits on a release line that left `main` at v8.1.0, two of them advisory fixes. Our checkout is `main` at 2026-11-21, 143 commits past that fork point and not a release. `main` is protected; OpenSSF Scorecard 7.1 (code review, fuzzing, CI tests 10; token permissions, SAST, vulnerabilities 0). They run `cargo deny` against RustSec. Draft: pin to a release tag by commit hash, record the tag name beside it | Ours to choose the bot; the repository has no CI yet; decided 2026-11-25: yes, build experiment 017 at v8.1.1, later |
| Does IPv6 leak? The kill switch has block rules on the IPv6 layers, and the tunnel carries no IPv6. Not testable on our network: it has no IPv6 (2026-11-25, no global address, no route) | Needs a network with IPv6, or the VM with an IPv6 lab network |
| Obfuscated servers: per Nord's support pages they now run on NordWhisper, a tunnel made to look like web traffic, not WireGuard. libtelio's source has no NordWhisper, and Nord's API lists no WireGuard servers in that group (experiment 016) | Out of reach with libtelio alone |
| Experiment 017: a connect was reported, then a switch to Luxembourg; the service logged only the Luxembourg request. One click did not arrive. The tray keeps no log, so the cause is unknown | The tray now logs what it sent (`tray.log` in the user's folder). Second run, 2026-11-25: three sent, three received. The first loss is unexplained and has not recurred |
| Onboarding: ask at each decision point and offer to remember, starting from the safest defaults? And key policies on network or posture? Raised 2026-11-25. Draft: ask only where a choice actually bites (a sign-in page on a new network, another VPN found, first connect); remember explicit answers only, never infer; an ignored question leaves the safe choice in force; an answer that weakens protection for the whole computer needs an administrator; every remembered answer is listed and removable. Per-network profiles yes, but a network is recognised by more than its name, and a "trusted network" may relax to Standard, never switch off a hold the user asked for, because a network can be imitated. See `design/travel-mode.md` | Ours to decide; nothing built |

## Not yet looked at

- Hostile local networks. Published attacks to check our design against,
  recalled from memory and not yet read: TunnelVision (a DHCP server
  pushes routes that bypass the tunnel) and TunnelCrack (a network claims
  public address ranges as "local"). Also: connecting automatically on
  untrusted Wi-Fi, and how far to go in reporting a network's posture
  (gateway changes, DHCP-supplied routes, open Wi-Fi) without a packet
  capture driver.

- kivuko's `docs/architecture.md`, for its reconnect rules and crate split.
- Rouler, the successor to TunnlTo, and how its driver is licensed.
- Whether a Tailscale subnet route in our tailnet overlaps
  `10.5.0.0/16`.
- `smuga unblock` at Windows' own question (may this run as an
  administrator?), answered by a person: that it waits for the answer,
  removes the rules at "yes" and says nothing was removed at "no".
  Experiment 042 ran it as SYSTEM, which is not asked. To try from an
  ordinary prompt, with the kill switch holding.
