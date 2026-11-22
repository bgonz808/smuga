# Travel mode

Fits under: [architecture overview](../architecture/overview.md), the travel
helper process.

Status: undecided. This records the options and what is known about each.

## Purpose

Get a tunnel up on networks that block or throttle WireGuard: hotel and
corporate Wi-Fi at the mild end, national filtering at the hard end.

## Constraints

- Off by default. The service never loads travel code until asked.
- Runs in a separate helper process with reduced privileges.
- The Nord tunnel should still terminate on the laptop where possible, so the
  post-quantum exchange and the private key stay there.

## Options

| Option | Gets past | Cost | Known facts |
|---|---|---|---|
| OpenVPN over TCP 443 | Port filtering | A second tunnel engine | Offered on 6,823 servers. No closed code. Does not defeat packet inspection. |
| NordWhisper via Nord's `quench.dll` | Port filtering and, by design, inspection | A closed 5.5 MB library | Offered on 5,175 servers in 149 countries. Built on early-2025 TLS libraries with 18 known advisories, all fixed upstream. No telemetry or process-spawning behaviour found. `experiments/002`, `003`. |
| sing-box as the engine | Depends on the transport chosen | A second, Go-based engine | Its docs list a WireGuard endpoint, a Windows TUN inbound, per-process routing and VLESS. It has no knowledge of Nord. Untested here. |
| Own relay on a VPS | Inspection, using VLESS with REALITY or similar | A server to run and patch; an address that can be blocked | Nord servers do not speak these protocols, so a relay is required. Untested here. |

## Using a VPS

A relay to Nord has to carry the data, because WireGuard sends its handshake
and its data to the same address. There is no handshake-only mode.

| Role | Needs |
|---|---|
| Obfuscated relay, plain UDP forwarder, exit node | Bandwidth: each byte enters and leaves the VPS |
| Catalogue mirror, rendezvous for a home exit node, Tailscale control server | Uptime only |

Preferred relay shape: the laptop runs the Nord tunnel itself and wraps the
WireGuard packets in the obfuscated link; the VPS only forwards them. The VPS
then sees ciphertext and never holds the Nord key.

## If `quench.dll` is used

- Never committed or redistributed. Loaded from the user's own Nord install.
- Loaded only if its signer is Nord and its hash matches one audited in an
  experiment.
- Its interface is small and its metadata is exported from the DLL, so
  bindings can be generated (not yet attempted).

## Related

- [Security](../architecture/security.md)
- [Open questions](../open-questions.md)
