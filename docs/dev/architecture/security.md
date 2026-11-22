# Security architecture

## Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| NordLynx private key | Grants VPN access as the account. Static per account. | OS secret store; in service memory while connected |
| Nord access token | Can fetch the private key again and reach other account data. | Nowhere. Used once at onboarding, then discarded. |
| Server catalogue | Decides which server traffic is sent to. | Cache files; a signed copy from any mirror |
| Traffic outside the tunnel | Leaks identity and destination. | Blocked by the kill switch |

## Trust boundaries

| Party | Trusted for | Not trusted for |
|---|---|---|
| Nord's API over TLS | The server catalogue and the key exchange | Anything else |
| `libtelio` source | The tunnel and post-quantum exchange, at a pinned commit | Unreviewed updates |
| WireGuard kernel driver | Packet encryption; signed by WireGuard LLC | |
| A VPS mirror or relay | Availability | Catalogue contents unless signed; seeing traffic in the clear |
| `quench.dll` (if used) | Running in an isolated helper | Sharing the service's memory or secrets |
| Front ends | Passing user requests | Holding secrets |

## Secret storage

The service runs before any user logs in, so per-user stores are not enough.

| OS | Store for the service |
|---|---|
| Windows | DPAPI, machine scope, in a file readable only by SYSTEM and Administrators |
| macOS | System keychain (planned) |
| Linux | Root-only file or systemd credentials (planned) |

Limits that no store removes:

- Code running as administrator or SYSTEM can read the key from service
  memory.
- DPAPI machine scope is only as strong as the disk it sits on. Without disk
  encryption, someone holding the powered-off disk can recover it.
- A TPM cannot hold the key itself, because shipping TPMs generally do not
  implement Curve25519 (unverified against a specific TPM). It can only
  protect the key at rest, which disk encryption already does.

## Catalogue integrity

A tampered catalogue could direct the tunnel to an attacker's server. So:

- Snapshots from a mirror are signed, and the verifying key is pinned in the
  client.
- The built-in snapshot is fixed at build time.
- The live API is protected by TLS only; that is the provider's own model.

## Supply chain

- `libtelio` is pinned to a commit. Updates pass `cargo audit` and
  `cargo deny` before the pin moves.
- A source build uses the mock analytics crate. Nord's shipped `telio.dll`
  has the real one compiled in (`experiments/002-quench-static-audit`).
- Nord publishes no SBOM, provenance or VEX for its binaries
  (`experiments/002-quench-static-audit`), so closed components are audited
  locally and loaded only by matching hash and signer.

## Related

- [Kill switch design](../design/kill-switch.md)
- [Travel mode design](../design/travel-mode.md)
- Decision [0005](../decisions/0005-secrets-in-os-store.md)
