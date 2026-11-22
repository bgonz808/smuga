# 0005: Secrets live in the OS store; the access token is not kept

Status: Accepted in part
Date: 2026-11-22

## Context

`nordvpnlite` writes its access token to a plain JSON file. Config-generator
tools leave the NordLynx private key in a plain WireGuard config. The owner
asked that persisted secrets "interop with the OS neatly" on Windows, macOS
and Linux.

## Decision

| Part | Status |
|---|---|
| Persisted secrets go through a `SecretStore` interface backed by the OS | Accepted |
| On Windows the service uses DPAPI at machine scope with a restrictive ACL | Proposed |
| The access token is used once at onboarding and never stored | Proposed |
| The only persisted secret is the NordLynx private key | Proposed |

## Consequences

- Re-fetching the key (after rotation, say) means pasting a token again.
- Per-user stores such as Credential Manager are not used by the service,
  because it runs before any user logs in.
- Details and limits are in the
  [security architecture](../architecture/security.md).
