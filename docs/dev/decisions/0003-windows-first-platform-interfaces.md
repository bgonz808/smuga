# 0003: Windows first, with platform code behind interfaces

Status: Accepted
Date: 2026-11-22

## Context

The development computer is Windows and no third-party Nord client exists for it.
macOS and Linux should follow without a rewrite.

## Decision

Build the Windows implementations first: tunnel backend, driver use, secret
storage and kill switch. Put every operating system dependency behind one of
four interfaces (`Tunnel`, `KillSwitch`, `SecretStore`, `ServiceHost`). Core
code contains no OS calls.

Nord-specific code likewise sits behind a provider adapter, so another
provider is an addition, not a rewrite. No second provider is planned yet.

## Consequences

- Windows is the hardest platform for the kill switch and service hosting,
  so the interfaces are shaped by the hardest case first.
- Some indirection exists before a second platform or provider justifies it.
