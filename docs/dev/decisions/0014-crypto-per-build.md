# 0014: One cryptography library per build: Windows' in the default, aws-lc in the opt-in

Status: Accepted (2026-12-04); not implemented
Date: 2026-12-04

## Context

The resolver of decision 0013 checks DNSSEC, which needs signature
checks (RSA, ECDSA, Ed25519, SHA-1/256/384). Its opt-in build carries
TLS and QUIC of its own (rustls, quinn).

Three libraries were measured (experiments 024 to 026):

- **ring:** no post-quantum, none planned; rustls has deprecated its
  default provider for that reason.
- **aws-lc:** post-quantum key exchange (X25519MLKEM768) today; 435 KB
  more than ring; a C build.
- **Windows' own CNG:** ML-KEM and ML-DSA present on this computer
  (build 26300).

WinHTTP's TLS is Windows' (Schannel) whatever we choose. Its
post-quantum group (`x25519_mlkem768`) is system-wide and off by
default.

The owner, 2026-12-04, said yes to Windows' CNG for DNSSEC in the
default build, and aws-lc in the opt-in build, and to testing Schannel's
post-quantum group in the virtual machine.

## Decision

- **Default build:** DNSSEC's signatures checked by Windows' CNG
  (experiment 024's crate in ring's place), with a Rust crate for
  Ed25519, which CNG does not check. No ring, no aws-lc. TLS is
  WinHTTP's, which is Schannel.
- **Opt-in build (our own QUIC):** aws-lc for TLS, QUIC and DNSSEC
  alike.
- **One library per build:** a build feature for each, refusing to
  compile with two, and a dependency policy per build that fails if the
  other library appears (as in experiment 026).
- **ring** stays in experiments, as the baseline.
- **Two supported builds,** each compiled, tested and proved in the
  virtual machine on every change.

## Consequences

- Post-quantum for DoH in the default build comes from Schannel, when
  its group is switched on. That is the owner's choice for their
  computer, since it changes every program's TLS.
- A rustls provider on CNG (ML-KEM included) would let the opt-in build
  be Windows' own too. It is possible, and it is a project, not a
  switch.
