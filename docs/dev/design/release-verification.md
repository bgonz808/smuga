# Release verification

Fits under: [security architecture](../architecture/security.md), supply
chain. Evidence: `experiments/006-release-verification`.

Status: design intent. The individual tools have been exercised; the
pipeline has not been built.

## Purpose

Every claim smuga makes about a release should be checkable by someone who
does not trust the author, using only the released files. This is the
standard Nord's binaries were held to in `experiments/002`, where no SBOM,
provenance or VEX could be found.

## Claims and their proof

| Claim | Proof shipped with the release | How anyone checks it |
|---|---|---|
| These are the dependencies | Dependency manifest embedded in the binary (`cargo auditable`), plus a CycloneDX SBOM file | `cargo audit bin <file>`; compare with the SBOM |
| No known vulnerabilities at release time | Audit report, dated, with the advisory database commit | Re-run the audit; it works on the binary alone |
| A flagged advisory does not apply | A VEX statement naming the advisory and the reason | Read it; challenge it |
| No telemetry, no dev diagnostics | Feature list in the SBOM; post-build scan results | Scan the binary for the marker strings and for analytics crates |
| Built from this source | Build provenance: commit, toolchain, builder | Verify the signature; rebuild and compare |
| Not tampered with since | Signature over the binary and its hash | Verify the signature |

## Post-build checks

Run against the finished binary, not the source tree. A release is not
published if any fails.

1. **Manifest present:** the binary has an embedded dependency list.
2. **Audit:** `cargo audit bin` reports nothing that lacks a VEX statement.
3. **SBOM agreement:** the embedded list and the SBOM name the same crates
   and versions.
4. **Forbidden content:** no `moose` crates, no `dev-diagnostics` markers,
   no debug-only feature in the resolved set.
5. **Local paths:** no build-machine user paths in the binary.
6. **Hardening flags:** ASLR, high-entropy ASLR, DEP and Control Flow Guard
   are set.
7. **Imports:** the import table matches an allow-list; anything new is
   reviewed.
8. **Size budget:** the binary is within a set margin of the last release.
9. **Pin check:** `libtelio` is at the recorded commit and the lockfile is
   unchanged since the audit.

## After release

An audit is true only for the day it ran. A clean result on 2026-11-21
became one advisory on 2026-11-22 when a new one was published
(`experiments/006`). So released binaries are re-audited on a schedule, and
a new finding produces either a new release or a VEX statement.

## Signing and provenance

| Mechanism | Works for a private repo on a personal plan | Notes |
|---|---|---|
| GitHub artifact attestations | No. GitHub's docs limit private-repo use to Enterprise Cloud | Available if the repo becomes public |
| Sigstore `cosign` with a local key | Yes | Key management is ours |
| Authenticode | Yes, with a code-signing certificate | What Windows itself checks; costs money |
| Reproducible build | Yes | The strongest proof, and the hardest; not yet attempted |

## Open points

- Which signing mechanism to adopt while the repo is private.
- Whether builds can be made reproducible with `libtelio`'s build scripts.
- The VEX format and where statements live in the repo.
