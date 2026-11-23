# 006: can a release prove its own claims?

## Question

Can a smuga binary carry enough evidence for a third party to check its
dependencies and audit status from the file alone, and what does that cost?

## Inputs

- `third_party/libtelio` at commit `daa0e4963006b749f17b90abefcce10fe00ddbc6`
- `cargo-auditable` 0.7.7, `cargo-audit` 0.22.2, `cargo-cyclonedx` 0.5.9
- RustSec advisory database as of 2026-11-22 (1,561 advisories)
- Build environment as in `experiments/005-windows-build`

## Method

```bash
cd third_party/libtelio
cargo auditable build --locked --release -p telio \
  --target x86_64-pc-windows-msvc --target-dir target-auditable
cargo cyclonedx --format json --target x86_64-pc-windows-msvc

cargo audit bin target-auditable/x86_64-pc-windows-msvc/release/telio.dll
cargo audit bin target/x86_64-pc-windows-msvc/release/telio.dll   # plain build
cargo audit bin ../nord-bins/quench.dll                            # Nord's
```

`cargo cyclonedx` writes a `.cdx.json` beside every workspace manifest; those
were deleted from the clone afterwards and one copy kept in `out/raw/`.

## Result

| Binary | Dependency evidence | What `cargo audit bin` sees |
|---|---|---|
| Our `telio.dll`, auditable build | Embedded manifest (`.dep-v0` section) | All 454 dependencies |
| Our `telio.dll`, plain build | None | 112 recovered from panic messages; report marked incomplete |
| Nord's `telio.dll` and `quench.dll` | None | Partial, recovered from panic messages |

- **Cost of the embedded manifest:** 5,632 bytes (9,249,280 against
  9,243,648). Build time 3 min 18 s.
- **SBOM:** CycloneDX 1.3, 453 components, 584 KB. Every component has a
  licence and a package URL; 420 have hashes. No `moose` component.
- **Cross-check of experiment 002:** `cargo audit bin` on Nord's
  `quench.dll` reports 14 vulnerabilities and 4 unsound warnings, 18 in
  total, the same count our own script reached independently.
- **Audits expire:** `cargo audit` on this lockfile was clean on 2026-11-21.
  On 2026-11-22 the same dependencies report RUSTSEC-2026-0592 in `url`
  2.5.8 (stack overflow in `Url::origin()`, published 2026-11-20, fixed in
  2.5.9). Three "unmaintained" warnings are unchanged.

## Conclusion

Embedding the manifest is nearly free and turns a partial, heuristic audit
into a complete one that works on the binary alone. smuga releases should be
built with `cargo auditable`, ship a CycloneDX SBOM, and be re-audited after
release. The design is in `docs/dev/design/release-verification.md`.

## Caveats

- Only the dependency and audit claims were exercised. Signing, provenance,
  VEX and reproducible builds were not.
- GitHub artifact attestations were not tried. GitHub's documentation limits
  them on private repositories to Enterprise Cloud.
- Whether the `url` advisory is reachable in `libtelio` was not analysed.
- The SBOM lists 453 components and the embedded manifest 454; the
  one-entry difference was not investigated.
