# 003: capa on quench.dll, vivisect versus Ghidra

## Question

Does capa add anything beyond the import table for `quench.dll`, and is the
Ghidra backend faster or more accurate than the default (vivisect)?

## Inputs

- `third_party/nord-bins/quench.dll`, SHA-256
  `ab7daf3f909f4a1cfe110768dd3c0a6d1fa6ae2e9da4b1ac5c1f366203f441a2`
- capa 10.0.0 standalone, `.tools/capa/capa.exe`
- Ghidra 12.2 (`ghidra_12.2_PUBLIC_20261016`), JDK 21.0.13

## Method

```bash
O=experiments/003-capa-backends/out
# vivisect (default backend)
.tools/capa/capa.exe -q -j third_party/nord-bins/quench.dll > $O/raw/capa-quench-vivisect.json

# Ghidra backend
export GHIDRA_INSTALL_DIR='C:\Users\<you>\bin\nord-lite\.tools\ghidra_12.2_PUBLIC'
export JAVA_HOME='C:\Program Files\Microsoft\jdk-21.0.13.102-hotspot'
.tools/capa/capa.exe -q -b ghidra -j third_party/nord-bins/quench.dll > $O/raw/capa-quench-ghidra.json

python -I experiments/003-capa-backends/scripts/capa_summary.py $O/raw/<file>.json
```

## Result: vivisect

- About 19 minutes (output file timestamps 13:10 to 13:29), more than 3.6 GB
  of RAM at peak.
- 12,322 functions analysed, 51 capability rules matched. Summary in
  `out/capa-quench-vivisect.summary.txt`.
- Useful negative: no rules matched for process creation, registry access,
  injection, persistence, or input and screen capture.
- Noise: crypto primitives dominate; AWS-LC is mislabelled as wolfSSL and
  OpenSSL.
- Unexplained, not yet traced to code: runtime function resolution (x30),
  PE export parsing (x25), loader-data access (x4), a software-breakpoint
  check (x1), obfuscated stack strings (x2).

## Result: Ghidra

Setup needed three attempts:

1. The standalone `capa.exe` failed with `No module named 'pyghidra'`, despite
   capa's README recommending it. Use the Python package instead:
   `uv pip install "flare-capa[ghidra]==10.0.0"` plus `capa-rules` at tag
   `v10.0.0`, passed with `-r`.
2. Ghidra 12.2 requires JDK 25 (`application.java.min=25` in
   `Ghidra/application.properties`). JDK 21 fails in `LaunchSupport`.
3. With a portable Temurin JDK 25.0.5.1 first on `PATH` and in `JAVA_HOME`,
   the run succeeded.

Outcome:

- 367 seconds (6 min 7 s), against about 19 minutes for vivisect.
- 12,966 functions analysed, 52 capability rules matched; 49 in common with
  vivisect. Full comparison in `out/capa-quench-backend-diff.txt`.
- The matches that looked suspicious under vivisect mostly collapse:
  "resolve function by parsing PE exports" x25 becomes x1, "access PEB
  ldr_data" x4 becomes x1, "get process heap flags" x7 becomes x1.
- Ghidra adds three matches: "get kernel32 base address" x1, "parse PE
  header" x2, "hash data using RIPEMD128" x1.
- Both backends agree on the negative result: nothing for process creation,
  registry, injection, persistence, or input and screen capture.

## Conclusion

Use the Ghidra backend: about three times faster here and far fewer
low-level false-positive candidates. Roughly five sites remain to inspect by
hand (PEB access, kernel32 base, PE export and header parsing, breakpoint
check) instead of about thirty.

## Caveats

- capa matches code patterns, not intent. The unexplained matches above are
  neither cleared nor confirmed.
- capa does not answer whether the AWS-LC code named in advisories is
  reachable.
