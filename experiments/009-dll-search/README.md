# 009: can a bare-name DLL load be made safe without patching libtelio?

Status: run on 2026-11-23. **Yes, two ways; both work.**

## Question

`libtelio` loads `wireguard.dll` by bare name with no search flags
(`telio-wg/src/adapter/windows_native_wg.rs:571`, through `libloading`
0.9, which calls `LoadLibraryExW(name, NULL, 0)`). If the file is missing
beside our program, will Windows load a planted copy from elsewhere? And
can our own process prevent that without changing `libtelio`?

## Inputs

- Windows 10.0.26300, Rust 1.99.1. No network, no elevation, no `libtelio`.
- `probe.dll`, a stand-in built twice: a genuine copy and a planted copy.

## Method

`harness/loader` makes the same call `libtelio` makes, optionally after one
or both defences:

| Defence | What it does |
|---|---|
| Restrict | `SetDefaultDllDirectories` limits the search to the program's folder and System32 |
| Preload | Load the genuine copy by full path first; the later bare-name load should find it already in memory |

In every case a planted copy sits in the working directory and on `PATH`.

```bash
cd experiments/009-dll-search/harness
mkdir -p target/stage; T=target/x86_64-pc-windows-msvc/release
PROBE_ID=1 cargo build --offline --release --target x86_64-pc-windows-msvc
cp $T/probe.dll target/stage/genuine.dll
PROBE_ID=2 cargo build --offline --release --target x86_64-pc-windows-msvc -p probe
cp $T/probe.dll target/stage/planted.dll
../scripts/run.sh
```

## Result

Evidence: `out/result.txt`.

| Case | Genuine DLL beside program | Loaded |
|---|---|---|
| 1 No defence | No | **Planted copy** |
| 2 No defence | Yes | Genuine |
| 3 Restrict | No | Nothing: load fails with error 126 |
| 4 Restrict | Yes | Genuine |
| 5 Preload | No | Genuine, from the preloaded path |
| 6 Restrict and preload | No | Genuine, from the preloaded path |

- **The risk is real.** With the DLL missing, the planted copy loads from
  the working directory, and from `PATH` when that is the only copy.
- **Restrict fails closed** and does not disturb the normal case.
- **Preload works**, and lets the DLL live in a folder of our choosing.

## What follows for the product

Do both: restrict the search at start-up, and preload `wireguard.dll` by
full path after checking it against the hash recorded at build time. Then
`libtelio` needs no patch.

## Caveats

- Tested with a stand-in DLL and a stand-in loader, not with `libtelio`
  and `wireguard.dll`. The call is the same; a run of the real pair with
  both defences on is still owed.
- Not tested: whether restricting the search breaks any other DLL that
  `libtelio` or `wireguard.dll` loads.
- A hash check followed by a load can be raced by someone who can write to
  the folder. The install folder's permissions are the real protection;
  the hash catches a wrong or stale file.
- Only the program's own folder is a problem-free default. If the DLL is
  present beside the program, case 2 shows it wins even with no defence.
