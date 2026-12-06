# Experiment 031: what a single-file setup packs to, and by what

Asked 2026-12-06, for decision 0016 (setup carries the other programs
inside itself):

1. What do the files pack to, by a compressor whose reader is already
   in Windows?
2. Is Windows' MSZIP plain deflate, so that a better encoder (zopfli)
   could write for it? How small does zopfli get, and where is its knee?
3. Does Windows notice a damaged stream?

## What was measured

The payload: `smuga-service.exe`, `smuga-tray.exe`, `smuga.exe` and
`wireguard.dll`, end to end. 3,377,248 bytes, from
`scripts/build.sh winhttp` at `b4394fc`.

- `pack.py` (Windows): the payload through each compressor of Windows'
  Compression API (`cabinet.dll`), and through zlib and LZMA for scale.
  Each result is unpacked again and compared.
- `zopfli.sh`, `zopfli_blocks.py` (Linux; WSL will do): the payload
  through zopfli 1.0.3, cut as MSZIP wants it. The library is Ubuntu's
  own package, fetched by apt and checked by SHA-256; nothing is
  installed, no sudo.

## Results

Whole output: `results/run-2026-12-06.txt`.

### Size

| Packed by | Bytes | Of the payload | Read by Windows |
|---|---|---|---|
| nothing | 3,377,248 | 100% | |
| Windows XPRESS | 1,980,954 | 58.7% | yes |
| Windows XPRESS_HUFF | 1,724,328 | 51.1% | yes |
| zlib's best, in MSZIP's blocks | 1,533,535 | 45.4% | yes |
| Windows MSZIP | 1,532,184 | 45.4% | yes |
| zopfli, 1 iteration | 1,474,944 | 43.7% | yes |
| zopfli, 10 iterations (the knee) | 1,470,292 | 43.5% | yes |
| zopfli, 614 iterations | 1,468,965 | 43.5% | yes |
| Windows LZMS, as it comes | 1,425,576 | 42.2% | yes |
| Windows LZMS, each file on its own | 1,247,326 | 36.9% | yes |
| **Windows LZMS, one block** | **1,017,220** | **30.1%** | yes |
| LZMA | 985,220 | 29.2% | no |

- **LZMS in one block is the smallest that Windows can read:** within
  3.2% of LZMA. Packed in 1.2 s, unpacked in 43 ms.
- **As it comes, LZMS is 40% larger.** Its block is short unless set;
  the setting must be at least the payload's length.
- **One stream beats a stream a file** by 230,106 bytes: the programs
  share code.
- **zopfli's best is 44% larger than LZMS in one block.** The format
  sets the size; the encoder moves it by a few percent.

### MSZIP is plain deflate

- Windows' own block is `CK`, then a deflate stream that zlib reads.
- zlib's deflate with `CK` before it is read by Windows; without, not.
- A block holds at most 32 KB of input. A stream of 200,000 bytes is
  refused.
- A later block may point back into the 32 KB before it.
- So Windows reads zopfli's output, cut into such blocks: tried, all
  104 blocks, the payload again.

Microsoft's own page calls MSZIP only "similar to" deflate. This is
what the decoder does on Windows 10.0.26300, not a promise.

### zopfli's knee

Three real runs, blocks packed side by side on 20 cores:

| Iterations | Bytes | Under zlib's best | Seconds |
|---|---|---|---|
| 1 | 1,474,944 | 3.82% | 5.9 |
| 10 | 1,470,292 | 4.12% | 6.7 |
| 33 | 1,469,867 | 4.15% | 10.6 |
| 614 | 1,468,965 | 4.21% | 87.8 |

- **The knee is 10 iterations:** the fewest within 0.1% of what 614
  give. From 10 to 614 costs 81 more seconds for 1,327 bytes.
- **Nearly all the time is spent before the first iteration ends:**
  5.9 s for one, about 0.13 s for each one more.
- **From 1 to 614 iterations moves the size by 0.41%.**
- **Found without running the counts between.** zopfli's iterations are
  the same whatever count is asked for, it keeps the best so far, and
  it says what each iteration came to. So the one run of 614 passes
  through every smaller count, and each is read off it. Four counts
  were run; 614 were read.
- **What is read off is 873 to 1,031 bytes above a real run,** at every
  count checked (1, 10, 15, 60, 614). zopfli's last step, a second try
  at cutting each block, is not in what it says. The shape is the same.
- **Without zopfli's own cutting inside a block:** about five times
  faster, and 1.5% larger (1,491,886 at 15 iterations).
- **On one core:** 124 s for 1 iteration, 176 s for 60.

### A damaged stream

One bit changed, 400 places each:

| | Refused | Unpacked to other bytes, no error |
|---|---|---|
| LZMS, one block | 256 | 144 |
| MSZIP blocks (zopfli's) | 100 | 300 |

Neither format tells of every change. What is unpacked has to be
checked by a hash.

### The same bytes twice

LZMS in one block, packed twice on this Windows: the same bytes (SHA-256
begins `daa74288e3456ac1`). Not tried on another Windows.

## Not done

- LZMS on another version of Windows: whether the packed bytes are the
  same there.
- An LZMS encoder other than Windows' own. wimlib has one; whether
  Windows reads what it writes was not tried.
- A filter for x86 code before deflate.
- Encoders of deflate other than zopfli 1.0.3 and 7-Zip.

## To repeat

```
scripts/build.sh winhttp
cd experiments/031-setup-packing
python -I -B pack.py measure ../../built/winhttp      # Windows
./zopfli.sh                                           # Linux or WSL: the knee
./zopfli.sh write 10                                  # Linux or WSL
python -I -B pack.py read built/payload.zopfli-mszip  # Windows
```
