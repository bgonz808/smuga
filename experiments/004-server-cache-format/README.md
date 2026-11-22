# 004: server-list cache format and size

## Question

How big is a local cache of Nord's server list, and do the encoding and
compressor matter?

## Inputs

- `GET https://api.nordvpn.com/v1/servers?limit=20000`, fetched 2026-11-22,
  saved to `out/raw/servers-full.json` (not tracked)
- Python 3.14 standard library (`gzip`, `lzma`, `compression.zstd`)

## Method

```bash
python -I experiments/004-server-cache-format/scripts/measure.py \
  experiments/004-server-cache-format/out/raw/servers-full.json
```

The script keeps only what a client needs to connect: short hostname, IP,
WireGuard public key, country, city, server classes, and supported
transports. It then encodes that three ways and compresses each.

## Result

| Encoding | Raw | gzip -9 | zstd -19 | xz |
|---|---|---|---|---|
| API response as fetched | 26.0 MB | 1,058 KB | 687 KB | 718 KB |
| Minimal fields, one JSON array | 1,352 KB | 305 KB | 272 KB | 279 KB |
| Minimal fields, JSONL | 1,352 KB | 305 KB | 272 KB | 279 KB |
| Minimal fields, columnar JSON | 1,111 KB | 281 KB | 250 KB | 251 KB |

- 6,889 servers, all `online`; 6,823 support WireGuard.
- 6,822 distinct WireGuard public keys: effectively one per server. Keys are
  32 random bytes each, about 218 KB that no compressor can shrink.
- So roughly 250 KB is close to the floor. Dropping unneeded fields is worth
  a factor of 19; the choice of compressor after that is worth about 10%.
- JSONL and a single JSON array compress identically.

## Appending (rolling history)

```bash
python -I experiments/004-server-cache-format/scripts/append_test.py \
  experiments/004-server-cache-format/out/raw/servers-full.json
```

- Concatenated zstd frames decode as one stream, the same as gzip members.
- An empty frame costs 9 bytes, but small frames compress badly because each
  starts with no history. 2,000 observation records, 148 KB raw:

| Write pattern | Compressed |
|---|---|
| One frame for everything (rewrite each time) | 16.1 KB |
| One frame per 500 records | 16.6 KB |
| One frame per 100 records | 19.5 KB |
| One frame per 10 records | 38.2 KB |
| One frame per record | 150.8 KB (larger than raw) |

- A 16 KB trained dictionary cuts one-record frames from 75.5 KB to 42.6 KB
  for 1,000 records (raw 74.0 KB): better, still poor.
- Conclusion: append plain JSONL to a live file; compress a segment as one
  frame when it is rotated.

Results in `out/append.txt`.

## Caveats

- One snapshot. How often keys, IPs and the server set change has not been
  measured; that needs two snapshots some days apart.
- `load` was deliberately left out: it goes stale in minutes, so a cached
  value would mislead.
