# Server cache and history

Fits under: [architecture overview](../architecture/overview.md), core.
Measurements: `experiments/004-server-cache-format`.

## Purpose

Let the client pick a server when the provider's API cannot be reached, and
keep a record of what it has seen.

## Bootstrap chain

1. Live provider API.
2. A mirror the user controls, serving signed snapshots.
3. The last good snapshot on disk.
4. A snapshot compiled into the binary.

## Snapshot

- Holds only what is needed to connect: short hostname, IP, WireGuard public
  key, country, city, classes, transports.
- Encoded as JSONL, compressed with zstd as a single frame.
- Written to a temporary file and renamed into place. The previous snapshot
  is kept as a fallback.
- Server load is not stored. It goes stale in minutes.

Size: about 250 KB compressed for 6,889 servers. That is near the floor,
because each server has its own 32-byte random key.

## Selection without live data

"Fastest" needs current load, which a cache cannot give. From a cache the
client tries a few servers in the chosen location and keeps the first that
completes a handshake, preferring ones the history shows as stable.

## History

An append-only log of observations.

| Record | Meaning |
|---|---|
| `seen` | Server present in a fetched catalogue |
| `changed` | Its key or address differs from the last observation |
| `gone` | No longer in the catalogue. This is the soft delete; nothing is removed. |
| `ok` / `fail` | A connection outcome, with network and transport |

- The live segment is plain JSONL, one line appended per record.
- At a size or age limit the segment is compressed as one zstd frame and a
  new one starts. A fixed number of segments is kept.
- Records are never appended as individual zstd frames: that produced output
  larger than the raw data in testing.

## Integrity

Mirror snapshots are signed and verified against a key pinned in the client.
See [security](../architecture/security.md).

## Open points

- How quickly keys and addresses change is unmeasured. It sets how long a
  cached snapshot stays useful.
- Writing zstd needs a C library binding; a pure-Rust crate exists for
  reading only. See [open questions](../open-questions.md).
