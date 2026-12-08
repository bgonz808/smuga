# smuga

A slim VPN client: the tunnel, a server selector, and the network guard
rails, at a fraction of the official app's size
([measured](docs/dev/nord-compare.md)). NordVPN is the first backend and
Windows the first platform.

*Smuga* is Icelandic for a narrow cleft to slip through.

An independent project: not made, endorsed or supported by Nord Security
or WireGuard LLC. Free software, GPL-3.0-or-later: see
[LICENSING.md](LICENSING.md).

Status: early, and not released.

## What it does

- Connects to a NordVPN server: the fastest, or one you pick.
- A kill switch.
- A choice of DNS: Nord's, another resolver, or your own.
- A Windows service, a tray icon and a command line.

It needs a NordVPN account.

## Building

On Windows. The steps are the `build` job of
`.github/workflows/checks.yml`.

## Layout

| Path | Holds |
|---|---|
| `crates/` | The programs |
| `scripts/` | Building and checking them |
| `docs/` | Documentation, for [users](docs/README.md) and [developers](docs/dev/README.md) |
| `experiments/` | Numbered experiments: one question each, with its answer ([index](experiments/README.md)) |

`third_party/`, `built/` and `.tools/` are ignored by git.

## Rules

- Product code never depends on anything under `experiments/`.
- An experiment answers one question and records its answer in its own `README.md`.
- Nothing from `third_party/` is committed.
- No secrets in the tree.
- Nothing that says where we are or what our network is called.
  `scripts/leak_check.py` refuses these at commit, at push and in CI.
- Every commit on `main` is signed by one of our keys
  (`scripts/check-signatures.sh`).

## A new clone

Two settings are per clone, and git does not copy them:

```
git config core.hooksPath hooks
git config gpg.ssh.allowedSignersFile "$(pwd)/.github/allowed_signers"
```

The first turns on the hooks in `hooks/`. The second lets
`git log --show-signature` say whose signature a commit carries. Your
own values for the leak check are added on each computer with
`python -I -B scripts/leak_check.py remember`; they are never committed.
