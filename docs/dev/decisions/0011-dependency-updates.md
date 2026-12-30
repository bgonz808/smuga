# 0011: New crate versions wait 7 days, unless they fix something, and then the difference is read

Status: Proposed
Date: 2026-11-27
Changed: 2026-12-30 (the wait was 14 days; a known bug counts as well as an advisory; actions and tools are held to it too)

## Context

The service is built from about 270 crates by other people. A new
version of any of them is code nobody here has read, and a compromised
release is most dangerous in its first days, before anyone has noticed
(a compromised `arrayref` release was reported in August 2026). Waiting
before taking new versions avoids most of that.

But a version that fixes a vulnerability should not wait. Our
condition for taking one early (2026-11-27): "audit deltas to ensure
we're JUST getting the fix and nothing bad added on". Said again on
2026-12-30, with the wait set to 7 days: sooner only to fix a known bug
or an advisory, and only once the difference is audited and holds the
fix and nothing else.

`cargo vet` (set up in `crates/supply-chain/`)
can show the difference between two versions of a crate and record that
someone read it.

## Decision

1. **By default a new version is not taken until it has been published
   for 7 days.** The lock file is the record of what we build from;
   `--locked` builds mean nothing changes without a commit to it.

2. **A version that fixes an advisory or a known bug affecting us can
   be taken sooner**, on these conditions, all recorded in the commit
   that takes it:

   - **Is it needed?** Which of our builds contains the crate, and
     whether our code can reach the flaw. If the installed product is
     not affected, rule 1 applies after all.
   - **The difference is read**: `cargo vet diff <crate> <old> <new>`,
     every changed line outside `tests/`. The reader looks for the fix,
     and for anything that is not the fix: a build script added or
     changed, `unsafe`, files, network, processes, environment
     variables, new dependencies, obfuscated or generated data.
   - **New versions it pulls in are themselves read** the same way. An
     update is taken with `cargo update -p <crate> --precise <version>`
     so that nothing else moves.
   - **What was found is written down**: `cargo vet certify` with a
     delta audit (`old -> new`) by the person who read it, and a
     sentence in the commit on what else changed besides the fix.
   - **Tests and one real run** of the build that contains the crate.

3. **If the difference holds more than the fix**, that is said plainly
   and we decide: take it anyway, wait out the 7 days, or carry
   the fix alone as a patch.

4. **`cargo deny check` and `cargo vet` gate every push** (see
   `scripts/check.sh`). An advisory we have decided to
   wait on is listed in `deny.toml` with its reason, so the gate stays
   meaningful.

5. **What the workflows run is held to the same wait** (2026-12-30). A
   release of an action is not proposed until it has been out 7 days
   (`.github/dependabot.yml`). The tools an action installs are named
   by version in the workflows, and the versions on offer are those in
   that action's list at the commit we pin, so each has been out at
   least as long. `scripts/check.sh updates` says when one is newer
   than ours; what changed in it is read before it is taken.

## Consequences

- An update is a reviewed change, never a side effect of a build.
- The 267 crates in the tree before this decision are recorded as
  exemptions: unread by us, accepted as the starting point. 70 more are
  covered by reviews published by Mozilla, Google, the Bytecode
  Alliance, ISRG, Zcash and Embark. The exemptions are a list to work
  down, the crates with build scripts first.
- Reading takes time: the first worked example below was 100 changed
  source lines and about 1,000 changed lines of tests.

## Worked example: `url` 2.5.8 to 2.5.9 (RUSTSEC-2026-0592)

Read on 2026-11-27 by Claude, at our request; not certified,
since a certification is ours to make.

- **Needed?** No. `url` is in the own-TLS build only (through
  `reqwest`), which is not the installed one, and our code does not call
  `Url::origin()`. Rule 1 applies: eligible from 2026-12-04.
- **The fix**: four lines in `src/origin.rs`. A `blob:` address now
  takes the origin of the address inside it only if that one is `http`,
  `https` or `file`, which ends the unbounded recursion.
- **Besides the fix**, in `src/parser.rs`:
  - the set of characters escaped in a path gains `^`;
  - a `file:` address with a host and a Windows drive letter no longer
    has its host removed;
  - a backslash after a port is accepted only for schemes that have a
    default port;
  - the check for whether a trailing slash can be removed is rewritten
    (it was quadratic on many `..` segments).
- **Nothing of the kinds listed in rule 2**: no build script
  (`build = false`), no `unsafe`, no files, network or processes. All of
  it is string handling.
- **It pulls in** `form_urlencoded` 1.2.3 (from 1.2.2), not yet read.
- **So**: more than the fix, by rule 3. The parser changes could alter
  how an address of ours is written out; ours are plain `https` paths
  with a query, which none of the four touches as far as reading shows,
  but that is what the real run is for.

**Taken 2026-12-07**, after its 14 days, on our decision that day. Read
again, with the same findings, and `form_urlencoded` 1.2.3 read too
(one function no longer panics on a start position beyond the end).
Recorded in `crates/supply-chain/audits.toml`, naming the reader. The
lock file moved by those two crates and nothing else. Tests of the
own-TLS build and one live test against Nord's API on it passed. The
whole of it: `experiments/021-own-glue/README.md`, under that date.
