# The resolver's two memories: what they cost in security, privacy and speed

Fits under: [DNS](dns.md), [protection settings](protection-settings.md).
Measurements: `experiments/023-own-resolver` (README, 2026-12-01 and
2026-12-02), `scripts/audit.py` there.

Status: analysis, with the owner's decisions of 2026-12-02 ("1 yes, 2
one day, 3 yes 15 min, 4 now") made in the lab resolver; nothing here is
in the product yet. Where a figure was measured it says so; where it is
reasoned, it says that.

## Purpose

smuga's resolver (experiment 023, to be lifted into the product)
remembers two things. Each makes it faster and each is a store of what
the computer has looked up. This note says what each holds, for how
long, who could read it, what could go wrong with it, and which settings
trade one against another.

## The two memories

| | The memory of answers (`cache.rs`, ours) | The validator's memory (hickory's `ValidationCache`) |
|---|---|---|
| Holds | Whole answers from the resolvers, as they came, per question; a verdict on each that was checked; failures, for a while | Each set of records it has checked, taken apart, with its verdict: zones' keys and their parents' word for them, and the records of answers checked |
| Keyed by | The question (name, kind, class, how it was asked) | The question and the exact records and signatures (not their TTLs) |
| Bounds | 3,584 answers, and 3 MB for everything held (answers, names, table); one answer 4,096 bytes, longer ones in 128 kB of their own | 256 sets (hickory's default was 1,048,576) |
| Kept for | Its TTL, at most a quarter of an hour until its signatures are found to hold, then at most an hour (zones' keys and their parents' word: their TTL, at most an hour); five minutes for "no such name"; a verdict no longer than its signatures; past its time up to a day, for serving stale; a failure 5 s, doubling to 300 s | A good verdict: its TTL, cut to its signatures' end (the root's keys: up to two days). A bad one: at most 60 s (`BOGUS_CACHE_TTL`) |
| Put out | When full, what would be out of date soonest, the tops of chains last | The least lately used |
| Emptied | When the program says the world changed (the tunnel up or down), and when Windows says the computer is about to suspend (see "Sleep") | With ours: the validator is replaced by a new one (until 2026-12-02, never) |
| Wiped when let go | The answer and the name it is kept under, by whoever lets go of it last | No: hickory's, short of a rule on its crate |
| Size (measured) | 152 bytes a slot (with half the slots empty when full: "The table") plus the name and the answer; 2 MB of answers at the most | About 1.5 kB a set; 0.4 MB at the most with 256 |

## Security

**What a lie can do, and for how long.**

- *A signed name.* An answer is served only if its signatures hold, all
  the way to the root, or the name is shown to be in an unsigned zone.
  A forged answer is refused; a verdict is kept with the very bytes it
  was reached on, and no longer than the signatures it rests on. Both
  memories key on content, so a bad answer from one resolver cannot
  spoil the verdict on another's good one (the second opinion depends
  on this).
- *An unsigned name.* Nothing proves anything. Two resolvers must agree
  on the kind of answer, but not on the addresses (they differ for
  every content network). One lying resolver whose answer arrives first
  is served, and kept for up to **a quarter of an hour** (the owner,
  2026-12-02; it was the hour), and served again for up to a day past
  that if the resolvers cannot be reached. The memory lengthens a lie's
  life to that cap.
- *Defences in place:* the quarter-hour cap; the rebinding guard (no
  address of this computer or its network for a public name; on by
  default in the lab since 2026-12-02, commit 2556c58); emptying on
  tunnel change and before sleep.

**Failures remembered.** A resolver's failure is kept 5 s, doubling to
300 s, and hickory keeps a bad verdict up to 60 s. Both stop a broken
zone being asked about over and over. Against that, a name that failed
once stays failed for that long, and the two waits are separate. Bad
verdicts are keyed by content, so one forged answer cannot make the
genuine one fail.

**Floods.** Both memories are bounded in number and in bytes. hickory's
key hash is SipHash with fixed keys, but its map hashes that again with
random ones, and keys are compared in full: no forcing of collisions.

## Privacy

What the memories hold is a list of the names looked up lately, with
when; for signed names, enough to see which.

| Who could read it | How | What limits it |
|---|---|---|
| Any program on this computer | Ask the resolver on 127.0.0.1 and time it: an answer from memory comes in tens of microseconds, a fresh one in tens of milliseconds | Nothing. Windows' own DNS cache is already open to any user (`ipconfig /displaydns`), so this adds little that is not already shown |
| An administrator, or malware running as one | Read the process's memory | Nothing in a running program can |
| Anyone with the disk, later | The page file; **the hibernation file** (all of memory, written when the computer hibernates); a crash dump | BitLocker, when the disk is encrypted and the attacker lacks the key; how long the memories keep things; **emptying them before sleep and hibernation** |
| A support person sent a crash report | A crash dump of the service | Not sending dumps; keeping the memories small and short |

Levers, from cheap to dear:

1. **Empty both memories on**: tunnel up or down, network change, sleep
   and hibernation, and (as an option) the screen being locked. A
   service can be told when the computer is about to sleep. The cost is
   the first lookups after waking going out again (tens of
   milliseconds each). Recommended on by default for sleep and
   hibernation: the owner keeps hibernation on, and a hibernation file
   holds all of memory.
2. **The stale window.** RFC 8767: "The suggested value is between 1
   and 3 days." We use the low end, a day. A shorter one (an hour) keeps
   less history and serves stale only through a short outage. A
   setting.
3. **Wipe what is put out.** Rust frees memory without clearing it, so
   an answer put out of our memory lingers in freed memory until reused.
   Our answers can be cleared when let go (a small wrapper on the shared
   buffer). hickory's cannot, short of a rule on its crate.
4. **Keep it out of the page file.** Memory can be locked against
   paging (Windows' `VirtualLock`), which suits one region set aside for
   the purpose (the arena in "Performance" below) better than thousands
   of small blocks. It does not keep it out of a hibernation file, so
   lever 1 is the one that counts for that.
5. **Smaller memories.** Less held, less to read. A cost in speed only
   where the counters show the memory was too small.

## Performance

- *Answers.* A remembered answer: 36 to 52 microseconds through the
  listener, against tens of milliseconds to a resolver (measured). In
  every run so far nothing still good was put out to make room; 4,096
  has not been the limit. The counters (2026-12-02, printed at the end
  of `serve`) say when it is: "ghost hits" (a question whose answer was
  put out while still good, asked again: what more room would have
  bought), given and not there by kind (answers, zones' keys, tops of
  chains), given past their time, the life left in what is put out,
  the time spent making room, the most held, the table's slots, and
  what the answers would take in blocks of fixed sizes.
- *The validator's memory.* What it saves is the checking of each zone's
  keys and their parent's word, wanted for every new name under them.
  Measured: with room for 16 sets some were checked twice (6 per cent
  more allocations for a new name); with 128, 1,024 or 16,384, no
  difference. Its entries are the records taken apart, three or four
  times the bytes of the same records as they came.
- *Layout, if more answers are ever wanted:* see the experiment's README
  ("4k versus 1k", and the arena with size classes). Before any
  increase, the way room is made must change: it walks the whole memory
  now, fine at 4,096 and not at 100,000.

## Findings (2026-12-02)

- **The validator's memory was never emptied.** Mended: the validator
  is held where it can be replaced (`core.kept`), and
  `Core::forget_everything` empties our memory and drops the validator
  together; the next check makes a new one. Test
  `forgetting_empties_both_memories`.
- **An asker was told to keep an answer longer than it is kept here.**
  The TTLs given were the resolvers', counted down, never cut to our
  own cap: with a TTL of a day, Windows' DNS cache (downstream of this
  resolver) would keep for a day what this one keeps for a quarter of
  an hour (and, before that decision, for an hour), and a lie would
  live there that long. Mended: an asker is never told more than what
  is left of the answer's time here (`wire::Age`): a new answer, the
  quarter of an hour (five minutes for "no such name"); from memory,
  what is left, up to the hour for one found signed. The validator's
  own questions keep the TTLs as they came, so that it can say how
  long an answer is good for (`Question::judging`). Tests
  `no_asker_is_told_to_keep_an_answer_longer_than_it_is_kept_here`
  (through the listener) and
  `a_signed_answer_is_kept_its_hour_and_no_asker_is_told_longer`
  (checked, from a recording). What is left: an answer past its time,
  given at once while it is asked for again (up to an hour past), goes
  out once more with 30 seconds and the word that it is stale (RFC 8767,
  RFC 8914 code 3); the next asker gets the new one.
- **The 2 MB counted answers only.** Names and the table were not in
  it; full, the table alone was about as large again as the answers.
  Mended 2026-12-02: one limit, 3 MB, over everything the memory of
  answers holds (answers, names, the table, the counts, the list of what
  was put out), and room for 3,584 answers, so that a full table is
  4,096 slots. On the way: the table doubles under churn (the marks of
  what was put out use up its room), so the bound on slots held only for
  a memory that never put anything out; now it is shrunk back when it
  passes the limit. The validator's sets (256, about 0.4 MB) are bounded
  apart.

## Open: a liar among the resolvers (2026-12-03)

Found by the hostile-resolver test (experiment 023, README,
2026-12-03): one resolver that lies, beside one that does not, made
every signed name fail. The second opinion covers the answer to the
asker's question; the validator's own questions (zones' keys, their
parents' word) take what the resolvers said together, and where they
differ the most cautious wins, so the liar's bare denial of a DS record
beats the honest resolver's records, and no chain can be proved. It
fails closed: nothing false is believed. It is a denial of service, by
a liar or by a resolver merely broken that way.

What the RFCs say:

- RFC 4033, 12: "DNSSEC does not protect against denial of service
  attacks."
- RFC 9520 (2023), 2: "Nothing in this document prevents a resolver
  from retrying a query at a different server ... If any one of the
  available servers provides a useful response, then it is not
  considered a resolution failure." And 2.6: a DNSSEC validation
  failure is a resolution failure "possibly after trying multiple
  authoritative name servers".
- RFC 4035, 4.7 (made a MUST by RFC 9520, 3.4): failures of validation
  are kept, briefly, and the keeping "MUST" not become an amplifier of
  denial of service. A failure the liar caused, kept and given to every
  asker for its time, is that amplifier.

Proposed (the owner asked whether it is safe enough; not built): when a
name fails its check and more than one resolver is asked, check the
whole chain again with each other resolver's answers alone. Safe in the
sense that matters: nothing is believed that does not validate; only
the evidence given to the validator changes. It costs questions only
when a check has already failed, at most one more chain for each
resolver. What it leaves open, on purpose kept in sight:

- names that are not signed have no such remedy: agreement is their
  only defence, and it compares only the kind of answer (found, nothing,
  no such name), not the addresses, which differ honestly from one
  content network to the next; a liar that gives a wrong address for a
  name that exists "agrees";
- a liar that answers first stays first for the asker's own question;
  setting aside a resolver whose answers keep failing their checks while
  another's pass would answer that, but telling the broken resolver from
  the broken zone is a judgement, not a rule.

## Sleep

`power.rs` (lab): `PowerRegisterSuspendResumeNotification`, and on
`PBT_APMSUSPEND` both memories are emptied. Microsoft: the callback's
type is one of "PBT_APMSUSPEND, PBT_APMRESUMESUSPEND, and
PBT_APMRESUMEAUTOMATIC"; "the system allows approximately two seconds"
(emptying takes well under a millisecond).

**Not known: whether it is sent on this computer.** Its sleep states are
Modern Standby (S0 low-power idle) and hibernation; it has no S3
(`powercfg /a`). Microsoft's pages say "The system suspends desktop
applications" in Modern Standby and that subscribers are notified on
entering its low-power phase, but not that `PBT_APMSUSPEND` is what
they are told, nor whether it is sent before hibernation. To find out:
`resolvelab power <seconds>` writes each event with the time, and a
line every ten seconds (a gap is the program suspended); sleep and
hibernate the computer while it runs. The product, a service, is told
through its own handler of service controls, a different path to test
the same way.

## The table (measured 2026-12-02)

The memory is a standard-library map, which is hashbrown's: a table of
more than 8 slots is filled to 7 in 8, and slots come in powers of two
(hashbrown 0.17.1, `bucket_mask_to_capacity`; a test holds the map to
it). So 4,096 answers take **8,192 slots**, half of them empty: at 152
bytes a slot, 1.25 MB, beside at most 2 MB of answers. 3,584 answers
would take 4,096 slots (0.62 MB). A table of small slots (the key and
a number) pointing into a list of entries would cut it further; the
arena with size classes is the step after.

Making room walks the whole memory, under its lock. A new answer when
full: 7.9 µs at 1,000 answers, 37 µs at 4,096, 226 µs at 16,384, 1.9 ms
at 100,000 (`what_making_room_costs_by_size`). At 4,096 that follows a
trip to a resolver of tens of milliseconds; past that it needs a queue
by time and a running count of bytes.

## Decisions (the owner, 2026-12-02)

1. **Empty both memories on sleep and hibernation: yes.** Done in the
   lab (above), pending the test on this computer. Screen lock: not
   taken up.
2. **The stale window: a day.** Unchanged.
3. **Answers not known to be signed: a quarter of an hour at most.**
   `LONGEST_UNCHECKED`. One found signed keeps its TTL, up to the hour;
   zones' keys and their parents' word are exempt (checked each time
   they are used). Test `what_is_not_known_to_be_signed_is_kept_a_quarter_of_an_hour`.
4. **Wipe what is let go: now.** Each answer (`Shared`) and each name
   (`Name`) is wiped by its last holder, and so is the buffer each
   thread writes answers to askers in, when given back. Not wiped: the
   passing copies while a question is answered (the question as it
   arrives, the question sent on, the resolvers' replies as they
   arrive, the HTTPS library's buffers) and the validator's records.

Asked with these: whether to keep the memories across sleep, encrypted
with a key in the system's keychain, in place of emptying them. Not
taken: what is saved is the first lookups after waking (tens of
milliseconds each), and the disk is BitLocker's.
