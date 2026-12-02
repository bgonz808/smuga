# The resolver's two memories: what they cost in security, privacy and speed

Fits under: [DNS](dns.md), [protection settings](protection-settings.md).
Measurements: `experiments/023-own-resolver` (README, 2026-12-01 and
2026-12-02), `scripts/audit.py` there.

Status: analysis, for decisions. The lab resolver has both memories as
described; nothing here is in the product yet. Where a figure was
measured it says so; where it is reasoned, it says that.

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
| Bounds | 4,096 answers and 2 MB of them; one answer 4,096 bytes, longer ones in 128 kB of their own | 256 sets (hickory's default was 1,048,576) |
| Kept for | Its TTL, at most an hour (five minutes for "no such name"); a verdict no longer than its signatures; past its time up to a day, for serving stale; a failure 5 s, doubling to 300 s | A good verdict: its TTL, cut to its signatures' end (the root's keys: up to two days). A bad one: at most 60 s (`BOGUS_CACHE_TTL`) |
| Put out | When full, what would be out of date soonest, the tops of chains last | The least lately used |
| Emptied | When the program says the world changed (the tunnel up or down) | **Never**, while the resolver lives (see "Findings") |
| Size (measured) | 112 bytes of keeping plus the name and the answer; 2 MB at the most | About 1.5 kB a set; 0.4 MB at the most with 256 |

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
  is served, and **kept for up to the hour**, and served again for up to
  a day past that if the resolvers cannot be reached. The memory
  lengthens a lie's life to its TTL cap.
- *Defences in place:* the rebinding guard (no address of this computer
  or its network for a public name; written, to be applied); emptying
  on tunnel change; the TTL caps.
- *Lever:* a shorter cap for answers that are not signed (say 5 to 15
  minutes in place of an hour) shortens a lie's life, for more questions
  asked. Not measured.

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
  has not been the limit. The counters being added (2026-12-02) say
  when it is: "ghost hits" (a question whose answer was put out while
  still good, asked again), hits and misses by kind, the life left in
  what is put out, and the time spent making room.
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

- **The validator's memory is never emptied.** The lab keeps one
  validator for the resolver's life (`core.kept`, set once). When the
  world changes, our memory can be emptied and the validator's cannot.
  It holds the records of answers checked, so the names looked up stay
  there until put out by others. To mend: a validator that can be
  replaced, and replaced whenever the memory of answers is emptied.
- **The 2 MB counts answers only.** Names, keeping and the validator's
  sets are not in it. One setting for the resolver's memory, divided
  between the two and counting everything, would make it mean what it
  says.

## Decisions for the owner

1. Empty both memories on sleep and hibernation (recommended), and on
   screen lock (an option, off)?
2. The stale window: a day (RFC 8767's low end), or shorter for
   privacy?
3. A shorter cap for answers that are not signed, against a lie's life
   in memory?
4. Clear answers when they are let go (small cost), now or with the
   arena?
