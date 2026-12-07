# Experiment 041: what leaves when the block goes on, in packets

Asked 2026-12-07. Experiment 040 showed the kill switch by whether a
connection out could be made, tried four times a second. That says
nothing of a window shorter than a quarter of a second, and nothing of
a flow that was already open. How much really leaves:

1. between the service being asked to connect and its rules being in
   force (by its own log, 0.12 to 0.23 s);
2. on a flow that was open before the rules went in: Microsoft says
   such a flow is judged again at its next packet, and gives no time by
   which every one has been;
3. while the service holds, and while it is dead with its rules left
   behind;
4. and, the other way, how soon packets leave again after a disconnect.

Run in the test machine, 2026-12-07 (the third try was the first to
measure). In short:

- **Once the block is in force, nothing leaves.** Not one packet in
  20.5 s: through the hold, the service being ended by force, its
  restart, and its putting its rules in again.
- **What leaves is what is sent before the block is in force**: 307
  packets in the 154 ms between the asking and the rules. At the rate
  they were sent, all of them.
- **A flow that was already open was cut with the rest**, in the same
  millisecond. No packet followed on it.
- **The program sending was not told.** Windows took every one of its
  sends as if it had gone.
- **After a disconnect packets leave again within a millisecond.**

## How it is counted

- **A sender in the guest**: small UDP packets at 2,000 a second, from
  before the service is asked to connect until all is over. Three in
  four go on one socket opened at the start (a flow already open); one
  in four on a socket made for that packet (a new flow each). It writes
  down, for every tenth of a second, how many sends Windows took and
  how many it refused.
- **An observer below the firewall**: Windows' own packet monitor
  (`pktmon`) at the guest's network card, for the sender's two ports
  only. What it writes down is what left the card.
- **The service's log** for when it was asked and when it held.

All three read the guest's one clock.

## Where the packets go

Nowhere. They are addressed to 192.0.2.55, in the range kept for
documents; the guest is told to reach that range by way of a neighbour
that does not exist, with a hardware address made up for it. So they
leave the guest's card, where they are counted, and no computer takes
them: not the host's own network, not the internet.

## The order

The packets flow for five seconds. The service (with a made-up key, so
no tunnel comes) is asked to connect, and holds. Four seconds on it is
ended by force; five seconds on it is started again; then it is asked
to disconnect.

## What was built

- `scripts/vm-packets-lab.ps1`: the run, with the sender and the reader
  of the results inside it. The package is experiment 040's.

The reader was tried here on made-up records with known answers (150
and 30 packets after the asking: it said 150 and 30), and the sender
for one second against this computer's own loopback. The packet
monitor's text is read as Microsoft describes it; if it is otherwise,
the reader says so and shows its first lines.

## Results

Whole output: `results/run-2026-12-07.txt`. The package is that of
9ccc5ae (0.0.0.397). The packet monitor lost no event and wrote one
line for each packet: 46,914.

The service's moments, by its own log, in milliseconds after it was
asked to connect: holding 154; ended by force 7,292; started again
13,589; holding again 14,174; asked to disconnect 20,457; released
20,698.

| Stretch | Packets that left the card |
|---|---|
| The two seconds before the asking | 4,000 (3,000 on the open flow, 1,000 new flows): the sender's rate |
| **From the asking to the holding** (154 ms) | **307** (231 on the open flow, 76 new flows) |
| The 20 ms before "holding" was written | 39 |
| The 20 ms after it | **0** |
| **While the block was in force** (20.5 s) | **0** |
| of that, with the service ended by force (6.3 s) | 0 |
| After the release | at once: the first 1 ms before "released" was written |

- **The last packet left 153.0 ms after the asking, 1.0 ms before the
  service wrote that it was holding.** Then the card was silent for
  20.544 s. So the rules are in force within a millisecond of the
  service saying so, and from then nothing passed.
- **The open flow and the new flows stopped together**: the last
  packet on the open flow at 153.0 ms, the last new flow at 152.1 ms.
  Microsoft says a flow already open is judged again at its next
  packet after the rules change; here its next packet did not leave.
- **Through the service's death and its coming back, nothing.** The
  rules stay when the service is ended; when it starts again it puts
  its rules in anew, the old out and the new in as one change, and no
  packet got between.
- **Two packets are counted between "holding" and "released" by the
  log's times**: they left 1.0 and 0.2 ms before "released" was
  written. The rules were gone by then; the line was written after.
- **Windows refused the sender nothing.** While the block was in force
  the sender's sends were all taken (30,448 on the open flow, 10,150
  new) and none left. A program sending this way cannot tell from the
  answer it gets that it is being held.
- **Of the 154 ms before the block, 138 pass before the first rule goes
  in** (the service's line about whose name the rules are in, at
  138 ms) and 16 putting the rules in. What the 138 are spent on is
  not told apart here.

Read twice: by the lab's reader in the guest, and from the monitor's
own text brought out of the guest, by another program on the
development computer. The counts agree.

### Two runs that measured nothing

- **The first**: the host was on battery, this Hyper-V can tell a guest
  so, and Windows by default will not start a scheduled task on
  battery power. Every command the lab runs as SYSTEM timed out.
- **The second**: all went as meant but the reading, which was started
  in a way the guest's policy on scripts forbids; what had been
  recorded went when the guest was put back.

Both mended in the script. What is recorded is now brought out of the
guest before it is read.

## What this does not show

- **TCP.** A flow of UDP packets is judged at the same places; a TCP
  connection already open is not tried here.
- **A tunnel.** The block is the one held before a tunnel.
- **Anything above 2,000 packets a second**: a window is known to half
  a millisecond.

## To run

    scripts/build.sh winhttp
    experiments/040-block-after-removal/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-packets-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.
