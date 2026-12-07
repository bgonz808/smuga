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

**Built, not yet run.**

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

## What this will not show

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
