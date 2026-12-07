# Levers: what is guarded, when, and what sets it off

Notes from 2026-12-07, for a proposal that would take the place of
decision 0010 (still "Proposed"). Nothing here is decided, and little of
it is tested; what is seen and what is only reasoned is marked.

## The aim

Defaults for someone who is not always on the VPN: open before sign-in,
the VPN when asked for, a key that just works, nothing that can lock
anyone out. Everything stricter is a lever somebody turns: stricter
people get choices, and nobody else pays for them. Turning a protection
down needs an administrator (decision 0008).

## Two guards that are not one

- **Who can read** (the key, the log): encryption, and permissions to
  read.
- **Who can change** (swap the key, edit the options): permissions to
  write, and nothing else. A file anyone can write can be given another
  key, properly encrypted.

Each gets its own mechanism and its own test. Seen so far (experiment
038): in a package, the folder Windows makes for the package's data
lets SYSTEM and Windows' installer write, administrators read, nobody
else anything, and goes with the package.

## The levers

| Lever | Choices | Default |
|---|---|---|
| Before sign-in | open; blocked until connected; connected before sign-in | open |
| How the key is kept | under the service's account; under the user's Windows account; under a passphrase; bound to the TPM with a PIN | the service's account |
| Forget the key | never; on lock; on sleep; after a time | never |
| Radios | untouched; off until sign-in; off on lock; off on lid | untouched |
| Who reads the log | nobody but SYSTEM; administrators; users; no log kept | administrators |
| Keep a key on an unencrypted disk | yes, saying so; refuse | yes, saying so |
| The block, once smuga is gone from the computer | goes at the next restart; holds until something deletes it | goes (built 2026-12-07: `block_outlives_service`; experiment 040) |

Levels would be named presets over these (three were floated: everyday,
travel, hostile), each lever still settable alone.

## Where before and after sign-in meet

The states: off; started, nobody signed in; signed in; locked; asleep
or lid shut; signed out.

Before sign-in nobody has shown who they are. So the product then only
enforces what an administrator set earlier, and only towards stricter.
Whatever needs a decision, a secret of the user's, or an explanation
waits for sign-in.

| These two | Meet like this |
|---|---|
| Key under the user's account or a passphrase, and "connected before sign-in" | Cannot both be: the key is not there yet. A locked key means "blocked until unlocked" or "open" |
| A tunnel that cannot come up yet, and the kill switch | The same thing: with a tunnel wanted and the kill switch on, nothing leaves until it is up. Without the kill switch: open meanwhile |
| The state at shutdown, and the next start | Followed: the service keeps the last request. Was connected: hold (kill switch on) or open (off) until it can connect again, by itself if the key is there, at unlock if not |
| Radios off before sign-in, and "connected before sign-in" | Cannot both be |
| Blocked or radios off before sign-in, and signing in with an account Windows must check online | The sign-in fails (a first use, or after a password changed elsewhere). A local account, a cached sign-in or a PIN works. By reading, not tested |
| Blocked or radios off, and a computer reached from elsewhere | Unreachable until someone signs in at it |
| Blocked before sign-in, and a network with a sign-in page of its own | The page cannot load until after sign-in, and then only by a short exception the person sees |
| Forget the key on lock, and a tunnel that is up | The tunnel goes with the key (WireGuard's driver holds it while the adapter exists), and the block holds until unlock |
| Radios off on lock, and what runs while locked | Downloads, calls and sound over Bluetooth stop; updates in the night do not happen. So each radio is chosen for itself |
| One user locks, another is signed in | Radios and the tunnel are the whole computer's. To be thought through |
| Our service stopped or broken, radios off | They must not stay off for good: the person's own switch for them always works after sign-in |

What belongs before sign-in: the block, as rules in the kernel that
hold from the start (experiment 015); the radios' state, left as it was
set at lock or shutdown, so the computer starts quiet; the saved tunnel
again, only if the key is there and that was chosen; the service's look
at its own installation. After: unlocking the key, restoring radios,
connecting and choosing, set-up and settings, sign-in pages of
networks, and everything said to Nord beyond connecting.

## Radio silence, and what sets it off

Why, beyond the kill switch: the kill switch stops IP traffic. With a
radio on, the computer still looks for networks it knows, joins one,
and asks it for an address, which as far as is known here carries the
computer's name and the adapter's hardware address. Laptops that stay
connected with the lid shut go on doing so. Off, none of it happens.
What leaves before sign-in with the kill switch on has not been
measured; it should be, before this is built.

What could set it off (a SYSTEM service is told of the first two kinds;
by reading, not tried):

- **The session**: lock, sign-out, shutdown; and back at unlock or
  sign-in.
- **Power**: lid shut, sleep, display off, on battery.
- **The network**: one not seen before; the tunnel dropping when it was
  wanted.
- **Time**: so long locked or idle.
- **By hand**: "lock down now", from the tray, the command line, a key:
  disconnect, radios off, key forgotten.

What it would cover: Wi-Fi, Bluetooth, the mobile modem; at the
strictest, wired adapters too (no radio, the same name and address
given away).

Rules for putting it back: remember each radio's state; restore only
what was turned off here; never turn on what the person had off; lid
open is not unlock.

Not tried: whether the service can switch each radio and get it back;
how long a radio takes to come back; what Windows itself does to radios
around sleep. The test machine has no radios: this needs a real
computer, and the say-so of whoever's it is.

## Other ideas, kept

- Before a border: remove the key, the remembered servers and
  networks; set up again after.
- Require a random hardware address on Wi-Fi, or say when a network
  has it off.
- Windows' own checks for a way out: through the tunnel only, or
  blocked.
- So many wrong tries at unlocking: the key is removed (a TPM does this
  by itself).
