# 0017: The kill switch is off until it is turned on

Status: Accepted (2026-12-14)
Date: 2026-12-14

Supersedes the first row of [0008](0008-fail-closed-defaults.md)
("Kill switch: on whenever the VPN is connected or reconnecting"). The
rest of 0008 stands.

## Context

The kill switch is the one setting that can leave a computer without
internet. With it on, nothing leaves except through the tunnel from the
moment a connection is asked for, and that holds while no tunnel can be
made. 0008 chose it as the default, as the safe side.

Three things came of that default before anyone but us had the product:

- **A new installation with no key lost its internet at the first
  Connect**, for a tunnel that could not come (experiment 042, run D0;
  since refused at the door).
- **A computer in daily use came back from a shutdown held closed.** It
  had been connected. Windows' fast startup does not stop services, so
  the service woke a day later with its tunnel dead and its rules in
  force. Nothing on the screen said so: Windows starts a package's tray
  at sign-in only once it has been started a first time. The way out
  was a command at a prompt.
- **An update over a service that holds** releases the block silently
  (experiment 042, run E1), which someone who had chosen the kill switch
  would not expect either.

Whoever chooses the kill switch accepts the first two as its meaning.
Whoever has it by default has chosen nothing and is surprised by them.

## Decision

1. **The kill switch is off unless the saved settings say it was turned
   on.** A new installation, asked to connect, closes nothing: while the
   tunnel is down or being made, the internet is open.
2. **Turning it on says what it does**: that the internet is closed, not
   open, while the VPN cannot connect, also after sleep or a shutdown
   that found it connected; and the ways to open it.
3. **Turning it on or off stays an administrator's**, as 0008 has it for
   whatever weakens a protection. On is not a weakening, but it can take
   the internet from everyone who uses the computer.
4. **It can be changed without the tray**: `smuga kill-switch on|off`.
5. **Whoever gives smuga its key has its tray from then on**:
   `smuga key` starts it, which is also what has Windows start it at
   later sign-ins.

## Consequences

- With the kill switch off, a tunnel that drops leaves traffic outside
  it until it is back. That is the price of the default, and it is said
  where the setting is shown.
- A computer where the settings were saved while it was on by default
  has `kill_switch=1` written, though nobody chose it: saving any
  setting wrote them all. It stays on there until turned off. As far as
  we know that is one computer.
- 0008's rows for a crash and for a reboot now apply only where the kill
  switch has been turned on.
- The labs that need a block turn the kill switch on first.
- Not decided here: what a service that wakes holding, and cannot
  connect again, does after a time. Today it holds until someone
  disconnects.
