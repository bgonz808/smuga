# 0013: A resolver of our own, in a program of its own

Status: Accepted (2026-12-04); not implemented
Date: 2026-12-04
Supersedes: 0009 (its "no resolver of our own"; the user's choice of
resolver, and DNS kept inside the tunnel, stand)

## Context

0009 proposed no resolver of our own: Windows' DNS client, pointed at
the tunnel's resolvers, with Windows' own DoH. Experiments 023 to 026
built and measured one:

- over Windows' HTTP client;
- checking DNSSEC with hickory's validator;
- asking several resolvers and comparing;
- tested against a resolver that misbehaves on purpose, and in the
  virtual machine.

`docs/dev/design/resolver-of-our-own.md` is the proposal.

The owner, 2026-12-04, said yes to its steps as amended that day ("1,2,3,4
yes"), and to:

- strict handling of programs that bring their own DNS ("Strict");
- WinHTTP by default with one opt-in build of our own QUIC ("Default
  WinHTTP versus the one optin build, approved");
- statistics, in the tray too ("DNS statistics visible from tray menu
  too?").

And: "No host VPN toggling though, I'm using the internet."

## Decision

1. **The resolver runs as a program of its own**, not inside the
   service:
   - The kill switch's hold names the service, and must not let DNS out
     by that name (experiment 026).
   - While connected, Windows' resolver is pointed at it on 127.0.0.1;
     it asks through the tunnel.
   - Tunnel only, first. Doing DNS for the whole computer, connected or
     not, is a later opt-in mode, proposed and to be confirmed. It needs
     captive portals, local and company names, and a fallback if the
     resolver stops, handled first.
2. **Asking:** WinHTTP, DoH over HTTP/2, with HTTP/3 promoted in the
   background and HTTP/2 as the backstop (026). One opt-in build carries
   our own QUIC (hickory's HTTP/3 and DoQ on quinn), whose traffic is
   the program's own to Windows.
3. **Strict:**
   - Windows' resolver is pointed at ours.
   - Port 53 elsewhere and port 853 are blocked for every program (the
     kill switch, 2026-12-04).
   - Blocked attempts are reported by program, with exceptions through
     the tunnel only.
4. **Statistics,** counts and times and never names, in `smuga status`
   and the tray's DNS menu.
5. **Each step is proved in the virtual machine.** Nothing is installed
   on, and no VPN connected or disconnected on, the owner's computer
   without a yes at that moment.

## Consequences

- The product gains a process. Its build is about 1 MB with the
  validator (023), and the opt-in QUIC build about 1.1 MB more. Its
  private memory measured 7 to 15 MB.
- The user's choice of resolver (0009) becomes a choice among the
  resolver's own list, or one given by hand.
- No names are answered while the hold stands: the resolver is not
  named in it. Programs are blocked then anyway.
- Windows' own per-adapter DoH is no longer used while the resolver is
  in use.
