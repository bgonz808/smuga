# Safe Mode, and who the kill-switch settings are for

Fits under: [kill switch design](kill-switch.md) and
[decision 0010](../decisions/0010-before-login.md).

Status: notes from 2026-11-25. The measurements are from
`experiments/015`. The published sources were gathered by a research
agent that day; each was read from the linked page unless marked
**summary only** (a search summary, page not opened) or **unverified**.
The last section is a proposal for the owner, not a decision.

## What we measured

One Windows 11 virtual machine, "block all, permit loopback" installed
as persistent and boot-time filters. Details in
[experiment 015](../../../experiments/015-kill-switch-persistence/README.md).

| | Safe Mode with Networking | Safe Mode (minimal) |
|---|---|---|
| Filtering service (BFE) | Runs | Never starts |
| Our persistent filters | Loaded; nothing connected | Not loaded; irrelevant, there is no network |
| Recovery command | Should work (engine opens); deletion untested | Cannot work: no filtering service |
| Our own service | Does not run unless we register it for Safe Mode | Same |

So Safe Mode neither bypasses a blocking mode nor rescues anyone from
one.

## What published sources say

No source we found states what the filtering service does in Safe Mode.
The table above is, as far as we know, only in our own measurement.

How the filters work:

- Boot-time filters apply from the moment the network stack starts and
  are switched off when BFE starts; BFE then adds the persistent ones,
  and the change is atomic.
  [Microsoft: basic operation](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation)
- BFE loads persistent objects only if their provider names no service,
  or names one set to start automatically.
  [Microsoft: object management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
  Ours names none, which is why the filters loaded with nothing of ours
  running.

Other VPN clients:

- Mullvad keeps persistent filters to block during boot. It treats local
  programs able to control its service as outside what it defends
  against, and notes that its lockdown mode is "regularly misunderstood
  as the kill switch". It does not mention Safe Mode.
  [security.md](https://github.com/mullvad/mullvadvpn-app/blob/master/docs/security.md)
- Proton's advanced kill switch uses persistent filters. Proton warns
  that it can block Windows sign-in, says there is "no easy solution",
  and advises keeping a local backup account. No mention of Safe Mode.
  [Proton](https://protonvpn.com/support/advanced-kill-switch)
- WireGuard for Windows uses a dynamic session, so its rules end with
  its service.
  [blocker.go](https://github.com/WireGuard/wireguard-windows/blob/master/tunnel/firewall/blocker.go)
- No Safe Mode statement was found from NordVPN, ExpressVPN, Tailscale
  or OpenVPN, and no vendor bug report about Safe Mode and a kill
  switch.
- Two Microsoft Q&A threads (**summary only**; product not named): one
  user had internet only in Safe Mode after installing a VPN with a kill
  switch
  ([thread](https://learn.microsoft.com/en-us/answers/questions/3250278/after-installing-a-vpn-with-a-kill-switch-i-can-on));
  another was advised to use Safe Mode to uninstall a VPN that blocked
  sign-in
  ([thread](https://learn.microsoft.com/en-us/answers/questions/4149757/how-to-log-in-without-the-internet-if-i-cant-turn)).
  The first does not match what we measured, so that product must store
  its rules differently from our test.

Safe Mode as a way round security software:

- MITRE ATT&CK lists "Safe Mode Boot": attackers restart into Safe Mode
  because third-party defences may not start there. Its mitigations are
  to restrict administrator accounts and to "ensure that endpoint
  defenses run in safe mode".
  [T1688](https://attack.mitre.org/techniques/T1688) (older links use
  T1562.009; the renumbering is **unverified**)
- Huntress describes a ransomware operator doing exactly that, and how
  to detect it: Kernel-Boot event 27, Kernel-General event 12 with the
  boot mode, and changes to the `SafeBoot` keys.
  [Huntress](https://www.huntress.com/blog/akira-hits-safe-mode-ransomware-rebooting-around-edr)
- Microsoft does not treat an administrator as someone Windows defends
  itself against: "Administrator-to-kernel is not a security boundary".
  [Servicing criteria](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria)
- On an encrypted device the BitLocker key is needed to reach the
  startup settings that lead to Safe Mode.
  [Microsoft: startup settings](https://support.microsoft.com/en-us/windows/windows-startup-settings-1af6ec8c-4d4a-4b23-adb7-e76eef0b847f)
- **Unverified:** that `bcdedit /set safeboot` needs elevation, and what
  sign-in Safe Mode asks for when reached from the lock screen.

Guidance and research on users:

- CISA's mobile guidance tells highly targeted people to avoid personal
  VPNs, which "shift residual risks" to the provider (**summary only**).
  [CISA](https://cisa.gov/resources-tools/resources/mobile-communications-best-practice-guidance)
- Ramesh et al., USENIX Security 2023: VPN users have "flawed mental
  models" of what a VPN protects (abstract read; it does not cover kill
  switches).
  [paper](https://www.usenix.org/conference/usenixsecurity23/presentation/ramesh)
- The NSA and CISA paper on hardening remote-access VPNs could not be
  fetched (HTTP 403); what it says on these topics is **unverified**.
- Not found: any study of whether users understand a kill switch, any
  guidance on captive portals with an always-on VPN, any Microsoft
  policy that disables Safe Mode.

## What this means for the design

1. **The blocking modes do not depend on our service running.** Windows
   loads the rules itself. That meets MITRE's "defences run in Safe
   Mode" for the block, with no service of ours registered there.
2. **We cannot defend against an administrator, and should say so.** An
   elevated program can delete the rules in normal mode or in Safe Mode
   with Networking. Microsoft and Mullvad draw the same line.
3. **We can notice.** At start our service can read whether the last
   boot was a Safe Mode boot, and whether rules it left in place are
   gone, and tell the user. Not designed yet.
4. **Safe Mode is not in the "ways out" list.** Help text must not tell
   a locked-out user to try it; with Networking they stay blocked,
   without it the recovery command cannot run.
5. **Whether our service should run in Safe Mode with Networking is
   open.** Without it a blocked machine cannot connect there at all.
   The WireGuard driver is not the obstacle: it loaded and an adapter
   came up in Safe Mode with Networking, with nothing added to the Safe
   Mode list (`experiments/015`). A full tunnel there is untested.

## Proposal: who the settings are for

The settings stay the three modes of decision 0010 and the tailnet
switch. We suggest not asking people what kind of user they are: the
research above says self-assessment is unreliable. The default serves
the person who changes nothing; the rest is reached by a deliberate step
that shows the cost first.

| Person | Settings | Why | What they must be told |
|---|---|---|---|
| Barely knows what a VPN is; wants it on and working | Open before login; kill switch only while connected; no persistent rules | Nothing can strand them. The reported failures in the wild are people locked out, not people attacked through Safe Mode | One sentence: "If the VPN drops, the internet pauses until it is back." Nothing about boot or Safe Mode, which cannot affect them |
| Understands the trade; wants no traffic outside the VPN | Blocked until connected; captive-portal pause available; tailnet switch their choice | Closes the gap between power-on and connecting | The consequences in decision 0010, shown before the switch takes effect; the recovery command; keep a PIN or local account for sign-in, as Proton advises |
| Strict: assumes a hostile network and wants no exceptions | Connected before login, or Blocked until connected; no tailnet permit; no pause | No traffic outside the tunnel at any point we control | What we do not cover: an administrator or malware with administrator rights can remove the rules; the key is machine-wide in the first mode; a VPN moves trust to Nord and is not anonymity. What they should do outside our software: daily use from a non-administrator account, disk encryption, a firmware password |

Two things follow for the strict end that the other two do not need:

- A "pause" that cannot be invoked. Today the pause needs elevation; the
  strict setting would remove it entirely until the mode is changed.
- The notice in point 3 above matters most here.

Owner, 2026-11-25: both the notice and the pause that cannot be invoked
are to be supported, and every setting above is to be implemented. How
they are laid out (named presets, separate switches, or both) is open
until the owner has seen layouts. Whether the notice appears in every
blocking mode or only the strictest, and how it is worded, is also open.
