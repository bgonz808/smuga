# 022: who can ask a resolver of our own, and does Windows' own DNS over HTTPS work when set on one adapter?

Status: run on 2026-11-30 in the experiment 013 virtual machine
(Windows 11 build 26300). **Both work.** Nothing of smuga, Nord or a
key was involved, and nothing here is in smuga.

## Questions

Experiment 021's README ("Encrypted DNS for the whole computer") left
two ways of keeping lookups from Nord, and an unknown in each:

1. **A resolver of our own.** Windows' DNS Client has to be able to ask
   it; can everything else on the computer be kept from asking it? The
   research found how Windows' firewall writes "this service only" and
   nothing on whether that holds for UDP from the computer to itself.
2. **Windows' own client, told to use HTTPS.** Experiment 014 had
   already shown this working on the tunnel's adapter, through the
   tunnel, with Quad9 (2026-11-24), which experiment 021's README
   wrongly gave as unverified: I had not reread 014. What 014 left:
   Quad9 is one of the resolvers Windows knows to speak HTTPS. Does the
   call work by itself for one it has no knowledge of?

## What was run

`harness/` builds `dnslab.exe` (264 KB, the C runtime linked in):

- `dnslab listen <address> <seconds> [wfp] [wfpin] [pid]`: a toy
  resolver on UDP port 53. It answers every question for an IPv4
  address with 192.0.2.53 and prints which process owns the port the
  question came from (`GetExtendedUdpTable`). `wfp` adds two rules at
  the layer where a send is decided (`ALE_AUTH_CONNECT_V4`), for its
  address and port: refuse everyone; above it, permit where the
  program is `svchost.exe` (`FWPM_CONDITION_ALE_APP_ID`) and the sender
  passes an access check that only `NT SERVICE\Dnscache` passes
  (`FWPM_CONDITION_ALE_USER_ID`). `pid` makes the resolver itself
  answer only a port the DNS Client's process owns. `wfpin` is one
  rule refusing whatever arrives. The rules are a dynamic session's:
  Windows removes them when the program ends.
- `dnslab doh <adapter> <address> <template> <flags>`:
  `SetInterfaceDnsSettings` with `DNS_INTERFACE_SETTINGS3` and one
  `DNS_DOH_SERVER_SETTINGS`, then reads it back.

`scripts/vm-dns-lab.ps1` drives it in the guest over PowerShell Direct
and undoes what it changed there. Three askers each round, each for a
name not asked before: a program looking a name up the ordinary way
(`[System.Net.Dns]::GetHostAddresses`), `nslookup` pointed at the
resolver, and a UDP socket opened by hand. The log is
`third_party/vm/dns-lab.log` (not tracked).

## Result: the lock

The guest's DNS Client: a process of its own, the only service in it,
service identity type UNRESTRICTED (as on the development machine).

| The resolver ran with | The ordinary way | nslookup | A socket by hand | What reached the resolver |
|---|---|---|---|---|
| no lock | answered | answered | answered | all of it |
| `wfp` | answered | timed out | no answer | only the DNS Client's questions |
| `pid` | answered | timed out | no answer | all of it; only the DNS Client's answered |
| `wfp pid` | answered | timed out | no answer | only the DNS Client's questions |
| `wfpin` | no answer | timed out | no answer | nothing |

- **The firewall's "this service only", written by us, holds for UDP
  from the computer to itself.** With `wfp` the other two askers'
  questions never arrived.
- **The resolver can tell who asks without the firewall.** Every
  question's port was found, with its owner: the DNS Client's process,
  `nslookup.exe`, `powershell.exe`.
- What arrives is judged too (`wfpin` stopped everything), so a rule
  there is possible; it cannot tell senders apart, which is why the
  lock is on the sending side.
- Every question comes "from 127.0.0.1", whichever loopback address
  the resolver listens on.
- After the program ended no rule of its was left in Windows.

What this does not show: a program that gets code to run inside the
DNS Client's process, or an administrator, who can remove any rule. The
`pid` check reads a list that is true of the moment it is read.

## Result: DNS over HTTPS on one adapter

Server 185.222.222.222 (DNS.SB), which is not among the twelve
addresses Windows knows to speak HTTPS:

| Step | A name not asked before |
|---|---|
| plain DNS, port 53 open | answered, 21 ms |
| port 53 shut by a firewall rule (UDP and TCP, outbound) | no answer, 12 s |
| the same, after `dnslab doh ... https://doh.dns.sb/dns-query 2` | six names answered: 23 to 105 ms |

- **The one call is enough.** No entry in Windows' list of known
  servers was needed (`Get-DnsClientDohServerAddress` was the same
  twelve before and after), and with flags 2 (on, no falling back) and
  port 53 shut the answers can only have come over HTTPS. TCP
  connections to the server's port 443 were the DNS Client's.
- The same for 1.1.1.1 with Cloudflare's template.
- What the call leaves behind: a key under
  `Dnscache\InterfaceSpecificParameters\{adapter}\DohInterfaceSettings\Doh\<address>`
  with `DohTemplate` and `DohFlags`. Setting a second server replaced
  the first's key. Experiment 014 found that this key outlives the
  adapter and must be removed by whoever set it.
- Six lookups left six TCP connections to the server (some already
  closed). The cache was cleared before each lookup, which may be why;
  whether the client keeps one connection in ordinary use was not
  established.

**Through a tunnel** it was not tried here and did not need to be:
experiment 014 did that, with the kill switch shutting port 53.

So decision 0009's encrypted choice (Windows' own client, no resolver
of ours) has no unknown left in it, for any resolver that speaks DNS
over HTTPS. It is still not built into the service.

## Left in the guest

`C:\smuga\lab\dnslab.exe`, and the registry key above for 1.1.1.1 on
the guest's adapter, which does nothing unless that adapter's server is
set to 1.1.1.1 again. The adapter's DNS and IPv6 were put back, and the
two firewall rules removed. The guest was running when the script
began and was left running.

## Added 2026-11-30: does Windows' guard mind a program asking which address it is seen by?

On the development machine a shell script that asked fifteen STUN
servers and a page of Cloudflare's for that address was stopped by
Defender (`Behavior:Win32/PFAppMultiStepRem.A`; experiment 021's
README). The service is to ask the same question. `dnslab address`
asks it the way the service would (experiment 021's own HTTPS code,
and one STUN packet), writes to a file whether each source answered
and whether they agree, and never the address.
`scripts/vm-address-lab.ps1` ran it in the guest, started by Windows'
task scheduler as SYSTEM with no shell round it.

The guest's Defender: real-time protection, behaviour monitoring and
tamper protection on; cloud protection at level 2; definitions brought
up to date in the run (1.463.549.0, of that day).

| | What ran | The guard |
|---|---|---|
| A | one STUN question, to Cloudflare's server | nothing reported |
| B | one HTTPS request, to the page at 1.1.1.1 | nothing reported |
| C | two pages and two STUN servers | nothing reported |
| D | C five times over, seconds apart | nothing reported |
| E | the control: a shell starts a script that asks fourteen STUN servers five times each and fetches the page by `curl` fifteen times | **nothing reported** |

Every source answered and all agreed, each time.

**What this shows, and does not.** The form the service would use
drew nothing from an up-to-date Defender with its behaviour monitoring
on. But the control drew nothing either: what Defender objected to on
the development machine was not reproduced here. That detection names
a chain of several steps, and the chain there was longer than this
(the shell had been starting scripts, compilers and elevated programs
all day). So: no sign that the service's own asking is objected to,
and no proof that it could never be. The service can be told not to
ask (`wan_check=0`).

The guest was off, was started for this, and was put back as it was.
