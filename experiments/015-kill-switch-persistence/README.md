# 015: which kill-switch filters outlive the process and a reboot?

Status: run on 2026-11-24 in the experiment 013 virtual machine. The
filters behaved as [the research](../../docs/dev/design/kill-switch-wfp-research.md)
said, and a separate process removed them. Coverage of the early part of
boot was not measured.

## Question

Every kill switch so far used a dynamic session, which Windows clears
when the process ends. The product needs the opposite: rules that hold
through a crash and a reboot, and a recovery command that removes them
without the service. Do static, persistent and boot-time filters behave
as documented, and does deletion by provider work from another process?

## Method

`harness/` is a small tool with no libtelio (260 KB, C runtime linked
in). `engage` opens an ordinary session, registers a provider and a
sublayer with fixed identifiers, adds "block all" and "permit loopback"
at the four layers used since experiment 008, and exits. `off` opens its
own session, finds every filter carrying our provider, deletes them, then
the sublayer, then the provider. `probe` tries a TCP connection to
`1.1.1.1:443` and one over loopback.

`scripts/run.ps1` drives it inside the virtual machine over PowerShell
Direct, which does not use the guest's network, and reboots the guest
between steps. It first takes a checkpoint, `before-015`, to return to if
recovery fails.

No DHCP permit is installed: the policy is the bare minimum, to test the
objects and not the policy.

## Result

Full output: `out/result.txt`.

| Filters added | After the process exits | After a reboot |
|---|---|---|
| Static (8) | Blocking | Gone, with their sublayer and provider; network open |
| Boot-time only (4) | Present, **not blocking** | Present, not blocking |
| Persistent (8) and boot-time (4) | Blocking | Present, blocking |

- **Static filters survive the process and not a reboot.** After the
  reboot `off` found nothing: sublayer `0x80320007` (not found), provider
  `0x80320005` (not found).
- **Boot-time filters do nothing once the filtering service is running.**
  They stay in the store across a reboot. Whether they blocked traffic
  before the service started was not measured: the first probe came
  about 40 s after the reboot began, long after that window.
- **Persistent filters hold across a reboot.** The guest came back with
  all 12 filters and no outside connectivity; loopback worked throughout.
- **Recovery works from a separate process.** `off` deleted all 12, then
  the sublayer and provider. Outside connectivity returned 27 s later;
  our reading is that the guest had to obtain an address again, since
  DHCP was blocked too, but that was not checked. After the boot-time
  case, where nothing was blocked, it was back within 1 s.
- **`off` is safe to run twice**: the second run deleted nothing and
  reported the sublayer and provider as not found.
- After recovery and one more reboot: no filters, network open.

## Not covered

- The window before the filtering service starts, which is the whole
  purpose of boot-time filters. It needs a probe that runs that early.
- A crash as distinct from an exit. Neither closes a non-dynamic
  session's objects, so the difference should not matter; not shown.
- A provider that names a service (the research found Microsoft's pages
  disagreeing on it). The provider here names none.
- Who may delete the objects. `status` fails with access denied
  (`0x00000005`) when not elevated; nothing stops another elevated
  process.
- Combining persistence with the real policy (adapter, server and DHCP
  permits), whose adapter identifiers change between runs.

## Reproduce

```bash
cd experiments/015-kill-switch-persistence/harness
cargo auditable build --locked --offline --release --target x86_64-pc-windows-msvc
```

Then, elevated, with the experiment 013 virtual machine built:

```
powershell -File experiments/015-kill-switch-persistence/scripts/run.ps1 -Repo <repo> -PasswordFile <file> -Log <file>
```
