# Protection settings: presets, switches and the removal notice

Fits under: [kill switch design](kill-switch.md),
[decision 0010](../decisions/0010-before-login.md) and
[Safe Mode and who the settings are for](kill-switch-safe-mode.md).

Status: layout and behaviour chosen by the owner on 2026-11-25. Nothing
is built. Wording in the mock-ups is a draft.

## Principle

Owner: usable, without babying the user or hiding complexity from
someone who wants it. So: the first screen is three sentences; every
underlying switch is one click away, fully editable, in the same window
and in the CLI.

## Layout

Presets on top, the switches they set underneath.

```
 Protection
 (•) Standard      Internet pauses if the VPN drops.
 ( ) Always VPN    No internet without the VPN, even after restart.
 ( ) Strict        Always VPN, no exceptions, VPN up before sign-in.
 ( ) Custom

 ▸ Details
   Before sign-in:  [ Open | Blocked | Connected ]
   [ ] Allow my tailnet while blocked
   [ ] Allow a timed pause for Wi-Fi login pages
   [x] Tell me if rules were removed or Safe Mode was used
```

| Setting | Standard | Always VPN | Strict |
|---|---|---|---|
| Kill switch while connected | On | On | On |
| Before sign-in | Open | Blocked | Connected |
| Tailnet while blocked | Not applicable | Off | Off, cannot be turned on |
| Timed pause for login pages | Not applicable | Allowed | Not available |
| Removal notice | On | On | On, stays until acknowledged |

Standard is the default (decisions 0008 and 0010). It carries the
protections that cost nothing and cannot lock anyone out: the kill
switch while connected, and the removal notice.

Editing any switch selects Custom. Whether a common mix (for example
Always VPN with the tailnet allowed) earns its own name is open.

## Preview before apply

Selecting a preset changes nothing. The details open and show what
would change, then the consequences from decision 0010, then Apply and
Cancel.

```
 Always VPN would change:
   Before sign-in        Open  →  Blocked
   Timed pause           n/a   →  allowed
   (2 settings unchanged)

 Sign-in that needs the internet will fail. Wi-Fi login
 pages need the pause. Way out: smuga killswitch off

                               [ Cancel ]  [ Apply ]
```

- Elevation is asked for at Apply, and only when the change weakens a
  protection (decision 0008).
- CLI: `smuga protection show <preset>` prints the same table and
  changes nothing. `smuga protection set <preset>` prints it and asks;
  `--yes` skips the question. Command names are a draft.

## Removal notice

Shown in every mode that has something to report. It states what was
observed and nothing more: we cannot tell an attack from a recovery
command, a partial uninstall or another tool, so it never says
"tampered", "attack" or "compromised", and it does not use warning
colours for the Safe Mode line.

| Observed at start | Text (draft) |
|---|---|
| Rules we left in place are gone, with no record that we removed them | "smuga's blocking rules were removed while smuga was not running. They have been put back." |
| The same, after our own recovery command | "Blocking was turned off with `smuga killswitch off` on <date>." |
| The last start was in Safe Mode | "This computer was last started in Safe Mode." |

- The recovery command leaves a record so its own use is not reported
  as a surprise. An administrator can forge that record; the notice
  makes no claim otherwise.
- In Always VPN the notice can be dismissed. In Strict it stays until
  acknowledged and is written to the log.
- How "the last start was in Safe Mode" is read (the system event log,
  per the Huntress article cited in the Safe Mode notes) is not
  designed.
