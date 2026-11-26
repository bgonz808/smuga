# Developer documentation

Everything in `docs/dev/` is for people working on smuga. User-facing
documentation lives one level up, directly in `docs/`.

## Where things go

| Folder | Answers | Changes |
|---|---|---|
| `architecture/` | What are the parts, where are the boundaries, who trusts whom? Whole system, front ends included. | Rarely |
| `design/` | How does one component or feature work in detail? One file each. | As the component evolves |
| `decisions/` | What did we decide, when, and why? One short numbered record each. | Never edited after acceptance; superseded by a new record |
| `open-questions.md` | What is undecided, and which experiment would settle it? | Constantly |

Architecture is not "back end" and design is not "front end". Architecture is
the map of the whole system; a design doc zooms into one region of that map,
whether it is the kill switch or the tray menu.

## Rules

- A design doc links up to the architecture it fits into and to the decisions
  it relies on. It does not restate them.
- A measured fact cites the experiment it came from
  (`experiments/NNN-...`). A claim nobody has checked is marked "unverified".
- Decision records carry a status. `Accepted` means the project owner said
  so. `Proposed` means it is a recommendation still awaiting a yes.
- Developer docs describe how it is built and why. User docs describe what to
  do and never require reading the developer docs.

## Index

- Architecture: [overview](architecture/overview.md),
  [security](architecture/security.md)
- Design: [connection model and selector](design/connection-model-and-selector.md),
  [server cache](design/server-cache.md),
  [kill switch](design/kill-switch.md),
  [Safe Mode and who the settings are for](design/kill-switch-safe-mode.md),
  [protection settings](design/protection-settings.md),
  [other VPN clients and detecting them](design/other-vpn-detection.md),
  [hardening filed for later](design/hardening.md),
  [place picker: our own list in place of the menus](design/place-picker.md),
  [DNS](design/dns.md),
  [travel mode](design/travel-mode.md),
  [release verification](design/release-verification.md)
- Decisions: [index](decisions/README.md) (ten records)
- [Open questions](open-questions.md)
