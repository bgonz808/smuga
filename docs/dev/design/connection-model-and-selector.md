# Connection model and selector

Fits under: [architecture overview](../architecture/overview.md), front ends
and core.

## The model

A connection is three independent choices:

| Axis | Values |
|---|---|
| Location | Fastest, a country, or a city |
| Class | Standard, Double VPN, Onion over VPN, Dedicated IP |
| Transport | Auto, NordLynx (with or without post-quantum), Travel |

A **profile** is a saved combination with a name, such as "home" or "travel".

## Why this shape

Measured from Nord's catalogue on 2026-11-22:

| Fact | Consequence |
|---|---|
| 149 countries, 224 cities; only 11 countries have more than one city (the US has 55) | A flat country list with a city level only where needed |
| P2P covers 5,188 of 5,201 standard servers | P2P is not a menu entry |
| The old "Obfuscated" class has 0 servers; NordWhisper is offered on 5,175 | Obfuscation is a transport, not a class |
| Double VPN: 81 servers in 10 countries. Onion: 4 in 3. Dedicated IP: 1,537 in 32 | Each class carries its own short country list |
| All Double VPN and Onion servers support WireGuard | Classes work on the default transport |

## Command line

Cross-platform. Names match by prefix or substring; with 373 names no fuzzy
matcher is needed.

```
smuga connect us
smuga connect "new york"
smuga connect fastest
smuga connect last
smuga connect de --class double-vpn --via travel
smuga connect --profile home
smuga status | list | disconnect | pause 15m
smuga login            (onboarding: paste token once)
```

## Windows tray menu

Drawn by Windows; no rendering library.

```
● Connected: United States, Seattle
──────────────────────────────
Quick connect (fastest)
Recent        ▸ last 5
Favourites    ▸ pinned
Profiles      ▸ home / travel / ...
Countries     ▸ region ▸ country ▸ city (where more than one)
Specialty     ▸ Double VPN / Onion / Dedicated IP ▸ countries
──────────────────────────────
Kill switch ✓   Post-quantum ✓   Travel mode
Pause 15 min (captive portal)
Disconnect
```

- Regions are the four the API defines: Europe, the Americas, Asia Pacific,
  and Africa, the Middle East and India.
- The icon colour shows state. Server load appears as text.
- No map. The catalogue has coordinates for every city, so one can be added
  later without new data.

## Other platforms

Each gets its native surface: a menu bar item on macOS, and whatever the
Linux desktop offers. They speak the same IPC protocol as the Windows tray.

## State

Recents, favourites and profiles are kept in a small local file. None of it
is secret.

## Related

- Decision [0004](../decisions/0004-front-ends.md)
- [Server cache](server-cache.md) for how "fastest" behaves offline
