# 0004: Cross-platform command line plus a native menu per OS; no map

Status: Accepted in part
Date: 2026-11-22

## Context

Nord's Windows app is a full graphical window with a map. The catalogue it
navigates is 149 countries and 224 cities, with one deep branch (55 US
cities).

## Decision

| Part | Status |
|---|---|
| A command line that works on every platform | Accepted |
| On Windows, a notification-area (tray) menu as the main surface | Accepted |
| Each other OS gets its own native surface, speaking the same IPC | Accepted |
| Menus organised region, then country, then city; recents and favourites | Accepted |
| No map and no custom graphics in the first version | Proposed |

Front ends are separate unprivileged processes. The service has no UI code.

## Consequences

- A native menu needs no rendering library.
- Front-end crates are named for what they are on each platform:
  `smuga-tray` on Windows, `smuga-menubar` on macOS.
- A map remains possible later; the catalogue includes coordinates.
