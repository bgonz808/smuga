# Place picker: our own list in place of the region menus

Status: proposal, filed 2026-11-26. Nothing here is built. The owner
set it aside as a separate piece of work for later.

## Why

The tray's region menus are standard Windows menus (experiments 016 to
018). Their limits, seen on the owner's machine:

- A menu with a column break, or with rows we draw ourselves, is drawn
  by Windows 11 in its older style. One-column menus get the new style,
  so the four regions do not match.
- A column is as wide as its longest name. No wrapping, no control.
- No filtering: only "press a letter to jump to the next entry starting
  with it".
- Nothing beside a name: no load, no native name, no distance.

## What it would be

One window, opened from the tray and from the map (there filtered to
the area clicked): a filter box, countries grouped by region, cities
expanding in place. Estimated 600 to 900 lines and 15 to 25 KB, from
the size of the map window; not measured.

## Decided by the owner (2026-11-26)

- Long names may be condensed to no less than 80% of normal width.
  Beyond that, use a shorter name.

## Proposed, not decided

### Shorter names

Display only; the full name stays searchable and shows in the tooltip
and the status line.

| Full name | Shown |
|---|---|
| Bosnia and Herzegovina | Bosnia & Herzegovina |
| Antigua and Barbuda | Antigua & Barbuda |
| Trinidad and Tobago | Trinidad & Tobago |
| United Arab Emirates | UAE |
| Dominican Republic | Dominican Rep. |
| Papua New Guinea | (unchanged; condense) |

Applied only when the name is the widest in its list; otherwise the
full name is kept.

### What the filter matches

| Kind | Example | Source |
|---|---|---|
| Name, any word, by prefix | "zea" finds New Zealand | Nord's list |
| Country code | "de", "jp", "uk" (as well as "gb") | Nord's list, plus a short alias table |
| State or province code and name | "tx", "texas" | Nord's list has the code; names need a table for five countries |
| Common short forms | "uae", "usa", "nyc", "la", "sf" | A table we keep; small and hand-checked |
| Name in the place's own language | "deutschland", "日本" | Unicode CLDR for countries. No source for cities |
| Specialty | "double", "onion" | Fixed |

Matching ignores case and accents ("sao" finds São Paulo). The matched
part of each result is drawn bold. When the match was on something not
shown (a code or a native name), the result shows it after the name, as
"Germany (Deutschland)".

### Order of results

1. Exact match on a code or short form ("de" puts Germany first, above
   Denmark and Delaware).
2. A name that starts with the text.
3. A later word in the name that starts with the text.
4. Text found inside a word.

Within one level: places connected to recently first, then countries
before cities, then by name. An empty filter shows the full grouped
list, as the menus do now.

### Also wanted

- Load beside each country and city, from the samples the service
  already takes, once that number is trusted.
- Keyboard throughout: arrows, Enter to connect, Escape to close.

## Open

- Whether owner-drawn rows inside the existing menus (condensing only,
  about a hundred lines) are worth doing first, or whether to go
  straight to this.
- Where the short-form and native-name tables come from and how they
  are kept current.
