# Around This Event

## What it is

**Around this event** opens a new tab with everything that happened on the same machine in a window of time around one event: the logon before a service install, the processes after a failed logon, the events either side of a gap. It works in Normal and Juggernaut mode.

The tab draws from every loaded log, not only the file the event came from, and its window and hosts stay fixed: filters you add or clear later narrow the tab but never widen it to the whole collection.

---

## How to open it

Right-click an event in the grid and choose **Around this event**, then the hosts and the window:

| Hosts | Takes |
|---|---|
| **On this host (*n* names)** | Every name EventHawk knows for this event's machine (see [Computer identity](#computer-identity)) |
| **On this host + *k* suggested names** | Also names only *suggested* to be the same machine (shown only when there are some) |
| **On all hosts** | Every host in the loaded events |

| Window | Before and after the event |
|---|---|
| **±1 min**, **±5 min**, **±15 min**, **±1 hour**, **±1 day** | The same span each side |
| **Custom…** | Before and after set separately, in minutes, hours or days, up to 365 days each side |

Hover over a host choice to see which names it covers and why they are linked. The menu is greyed out for an event with no readable timestamp.

**When the table has filters on**, EventHawk asks which events the tab should draw from:

| Choice | Tab holds |
|---|---|
| **Include all loaded events** (default) | Every event in the window on those hosts |
| **Only events that pass the current filters** | A snapshot of the filtered rows that fall in the window |

A filtered snapshot leaves out events on purpose, and its tab says so.

Other views open Around tabs too: [System Activity](10f-system-activity.md) at a boundary or moment (±5 or ±30 minutes), and **Around this event** / **Around its start** in the [Process Dossier](10g-process-dossier.md), [Network Provenance](10h-network-provenance.md) and [Persistence](10i-persistence.md). There the anchor is the evidence record, centred on the time the view shows.

---

## The tab

The tab is named `⏱ host window date-time`, for example `⏱ WS01 ±5 min 2026-03-04 17:53:08`. Its tooltip records the details:

- the **anchor**: its exact time, event ID, computer, source file and record number;
- the **window**: exact start and end, in the display time zone;
- the **hosts** and the evidence linking their names;
- the **source**: all loaded events, or a filtered snapshot of a named tab;
- how many events it holds, and how many events without a timestamp could not be placed.

The anchor event is selected when the tab opens. When it is not in the tab (a filtered snapshot that excluded it), the nearest event is selected and the status bar says so.

Bounds are **inclusive** at both ends and compared at the timestamps' full precision (to the microsecond). A window that would fall outside the years 1 to 9999, as around an event stamped near those limits, is refused with a message, never clamped.

Inside an Around tab you can sort, filter, open the detail, bookmark, add to the case and open another Around tab. Close it with its tab button.

---

## Computer identity

One machine often records several Computer names: the random setup name before first setup renamed it, the short name and the fully qualified name after a domain join. Matching hosts by the exact name would silently drop those events, so EventHawk links names by evidence:

| Link | Evidence | Applied |
|---|---|---|
| **Rename** | A rename event (Event 6011, "name changed from X to Y") logged by that computer, compared in full, case-insensitive; chains of renames are followed | Automatically |
| **Domain suffix** | `X` and `X.<domain>`, when exactly one domain occurs for that short name | Automatically; with several domains, only suggested |
| **Same file** | Two names in the same *local* log file | Suggested only |

Never linked: blank names (shown as `(unknown)`), and IP addresses, which are never split on dots or matched by suffix. A forwarded log (Windows Event Forwarding) legitimately holds many machines, so it suggests nothing; neither does a log with more than 8 names. A rename event that cannot be read, or does not rename the computer that logged it, is counted and named in the host tooltip.

Linking never rewrites an event's Computer field: the recorded value stays as Windows wrote it, and that is the value to quote in evidence.

### Tools > Computer Normalisation

Lists every machine in the loaded events, one row each:

| Column | Shows |
|---|---|
| **Normalised Name** | The name shown for the machine |
| **Variants** / **Variant Details** | How many raw Computer values belong to it, and which |
| **Events** / **Source Files** | Its events and the files they come from |
| **Forwarded?** | Whether some of its events come from a ForwardedEvents collector log |
| **Evidence** | Why its names are linked, and open suggestions |

Right-click a row to copy names, show the variant breakdown, **Filter Events to This Computer**, or **Confirm** / **Reject** a suggested link. A confirmation or rejection lasts for the session. Co-occurrence or nearness in time alone does not prove two names are one machine: confirm a suggestion only on evidence. **Export CSV…** writes the table.

---

## Limits

- Events without a usable timestamp cannot be placed in a window: they are counted, not shown.
- In Juggernaut mode, exporting the **current view** of an Around tab made from a chain tab is refused with a message; export the chain's events another way, for example the whole collection.

See also: [System Activity](10f-system-activity.md), [missing record IDs](09b-missing-record-ids.md), [Advanced Filter](06-advanced-filter.md), [exporting](11-exporting.md).
