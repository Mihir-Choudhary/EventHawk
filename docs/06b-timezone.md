# Time Zone and Timestamp Precision

## What it is

Windows writes event times in UTC. EventHawk keeps them in UTC and **displays** them in the zone you choose, at the precision you choose (seconds, milliseconds or microseconds), without re-parsing. Changing either setting never changes the stored times.

This matters when the machines you investigate were in other time zones, or when you need times to line up with other evidence (firewall logs, a SIEM, a witness statement).

---

## Time zone

Open **View > Time Zone**. The **Event time zone** dialog offers four modes:

| Mode | Shows times in | Use when |
|---|---|---|
| **Local time zone** | The zone Windows is set to on the machine running EventHawk, with daylight saving | The logs come from machines in your own zone |
| **UTC time zone** | UTC, no conversion | Reports, sharing with colleagues elsewhere, matching UTC sources. UTC is unambiguous and the safest choice for documented evidence. |
| **Specific time zone (respects daylight saving time)** | A named IANA zone from the list, e.g. `America/New_York`, `Europe/London`, `Asia/Kolkata` | The investigated machine was in another zone than yours |
| **Custom time zone** | A fixed UTC offset in hours and minutes, no daylight saving. Click **+ / -** to flip the sign. | You know the offset but not the zone, or the zone has no DST rule |

Common IANA names: `UTC`, `America/New_York`, `America/Chicago`, `America/Denver`, `America/Los_Angeles`, `Europe/London`, `Europe/Berlin`, `Asia/Kolkata`, `Asia/Shanghai`, `Asia/Tokyo`, `Australia/Sydney`, `Asia/Dubai`.

On **OK**, every view follows at once: the event grid, every file and Around tab, the detail panel, Bookmarks and IOCs (first / last seen), and the column-filter date lists. The status line confirms the zone in use.

Each EventHawk session starts in **Local** time. If a named zone cannot be loaded on this computer, EventHawk says so and shows UTC, labelled UTC; it never claims a zone it is not applying.

### Daylight saving

With **Local** or a **Specific** zone, times convert with the rule in force on that date. On the night clocks go back, one local hour happens twice: a filter on that hour includes the whole repeated hour, and sorting always follows the true instant, not the text on screen.

---

## Timestamp precision

**View > Timestamp Precision** offers **Seconds** (the initial setting), **Milliseconds** and **Microseconds**. EventHawk remembers your choice.

| Precision | Example |
|---|---|
| Seconds | `2026-05-10 18:08:16` |
| Milliseconds | `2026-05-10 18:08:16.313` |
| Microseconds | `2026-05-10 18:08:16.313420` |

Digits beyond the chosen precision are cut, not rounded, so a time never moves into the next second on screen. The full precision (to the microsecond) is kept from parsing in both Normal and Juggernaut mode; the setting changes only how much is shown.

Turn on Milliseconds or Microseconds when several events share one second and their order matters (a process start and its network connection, a logon and its privilege assignment).

---

## Filters and the time zone

The [Advanced Filter](06-advanced-filter.md)'s **Time** section and the date / hour [column filters](08-column-filters.md) read your boundaries **in the display zone**, then convert them to UTC to compare with the events. When you change the zone, an active date filter is re-applied in the new zone, so it keeps matching the dates you see.

The **CLI** works in UTC: `--date-from`, `--date-to` and `--timeline-anchor` take ISO 8601 times. A `Z` or an offset such as `+02:00` is converted to UTC; a time with neither is read as UTC. CLI date bounds are whole seconds: a bound with a fraction of a second is refused rather than cut.

```powershell
py -3.12 evtx_tool.py parse .\logs --date-from 2026-05-10T09:00:00+05:30 --date-to 2026-05-10T18:00:00+05:30 --no-tui -o .\day.json
```

---

## Tool windows and exports

- Session and activity tools (Logon Sessions, RDP, Wi-Fi, System Activity) show **UTC** until you choose the main window's zone in the **Times** box at the bottom of any of them. The choice covers all four and is remembered. Their headings, details and CSV exports use the zone shown and name it in the column header; System Activity's HTML report stays in UTC. Stored times and durations do not change.
- The 2.0 views (Process Dossier, Network Provenance, Persistence) show times in the display zone. Network Provenance's exports give each time in UTC beside the shown zone and name the zone.
- Event exports write the events' own timestamps (ISO 8601 UTC in HTML and XML in both modes), not the grid's formatted text.

---

## Limits

- A display setting does not correct a wrong source clock, and it does not prove two machines were synchronised. Compare clock-change events (Security 4616, System 1) when it matters.
- Legacy `.evt` files are not read, so the old local-time timestamp problem of Windows XP logs does not arise here.
- Boot, sleep and session boundaries carry their own uncertainty notes; read them in [System Activity](10f-system-activity.md) and [Logon Sessions](10c-logon-sessions.md).

See also: [Advanced Filter](06-advanced-filter.md), [Around this event](09c-around-this-event.md), [Event detail panel](05-event-detail-panel.md).
