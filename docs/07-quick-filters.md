# Quick Filters and the Cell Menu

## What they are

A **quick filter** keeps or removes every event with the same value as the cell you right-clicked, in one click. It is the fastest way to say "only this computer", "not this provider" or "only this day" while you browse.

---

## How to use them

Right-click a cell in the event grid. The menu offers, for that cell's column and value:

| Action | Effect |
|---|---|
| **Quick Filter: *Column* = *value*** | Keep only events with that value |
| **Quick Filter: *Column* ≠ *value*** | Remove events with that value |
| **Clear Quick Filters (*n* active)** | Remove this tab's quick filters |

Add several in a row to stack them: `Computer = HOST-A` then `Event ID ≠ 4634` keeps HOST-A's events except logoffs.

Notes on particular columns:

- **Time**: the filter uses the cell's **date** (YYYY-MM-DD) in the display zone, so one click keeps that whole day.
- **Provider / Source file**: the cell shows a short form (the `Microsoft-Windows-` prefix or the folder dropped); the filter compares the event's full value.
- Columns that cannot be filtered (the row number, ATT&CK tags, and in Juggernaut mode the few fields it has no column for, such as Session ID) offer no quick filter rather than one that would filter nothing.

---

## Scope

Quick filters belong to **the tab in front**: each file tab, Around tab and chain tab keeps its own. They combine with everything else that narrows the grid: the tab's own scope, profiles, the [Advanced Filter](06-advanced-filter.md) and [column filters](08-column-filters.md). Stacked restrictions can legitimately leave no rows.

**Clear Quick Filters** removes only quick filters. **Clear All Filters** (toolbar) removes profiles, the Advanced Filter, quick and column filters together, but never a file or Around tab's own scope.

---

## The rest of the cell menu

The same right-click menu holds the event's other actions:

| Action | Does |
|---|---|
| **Bookmark** | Add or remove the event in the [Bookmarks tab](09-analysis-tabs.md) |
| **Add to Case** | Attach a note to the event in the [case](10j-case-dossier.md) |
| **Open Process Dossier** | Open the [Process Dossier](10g-process-dossier.md) at this event's process |
| **Around this event** | Open a tab with what happened around it ([Around this event](09c-around-this-event.md)) |
| **Copy Row as Text** | Copy the row (also **Ctrl+C**) |
| **Add Custom Column…** | Build a column from this event's fields ([column filters](08-column-filters.md#custom-columns)) |

For picking several values of one column at once, use the column's header popup: [column filters](08-column-filters.md).
