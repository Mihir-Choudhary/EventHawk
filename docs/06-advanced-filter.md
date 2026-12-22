# Advanced Filter

## What it is

The Advanced Filter narrows the event grid to the events you care about. It combines event IDs, levels, text anywhere in the event, source / channel / user / computer, a time range and conditions on any field of the event. Different sections combine with **AND**: an event is shown only when it matches every section you filled in. It works the same way in Normal and Juggernaut mode.

## How to open it

- Click **Filter** above the event grid.
- Or type in the **search box** at the left of the toolbar (**Ctrl+F**) and press **Enter**: that box is the dialog's text field without opening the dialog (see [Text](#text-anywhere-in-the-event)).

**OK** applies the filter, **Cancel** discards your changes, **Clear** resets every field, and **Load...** / **Save...** read and write a filter file. While any filter narrows the grid, the event count reads *shown / total* in bold and **Clear All Filters** is highlighted.

The dialog has five sections, most used first: **Find**, **Levels**, **Source, channel, user, computer**, **Time** and **Field conditions**.

<img src="screenshots/advanced_filter.png" alt="The Advanced Filter dialog"/>

---

## Find

### Event IDs

Numbers and ranges separated by commas; after an exclamation mark, the IDs to leave out.

| You type | Shows |
|---|---|
| `4624` | Only Event ID 4624 |
| `4624, 4625, 4648` | Any of the three |
| `4634-4648` | Every ID from 4634 to 4648 |
| `4624, 4634-4648 !4647` | 4624 and 4634-4648, except 4647 |

Tick **Exclude** to invert it: every event *except* those IDs.

Event IDs are not unique across logs: 4624 in the Security log is a logon, but another provider can use the same number for something else. To be exact, add the source or channel too.

### Text anywhere in the event

Type an IP, a user, a path, a hash or any word. The search covers the retained System values (computer, channel, provider, user and the rest), the event's data fields, values held in XML attributes, and the plain-language description EventHawk shows for the event.

| Control | Effect |
|---|---|
| **RegExp** | Treat the text as a regular expression, e.g. `\b10\.0\.0\.\d+\b` |
| **Exclude** | Show the events that do **not** contain it |
| **Case sensitive** | Match upper and lower case exactly (off by default) |

The toolbar search box edits the same text: a term typed there (then **Enter**) appears in the dialog and the other way round. **Esc** or emptying the box removes only the text; when the text was the filter's only criterion, the whole filter goes.

It is a search of what EventHawk retained, not of the original EVTX bytes or XML formatting. Regular expressions run in Python in Normal mode and in DuckDB in Juggernaut mode; the two engines differ slightly in syntax, and an expression one engine rejects is reported, never silently ignored.

---

## Levels

Tick the levels to show; **All** and **None** tick or clear them together. With every box ticked (the default), or with none ticked, no level restriction applies.

| Level | Note |
|---|---|
| Critical, Error, Warning | As Windows writes them |
| Information | Level 0 and level 4, as Event Viewer shows them |
| Verbose | |
| Audit Success, Audit Failure | Security log audit results (keywords, not a level number) |

---

## Source, channel, user, computer

Each field matches events whose value **contains** the text, ignoring case. Separate several values with commas: they are alternatives (any of them matches). The **...** button lists the values present in the loaded events to pick from; **Exclude** inverts that field.

| Field | Matches | Example |
|---|---|---|
| **Source** | The provider or channel name | `Sysmon` matches Microsoft-Windows-Sysmon |
| **Channel** | The log name | `Security`, `System`, `Microsoft-Windows-PowerShell/Operational` |
| **User** | The user name or SID the event names | `admin`, `S-1-5-18` |
| **Computer** | The Computer name | `DC01` matches `DC01` and `dc01.corp.example` |

---

## Time

Times are in the **display time zone** (see [time zones](06b-timezone.md)); EventHawk converts them to UTC to compare them with the events. The events' stored times are never changed. Pick one way:

| Way | What it selects |
|---|---|
| **Use dates** | Calendar dates From to To |
| **Use times** | Times of day From to To |
| **Use dates + Use times** | One continuous range, from the From date and time to the To date and time |
| **Use dates + Use times + Times apply to every day** | The dates From to To, and on each of those days only the hours between the two times (for example 22:00-06:00 every night of a week) |
| **Or the last** *N* days and hours | A moving window ending now: re-applying it later moves it. Use a range for a fixed case window. |
| **Or one day** | One calendar day, 00:00:00 to 23:59:59 |

The arrow of **From** and **To** opens a calendar with a 24-hour clock. Click the hour (1-12 on the outer ring, 13-00 on the inner one), then the minutes; click the hour or minutes above the dial to change either again, or type the time under the calendar for seconds. Picking a time ticks **Use times**.

**Exclude** on a time row shows the events outside it. A From later than To is refused. On the day clocks go back, the repeated hour is included whole.

The From and To pickers start at the loaded events' own first and last days, not today.

---

## Field conditions

Conditions on any field of the event: pick a field name (the list offers common ones such as `TargetUserName`, `LogonType`, `IpAddress`, `CommandLine`, `ServiceName`, `TargetFilename`, `Hashes`, or type any EventData name), an operator and a value.

| Operator | Matches when the field |
|---|---|
| contains / not contains | holds the text / does not |
| equals / not equals | is exactly the value / is not |
| starts with / ends with | begins / ends with it |
| regex | matches the regular expression |
| greater than / less than | is a larger / smaller number |

**Every condition must match** (AND), with one exception: several **equals** conditions on the same field are alternatives (OR). So `LogonType equals 3` and `LogonType equals 10` together mean "network or remote interactive logons". When an event repeats a Data name, each value is tested.

**Add condition**, **Remove selected** and **Clear list** manage the list.

---

## How the layers combine

The Advanced Filter is one layer. The grid shows the events that pass all of these:

1. the tab's own scope (**All Events**, one file, an [Around this event](09c-around-this-event.md) tab or a chain's events);
2. applied [profiles](14-profiles.md);
3. the Advanced Filter (including the toolbar search);
4. [quick filters](07-quick-filters.md) from cells;
5. [column filters](08-column-filters.md) on the headers.

**Clear All Filters** removes layers 2 to 5. It never widens a file or Around tab to the whole dataset. Check the active tab and the *shown / total* count before you export or read a zero as "nothing happened".

---

## Saving and loading filters

**Save...** writes the current filter to a JSON file; **Load...** reads it back. Filter files are settings, not evidence exports.

A filter saved from the CLI can hold restrictions with no field in this dialog: `profile_groups`, `profile_groups_also`, `event_ids`, `exclude_event_ids` and `task_categories`. The dialog keeps them on Load, lists them in a line under the fields, and carries them through OK and Save. **Clear removes them.** A CLI text search with several terms (AND / OR / NOT) is kept the same way until you type a new text search.

```powershell
# Save a filter from the CLI, then reuse it
py -3.12 evtx_tool.py parse .\logs --event-id 4688 --save-filter .\process-filter.json --no-tui -o .\processes.json
py -3.12 evtx_tool.py parse .\logs --filter-file .\process-filter.json --no-tui -o .\reloaded.json
```

Applied GUI profiles and a loaded filter's restrictions intersect: applying another profile never widens what a loaded file already restricts.

---

## Tips

- Start broad (one event ID or a time range), then add a column filter or a field condition, rather than building one large filter at once.
- Combine **Event IDs** with **Source** to avoid another provider's events with the same number.
- A zero-match result means nothing matched *in the loaded events with these layers*. It does not prove the activity did not happen: the log may not record it, or it may have wrapped.

See also: [quick filters](07-quick-filters.md), [column filters](08-column-filters.md), [time zones](06b-timezone.md), [profiles](14-profiles.md).
