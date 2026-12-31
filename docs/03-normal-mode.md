# Normal Mode

## What it is

Normal mode is EventHawk's default. It reads your `.evtx` files with several worker processes in parallel and keeps every parsed event in memory, so scrolling, filtering, sorting and every analysis have the events at hand. It is the simplest mode and supports every feature, including ATT&CK tagging.

When a load is too large for Normal mode on your machine, EventHawk offers [Juggernaut mode](04-juggernaut-mode.md) before parsing.

---

## How it works

1. **Find the files.** Every `.evtx` file in the added files and folders (sub-folders included) is queued.
2. **Parse in parallel.** Worker processes read the files with the Rust-backed `evtx` parser, one file per worker at a time.
3. **Stay responsive.** A resource monitor watches CPU and RAM (85 % and 90 % by default) and slows the workers when the machine is under pressure.
4. **Load the grid.** The parsed events fill the event grid when the parse completes.
5. **Analyse.** The analyses you ticked (ATT&CK, IOCs, correlation, Hayabusa) run on the whole loaded set.

Damaged and truncated files are read as far as possible. Records that could not be read, files that are not EVTX and inputs that could not be opened are reported per file; a short result is never presented as complete.

### Damaged or Unreadable Logs

<img src="screenshots/damaged_logs.png" alt="The Damaged or Unreadable Logs window (made-up example rows)"/>

When a load ends with logs that could not be read in full, the **Damaged or Unreadable Logs** window lists them, one row per log:

| Column | What it says |
|---|---|
| **Log** | The log's name (its full path on hover) |
| **Not recovered** | What of it is missing from the results: a number of records, a number of damaged chunks, "whole file" (it could not be opened), or "none (all recovered)" when salvage read every record of a damaged chunk |
| **What happened** | Damaged records (the log declares them but they cannot be read; [Missing Record IDs](09b-missing-record-ids.md) gives the exact gaps), a damaged chunk (how many records were recovered from the intact chunks after it), or why the file could not be opened |

The problem is in the log, not in EventHawk: everything intact in these logs was read. Sort by any column; **Copy table** copies the rows tab-separated; the link at the bottom opens `eventhawk_gui.log`, which records every detail. A log Windows set up but never wrote to holds no records and is not listed.

---

## Step by step

**1. Add the logs.** In the left panel, **Add files** (Ctrl+O) or **Add folder** (Ctrl+Shift+O), or drag files and folders onto the window. **File > Open Recent** lists earlier inputs.

**2. Choose the analyses.** Tick what you want before parsing:

| Option | Default | See |
|---|---|---|
| ATT&CK Mapping | on | [Analysis tabs](09-analysis-tabs.md) |
| IOC Extraction | off | [Analysis tabs](09-analysis-tabs.md) |
| Correlation Engine | off | [Analysis tabs](09-analysis-tabs.md) |
| Hayabusa Rules | off | [Hayabusa](10-hayabusa.md) |

**3. Click Parse.** The left panel, the empty event grid and the status bar show progress. At the end the status bar says how it went: **✓ Loading finished** only when every log was read, otherwise **⚠ Loading finished, with problems**, **■ Loading stopped early** or **✕ Loading failed**. For a large load the **Large Data Volume Detected** prompt appears first (see below).

**4. Browse.** Select a row for its [detail](05-event-detail-panel.md); narrow with the [Advanced Filter](06-advanced-filter.md), [quick filters](07-quick-filters.md), [column filters](08-column-filters.md) or [profiles](14-profiles.md); read the [analysis tabs](09-analysis-tabs.md).

**5. Parse again** to start over: a new parse replaces the loaded events, and the tool windows built from them are marked out of date. Export what you need first.

The square button beside **Parse** stops a parse; wait for it to finish stopping before starting another.

---

## Profiles in the GUI

Profiles in the left panel filter the **loaded** events after you click **Apply**: every event in the queued files is still parsed. (The CLI's `parse --profile` filters while parsing instead.) See [profiles](14-profiles.md).

---

## When EventHawk suggests Juggernaut

Before parsing, EventHawk estimates the load from the files' size and the RAM free at that moment. It asks when either:

- the load would need more memory than is free (Normal mode needs several times the files' size once search caches are warm), or
- the load is roughly more events than Normal mode filters and sorts smoothly. Past that point every filter and sort takes seconds, even with memory to spare.

The **Large Data Volume Detected** prompt shows the numbers and offers **Use Juggernaut Mode**, **Proceed Anyway** (Normal mode) or **Cancel**.

---

## Memory and speed

Memory grows with the number of events, their size, the descriptions, active filters and analysis results; there is no fixed per-event figure. Worker count and the CPU / RAM monitor settings do not cap the whole application's memory. Speed depends on the CPU, the disk (SSD or spinning) and the events themselves. Measure on your own machine; see [performance](19-performance.md).

---

## Limits

- Every event is held in memory at once.
- Adding files means a new parse; there is no incremental add.
- Sorting or filtering millions of rows can pause the window for seconds; that is when [Juggernaut](04-juggernaut-mode.md) helps.

See also: [Juggernaut mode](04-juggernaut-mode.md), [GUI overview](02-gui-overview.md), [performance](19-performance.md).
