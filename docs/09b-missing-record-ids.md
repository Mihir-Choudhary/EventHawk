# Missing Record IDs

## What it is

Windows numbers the records of each event log in sequence. When records are removed, a log is cleared part-way, a collection is partial, or a file is damaged, numbers go missing from that sequence. **Identify Missing Record Numbers** and **Identify Missing Event Record IDs** list those gaps for each loaded file.

A gap is a lead, not a verdict: it says a number inside the observed range is absent from the parsed rows, not why.

---

## Two numbers, two checks

Each event carries two record numbers (see [the event detail panel](05-event-detail-panel.md#two-record-numbers)):

| Column | Field | A gap means |
|---|---|---|
| **Record Number** | The number in the EVTX record's binary header | Records missing from this file |
| **Event Record ID** | The XML `System.EventRecordID` (Event Viewer's) | Event numbers missing from the sequence Windows wrote |

They usually agree, but can differ, so each has its own check. Neither is the **Event ID**, which is the event *type*.

---

## How to run it

1. Show the column: **Add / Remove Columns**, tick **Record Number** or **Event Record ID** (both are hidden in the default layout).
2. Right-click that column's header.
3. Choose **Identify Missing Record Numbers…** or **Identify Missing Event Record IDs…**.

The check runs on the events already loaded; nothing is parsed again. It works in Normal and Juggernaut mode (Juggernaut reads the numbers straight from its table).

---

## What is checked

The check uses the **tab in front**, its fixed scope only. Quick filters, column filters, profiles and the Advanced Filter are ignored, so a filter can never hide a gap.

| Tab in front | Checked |
|---|---|
| **All Events** | Every loaded file |
| A **file** tab | That file |
| An **Around** tab | Its fixed hosts and time window |
| A **chain** tab | That chain's events |

Each source file is checked on its own: every log keeps its own sequence, so two hosts' `Security.evtx` never produce false gaps, and two files with the same name are told apart in the report. A copy of a log ("X - Copy.evtx") is a separate file with its own result.

An Around or chain tab is narrow on purpose: it need not hold a contiguous run of a file's records, so gaps there are expected.

---

## How it works

For each file:

1. Take the record numbers present, sorted, each counted once.
2. The **range** is the lowest to the highest number seen.
3. Every jump of more than one between neighbouring numbers is a gap, written as a range (`1205–1208`, not four numbers).

The check never assumes a log starts at 1, and says nothing outside the observed range. Events without the number are left out of the check.

---

## Reading the result

The summary line says either **No gaps found**, all sequences complete across *n* file(s), or how many numbers are missing across *n* file(s). Then, per file:

```
Security.evtx
  Range: 1 – 98,432  |  Events: 98,428  |  Expected: 98,432
  Missing (4): 12401, 45882–45884
```

| Field | Meaning |
|---|---|
| **Range** | Lowest and highest number seen in the file |
| **Events** | Distinct numbers present |
| **Expected** | How many the range holds (highest − lowest + 1) |
| **Missing** | The absent numbers, as ranges (the first 200 ranges, then how many more) |

---

## Interpreting gaps

A gap alone does not prove deletion or tampering, and no gap does not prove a log is complete or untouched.

| Common cause | What it looks like |
|---|---|
| Log wrapped at its maximum size | The oldest numbers are absent below the range: not a gap, since the range starts where the log does |
| Partial collection or export | Gaps where a tool exported a subset |
| Damaged file, unreadable records | Gaps beside parse warnings for that file |
| Records removed or the log edited | Gaps inside the range with no other explanation |

Worth a closer look:

- a gap in the time window of other suspicious activity;
- gaps in several logs at overlapping times;
- a Security log clear (1102) or an audit policy change (4719) nearby (the [Chains tab](09-analysis-tabs.md#chains) flags them);
- a gap in one record number but not the other.

Before concluding, check the parse warnings and read the original file with an independent reader (Event Viewer, `Get-WinEvent`). Use [Around this event](09c-around-this-event.md) on the events either side of a gap to see what was happening.

---

## Limits

- Only the loaded events are checked; records that aged out before collection cannot be seen.
- Records EventHawk could not read count as missing here; the parse warnings, and the coverage Details of the 2.0 views, name the files that lost records and how many.
- The check reports numbers, not times: read the timestamps of the events either side of a gap.

See also: [event detail panel](05-event-detail-panel.md), [Around this event](09c-around-this-event.md), [Advanced Filter](06-advanced-filter.md).
