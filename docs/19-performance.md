# Performance and Scale

## What this covers

How EventHawk uses memory, disk and CPU in each mode, when it suggests Juggernaut, the questions it asks before large loads, and how to measure your own collection.

EventHawk promises **no fixed throughput, event limit, memory ceiling or response time**. The collection's structure, how wide its events are, the disk, the worker count, the filters and the analyses all change the numbers. Treat any figure here as an illustration from one machine, not a sizing guarantee.

---

## What drives speed and memory

| Factor | Effect |
|---|---|
| **Number of events** | Normal mode's filter and sort cost grows with the row count, whatever the RAM |
| **Event width** | Sysmon, PowerShell script blocks and wide EventData cost more per event than small System events |
| **Disk** | Parsing reads every file once; Juggernaut also writes its shards and reads a row's detail from disk |
| **Workers** | Parsing is parallel per file: many small files benefit, one huge file less so |
| **Analyses** | IOC extraction, correlation, Hayabusa and the 2.0 views each add work after the parse |
| **Text search** | Searches full event text, the most expensive filter in both modes |

---

## Normal mode

Every parsed event is held in memory as a Python object, with the grid's search values and descriptions. Memory grows with the number and the width of the events, the active filters and the analysis results.

Normal mode stays responsive up to roughly three quarters of a million events. Past that, every filter and sort takes seconds even with memory to spare, because the grid rebuilds its row mapping each time (measured on 1.7 million real events: about 6 s to filter by event ID, about 4 s to sort, about 18 s to clear a text search).

### When EventHawk suggests Juggernaut

Before parsing, EventHawk estimates the load from the files' total size and the RAM free **at that moment**:

| Check | Rule |
|---|---|
| **Memory** | Normal mode needs about **4.5 ×** the files' size once search caches are warm, and EventHawk gives one dataset at most **half** of the free RAM. The resulting limit is kept between 200 MB and 8 GB; when free RAM cannot be read, 700 MB is used. |
| **Responsiveness** | The event count is estimated at about 860 bytes of EVTX per event; above **750,000** estimated events the prompt appears whatever the RAM. |

The **Large Data Volume Detected** prompt shows the figures and offers **Use Juggernaut Mode** (the default), **Proceed Anyway** or **Cancel**.

---

## Juggernaut mode

Juggernaut writes events to **Zstandard-compressed Parquet shards** on disk while parsing, loads the grid's columns into one **Arrow** table (repetitive text columns dictionary-encoded) and runs filters through **DuckDB** on a background thread. Selecting a row reads its full event from the shards; the last 100 details are cached.

It is **not** a constant-memory mode. What still uses memory:

- the Arrow table of grid columns, which grows with the row count;
- search values for text search, sorting, custom columns;
- the analyses that rebuild events from disk (IOC extraction and correlation warn when that needs more RAM than is free);
- tool windows' results while they are open.

**Filters**: a new filter replaces a pending one, so only the latest request runs and the window never waits. Text search reads the shards and takes longer than a filter on grid columns. **Sorting** reorders the Arrow table: on many millions of rows expect a short busy pause. **Scrolling** reads only the visible rows.

### Questions before large loads

| Action | Asks above | Meaning |
|---|---|---|
| Wi-Fi History, Remote Assistance, System Activity, Process Dossier, Network Provenance, Persistence | **200,000** relevant events | They are counted first; loading them all into memory needs your yes. A question, not a cap. |
| Logon session filter | **100,000** matching events | |
| HTML or XML export | **100,000** rows | Asks before writing only the first 100,000; CSV and JSON write the whole scope |

The 2.0 views keep their results on disk for the session rather than in memory, and build the process index in two passes with a memory cap, so they give the same results in both modes.

---

## Disk

Each EventHawk session keeps its shards in its own folder, `evtx_jm_session_<process id>_<random>` under `%TEMP%`. It is replaced by the next parse, removed when EventHawk closes, and a folder left by a crashed session is removed at the next start once its process is gone.

- The shards are compressed but there is **no guaranteed ratio**: keep free space of the same order as the logs, plus room for exports.
- The folder holds evidence-derived data: treat it like the logs.
- An SSD makes row selection instant; a spinning disk is slower.

---

## Measuring your collection

```powershell
py -3.12 evtx_tool.py benchmark .\logs
py -3.12 evtx_tool.py benchmark .\logs --threads 1 --threads 4 --threads 8
```

`benchmark` parses the files once per worker count and prints time, records, records per second and MB per second. It measures the Normal-mode parse only: not the GUI, Juggernaut, analyses or exports. Compare the record counts and read errors as well as the speed, and expect repeated runs to differ with the disk cache. More workers need not be faster: a few large files, a slow disk or memory pressure can make them slower.

The resource monitor (85 % CPU and 90 % RAM by default, `--cpu-limit` / `--ram-limit` on the CLI) slows the workers when the machine is under pressure; it does not cap the whole application's memory.

---

## Tips

- **Choose Juggernaut** when EventHawk suggests it, or for any collection you will filter a lot.
- **Narrow the input**: add only the logs the question needs. On the CLI, profiles and filters apply while parsing.
- **Analyses on demand**: leave IOC extraction, correlation and Hayabusa off for a first look, and parse again with them when needed.
- **Free memory** before a big Normal-mode load: the limit is computed from the RAM free when you click **Parse**.
- **Wait for Stop** to finish before starting another parse or deleting temporary files.

See also: [Normal mode](03-normal-mode.md), [Juggernaut mode](04-juggernaut-mode.md), [exporting](11-exporting.md), [CLI](12-cli.md#benchmark).
