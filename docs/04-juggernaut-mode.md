# Juggernaut Mode

## What it is

Juggernaut mode is EventHawk's engine for large collections. Instead of keeping every parsed event in memory, it writes the events to **Zstandard-compressed Parquet shards** on disk while parsing, loads only the columns the grid needs into an **Arrow** table, and runs filters and searches through **DuckDB**. The full event is read from disk when you select it.

This lets you browse and filter collections far larger than Normal mode handles smoothly. It is **not** a constant-memory mode: the Arrow table, search values, sorting, custom columns and tool results still use memory that grows with the collection.

---

## How to use it

1. Add files or folders and click **Parse**, as in [Normal mode](03-normal-mode.md).
2. When the load is large, the **Large Data Volume Detected** prompt offers **Use Juggernaut Mode**, **Proceed Anyway** (Normal) or **Cancel**. Choose **Use Juggernaut Mode**. There is no separate mode checkbox, and no CLI flag: it is a GUI mode.
3. Wait for both phases: the parse writes the shards, then the grid table loads from them.
4. A **Juggernaut** chip beside the event count shows the mode. Browse, sort and filter as in Normal mode.

---

## How it works

| Phase | What happens |
|---|---|
| **Parse** | Worker processes write events to Parquet shards and a `parquet_manifest.json` listing them. |
| **Load** | The shards' grid columns are read into one Arrow table, with repetitive text columns (level, channel, provider, computer, user, source file) dictionary-encoded. |
| **Query** | One background thread owns a DuckDB connection over the Arrow table. A new filter replaces any pending one, so only the latest request runs; the window never waits on it. |
| **Detail** | Selecting a row reads that event's full data from the shards, keyed by its source file and record number (record numbers alone repeat across files). Recent rows are cached. |

Text search covers the full event data, so it reads the shards and takes longer than a filter on grid columns.

---

## Differences from Normal mode

| Area | Juggernaut |
|---|---|
| **ATT&CK Mapping** | Not available: ATT&CK tags the in-memory events, which this mode does not hold. The ATT&CK tab says so. |
| **IOC Extraction, Correlation** | Available. Events are rebuilt from disk first; EventHawk warns when that needs more RAM than is free. |
| **Event export** | CSV, JSON, XML and HTML, scope current view / combined / per file / selected files. No PDF. HTML and XML above 100,000 rows ask before writing only the first 100,000; CSV and JSON write the whole scope. Current-view export of a chain tab, or an Around tab made from a chain, is refused with a message. |
| **Wi-Fi History, Remote Assistance, System Activity** | Count their rows first; above **200,000** EventHawk asks before loading them into memory (a confirmation, not a cap). |
| **Logon session filter** | Asks above **100,000** matching events. |
| **2.0 views** | Process Dossier, Network Provenance and Persistence work in both modes and give the same results. They also count their events first and ask above **200,000**; the process index is built in two scans with a memory cap. |

Profiles, the Advanced Filter, quick and column filters, and a file or Around tab's own scope combine as in Normal mode. Clearing a filter never turns a file or Around tab into the whole dataset.

---

## Temporary storage

Each EventHawk session keeps its shards in its own folder, `evtx_jm_session_<process id>_<random>`, under the system temporary folder (`%TEMP%`). The folder holds event data: treat it as evidence-derived material.

- It is replaced by the next parse and removed when EventHawk closes.
- A folder left by an EventHawk that crashed is removed the next time EventHawk starts (only when its process is gone).
- Keep free disk space for the shards and your exports. The shards are compressed, but there is no guaranteed size ratio.
- Do not delete the folder while EventHawk is using it.

---

## Limits

- Parsing takes longer than Normal mode because the shards are written.
- Adding files means a new parse; there is no incremental add.
- Selecting a row reads from disk: instant on an SSD, slower on a spinning disk.
- Sorting re-orders the Arrow table: on many millions of rows, expect a short busy pause.

See also: [Normal mode](03-normal-mode.md), [performance](19-performance.md), [exporting](11-exporting.md), [Logon Sessions](10c-logon-sessions.md).
