# Terminal Dashboard

## What it is

When the command line parses, it shows a live **dashboard** in the terminal: CPU and RAM, worker count, file progress, events matched, the rate, the most recent matching events and any warnings. When the parse ends it prints a summary. It is a progress monitor for `parse` and `interactive`, not an event browser: for browsing, filtering and pivots use the [GUI](02-gui-overview.md).

---

## Turning it on and off

The dashboard is on by default for `parse` and always on for `interactive`:

```powershell
py -3.12 evtx_tool.py parse .\logs -o .\events.json            # with the dashboard
py -3.12 evtx_tool.py parse .\logs --no-tui -o .\events.json   # plain progress lines
```

Use `--no-tui` in scripts, scheduled jobs, or when the output is redirected to a file. It changes only the display: filters, analysis and output are the same.

---

## The dashboard

```
┌─ EventHawk ─────────────────────────────────────── Ctrl+C to stop ─┐
│ ┌ Resource Monitor ─────────────┐ ┌ Progress ───────────────────────┐ │
│ │ CPU     ████████░░  72.0%     │ │ Status   running               │ │
│ │ RAM     █████░░░░░  45.0%     │ │ Files    ███████░░░ 32/47      │ │
│ │ Avail   9,214 MB              │ │ Matched  812,041 events        │ │
│ │ Process 1,840 MB RSS          │ │ Scanned  2,904,113 records     │ │
│ │ Workers 6 / 11                │ │ Rate     88,000 events/sec     │ │
│ └───────────────────────────────┘ │ Elapsed  00:00:09              │ │
│ ┌ Active Configuration ─────────┐ └─────────────────────────────────┘ │
│ │ Profiles  Logon/Logoff Activity│                                     │
│ │ Filters   EventID: 4624,4625  │                                     │
│ └───────────────────────────────┘                                     │
│ ┌ Recent Events (showing 15 of 812,041 matched) ────────────────────┐ │
│ │ Timestamp  EventID  Level  Channel  Computer  Source File  Key Data│ │
│ └───────────────────────────────────────────────────────────────────┘ │
│ ┌ Warnings / Errors ────────────────────────────────────────────────┐ │
│ │ No warnings or errors                                             │ │
│ └───────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

(The figures are an illustration.)

| Panel | Shows |
|---|---|
| **Resource Monitor** | CPU and RAM use (**THROTTLED** when the [resource monitor](03-normal-mode.md#how-it-works) is slowing the workers), memory available, EventHawk's own memory, active workers out of the maximum |
| **Progress** | Status (running, throttled, done, error), files done out of total and how many **failed** (in red), events matched, records scanned, events per second, elapsed time |
| **Active Configuration** | The profiles and filters in force |
| **Recent Events** | The last 15 matching events with their most useful data field; event IDs often worth review are marked `[W]` |
| **Warnings / Errors** | The latest five warnings and five errors |

The display refreshes four times a second.

---

## The summary

After the parse, EventHawk prints:

- **Summary**: files processed, records scanned, events matched, **failed files**, elapsed time, events per second;
- **Top 10 Event IDs**, with `[W] YES` for the ones often worth review;
- the **Level Distribution**.

Then, for `parse`, every error and every warning that matters is printed in full, and a run with unreadable files exits with code 1 (see [the CLI](12-cli.md#exit-codes-and-errors)). `[W]` marks an event ID that is often worth a look; it is not a detection.

---

## Stopping

Press **Ctrl+C** to stop. A stopped run is not a complete result: check the messages before using any output it wrote.

---

## The interactive wizard

```powershell
py -3.12 evtx_tool.py interactive .\logs
```

`interactive` asks its questions, then parses with the dashboard:

1. the path to the `.evtx` files or folder, when none was given;
2. the profiles: their numbers (comma-separated), `all`, or blank for none (a number that is not on the list is refused);
3. ATT&CK tagging (default yes), IOC extraction (no), correlation (no);
4. the output file: blank prints the events to the console; an extension EventHawk does not know asks for the format;
5. the number of worker processes (default: CPUs minus one).

It runs one parse and exits; it is not a command shell. For filters, saved filters and time windows use the [parse options](12-cli.md#parse).

---

## Limits

- The dashboard needs a terminal that understands ANSI colours: Windows Terminal, PowerShell and current `cmd.exe` do.
- The rate and figures are live measurements of this run on this machine, not benchmarks.

See also: [CLI](12-cli.md), [Normal mode](03-normal-mode.md), [performance](19-performance.md).
