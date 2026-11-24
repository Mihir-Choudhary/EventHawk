# Command-Line Interface

## What it is

EventHawk's command line parses, filters, analyses and exports event logs without the GUI: for scripts, scheduled jobs, servers and quick one-off questions. It uses the same parser and filters as the GUI's [Normal mode](03-normal-mode.md).

Juggernaut mode, the session tools (Logon Sessions, Wi-Fi, Remote Access, System Activity) and the 2.0 views (Process Dossier, Network Provenance, Persistence, Case) are GUI features: the command line does not have them.

---

## Running it

From the folder holding `evtx_tool.py` (a source checkout or the portable build):

```powershell
py -3.12 evtx_tool.py --help
py -3.12 evtx_tool.py parse --help
py -3.12 evtx_tool.py --version
```

| Command | Does |
|---|---|
| `parse` | Parse files or folders, filter, analyse, export |
| `diff` | Compare a baseline set of logs with an incident set |
| `profiles` | List, show, create, delete, import and export [profiles](14-profiles.md) |
| `benchmark` | Time parsing at several worker counts |
| `interactive` | A prompted wizard for one parse |
| `gui` | Start the GUI, optionally with files or folders to add |

Paths in the examples are placeholders. Output folders must already exist.

---

## parse

```powershell
# Everything in a folder (sub-folders too), to JSON
py -3.12 evtx_tool.py parse .\logs --no-tui -o .\events.json

# Logons and failures, without logoffs
py -3.12 evtx_tool.py parse .\logs -e 4624,4625,4634 --exclude-id 4634 --no-tui -o .\logons.csv

# A profile, with IOC extraction and correlation, to an HTML report
py -3.12 evtx_tool.py parse .\logs -p "Process Creation and Termination" --ioc --correlate -o .\report.html

# A time range on one computer
py -3.12 evtx_tool.py parse .\logs --date-from 2026-03-04T08:00:00Z --date-to 2026-03-04T18:00:00Z -c WS01 -o .\day.json

# 5 minutes before to 30 minutes after a moment
py -3.12 evtx_tool.py parse .\logs --timeline-anchor 2026-03-04T12:00:00Z --no-tui -o .\timeline.json

# Save the filter, then reuse it
py -3.12 evtx_tool.py parse .\logs -p .\my-profile.json --save-filter .\filter.json --no-tui -o .\a.json
py -3.12 evtx_tool.py parse .\other-logs -F .\filter.json --no-tui -o .\b.json
```

### Filter options

| Option | Meaning |
|---|---|
| `-p`, `--profile NAME` | A profile by name or a profile `.json` file; repeat for several; `all` for every profile. An event must match one profile as a whole. |
| `-F`, `--filter-file FILE` | Load a filter saved with `--save-filter` |
| `-e`, `--event-id LIST` | Include event IDs: `4624,4625` or ranges `4600-4650`; repeatable |
| `--exclude-id LIST` | Exclude event IDs or ranges |
| `-l`, `--level LIST` | `critical`, `error`, `warning`, `info`, `verbose`, comma-separated |
| `--date-from`, `--date-to` | Time range (ISO 8601). No offset means UTC; `Z` or an offset such as `+02:00` is converted to UTC. Compared at whole seconds: a value with a fraction of a second is refused. |
| `-u`, `--user` | User name or SID; repeatable |
| `-c`, `--computer` | Computer name; repeatable |
| `-s`, `--source` | Provider (source); repeatable |
| `-q`, `--search TERM` | Free-text terms over the event's text; repeatable |
| `--search-mode` | `AND` (default: every term), `OR` (any), `NOT` (none) |
| `--timeline-anchor TIME` | A moment to centre on; may carry a fraction of a second |
| `--timeline-before N`, `--timeline-after N` | Minutes before and after the anchor (defaults 5 and 30); the window's bounds are whole seconds. With `--date-from` / `--date-to` as well, the two ranges are intersected. |

The command line filters **while parsing**, so only matching events are kept (the GUI parses everything and filters the view). Choose a time range that overlaps your data: a valid filter can match nothing.

### Output and analysis

| Option | Meaning |
|---|---|
| `-o`, `--output FILE` | Write the matched events; the format comes from the extension: `.csv`, `.json`, `.xml`, `.html`, `.pdf` |
| `--format` | Force `csv`, `json`, `xml`, `html` or `pdf` |
| `--save-filter FILE` | Save the filter (not the events) as JSON |
| `--attack` / `--no-attack` | ATT&CK tagging (on by default) |
| `--ioc` | Extract IOCs |
| `--correlate` | Run the correlation rules ([Chains](09-analysis-tabs.md#chains)) |
| `--limit N` | Keep only the first *N* events by time, **before** analysis, so the IOCs and chains describe the same events as the output |

Without `-o`, up to 100 matched events are printed as a table; more are counted, with a reminder to use `--output`. See [exporting](11-exporting.md) for what each format holds; CSV is formula-safe.

### Engine options

| Option | Meaning |
|---|---|
| `--max-threads N` | Worker processes (default: CPU count minus one, at least one) |
| `--cpu-limit`, `--ram-limit` | The resource monitor's thresholds, percent (defaults 85 and 90). It slows the workers under pressure; it is not a hard memory cap. |
| `--priority` | `low`, `normal` (default) or `high` process priority |
| `--no-recursive` | Do not look in sub-folders |
| `--no-tui` | Plain progress lines instead of the live [dashboard](13-tui.md) |
| `-v`, `--verbose` | More detailed logging |

### Exit codes and errors

Every file that could not be read and every warning that matters is printed. When a file could not be read, the events that were read are still exported or shown, then EventHawk says how many files failed and **exits with 1**: the result is incomplete. A bad profile name exits with 2. No EVTX files found exits with 1.

Zero matching events with exit 0 means the readable files held no match; it is not proof that a collection is complete.

---

## diff

```powershell
py -3.12 evtx_tool.py diff .\baseline-logs .\incident-logs -o .\difference.html
py -3.12 evtx_tool.py diff .\baseline-logs .\incident-logs -p "Logon/Logoff Activity" --spike-factor 5
```

`diff` parses two sets of `.evtx` files or folders (not earlier exports) and compares **how many events of each event ID** each holds:

| Section | Lists |
|---|---|
| **NEW Event IDs** | In the incident set only |
| **MISSING Event IDs** | In the baseline only |
| **VOLUME SPIKES** | At least `--spike-factor` times more in the incident (default 3) |
| **VOLUME DROPS** | At least that many times fewer |

`-o` writes the incident set's events of the new and spiking event IDs. Options: `--profile` (applied to both sets), `--output`, `--format`, `--spike-factor`, `--max-threads`, `--verbose`.

The comparison is by event ID number alone, across providers, and does not compare field values. When a log in either set cannot be read, `diff` stops with exit 1: it would otherwise report that log's events as missing or new.

---

## profiles

```powershell
py -3.12 evtx_tool.py profiles list
py -3.12 evtx_tool.py profiles list --search Logon
py -3.12 evtx_tool.py profiles show "Process Creation and Termination"
py -3.12 evtx_tool.py profiles create
py -3.12 evtx_tool.py profiles export "My Profile" .\my-profile.json
py -3.12 evtx_tool.py profiles export-all .\profiles-backup
py -3.12 evtx_tool.py profiles import .\my-profile.json --overwrite
py -3.12 evtx_tool.py profiles delete "My Profile"
```

`list` takes `--tag` and `--search`. `create` asks for a name, description, event IDs and sources. `delete` asks before deleting. See [profiles](14-profiles.md) for the file format and the built-in set.

---

## benchmark

```powershell
py -3.12 evtx_tool.py benchmark .\logs
py -3.12 evtx_tool.py benchmark .\logs --threads 1 --threads 4 --threads 8
```

Parses the files once per worker count (by default 1, half the CPUs, and CPUs minus one) and prints a table of time, records, records per second and MB per second. Nothing is saved. Results depend on the machine and the logs; see [performance](19-performance.md).

---

## interactive

```powershell
py -3.12 evtx_tool.py interactive .\logs
```

A wizard for one parse: it asks for the path (when not given), the profiles (by number, `all` or none), whether to tag ATT&CK, extract IOCs and correlate, the output file and format, and the worker count, then parses with the [dashboard](13-tui.md). It is not a command shell: it runs once and exits. Like `parse`, it names every file it could not read and then exits with 1.

---

## gui

```powershell
py -3.12 evtx_tool.py gui
py -3.12 evtx_tool.py gui .\logs
```

Starts the GUI, adding the given files or folders to the input list. `eventhawk_gui.py` and `EventHawk.exe` start the same GUI.

See also: [TUI dashboard](13-tui.md), [profiles](14-profiles.md), [exporting](11-exporting.md), [Sentinel](15-sentinel-overview.md) (its own command line).
