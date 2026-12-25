<p align="center">
  <img src="evtx_tool/resources/images/eventhawk_logo.png" alt="EventHawk Logo" width="200"/>
  <h1 align="center">EventHawk</h1>
  <p align="center">Windows Event Log analysis built for DFIR — fast, scalable, practical, and honest about what the logs can show</p>
  <p align="center">
    <img src="https://img.shields.io/badge/version-2.0.0-blue" alt="Version 2.0.0"/>
    <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-lightgrey" alt="Windows 10 | 11"/>
    <img src="https://img.shields.io/badge/installer-no%20Python%20needed-brightgreen" alt="No Python needed"/>
    <img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="Apache 2.0"/>
    <img src="https://img.shields.io/badge/engine-DuckDB%20%2B%20PyArrow-orange" alt="DuckDB + PyArrow"/>
    <img src="https://img.shields.io/badge/accessibility-WCAG%202.2%20AA-purple" alt="WCAG 2.2 AA"/>
    <img src="https://visitor-badge.laobi.icu/badge?page_id=Mihir-Choudhary.EventHawk" alt="Visitors"/>
  </p>
</p>

---

Whether you are triaging a suspected incident, hunting for lateral movement across many machines, or just trying to make sense of a pile of `.evtx` files — EventHawk is the tool that gets out of your way and lets you focus on the investigation.

It parses Windows Event Logs in parallel using a Rust-backed engine, loads the results into a clean Qt desktop interface, and gives you filters, threat analysis, IOC extraction, attack-chain correlation and session tools all in one place. When the dataset is too large for memory, **Juggernaut Mode** takes over — events go to compressed Parquet on disk and every query runs through DuckDB against a compact Arrow table. **EventHawk 2.0** adds four investigation views — **Process Dossier**, **Network Provenance**, **Persistence** and the **Case Dossier** — and for unknown threats the bundled **Sentinel** engine builds a statistical baseline of normal behaviour and flags anything that deviates from it, even when no Sigma rule exists for it.

Every result is an investigative lead, not a verdict. When the logs needed for an answer are missing, EventHawk says so — a value the logs do not prove reads **Unavailable**, never a plausible-looking number, and an empty list is never presented as a clean result.

<img src="docs/screenshots/main_window.png" alt="EventHawk main window: a demo case loaded, the event grid, the event detail and the ATT&CK tab (made-up demo data)"/>

<sub>All screenshots use a made-up demo case (host WS-DEMO-01, documentation-range addresses).</sub>

---

## Why EventHawk?

### For large-scale parsing

✅ **Multi-process Rust parser** — `pyevtx-rs` does the heavy lifting in worker processes. More cores = more files in parallel. A resource monitor keeps the machine responsive by slowing the workers when CPU or RAM pressure spikes; Juggernaut writes its data to disk sooner when memory runs short.

✅ **Juggernaut Mode** — Zstandard-compressed Parquet shards on disk, a compact Arrow table in memory, DuckDB for every filter and search. The full event is read from disk when you click a row. EventHawk offers it automatically when a load looks too large for Normal Mode.

✅ **Damaged logs handled, and said** — damaged chunks are salvaged, every intact record is read, and anything that could not be recovered is listed per log in one table ("Damaged or Unreadable Logs") with a link to the log file. Empty logs are not reported as damaged.

✅ **Copies of logs counted once** — collections often hold the same log twice (`Security - Copy.evtx`). True copies of a record collapse by its identity, so counts and chains are not inflated, and the original file is the one cited.

✅ **32 built-in DFIR profiles** — Logon activity, process creation, lateral movement, RDP, PowerShell, Defender and more: tick the ones you need and cut the noise; create and edit your own.

### For analysis and investigation

✅ **Plain-language event descriptions** — click a 4624 and read who logged on, how and from where, not raw XML. Both record numbers are kept: the EVTX header's Record Number and Event Viewer's EventRecordID.

✅ **A layered filter stack** — Advanced Filter (event IDs, levels, time range, computers, providers, users, channels, text and regex, field conditions), quick filters from any cell, column filters on every header, a toolbar search (**Ctrl+F**), profiles and per-tab scopes — all combinable, all clearable in one click.

✅ **Around this event** — pivot from any event to everything that happened around it on the same host, in a time window you choose.

✅ **ATT&CK mapping, IOC extraction and correlation** — events are tagged with MITRE ATT&CK techniques from the provider that defines them; IPs, domains, URLs, hashes, users, paths, command lines and registry keys are extracted and scored; correlation rules (brute force and password spray across failed logons, Kerberos and NTLM, log clearing, suspicious process trees and more) link events into attack chains in cause-then-effect order. Filter and export the chains, and jump from any chain event to the grid.

✅ **Session and activity tools** — Logon Sessions, inbound and outbound RDP, Remote Assistance and Quick Assist sessions, Wi-Fi history with downtime, and System Activity (boot, shutdown, sleep, lock and crash timeline per host). Durations the logs do not prove read **Unavailable**.

✅ **Hayabusa integration** — point EventHawk at the Hayabusa binary and its community Sigma rules are evaluated against your loaded files, merged into the ATT&CK tab alongside EventHawk's own detections.

✅ **PowerShell History extraction** — reconstruct every PowerShell session, command and script block (EID 400, 403, 600, 800, 4103, 4104). Reassembles multi-fragment script blocks, decodes `-EncodedCommand`, detects ATT&CK techniques and obfuscation, and exports a session timeline, the script blocks, a summary, JSON and an Excel timeline with clickable hyperlinks.

### New in 2.0: four investigation views

✅ **Process Dossier** — pick a program and see every instance, its parent chain and process tree, its full details and everything it did (files, registry, network, DNS, image loads), each section with its data coverage stated. Right-click to copy any table.

✅ **Network Provenance** — which process looked up which name (Sysmon 22), then connected to an address it returned (Sysmon 3), and where that chain is broken.

✅ **Persistence** — services, scheduled tasks, accounts, group membership, autostart registry, WMI subscriptions, driver services and loads, Startup-folder files and BITS jobs, with a coverage note per mechanism and review hints (never verdicts).

✅ **Case Dossier** — notes on events, processes, IOCs, chains, sessions and persistence items, saved in a case file that re-attaches them when the logs are loaded again, and exported as one case pack (HTML, PDF and JSON).

### For unknown threats

✅ **Sentinel anomaly engine** — builds a frequency model, a process-ancestry trie and a fuse filter from a known-good baseline corpus, then scores every process creation in a suspect capture into four tiers, with Sigma rule matching (pySigma bundled). A Tier 4 alert means something happened that was never seen in the baseline — even with no Sigma rule for it.

✅ **Natural-language justifications** — every Tier 3 / 4 finding explains itself: *"wscript.exe has never spawned powershell.exe in the baseline (0 occurrences); encoded command pattern not seen in the baseline."* Tiers are review priorities, not verdicts.

### For output and reporting

✅ **Events in 5 formats** — CSV, JSON, XML, self-contained HTML and a PDF investigation report, with a scope picker (current view, all files, one file per log, chosen files). CSV is formula-safe; HTML opens offline.

✅ **IOCs in 5 formats** — STIX 2.1, MISP JSON, YARA rule skeletons, CSV and bulk text; offline threat-intel feeds (CSV, TXT, STIX) and VirusTotal lookups.

✅ **Every view exports what it shows** — the 2.0 views, Chains, Logon Sessions, System Activity and more, each with its coverage lines.

✅ **Full CLI + TUI** — parsing, filtering, ATT&CK, IOCs, correlation and every event export work headlessly for scripting, automation and servers, with a live terminal dashboard.

### For everyday use

✅ **Installer and portable ZIP, no Python needed** — Python and every library are bundled; "only for me" installs without admin rights.

✅ **Right-click → Open with EventHawk** — on any `.evtx` file or folder in Windows Explorer. Several files selected together open in one window as one set.

✅ **Accessible** — WCAG 2.2 AA contrast, focus and names in the light and the dark theme, keyboard shortcuts throughout, adjustable text size.

---

## Quick Start

**Download** from [Releases](https://github.com/Mihir-Choudhary/EventHawk/releases) — neither needs Python:

| Download | Use |
|---|---|
| `EventHawk-2.0.0-Setup.exe` | Installer. "Only for me" needs no admin rights. Adds EventHawk to the Start Menu and, if you keep the option ticked, **Open with EventHawk** to the right-click menu of `.evtx` files and folders. |
| `EventHawk-2.0.0-portable.zip` | No install: extract anywhere (a USB drive works) and run `EventHawk.exe`. |

Then right-click a log or a folder of logs and choose **Open with EventHawk**, or start EventHawk, add files or a folder, and press **Parse**.

**From source** (Python 3.12):

```bat
git clone https://github.com/Mihir-Choudhary/EventHawk.git
cd EventHawk
py -3.12 -m pip install -r requirements.txt
py -3.12 evtx_tool.py gui
```

**Command line:**

```bat
REM Parse a folder, apply a DFIR profile, export JSON
py -3.12 evtx_tool.py parse C:\Logs --profile "Logon/Logoff Activity" --no-tui -o results.json

REM IOCs and attack-chain correlation, as a PDF investigation report
py -3.12 evtx_tool.py parse C:\Logs --no-tui --ioc --correlate -o report.pdf

REM A large folder, 8 worker processes, the live dashboard (it is on unless --no-tui)
py -3.12 evtx_tool.py parse C:\LargeCapture --max-threads 8 -o results.csv

REM Sentinel: build a behaviour baseline, then score a suspect capture
python -m sentinel.cli build   --evtx C:\Baseline --output baseline\ --sigma C:\sigma\rules\windows
python -m sentinel.cli analyze --evtx C:\Target   --baseline baseline\ --sigma C:\sigma\rules\windows
```

Never write an export over your evidence — EventHawk refuses to overwrite an event log.

---

## What's Inside

| | |
|---|---|
| **Two parsing modes** | Normal Mode for everyday datasets (in memory, instant access). Juggernaut Mode for large captures — Parquet on disk, an Arrow table of the grid's columns in memory, DuckDB for queries; the full event is read on row click. |
| **32 built-in DFIR profiles** | Logon/Logoff, Process Creation, Lateral Movement, Privilege Escalation, PowerShell, RDP, Defender Alerts and more. Tick them before or after parsing to cut the noise. |
| **Event detail** | Plain-language descriptions, Full / Brief views, both record numbers, every field searchable. |
| **Filter stack** | Advanced Filter, quick filters, column filters, toolbar search, custom columns, per-file and investigation tabs, time zones and timestamp precision (seconds to microseconds) — no re-parse. |
| **Threat analysis** | MITRE ATT&CK mapping, IOC extraction and scoring, attack-chain correlation (filterable and exportable), Hayabusa, offline and VirusTotal threat intel. |
| **Session tools** | Logon Sessions, RDP and Remote Assistance sessions, Wi-Fi history, System Activity, missing record-ID (gap) checks. |
| **2.0 investigation views** | Process Dossier, Network Provenance, Persistence — each with quick column filters, a data-coverage note and copy menus. |
| **Case Dossier** | Notes and bookmarks saved with the case; one case pack (HTML, PDF, JSON) with the notes, timeline, coverage and limits. |
| **PowerShell History** | Sessions, commands and script blocks rebuilt, `-EncodedCommand` decoded, five output files. |
| **Sentinel** | Baseline anomaly scoring of process creation into four tiers (T1 normal → T4 critical), Sigma tags. |
| **Export everywhere** | Events: CSV, JSON, XML, HTML, PDF. IOCs: STIX 2.1, MISP, YARA, CSV, text, HTML, Excel. Every tool window: HTML report, Excel, CSV and JSON with its coverage lines. |
| **CLI + TUI** | `parse`, `diff`, `profiles`, `benchmark`, `interactive`, `gui`; a live terminal dashboard while parsing. |

---

## Screenshots

| | |
|---|---|
| <img src="docs/screenshots/process_dossier.png" alt="Process Dossier: powershell.exe started by WINWORD.EXE, its parent chain, the decoded command and its process tree"/> | <img src="docs/screenshots/network_provenance.png" alt="Network Provenance: each DNS lookup linked to the connection that used its answer"/> |
| **Process Dossier** — a document starting PowerShell: parent chain, decoded command, process tree, activity. | **Network Provenance** — which process looked up which name and connected to its address. |
| <img src="docs/screenshots/persistence.png" alt="Persistence: a service, a scheduled task, a Run key, a new account and its group membership, with coverage per mechanism"/> | <img src="docs/screenshots/chains_tab.png" alt="Chains tab: attack chains with severity and text filters and an Export button"/> |
| **Persistence** — what was set up to survive a reboot, with coverage per mechanism. | **Chains** — correlated attack chains, filterable and exportable. |
| <img src="docs/screenshots/iocs_tab.png" alt="IOCs tab: extracted indicators with scores"/> | <img src="docs/screenshots/main_window_dark.png" alt="The main window in the dark theme"/> |
| **IOCs** — extracted and scored indicators. | **Dark theme** — every window follows the theme. |
| <img src="docs/screenshots/system_activity.png" alt="System Activity: boot, sleep and shutdown periods per host"/> | <img src="docs/screenshots/damaged_logs.png" alt="Damaged or Unreadable Logs: one row per log with what was not recovered"/> |
| **System Activity** — boot, sleep, shutdown and crash periods per host. | **Damaged or Unreadable Logs** — what could not be recovered, per log. |

---

## Documentation

### Getting Started

| | |
|---|---|
| [Installation](docs/01-installation.md) | Installer, portable ZIP and source checkout; the Explorer menu; troubleshooting |
| [GUI Overview](docs/02-gui-overview.md) | Window layout, menus, keyboard shortcuts, opening logs from Explorer, tool windows and temporary data |

### Parsing Modes

| | |
|---|---|
| [Normal Mode](docs/03-normal-mode.md) | How it works, when to use it, damaged logs, limits |
| [Juggernaut Mode](docs/04-juggernaut-mode.md) | Parquet + Arrow + DuckDB, memory, temporary storage, differences from Normal Mode |

### Viewing and Filtering Events

| | |
|---|---|
| [Event Detail Panel](docs/05-event-detail-panel.md) | Full / Brief views, plain-language descriptions, the two record numbers |
| [Advanced Filter](docs/06-advanced-filter.md) | Every filter field, text and regex search, field conditions, filter files |
| [Time Zones and Precision](docs/06b-timezone.md) | Local / UTC / named zones / custom offset, DST, seconds to microseconds — no re-parse |
| [Quick Filters](docs/07-quick-filters.md) | One-click filters from any cell |
| [Column Filters](docs/08-column-filters.md) | Right-click any column header to browse and select values; custom columns |

### Analysis

| | |
|---|---|
| [Analysis Tabs](docs/09-analysis-tabs.md) | ATT&CK mapping, IOC extraction, attack chains (filter, export, go to event), bookmarks |
| [Missing Record IDs](docs/09b-missing-record-ids.md) | Gaps in record numbers — what they can and cannot mean |
| [Around this Event](docs/09c-around-this-event.md) | Pivot to everything near an event on the same host |
| [Hayabusa Integration](docs/10-hayabusa.md) | Download, configure and run Hayabusa's Sigma rules |
| [PowerShell History Extraction](docs/10b-ps-extract.md) | Sessions, commands, script blocks, output files, ATT&CK detection |

### Sessions and Activity

| | |
|---|---|
| [Logon Sessions](docs/10c-logon-sessions.md) | Sessions from 4624 / 4634 / 4647 / 4672, filter to a session, LUID reuse, linked UAC pairs |
| [RDP and Remote Assistance](docs/10d-inbound-rdp.md) | Inbound and outbound RDP, Remote Assistance, Quick Assist |
| [Downtime in Sessions](docs/10e-downtime-in-sessions.md) | Sleep, shutdown and crashes inside sessions |
| [System Activity](docs/10f-system-activity.md) | Boot, shutdown, sleep, lock and crash timeline per host |

### 2.0 Investigation Views

| | |
|---|---|
| [Process Dossier](docs/10g-process-dossier.md) | Every instance of a program, its tree, details, activity and copy menus |
| [Network Provenance](docs/10h-network-provenance.md) | DNS lookup → connection → process |
| [Persistence](docs/10i-persistence.md) | Ten persistence mechanisms, coverage per mechanism, review hints |
| [Case Dossier](docs/10j-case-dossier.md) | Notes, the case file and the case pack |

### Output

| | |
|---|---|
| [Exporting](docs/11-exporting.md) | Every export format, its scope and its limits |

### Command Line

| | |
|---|---|
| [CLI Mode](docs/12-cli.md) | `parse`, `diff`, `profiles`, `benchmark`, `interactive`, `gui` — full option reference |
| [TUI Mode](docs/13-tui.md) | Live terminal dashboard during parsing, and the interactive wizard |

### Profiles

| | |
|---|---|
| [DFIR Profiles](docs/14-profiles.md) | The 32 built-in profiles, custom profile schema, the profile editor, CLI usage |

### Sentinel — Baseline Anomaly Detection

| | |
|---|---|
| [Sentinel Overview](docs/15-sentinel-overview.md) | What it is, the two phases, tier classification, when to use it |
| [Building a Baseline](docs/16-sentinel-baseline.md) | Corpus requirements, the build, stability check, rebuilding |
| [Running Analysis](docs/17-sentinel-analysis.md) | CLI and window, scoring pipeline, reading the output |
| [Sigma Rules Setup](docs/18-sentinel-sigma.md) | Download SigmaHQ rules, configure the path, what tagging adds |

### Reference

| | |
|---|---|
| [Performance & Scale](docs/19-performance.md) | What uses memory and time, and how to measure your own collection |
| [Building a Release](docs/20-building-release.md) | Installer and portable ZIP, version numbering, publishing |
| [Standalone Build](docs/21-building-standalone.md) | Building the self-contained Windows bundle |
| [Testing](docs/22-testing.md) | Running the test scripts and the suite |
| [Accessibility](docs/23-accessibility.md) | WCAG 2.2 AA: contrast, focus, names, targets |

---

## Requirements

| | |
|---|---|
| OS | Windows 10 / 11 (64-bit) |
| Installer / portable ZIP | Nothing else — Python and every library are bundled |
| From source | Python 3.12 with `requirements.txt` |
| RAM | Depends on the collection and the analyses you run; Juggernaut Mode keeps large captures workable ([performance](docs/19-performance.md)) |
| Disk | Free space for Juggernaut's Parquet shards (a fraction of the raw EVTX size) and for exports |

---

## FAQ

**Q: What is the difference between Normal Mode and Juggernaut Mode?**

A: Normal Mode keeps every parsed event in memory — fast and simple, but memory grows with the event count. Juggernaut Mode writes events to Parquet shards on disk during parsing and keeps only the grid's columns in an Arrow table in memory; the full event is read from disk when you click a row. Use Normal Mode for most investigations; EventHawk offers Juggernaut when a load looks too large. Juggernaut's memory still grows with the collection, just far more slowly.

---

**Q: How do I open a log straight from Windows Explorer?**

A: Install with the **Open with EventHawk** option ticked (it is by default). Right-click an `.evtx` file — or a folder of logs — and choose **Open with EventHawk**. An empty EventHawk window loads them at once; if EventHawk already shows other logs, the new files are added to its list and you press **Parse** when ready. Event Viewer stays the default program for `.evtx`.

---

**Q: What does "Unavailable" mean in a view?**

A: The loaded logs do not prove that value. EventHawk never fills a gap with a plausible number: a session with no logged end has no duration, and a mechanism whose logs are missing reads **Unavailable**, not 0.

---

**Q: What does the "Damaged or Unreadable Logs" window mean?**

A: Some logs had damaged records or chunks, or could not be opened. The table lists each log, what of it could not be recovered, and what happened; everything intact in those logs was read. The link at the bottom opens the log file with every detail. It is a property of the logs, not a parser failure.

---

**Q: Do I need Sysmon?**

A: No, but it helps a great deal. Without Sysmon, the Process Dossier falls back to Security 4688 / 4689, Network Provenance has nothing to link, and Persistence loses registry, WMI, driver-load and Startup-folder coverage. Each view's coverage note says what is missing.

---

**Q: Do I need Hayabusa or a Sentinel baseline?**

A: No. Both are optional. Parsing, filtering, ATT&CK, IOCs, correlation, the session tools and the 2.0 views all work without them.

---

**Q: Can I cancel a parse that is in progress?**

A: Yes — the square button beside **Parse**. The worker processes are stopped cleanly; closing the window stops running work too.

---

**Q: Does EventHawk work with EVTX files from any Windows version?**

A: It reads the EVTX format used from Windows Vista onwards (Vista through 11, Server 2008 through 2022). Legacy `.evt` files (Windows XP and earlier) are a different format and are not supported. Damaged or truncated files are read as far as possible, and what could not be read is reported.

---

**Q: Do I need administrator rights?**

A: No — not to install "only for me", to run EventHawk, or to parse files you can read. Live logs in `C:\Windows\System32\winevt\Logs\` need admin rights to read; copy them first or run as administrator.

---

**Q: Why are there two record numbers?**

A: The EVTX record header has its own Record Number; the event's XML holds `EventRecordID`, the number Event Viewer shows. They usually match but can differ, and EventHawk keeps both. See [Event Detail Panel](docs/05-event-detail-panel.md).

---

**Q: Why is my parse slow on a large folder?**

A: The usual causes: (1) too few workers — raise **Threads** (or `--max-threads N` on the command line) towards your core count; (2) a spinning disk — EVTX parsing is I/O-heavy and HDDs are much slower than SSDs; (3) resource throttling — the resource monitor slows the workers when CPU or RAM is under pressure so the machine stays usable. On the command line the live dashboard (on unless `--no-tui`) shows CPU, RAM and per-file progress.

---

**Q: Does Juggernaut Mode delete its Parquet shards?**

A: They stay on disk for the session — full-text search and the event detail read them — and are removed when you start a new parse or close EventHawk. After a crash, old shards may remain in `%TEMP%\evtx_jm_*` and `%TEMP%\evtx_hw_*`; they can be deleted safely.

---

**Q: Can I use EventHawk from the command line without the GUI?**

A: Yes. The CLI (`evtx_tool.py parse / diff / profiles / benchmark / interactive`) covers parsing, filtering, ATT&CK, IOCs, correlation and every event export without the GUI (in Normal Mode; Juggernaut and the 2.0 views are GUI features). See [CLI Mode](docs/12-cli.md).

---

**Q: Is there a version that does not need Python installed?**

A: Yes — both the installer and the portable ZIP bundle Python and every library. They are not code-signed, so Windows SmartScreen may ask before the first run; check a download against the release's `SHA256SUMS.txt`.

---

**Q: Where do my profiles, settings and logs go?**

A: `%LOCALAPPDATA%\EventHawk`. **Help > Open Log Folder** opens the logs. Uninstalling keeps that folder.

---

## What's New in 2.0

### Four investigation views

| View | What it answers |
|---|---|
| **Process Dossier** | What did this program do? Every instance, its parent chain and children, its full details and its file, registry, network, DNS and image-load activity, from Sysmon or Security process events. |
| **Network Provenance** | Which process looked up a name and then connected to an address it returned — and where that chain is broken (no lookup, no connection, a failed lookup). |
| **Persistence** | What was set up to survive a reboot: services, tasks, accounts, groups, autostart registry, WMI, drivers, Startup folder, BITS — with each item's created / changed / deleted history. |
| **Case Dossier** | Notes on anything in the views, a case file that re-attaches them when the logs are loaded again, and one case pack to hand over. |

Each view states its data coverage per host, works in both Normal and Juggernaut Mode, has quick column filters, and exports what it shows with the coverage lines.

### Investigation and accuracy

| | 1.x | 2.0 |
|---|---|---|
| Record numbers | One | Both: header Record Number and Event Viewer's EventRecordID |
| Copies of a log | Counted twice | Collapsed by record identity; the original cited |
| Timestamps | Seconds | Seconds, milliseconds or microseconds; DST-safe time zones; sorted by instant |
| Durations the logs do not prove | A guessed number | **Unavailable** |
| Correlation | Time windows | Cause-then-effect order; one host in any name form; Kerberos and NTLM failures in brute force and spray |
| Damaged logs | A wall of text | Salvage, then one table per log with a link to the log file |
| Sessions | Logon Sessions | + RDP (inbound and outbound), Remote Assistance, Quick Assist, Wi-Fi downtime, System Activity |

- **Around this event** pivot; **Missing Record IDs** gap analysis; **Chains** filter, export and jump to event.
- **Sentinel** with real Sigma matching; hundreds of fixes to IOCs, correlation, ATT&CK attribution, PowerShell extraction and exports, each proven against real logs.

### The application

- **Installer and portable ZIP**, no Python needed; **Open with EventHawk** in the Explorer menu, one window for many files.
- **WCAG 2.2 AA** in the light and dark themes; toolbar search (**Ctrl+F**); grid lines; text size from 80% to 200%.
- Tool results leave memory when their window closes and wait on disk for the session.

---

## Contributing

Contributions are welcome — bug fixes, new event descriptions, additional DFIR profiles, documentation improvements. Open an issue first for anything beyond a small fix so we can discuss the approach before you invest time writing it.

---

## License

Apache 2.0 — see [LICENSE](LICENSE).

---

<p align="center">
  Built with ❤️ for the Digital Forensics & Incident Response community.<br/>
  <sub>If you find EventHawk useful, a ⭐ on GitHub goes a long way.</sub>
</p>
