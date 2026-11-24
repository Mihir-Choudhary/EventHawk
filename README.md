<p align="center">
  <img src="evtx_tool/resources/images/eventhawk_logo.png" alt="EventHawk Logo" width="200"/>
  <h1 align="center">EventHawk</h1>
  <p align="center">Windows Event Log analysis built for DFIR: fast, scalable, and honest about what the logs can show</p>
  <p align="center">
    <img src="https://img.shields.io/badge/version-2.0.0-blue" alt="Version 2.0.0"/>
    <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-lightgrey" alt="Windows 10 | 11"/>
    <img src="https://img.shields.io/badge/python-3.12%20(source)-yellow" alt="Python 3.12 for source runs"/>
    <img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="Apache 2.0"/>
    <img src="https://img.shields.io/badge/engine-DuckDB%20%2B%20PyArrow-orange" alt="DuckDB + PyArrow"/>
    <img src="https://img.shields.io/badge/accessibility-WCAG%202.2%20AA-purple" alt="WCAG 2.2 AA"/>
    <img src="https://visitor-badge.laobi.icu/badge?page_id=Mihir-Choudhary.EventHawk" alt="Visitors"/>
  </p>
</p>

---

Whether you are triaging a suspected incident, tracing lateral movement across many machines, or making sense of a pile of `.evtx` files, EventHawk gets out of your way and lets you focus on the investigation.

It parses Windows Event Logs in parallel with a Rust-backed parser, loads the results into a Qt desktop interface, and gives you filters, ATT&CK tagging, IOC extraction, attack-chain correlation and session tools in one place. When a collection is too large to hold comfortably in memory, **Juggernaut mode** keeps the events in compressed Parquet on disk and queries them through DuckDB and Arrow. **EventHawk 2.0** adds four investigation views (**Process Dossier**, **Network Provenance**, **Persistence** and the **Case Dossier**) that each say what the loaded logs can and cannot show. The bundled **Sentinel** engine compares process activity with a baseline of normal behaviour.

Every result is an investigative lead. A rule match, a record-number gap or a review hint does not prove an attack, and an empty list is never presented as a clean result: EventHawk tells you when the logs needed for an answer are missing.

<img src="docs/screenshots/main_window.png" alt="EventHawk main window with events loaded (the image shows an earlier version's layout)"/>

---

## Why EventHawk?

### For large collections

✅ **Multi-process Rust parser.** The `evtx` (pyevtx-rs) parser runs in worker processes, so more cores read more files at once. A resource monitor slows the workers down when CPU or RAM pressure is high, so the machine stays usable.

✅ **Juggernaut mode.** Events go to Zstandard-compressed Parquet shards; the grid reads selected columns through Arrow and DuckDB, and the full event is read from disk when you select it. Memory still grows with the collection (metadata, search values, tool results), but far more slowly than holding every event in memory.

✅ **Copies of logs counted once.** Collections often hold the same log twice (`Security - Copy.evtx`). Analyses collapse true copies of a record by its identity, so counts and chains are not inflated.

✅ **32 built-in DFIR profiles.** Logon activity, process creation, lateral movement, RDP, PowerShell, Defender and more: tick the ones you need and apply them to cut the noise.

### For investigation

✅ **Plain-language event descriptions.** Select a 4624 and read who logged on, how and from where, not just raw XML. Values held in XML attributes are shown and searchable too.

✅ **A layered filter stack.** Advanced Filter (event IDs, levels, time range, computers, providers, users, channels, text and regex, field conditions), quick filters from any cell, column filters on every header, a toolbar search, profiles and per-tab scopes, all combinable.

✅ **Around this event.** Pivot from any event to everything that happened around it on the same host, in a time window you choose.

✅ **ATT&CK mapping, IOC extraction and correlation.** Events are tagged with MITRE ATT&CK techniques from the provider that defines them; IOCs (IPs, domains, URLs, hashes, users, paths, command lines, registry keys) are extracted and scored; correlation rules link events into attack chains in cause-then-effect order.

✅ **Session and activity tools.** Logon Sessions, inbound and outbound RDP and Remote Assistance sessions, Wi-Fi history with downtime, and System Activity (boot, shutdown, sleep, lock and crash timeline). Durations the logs do not prove read **Unavailable**, never a plausible-looking number.

✅ **Hayabusa integration.** Point EventHawk at a Hayabusa binary to evaluate its community Sigma rules against the loaded files, merged into the ATT&CK tab.

✅ **PowerShell History extraction.** Rebuilds PowerShell sessions, commands and script blocks (EID 400, 403, 600, 800, 4103, 4104), reassembles multi-part script blocks, decodes `-EncodedCommand`, and writes a timeline, the script blocks, a summary, JSON and an Excel workbook.

### New in 2.0: four investigation views

✅ **Process Dossier.** Pick a program and see every instance, its process tree, its full details and everything it did (files, registry, network, DNS, images), with each section's data coverage stated.

✅ **Network Provenance.** Which process looked up which name (Sysmon 22), then connected to which address (Sysmon 3), and which part of that chain is missing, with the time window used stated in every export.

✅ **Persistence.** Services, scheduled tasks, accounts, group membership, autostart registry, WMI subscriptions, driver services and loads, Startup-folder files and BITS jobs, with a coverage note per mechanism and review hints (never verdicts).

✅ **Case Dossier.** Notes on events, processes, IOCs, chains, sessions and persistence items, saved in a case file that re-attaches them when the logs are loaded again, and exported as one case pack (HTML, PDF and JSON).

### For unknown threats

✅ **Sentinel baseline engine.** Builds a frequency model, a process-ancestry trie and a fuse filter from a known-good corpus, then scores every process creation in a suspect capture into four tiers, with Sigma rule matching (pySigma bundled).

✅ **Plain-language reasons.** Tier 3 / 4 findings explain themselves: a parent that never spawned that child in the baseline, a command pattern not seen before. Tiers are review priorities, not verdicts.

### For output and reporting

✅ **Event exports:** CSV, JSON, XML, self-contained HTML and a PDF report (Normal mode and CLI; Juggernaut offers CSV, JSON, XML and HTML), with a scope picker. CSV is formula-safe and HTML opens offline.

✅ **IOC exports:** STIX 2.1, MISP JSON and YARA rule skeletons, plus CSV and bulk text.

✅ **Full CLI, TUI and wizard** for scripting, automation and servers.

✅ **Accessible:** WCAG 2.2 AA contrast, focus and names in both the light and the dark theme; keyboard shortcuts throughout.

---

## Quick Start

**Download** the installer or the portable ZIP from [Releases](https://github.com/Mihir-Choudhary/EventHawk/releases). Neither needs Python:

| Download | Use |
|---|---|
| `EventHawk-<version>-Setup.exe` | Installer; "only for me" needs no admin rights. EventHawk appears in the Start Menu. |
| `EventHawk-<version>-portable.zip` | No install: extract anywhere (a USB drive works) and run `EventHawk.exe`. |

**From source** (PowerShell, Python 3.12):

```powershell
git clone --branch beta https://github.com/Mihir-Choudhary/EventHawk.git
cd EventHawk
py -3.12 -m pip install -r requirements.txt
py -3.12 evtx_tool.py gui
```

**Command line:**

```powershell
# Parse a folder with a profile and export JSON
py -3.12 evtx_tool.py parse .\logs --profile "Logon/Logoff Activity" --no-tui -o .\events.json

# IOCs and correlation, as a PDF report
py -3.12 evtx_tool.py parse .\logs --no-tui --ioc --correlate -o .\report.pdf

# Sentinel: build a baseline, then score a suspect capture
python -m sentinel.cli build   --evtx .\baseline_logs --output .\baseline
python -m sentinel.cli analyze --evtx .\suspect_logs  --baseline .\baseline
```

File names here are placeholders. Never write an export over your evidence; EventHawk refuses to overwrite an event log.

---

## What's Inside

| | |
|---|---|
| **Two parsing modes** | Normal mode keeps parsed events in memory for instant access. Juggernaut mode keeps them in Parquet on disk and queries them with DuckDB; EventHawk offers it when a load is large. |
| **32 built-in DFIR profiles** | Logon/Logoff, Process Creation, Lateral Movement, Privilege Escalation, PowerShell, RDP, Defender and more; create and edit your own. |
| **Event detail** | Plain-language descriptions, Full / Brief views, both record numbers (the EVTX header's Record Number and Event Viewer's EventRecordID). |
| **Filtering** | Advanced Filter, quick filters, column filters, toolbar search, custom columns, per-file and investigation tabs, time zones and timestamp precision (seconds to microseconds). |
| **Threat analysis** | ATT&CK mapping, IOC extraction and scoring, attack-chain correlation, Hayabusa, threat-intel lookups. |
| **Session tools** | Logon Sessions, RDP and Remote Assistance sessions, Wi-Fi history, System Activity, missing record-ID (gap) checks. |
| **2.0 investigation views** | Process Dossier, Network Provenance, Persistence, each with quick column filters and a data-coverage note. |
| **Case Dossier** | Notes and bookmarks saved with the case; one case pack (HTML, PDF, JSON) with the notes, timeline, coverage and limits. |
| **PowerShell History** | Sessions, commands and script blocks rebuilt, `-EncodedCommand` decoded, five output files. |
| **Sentinel** | Baseline anomaly scoring of process creation, four tiers, Sigma tags. |
| **Exports** | Events: CSV, JSON, XML, HTML, PDF. IOCs: STIX 2.1, MISP, YARA. Each 2.0 view: CSV / JSON / HTML with its coverage lines. |
| **CLI + TUI** | `parse`, `diff`, `profiles`, `benchmark`, `interactive`, `gui`; a live terminal dashboard while parsing. |

---

## Documentation

### Getting Started

| | |
|---|---|
| [Installation](docs/01-installation.md) | Installer, portable ZIP and source checkout; troubleshooting |
| [GUI Overview](docs/02-gui-overview.md) | Window layout, menus, keyboard shortcuts, tool windows and temporary data |

### Parsing Modes

| | |
|---|---|
| [Normal Mode](docs/03-normal-mode.md) | How it works, when to use it, limits |
| [Juggernaut Mode](docs/04-juggernaut-mode.md) | Parquet + Arrow + DuckDB, temporary storage, differences from Normal mode |

### Viewing and Filtering Events

| | |
|---|---|
| [Event Detail Panel](docs/05-event-detail-panel.md) | Full / Brief views, descriptions, the two record numbers |
| [Advanced Filter](docs/06-advanced-filter.md) | Every filter field, text and regex search, field conditions, filter files |
| [Time Zones and Precision](docs/06b-timezone.md) | Local / UTC / named zones, DST, seconds to microseconds, no re-parse |
| [Quick Filters](docs/07-quick-filters.md) | Filters from any cell |
| [Column Filters](docs/08-column-filters.md) | Header popups, custom columns |

### Analysis

| | |
|---|---|
| [Analysis Tabs](docs/09-analysis-tabs.md) | ATT&CK, IOCs, Chains, Bookmarks |
| [Missing Record IDs](docs/09b-missing-record-ids.md) | Gaps in record numbers and what they can and cannot mean |
| [Around this Event](docs/09c-around-this-event.md) | Pivot to everything near an event on the same host |
| [Hayabusa](docs/10-hayabusa.md) | Set up and run Hayabusa's Sigma rules |
| [PowerShell History](docs/10b-ps-extract.md) | Sessions, commands, script blocks and output files |

### Sessions and Activity

| | |
|---|---|
| [Logon Sessions](docs/10c-logon-sessions.md) | Sessions from 4624 / 4634 / 4647 / 4672, filters, LUID reuse |
| [RDP and Remote Assistance](docs/10d-inbound-rdp.md) | Inbound and outbound RDP, Remote Assistance, Quick Assist |
| [Downtime in Sessions](docs/10e-downtime-in-sessions.md) | Sleep, shutdown and crashes inside sessions |
| [System Activity](docs/10f-system-activity.md) | Boot, shutdown, sleep, lock and crash timeline per host |

### 2.0 Investigation Views

| | |
|---|---|
| [Process Dossier](docs/10g-process-dossier.md) | Every instance of a program, its tree, details and activity |
| [Network Provenance](docs/10h-network-provenance.md) | DNS lookup to connection to process |
| [Persistence](docs/10i-persistence.md) | Ten persistence mechanisms, coverage per mechanism, review hints |
| [Case Dossier](docs/10j-case-dossier.md) | Notes, the case file and the case pack |

### Output and Command Line

| | |
|---|---|
| [Exporting](docs/11-exporting.md) | Every export format, its scope and its limits |
| [CLI](docs/12-cli.md) | `parse`, `diff`, `profiles`, `benchmark`, `interactive`, `gui`: option reference |
| [TUI and Wizard](docs/13-tui.md) | The live terminal dashboard and the interactive wizard |
| [DFIR Profiles](docs/14-profiles.md) | The 32 built-in profiles, custom profiles, the editor |

### Sentinel: Baseline Anomaly Detection

| | |
|---|---|
| [Sentinel Overview](docs/15-sentinel-overview.md) | What it is, the two phases, the tiers |
| [Building a Baseline](docs/16-sentinel-baseline.md) | Corpus requirements, the build, stability |
| [Running Analysis](docs/17-sentinel-analysis.md) | CLI and window, scoring, reading the output |
| [Sigma Rules](docs/18-sentinel-sigma.md) | Rule setup and what tagging can and cannot do |

### Reference

| | |
|---|---|
| [Performance and Scale](docs/19-performance.md) | What uses memory and time, and how to measure your own collection |
| [Building a Release](docs/20-building-release.md) | Installer and portable ZIP, built and tested on every push |
| [Standalone Build](docs/21-building-standalone.md) | Building the self-contained Windows bundle |
| [Testing](docs/22-testing.md) | Running the test scripts and the suite |
| [Accessibility](docs/23-accessibility.md) | WCAG 2.2 AA: contrast, focus, names, targets |

---

## Requirements

| | |
|---|---|
| OS | Windows 10 / 11, 64-bit |
| Installer / portable ZIP | Nothing else: Python and every library are bundled |
| From source | Python 3.12 with `requirements.txt` |
| Disk | Free space for Juggernaut's Parquet shards and for exports |
| Memory | Depends on the collection and the analyses you run: measure on your own machine ([performance](docs/19-performance.md)) |

---

## FAQ

**Q: What is the difference between Normal mode and Juggernaut mode?**

A: Normal mode keeps every parsed event in memory: fast and simple, but memory grows with the event count. Juggernaut mode writes events to Parquet shards on disk and keeps only selected columns in an Arrow table; the full event is read from disk when you select a row. EventHawk offers Juggernaut when a load looks too large for Normal mode. Juggernaut still uses memory that grows with the collection; it is not a constant-memory mode.

---

**Q: What does "Unavailable" mean in a view?**

A: The loaded logs do not prove that value. EventHawk never fills a gap with a plausible number: a session with no logged end has no duration, and a mechanism whose logs are missing reads **Unavailable**, not 0.

---

**Q: What is the coverage note at the top of the 2.0 views?**

A: Each view needs particular logs (Sysmon process, network and DNS events, Security auditing, System service installs). The note says, per host, whether the loaded logs hold them: **covered**, **partly covered** or **not covered**. An empty list under "not covered" means "cannot tell", not "nothing happened".

---

**Q: Do I need Sysmon?**

A: No, but it helps a great deal. Without Sysmon, the Process Dossier falls back to Security 4688 / 4689, Network Provenance has nothing to link, and Persistence loses registry, WMI, driver-load and Startup-folder coverage. Each view says what is missing.

---

**Q: Do I need Hayabusa or a Sentinel baseline?**

A: No. Both are optional. Parsing, filtering, ATT&CK, IOCs, correlation, the session tools and the 2.0 views all work without them.

---

**Q: Why are there two record numbers?**

A: The EVTX record header has its own Record Number; the event's XML holds `EventRecordID`, which is the number Event Viewer shows. They usually match but can differ, and EventHawk keeps both. See [Event Detail Panel](docs/05-event-detail-panel.md).

---

**Q: Can I cancel a parse that is in progress?**

A: Yes: the square button beside **Parse**. The workers are stopped; closing the window stops running work too.

---

**Q: Does EventHawk work with EVTX files from any Windows version?**

A: It reads the EVTX format used from Windows Vista onwards. Legacy `.evt` files (Windows XP and earlier) are a different format and are not supported. Damaged or truncated files are read as far as possible, and the records that could not be read are reported.

---

**Q: Do I need administrator rights?**

A: Not to run EventHawk or to parse files you can read. Live logs in `C:\Windows\System32\winevt\Logs\` need admin rights, or copy them first.

---

**Q: Is there a portable version that does not need Python?**

A: Yes. Both the installer and the portable ZIP bundle Python and every library. The programs are not code-signed, so Windows SmartScreen may ask before the first run; check a download against the release's `SHA256SUMS.txt`.

---

**Q: Where do my profiles, settings and logs go?**

A: `%LOCALAPPDATA%\EventHawk`. **Help > Open Log Folder** opens the logs. Uninstalling keeps that folder.

---

## What's New in 2.0

### Four investigation views

| View | What it answers |
|---|---|
| **Process Dossier** | What did this program do? Every instance, its parent and children, its full details and its file, registry, network, DNS and image-load activity, from Sysmon or Security process events. |
| **Network Provenance** | Which process looked up a name and then connected to an address it returned, and where that chain is broken (no lookup, no connection, a failed lookup). |
| **Persistence** | What was set up to survive a reboot: services, tasks, accounts, groups, autostart registry, WMI, drivers, Startup folder, BITS, with each item's created / changed / deleted history. |
| **Case Dossier** | Notes on anything in the views, a case file that re-attaches them when the logs are loaded again, and one case pack to hand over. |

Each view states its data coverage per host, works in both Normal and Juggernaut mode, has quick column filters, and exports what it shows with the coverage lines.

### Investigation and accuracy

- **Around this event** pivot; **RDP (outbound)**, Remote Assistance and Quick Assist sessions; **System Activity** timeline; Wi-Fi downtime inside sessions.
- **Both record numbers** kept (header Record Number and EventRecordID); **copies of logs** collapsed by record identity.
- **Timestamp precision** (seconds, milliseconds, microseconds) and DST-safe time zones; events sorted by instant.
- Durations and links the logs do not prove read **Unavailable**; correlation never chains an effect before its cause.
- Sentinel with real Sigma matching; dozens of fixes to IOCs, correlation, ATT&CK attribution, PowerShell extraction and exports.

### The application

- **Installer and portable ZIP**, built and tested on every push, no Python needed.
- **WCAG 2.2 AA** in both themes; toolbar quick search (**Ctrl+F**); grid lines; text size.
- Tool results leave memory when their window closes and wait on disk for the session.

---

## Contributing

Contributions are welcome: bug fixes, event descriptions, DFIR profiles, documentation. Open an issue first for anything beyond a small fix so the approach can be discussed before you invest time in it.

---

## License

Apache 2.0, see [LICENSE](LICENSE).

---

<p align="center">
  Built with ❤️ for the Digital Forensics & Incident Response community.<br/>
  <sub>If you find EventHawk useful, a ⭐ on GitHub goes a long way.</sub>
</p>
