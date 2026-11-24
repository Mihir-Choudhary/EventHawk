# Installation

## What it is

EventHawk runs on Windows as a **ready-made program** (an installer or a portable ZIP, nothing else needed) or **from source** with Python. Both run the same application: the GUI, the command line and Sentinel.

---

## Option A: the Windows packages (recommended)

Each [release](https://github.com/Mihir-Choudhary/EventHawk/releases) has two downloads for 64-bit Windows 10 or 11. Neither needs Python or anything else installed.

| Download | Use |
|---|---|
| `EventHawk-<version>-Setup.exe` | **Installer.** |
| `EventHawk-<version>-portable.zip` | **Portable.** Extract the `EventHawk` folder anywhere (a USB drive works) and run `EventHawk.exe`. Nothing is installed; delete the folder to remove it. |

**The installer**, step by step:

1. Run `EventHawk-<version>-Setup.exe`.
2. Choose **only for me** (no administrator rights needed) or **all users**.
3. Accept the licence (Next stays disabled until you do).
4. Optionally tick **Create a desktop shortcut**; EventHawk is in the Start Menu and Windows search either way.
5. Finish, optionally with **Launch EventHawk**.

To uninstall: **Settings > Apps > EventHawk > Uninstall**. It removes the program folder; your own data in `%LOCALAPPDATA%\EventHawk` (profiles, logs, cases) is kept.

**Check the download** against `SHA256SUMS.txt` from the same release:

```powershell
Get-FileHash .\EventHawk-<version>-Setup.exe
```

The programs are not code-signed, so Windows SmartScreen may ask before the first run ("More info" > "Run anyway").

---

## Option B: from source

### Requirements

| Need | Notes |
|---|---|
| Windows 10 or 11, 64-bit | The GUI and CLI are developed and tested on Windows |
| Python **3.12**, 64-bit | The version these instructions use; a free-threaded build (`3.13t`, `3.14t`) is not supported by the parser |
| Git | To clone |

### Steps

```powershell
git clone https://github.com/Mihir-Choudhary/EventHawk.git
cd EventHawk
py -3.12 -m pip install -r requirements.txt
py -3.12 evtx_tool.py gui
```

`install.bat` does the same check and install. To start with inputs queued: `py -3.12 evtx_tool.py gui .\logs`. For the command line: `py -3.12 evtx_tool.py --help` ([CLI](12-cli.md)).

### What gets installed

| Package | For |
|---|---|
| `evtx` | The Rust-backed EVTX parser (not `python-evtx`, a different package) |
| `PySide6` | The GUI |
| `duckdb`, `pyarrow` | [Juggernaut mode](04-juggernaut-mode.md) |
| `click`, `rich` | The command line and its [dashboard](13-tui.md) |
| `psutil` | The CPU / RAM monitor |
| `tzdata` | Time zones: **required on Windows**, which ships no time-zone database |
| `lxml`, `openpyxl`, `orjson`, `reportlab` | XML, the PowerShell workbook, fast JSON, PDF |
| `PyYAML`, `pySigma` | Sentinel's [Sigma pre-tagging](18-sentinel-sigma.md) |

---

## What EventHawk reads

`.evtx` files (Windows Vista and later), or folders of them, sub-folders included. Damaged and truncated files are read as far as possible and reported. Legacy `.evt` files (Windows XP / Server 2003) are not supported. [Hayabusa](10-hayabusa.md) is a separate, optional download.

---

## Where EventHawk keeps things

| What | Where |
|---|---|
| GUI settings (window layout, columns, view choices, the Hayabusa path) | `HKCU\Software\EventHawk\GUI` |
| GUI logs | `%LOCALAPPDATA%\EventHawk\logs` (**Help > Open Log Folder**) |
| CLI log (`evtx_parser.log`) | `evtx_tool_logs\` in the folder you run it from; if that cannot be written, `%LOCALAPPDATA%\EventHawk\logs` |
| Your profiles | `profiles\` beside where EventHawk starts, else `%LOCALAPPDATA%\EventHawk\profiles` ([profiles](14-profiles.md)) |
| Cases | `%LOCALAPPDATA%\EventHawk\cases` by default ([Case Dossier](10j-case-dossier.md)) |
| Juggernaut shards | A per-session folder under `%TEMP%`, removed on exit ([Juggernaut](04-juggernaut-mode.md#temporary-storage)) |

EventHawk does not write into the folders of the logs you open on its own: exports, reports and case files go where you choose.

---

## Troubleshooting

| Problem | Try |
|---|---|
| The GUI does not start from source | Run `py -3.12 evtx_tool.py gui` in a terminal to see the error; check `pip install -r requirements.txt` completed |
| `evtx` fails to install | Use 64-bit, non-free-threaded Python 3.12 |
| Times in a chosen zone look wrong (source) | Install `tzdata` (it is in `requirements.txt`) |
| A parse reports errors | Read the message and the log folder: it names the file and what failed |

An empty result can mean no event matched; it is not proof every input was read. EventHawk sets no fixed RAM requirement: see [performance](19-performance.md) for how memory grows.

Next: [GUI overview](02-gui-overview.md), or the [CLI](12-cli.md). Building the packages yourself: [release builds](20-building-release.md), [standalone build](21-building-standalone.md).
