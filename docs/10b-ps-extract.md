# PowerShell History

## What it does

**PowerShell History** rebuilds the PowerShell activity recorded in your EVTX files (sessions, commands, script blocks and their metadata) and writes it to a folder as a readable timeline, one file per script block, a summary, a JSON export and an Excel workbook.

It reads these channels:

- **Windows PowerShell** (the classic log)
- **Microsoft-Windows-PowerShell/Operational**
- **PowerShellCore/Operational** (PowerShell 7, `pwsh.exe`)

and extracts these event IDs:

| Event ID | Records |
|---|---|
| 400 / 403 | Engine started / stopped: host application, version, runspace |
| 600 | Provider started (FileSystem, Registry, ...) |
| 800 | Pipeline executed: command detail |
| 4103 | Command invocation (module logging) |
| 4104 | Script block text, possibly in several fragments (script block logging) |
| 4100 / 4102 | Errors and warnings the engine wrote (Operational log) |
| 300 | A classic-log engine message, read like 400 |
| 53504 | PowerShell's named-pipe IPC listener (shows a host process) |

Other PowerShell event IDs found are counted in the summary. It is a GUI action; there is no CLI option for it.

---

## What must have been logged

EventHawk cannot rebuild what Windows never recorded. Check the source system's settings:

| Events | Needs |
|---|---|
| 4104 (script blocks) | **Script Block Logging**: `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, `EnableScriptBlockLogging = 1`. Windows also logs *suspicious* script blocks without it, as warnings. |
| 4103 (module logging) | **Module Logging**: `...\PowerShell\ModuleLogging`, `EnableModuleLogging = 1`, with the modules to log |
| 400 / 403 / 600 / 800 | Written by default to the classic Windows PowerShell log |

With only 400 / 403 you get sessions and host applications but no command text; with 4104 you get the script source.

---

## How to run it

1. Add the files or folders to the queue in the left panel (**Add files** / **Add folder**). Extraction reads the **queued files** directly: it does not need a grid parse first, and it ignores the grid's filters.
2. **Tools > PowerShell History**.
3. Choose an output folder. A folder used before is not mixed with the new results.
4. Watch the progress; **Cancel** (or closing the window) stops the run, and a cancelled run leaves no partial files.
5. When it finishes, the summary lists the files written.

Copies of the same log are read once; keys are kept per host, so two machines with the same script block ID stay separate.

---

## Output files

Five kinds of output, not five files: there is one script-block file per block.

### `ps_commands.txt`

A chronological timeline, session by session: host application, host name and version, engine version, start, end, duration, process ID, user, source file, then each event with a preview of its content. A long script block points to its own file.

```
SESSION: {HostId}
  Host Application : powershell.exe -NoProfile -EncodedCommand ...
  [ENCODED_COMMAND_DETECTED] Decoded: Get-ChildItem C:\Users\Public
  Started          : 2026-05-10 05:06:54.459730
  ...
  [2026-05-10 05:06:55] EID 4104 SCRIPT_BLOCK  Path: C:\Scripts\task.ps1
      Content: param($target) ... [4,821 chars, see scriptblock_<key>.txt]
```

### `scriptblock_<key>.txt`

The full script block, reassembled from all its 4104 fragments, with a header: block ID, path, fragments found / expected, time, ATT&CK techniques and risk flags. `<key>` is the block ID made safe for a file name. When PowerShell logged an all-zero block ID (a known PowerShell defect for some hosts), fragments are told apart by their own events.

### `ps_extraction_summary.txt`

Counts of sessions, commands and script blocks; sessions without metadata; partial blocks (missing fragments; each block's file lists which are missing); the source files that held PowerShell events; the ATT&CK techniques and risk flags found; other PowerShell event IDs seen.

### `ps_extraction.json`

Everything structured, with full values (nothing cut): sessions, their events, the script-block index with content and annotations, and the source files. Numbers that exceed JSON's safe range are written as text.

### `ps_timeline.xlsx`

A flat timeline: `timestamp`, `event_id`, `event_type`, `pid`, `session_id`, `user_sid`, `user_name`, `command`, `script_block_id`, `script_block_file`, `detail`. The `script_block_file` cell is a native Excel hyperlink to the block's file, so keep the workbook beside those files. Text is written as text, never as a formula; a value longer than an Excel cell allows is cut there and marked, with the full value in the JSON.

---

## Encoded commands

`-EncodedCommand` (and every abbreviation PowerShell accepts, such as `-enc` or `-e`) is decoded, on every channel, and shown beside the original. A value that does not decode is shown as logged: a failed decode is not evidence that the content was harmless.

---

## ATT&CK and risk flags

Patterns in the script text are tagged as review hints:

| Technique | Raised by |
|---|---|
| T1059.001 PowerShell | Every script block |
| T1027 Obfuscation | Encoded commands, character-code building, string reversal, tick escapes |
| T1105 Ingress Tool Transfer | Download cradles (`Invoke-WebRequest`, `DownloadString`, BITS) |
| T1562.001 Disable or Modify Tools | Defender preference changes, AMSI bypass patterns |
| T1620 Reflective Code Loading | Reflection-based assembly loading |
| T1055 Process Injection | Memory allocation / remote-thread API patterns |
| T1003 OS Credential Dumping | References to credential stores and LSASS |
| T1559.001 Component Object Model | COM object creation |
| T1047 WMI | WMI method calls used for execution |
| T1053.005 Scheduled Task | Task registration |
| T1021.006 WinRM | Remote session commands |

They appear in the script-block files, the summary and the JSON; they are not added to the main ATT&CK tab. A tag means a pattern was present, not that it ran or succeeded, and no tag does not mean the script is harmless.

---

## Sessions without metadata

An engine start (400) whose host ID was empty or damaged gets a placeholder key. When such a session has no host name, no host application and no other event, it carries nothing to review: it is left out of the timeline and the JSON and **counted** in the summary. A session with a damaged ID but real commands is kept.

Events join their session by host, host ID and time; a process-ID match counts only while that session is running and in the same engine.

---

## Limits

- Only what was logged and collected: a wrapped log or a disabled policy leaves gaps, and the summary's missing-fragment count says where a block is incomplete.
- Module logging (4103) writes one event per parameter binding, so loops produce many events.
- Do not run extracted content during an investigation.

See also: [Analysis tabs](09-analysis-tabs.md), [Hayabusa](10-hayabusa.md), [Exporting](11-exporting.md).
