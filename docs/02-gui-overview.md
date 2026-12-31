# GUI Overview

## What it is

The GUI is where most investigations happen: add logs, parse them, then browse, filter and pivot through the events, with the analysis results and the 2.0 views beside them. Start it from the Start Menu or `EventHawk.exe` ([installation](01-installation.md)), or from source:

```powershell
py -3.12 evtx_tool.py gui
```

---

## The window

| Area | Holds |
|---|---|
| **Left panel** | Inputs, profiles, analyses, Parse / Stop, progress and run statistics |
| **Toolbar** | Search (Ctrl+F), **Filter** (Advanced Filter), **Clear All Filters**, the event count, the mode chip |
| **Event grid** | **All Events**, a tab per file in the **Tab per file** view, and any Around and chain tabs |
| **Detail panel** | The selected event ([detail panel](05-event-detail-panel.md)) |
| **Analysis tabs** | ATT&CK, IOCs, Chains, Bookmarks ([analysis tabs](09-analysis-tabs.md)) |
| **Status bar** | A progress bar while logs load, a tool opens or an export is written; then how it ended |

The left panel queues files, selects profiles and analysis, and starts parsing. **Add files** and **Add folder** add inputs; **Parse** starts parsing (large loads offer a mode choice) and the square button beside it requests cancellation. Local file/folder drag and drop is also supported, and with the installer's Explorer option a right-click on an `.evtx` file or a folder offers **Open with EventHawk**: an empty window loads the files at once, a window holding other logs adds them to the list for the next **Parse**, and several files opened together go to one window ([installation](01-installation.md#open-with-eventhawk-windows-explorer)). Review messages about missing or unmatched inputs; logs that could not be read in full are listed in the **Damaged or Unreadable Logs** window at the end of a load ([Normal mode](03-normal-mode.md#damaged-or-unreadable-logs)). The Hayabusa path setting appears when **Hayabusa Rules** is ticked; progress and run statistics appear once a parse starts.

Until events are loaded, the empty event grid says what to do next (add inputs, press Parse, or wait for parsing). In the **Tab per file** view every tab can be closed; with all of them closed the count reads **No tab open** until you open All Events or a file from the list. On a window narrower than 1240 px the side panel folds away after a parse so the grid gets the room; the arrow at the left edge brings it back. This automatic fold is not remembered; folding the panel yourself is.

The event grid begins with **All Events**. In the **Tab per file** view the file list shows each log's event count; logs with no events (empty, or cleared) are grouped under a collapsed **Empty logs** entry at the bottom rather than hidden. File tabs and investigation tabs have their own scope and column filters. The detail pane describes the selected row. The analysis area has **ATT&CK**, **IOCs**, **Chains**, and **Bookmarks** tabs.

---

## Menus and actions

| Location | Actions |
|---|---|
| File | Add File(s), Add Directory, Open Recent (recently added files and folders), Export Events, New Case, Open Case, Save Case As, Show Case Panel ([Case Dossier](10j-case-dossier.md)), Exit |
| Tools | View Logon Sessions, WiFi History, Remote Assistance Sessions, System Activity, [Process Dossier](10g-process-dossier.md), [Network Provenance](10h-network-provenance.md), [Persistence](10i-persistence.md), Computer Normalisation, PowerShell History (extraction from the queued input files after choosing an output folder), Clear Results, Baseline Analysis (Sentinel) |
| View | Time Zone, Timestamp Precision (Seconds, Milliseconds, Microseconds) ([time zones](06b-timezone.md)), Theme (Light, Dark), Text Size (Larger, Smaller, Default 100 %, or 80-200 %), Analysis Panel, Grid Lines |
| Help | Keyboard Shortcuts, About EventHawk, Open Log Folder |

Profiles are in the left panel: tick them in the profile list, then **Apply**. The **+** and pencil buttons create and edit profiles. Ticking a box alone does not apply the profile.

ATT&CK Mapping starts checked. IOC Extraction, Correlation Engine and Hayabusa Rules start unchecked. Their results depend on the loaded collection. In the **Tab per file** view, the Analysis selector offers This File / All Files for the ATT&CK summary; IOC and chain results retain their analysis-run scope. Ordinary grid filters do not automatically recompute those results.

Not sure what a tool is for? Hover it in the **Tools** menu, press **F1** or **What is this?** in its window, or open **Help > What Each Tool Does**. Every tool has the same short page: what it shows, the events it reads, how to use it, and what to keep in mind.

---

## Grid and filtering

Click a supported column header for its value filter. Right-click a header for sorting, **Add / Remove Columns**, custom columns, and the two record-ID gap checks on their respective headers. Right-click a cell for quick filters and event actions. The search box at the left of the toolbar (**Ctrl+F**) is the Advanced Filter's text criterion without the dialog: **Enter** applies it, **Esc** or emptying the box removes it, and it stacks on any other Advanced Filter criteria. While any filter narrows the view, the event count reads *shown / total* in bold and **Clear All Filters** is highlighted. **Filter** opens Advanced Filter; **Clear All Filters** clears the filter layers handled by that action. Investigation tabs can also have a fixed base scope that clearing ordinary filters does not expand.

**Search files** above the inputs, and above the log list of **Tab per file**, narrows that list as you type: every word must occur in the log's name or its folder's name. The box says how many match, **Enter** opens the first one and **Esc** shows them all. It only hides rows: every input is still parsed, and **Remove** takes only rows on screen.

A cell whose text is cut off shows its full text on hover; double-click a column header's edge to fit the column to its content. **View > Grid Lines** draws lines between the cells of every table (on by default).

Critical, Error, Audit Failure and Warning rows carry a small coloured marker in the Level column; the level name is always shown beside it.

---

## Keyboard shortcuts

| Keys | Action |
|---|---|
| Ctrl+O / Ctrl+Shift+O | Add files / add a folder |
| Ctrl+F | Search all event text (Enter applies, Esc clears) |
| Ctrl+Shift+F | Advanced Filter |
| Ctrl+B | Bookmark or unbookmark the selected event |
| Ctrl+C | Copy the selected event (in the event grid) |
| Ctrl+\ | Show or hide the side panel |
| Ctrl+S | Export events |
| Ctrl+Shift+A | Show or hide the analysis tabs |
| Ctrl++ / Ctrl+- / Ctrl+0 | Larger text / smaller text / default size |
| Ctrl+/ | List these shortcuts |

The window's size, position and grid/detail split are restored at the next start.

The built-in grid has 23 columns; the initial visible set is the first nine: row number, Event ID, Level, Timestamp, Computer, Channel, User, ATT&CK, and Source File. Add the other columns through the header menu.

The light theme uses a cream palette; **View > Theme > Dark** switches every window, and the choice is remembered. Text Size (80% to 200%) scales the whole interface, column widths included, and is remembered too. The screenshots under `screenshots/` show version 2.0 with a made-up demo case.

<img src="screenshots/main_window.png" alt="The main window: file list and analysis options on the left, the event grid, the event detail and the ATT&CK tab (made-up demo data)"/>

---

## Tool windows and temporary data

Each tool opens in a window of its own, with its own taskbar button: arrange several side by side, or minimise one alone. Minimising the main window leaves them open; closing EventHawk closes them. An action that shows events (filter to a session, open in grid, Around) brings the main window forward.

Closing a tool window (Process Dossier, Network Provenance, Persistence, Logon Sessions, Wi-Fi history, System Activity) frees its memory. What the Process Dossier, Network Provenance, Persistence and Logon Sessions built is kept for the session in a temporary folder, `eventhawk_session_<process id>_...` in the Windows temp folder, and read back when the tool reopens. The folder holds copies of analysis results, including event data. It is deleted when EventHawk closes; if EventHawk cannot delete it (a file in it is open in another program) it says so. A folder left by a crash or a power loss stays until EventHawk next starts, which deletes it. Case notes are saved separately and are not in this folder.

See [detail](05-event-detail-panel.md), [columns](08-column-filters.md), [analysis](09-analysis-tabs.md), and [exports](11-exporting.md).
