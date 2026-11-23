# GUI overview

Launch from the repository root:

```powershell
py -3.12 evtx_tool.py gui
```

The left panel queues files, selects profiles and analysis, and starts parsing. **Add files** and **Add folder** add inputs; **Parse** starts parsing (large loads offer a mode choice) and the square button beside it requests cancellation. Local file/folder drag and drop is also supported. Review messages about missing or unmatched inputs. The Hayabusa path setting appears when **Hayabusa Rules** is ticked; progress and run statistics appear once a parse starts.

Until events are loaded, the empty event grid says what to do next (add inputs, press Parse, or wait for parsing). On a window narrower than 1500 px the side panel folds away after a parse so the grid gets the room; the arrow at the left edge brings it back. This automatic fold is not remembered; folding the panel yourself is.

The event grid begins with **All Events**. In the **Tab per file** view the file list shows each log's event count; logs with no events (empty, or cleared) are grouped under a collapsed **Empty logs** entry at the bottom rather than hidden. File tabs and investigation tabs have their own scope and column filters. The detail pane describes the selected row. The analysis area has **ATT&CK**, **IOCs**, **Chains**, and **Bookmarks** tabs.

## Menus and actions

| Location | Actions |
|---|---|
| File | Add File(s), Add Directory, Open Recent (recently added files and folders), Export Events, New Case, Open Case, Save Case As, Show Case Panel ([Case Dossier](10j-case-dossier.md)), Exit |
| Tools | View Logon Sessions, WiFi History, Remote Assistance Sessions, System Activity, [Process Dossier](10g-process-dossier.md), [Network Provenance](10h-network-provenance.md), [Persistence](10i-persistence.md), Computer Normalisation, PowerShell History (extraction from the queued input files after choosing an output folder), Clear Results, Baseline Analysis (Sentinel) |
| View | Time Zone (timestamp display settings), Timestamp Precision (Seconds, Milliseconds, Microseconds), Theme (Light, Dark) |
| Help | Keyboard Shortcuts, About EventHawk, Open Log Folder |

Profiles are in the left panel: tick them in the profile list, then **Apply**. The **+** and pencil buttons create and edit profiles. Ticking a box alone does not apply the profile.

ATT&CK Mapping starts checked. IOC Extraction, Correlation Engine and Hayabusa Rules start unchecked. Their results depend on the loaded collection. In the **Tab per file** view, the Analysis selector offers This File / All Files for the ATT&CK summary; IOC and chain results retain their analysis-run scope. Ordinary grid filters do not automatically recompute those results.

## Grid and filtering

Click a supported column header for its value filter. Right-click a header for sorting, **Add / Remove Columns**, custom columns, and the two record-ID gap checks on their respective headers. Right-click a cell for quick filters and event actions. The search box at the left of the toolbar (**Ctrl+F**) is the Advanced Filter's text criterion without the dialog: **Enter** applies it, **Esc** or emptying the box removes it, and it stacks on any other Advanced Filter criteria. While any filter narrows the view, the event count reads *shown / total* in bold and **Clear All Filters** is highlighted. **Filter** opens Advanced Filter; **Clear All Filters** clears the filter layers handled by that action. Investigation tabs can also have a fixed base scope that clearing ordinary filters does not expand.

A cell whose text is cut off shows its full text on hover; double-click a column header's edge to fit the column to its content. **View > Grid Lines** draws lines between the cells of every table (off by default).

Critical, Error, Audit Failure and Warning rows carry a small coloured marker in the Level column; the level name is always shown beside it.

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
| Ctrl+/ | List these shortcuts |

The window's size, position and grid/detail split are restored at the next start.

The built-in grid has 23 columns; the initial visible set is the first nine: row number, Event ID, Level, Timestamp, Computer, Channel, User, ATT&CK, and Source File. Add the other columns through the header menu.

The current theme uses a light cream palette. Screenshots under `screenshots/` show earlier UI versions and may differ from the current layout.

## Tool windows and temporary data

Closing a tool window (Process Dossier, Network Provenance, Persistence, Logon Sessions, Wi-Fi history, System Activity) frees its memory. What the Process Dossier, Network Provenance, Persistence and Logon Sessions built is kept for the session in a temporary folder, `eventhawk_session_<process id>_...` in the Windows temp folder, and read back when the tool reopens. The folder holds copies of analysis results, including event data. It is deleted when EventHawk closes; if EventHawk cannot delete it (a file in it is open in another program) it says so. A folder left by a crash or a power loss stays until EventHawk next starts, which deletes it. Case notes are saved separately and are not in this folder.

See [detail](05-event-detail-panel.md), [columns](08-column-filters.md), [analysis](09-analysis-tabs.md), and [exports](11-exporting.md).
