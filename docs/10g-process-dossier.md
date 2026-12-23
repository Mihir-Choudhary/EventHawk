# Process Dossier

## What it is

The **Process Dossier** puts everything the loaded logs say about one process in one window: where it came from (its parent chain and tree), what it was (image, command line, hashes, user), and what it did (files, registry, network, DNS, image loads, injection, pipes, PowerShell, its logon session). It is new in 2.0 and works in Normal and Juggernaut mode with the same results.

The dossier shows links and review priorities, not proof. Every link says how it was made, by Sysmon's ProcessGuid or inferred from the PID.

<img src="screenshots/process_dossier.png" alt="Process Dossier: powershell.exe started by WINWORD.EXE, its parent chain, decoded command and process tree (made-up demo data)"/>

---

## Opening it

| From | How |
|---|---|
| The menu | **Tools > Process Dossier**, then search |
| The event grid | Right-click an event > **Open Process Dossier** (opens at that event's process) |
| The IOCs tab | **Open in Process Dossier** on a process, command line or hash |
| Logon Sessions | **Processes in this session** |

One Process Dossier window belongs to the main window. In Juggernaut mode EventHawk first counts the process events; above **200,000** it asks before loading them (a question, not a cap). Activity pages are read from the shards as you open them.

---

## The window

| Part | What it holds |
|---|---|
| **Search box** (Ctrl+L) and **Find** | Find a process by image name or path, command-line text, a hash, a PID (decimal or `0x` hex) or a GUID |
| **Programs and instances** (top, full width) | The results, one row per program with **Instances**, **First seen**, **Last seen**, **Hosts** and **Command line**; expand a program for its instances (one row per PID). One click shows a row. |
| **Program summary** (bottom left) | For the selected program: instances, first and last start, its command lines, parents, users, hosts and activity totals, as Field / Value rows |
| **Process** (bottom right) | One process at a time: see below |

The programs list has [quick column filters](08-column-filters.md) like the main grid; a program row's values are its instances' real values (their command lines, hosts and start dates).

**Showing and hiding parts:**

| Button | Shortcut | Effect |
|---|---|---|
| **Programs** | Ctrl+Shift+P | Show or hide the programs list |
| **Summary** | Ctrl+Shift+S | Show or hide the program summary |
| **Focus** / **Restore** | F11 | Give the whole window to the process, then put back what was shown |

A hidden part is named in a line under the toolbar, with **Show again**. Drag the dividers to resize; once you have moved the list's divider, opening a process no longer changes it.

**Copying.** Every table and tree in the window (the programs list, the summary, the process details, the process tree and each activity section) has a right-click menu: **Copy cell**, **Copy selected rows** and **Copy all rows**. Rows are copied tab-separated with the column names first, so they paste into a spreadsheet as columns. **Ctrl+C** copies the selected rows.

---

## The process

Choose an instance (a PID row) to show its process. The panel's title names the program, PID and host, and "*n* of *m* viewed" once you have opened several.

**Navigation** (in the panel header):

| Button | Shortcut | Does |
|---|---|---|
| **◀ Back** / **Forward ▶** | Alt+Left / Alt+Right | Step through the last 30 processes viewed |
| **Close** | | Close this process |
| **Add to Case** | | Add the process to the [case](10j-case-dossier.md) |
| **Around its start** | | Open an [Around tab](09c-around-this-event.md) at the process start |

**The header stays in view**: the **parent chain** (click an ancestor to open it), the key facts, and the **command line** (two lines that scroll; **Full command** shows it whole).

**Pages**: a list on the left names every page with its count; the chosen page fills the rest.

| Group | Page | Shows |
|---|---|---|
| Process | **Process tree** | Ancestors up to the root, then this process and every descendant in time order. Arrow keys move; Left and Right collapse and expand; Enter or **Open this process** opens the selected one. Every node has a name a screen reader can say. |
| Process | **All process details** | Every identity value as Field / Value: image, host, PID, how the identity was established, command line (an `-EncodedCommand` decoded beside the original), Sysmon's original file name, directory, integrity level, hashes and version fields, user, logon ID, parent, start, end and lifetime |
| Activity | Files, Registry, Network, DNS, DLL / image loads, Injection / access, Named pipes, WMI, PowerShell, Same logon | One page per section (below) |

A process opens on its tree.

---

## Activity sections

| Section | Events | Needs |
|---|---|---|
| Files created or changed | Sysmon 2, 9, 11, 15, 23, 26 | Sysmon |
| Registry | Sysmon 12, 13, 14 | Sysmon |
| Network connections | Sysmon 3 | Sysmon |
| DNS queries | Sysmon 22 | Sysmon |
| DLL and image loads | Sysmon 7 | Sysmon |
| Injection, remote threads, process access | Sysmon 8, 10 (both directions), 25 | Sysmon |
| Named pipes | Sysmon 17, 18 | Sysmon |
| WMI activity | A note: Sysmon WMI events (19, 20, 21) name no process; see [Persistence](10i-persistence.md) | |
| PowerShell activity | 4103, 4104 and Windows PowerShell 400-800, matched by host, PID and lifetime (inferred), with the script blocks and how many are complete | PowerShell logs |
| Same logon session | The Security 4624 of the process's Logon ID: user, logon type, start and duration | Security |

Each section shows its **true count**, 200 rows per page, newest first, with **Time**, **Side** ("this process acts" or "done to this process"), **Link** (**GUID**, or **inferred (PID)**) and **What**. The buttons: **Previous page**, **Next page**, **Show all in grid** (asks first above 50,000 events), **Open event** and **Around this event**.

A section whose events are not in the loaded logs shows its coverage line instead of a table. A section that could not be read says so: a read failure is never shown as "no events".

---

## How processes are identified

- **Sysmon 1** processes are identified exactly by their **ProcessGuid**.
- **Security 4688** has no GUID: those processes are keyed by host, PID and start time, linked to their creator (`ProcessId`, hex) and marked **(inferred)**.
- A Security 4688 with the same host, PID and image as a Sysmon 1 within 2 seconds is listed on the Sysmon process as **Also logged as Security 4688 (inferred match)**, only when the match is one to one.
- A process lives from its start to its end event (Sysmon 5, Security 4689), else to the next restart logged on its host, else to the next start of the same PID; else it is open. A PID is matched to a process only inside that window. When two processes fit, the link reads **ambiguous** and nothing is chosen.
- A parent whose start is not in the loaded logs is shown as **parent not in loaded logs**, with what the child records about it (image, PID). Activity of a process whose start is not loaded still opens: the process shows "start not in loaded logs".
- A parent link that would form a loop is cut, and the window says how many were.
- A value an event does not carry reads **Unavailable**. A Security 4688 without a command line says that recording it needs the separate audit setting *Include command line in process creation events*. Lifetime is Unavailable without an end event.

Events the index counted but could not tie to one process are counted in a line at the top, by reason; they stay in the main grid.

---

## Without Sysmon

The coverage banner says what is missing. With Security 4688 only, the tree and details work, links are inferred, and every Sysmon section says which event ID it needs. With neither Sysmon 1 nor 4688, the view explains that no process start events were found. "No events" is not "no activity": the Sysmon configuration, a wrapped log or another host can account for it.

---

## Export

**Export…** writes the process on screen with its coverage line, as an HTML report, Excel, CSV or JSON. The HTML opens offline and escapes every value. The button acts only on a process that is on screen.

After a new parse the window says its data is out of date: reopen it for the current data.

See also: [Network Provenance](10h-network-provenance.md), [Persistence](10i-persistence.md), [Case Dossier](10j-case-dossier.md), [Logon Sessions](10c-logon-sessions.md).
