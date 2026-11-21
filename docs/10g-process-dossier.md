# Process Dossier

Open **Tools > Process Dossier**, right-click an event and choose **Open Process Dossier**, use **Open in Process Dossier** on an IOC process, command line or hash, or **Processes in this session** in Logon Sessions. One window opens with a tab per process. It works in both modes; Juggernaut counts the process events first and asks before loading more than **200,000** (a question, not a cap) and pages activity from the shards.

The dossier shows review priorities and links, not proof.

## The tree

The left side shows the process's ancestors up to the root, then the process and every descendant in time order. Arrow keys move; Left and Right collapse and expand; every node has a name a screen reader can say. **Open this process** shows the selected node's details.

- A parent whose start is not in the loaded logs is shown as **parent not in loaded logs** with what the child records about it (image, PID).
- Sysmon 1 processes are identified exactly by ProcessGuid. Security 4688 has no GUID: those processes are keyed by host, PID and start time, linked to their creator (`ProcessId`, hex) and marked **(inferred)**.
- A process lives from its start to its end event (Sysmon 5, Security 4689), else to the next reboot logged on the host, else to the next start of the same PID; else it is open. A PID is matched to a process only inside that window. When two processes fit, the link reads **ambiguous** and nothing is chosen.
- A Security 4688 with the same host, PID and image as a Sysmon 1 within 2 seconds is listed on the Sysmon process as **Also logged as Security 4688 (inferred match)**, only when the match is one to one.
- Activity whose process start is not loaded still opens: the process shows "start not in loaded logs".

## The details

The identity block is plain text you can copy: image, host, PID, how the identity was established, the command line (an `-EncodedCommand` is shown decoded beside the original), Sysmon's original file name, directory, integrity level, hashes and version fields, user, logon ID, parent, start, end and lifetime. A value an event does not carry reads **Unavailable**; a Security 4688 without a command line says that recording it needs the separate audit setting *Include command line in process creation events*. Lifetime is Unavailable without an end event.

Each activity section has its own tab with the true count, 200 rows per page, newest first, **Show all in grid**, **Open event** and **Around this event**:

| Section | Events | Needs |
|---|---|---|
| Files created or changed | Sysmon 2, 9, 11, 15, 23, 26 | Sysmon |
| Registry | Sysmon 12, 13, 14 | Sysmon |
| Network connections | Sysmon 3 | Sysmon |
| DNS queries | Sysmon 22 | Sysmon |
| DLL and image loads | Sysmon 7 | Sysmon |
| Injection, remote threads, process access | Sysmon 8, 10 (both directions), 25 | Sysmon |
| Named pipes | Sysmon 17, 18 | Sysmon |
| PowerShell activity | 4103, 4104, Windows PowerShell 400-800, by host, PID and lifetime (inferred) | PowerShell logs |
| Same logon session | Security 4624 of the process's Logon ID | Security |

Activity without a usable ProcessGuid is attached by host, PID and time and marked **inferred (PID)**; events that fit no process are counted, never dropped silently. Sysmon WMI events (19-21) name no process: see [Persistence](10i-persistence.md).

## Without Sysmon

The banner says what is missing. With Security 4688 only, the tree and basic details work, links are inferred, and every activity section says which Sysmon event ID it needs. With neither Sysmon 1 nor 4688, the view explains that no process start events were found. "No events" is not "no activity": the Sysmon configuration, a wrapped log or another host can account for it.

## Search and export

Search by image name or path, command-line text, a hash, a PID (decimal or `0x` hex) or a GUID. Results are grouped by program and identical command line with counts, first and last seen, and hosts. **Export HTML / JSON** writes the open dossier with its coverage line; the HTML opens offline and escapes every value. **Add to Case** adds the process to the [case](10j-case-dossier.md).
