# Logon Sessions

## What it is

**Logon Sessions** rebuilds the Windows logon sessions in the loaded logs from Security events: who logged on, to which computer, how (logon type), when, until when, with which privileges and what they ran. Pick a session and EventHawk filters the event grid to that session's own events.

It is a GUI tool and works in both Normal and Juggernaut mode.

<img src="screenshots/logon_sessions.png" alt="Logon Sessions browser (made-up demo data)"/>

---

## How to open it

**Tools > View Logon Sessions** after loading events. The **Logon Session Browser** reads every loaded file, not only the current tab. A session built earlier in this EventHawk session opens at once.

Filtering to a session shows its events where they are: in **Separate View** the session's own log comes to the front (its tab is opened when it is closed), or **All Events** when the session's events are in several logs; the status bar says when other logs have more of them. In **Merged View** the events table comes to the front. [Remote Assistance Sessions](10d-inbound-rdp.md) and Computer Normalisation do the same. The tool stays open while you change tabs.

---

## Events used

| Event ID (Security) | Records |
|---|---|
| 4624 | A logon: opens a session |
| 4634 | Logoff, written when the session ends |
| 4647 | Logoff the user asked for |
| 4672 | Special privileges assigned to the new logon |
| 4688 | A process started in the session (matched by its logon ID) |
| 4608 | Windows starting: logon IDs restart, so a session never crosses it |

Only events from the Security log's own provider count: another application that writes an event 4624 elsewhere does not open a session. Load `Security.evtx` (and `System.evtx` for boot evidence) for the best result. Copies of the same log (`Security - Copy.evtx`) are counted once.

---

## The browser

### Columns

| Column | Shows |
|---|---|
| **User** | The account that logged on |
| **Computer** | The computer that recorded the logon |
| **Logon Type** | Number and name; hover it for what that type means and how such a logon starts |
| **Session ID** | The logon ID (LUID) Windows gave the session; hover it for a linked session (see below) |
| **Start (UTC)** | The 4624 time |
| **End (UTC)** | The logoff (4634 / 4647) time, or **Not logged** |
| **Duration** | From logon to logoff, only when the log holds **both**; otherwise **Unavailable (no logoff in log)** or **Unavailable (no logon in log)** |
| **Procs** | Processes started in the session (4688) |
| **Priv Events** | Special-privilege assignments (4672) |
| **Dangerous privs** | **Yes** when a 4672 granted SeTcb, SeDebug, SeImpersonate, SeAssignPrimaryToken, SeLoadDriver, SeRestore or SeTakeOwnership |
| **Last Activity (UTC)** | The time of the session's last event |

Times are in UTC until you choose the main window's zone in the **Times** box ([time zones](06b-timezone.md)); the column titles name the zone. Every column sorts; durations and counts sort as numbers. **Pale red** rows hold dangerous privileges; **pale yellow** rows have no logoff recorded (a legend in the window says so).

### Logon types

| Type | Name | Typical cause |
|---|---|---|
| 2 | Interactive | At the keyboard |
| 3 | Network | A share, a mapped drive, remote management |
| 4 | Batch | A scheduled task |
| 5 | Service | A service starting |
| 7 | Unlock | The workstation unlocked |
| 8 | NetworkCleartext | A network logon that sent the password in clear (e.g. IIS basic authentication) |
| 9 | NewCredentials | `runas /netonly` |
| 10 | RemoteInteractive | Remote Desktop |
| 11 | CachedInteractive | Cached domain credentials (no domain controller reachable) |
| 12 | CachedRemoteInteractive | Remote Desktop with cached credentials |
| 13 | CachedUnlock | Unlock with cached credentials |

### Search and hiding

- **Search** narrows the rows by any text: user, computer, type, session ID or time (the start, end or last-seen time as the table shows it).
- **Hide service sessions (Type 5)** leaves out service logons, which can swamp a busy server.
- **Hide system accounts** (on by default, with a count) leaves out Windows' own accounts: SYSTEM, LOCAL SERVICE, NETWORK SERVICE, the font driver (UMFD-*n*), the window manager (DWM-*n*) and the computer account (NAME$). Untick it to see them.

These change the browser's rows only, not the event grid.

---

## Filtering the event grid to a session

Select a session, then **Filter to Selected Session** (or double-click the row). The grid shows only the events that belong to **that session instance**:

- on **that computer** (a session ID on another host is another session);
- from its logon to its logoff; with no logoff, to the next logon that reuses the ID or the computer's next start, whichever comes first;
- including its **linked session** (below).

It is not a user-name search and not a plain time range. In Juggernaut mode the matching events are read from the Parquet shards; above **100,000** matching events EventHawk asks first. **Clear Session Filter** removes it; your other filters stay.

Selecting a row alone does not filter the grid.

### Linked sessions (UAC split token)

When an administrator logs on, Windows opens **two** sessions at once: one with a standard-user token and one elevated. Each 4624 names the other in `TargetLinkedLogonId`. EventHawk links the pair, shows the other session's ID on the Session ID tooltip, and includes both in the session filter, so nothing either session did is missed.

### Logon IDs and reboots

A logon ID is only unique until Windows restarts, and a later session can reuse it. EventHawk keeps each session separate by computer, by its own logon and logoff, and by the boot it belongs to (Security 4608 and Kernel-General 12). Logs from many hosts and many reboots can be loaded together without sessions merging.

---

## Export

**Export…** writes the table as shown, as an HTML report, Excel, CSV or JSON: the same columns and text, plus an **Initiation** column the table keeps hidden, in your sort order and only the rows the search and hide options leave. Cells are formula-safe (see [Exporting](11-exporting.md)).

---

## Reading durations honestly

- A duration needs both a logon and a logoff in the loaded logs. **Last Activity is not a logoff**, and EventHawk never turns it into one.
- **Remote Desktop (type 10)** durations end in **(wall clock)**: the session can have been disconnected for part of that time. See [RDP and Remote Assistance](10d-inbound-rdp.md) for the connected intervals, and [Downtime in sessions](10e-downtime-in-sessions.md) for sleep and shutdown inside a session.
- A logoff in a file you did not load, a wrapped log or a crash leaves a session open ("Not logged"); that is not proof the user stayed logged on.
- Missing boot records cannot rule out a reboot or a reused ID. Keep the source events with any session you report.

---

## Related

- [RDP and Remote Assistance](10d-inbound-rdp.md), [Downtime in sessions](10e-downtime-in-sessions.md), [System Activity](10f-system-activity.md)
- [Advanced Filter](06-advanced-filter.md): combine the session filter with other conditions
- [Case Dossier](10j-case-dossier.md): add a note to a session
