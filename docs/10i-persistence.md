# Persistence

Open **Tools > Persistence**. One list of everything installed, created or changed so that code runs again after a reboot or logon, built from events EventHawk already parses. It works in both modes; Juggernaut loads exactly the relevant events and asks first when they are many. Hints are review priorities, not verdicts.

**The logs show changes inside the period they cover.** An item created before the logs begin does not appear, and "deleted" means a deletion was logged, not that nothing remains. The view and every export say so.

<img src="screenshots/persistence.png" alt="Persistence: a service, a scheduled task, a Run key, a new account and its group membership, with coverage per mechanism (made-up demo data)"/>

## Mechanisms

| Mechanism | Evidence | Needs |
|---|---|---|
| Services | System 7045, 7040; Security 4697; Sysmon 13 on a service's ImagePath / ServiceDll | 4697: *Audit Security System Extension* |
| Scheduled tasks | Security 4698-4702; TaskScheduler 106, 140, 141 | 4698-4702: *Audit Other Object Access Events* |
| Accounts | Security 4720, 4722, 4724, 4738 | *Audit User Account Management* |
| Group membership | Security 4728, 4732, 4756 (added), 4729, 4733, 4757 (removed) | *Audit Security Group Management* |
| Autostart registry | Sysmon 12, 13, 14 and Security 4657 on Run / RunOnce, Winlogon, Image File Execution Options, AppInit_DLLs, Command Processor AutoRun, UserInitMprLogonScript | Sysmon, or registry auditing with a *Set Value* SACL |
| WMI subscriptions | Sysmon 19 (filter), 20 (consumer), 21 (binding); WMI-Activity 5861 | Sysmon for 19-21 |
| Driver services | 7045 / 4697 with a driver type: by value when it is a number (0x1, 0x2, 0x4, 0x8), by name when it is text, also in the common Windows display languages | none |
| Driver loads | Sysmon 6, shown as **loaded (observed)**, never "installed" | Sysmon |
| Startup folder | Sysmon 11 / 23 / 26 under a Startup folder | Sysmon 11 (file creations); 23 / 26 alone (deletions) make it partly covered |
| BITS jobs | Bits-Client 3, 4, 5, 59, 60, 61, 16403 | none |

Security 4700 (task enabled) and Sysmon 14 (registry rename) had no public sample log: they are handled from Microsoft's schema and tested on synthetic events only.

Below the coverage note, one button per mechanism shows its item count; **partly covered** or **not covered** is written on the button (a not covered mechanism reads **Unavailable**, never 0, and has a dashed border). The counts never change with the search or the filters. Click one to list only its items; **All** lists every item.

The note at the top follows the choice. With **All** it says the logs show changes inside the period they cover and names the mechanisms not covered or partly covered. With one mechanism it says that mechanism's coverage: **covered** (the logs it needs are there for every host), **partly covered** (which hosts have them and which do not) or **not covered** (nothing can be said either way; when items are listed anyway it says how many and that others may be missing), then the period line. An empty list says why: not covered, no items found in the loaded logs, or no item matches the search. A short list is never presented as a clean result.

## An item

Type, name, what runs, the account, first created, last changed, deleted, host, status and hints. The status comes from the evidence in time and record order: **created**, **created and deleted**, **deleted**, **modified (creation not in the logs)**; a deletion followed by a creation starts a new item. The item list takes the window's width; the selected item's details (every field in full, each hint with its reason) and its evidence are on the right, with **Open in grid**, **Around this event** and **Add to Case**. Both dividers drag, and so does the one under the mechanism buttons: they get the height they need when the window has room, and scroll in a short window.

Hints, each with its reason: what runs sits in a user-writable folder (Users, AppData, Temp, ProgramData, Public); it uses a script host or a system binary often misused (rundll32, regsvr32, mshta, wscript, cscript, certutil, bitsadmin); `cmd /c`; PowerShell with an encoded command (decoded); created in a network or remote-interactive logon session; a service type that is missing or not recognised (listed as a service, it may be a driver). The details of a service or driver show its type as logged.

**Export…** (HTML report, Excel, CSV, JSON) writes the shown list with the coverage lines and the period statement; CSV is [formula-safe](11-exporting.md) and the HTML opens offline.
