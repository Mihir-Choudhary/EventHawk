# Analysis Tabs

## What they are

Beside the event detail sit four tabs: **ATT&CK**, **IOCs**, **Chains** and **Bookmarks**. The first three show the results of the analyses you ticked before parsing; Bookmarks holds the events you marked.

| Analysis (left panel) | Default | Fills |
|---|---|---|
| **ATT&CK Mapping** | on (Normal mode only) | ATT&CK |
| **IOC Extraction** | off | IOCs |
| **Correlation Engine** | off | Chains |
| **Hayabusa Rules** | off | Chains ([Hayabusa](10-hayabusa.md)) |

Results describe the events the analysis ran on, the whole loaded collection. **They do not follow later grid filters**: filtering the grid to one host does not shrink the IOC list. In the **Tab per file** view, the **This File / All Files** selector switches the ATT&CK summary and the IOCs between the file tab's own events and the whole collection (in Juggernaut mode a file tab shows the collection's IOCs). Per-file IOCs keep the collection's scores and threat-intel verdicts. Chains are always the whole collection's.

**View > Analysis Panel** (Ctrl+Shift+A) hides or shows the tabs.

---

## ATT&CK

Events are tagged with [MITRE ATT&CK](https://attack.mitre.org/) tactics and techniques from EventHawk's mapping. An event ID is mapped only from the **provider that defines it**, so another provider's event with the same number is not tagged. The tab summarises by tactic:

| Column | Shows |
|---|---|
| **Tactic** | The ATT&CK tactic (Execution, Persistence, ...) |
| **Events** | Tagged events in that tactic |
| **Top Technique** / **TID** | The most frequent technique and its ID |

Click (or right-click) a tactic to **Filter Table to** it, **Export** its events as CSV, or **Clear Tactic Filter**. The grid's ATT&CK column shows each event's tags, and the HTML report sorts by them.

A tag means the event matches a pattern that technique can produce. Administrators produce the same events every day: a tag is a lead, not proof of an attack. ATT&CK Mapping is not available in Juggernaut mode, and the tab says so.

---

## IOCs

**IOC Extraction** collects indicators from the events' fields:

| Category | From |
|---|---|
| IP addresses (IPv4 and IPv6, read whole) | Logons, network connections, RDP, firewall events |
| Domains, URLs | DNS queries (Sysmon 22), BITS, web activity |
| Hashes | Sysmon hash fields, and any hash field another record carries (a Sysmon IMPHASH is not taken as a file MD5) |
| Users, computers | Logons, account changes |
| File paths, processes, DLLs, command lines | Process creation, image loads, file events (command lines kept whole) |
| Registry keys, services, tasks, named pipes, shares | Registry, service, task, pipe and share events |

Each category has its own table: **Value**, **Count** (counted once per event), **First Seen**, **Last Seen** and **Score**. While all categories fit they show as tabs; otherwise a **Category** list shows each with its count. First / Last Seen follow the display zone and precision; hover for the exact UTC time.

- **Pivot**: use an IOC's pivot action (right-click) to see the events that hold it.
- **Score** is a heuristic review priority (rare values, suspicious paths and domains, encoded commands score higher). Domain controllers and DNS servers produce frequent, legitimate values.
- **Co-occurrence**: IOCs that appear **in the same event** are linked; EventHawk never invents a user × host grid.
- **Threat intel**: lookups against offline feeds or VirusTotal are a separate action you start; VirusTotal needs your own API key, and the result says how many it checked.
- **Export IOCs**: CSV, bulk text, STIX 2.1, MISP, YARA, an HTML report and Excel, each with its limits ([exporting](11-exporting.md)).

An empty category can mean the logs lack those fields or the analysis did not run for that scope; it does not prove the artefact never existed.

---

## Chains

<img src="screenshots/chains_tab.png" alt="The Chains tab with its severity and text filters and Export button (made-up demo data)"/>

**Correlation Engine** links events into multi-step chains with rules:

| Rule | Looks for |
|---|---|
| Brute force then success | 5+ failed authentications for one account on one computer within 5 minutes, then a success (4624) within 2 minutes |
| Password spray | 20+ failed authentications against at least 5 **different** accounts from one source (IP, or the workstation a 4776 names) within 60 seconds; interactive (type 2) logons and system accounts are left out |
| Kerberoasting | 3+ service tickets (4769) **issued** with RC4 encryption within 5 minutes |
| Pass the hash | A network logon (4624 type 3) with NTLM, a non-machine account, a remote IP and no session key (KeyLength 0) |
| Network logon then service install | A network logon, then a service installed (7045 / 4697) on that computer within 2 minutes: the PsExec / Impacket pattern |
| Scheduled task after logon | A logon, then a task created or updated (4698 / 4702) within 5 minutes on that computer |
| Account created after reconnaissance | Group enumeration (4798 / 4799), then an account created (4720) within 10 minutes |
| Log clearing | Every Security log clear (1102 / 517), critical, with the Security activity of the 30 minutes before it when there is any; audit policy changes (4719) after other activity, Medium, one chain per burst (changes under 10 minutes apart) |
| Shell then script block | cmd / PowerShell started by an unusual parent (4688), then a PowerShell script block (4104) within 60 seconds |
| Privilege escalation by logon ID | A logon and its dangerous special privileges (4672), joined by the exact LogonId: High for network, remote and other logons, Medium for local interactive ones (types 2 and 11, an administrator at the keyboard); service, batch and unlock logons are skipped |
| Process chain by logon ID | A network logon and the processes (4688) started under its LogonId |
| Lateral movement across hosts | One account logging on to 3+ computers within 30 minutes |
| Suspicious process tree | Suspicious parent-to-child chains (an Office program starting a shell, anywhere in the tree), linked by Sysmon ProcessGuid; runs when Sysmon 1 is loaded |

**Failed authentications** for brute force and spray are failed logons (4625, wrong-password sub-status) plus, from a domain controller, Kerberos pre-authentication failures with a wrong password (4771, status 0x18) and NTLM validations with a wrong password (4776, status 0xC000006A). One attempt logged as both a 4625 and a 4771 / 4776 on the same computer within 2 seconds counts once.

Every chain is in cause-then-effect order: a rule never links an effect that happened before its cause, and times are compared to the microsecond with UTC offsets converted. One exception, as Windows writes it: the special-privileges record (4672) of a logon can be stamped up to 5 seconds before its 4624, and is linked to that logon. A logon's chain stops at its logoff and names its LogonId; logon sessions are per host and per logon.

The tab lists **Severity**, **Rule**, **Computers**, **Events** and **First Seen**. A rule that fails is reported, not silently dropped. Severity is the rule's rating, not a confirmed incident. [Hayabusa](10-hayabusa.md) detections appear here as chains too.

| Do | How |
|---|---|
| Show one severity | The severity box above the list (All severities, Critical, High, Medium, Low) |
| Find chains | The filter box: rule, computer, user, tactic or description text |
| Export the chains shown | **Export…**: CSV, JSON, an HTML report or Excel of the chains the filters leave (the button says "Export N of M…" when filtered), with severity, rule, tactic, computers, users, event count, first and last time (UTC), description and the evidence (file, Record Number and Event Record ID of each event) |
| See a chain's events | Expand it |
| Open a chain's events in a tab | **Double-click** the chain, or right-click > View Chain Events in New Tab |
| Go to one event in the grid | **Double-click** the event row of an expanded chain: All Events comes to the front with that event selected; the status line says so if a filter hides it |

Lateral movement across hosts is seen only when the logs of both ends are loaded.

---

## Bookmarks

Bookmark an event with **Bookmark** in the detail panel, the row's right-click menu or **Ctrl+B**. The tab lists **Time**, **Event ID**, **Event**, **Computer**, **Log**, **Record** and **Note**.

A bookmark is a note in the [case](10j-case-dossier.md), tagged `bookmark`: it is saved with the case file and survives a re-parse (it re-attaches to the same record). The highlight in the grid is cleared when the results are cleared. Copy rows from the tab's menu.

See also: [Around this event](09c-around-this-event.md), [Hayabusa](10-hayabusa.md), [Case Dossier](10j-case-dossier.md), [exporting](11-exporting.md).
