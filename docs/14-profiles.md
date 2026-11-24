# DFIR Profiles

## What they are

A **profile** is a saved, named selection of events for one kind of investigation: "Logon/Logoff Activity", "Scheduled Tasks", "PowerShell Execution". It names the event IDs and the providers (and optionally channels, computers, users, levels and field conditions) that matter, so one click turns millions of events into the few hundred worth reading.

EventHawk ships **32 built-in profiles** and lets you write your own.

---

## In the GUI

The **Profiles** section of the left panel:

| Control | Does |
|---|---|
| The profile list | Tick the profiles you want (the list stays open while you tick) |
| **Apply** | Filter the loaded events to the ticked profiles. Ticking alone does nothing. |
| **All** / **None** | Tick or untick every profile |
| ⟳ | Reload the profiles from disk |
| **+** | New profile |
| ✎ | Edit the ticked profile (the first, if several), or view a built-in one |

Profiles in the GUI filter the events **already loaded**: every event is still parsed, and **Apply** changes the view in place, in Normal and Juggernaut mode, without parsing again. Profiles ticked when you click **Parse** are applied when the parse finishes. They combine with the [Advanced Filter](06-advanced-filter.md), quick and column filters; **Clear All Filters** removes them too.

### The profile editor

| Section | Fields |
|---|---|
| **Profile Info** | Name (required), Description, Author, Tags |
| **Event Filters** | Event IDs (`4624,4625` or ranges with exclusions, `4624-4630!4627`), Sources / Providers, Channels, Computers, Users, Keywords, Levels (Verbose, Information, Warning, Error, Critical, Audit Success, Audit Failure) |
| **Custom Conditions** | Rows of *field*, *operator*, *value* on the event's data, such as `LogonType equals 3`. Operators: contains, equals, starts with, ends with, not contains, not equals, regex, greater than, less than. **Case sensitive matching** applies to them. |

A built-in profile cannot be saved over: its editor offers **Copy to New Profile** instead. Your own profiles have **Save Profile**.

---

## On the command line

```powershell
py -3.12 evtx_tool.py profiles list
py -3.12 evtx_tool.py profiles show "Logon/Logoff Activity"
py -3.12 evtx_tool.py parse .\logs -p "Logon/Logoff Activity" -p "RDP Activity" -o .\logons.html
py -3.12 evtx_tool.py parse .\logs -p .\my-profile.json --no-tui -o .\mine.json
py -3.12 evtx_tool.py parse .\logs -p all --no-tui -o .\everything-profiled.json
```

`--profile` takes a name, a unique part of a name, a profile `.json` file (used directly, without importing it), or `all`; repeat it for several. An unknown name, a part that matches several profiles, or an unreadable file stops the run with an error and exit code 2, before parsing.

On the command line profiles filter **while parsing**: only matching events are kept. Management commands (`list`, `show`, `create`, `delete`, `export`, `export-all`, `import`) are in [the CLI guide](12-cli.md#profiles). There is no `validate` command: a file that cannot be loaded is reported when it is used.

---

## How profiles match

- **One profile is one group.** Within a profile, every restriction it sets must match: its event IDs **and** its sources **and** its channels. Across several ticked profiles an event needs to match **one profile as a whole**: one profile's event ID never borrows another profile's provider.
- **Sources** are case-insensitive matches against the event's provider; **channels** match the channel. The built-ins use full provider names.
- **Computers, users, levels and conditions** of the selected profiles are combined and apply on top of the per-profile groups.
- **Keywords** are stored with a profile but are **not** a restriction when profiles are combined. Use the Advanced Filter's text search, or `--search`, to filter on text.
- With the Advanced Filter or a loaded filter as well, both must match: profiles narrow, never widen.

---

## Where profiles live

| Kind | Folder |
|---|---|
| Built-in | `evtx_tool/profiles/defaults/` (part of EventHawk; do not edit) |
| Your own | `profiles\` in the folder EventHawk was started from; when that folder cannot be written (an install under Program Files), `%LOCALAPPDATA%\EventHawk\profiles\` |

A profile of your own with the same name as a built-in one replaces it in the list, so a listing can differ from 32.

---

## The file format

A profile is one JSON file:

```json
{
  "name": "Example process selection",
  "description": "Security and Sysmon process creation",
  "tags": ["process", "custom"],
  "event_ids": [4688, 1],
  "sources": ["Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Sysmon"],
  "channels": [],
  "computers": [],
  "users": [],
  "levels": [],
  "conditions": [],
  "case_sensitive": false
}
```

| Field | Meaning |
|---|---|
| `name` | Required; the name shown and used with `--profile` |
| `description`, `author`, `tags`, `version` | Shown in lists; `tags` work with `profiles list --tag` |
| `event_ids` | Whole numbers; numeric strings are accepted, anything else is ignored with a warning. Empty: any event ID. |
| `sources`, `channels` | Providers and channels; empty: any |
| `computers`, `users`, `levels`, `conditions`, `case_sensitive` | The extended restrictions above |
| `keywords`, `target_logs`, `severity_overrides`, `event_descriptions` | Kept with the profile; not used as filters |

The built-in files are good examples to copy from.

---

## Built-in profiles

The counts are the event IDs each profile lists, not a promise that a collection holds them. Each file gives its providers, its description and a note per event ID.

| Profile | IDs | File |
|---|---:|---|
| User Account Management | 46 | [01_user_account_management](../evtx_tool/profiles/defaults/01_user_account_management.json) |
| Logon/Logoff Activity | 22 | [02_logon_logoff](../evtx_tool/profiles/defaults/02_logon_logoff.json) |
| Privilege Escalation | 9 | [03_privilege_escalation](../evtx_tool/profiles/defaults/03_privilege_escalation.json) |
| RDP Activity | 29 | [04_rdp_activity](../evtx_tool/profiles/defaults/04_rdp_activity.json) |
| PowerShell Execution | 17 | [05_powershell_execution](../evtx_tool/profiles/defaults/05_powershell_execution.json) |
| Process Creation and Termination | 6 | [06_process_creation](../evtx_tool/profiles/defaults/06_process_creation.json) |
| Network Connections | 9 | [07_network_connections](../evtx_tool/profiles/defaults/07_network_connections.json) |
| File System Activity | 14 | [08_file_system_activity](../evtx_tool/profiles/defaults/08_file_system_activity.json) |
| Registry Modifications | 10 | [09_registry_modifications](../evtx_tool/profiles/defaults/09_registry_modifications.json) |
| Scheduled Tasks | 23 | [10_scheduled_tasks](../evtx_tool/profiles/defaults/10_scheduled_tasks.json) |
| Service Install and Changes | 14 | [11_service_changes](../evtx_tool/profiles/defaults/11_service_changes.json) |
| Defender and AV Alerts | 27 | [12_defender_av_alerts](../evtx_tool/profiles/defaults/12_defender_av_alerts.json) |
| Application Crashes | 4 | [13_application_crashes](../evtx_tool/profiles/defaults/13_application_crashes.json) |
| USB and Removable Media | 25 | [14_usb_removable_media](../evtx_tool/profiles/defaults/14_usb_removable_media.json) |
| Firewall Changes | 25 | [15_firewall_changes](../evtx_tool/profiles/defaults/15_firewall_changes.json) |
| Security Policy Changes | 16 | [16_security_policy_changes](../evtx_tool/profiles/defaults/16_security_policy_changes.json) |
| Lateral Movement Indicators | 9 | [17_lateral_movement](../evtx_tool/profiles/defaults/17_lateral_movement.json) |
| Windows Update and Patch Activity | 16 | [19_windows_update](../evtx_tool/profiles/defaults/19_windows_update.json) |
| System Boot and Shutdown Events | 13 | [20_boot_shutdown](../evtx_tool/profiles/defaults/20_boot_shutdown.json) |
| Log Clearing and Anti-Forensics | 5 | [21_log_clearing_anti_forensics](../evtx_tool/profiles/defaults/21_log_clearing_anti_forensics.json) |
| System Time Changes | 2 | [22_system_time_changes](../evtx_tool/profiles/defaults/22_system_time_changes.json) |
| Kerberos and NTLM Authentication | 9 | [23_kerberos_ntlm_authentication](../evtx_tool/profiles/defaults/23_kerberos_ntlm_authentication.json) |
| Credential Access | 7 | [24_credential_access](../evtx_tool/profiles/defaults/24_credential_access.json) |
| WMI Activity and Persistence | 8 | [25_wmi_activity](../evtx_tool/profiles/defaults/25_wmi_activity.json) |
| WinRM and Remote PowerShell | 8 | [26_winrm_remote_powershell](../evtx_tool/profiles/defaults/26_winrm_remote_powershell.json) |
| Active Directory Changes | 14 | [27_active_directory_changes](../evtx_tool/profiles/defaults/27_active_directory_changes.json) |
| Driver and Code Integrity | 10 | [28_driver_code_integrity](../evtx_tool/profiles/defaults/28_driver_code_integrity.json) |
| BITS Jobs | 7 | [29_bits_jobs](../evtx_tool/profiles/defaults/29_bits_jobs.json) |
| AppLocker and WDAC Blocks | 12 | [30_applocker_wdac](../evtx_tool/profiles/defaults/30_applocker_wdac.json) |
| WiFi Connections | 11 | [31_wifi_connections](../evtx_tool/profiles/defaults/31_wifi_connections.json) |
| Printing | 5 | [32_printing](../evtx_tool/profiles/defaults/32_printing.json) |
| Sysmon (All Events) | 0 (every Sysmon event) | [33_sysmon_all](../evtx_tool/profiles/defaults/33_sysmon_all.json) |

A profile selects events; it does not decide whether they are malicious. A profile that matches nothing means the loaded logs hold none of its events, which can be because the auditing was off.

See also: [Advanced Filter](06-advanced-filter.md) (saving and loading filters, which are not profiles), [CLI](12-cli.md), [Normal mode](03-normal-mode.md).
