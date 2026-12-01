# Event Detail Panel

## What it is

Select a row in the event grid and the **detail panel** below it shows that event: a plain-language description of what it records, then every value EventHawk retained from it. It works the same in Normal and Juggernaut mode (Juggernaut reads the full event from disk when you select it).

---

## Layout

The detail takes the larger share of the bottom area, beside the analysis tabs (ATT&CK, IOCs, Chains, Bookmarks).

| Control | Effect |
|---|---|
| **Full \| Brief** (panel header) | **Full** (the initial view) shows the header, the description, then the System fields and the event's own data fields. **Brief** stops after the description. |
| **Analysis** (panel header), **View > Analysis Panel** or **Ctrl+Shift+A** | Hide or show the analysis tabs, so the detail can take the whole width |
| **Bookmark** | Add the event to the Bookmarks tab, or remove it ("Bookmarked" when it is one) |

EventHawk remembers both choices.

---

## Descriptions

For common event IDs EventHawk writes what the event means in plain language, filling in the event's own values where they matter: for a Security 4624, who logged on, the logon type and its meaning, and where from; for a Sysmon 1, which program started and its command line; for a 7045, the service installed. Sysmon, PowerShell, Task Scheduler and Remote Desktop events have descriptions of their own. Other descriptions are chosen by event ID, so when an unusual provider uses a well-known number, read the provider before trusting the description.

Descriptions are EventHawk's explanation, not Windows' own message text (the message DLLs that Event Viewer uses), and a description is not evidence that a detection rule matched.

---

## The fields

The System section shows the values Windows records for every event: time, provider, channel, computer, level, task, keywords, user, process and thread IDs, Correlation ID (the Activity ID Windows records) and the record numbers. The data section shows the event's own named fields (EventData or UserData), including values held in XML **attributes**, and the error data of an event Windows could not render (`ProcessingErrorData`), so nothing the record holds is dropped.

A field the event does not carry is absent; EventHawk never fills it in from what such an event usually contains. Timestamps follow **View > Time Zone** and **View > Timestamp Precision**; see [time zones](06b-timezone.md).

---

## Two record numbers

| Shown as | Field | Meaning |
|---|---|---|
| **Record Number** | `record_id` | The number in the EVTX record's binary header |
| **Event Record ID** | `event_record_id` | The XML `System.EventRecordID`, which Event Viewer shows |
| **Event ID** | `event_id` | The event **type**, not an identity: many events share it |

The two record numbers usually match but can differ, and EventHawk keeps both. A record number alone repeats across files: the source file plus the record number identifies a row. Collections often hold the same log twice ("X - Copy.evtx"); EventHawk's analyses recognise true copies by their content and count them once.

Both are grid columns (**Add / Remove Columns** shows or hides them), and each has its own [gap check](09b-missing-record-ids.md).

---

## XML and the original evidence

EventHawk keeps the event's **values**, not its original XML text or bytes. The detail and the XML export are a faithful reconstruction of those values, but cannot reproduce the original namespaces, attribute order, whitespace or System fields EventHawk does not retain. When exact original serialisation matters, keep the original `.evtx` and use an independent reader (Event Viewer, `Get-WinEvent`). See [exporting](11-exporting.md).

See also: [time zones](06b-timezone.md), [missing record IDs](09b-missing-record-ids.md), [analysis tabs](09-analysis-tabs.md).
