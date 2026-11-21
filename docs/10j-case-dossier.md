# Case Dossier

A case holds your notes on what you find, saved in a case file, and exports as one pack. Open the **Case** panel from **File > Show Case Panel** (or New Case / Open Case…); it docks on the right and can float beside the other tool windows.

Notes are the analyst's words: the pack labels them that way and never presents them as EventHawk findings.

## Notes

**Add to Case** appears on events (right-click), IOC rows, chains, logon sessions, the [Process Dossier](10g-process-dossier.md), [Persistence](10i-persistence.md) and [Network Provenance](10h-network-provenance.md). A bookmark (**Ctrl+B**) is a note tagged `bookmark`, added without opening the panel; the Bookmarks tab shows its note.

Each note has text, tags (suspicious, benign, confirmed, follow-up, or your own) and its created and edited times (UTC). Set your name in the **Analyst** field once per case. The case also holds a summary and conclusions.

A note points at its evidence with a reference that holds no file path: the same record in a copy of the log, an excerpt or a re-parse is found again. It also keeps a short snapshot (time, host, event ID, file, description), so it stays readable when the logs are not loaded. Each note shows **loaded**, **not loaded**, **ambiguous** or **unresolved**; a note is never removed because its evidence is missing. A re-parse keeps every note and re-attaches it in the background.

## The case file

One JSON file, saved 2 seconds after your last change. A new case saves to your per-user case folder as untitled until **Save as…** moves it. The panel always says whether there are unsaved changes. Saves never overlap and an older one never replaces a newer one; a save is written to a temporary file and replaced in one step, so a failed save leaves the previous file whole. A failed save (read-only folder, full disk) is shown, and your edits stay in memory. Closing the window, New and Open save first, and ask when that save fails. A case file is never written over an event log, by name or by content. A damaged file, or one written by a newer EventHawk, shows a message and opens nothing.

Whole events are not copied into the case file: the snapshots keep notes readable, and the original EVTX files remain the evidence.

## The pack

**Export pack…** writes an HTML file, a PDF and a JSON copy of the case:

- the case header: name, analyst, dates, EventHawk version, inputs, time zone, analyses run, whether Sysmon events were present (yes, no, or per host), and the data coverage;
- the summary and conclusions;
- a timeline of annotated and bookmarked events;
- every note by kind, with its state and snapshot;
- compact copies of referenced processes, persistence items and network rows while those views are open;
- the limits: every coverage line, and the reminder that EventHawk keeps parsed values, not the original XML, so the original EVTX files must be preserved.

The HTML opens offline; every value is escaped. The PDF lists every note (the 500-event preview applies to events only) and draws non-Latin text. Times are UTC as recorded. The footer says it is an analyst's working record, not a chain-of-custody document.
