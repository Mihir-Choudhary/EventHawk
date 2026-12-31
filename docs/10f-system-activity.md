# System Activity

## What it is

**System Activity** reconstructs, per computer, when it was running, asleep or shut down, when the screen was on and when the session was locked, from the power, screen and lock events in the loaded logs. Every period names the events that started and ended it, and a boundary the logs do not show is not invented.

<img src="screenshots/system_activity.png" alt="System Activity: boot, sleep and shutdown periods for one host (made-up demo data)"/>

---

Open **Tools > System Activity** after loading events. The tool builds a computer-by-computer power, screen and lock history from recognized records. It works in both modes. Juggernaut counts relevant records first and asks before loading more than **200,000** into memory; that threshold is not a cap.

## Timeline and Moments

**Timeline** lists Computer, Layer, Activity, Start (UTC), End (UTC), Duration, Started by, Ended by and Notes. **Moments** shows observations with details and evidence. Computer, layer checkboxes and search control visible rows. **Hide periods under 1 s** (on by default; the checkbox shows how many) keeps split-second power transitions out of the timeline; the summary totals still count every period. The summary groups totals per layer in hours and minutes (exact totals on hover); a row's colour follows the legend under the filters. Durations in the table follow the display precision (exact on hover); the strip under the table shows the selected period or moment in full: notes, evidence and exact duration.

| Layer | Recognized evidence |
|---|---|
| Power | Kernel-General startup/shutdown, supported shutdown/crash observations, Power-Troubleshooter sleep/wake, Kernel-Power sleep/hibernation and Modern Standby 506/507 |
| Screen | Kernel-Power 566 session-type observations |
| Lock | Security 4800/4801 lock/unlock; where Security did not log a lock, Winlogon/Operational 811 (session notifications) |
| Screen saver | Security 4802/4803, screen saver started/dismissed; only logged with *Audit Other Logon/Logoff Events* on. The HTML report shows it in its Lock lane |

**Locks without auditing.** Windows writes 4800-4803 only when *Audit Other Logon/Logoff Events* is on, which it is not by default. `Microsoft-Windows-Winlogon%4Operational.evtx` records every lock and unlock without it: event 811 with code 4 (lock) or 5 (unlock). Microsoft does not document these codes. They are **inferred** from a laptop's logs, where they go only to the two services registered for lock events, alternate 173 of 173 times, and every unlock follows a Windows Hello sign-in and has a type 7 logon wherever the Security log still reaches. Each such period says so in its Notes. The event does not name the session: with Remote Desktop or fast user switching, one user's lock can be followed by another's unlock. Where an unlock too many shows that sessions overlap, the end is **Unavailable** rather than guessed.

**How it was unlocked.** Load `Microsoft-Windows-HelloForBusiness%4Operational.evtx` as well: **Ended by** and the moments then name the Windows Hello method (PIN, fingerprint, face, iris) and the user, the summary counts the methods, and failed Hello sign-ins are listed. The names are Windows' own tables for event 5002; a code they do not name is shown as a number. A sign-in names one unlock, and only when Windows logged that it succeeded (5001). An unlock with none in the 10 seconds before it says that none is logged. It is not called a password: the logs do not show that.

The 566 session-type interpretation (0 screen on, 1 screen off, 3 sleep) is **inferred by the implementation**, not a Microsoft-documented mapping or proof of a person's presence. Layers reflect available records only.

Missing start/end reads **Unavailable**. A period can retain a logged boundary with unavailable duration. Unexpected-shutdown reports do not prove exact crash time. Kernel-Power 107 is not an independent wake boundary.

The model detects supported clock-change and uptime inconsistencies and reports them in Notes rather than inventing duration. A clock change made while a period runs makes its length **Unavailable** (the clock span is in Notes); event times before a change stay as the computer's clock showed them, never rewritten. The correction Windows writes on waking from Sleep, Hibernate or a low-power sleep (Power-Troubleshooter target state 6), "synchronized with the hardware clock", is the resume itself and leaves the sleep's length in place. **System time changed** moments name Windows' reason (Kernel-General 1: an application or system component changed the time, or synchronized with the hardware clock). Conflicting periods remain visible with disagreement notes. Power-Troubleshooter takes priority over conflicting 566 sleep timing; see [sleep reconstruction](10e-downtime-in-sessions.md).

Copies collapse by content plus occurrence number within each file. Equal-looking records occurring more than once within a file remain distinct occurrences.

## Evidence pivots and export

Right-click a period for **Events around this start/end**, or a moment for **Events around this moment**, with the offered windows. The center is the displayed boundary, even when the evidence was written later; that record remains an anchor. The Around tab uses the normalized computer scope.

**Export… > HTML report** writes the whole analysis, every computer, period, moment and raw event, as one self-contained file that opens offline in any browser (it makes no network requests). It opens on the span the power records cover (other logs, such as Diagnostics-Performance with about two years of boot and shutdown timings, can reach much earlier; that stretch is marked and gets no totals). It has a time range picker (a strip that zooms to the chosen span, From/To, Power records / Whole log / last day / 7 / 30 days, and a calendar of hours on per day), totals per state with the average per day and the share of the covered time, usual hours by weekday, a day-by-day view (power by default; screen, lock and moments lanes on demand; clock changes marked), an activity filter, and searchable, sortable tables. Clicking anything opens its details: how the period was measured, exact times and duration, and the start and end events with every field, their event record IDs and the meaning of coded fields. Light and dark themes; prints every row.

**Export… > Timeline CSV** and **Moments CSV** write shown rows in shown order; **Excel** and **JSON** hold both. CSV uses [formula-safe escaping](11-exporting.md). Times are in the zone of the **Times** box (UTC unless changed, named in the headings) at the chosen **Precision**; durations use retained fractional values. Numeric duration is a reconstruction, not a collection-completeness guarantee.
