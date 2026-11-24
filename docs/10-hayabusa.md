# Hayabusa Integration

## What it is

[Hayabusa](https://github.com/Yamato-Security/hayabusa) is a free, open-source Windows event log threat-hunting tool by Yamato Security, with thousands of community-maintained Sigma-based detection rules. With **Hayabusa Rules** ticked, EventHawk runs your copy of Hayabusa on the loaded `.evtx` files after the parse and shows its detections in the **Chains** tab beside EventHawk's own correlation chains.

Hayabusa is a **separate program**: EventHawk does not include, download or update it or its rules.

---

## Setting it up

**1. Get Hayabusa.** Download the Windows release from [github.com/Yamato-Security/hayabusa/releases](https://github.com/Yamato-Security/hayabusa/releases) and extract it to a folder of your own. Follow that release's instructions for its rules (Hayabusa keeps them in its own folder; `hayabusa.exe update-rules` updates them).

**2. Point EventHawk at it.** Tick **Hayabusa Rules** in the left panel; a path line and **Browse…** appear under it. Choose `hayabusa.exe`. EventHawk remembers the path.

Without a chosen path, EventHawk looks, in order:

1. on your `PATH` (absolute folders only, never the current folder, and on Windows only `hayabusa.exe`);
2. in `C:\Program Files\hayabusa\`, then `hayabusa\` in your user folder, your Desktop and your Downloads.

Folders directly under `C:\` (such as `C:\Tools\hayabusa`) are **not** searched, because any signed-in user can create them and plant a program there. A Hayabusa kept there is chosen once with **Browse…**.

**3. Parse.** Add your logs and click **Parse**. Hayabusa runs in the background with the other analyses; the status bar shows "Hayabusa: Scanning… (*n*s elapsed)". It works in Normal and Juggernaut mode.

---

## What EventHawk runs

```
hayabusa.exe json-timeline -L -o <temporary file> -m low -C --no-wizard -q  -f <file> | -d <folder>
```

| Part | Meaning |
|---|---|
| `json-timeline -L` | One JSON detection per line |
| `-m low` | Detections of level **low** and above (informational rules are not reported) |
| `-f` / `-d` | One file, one folder, or, for any other selection, a temporary folder under `%TEMP%` holding links to (or copies of) exactly the files you added |

Hayabusa reads the **original files on disk**: it does not see EventHawk's filters, so it scans the whole of each file you added, not only the rows on screen. EventHawk never writes into the evidence folder. Stopping the analysis stops Hayabusa.

---

## Reading the results

Detections are grouped into one chain per **rule and computer**, shown in the [Chains tab](09-analysis-tabs.md#chains) with `[Hayabusa]` before the rule title.

| Shown | From Hayabusa's output |
|---|---|
| Rule | `RuleTitle` |
| Severity | `Level`: critical → critical, high → high, medium → medium, low → low |
| Tactic | `MitreTactics`, when the rule has them |
| Computers, Events, First Seen | `Computer`, the number of detections, the earliest `Timestamp` |
| Each event | Hayabusa's summary of the matched record (time, event ID, channel, computer, record ID, its `Details`), with the whole JSON detection as its XML view |

Chains are sorted by severity, then by first time. A rule match is a lead: administrators and software trip rules every day. Open the matched record in the grid (by its record ID and computer) before drawing a conclusion. Hayabusa's detections do not add ATT&CK tags to the grid.

---

## When it did not run

A missing or failed run is reported, never shown as "no detections":

- **Hayabusa Rules** ticked with no program found: "Hayabusa was not found, so its Sigma rules were NOT run".
- The program missing at the chosen path, a crash, a cancelled run, or output EventHawk could not read: the analysis errors name what went wrong.

An empty Chains list after a run that reported no problem means Hayabusa matched none of its rules at level low or above.

---

## Limits

- EventHawk does not pin a Hayabusa version; output fields come from Hayabusa's JSON format and may change between its releases.
- There is no CLI option for Hayabusa: it is a GUI analysis.
- Run time depends on the collection and Hayabusa's rule set; there is no fixed figure.

See also: [analysis tabs](09-analysis-tabs.md), [Sentinel Sigma rules](18-sentinel-sigma.md), [performance](19-performance.md).
