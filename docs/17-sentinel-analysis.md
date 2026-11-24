# Sentinel: Running Analysis

## What it is

Analysis scores the process creations in the logs under investigation against a [baseline](16-sentinel-baseline.md) and sorts them into the four [tiers](15-sentinel-overview.md#the-four-tiers). Tier 4 and tier 3 are the ones to read first.

---

## What you need

- A baseline artifact folder you built or trust.
- The target logs, with process creation (Security 4688 or Sysmon 1). Sentinel reads them itself: this is a separate choice from the rows on screen in the main grid.
- Optionally the same Sigma rules folder as the baseline ([pre-tagging](18-sentinel-sigma.md)).

---

## In the GUI

1. **Tools > Baseline Analysis (Sentinel)**. Build or load a baseline on **Baseline Setup**.
2. On **Analysis**, choose the targets with **Folder…** or **Files…**, the baseline folder, and optionally a Sigma rules folder.
3. Click **Run Analysis**. When it finishes, **View Results →** takes you to the results.
4. **File > Export Report (JSON)…** saves the report.

**Results**:

| Section | Columns |
|---|---|
| **Critical Alerts (Tier 4)**, grouped by ATT&CK technique | Technique / Process, Score, Parent, User, Timestamp |
| **Edge Case Review (Tier 3)** | Score, Process, Parent, User, Timestamp, ATT&CK Tags, Justification |

**Metrics**: the suppression figures (events scored, how many in each tier, the suppression rate), the programs suppressed most often, and per-host **drift** (Max JSD and its level, mild above 0.15 and significant above 0.35: how far the mix of programs a host ran in a rolling 30-minute window departs from the baseline's).

---

## On the command line

```powershell
py -3.12 -m sentinel.cli analyze --evtx .\incident-logs --baseline .\baseline-artifacts
py -3.12 -m sentinel.cli analyze --evtx .\host1\Security.evtx .\host2 --baseline .\baseline-artifacts --report .\sentinel-report.json
py -3.12 -m sentinel.cli analyze --evtx .\incident-logs --baseline .\baseline-artifacts --sigma .\sigma-rules --report .\sentinel-report.json
```

| Option | Meaning |
|---|---|
| `--evtx PATH...` | Target files and folders, any mix (required); each folder is scanned for files with process creation |
| `--baseline DIR` | The baseline artifact **folder** (required), not a single `.pkl` file |
| `--sigma DIR` | Optional Sigma rules |
| `--report FILE` | Write the JSON report |
| `--config FILE` | Optional tuning values ([as for the build](16-sentinel-baseline.md#tuning-optional)) |

It always prints a summary:

```
============================================================
  Events scored:    <n>
  Suppressed (T1):  <n> (<rate>%)
  Aggregate (T2):   <n>
  Edge cases (T3):  <n>
  Critical (T4):    <n>
  <Sigma summary, when rules were used>
============================================================
```

With tier 4 events, it lists each technique with up to three events (time, process ← parent, score and justification).

**Exit codes**: 0 when the analysis completed; **1** when a target file could not be read (each is named: the analysis is incomplete), when no process creation was scored, when a path or the baseline is missing, or when Sigma rules were chosen but cannot be applied.

---

## How events are scored

Sentinel reads the targets in time order, follows process lineage per host, and scores each process creation from:

| Signal | Looks at |
|---|---|
| Command-line rarity | How surprising the normalised command line is for that program, against the baseline |
| Lineage rarity | How surprising the parent → child pair is |
| Ancestry mismatch | Where the process sits in the ancestry tree compared with the baseline |
| Parent-ID inconsistency | A recorded parent that does not fit the lineage (possible parent spoofing), where the fields allow the check |
| Host drift | How far the mix of programs the host ran recently (a rolling window) departs from the baseline's |
| Image hash | A different hash for a known image, when hashes are logged |

A signal whose fields are missing contributes nothing; it never establishes that the event is normal. The tier boundaries are the baseline's calibrated ones: read them in the report rather than assuming fixed cut-offs.

The number of scored events need not equal the number of records: other event IDs, and the supporting events (exits, process access), are read but not scored as creations.

---

## The report

`--report` and **Export Report (JSON)…** write one JSON file:

| Section | Holds |
|---|---|
| `header` | The run: baseline information, tier boundaries, input hashes, the Sigma summary when rules were used |
| `critical_alerts` | Tier 4 events grouped by technique, each with score and justification |
| `edge_cases` | Tier 3 events |
| `metrics` | Counts per tier, suppression rate, drift |

It is an alert report, not an export of every event. Justifications explain which model signals fired, not that an attack happened.

---

## Interpreting results

- **Tier 4 is a review priority**: open the source event in EventHawk, look [around it](09c-around-this-event.md), check its [process](10g-process-dossier.md) and how suitable the baseline was, before concluding anything.
- **Tier 1 is not a clean bill**: a baseline that contained malicious activity suppresses it.
- Keep the original `.evtx` files and the baseline artifacts to reproduce a result. A report that saved without error does not show that the baseline was clean or the collection complete.

See also: [overview](15-sentinel-overview.md), [building a baseline](16-sentinel-baseline.md), [Sigma pre-tagging](18-sentinel-sigma.md).
