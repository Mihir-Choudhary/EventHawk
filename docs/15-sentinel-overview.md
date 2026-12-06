# Sentinel: Overview

## What it is

**Sentinel** is EventHawk's baseline engine for process activity. You build a **baseline** from logs of machines you trust; Sentinel learns what normal process creation looks like there (which programs run, with what command-line shapes, started by which parents), then scores the process creations in the logs under investigation by how far they depart from it.

A high score is a **review priority**, not proof of malware. A suppressed event is not proof that it is safe.

---

## Two phases

| Phase | When | Does | Guide |
|---|---|---|---|
| **Build a baseline** | Once per environment, from trusted logs | Reads the process telemetry, checks it is stable enough to model, builds the frequency and ancestry models and calibrates the tier boundaries | [Building a baseline](16-sentinel-baseline.md) |
| **Analyse** | Per investigation | Scores the target logs' process creations against the baseline and sorts them into four tiers | [Running analysis](17-sentinel-analysis.md) |

Optionally, both phases can tag process creations with the ATT&CK techniques of matching Sigma rules: [Sigma pre-tagging](18-sentinel-sigma.md).

---

## What it reads

| Event | Use |
|---|---|
| Security **4688** (process created), **4689** (exited) | Process creation and lifetime |
| Sysmon **1** (process created), **5** (terminated), **8** (remote thread), **10** (process access) | Process creation, lifetime and relationships |

Scoring is about **process creation**. Application or System logs alone give Sentinel nothing to model. Missing command lines (4688 without command-line auditing), missing parents or hashes switch off the signals that need them; they never count as a clean result.

Sentinel reads the `.evtx` files itself, with its own parser and models: it does not analyse the rows on screen in the main grid, and it does not use Juggernaut's store.

---

## The four tiers

| Tier | Meaning | Shown |
|---|---|---|
| **1** | Suppress: matches the baseline | Counted, not listed as alerts |
| **2** | Aggregate | Counted |
| **3** | Edge case: worth a look | **Results**, Edge Case Review |
| **4** | Critical review priority | **Results**, Critical Alerts, grouped by ATT&CK technique |

The boundaries are **calibrated from the baseline's own scores**, then adjusted for scoring: the aggregate and highlight floors are 45 and 70, while the suppression boundary is derived from the baseline with headroom for drift. They are not universal cut-offs; read them in the report.

---

## Opening it

- **GUI**: **Tools > Baseline Analysis (Sentinel)** opens a separate window with four tabs: **Baseline Setup**, **Analysis**, **Results**, **Metrics**, and **File > Export Report (JSON)…**. Until an analysis has run, Results and Metrics say what they will show and offer **Go to Analysis**. The window fits a 1280 × 720 screen.
- **Command line**: `py -3.12 -m sentinel.cli build …` and `py -3.12 -m sentinel.cli analyze …` (see the next guides).

---

## When it helps, and when it does not

| Helps | Does not help |
|---|---|
| A fleet of similar machines with a trustworthy period of logs | No trusted period to learn from: repetitive malicious activity also looks "stable" |
| Finding the unusual process among thousands of routine ones | Logs without process creation (4688 or Sysmon 1) |
| Ranking what to read first | Proving compromise or proving safety |

Sentinel complements the main analyses: EventHawk's [correlation](09-analysis-tabs.md#chains) and [Hayabusa](10-hayabusa.md) look for known patterns; Sentinel looks for departures from *your* normal.

---

## Limits

- Results depend on the baseline, its configuration, the fields the logs recorded and the target scope.
- Baseline artifacts include pickled models: load only artifacts you built or trust ([details](16-sentinel-baseline.md#artifacts)).
- The screenshots in `docs/screenshots/` show EventHawk itself with a made-up demo case; Sentinel has none.

See also: [building a baseline](16-sentinel-baseline.md), [running analysis](17-sentinel-analysis.md), [Sigma pre-tagging](18-sentinel-sigma.md).
