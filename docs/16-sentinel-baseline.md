# Sentinel: Building a Baseline

## What it is

A **baseline** is what Sentinel learns from logs of machines you trust: how often each program runs, the shapes of its command lines, which parents start it, and the score range of ordinary activity. Analysis then measures the logs under investigation against it. A baseline is only as good as the logs it came from.

---

## What you need

**Logs you trust.** Choose process telemetry whose origin you understand, from a period you believe was clean, from machines like the ones you will investigate. A numerically stable baseline is not automatically clean: repetitive malicious activity is stable too. EventHawk sets no minimum number of days or events that guarantees a good baseline.

**Process creation events**, from at least one of:

| Log | Events |
|---|---|
| Security | 4688 (process created), 4689 (exited); command lines only when *Include command line in process creation events* is on |
| Sysmon Operational | 1 (process created), 5, 8, 10 |

The input is a **folder**. Sentinel scans it and its sub-folders for `.evtx` files holding at least one of those events (each file is read completely) and uses only those; links that lead outside the folder are not followed. A folder without process creation stops the build with an error.

---

## Building it

### In the GUI

1. **Tools > Baseline Analysis (Sentinel)**, tab **Baseline Setup**.
2. Choose the folder of trusted logs (**Browse…**), optionally a folder of Sigma rules, and an output folder for the artifacts.
3. Click **Build Baseline** and wait for the progress to finish.

**Load Existing…** loads a baseline built before (its artifact folder).

### On the command line

```powershell
py -3.12 -m sentinel.cli build --evtx .\baseline-logs --output .\baseline-artifacts
py -3.12 -m sentinel.cli build --evtx .\baseline-logs --output .\baseline-artifacts --sigma .\sigma-rules --config .\sentinel-config.json
```

| Option | Meaning |
|---|---|
| `--evtx DIR` | The folder of trusted logs (required) |
| `--output DIR` | Where the artifacts go (required) |
| `--sigma DIR` | Optional Sigma rules: [pre-tagging](18-sentinel-sigma.md) |
| `--config FILE` | Optional JSON of tuning values (below) |

It prints a progress bar, then the event count, the stability score and the output folder; it exits with 1 on an error.

---

## The stability check

Before modelling, Sentinel measures how repetitive the normalised command templates of the process creations are, from 0 (all different) to 1:

| Stability | Result |
|---|---|
| below **0.3** | The build **stops**: the baseline is too short or too irregular to model |
| below **0.6** | Builds with a **warning**: review it before relying on the model |

Both thresholds can be changed in the config file (`stability_abort`, `stability_warn`). Stability says whether the logs are suitable to model, not whether the machine was uncompromised.

---

## What the build does

1. Finds the relevant files and records their hashes.
2. Checks stability.
3. Optionally tags process creations with Sigma techniques (tags do not remove events from the baseline).
4. Builds the frequency model of command lines and parent lineages, the ancestry tree, and a compact probabilistic store of known patterns.
5. Scores the baseline against itself and calibrates the tier boundaries from those scores.
6. Writes the artifacts.

---

## Artifacts

| File | Role |
|---|---|
| `baseline_meta.json` | Metadata, calibrated boundaries and input hashes |
| `freq_model.pkl` | Frequency model |
| `ancestry_trie.pkl` | Ancestry model |
| `fuse_filter.pkl` | Probabilistic matching store |
| `artifact_checksums.json` | HMAC checksums of the pickle files |
| `baseline.db` | Normalised event store used by forensic reporting |

Keep them together as one folder: they are not interchangeable single files. They contain normalised telemetry from the source machines: handle them as sensitive.

**Integrity.** The `.pkl` files are Python pickles, so loading one from an untrusted sender is unsafe: use only artifacts you built or trust. Their checksums are HMACs. With the environment variable **`SENTINEL_ARTIFACT_KEY`** set to a hexadecimal key, that key is used (set the same key when building and loading). Without it, the checksums are keyed with your own secret, created on first use and kept in your user profile (`%LOCALAPPDATA%\EventHawk`), together with the baseline folder's path: someone who can write to the baseline folder cannot read that secret, so cannot make checksums that pass; but loading needs the same Windows profile, and moving the folder changes the key. A key that is not valid hex, or shorter than 16 bytes, falls back to the stored secret with a warning, and the build warns when no key is set.

---

## Tuning (optional)

`--config` takes a JSON file of Sentinel's tuning values, for example:

```json
{ "stability_abort": 0.3, "stability_warn": 0.6, "drift_window_minutes": 30 }
```

Values not given keep their defaults; the weights are validated after loading. Two cautions: a config path that does not exist falls back to **all defaults** with only a warning, and a key Sentinel does not know (a misspelling) is ignored. Check the log line "Loaded Sentinel config from …".

---

## Rebuilding

Rebuild when the environment changes (new software, new images, a new Windows version), when the stability warning appears, or when you doubt the artifacts' origin or their compatibility with your EventHawk version. Rebuild from the trusted original logs, not from an old baseline.

Next: [running analysis](17-sentinel-analysis.md).
