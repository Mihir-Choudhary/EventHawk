# Sentinel: Sigma Pre-tagging

## What it is

[Sigma](https://github.com/SigmaHQ/sigma) is an open format for detection rules. Sentinel can read a folder of Sigma rules and tag each **process creation** that a rule matches with that rule's ATT&CK techniques. The tags appear in the results (ATT&CK Tags, and Tier 4 grouped by technique) and help explain why an event stands out.

Pre-tagging is optional and covers process creation only. For Sigma rules over every event type, use [Hayabusa](10-hayabusa.md).

---

## Getting rules

No rules are bundled: supply the rules you intend to use, for example the Windows `process_creation` rules from the [SigmaHQ repository](https://github.com/SigmaHQ/sigma) (`rules/windows/process_creation/`). Keep the folder under your control and update it on purpose; a rule set that changes between the baseline and the analysis changes the tags.

**pySigma** (the library that reads the rules) is included in the installer and the portable ZIP; from source it is in `requirements.txt`. Without it, choosing a rules folder is an error ("Sigma rules were selected but cannot be applied"), never a silent skip. The rules are loaded before any log is parsed, so a problem shows at once.

---

## Using them

- **GUI**: choose the rules folder with **Browse…** on **Baseline Setup** and/or **Analysis**.
- **Command line**: `--sigma`:

```powershell
py -3.12 -m sentinel.cli build --evtx .\baseline-logs --output .\baseline-artifacts --sigma .\sigma-rules
py -3.12 -m sentinel.cli analyze --evtx .\incident-logs --baseline .\baseline-artifacts --sigma .\sigma-rules --report .\sentinel-report.json
```

Use the same rules for the build and the analysis.

---

## What is matched

pySigma reads each rule and applies its value modifiers (`contains`, `startswith`, `endswith`, `all`, `windash`, `base64`, `cased`, `re`, `cidr`, `gt` / `lt`, `fieldref`, `exists`, null, keywords). Sentinel evaluates the rule's condition (`and`, `or`, `not`, `1 of`, `all of`) against the event. An event is tagged with a rule's techniques only when the condition is **true**.

**Which rules.** Windows `process_creation` rules, on Sysmon event 1 and Security event 4688. A rule's `service` limits it to its source: `sysmon` runs only on event 1, `security` only on 4688; a rule for another service is not applied. Other rules are not applied, and are counted.

**Which fields Sentinel keeps:**

| Source | Fields |
|---|---|
| Sysmon 1 | Image, ParentImage, CommandLine, User, IntegrityLevel, Hashes, ProcessGuid, ParentProcessGuid, ProcessId, ParentProcessId |
| Security 4688 | Image / NewProcessName, ParentImage / ParentProcessName, CommandLine (when command-line auditing recorded one), SubjectUserName |

**Missing fields are unknown, not empty.** A test on a field Sentinel does not keep (ParentCommandLine, OriginalFileName, CurrentDirectory, ...) is *unknown*, and the condition is evaluated in three-valued logic: `not <unknown>` stays unknown, so a rule's `not filter` never passes for lack of data. The same holds for a field the event itself does not have: old Security 4688 events record no ParentProcessName, so a parent test on them is unknown (a field that is present but empty is a real empty value). A rule may therefore tag fewer events than the same rule in a SIEM; it never tags more.

**Security 4688's User** is the creator's account name, not Sysmon's `DOMAIN\user`: a User match there counts, a User miss is unknown. 4688 IntegrityLevel (a SID) and Hashes are unknown.

---

## What is not applied

Counted by reason, never silently dropped:

- rules pySigma cannot read, and files that are not plain YAML (refused before pySigma reads them);
- rules with no `attack.t…` technique tag;
- rules using something Sentinel does not evaluate (placeholders such as `%Var%` / `expand`, regular expressions Python cannot compile);
- rules that can never be true with the fields Sentinel keeps ("cannot match: needs fields Sentinel does not keep"), so a rule that could never tag is not reported as applied.

The counts are in the run log, the CLI summary and the JSON report's header (`sigma`): rules applied of rules read, skipped by reason, process-creation events checked and tagged.

---

## Limits

- Tags are attached to the raw events. They do **not** remove matched events from the baseline: `--sigma` does not clean an untrusted baseline.
- A tag means a rule matched; it is not a confirmed technique. Rules have false positives, and their own `falsepositives` notes say where.
- Only process creation is covered.

See also: [Sentinel overview](15-sentinel-overview.md), [running analysis](17-sentinel-analysis.md), [Hayabusa](10-hayabusa.md).
