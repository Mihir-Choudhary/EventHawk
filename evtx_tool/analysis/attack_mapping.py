"""
MITRE ATT&CK mapping for Windows Event IDs.

Maps Event ID -> list of ATT&CK technique references.
All lookups are O(1) dict access — zero performance overhead.

enrich_with_attack(events) mutates the events list in-place,
adding an 'attack_tags' key to each event. Safe to call on large lists.
"""

from __future__ import annotations

import logging

from evtx_tool.analysis.context_rules import apply_context_rules

_log = logging.getLogger(__name__)
from evtx_tool.analysis.sigma_rules import get_sigma_tags

# ── Tactic display order ──────────────────────────────────────────────────────

TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access",
    "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]

TACTIC_COLORS = {
    "Initial Access":        "#c0392b",
    "Execution":             "#e67e22",
    "Persistence":           "#8e44ad",
    "Privilege Escalation":  "#d35400",
    "Defense Evasion":       "#16a085",
    "Credential Access":     "#2980b9",
    "Discovery":             "#27ae60",
    "Lateral Movement":      "#e74c3c",
    "Collection":            "#f39c12",
    "Command and Control":   "#1abc9c",
    "Exfiltration":          "#9b59b6",
    "Impact":                "#c0392b",
    "Reconnaissance":        "#7f8c8d",
    "Resource Development":  "#95a5a6",
}

# ── Core mapping: Event ID -> list of technique refs ─────────────────────────
# Format: {"tactic", "tid" (technique id), "name", "url"}

ATTACK_MAP: dict[int, list[dict]] = {

    # ── Initial Access ──────────────────────────────────────────────────────
    4624: [{"tactic": "Initial Access",       "tid": "T1078",     "name": "Valid Accounts"}],
    4648: [{"tactic": "Initial Access",       "tid": "T1078",     "name": "Valid Accounts"},
           {"tactic": "Lateral Movement",     "tid": "T1550.002", "name": "Pass the Hash"}],

    # ── Execution ───────────────────────────────────────────────────────────
    4688: [{"tactic": "Execution",            "tid": "T1059",     "name": "Command and Scripting Interpreter"}],
    4104: [{"tactic": "Execution",            "tid": "T1059.001", "name": "PowerShell"}],
    4698: [{"tactic": "Execution",            "tid": "T1053.005", "name": "Scheduled Task/Job: Scheduled Task"}],
    4702: [{"tactic": "Execution",            "tid": "T1053.005", "name": "Scheduled Task/Job: Scheduled Task"}],

    # ── Persistence ─────────────────────────────────────────────────────────
    4697: [{"tactic": "Persistence",          "tid": "T1543.003", "name": "Create or Modify System Process: Windows Service"}],
    7045: [{"tactic": "Persistence",          "tid": "T1543.003", "name": "Create or Modify System Process: Windows Service"}],
    4720: [{"tactic": "Persistence",          "tid": "T1136.001", "name": "Create Account: Local Account"}],
    4722: [{"tactic": "Persistence",          "tid": "T1078",     "name": "Valid Accounts"}],
    4723: [{"tactic": "Persistence",          "tid": "T1098",     "name": "Account Manipulation"}],
    4724: [{"tactic": "Persistence",          "tid": "T1098",     "name": "Account Manipulation"}],
    4725: [{"tactic": "Defense Evasion",      "tid": "T1078",     "name": "Valid Accounts"}],
    4728: [{"tactic": "Persistence",          "tid": "T1098.007", "name": "Account Manipulation: Additional Local or Domain Groups"}],
    4732: [{"tactic": "Persistence",          "tid": "T1098.007", "name": "Account Manipulation: Additional Local or Domain Groups"}],
    4756: [{"tactic": "Persistence",          "tid": "T1098.007", "name": "Account Manipulation: Additional Local or Domain Groups"}],
    4776: [{"tactic": "Credential Access",    "tid": "T1550.002", "name": "Use Alternate Authentication Material: Pass the Hash"}],

    # ── Privilege Escalation ────────────────────────────────────────────────
    4672: [{"tactic": "Privilege Escalation", "tid": "T1134",     "name": "Access Token Manipulation"}],
    4673: [{"tactic": "Privilege Escalation", "tid": "T1134",     "name": "Access Token Manipulation"}],
    4674: [{"tactic": "Privilege Escalation", "tid": "T1134",     "name": "Access Token Manipulation"}],
    4611: [{"tactic": "Privilege Escalation", "tid": "T1134.002", "name": "Access Token Manipulation: Create Process with Token"}],

    # ── Defense Evasion ─────────────────────────────────────────────────────
    1102: [{"tactic": "Defense Evasion",      "tid": "T1070.001", "name": "Indicator Removal: Clear Windows Event Logs"}],
    # System 104: a log other than Security was cleared (Gemini audit 4, GEM4-11).
    104:  [{"tactic": "Defense Evasion",      "tid": "T1070.001", "name": "Indicator Removal: Clear Windows Event Logs"}],
    517:  [{"tactic": "Defense Evasion",      "tid": "T1070.001", "name": "Indicator Removal: Clear Windows Event Logs"}],
    4719: [{"tactic": "Defense Evasion",      "tid": "T1562.002", "name": "Impair Defenses: Disable Windows Event Logging"}],
    4946: [{"tactic": "Defense Evasion",      "tid": "T1562.004", "name": "Impair Defenses: Disable or Modify System Firewall"}],
    4947: [{"tactic": "Defense Evasion",      "tid": "T1562.004", "name": "Impair Defenses: Disable or Modify System Firewall"}],
    4948: [{"tactic": "Defense Evasion",      "tid": "T1562.004", "name": "Impair Defenses: Disable or Modify System Firewall"}],
    7040: [{"tactic": "Defense Evasion",      "tid": "T1562.001", "name": "Impair Defenses: Disable or Modify Tools"}],
    4735: [{"tactic": "Defense Evasion",      "tid": "T1078.002", "name": "Valid Accounts: Domain Accounts"}],
    4737: [{"tactic": "Defense Evasion",      "tid": "T1078.002", "name": "Valid Accounts: Domain Accounts"}],

    # ── Credential Access ───────────────────────────────────────────────────
    4625: [{"tactic": "Credential Access",    "tid": "T1110",     "name": "Brute Force"}],
    4740: [{"tactic": "Credential Access",    "tid": "T1110.001", "name": "Brute Force: Password Guessing"}],
    4771: [{"tactic": "Credential Access",    "tid": "T1110",     "name": "Brute Force (Kerberos pre-auth)"}],
    4768: [{"tactic": "Credential Access",    "tid": "T1558",     "name": "Steal or Forge Kerberos Tickets"}],
    4769: [{"tactic": "Credential Access",    "tid": "T1558.003", "name": "Steal or Forge Kerberos Tickets: Kerberoasting"}],
    4777: [{"tactic": "Credential Access",    "tid": "T1110",     "name": "Brute Force (NTLM validation fail)"}],

    # ── Discovery ───────────────────────────────────────────────────────────
    4798: [{"tactic": "Discovery",            "tid": "T1069.001", "name": "Permission Groups Discovery: Local Groups"}],
    4799: [{"tactic": "Discovery",            "tid": "T1069.001", "name": "Permission Groups Discovery: Local Groups"}],
    4662: [{"tactic": "Discovery",            "tid": "T1087.002", "name": "Account Discovery: Domain Account"}],
    4663: [{"tactic": "Discovery",            "tid": "T1083",     "name": "File and Directory Discovery"}],

    # ── Lateral Movement ────────────────────────────────────────────────────
    5140: [{"tactic": "Lateral Movement",     "tid": "T1039",     "name": "Data from Network Shared Drive"}],
    5141: [{"tactic": "Lateral Movement",     "tid": "T1570",     "name": "Lateral Tool Transfer"}],
    5142: [{"tactic": "Lateral Movement",     "tid": "T1570",     "name": "Lateral Tool Transfer"}],
    5143: [{"tactic": "Lateral Movement",     "tid": "T1021.002", "name": "Remote Services: SMB/Windows Admin Shares"}],
    5144: [{"tactic": "Lateral Movement",     "tid": "T1021.002", "name": "Remote Services: SMB/Windows Admin Shares"}],
    5145: [{"tactic": "Lateral Movement",     "tid": "T1021.002", "name": "Remote Services: SMB/Windows Admin Shares"}],

    # ── Collection ──────────────────────────────────────────────────────────
    4656: [{"tactic": "Collection",           "tid": "T1005",     "name": "Data from Local System"}],
    4660: [{"tactic": "Collection",           "tid": "T1485",     "name": "Data Destruction"}],

    # ── Impact ──────────────────────────────────────────────────────────────

    # ── Sysmon events (channel: Microsoft-Windows-Sysmon) ──────────────────
    # EventID 1  in Sysmon = Process Create
    1:    [{"tactic": "Execution",            "tid": "T1059",     "name": "Command and Scripting Interpreter (Sysmon Process Create)"}],
    # EventID 3  = Network connection
    3:    [{"tactic": "Command and Control",  "tid": "T1071",     "name": "Application Layer Protocol (Sysmon Network)"}],
    # EventID 7  = Image loaded
    7:    [{"tactic": "Defense Evasion",      "tid": "T1055.001", "name": "Process Injection: DLL Injection (Sysmon Image Load)"}],
    # EventID 8  = CreateRemoteThread
    8:    [{"tactic": "Privilege Escalation", "tid": "T1055",     "name": "Process Injection: CreateRemoteThread (Sysmon)"}],
    # EventID 10 = ProcessAccess (LSASS)
    10:   [{"tactic": "Credential Access",   "tid": "T1003.001", "name": "OS Credential Dumping: LSASS Memory (Sysmon ProcessAccess)"}],
    # EventID 11 = FileCreate
    11:   [{"tactic": "Persistence",          "tid": "T1547",     "name": "Boot or Logon Autostart Execution (Sysmon FileCreate)"}],
    # EventID 13 = RegistryValueSet
    13:   [{"tactic": "Persistence",          "tid": "T1112",     "name": "Modify Registry (Sysmon)"}],
    # EventID 15 = FileCreateStreamHash
    15:   [{"tactic": "Defense Evasion",      "tid": "T1553",     "name": "Subvert Trust Controls (Sysmon ADS)"}],
    # EventID 22 = DNSEvent
    22:   [{"tactic": "Command and Control",  "tid": "T1071.004", "name": "Application Layer Protocol: DNS (Sysmon)"}],
    # EventID 23 = FileDelete
    23:   [{"tactic": "Defense Evasion",      "tid": "T1070.004", "name": "Indicator Removal: File Deletion (Sysmon)"}],
    # EventID 25 = ProcessTampering
    25:   [{"tactic": "Defense Evasion",      "tid": "T1055",     "name": "Process Injection: Process Tampering (Sysmon)"}],
    # Untagged before (Gemini audit 4, GEM4-54): 469 such Sysmon events and
    # 1,360 PowerShell 4103 on the attack samples had no ATT&CK tag.
    # EventID 2  = File creation time changed
    2:    [{"tactic": "Defense Evasion",      "tid": "T1070.006", "name": "Indicator Removal: Timestomp (Sysmon)"}],
    # EventID 6  = Driver loaded (mostly routine: low confidence)
    6:    [{"tactic": "Defense Evasion",      "tid": "T1014",     "name": "Rootkit: Driver Loaded (Sysmon)"}],
    # EventID 12 / 14 = Registry key created or deleted / renamed (as 13)
    12:   [{"tactic": "Persistence",          "tid": "T1112",     "name": "Modify Registry (Sysmon)"}],
    14:   [{"tactic": "Persistence",          "tid": "T1112",     "name": "Modify Registry (Sysmon)"}],
    # EventID 17 / 18 = Named pipe created / connected (mostly routine: low)
    17:   [{"tactic": "Execution",            "tid": "T1559",     "name": "Inter-Process Communication: Named Pipe (Sysmon)"}],
    18:   [{"tactic": "Execution",            "tid": "T1559",     "name": "Inter-Process Communication: Named Pipe (Sysmon)"}],
    # EventID 19 / 20 / 21 = WMI event filter / consumer / binding
    19:   [{"tactic": "Persistence",          "tid": "T1546.003", "name": "Event Triggered Execution: WMI Event Subscription (Sysmon)"}],
    20:   [{"tactic": "Persistence",          "tid": "T1546.003", "name": "Event Triggered Execution: WMI Event Subscription (Sysmon)"}],
    21:   [{"tactic": "Persistence",          "tid": "T1546.003", "name": "Event Triggered Execution: WMI Event Subscription (Sysmon)"}],
    # PowerShell module logging (as 4104)
    4103: [{"tactic": "Execution",            "tid": "T1059.001", "name": "PowerShell (Module Logging)"}],
}

# Sysmon EventIDs that need special handling (shared IDs with Security log)
_SYSMON_PROVIDER = "microsoft-windows-sysmon"

# ── Public API ────────────────────────────────────────────────────────────────

def provider_defines(event_id: int, provider: str = "") -> bool:
    """Whether *provider* is the one that defines what *event_id* means.

    Low-numbered Sysmon IDs (1-25) clash with Security IDs: only Sysmon's
    count.  The other IDs mean what the map says only from the provider that
    defines them: a 1102 from the RDP client log is not "audit log cleared",
    a 7045 from an application is not a new service (Gemini audit 7-05).  An
    event with no provider is not filtered (it cannot be told apart).  Used
    for the sigma tags too (Claude audit 4, L5-10: 38 real EventSystem 4625
    events were tagged "Brute Force").
    """
    try:
        event_id = int(event_id)
    except (TypeError, ValueError):
        return False
    p = (provider or "").lower()
    if event_id <= 25:
        return _SYSMON_PROVIDER in p
    if p:
        scope = _EID_PROVIDER.get(event_id)
        if scope is None and 4600 <= event_id <= 4999:
            scope = ("security-auditing",)
        if scope is not None and not any(s in p for s in scope):
            return False
    return True


def get_attack_tags(event_id: int, provider: str = "") -> list[dict]:
    """Return ATT&CK tags for a given event_id. Returns empty list if unmapped."""
    if not provider_defines(event_id, provider):
        return []
    return ATTACK_MAP.get(event_id, [])


# Providers that define the mapped Event IDs outside the Security range.
_EID_PROVIDER: dict[int, tuple] = {
    1102: ("eventlog",),                      # Security log cleared
    104:  ("eventlog",),                      # another log cleared (System channel)
    517:  ("security",),                      # legacy (pre-Vista) Security log cleared
    7045: ("service control manager",),
    7040: ("service control manager",),
    4104: ("powershell",),                    # Windows PowerShell and PowerShell 7
    4103: ("powershell",),                    # module logging (GEM4-54)
    # 7034 / 7035 / 7036 (crash, control sent, state change) are routine
    # service traffic, not techniques: untagged (Claude audit 4, L5-12: 7036
    # was 90 % of "Discovery" on the attack samples).
    7034: ("service control manager",),
    7035: ("service control manager",),
    7036: ("service control manager",),
    # File-share audit events (Security log, outside 4600-4999) (L5-10).
    **{_e: ("security-auditing",) for _e in range(5140, 5146)},
}


def enrich_with_attack(events: list[dict]) -> None:
    """
    Add 'attack_tags' key to each event in-place.
    Returns nothing — mutates the list.
    O(n) — pure dict lookups, no I/O.
    """
    for ev in events:
        ev["attack_tags"] = get_attack_tags(
            ev.get("event_id", 0),
            ev.get("provider", ""),
        )


def enrich_and_summarize(events: list[dict]) -> dict:
    """
    Enrich events with ATT&CK tags AND build the summary in a single O(n) pass.

    FINDING-16: replaces the old two-call pattern in ParseWorker:
      enrich_with_attack(events)        # pass 1
      attack_summary = build_attack_summary(events)  # pass 2
    with one pass that does both simultaneously.

    Returns the same dict shape as build_attack_summary().
    """
    acc = TagSummary()
    failed = 0

    for ev in events:
        # Sigma rules take precedence for covered event IDs (field-level conditions).
        # Falls back to the static ATTACK_MAP for uncovered event IDs.
        defines = provider_defines(ev.get("event_id", 0), ev.get("provider", ""))
        sigma_result = get_sigma_tags(ev) if defines else []
        if sigma_result is not None:
            tags = sigma_result
        else:
            tags = get_attack_tags(ev.get("event_id", 0), ev.get("provider", ""))
        ev["attack_tags"] = tags
        # Context rules (lineage, entropy, confidence) only where the provider
        # defines the Event ID: an application's EID 1 or 4688 was tagged
        # T1566 / T1027 (Gemini audit 4, GEM4-53; validation pass).  One event
        # the rules cannot read no longer ends the pass for every later event
        # (VAL4-03: all later events had no tags, and nothing said so).
        if defines:
            try:
                apply_context_rules(ev)
            except Exception:                                   # noqa: BLE001
                failed += 1
                _log.warning("ATT&CK context rules failed on one event", exc_info=failed == 1)
        acc.add(ev["attack_tags"])       # re-read — context may have modified it

    out = acc.result()
    if failed:
        out["context_rule_failures"] = failed
    return out


def build_attack_summary(events: list[dict]) -> dict:
    """
    Summarise ATT&CK coverage across all events.

    Returns:
        {
          "by_tactic":     {tactic: count},
          "by_technique":  {tid: {"name", "tactic", "count"}},
          "total_tagged":  int,
        }
    """
    acc = TagSummary()
    for ev in events:
        acc.add(ev.get("attack_tags") or get_attack_tags(
            ev.get("event_id", 0), ev.get("provider", "")
        ))
    return acc.result()


class TagSummary:
    """Counts EVENTS per tactic and technique (Claude audit 4, L5-11).

    It counted tags: an event with two Execution techniques counted twice
    (13,517 shown, 13,337 events).  A technique was stored under the tactic
    of its first event only, so the same ID under another tactic left that
    row without a technique; now ``tactics`` holds the events per tactic
    and ``tactic`` is the one with the most.  The name was the first
    event's ("... (entropy 5.28)" for every T1027): it is now the name the
    events share.
    """

    def __init__(self) -> None:
        self.by_tactic: dict[str, int] = {}
        self._tech: dict[str, dict] = {}
        self.total_tagged = 0

    def add(self, tags) -> None:
        if not tags:
            return
        self.total_tagged += 1
        tactics, pairs = set(), set()
        for tag in tags:
            tactic = tag.get("tactic", "") or ""
            tid = tag.get("tid", "") or ""
            name = tag.get("name", "") or tag.get("technique_name", "") or tid
            if tactic:
                tactics.add(tactic)
            if tid:
                t = self._tech.setdefault(tid, {"names": {}, "tactics": {}, "count": 0})
                if (tid, None) not in pairs:
                    t["count"] += 1
                    t["names"][name] = t["names"].get(name, 0) + 1
                    pairs.add((tid, None))
                if tactic and (tid, tactic) not in pairs:
                    t["tactics"][tactic] = t["tactics"].get(tactic, 0) + 1
                    pairs.add((tid, tactic))
        for tactic in tactics:
            self.by_tactic[tactic] = self.by_tactic.get(tactic, 0) + 1

    @staticmethod
    def _name(names: dict) -> str:
        if len(names) == 1:
            return next(iter(names))
        import re as _re
        bases = {_re.sub(r"\s*\([^)]*\)\s*$", "", n).split(":")[0].strip() for n in names}
        if len(bases) == 1:
            return bases.pop()
        return max(names.items(), key=lambda kv: kv[1])[0]

    def result(self) -> dict:
        by_technique = {}
        for tid, t in self._tech.items():
            tac = t["tactics"]
            by_technique[tid] = {
                "name": self._name(t["names"]),
                "tactic": max(tac.items(), key=lambda kv: kv[1])[0] if tac else "",
                "tactics": dict(tac),
                "count": t["count"],
            }
        return {"by_tactic": dict(self.by_tactic), "by_technique": by_technique,
                "total_tagged": self.total_tagged}
