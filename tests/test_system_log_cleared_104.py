"""Clearing a log other than Security (System event 104) is reported and mapped.

Gemini audit 4, GEM4-11 (confirmed by Claude in the code): the log-clearing
rule read Security 1102 / 517 only, and ATT&CK had no 104, so clearing the
System, Application or an operational log raised nothing.  The same ID from
another provider is not a clear.

Synthetic events only.
Run: python tests/test_system_log_cleared_104.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.attack_mapping import enrich_and_summarize
    from evtx_tool.analysis.correlator import correlate
    clr = {"event_id": 104, "provider": "Microsoft-Windows-Eventlog", "channel": "System", "computer": "WS1",
           "timestamp": "2024-01-01T10:00:00Z", "record_id": 1, "source_file": "System.evtx",
           "event_data": {"SubjectUserName": "admin", "Channel": "Application"}}
    other = dict(clr, provider="Example-Provider", record_id=2, event_data={})
    ch = [c for c in correlate([clr, other]) if "Log Clearing" in c["rule_name"]]
    check("a System 104 clear is a critical chain", len(ch) == 1 and ch[0]["severity"] == "critical",
          [(c["severity"], c["description"][:60]) for c in ch])
    check("…naming the log that was cleared", bool(ch) and "Application" in ch[0]["description"],
          ch[0]["description"] if ch else "")
    enrich_and_summarize([clr, other])
    check("104 from Eventlog maps to T1070.001", [t["tid"] for t in clr["attack_tags"]] == ["T1070.001"],
          clr["attack_tags"])
    check("104 from another provider does not", not other.get("attack_tags"), other.get("attack_tags"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
