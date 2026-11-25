"""Every Security log clear is reported; audit-policy changes are not all critical.

Claude audit 4:
- L5-01 (High): the log-clearing rule fired only when the same computer had
  Security events in the 30 minutes before the clear.  A cleared log begins
  with the clear, so 56 of 69 real 1102 events in the public attack samples
  gave no chain at all.  Every 1102 / 517 is now a critical chain, with the
  prior Security activity when there is any.
- L5-02 (Medium): every 4719 (audit policy changed) was its own CRITICAL
  chain; baselines' only critical chains were routine policy changes, and a
  burst of ten gave ten.  4719 is now Medium, one chain per host per burst
  (changes less than 10 minutes apart).

Synthetic events only.
Run: python tests/test_log_clearing_rule.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
RULE = "Log Clearing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, rid, comp="WS1", provider="Microsoft-Windows-Eventlog", sf="Security.evtx", data=None):
    return {"event_id": eid, "channel": "Security", "provider": provider, "computer": comp, "timestamp": ts,
            "record_id": rid, "source_file": sf, "event_data": data or {}}


def chains(evs):
    from evtx_tool.analysis.correlator import correlate
    return [c for c in correlate(evs) if c["rule_name"].startswith(RULE)]


def main() -> int:
    lone = [ev(1102, "2024-01-01T10:00:00.000000Z", 1, data={"SubjectUserName": "admin"})]
    ch = chains(lone)
    check("a lone 1102 (the log begins with the clear) is reported", len(ch) == 1, str(len(ch)))
    check("…as critical", bool(ch) and ch[0]["severity"] == "critical", ch[0]["severity"] if ch else "")
    check("…and its description says there was no earlier activity",
          bool(ch) and "no earlier" in ch[0]["description"].lower(), ch[0]["description"][:120] if ch else "")

    with_prior = [ev(4624, "2024-01-01T09:50:00.000000Z", 1, provider="Microsoft-Windows-Security-Auditing",
                     data={"LogonType": "2", "TargetUserName": "admin"}),
                  ev(1102, "2024-01-01T10:00:00.000000Z", 2)]
    ch = chains(with_prior)
    check("a 1102 after other activity still lists that activity",
          len(ch) == 1 and len(ch[0]["events"]) == 2, [len(c["events"]) for c in ch])

    SA = "Microsoft-Windows-Security-Auditing"
    burst = [ev(4624, "2024-01-01T09:59:00.000000Z", 1, provider=SA, data={"LogonType": "2"})] + [
        ev(4719, f"2024-01-01T10:00:{i:02d}.000000Z", 10 + i, provider=SA) for i in range(10)]
    ch = chains(burst)
    check("a burst of ten 4719 on one host is one chain", len(ch) == 1, str(len(ch)))
    check("…of Medium severity, not critical", bool(ch) and ch[0]["severity"] == "medium",
          ch[0]["severity"] if ch else "")
    check("…holding all ten changes", bool(ch) and sum(1 for e in ch[0]["events"] if e["event_id"] == 4719) == 10,
          [e["event_id"] for e in ch[0]["events"]][:12] if ch else "")
    later = burst + [ev(4624, "2024-01-01T10:59:00.000000Z", 29, provider=SA, data={"LogonType": "2"}),
                     ev(4719, "2024-01-01T11:00:00.000000Z", 30, provider=SA)]
    check("a change an hour later is its own chain", len(chains(later)) == 2, str(len(chains(later))))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
