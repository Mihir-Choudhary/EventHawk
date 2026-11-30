"""Routine service state changes are not ATT&CK techniques.

Claude audit 4, L5-12 (Low): 7036 (a service entered a state) was tagged
"Discovery: System Information Discovery" -- 4,630 of the 5,138 Discovery
events on the attack samples (90 %); 7035 (a control sent) was "System
Shutdown/Reboot" and 7034 (a service crashed) "Service Stop".  None of them
says a technique was used.  They stay in the events, untagged.

Synthetic events only.
Run: python tests/test_attack_service_state_untagged.py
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
    for eid in (7034, 7035, 7036):
        ev = {"event_id": eid, "provider": "Service Control Manager", "channel": "System", "computer": "H",
              "timestamp": "2024-01-01T00:00:00Z", "record_id": 1, "event_data": {"param1": "Example"}}
        enrich_and_summarize([ev])
        check(f"{eid} is not tagged", not ev.get("attack_tags"), ev.get("attack_tags"))
    ev = {"event_id": 7045, "provider": "Service Control Manager", "channel": "System", "computer": "H",
          "timestamp": "2024-01-01T00:00:00Z", "record_id": 2,
          "event_data": {"ServiceName": "x", "ImagePath": r"C:\x.exe"}}
    enrich_and_summarize([ev])
    check("a new service (7045) is still tagged", bool(ev.get("attack_tags")), ev.get("attack_tags"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
