"""System Activity and Persistence treat "WS1" and "WS1.corp.example" as one machine.

Claude audit 4: Computer Normalisation, coverage and the process index join a
machine's short name and its FQDN (host identity), but
- L2-04: System Activity grouped hosts by the raw Computer value, so one
  machine was two "computers" with contradicting timelines (public baseline
  win2022-ad);
- L4-01: Persistence was built without a host map, so one machine's items
  split across host values, and a service created under one spelling and
  changed under the other read "modified (creation not in the logs)".
Both now group by host identity (built from the events, or the window's own,
which also knows renames).

Synthetic events only.
Run: python tests/test_one_machine_two_names.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, comp, ts, rid, channel="System", provider="", data=None):
    return {"event_id": eid, "channel": channel, "provider": provider, "computer": comp, "timestamp": ts,
            "record_id": rid, "source_file": "System.evtx", "event_data": data or {}}


def main() -> int:
    from evtx_tool.analysis import system_activity as SA
    from evtx_tool.analysis import persistence as P
    KG = "Microsoft-Windows-Kernel-General"
    power = [ev(12, "WS1.corp.example", "2024-01-01T08:00:00.000000Z", 1, provider=KG,
                data={"StartTime": "2024-01-01T08:00:00.000000Z"}),
             ev(13, "WS1", "2024-01-01T18:00:00.000000Z", 2, provider=KG,
                data={"StopTime": "2024-01-01T18:00:00.000000Z"}),
             ev(12, "WS1.corp.example", "2024-01-02T08:00:00.000000Z", 3, provider=KG,
                data={"StartTime": "2024-01-02T08:00:00.000000Z"})]
    res = SA.build(power)
    check("System Activity: one computer, not two", len(res["hosts"]) == 1, res["hosts"])
    on = [r for r in res["rows"] if r["layer"] == "Power" and r["state"] == "On"]
    check("…its On period runs from the start to the shutdown (10 h)",
          any(r.get("duration") is not None and r["duration"].total_seconds() == 36000 for r in on),
          [(str(r.get("duration")), r["host"]) for r in on])

    SCM = "Service Control Manager"
    svc = [ev(7045, "ws1", "2024-01-01T09:00:00.000000Z", 10, provider=SCM,
              data={"ServiceName": "LabSvc", "ImagePath": r"C:\Lab\labsvc.exe", "ServiceType": "user mode service",
                    "StartType": "demand start", "AccountName": "LocalSystem"}),
           ev(7040, "WS1.corp.example", "2024-01-01T10:00:00.000000Z", 11, provider=SCM,
              data={"param1": "LabSvc", "param2": "demand start", "param3": "auto start", "param4": "LabSvc"})]
    r = P.build(svc)
    items = [it for it in r.items if it.name.lower() == "labsvc"]
    check("Persistence: one item for the service", len(items) == 1, [(it.host, it.status) for it in items])
    check("…its creation is in the logs (status created)", bool(items) and all(it.status == "created" for it in items),
          [it.status for it in items])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
