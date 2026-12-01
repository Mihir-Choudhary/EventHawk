"""Persistence shows and exports the Computer as recorded, not the folded key.

Claude audit 4, L4-06 (reproduced): the Host column, the detail and the
export carried the case-folded key ("ws-mixed.corp", trailing dot removed)
while the grid and every other export quote the recorded value.  The item
keeps the key for grouping and shows the recorded value.

Synthetic event.  Run: python tests/test_persistence_host_as_recorded.py
"""
import csv
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.persistence import build
    from evtx_tool.output.persistence_export import export
    B = chr(92)
    ev = {"event_id": 7045, "provider": "Service Control Manager", "channel": "System", "computer": "WS-Mixed.Corp.",
          "timestamp": "2026-01-01T10:00:00.000000Z", "record_id": 1, "source_file": "System.evtx",
          "event_data": {"ServiceName": "SynthSvc", "ImagePath": "C:" + B + "x" + B + "svc.exe",
                         "ServiceType": "user mode service", "StartType": "auto start", "AccountName": "LocalSystem"}}
    res = build([ev])
    it = res.items[0] if res.items else None
    check("one item (not vacuous)", it is not None, len(res.items))
    check("its shown host is the recorded Computer", it is not None and it.host_shown == "WS-Mixed.Corp.",
          getattr(it, "host_shown", None))
    p = os.path.join(tempfile.mkdtemp(prefix="eh_perhost_"), "p.csv")
    export(res, [], p, "csv")
    body = open(p, encoding="utf-8-sig").read()
    check("the export quotes the recorded Computer", "WS-Mixed.Corp." in body and "ws-mixed.corp," not in body)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
