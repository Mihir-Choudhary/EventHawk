"""PowerShell events with no session keep their host and source file in the exports.

Codex audit 4, C8-03 (Medium): two 4103 events from two hosts and two files,
same PID, time, record ID and command, were kept as two unsessioned events,
but the JSON export gave 2 events with 1 distinct value, 0 with a computer
and 0 with a source; the workbook 2 rows with 1 distinct row.  On the real
two-file extraction 0 of 79 orphan events carried a computer or source.
Every exported event now has its computer and source file.

Synthetic records only.
Run: python tests/test_ps_orphan_host_source.py
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
OP = "Microsoft-Windows-PowerShell/Operational"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def rec(host, src):
    ts = "2024-01-01T10:00:00.000000Z"
    ctx = ("        Severity = Informational\r\n        Host Name = ConsoleHost\r\n"
           "        Host ID = \r\n        Command Name = Get-Date\r\n        Command Type = Cmdlet\r\n")
    data = {"Event": {
        "System": {"Channel": OP, "EventID": 4103, "Computer": host, "Level": 4, "EventRecordID": 7,
                   "Execution": {"#attributes": {"ProcessID": 4242, "ThreadID": 1}},
                   "TimeCreated": {"#attributes": {"SystemTime": ts}}},
        "EventData": {"ContextInfo": ctx, "UserData": "", "Payload": "CommandInvocation(Get-Date)"}}}
    return {"event_record_id": 7, "timestamp": ts, "data": json.dumps(data), "_source_file": src}


def main() -> int:
    from evtx_tool.analysis.ps_extractor.extractor import PSExtractor
    out = tempfile.mkdtemp(prefix="eh_psorph_")
    srcs = (r"C:\case\HostA-PowerShell.evtx", r"C:\case\HostB-PowerShell.evtx")
    PSExtractor([rec("HOSTA", srcs[0]), rec("HOSTB", srcs[1])], out, list(srcs)).run()
    with open(os.path.join(out, "ps_extraction.json"), encoding="utf-8") as fh:
        js = json.load(fh)
    evs = list(js.get("unsessioned_events") or js.get("unsessioned") or [])
    if not evs:
        for s in js.get("sessions") or []:
            evs += s.get("events") or []
    check("two events are exported", len(evs) == 2, len(evs))
    check("each names its computer", sorted(e.get("computer", "") for e in evs) == ["HOSTA", "HOSTB"],
          [e.get("computer") for e in evs])
    check("each names its source file", sorted(e.get("source_file", "") for e in evs) == sorted(srcs),
          [e.get("source_file") for e in evs])
    check("the two exported events differ", len({json.dumps(e, sort_keys=True) for e in evs}) == 2)
    xl = os.path.join(out, "ps_timeline.xlsx")
    if os.path.exists(xl):
        from openpyxl import load_workbook
        ws = load_workbook(xl).active
        rows = [tuple(c.value for c in r) for r in ws.iter_rows(min_row=2)]
        hdr = [c.value for c in ws[1]]
        check("the workbook has computer and source columns", "computer" in hdr and "source_file" in hdr, hdr)
        check("…and two distinct rows", len(set(rows)) == 2, len(set(rows)))
    shutil.rmtree(out, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
