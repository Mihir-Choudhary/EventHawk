"""Network Provenance: an all-zero ProcessGuid is no GUID; PID links are labelled inferred.

Gemini audit 4 (reproduced by Claude):
  GEM4-67: Sysmon 22 / 3 with the null GUID {00000000-...} attributed to a
           process by PID and time were labelled "same-process" (proved by
           GUID) instead of "same-process-inferred": the null GUID read as a GUID.
  GEM4-65: with no process start in the logs and null GUIDs on both, a lookup
           and a connection of the same PID on the same host were
           "process-unknown"; they are "same-process-inferred" (matched by PID).

Synthetic events.  Run: python tests/test_netprov_null_guid.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SYS = "Microsoft-Windows-Sysmon"
NULL = "{00000000-0000-0000-0000-000000000000}"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sy(eid, s, rid, **ed):
    return {"event_id": eid, "channel": "Microsoft-Windows-Sysmon/Operational", "provider": SYS, "computer": "H",
            "timestamp": f"2024-01-01T10:00:{s:02d}.000000Z", "record_id": rid, "source_file": "y.evtx",
            "event_data": ed}


def kinds(evs, with_start, no_index=False):
    from evtx_tool.analysis import process_index as P
    from evtx_tool.analysis.net_provenance import build
    idx = None if no_index else P.build(evs)
    res = build(idx, evs)
    rows = res.rows if hasattr(res, "rows") else res.get("rows", [])
    return sorted({str(getattr(r, "match", "")) for r in rows})


def main() -> int:
    q = sy(22, 2, 2, ProcessGuid=NULL, ProcessId="900", QueryName="example-synth.test",
           QueryResults="198.51.100.77;", Image="C:\\x\\a.exe")
    c = sy(3, 3, 3, ProcessGuid=NULL, ProcessId="900", DestinationIp="198.51.100.77", DestinationPort="443",
           Initiated="true", Image="C:\\x\\a.exe")
    start = sy(1, 1, 1, ProcessGuid="{11111111-1111-1111-1111-111111111111}", ProcessId="900", Image="C:\\x\\a.exe")
    k = kinds([start, q, c], True)
    check("GEM4-67: null GUIDs matched by PID to a start: same-process-inferred", "same-process-inferred" in k
          and "same-process" not in k, k)
    k = kinds([q, c], False)
    check("GEM4-65: no start, same PID: same-process-inferred, not process-unknown",
          "same-process-inferred" in k and "process-unknown" not in k, k)
    c2 = dict(c, record_id=4, event_data=dict(c["event_data"], ProcessId="901"))
    k = kinds([q, c2], False)
    check("GEM4-65: no start, different PIDs: still process-unknown", "process-unknown" in k, k)
    # Gemini audit 5, GEM5-08: one PID, two different (non-null) ProcessGuids,
    # no start in the logs: two processes, not "same-process-inferred".  With
    # the process index each GUID is a node and this already held; without
    # one (no index) the PID rule linked them.
    G1, G2 = "{11111111-0000-0000-0000-000000000001}", "{22222222-0000-0000-0000-000000000002}"
    qg = dict(q, record_id=5, event_data=dict(q["event_data"], ProcessGuid=G1, Image=r"C:\x\curl.exe"))
    cg = dict(c, record_id=6, event_data=dict(c["event_data"], ProcessGuid=G2, Image=r"C:\x\svchost.exe"))
    for no_index in (False, True):
        k = kinds([qg, cg], False, no_index)
        check(f"GEM5-08: no start, one PID, different GUIDs{' (no process index)' if no_index else ''}: "
              "other-process, not same-process-inferred", "other-process" in k and "same-process-inferred" not in k, k)
    cs = dict(cg, event_data=dict(cg["event_data"], ProcessGuid=G1, Image=r"C:\x\curl.exe"))
    k = kinds([qg, cs], False)
    check("GEM5-08 control: no start, one PID, the same GUID: still linked", "process-unknown" not in k
          and "other-process" not in k, k)
    ok = sum(1 for _, c3 in CHECKS if c3)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
