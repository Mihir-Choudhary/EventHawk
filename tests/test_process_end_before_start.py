"""A process whose logged end is earlier than its start has no lifetime, not a negative one.

Claude audit 4, L3-01 (High): on a public baseline 20 Sysmon processes have an
end (Sysmon 5, same ProcessGuid) stamped before their start -- the machine's
clock was changed.  The Process Dossier showed a lifetime such as
"-1 day, 15:20:07.988000" with no warning, and the process's PID window was
empty, so events of that PID found no process.  The end event is still kept
(it is evidence), but it no longer bounds the lifetime: Lifetime reads
Unavailable with the reason, and the PID window stays open.

Synthetic events only.
Run: python tests/test_process_end_before_start.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
S = "Microsoft-Windows-Sysmon/Operational"
G = "aaaa0001-0000-0000-0000-000000000001"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, rid, **data):
    return {"event_id": eid, "channel": S, "provider": "Microsoft-Windows-Sysmon", "computer": "WS1",
            "timestamp": ts, "record_id": rid, "source_file": "Sysmon.evtx", "event_data": data}


def main() -> int:
    from evtx_tool.analysis.process_index import build, duration_text
    start = ev(1, "2024-01-01T12:00:00.000000Z", 1, ProcessGuid="{" + G + "}", ProcessId="4321",
               Image=r"C:\Tools\tool.exe", ParentProcessGuid="{bbbb0001-0000-0000-0000-000000000001}",
               ParentImage=r"C:\Windows\explorer.exe", CommandLine="tool.exe")
    end = ev(5, "2024-01-01T08:30:00.000000Z", 2, ProcessGuid="{" + G + "}", ProcessId="4321",
             Image=r"C:\Tools\tool.exe")
    idx = build([start, end])
    node = next((n for n in idx.nodes.values() if str(getattr(n, "image", "")).lower().endswith("tool.exe")), None)
    check("the process is indexed", node is not None)
    if node is None:
        return 1
    txt = duration_text(node)
    check("its lifetime is not a negative duration", not txt.startswith("-") and "day" not in txt, txt)
    check("…it says Unavailable and why", txt.startswith("Unavailable") and "before" in txt, txt)
    check("the end event is still kept as evidence", node.end_ev is end or end in getattr(node, "end_corroboration", []))
    alive = idx.alive(node.host, node.pid, "2024-01-01T12:30:00.000000Z")
    check("events of its PID after the start still find it", node in alive, f"{len(alive)} alive")

    # A normal end after the start: unchanged.
    end_ok = dict(end, timestamp="2024-01-01T12:10:00.000000Z", record_id=3)
    idx2 = build([start, end_ok])
    n2 = next(n for n in idx2.nodes.values() if str(n.image).lower().endswith("tool.exe"))
    check("an end after the start still gives the lifetime", duration_text(n2) == "0:10:00", duration_text(n2))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
