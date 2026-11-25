"""Hayabusa detections from staged copies name the analyst's input files, not the deleted copies.

Codex audit 4, C8-02 (Medium): inputs that need staging are copied to a
temporary folder for Hayabusa.  Only the chain's own source_file was mapped
back, but the path is on each chain event, so 0 of 2 detection events named
an input and 0 of 2 paths existed after the temporary folder was removed.
Each event is now mapped back too (the staged path is kept separately).

Synthetic Hayabusa-shaped output only.
Run: python tests/test_hayabusa_staged_event_sources.py
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.hayabusa_runner import parse_hayabusa_jsonl, remap_staged_sources
    tmp = tempfile.mkdtemp(prefix="eh_hay_")
    staged = os.path.join(tmp, "stage")
    os.makedirs(staged)
    p = os.path.join(tmp, "out.jsonl")
    with open(p, "w", encoding="utf-8") as fh:
        for i, name in enumerate(("Security.evtx", "System.evtx")):
            fh.write(json.dumps({"Timestamp": f"2024-01-01 00:00:0{i}.000 +00:00", "RuleTitle": "Synthetic rule",
                                 "Level": "med", "Computer": "H", "Channel": "Security", "EventID": 4624,
                                 "RecordID": i + 1, "SourceFile": os.path.join(staged, name),
                                 "Details": "synthetic"}) + "\n")
    dets = parse_hayabusa_jsonl(p, problems=[])
    originals = {"security.evtx": r"C:\case\in\Security.evtx", "system.evtx": r"C:\case\in\System.evtx"}
    remap_staged_sources(dets, originals)
    evs = [e for d in dets for e in (d.get("events") or [])]
    check("the detections have events", len(evs) == 2, len(evs))
    srcs = sorted(e.get("source_file") for e in evs)
    check("every event names the analyst's input file", srcs == sorted(originals.values()), srcs)
    check("…and keeps the staged path separately", all(str(e.get("staged_source_file", "")).startswith(staged)
                                                       for e in evs), [e.get("staged_source_file") for e in evs])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
