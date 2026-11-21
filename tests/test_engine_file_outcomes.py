"""Normal mode keeps an outcome per input file, for data coverage (2.0 plan, Task 2).

Coverage must list a file that loaded zero events or failed, in both modes;
Juggernaut already keeps per-file parse stats, Normal mode kept only warning
strings.  The engine now records, per file: path, size, records read, records
skipped, cut short (stream error), and the error.  Synthetic files only: an
EVTX with one empty chunk (Windows' never-written log) and a non-EVTX file.

Run: python tests/test_engine_file_outcomes.py
"""
import os
import shutil
import sys
import tempfile
import multiprocessing as mp

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from test_empty_evtx import make_evtx, _U64_SENTINEL as S
    from evtx_tool.core.engine import ProcessingEngine
    tmp = tempfile.mkdtemp(prefix="fileout_")
    try:
        empty = make_evtx(os.path.join(tmp, "Empty.evtx"), [(1, S, S, S)])
        bad = os.path.join(tmp, "NotALog.evtx")
        with open(bad, "wb") as fh:
            fh.write(b"this is not an event log" * 100)
        eng = ProcessingEngine(max_workers=1)
        eng.run([empty, bad], None)
        outs = {os.path.basename(o["path"]): o for o in getattr(eng.state, "file_outcomes", [])}
        check("one outcome per input file", set(outs) == {"Empty.evtx", "NotALog.evtx"}, sorted(outs))
        e = outs.get("Empty.evtx", {})
        check("empty log: 0 records, no error", e.get("records") == 0 and not e.get("error"), e)
        check("empty log: size recorded", e.get("size") == os.path.getsize(empty), e)
        b = outs.get("NotALog.evtx", {})
        check("non-EVTX file: error recorded", bool(b.get("error")), b)
        eng.run([empty], None)
        check("a second run starts with its own outcomes", len(eng.state.file_outcomes) == 1,
              len(eng.state.file_outcomes))

        from evtx_tool.analysis.coverage import inventory_from_outcomes
        inv = inventory_from_outcomes(eng.state.file_outcomes)
        check("inventory from outcomes: the empty file", [os.path.basename(f.path) for f in inv.files]
              == ["Empty.evtx"] and inv.files[0].events == 0, inv.files)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
