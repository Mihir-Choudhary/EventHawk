"""Lasting memory pressure pauses the Normal parse once, not 6 s for every file.

Gemini audit 4, GEM4-28 (reproduced by Claude): the pause counter was reset
for every file, so with memory pressure that did not clear, every file
waited 3 x 2 s and added the same "RAM pressure persists" warning (5 files:
15 pauses, 30 s, 5 warnings).  Once the pauses run out the run goes on
without pausing, with one warning, until the pressure clears.

Real logs (read in place): needs EVTX_TEST_LOGS_ONLINE.  The memory reading is
scripted (always under pressure); the 2 s pause is counted, not slept.
"""
import glob
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    root = os.environ.get("EVTX_TEST_LOGS_ONLINE")
    if not root or not os.path.isdir(root):
        print("SKIP: EVTX_TEST_LOGS_ONLINE not set")
        return 0
    files = sorted(glob.glob(os.path.join(root, "**", "*.evtx"), recursive=True), key=os.path.getsize)
    files = [f for f in files if os.path.getsize(f) > 70_000][:10]
    import evtx_tool.core.engine as E
    eng = E.ProcessingEngine(max_workers=4, cpu_limit=85.0)
    eng._monitor.is_throttling = lambda: False
    eng._monitor.has_memory_pressure = lambda: True
    pauses = [0]
    saved_sleep = E.time.sleep

    def fake_sleep(s):
        if s >= 2.0:
            pauses[0] += 1
            return
        saved_sleep(s)
    E.time.sleep = fake_sleep
    box = {}
    try:
        t = threading.Thread(target=lambda: box.setdefault("ev", eng.run(files, None)), daemon=True)
        t.start()
        t.join(600)
    finally:
        E.time.sleep = saved_sleep
    warns = [w for w in eng.state.warnings if "RAM pressure" in str(w)]
    print(f"{len(files)} files; {pauses[0]} pauses of 2 s; {len(warns)} RAM warnings; "
          f"{len(box.get('ev') or [])} events")
    check("the parse finishes and reads every file", not t.is_alive() and eng.state.done_files == len(files),
          eng.state.done_files)
    check("at most 3 pauses for the whole run (not 3 per file)", pauses[0] <= 3, pauses[0])
    check("one RAM-pressure warning, not one per file", len(warns) == 1, len(warns))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    sys.exit(main())
