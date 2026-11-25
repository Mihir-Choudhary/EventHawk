"""Memory pressure in Normal mode pauses the parse; it never skips a file.

Claude audit 4, L7-01 (High): in ProcessingEngine's submission loop, the
memory-pressure branch released its slot and did `continue` -- on to the NEXT
file -- so the file it was about to submit was never parsed, with no error and
no warning.  The grid then said "Loaded 129,206 events from 129 files" where
the logs hold 130,028.  A pause must wait and then submit the same file.

Expected: with memory pressure reported now and then during the parse, every
file is parsed: the same files, the same number of events as a run without
pressure, no failed files, no errors.

Real logs (read in place): needs EVTX_TEST_LOGS_ONLINE.  The memory readings
are scripted (ResourceMonitor.has_memory_pressure replaced; the 2 s pause is
shortened); the parse, the pool and the files are real.
"""
import glob
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def run(files, pressure, timeout=600):
    import evtx_tool.core.engine as E
    eng = E.ProcessingEngine(max_workers=4, cpu_limit=85.0)
    eng._monitor.is_throttling = lambda: False
    calls = [0]
    if pressure:
        def has_memory_pressure():
            calls[0] += 1
            return calls[0] % 4 == 1          # pressure on one check in four, all through the parse
        eng._monitor.has_memory_pressure = has_memory_pressure
    else:
        eng._monitor.has_memory_pressure = lambda: False
    saved_sleep = E.time.sleep
    E.time.sleep = lambda s: saved_sleep(min(s, 0.05))
    box = {}
    try:
        t = threading.Thread(target=lambda: box.setdefault("ev", eng.run(files, None)), daemon=True)
        t.start()
        t.join(timeout)
    finally:
        E.time.sleep = saved_sleep
    ev = box.get("ev") or []
    st = eng.state
    return {"hung": t.is_alive(), "n": len(ev), "files": {e.get("source_file") for e in ev},
            "failed": st.failed_files, "done": st.done_files, "errors": list(st.errors), "checks": calls[0]}


def main() -> int:
    root = os.environ.get("EVTX_TEST_LOGS_ONLINE")
    if not root or not os.path.isdir(root):
        print("SKIP: EVTX_TEST_LOGS_ONLINE not set")
        return 0
    files = sorted(glob.glob(os.path.join(root, "**", "*.evtx"), recursive=True), key=os.path.getsize)
    files = [f for f in files if os.path.getsize(f) > 70_000][:30]
    print(f"{len(files)} files")
    base = run(files, pressure=False)
    mem = run(files, pressure=True)
    print("no pressure:", base["n"], "events,", len(base["files"]), "files with events")
    print("pressure:   ", mem["n"], "events,", len(mem["files"]), "files with events,", mem["checks"], "pressure checks")
    check("the reference run is clean", not base["hung"] and base["failed"] == 0 and base["n"] > 0)
    check("with memory pressure, the parse finishes", not mem["hung"])
    check("with memory pressure, every file is parsed",
          mem["done"] == len(files) and mem["files"] == base["files"],
          f"done {mem['done']} of {len(files)}; files with events {len(mem['files'])} vs {len(base['files'])}")
    check("with memory pressure, the same number of events", mem["n"] == base["n"], f"{mem['n']} vs {base['n']}")
    check("with memory pressure, no file fails and no error", mem["failed"] == 0 and not mem["errors"],
          f"{mem['failed']} failed; {mem['errors'][:2]}")
    n = sum(ok for _, ok, _ in CHECKS)
    print(f"{n}/{len(CHECKS)} checks passed")
    return 0 if n == len(CHECKS) else 1


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    sys.exit(main())
