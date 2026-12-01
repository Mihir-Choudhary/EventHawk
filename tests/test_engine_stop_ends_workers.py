"""Stop in Normal mode ends the worker processes, which held the log files open.

Gemini audit 4, GEM4-94 (reproduced by Claude): after Stop the GUI was idle
in a quarter second while 8 worker processes stayed alive for seconds,
holding file handles (a log could not be moved or deleted meanwhile).  On
Stop the pool's workers are now terminated.

Real logs (read in place): needs EVTX_TEST_LOGS_ONLINE.
Run: python tests/test_engine_stop_ends_workers.py
"""
import glob
import multiprocessing
import os
import sys
import threading
import time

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
    files = sorted(glob.glob(os.path.join(root, "**", "*.evtx"), recursive=True), key=os.path.getsize)[-40:]
    import evtx_tool.core.engine as E
    eng = E.ProcessingEngine(max_workers=4, cpu_limit=85.0)
    eng._monitor.is_throttling = lambda: False
    eng._monitor.has_memory_pressure = lambda: False
    t = threading.Thread(target=lambda: eng.run(files, None), daemon=True)
    t.start()
    for _ in range(200):                                          # wait for the pool to be busy
        if multiprocessing.active_children():
            break
        time.sleep(0.05)
    busy = len(multiprocessing.active_children())
    time.sleep(0.5)
    eng.stop()
    t.join(60)
    time.sleep(0.5)
    left = [p for p in multiprocessing.active_children() if p.is_alive()]
    print(f"{busy} workers while parsing; {len(left)} alive 0.5 s after Stop returned")
    check("workers were running (not vacuous)", busy > 0, busy)
    check("the parse returned after Stop", not t.is_alive())
    check("no worker is left running", not left, len(left))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
