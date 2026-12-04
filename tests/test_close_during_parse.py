"""Closing the window during a Normal parse does not freeze it; it closes when the parse stops.

Claude audit 4, L7-11 (reproduced: ~8.5 s): File > Exit during a Normal
parse blocked the window while it waited on the worker (3 s, then 5 s), with
nothing on screen to say why.  It now asks the parse to stop, says
"Closing ..." and closes as soon as the worker has ended - never while a
thread runs (that is a Qt abort, 0xC0000409).

A real parse of corpus logs (read only; EVTX_TEST_LOGS, skipped without it),
run in a subprocess whose return code is checked.  Counts only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_close_during_parse.py
"""
import glob
import os
import subprocess
import sys
import tempfile

CHECKS = []
CHILD = r'''
import os, sys, time, glob, tempfile


def main():
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_closep_")
    sys.path.insert(0, sys.argv[1])
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes))
    import evtx_tool.gui.main_window as mw
    mw.MainWindow._warn_blocking = lambda self, *a, **k: None
    files = sys.argv[2:]
    w = mw.MainWindow(); w.show()
    for f in files:
        w._add_path(f)
    w._on_parse_clicked()
    t_end = time.monotonic() + 30
    while time.monotonic() < t_end and not (w._worker and w._worker.isRunning()):
        app.processEvents(); time.sleep(0.02)
    running = bool(w._worker and w._worker.isRunning())
    t0 = time.monotonic(); w.close(); blocked = time.monotonic() - t0
    t_end = time.monotonic() + 120
    while time.monotonic() < t_end and w.isVisible():
        app.processEvents(); time.sleep(0.05)
    print(f"RESULT running={running} blocked={blocked:.2f} closed={not w.isVisible()}", flush=True)
    from PySide6.QtCore import QThread
    for t in w.findChildren(QThread):
        t.wait(60000)


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    main()
'''


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    root = os.environ.get("EVTX_TEST_LOGS", "")
    files = [f for f in sorted(glob.glob(os.path.join(root, "**", "*.evtx"), recursive=True))
             if 1_000_000 < os.path.getsize(f) < 8_000_000][:15] if root else []
    if not files:
        print("  (skipped: no EVTX_TEST_LOGS)\n\n0/0 checks passed")
        return 0
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    d = tempfile.mkdtemp(prefix="eh_closep_")
    script = os.path.join(d, "child.py")
    with open(script, "w", encoding="utf-8") as fh:
        fh.write(CHILD)
    p = subprocess.run([sys.executable, script, repo] + files, capture_output=True, text=True, timeout=400,
                       cwd=d, env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
    line = next((x for x in p.stdout.splitlines() if x.startswith("RESULT")), "")
    vals = dict(kv.split("=") for kv in line.split()[1:]) if line else {}
    check("the parse was running when the window was closed (not vacuous)", vals.get("running") == "True", line)
    check("close() returns within 2 s (no freeze)", vals and float(vals.get("blocked", 99)) < 2.0, line)
    check("the window closes once the parse has stopped", vals.get("closed") == "True", line)
    check("no crash (return code 0)", p.returncode == 0, (p.returncode, p.stderr[-300:]))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
