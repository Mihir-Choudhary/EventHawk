"""Data coverage keeps the inputs' parse outcomes after the parse finishes (Codex FUL-01).

Coverage read the outcomes from the parse worker, which the completion handler
clears: once a parse finished, coverage saw no input files, so a file that
could not be read or lost records vanished from every banner's Details and
from the case packs, and the Details claimed "every input file was read in full".

Through the real MainWindow, both modes: one real log plus a synthetic non-EVTX
file.  After the parse, coverage must still list the unreadable file, and the
Details must not claim a complete read.  Coverage with no inventory at all (no
outcomes known) must say so rather than claim a full read.

Run: QT_QPA_PLATFORM=offscreen python tests/test_coverage_inventory_kept.py
     (EVTX_TEST_LOGS for the real log; skipped without one)
"""
import glob
import multiprocessing as mp
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def finish() -> int:
    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


def main() -> int:
    from evtx_tool.analysis.coverage import Coverage, Inventory
    from evtx_tool.analysis.coverage_text import details_lines

    print("=== 1. no inventory known: no claim of a complete read ===")
    txt = "\n".join(details_lines(Coverage.from_events([], None), "process"))
    check("Details with no known outcomes do not say every file was read in full",
          "read in full" not in txt, txt.splitlines()[-1])
    txt = "\n".join(details_lines(Coverage.from_events([], Inventory([])), "process"))
    check("…nor with an empty inventory", "read in full" not in txt, txt.splitlines()[-1])

    logs = os.environ.get("EVTX_TEST_LOGS", "")
    cands = sorted((f for f in glob.glob(os.path.join(logs, "*.evtx")) if 70_000 < os.path.getsize(f) < 3_000_000),
                   key=os.path.getsize) if logs else []
    if not cands:
        print("  (no EVTX_TEST_LOGS log: GUI parts skipped)")
        return finish()

    tmp = tempfile.mkdtemp(prefix="covinv_")
    try:
        good = os.path.join(tmp, "Good.evtx")
        shutil.copyfile(cands[0], good)
        bad = os.path.join(tmp, "NotALog.evtx")
        with open(bad, "wb") as fh:
            fh.write(b"this is not an event log" * 400)

        from PySide6.QtWidgets import QApplication, QMessageBox
        app = QApplication.instance() or QApplication([])
        for n in ("warning", "critical", "information"):
            setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
        from evtx_tool.gui.main_window import MainWindow
        MainWindow._warn_blocking = lambda self, *a, **k: None

        def pump(sec, until=None):
            end = time.time() + sec
            while time.time() < end:
                app.processEvents(); time.sleep(0.02)
                if until and until():
                    return True
            return False

        def coverage_of(w):
            got = []
            w.current_coverage(got.append)
            pump(60, lambda: bool(got))
            return got[0] if got else None

        for mode in ("Normal", "Juggernaut"):
            print(f"\n=== 2. {mode}: after the parse ===")
            w = MainWindow()
            if mode == "Normal":
                w._add_path(good); w._add_path(bad)
                w._on_parse_clicked()
                pump(240, lambda: w._active_proxy is not None and w._active_proxy.rowCount() > 0
                     and w._btn_parse.isEnabled() and w._worker is None)
            else:
                w._launch_juggernaut_mode([good, bad])
                pump(300, lambda: w._hw_model is not None and w._hw_model.rowCount() > 0
                     and w._hw_worker is None)
            pump(3)
            cov = coverage_of(w)
            names = [os.path.basename(f.path) for f in (cov.inventory.files if cov else [])]
            check(f"{mode}: coverage still lists the input files", "Good.evtx" in names, names)
            failed = [os.path.basename(f.path) for f in (cov.failed_files() if cov else [])]
            check(f"{mode}: the unreadable file is reported", "NotALog.evtx" in failed, failed)
            txt = "\n".join(details_lines(cov, "process")) if cov else ""
            check(f"{mode}: Details do not claim every file was read in full",
                  cov is not None and "read in full" not in txt, txt.splitlines()[-1] if txt else "no coverage")
            lines, _s = w._coverage_lines(cov) if cov else ([], "")
            check(f"{mode}: the case pack's coverage names the unreadable file",
                  any("NotALog.evtx" in x for x in lines), [x for x in lines if x.startswith("Inputs")])
            w.close(); pump(1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return finish()


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
