"""After a Juggernaut load that read no event, the tools say no events were loaded.

When no input could be read (found driving the GUI: every file unreadable), the
engine wrote no Parquet manifest, and every Tools window reported a broken
dataset instead: "Could not read the Juggernaut dataset manifest", "Parquet
manifest not found ... The dataset may have been moved".  Normal mode says
"No events loaded."  The load's own warning already names the unreadable
files; the tools must not suggest a damaged or moved dataset.

Synthetic input only (a file that is not an event log).
Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_empty_load_messages.py
"""
import multiprocessing as mp
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
CHECKS = []
TOOLS = ("View Logon Sessions", "WiFi History", "Remote Assistance", "System Activity", "Persistence",
         "Computer Normalisation", "Process Dossier", "Network Provenance")


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox, QLabel
    app = QApplication.instance() or QApplication([])
    said = []

    def rec(*a, **k):
        said.append(" | ".join(x for x in a if isinstance(x, str)))
        return QMessageBox.StandardButton.Ok
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(rec))
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: said.append(" | ".join(x for x in a if isinstance(x, str)))

    def pump(sec, until=None):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)
            if until and until():
                return

    tmp = tempfile.mkdtemp(prefix="jm_empty_")
    try:
        bad = os.path.join(tmp, "NotALog.evtx")
        with open(bad, "wb") as fh:
            fh.write(b"this is not an event log" * 300)
        w = MainWindow()
        w.show()
        w._add_path(bad)
        w._launch_juggernaut_mode(w._collect_files())
        pump(180, lambda: w._hw_worker is None)
        pump(2)
        check("the load itself names the unreadable file", any("NotALog.evtx" in s for s in said),
              said[:1] and said[0][:120])
        said.clear()
        acts = {a.text(): a for m in w.menuBar().actions() if m.menu() for a in m.menu().actions()}
        for tool in TOOLS:
            key = next((k for k in acts if k.startswith(tool)), None)
            if key is None or not acts[key].isEnabled():
                check(f"{tool}: menu entry present", False, "missing or disabled")
                continue
            acts[key].trigger()
            pump(20)
            texts = list(said)
            for x in app.topLevelWidgets():
                if x is not w and x.isVisible():
                    texts += [lab.text() for lab in x.findChildren(QLabel) if lab.isVisible()]
                    x.close()
            joined = "\n".join(texts)
            check(f"{tool}: says why there is nothing (no 'manifest' / 'moved')",
                  bool(texts) and "manifest" not in joined.lower() and "moved" not in joined.lower(),
                  joined[:160].replace("\n", " "))
            said.clear()
            pump(1)
        # The Process Dossier's row count on an empty dataset is 0, not an error
        # ("list index out of range" was logged and the count failed).
        from evtx_tool.analysis import process_index as P
        try:
            n = P.jm_core_count(w._hw_db_path)
            check("Process Dossier row count on the empty dataset is 0", n == 0, str(n))
        except Exception as exc:                                   # noqa: BLE001
            check("Process Dossier row count on the empty dataset is 0", False, f"{type(exc).__name__}: {exc}")
        w.close()
        pump(1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
