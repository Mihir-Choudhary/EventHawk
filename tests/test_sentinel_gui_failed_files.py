"""Sentinel's Analysis tab says when input files could not be read.

Gemini audit 4, GEM4-21 (reproduced by Claude): with explicitly chosen
files, unreadable ones (metrics["failed_files"]) gave no warning and a
green "Done"; when none could be read, the status blamed the event IDs
("Ensure target files contain Security EID 4688 or Sysmon EID 1").  The CLI
exits 1 for the same run.

Synthetic metrics only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_sentinel_gui_failed_files.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_sentgui_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from sentinel.gui import analysis_tab as AT
    shown = []
    AT.show_blocking = lambda *a, **k: shown.append(a[2] if len(a) > 2 else "")
    tab = AT.AnalysisTab()
    try:
        tab._on_finished([], {"failed_files": [(r"C:\x\bad.evtx", "not an event log")], "events_raw_total": 0})
        txt = tab._status_label.text()
        check("nothing read: the status says the files could not be read", "could not be read" in txt
              and "4688" not in txt, txt)
        check("…and a warning is shown", len(shown) == 1, shown)
        shown.clear()
        tab._on_finished([], {"failed_files": [(r"C:\x\bad.evtx", "x")], "events_raw_total": 50})
        check("some read: the status starts with Incomplete", tab._status_label.text().startswith("Incomplete"),
              tab._status_label.text())
    finally:
        tab.close()
        app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
