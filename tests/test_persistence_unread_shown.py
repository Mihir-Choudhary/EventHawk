"""Persistence says how many relevant events it could not read, in the window and the exports.

Claude audit 4, L4-03 (Medium by the forensic-integrity rule): a 7045
without ServiceName, a 4698 without TaskName or a BITS event without a job
id gave no item and no warning; the count was computed (result.unread) but
shown nowhere, so a short list read as a clean result.  The banner and
every export now state it.

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_persistence_unread_shown.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_punread_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.analysis import persistence as PE
    from evtx_tool.gui.persistence_window import PersistenceWindow
    ev = {"event_id": 7045, "provider": "Service Control Manager", "channel": "System", "computer": "WS1",
          "timestamp": "2024-01-01T00:00:00.000000Z", "record_id": 1, "source_file": "System.evtx",
          "event_data": {"ServiceName": "", "ImagePath": r"C:\x\svc.exe"}}
    res = PE.build([ev])
    check("the event is counted as unread", res.unread == 1, res.unread)
    pw = PersistenceWindow(res, [], fmt_ts=lambda x: x or "")
    try:
        pw.set_mechanism("")
        txt = pw.mechanism_note("")[0]
        check("the banner says a relevant event could not be read", "could not be read" in txt, txt[-160:])
        out = os.path.join(tempfile.mkdtemp(prefix="eh_punread_x_"), "p.csv")
        pw.export(out, "csv")
        body = open(out, encoding="utf-8-sig").read()
        check("the export says so too", "could not be read" in body, body[:200])
    finally:
        pw.close()
        app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
