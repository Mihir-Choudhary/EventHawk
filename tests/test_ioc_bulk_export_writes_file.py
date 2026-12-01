"""IOC export, "Bulk Clipboard": the file asked for is written, and the clipboard filled.

Gemini audit 4, GEM4-104 (f) (reproduced by Claude): the export asked for a
file name, then only copied the lines to the clipboard; the file the analyst
named was never written.  It is written now (the same type:value lines).

Synthetic IOCs.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ioc_bulk_export_writes_file.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_bulk_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    import evtx_tool.gui.main_window as mw
    from PySide6.QtWidgets import QApplication
    out = os.path.join(tempfile.mkdtemp(prefix="eh_bulk_"), "iocs.txt")
    mw.QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (out, "Bulk Clipboard — type:value (*.txt)"))
    mw.QMessageBox.information = staticmethod(lambda *a, **k: None)
    w = mw.MainWindow()
    try:
        w._iocs = {"ipv4": [{"value": "203.0.113.9", "count": 1, "score": 30}],
                   "domains": [{"value": "synth.example", "count": 2, "score": 10}]}
        w._iocs_ran = True
        w._on_export_iocs_clicked()
        clip = QApplication.clipboard().text()
    finally:
        w.close()
    check("the clipboard holds the lines (not vacuous)", "203.0.113.9" in clip, clip[:80])
    body = open(out, encoding="utf-8-sig").read() if os.path.exists(out) else ""
    check("the file named is written", os.path.exists(out), out)
    check("with the same lines", body.strip() == clip.strip(), body[:80])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
