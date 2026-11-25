"""A saved case takes its file's name, and exporting a pack never silently replaces another.

Claude audit 4, L6-05 (Medium): nothing set a case's name, so the dock and
every pack's "Case" row read "Untitled case" and every pack was
"Untitled_case-case-pack.*"; two cases exported to one folder wrote the
same three files and the second replaced the first with no question.  Now
a case saved as "<name>.ehcase" is called <name> (if it was still
untitled), and an export over an existing pack asks first.

Synthetic case only, in temp folders.
Run: QT_QPA_PLATFORM=offscreen python tests/test_case_name_and_pack_replace.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_cname_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
    app = QApplication.instance() or QApplication([])
    asked = []

    def _q(*a, **k):
        asked.append(a[1] if len(a) > 1 else "")
        return QMessageBox.StandardButton.No
    QMessageBox.question = staticmethod(_q)
    for n in ("warning", "critical", "information"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    w = MainWindow()
    try:
        dock = w._case_dock
        d = tempfile.mkdtemp(prefix="eh_case_")
        ok = dock.save_as(os.path.join(d, "Intrusion-42.ehcase"))
        pump(0.3)
        check("the case is saved", ok)
        check("a saved untitled case takes its file's name", dock.case.name == "Intrusion-42", dock.case.name)
        # A named case keeps its own name on Save As.
        dock.case.name = "Named by analyst"
        dock.save_as(os.path.join(d, "other.ehcase"))
        check("a named case keeps its name", dock.case.name == "Named by analyst", dock.case.name)
        # Export over an existing pack: asked, and No writes nothing.
        out = tempfile.mkdtemp(prefix="eh_pack_")
        from evtx_tool.output.case_sections import _safe
        existing = os.path.join(out, f"{_safe(dock.case.name)}-case-pack.html")
        with open(existing, "w", encoding="utf-8") as fh:
            fh.write("an earlier pack")
        calls = []
        w._export_case_pack_to = lambda folder, *a, **k: calls.append(folder)
        QFileDialog.getExistingDirectory = staticmethod(lambda *a, **k: out)
        w._on_export_case_pack()
        check("exporting over an existing pack asks first", len(asked) == 1, asked)
        check("…and No leaves it alone", calls == [] and open(existing, encoding="utf-8").read() == "an earlier pack",
              calls)
        out2 = tempfile.mkdtemp(prefix="eh_pack2_")
        QFileDialog.getExistingDirectory = staticmethod(lambda *a, **k: out2)
        w._on_export_case_pack()
        check("an empty folder is not asked about", len(asked) == 1 and calls == [out2], (asked, calls))
    finally:
        w.close()
        pump(0.3)
    okc = sum(1 for _, c in CHECKS if c)
    print(f"\n{okc}/{len(CHECKS)} checks passed")
    return 0 if okc == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
