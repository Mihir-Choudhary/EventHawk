"""The status line says how many files were read, not how many were handed to the parse.

Claude audit 4, L7-03 (Medium): after Stop at 128 of 129 files the status
line read "Loaded 3,992 events from 129 files" (the file not read held
126,036 events); the count came from the inputs handed to the parse.  It now
says "from 128 of 129 files (incomplete)" when not every input was read.

Run: QT_QPA_PLATFORM=offscreen python tests/test_status_files_read.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_status_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.main_window import MainWindow
    from evtx_tool.analysis.coverage import Inventory, FileOutcome
    w = MainWindow()
    w._last_parsed_files = [f"C:\logs\f{i}.evtx" for i in range(3)]
    w._parse_inventory = Inventory([FileOutcome("C:\logs\f0.evtx", 1, 10), FileOutcome("C:\logs\f1.evtx", 1, 5)])
    txt = w._files_read_text()
    check("2 of 3 files read: the status says so", "2 of 3" in txt and "incomplete" in txt, txt)
    w._parse_inventory = Inventory([FileOutcome(f"C:\logs\f{i}.evtx", 1, 5) for i in range(3)])
    txt = w._files_read_text()
    check("all read: 'from 3 files'", txt == " from 3 files", txt)
    w._parse_inventory = Inventory([FileOutcome("C:\logs\f0.evtx", 1, 5), FileOutcome("C:\logs\f1.evtx", 1, 5),
                                    FileOutcome("C:\logs\f2.evtx", 1, 0, error="not an event log")])
    txt = w._files_read_text()
    check("a file that could not be read does not count as read", "2 of 3" in txt, txt)
    w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
