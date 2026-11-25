"""The same input file added twice under different spellings is parsed once.

Codex audit 4, C1-M01 (Medium): Windows paths are case-insensitive, but the
file list de-duplicated literal strings: one 18-record file added as
"C:\\x\\a.evtx" and "C:\\X\\A.EVTX" was parsed twice (36 events, no warning),
and a folder plus an aliased file inside it gave 54 for 36.  The list now
compares normalised absolute paths, as the remove path already does.  Two
real copies at different paths are still two inputs.

Synthetic files only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_input_path_aliases.py
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_alias_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    if os.name != "nt":
        print("SKIP: Windows path rules")
        return 0
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.main_window import MainWindow
    tmp = tempfile.mkdtemp(prefix="alias_")
    try:
        sub = os.path.join(tmp, "Logs")
        os.makedirs(sub)
        a = os.path.join(sub, "System.evtx")
        b = os.path.join(sub, "System - Copy.evtx")
        for p in (a, b):
            with open(p, "wb") as fh:
                fh.write(b"\0" * 4096)
        w = MainWindow()
        w._add_path(a)
        w._add_path(a.upper())
        files = w._collect_files()
        check("one file added under two spellings is one input", len(files) == 1, files)
        w._file_list.clear()
        w._add_path(sub)
        w._add_path(a.upper())
        files = w._collect_files()
        check("a folder plus an alias of a file inside it: each file once", len(files) == 2, files)
        check("two real copies at different paths are still two inputs",
              {os.path.basename(f).lower() for f in files} == {"system.evtx", "system - copy.evtx"}, files)
        w.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
