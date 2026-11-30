"""A file reached through a directory junction is collected once.

Gemini audit 4, GEM4-02 (reproduced by Claude): a folder added beside a
directory junction to it (or a folder holding a junction to a subfolder)
had its logs parsed twice, doubling every count; the duplicate check
compared normalised paths, not the files they lead to.

Synthetic files and a junction in a temp folder (Windows only).
Run: QT_QPA_PLATFORM=offscreen python tests/test_input_junction_once.py
"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_junc_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    if os.name != "nt":
        print("SKIP: Windows junctions only")
        return 0
    base = tempfile.mkdtemp(prefix="eh_junc_d_")
    real = os.path.join(base, "Real")
    os.makedirs(real)
    with open(os.path.join(real, "a.evtx"), "wb") as fh:
        fh.write(b"synthetic")
    link = os.path.join(base, "Link")
    r = subprocess.run(["cmd", "/c", "mklink", "/J", link, real], capture_output=True, text=True)
    if r.returncode != 0 or not os.path.isdir(link):
        print("SKIP: could not make a junction:", r.stdout, r.stderr)
        return 0
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.main_window import MainWindow
    w = MainWindow()
    try:
        w._file_list.clear()
        for p in (real, link):
            w._add_path(p) if hasattr(w, "_add_path") else None
        got = w._collect_files()
        files = got[0] if isinstance(got, tuple) else got
        check("the folder and its junction give one file", len(files) == 1, files)
    finally:
        w.close()
        app.processEvents()
        try:
            os.rmdir(link)
        except OSError:
            pass
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
