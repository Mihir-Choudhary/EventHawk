"""Juggernaut: the Parse Integrity Warning shows after the "Please wait" dialog closes, never lost.

Gemini audit 4, GEM4-95 (first half; reproduced by Claude): after a parse
with a damaged file, the blocking integrity warning opened while the
window-modal "Please wait" dialog was still up, one modal over another.  It
now opens once the load has finished and the wait dialog is gone; it is
still shown, and shown once.

Synthetic dataset and parse outcome.
Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_integrity_warning_after_wait.py
"""
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_jmwarn_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QDialog
    tmp = tempfile.mkdtemp(prefix="eh_jmwarn_")
    w = mw.MainWindow()
    seen = []
    try:
        T.write_jm(T.dataset(), tmp)
        w._warn_blocking = lambda title, *a, **k: seen.append((title, w._hw_loading_dlg is not None))

        class _Worker:
            parse_stats = {r"C:\c\bad.evtx": {"open_error": "Invalid EVTX file header magic", "iterated": 0}}
        w._hw_worker = _Worker()
        dlg = QDialog(w)
        dlg.setWindowModality(Qt.WindowModality.WindowModal)
        dlg.show()
        w._hw_loading_dlg = dlg
        w._on_hw_finished(tmp)
        T.pump(200)
        warn = [s for s in seen if s[0] in ("Parse Integrity Warning", "Damaged or Unreadable Logs")]
        check("the integrity warning is shown once (not vacuous)", len(warn) == 1, seen)
        check("...after the wait dialog closed", warn and warn[0][1] is False, warn)
    finally:
        w.close()
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
