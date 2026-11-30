"""Hayabusa: ticking it after a Juggernaut parse runs it; the Chains tab says what happened.

Gemini audit 4 (reproduced by Claude):
  GEM4-82: after a Juggernaut parse, ticking IOC or Correlation started the
           analysis, ticking Hayabusa Rules did nothing (not connected).
  GEM4-83: with only Hayabusa ticked, the Chains tab said "Correlation was not
           run. Tick Correlation Engine..." while Hayabusa ran, and "No attack
           chains found" after Hayabusa failed (beside the failure dialog).

Synthetic events; a temp Juggernaut dataset; settings in a temp folder.
Run: QT_QPA_PLATFORM=offscreen python tests/test_hayabusa_toggle_and_chains_text.py
"""
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_hbset_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from PySide6.QtWidgets import QMessageBox
    QMessageBox.warning = staticmethod(lambda *a, **k: None)
    QMessageBox.information = staticmethod(lambda *a, **k: None)
    tmp = tempfile.mkdtemp(prefix="eh_hb_")
    w = mw.MainWindow()
    try:
        w._warn_blocking = lambda *a, **k: None
        T.write_jm(T.dataset(), tmp)
        launched = []
        w._jm_launch_analysis = lambda d: launched.append(d)
        w._chk_hayabusa.setChecked(False)
        w._on_hw_finished(tmp)
        T.pump(40)
        launched.clear()
        w._chk_hayabusa.setChecked(True)
        T.pump(10)
        check("GEM4-82: ticking Hayabusa after the Juggernaut parse starts it", bool(launched), launched)

        w._chk_correlate.setChecked(False)
        w._chk_hayabusa.setChecked(True)
        w._analysis_running = lambda: True
        w._chains, w._chains_ran, w._chains_errors = [], False, {}
        w._refresh_chains_tab()
        txt = w._lbl_chains_summary.text()
        check("GEM4-83: Hayabusa running: not 'Correlation was not run'",
              "Correlation was not run" not in txt and "Hayabusa" in txt, txt)
        w._analysis_running = lambda: False
        w._on_analysis_finished(None, [], {"_analysis_errors": {"Hayabusa": "exit status 1"}})
        w._refresh_chains_tab()
        txt = w._lbl_chains_summary.text()
        check("GEM4-83: Hayabusa failed: says so, not 'No attack chains found'",
              "Hayabusa failed" in txt and "No attack chains found" not in txt, txt)
    finally:
        w.close()
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
