"""A saved "Or one day" preset keeps its UTC bounds when loaded in another zone.

Gemini audit 4, GEM4-32 (reproduced by Claude): a preset saved with "Or one
day" in UTC+05:30 carries the day's UTC bounds (18:30Z to 18:29:59Z), but on
reload "Or one day" stayed ticked and won: the filter became that calendar
day in the new zone, 5.5 hours off.  The saved UTC bounds now win; the box
is cleared and the exact range shown.

Run: QT_QPA_PLATFORM=offscreen python tests/test_preset_one_day_utc.py
"""
import json
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_oneday_set_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import QDate
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
    QApplication.instance() or QApplication([])
    import evtx_tool.gui.models as M
    from evtx_tool.gui.filter_dialog import FilterDialog
    path = os.path.join(tempfile.mkdtemp(prefix="eh_oneday_"), "p.json")
    QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (path, ""))
    QMessageBox.information = staticmethod(lambda *a, **k: None)
    M.set_tz_config("custom", "UTC", 330)
    dlg = FilterDialog({})
    dlg._de_specific_day.setDate(QDate(2022, 4, 4))
    dlg._chk_specific_day.setChecked(True)
    dlg._save_preset()
    dlg.close()
    saved = json.load(open(path, encoding="utf-8"))
    check("the preset carries the day's UTC bounds", str(saved.get("date_from_utc", "")).startswith("2022-04-03T18:30"),
          (saved.get("date_from_utc"), saved.get("date_to_utc")))
    M.set_tz_config("utc", "UTC", 0)
    d2 = FilterDialog({}, current_filter=saved)
    cfg = d2.get_filter_config()
    d2.close()
    check("reloaded in UTC, the filter starts at 18:30 the day before",
          str(cfg.get("date_from", "")).startswith("2022-04-03 18:30"), cfg.get("date_from"))
    check("... and 'Or one day' is no longer what applies", not cfg.get("specific_day_enabled"),
          cfg.get("specific_day_enabled"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
