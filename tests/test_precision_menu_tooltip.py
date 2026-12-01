"""View > Timestamp Precision says what it changes (every displayed time).

Gemini audit 4, GEM4-100 (reproduced by Claude): the menu's tooltip was the
Wi-Fi history one ("connect/disconnect times and WiFi session durations"),
though the setting changes every time EventHawk shows.

Run: QT_QPA_PLATFORM=offscreen python tests/test_precision_menu_tooltip.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_prec_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    try:
        menus = [a.menu() for a in w.menuBar().actions() if a.menu() is not None]
        sub = [a.menu() for m in menus for a in m.actions()
               if a.menu() is not None and a.menu().title() == "Timestamp Precision"]
        check("the Timestamp Precision menu exists (not vacuous)", len(sub) == 1, len(sub))
        tip = sub[0].toolTip() if sub else ""
        check("its tooltip is not the Wi-Fi one", "WiFi" not in tip, tip)
        check("it says it applies to every displayed time", "every displayed time" in tip, tip)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
