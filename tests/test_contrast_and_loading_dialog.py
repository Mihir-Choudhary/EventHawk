"""accent_hover reads at 4.5:1; the "Please wait" dialog follows Text Size and the theme.

Gemini audit 4, GEM4-98 (reproduced by Claude): the light theme's
accent_hover (#9b7a2e on #f5f0e8) was 3.55:1, under WCAG's 4.5:1, in the
detail pane's headers; the Juggernaut wait dialog's hint was "gray" (3.5:1
on the light theme) and its fonts fixed at 11 / 8 pt whatever the Text Size.

Run: QT_QPA_PLATFORM=offscreen python tests/test_contrast_and_loading_dialog.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_wcag2_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def _lum(h):
    h = h.lstrip("#")
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def ratio(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def main() -> int:
    from evtx_tool.gui.theme import LIGHT_COLORS
    r = ratio(LIGHT_COLORS["accent_hover"], "#f5f0e8")
    check("light accent_hover on the light background is at least 4.5:1", r >= 4.5, round(r, 2))
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui import text_size
    from PySide6.QtWidgets import QApplication, QLabel
    w = mw.MainWindow()
    try:
        text_size.apply(QApplication.instance(), 150)
        w._show_hw_loading_dialog("Please Wait", "Starting")
        T.pump(50)
        labels = w._hw_loading_dlg.findChildren(QLabel)
        hint = next(lb for lb in labels if "unlock automatically" in lb.text())
        head = next(lb for lb in labels if lb.text() == "Please Wait")
        check("the hint is not plain gray", "gray" not in hint.styleSheet(), hint.styleSheet())
        check("at 150% the heading is larger than 11 pt", head.font().pointSizeF() > 11, head.font().pointSizeF())
        check("at 150% the hint is larger than 8 pt", hint.font().pointSizeF() > 8, hint.font().pointSizeF())
        w._close_hw_loading_dialog()
    finally:
        text_size.apply(QApplication.instance(), 100)
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
