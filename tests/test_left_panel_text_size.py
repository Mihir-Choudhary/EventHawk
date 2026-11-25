"""The side panel does not clip its controls at larger text sizes; Stop stays reachable.

Claude audit 4, L7-05 (Medium): the open panel's width floor was a fixed
276 px and its horizontal scroll was always off.  The controls need 290 /
315 / 338 / 365 px at 125 / 150 / 175 / 200 %, so at 175 % and more the Stop
button lay wholly outside the viewport: the only way to cancel a parse
could not be clicked.  The floor now follows the controls, and the panel
scrolls sideways if it must.

Run: QT_QPA_PLATFORM=offscreen python tests/test_left_panel_text_size.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["QT_QPA_FONTDIR"] = r"C:\Windows\Fonts"
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_lpts_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import QPoint, Qt
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui import text_size as TS
    from evtx_tool.gui.main_window import MainWindow

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    w = MainWindow()
    try:
        w.resize(1200, 760)
        w.show()
        pump(0.5)
        sc = w._left_panel_scroll
        check("the panel can scroll sideways when it must",
              sc.horizontalScrollBarPolicy() != Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        for pct in (150, 200):
            w._on_text_size(0, pct)
            pump(0.6)
            vp = sc.viewport()
            need = sc.widget().minimumSizeHint().width()
            check(f"{pct} %: the panel is at least as wide as its controls", vp.width() >= need, (vp.width(), need))
            stop = w._btn_stop
            right = stop.mapTo(sc.widget(), QPoint(stop.width(), 0)).x()
            check(f"{pct} %: Stop fits inside the panel", right <= vp.width() + sc.horizontalScrollBar().value(),
                  (right, vp.width()))
    finally:
        TS.apply(app, 100)
        w.close()
        pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
