"""The event detail pane follows View > Text Size.

Claude audit 4, L7-04 (Medium): at 200 % every control was 18 pt but the
event detail, the text analysts read most, stayed 9 pt (and its section
titles 8 pt): the HTML wrote fixed point sizes, which the scaled app font
does not change.  The sizes now scale, and the shown event is re-drawn when
the level changes.

Synthetic event.
Run: QT_QPA_PLATFORM=offscreen python tests/test_detail_text_size.py
"""
import os
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_dts_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sizes(w):
    # The size of the text itself (first fragment), not toHtml(): its body
    # style carries the document default, which follows the app font anyway.
    f = w._detail_browser.document().begin().begin().fragment()
    return [f.charFormat().font().pointSizeF()] if f.isValid() else []


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui import text_size as TS
    from evtx_tool.gui.main_window import MainWindow

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    ev = {"event_id": 4624, "channel": "Security", "computer": "H", "record_id": 1, "source_file": "a.evtx",
          "timestamp": "2024-01-01T10:09:12.000000Z", "level_name": "Information",
          "event_data": {"TargetUserName": "u1", "LogonType": "3"}}
    w = MainWindow()
    try:
        TS.apply(app, 100)
        w._render_event_detail(ev)
        pump(0.2)
        base = max(sizes(w) or [0])
        TS.apply(app, 200)
        w._render_event_detail(ev)
        pump(0.2)
        big = max(sizes(w) or [0])
        check("the detail text has a size at 100 %", base > 0, base)
        check("at 200 % the detail text is twice as large", base > 0 and abs(big - 2 * base) < 0.6, (base, big))
    finally:
        TS.apply(app, 100)
        w.close()
        pump(0.2)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
