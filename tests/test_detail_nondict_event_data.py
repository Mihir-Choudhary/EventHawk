"""The detail pane shows event data that is not named fields, without crashing.

Gemini audit 4, GEM4-37 (reproduced by Claude): an event whose event_data is
a bare value or a list (not a dict) raised AttributeError on .items() in
_render_event_detail.  The value is now shown as "(data)".

Synthetic events; settings in a temp folder.
Run: QT_QPA_PLATFORM=offscreen python tests/test_detail_nondict_event_data.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_nondict_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    try:
        for rid, (label, data) in enumerate((("a bare text value", "synthetic payload text"),
                                             ("a list", ["item-one", "item-two"])), 3):
            ev = {"event_id": 9, "timestamp": "2026-08-09T17:28:00Z", "channel": "Test", "provider": "T",
                  "computer": "HOST-01", "level": 4, "level_name": "Information", "source_file": "t.evtx",
                  "event_record_id": rid, "record_id": rid, "event_data": data}
            try:
                w._render_event_detail(ev)
                text = w._detail_browser.toPlainText()
                err = ""
            except Exception as e:                                  # noqa: BLE001
                text, err = "", repr(e)
            want = data if isinstance(data, str) else data[0]
            check(f"{label}: rendered, and the value is shown", not err and want in text, err)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
