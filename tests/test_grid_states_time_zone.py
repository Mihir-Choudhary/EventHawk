"""The main grid and the detail pane say which time zone the times are in.

Claude audit 4, L7-06 (Medium): a raw "...T10:09:12Z" showed as 15:39:12 on
a UTC+5:30 PC with the default Local zone, and nothing in the main window
said "local" or "UTC": the Timestamp header had no zone and no tooltip, nor
did the detail pane.  A screenshot pasted into a report could not be read.
The header now reads "Timestamp (<zone>)" in both modes, with a tooltip, and
follows a zone change; the detail pane names the zone after the time.

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_grid_states_time_zone.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_tzhdr_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui import models as M
    from evtx_tool.gui.main_window import MainWindow

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    H = Qt.Orientation.Horizontal
    D, T = Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole
    try:
        M.set_tz_config("utc")
        m = M.EventTableModel()
        hdr = m.headerData(M.COL_TS, H, D)
        check("Normal grid: the Timestamp header names UTC", hdr == "Timestamp (UTC)", hdr)
        check("…with a tooltip naming the zone", "UTC" in str(m.headerData(M.COL_TS, H, T) or ""),
              m.headerData(M.COL_TS, H, T))
        M.set_tz_config("custom", custom_offset_min=330)
        hdr = m.headerData(M.COL_TS, H, D)
        check("…and follows a zone change", hdr == "Timestamp (UTC+05:30)", hdr)
        M.set_tz_config("local")
        check("…'local time' for Local", m.headerData(M.COL_TS, H, D) == "Timestamp (local time)",
              m.headerData(M.COL_TS, H, D))
        check("other headers are unchanged", m.headerData(M.COL_EID, H, D) == m.column_title(M.COL_EID),
              m.headerData(M.COL_EID, H, D))
        from evtx_tool.gui.heavyweight_model import ArrowTableModel as HM
        try:
            hm = HM()
        except TypeError:
            hm = HM.__new__(HM)
        try:
            hh = hm.headerData(M.COL_TS, H, D)
        except Exception as exc:                                    # noqa: BLE001
            hh = repr(exc)
        check("Juggernaut grid: the header names the zone too", hh == "Timestamp (local time)", hh)
        M.set_tz_config("utc")
        w = MainWindow()
        ev = {"event_id": 4624, "channel": "Security", "computer": "H", "record_id": 1, "source_file": "a.evtx",
              "timestamp": "2024-01-01T10:09:12.000000Z", "level_name": "Information", "event_data": {}}
        w._last_detail_key = None
        w._render_event_detail(ev)
        pump(0.2)
        html = ""
        for name in ("_detail_view", "_detail_browser", "_txt_detail", "_detail_text"):
            wd = getattr(w, name, None)
            if wd is not None and hasattr(wd, "toHtml"):
                html = wd.toHtml()
                break
        check("the detail pane names the zone next to the time", "10:09:12" in html and "(UTC)" in html,
              html[html.find("10:09"):html.find("10:09") + 60] if "10:09" in html else html[:80])
        w.close()
        pump(0.2)
    finally:
        M.set_tz_config("utc")
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
