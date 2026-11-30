"""A Wi-Fi disconnect with no connect in the loaded logs is listed, not dropped.

Claude audit 4, L2-08 (Low): an 8003 whose connect is not in the logs (the
log starts mid-session) was skipped; a log holding only that read "0
session(s) | 0 unique network(s)" with no note.  It is now a row with no
start, no duration and a note saying why.

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_wifi_orphan_disconnect.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_wifior_")
WLAN = "Microsoft-Windows-WLAN-AutoConfig/Operational"
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def wl(eid, ts, rid):
    return {"event_id": eid, "channel": WLAN, "computer": "WS1", "timestamp": ts, "record_id": rid,
            "source_file": "WLAN.evtx", "event_data": {"InterfaceGuid": "{11111111-2222-3333-4444-555555555555}",
                                                        "SSID": "LabNet", "ProfileName": "LabNet",
                                                        "BSSID": "00:11:22:33:44:55", "Reason": "0x0"}}


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.main_window import _WifiHistoryDialog
    d = _WifiHistoryDialog(events=[wl(8003, "2024-01-01T09:00:00.000000Z", 1),
                                   wl(8001, "2024-01-01T10:00:00.000000Z", 2),
                                   wl(8003, "2024-01-01T11:00:00.000000Z", 3)])
    try:
        rows = d._all_sessions
        check("both the orphan disconnect and the full session are listed", len(rows) == 2, len(rows))
        orph = [r for r in rows if not r.get("connect_ts")]
        check("the orphan has no start and no duration",
              len(orph) == 1 and orph[0]["duration_secs"] == -1 and "Unavailable" in orph[0]["duration"],
              [r.get("duration") for r in orph])
        check("…and a note saying why", bool(orph) and "no connect" in orph[0]["notes"].lower(),
              orph[0]["notes"] if orph else "")
        full = [r for r in rows if r.get("connect_ts")]
        check("the full session keeps its 1 h duration", len(full) == 1 and full[0]["duration_secs"] == 3600,
              [r.get("duration_secs") for r in full])
        check("the table shows both rows", d._tbl.rowCount() == 2, d._tbl.rowCount())
    finally:
        d.close()
        app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
