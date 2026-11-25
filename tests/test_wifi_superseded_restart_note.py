"""A Wi-Fi session with no logged disconnect says when the host restarted after it.

Claude audit 4, L2-05 (Medium): 63 of 120 real connections read
"Unavailable (no disconnect logged)" with empty Notes, although for 61 of
them the host was shut down and started again before the next connect, so
the session ended by that shutdown at the latest.  The last open session
already got that note; sessions closed by the next connect did not, and
docs/10e says the notes explain the bound.  No duration is invented: it
stays Unavailable.

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_wifi_superseded_restart_note.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_wifi_sup_")
CHECKS = []
WLAN = "Microsoft-Windows-WLAN-AutoConfig/Operational"
KG = "Microsoft-Windows-Kernel-General"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def wl(ts, rid):
    return {"event_id": 8001, "channel": WLAN, "computer": "WS1", "timestamp": ts, "record_id": rid,
            "source_file": "WLAN.evtx", "event_data": {"InterfaceGuid": "{11111111-2222-3333-4444-555555555555}",
                                                        "SSID": "LabNet", "ProfileName": "LabNet",
                                                        "BSSID": "00:11:22:33:44:55"}}


def kg(eid, ts, rid, key):
    return {"event_id": eid, "channel": "System", "provider": KG, "computer": "WS1", "timestamp": ts,
            "record_id": rid, "source_file": "System.evtx", "event_data": {key: ts}}


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.main_window import _WifiHistoryDialog
    evs = [wl("2024-01-01T10:00:00.000000Z", 1),
           kg(13, "2024-01-01T12:00:00.000000Z", 2, "StopTime"),
           kg(12, "2024-01-01T13:00:00.000000Z", 3, "StartTime"),
           wl("2024-01-01T13:05:00.000000Z", 4)]
    d = _WifiHistoryDialog(events=evs)
    first = min(d._all_sessions, key=lambda s: s["connect_ts"])
    print("  first:", first["duration"], "|", first.get("notes"))
    check("the session closed by the next connect has a note", bool(first.get("notes")), first.get("notes"))
    check("…naming the shutdown", "shut down" in str(first.get("notes", "")).lower(), first.get("notes"))
    check("…and no duration is invented", str(first["duration"]).startswith("Unavailable")
          and first.get("duration_secs", -1) == -1, first["duration"])
    d.close()
    # No restart between: no restart note.
    d2 = _WifiHistoryDialog(events=[wl("2024-01-01T10:00:00.000000Z", 1), wl("2024-01-01T13:05:00.000000Z", 4)])
    f2 = min(d2._all_sessions, key=lambda s: s["connect_ts"])
    check("without a restart between, no restart note", not f2.get("notes"), f2.get("notes"))
    d2.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
