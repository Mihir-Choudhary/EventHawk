"""WiFi History and System Activity close when the loaded data changes.

Found driving the GUI: with every tool open, loading another machine's logs
closed Logon Sessions, Remote Assistance and Computer Normalisation, and the
2.0 views said "the loaded data changed", but WiFi History and System Activity
stayed open showing the FIRST machine's sessions and power periods with no
note at all, read as the new data.  They now close with the others, both on a
new load and on clearing the results.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_stale_tool_windows_closed.py
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
CHECKS = []
WLAN = "Microsoft-Windows-WLAN-AutoConfig/Operational"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def events(host):
    return [
        {"event_id": 12, "channel": "System", "provider": "Microsoft-Windows-Kernel-General", "computer": host,
         "timestamp": "2024-01-01T08:00:00.000000Z", "record_id": 1, "source_file": f"{host}-System.evtx",
         "event_data": {"StartTime": "2024-01-01T08:00:00.000000Z"}},
        {"event_id": 13, "channel": "System", "provider": "Microsoft-Windows-Kernel-General", "computer": host,
         "timestamp": "2024-01-01T18:00:00.000000Z", "record_id": 2, "source_file": f"{host}-System.evtx",
         "event_data": {"StopTime": "2024-01-01T18:00:00.000000Z"}},
        {"event_id": 8001, "channel": WLAN, "computer": host, "timestamp": "2024-01-01T09:00:00.000000Z",
         "record_id": 3, "source_file": f"{host}-WLAN.evtx",
         "event_data": {"InterfaceGuid": "{11111111-2222-3333-4444-555555555555}", "SSID": "LabNet",
                        "ProfileName": "LabNet", "BSSID": "00:11:22:33:44:55"}},
    ]


def alive_visible(x):
    try:
        return x is not None and x.isVisible()
    except RuntimeError:
        return False


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    w = MainWindow()
    w.show()
    for how in ("a new load", "clearing the results"):
        w._on_parse_finished(events("HOST-A"), None, False, False, None)
        pump(1)
        w._open_wifi_history_dialog(w._events)
        w._open_system_activity(w._events)
        pump(1)
        wifi, sa = w._wifi_history_dlg, w._system_activity_dlg
        check(f"{how}: both windows open on the first data", alive_visible(wifi) and alive_visible(sa))
        if how == "a new load":
            w._on_parse_finished(events("HOST-B"), None, False, False, None)
        else:
            w._clear_results()
        pump(1)
        check(f"{how}: WiFi History no longer shows the old data", not alive_visible(wifi))
        check(f"{how}: System Activity no longer shows the old data", not alive_visible(sa))
    w.close()
    pump(1)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
