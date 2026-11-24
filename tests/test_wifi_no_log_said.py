"""WiFi History says so when no WLAN-AutoConfig event is loaded, instead of "0 sessions".

With logs that hold no Microsoft-Windows-WLAN-AutoConfig/Operational event
(found driving the GUI on a public baseline with no WLAN log), the window read
"0 session(s) | 0 unique network(s)": the same as a machine that never used
Wi-Fi.  The log was simply not there.  Juggernaut mode fetches the power events
with the Wi-Fi ones, so it opened the same empty window.

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_wifi_no_log_said.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
CHECKS = []
WLAN = "Microsoft-Windows-WLAN-AutoConfig/Operational"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.main_window import _WifiHistoryDialog

    other = [{"event_id": 4624, "channel": "Security", "computer": "H1", "timestamp": "2024-01-01T10:00:00Z",
              "record_id": 1, "source_file": "Security.evtx", "event_data": {}},
             {"event_id": 6005, "channel": "System", "provider": "EventLog", "computer": "H1",
              "timestamp": "2024-01-01T09:00:00Z", "record_id": 2, "source_file": "System.evtx", "event_data": {}}]
    d = _WifiHistoryDialog(events=other)
    txt = d._lbl_summary.text()
    check("no WLAN-AutoConfig event: the summary says Wi-Fi use is not known",
          "No WLAN-AutoConfig" in txt and "not known" in txt, txt)
    d.close()

    conn = {"event_id": 8001, "channel": WLAN, "computer": "H1", "timestamp": "2024-01-01T10:00:00Z",
            "record_id": 3, "source_file": "WLAN.evtx",
            "event_data": {"InterfaceGuid": "{11111111-2222-3333-4444-555555555555}", "SSID": "LabNet",
                           "ProfileName": "LabNet", "BSSID": "00:11:22:33:44:55", "AuthenticationAlgorithm": "WPA2-Personal",
                           "CipherAlgorithm": "AES-CCMP", "InterfaceDescription": "Test adapter"}}
    d = _WifiHistoryDialog(events=other + [conn])
    txt = d._lbl_summary.text()
    check("with a WLAN-AutoConfig event: no 'not loaded' note", "No WLAN-AutoConfig" not in txt, txt)
    check("…and the session is counted", "<b>1</b> session" in txt, txt)
    d.close()

    # WLAN events of other IDs only: Juggernaut fetches only the connection IDs,
    # so both modes say the same: no connection events, Wi-Fi use not known.
    misc = dict(conn, event_id=4000, record_id=4)
    d = _WifiHistoryDialog(events=other + [misc])
    txt = d._lbl_summary.text()
    check("WLAN events of other IDs only: the note is shown (as Juggernaut sees it)",
          "No WLAN-AutoConfig" in txt, txt)
    d.close()
    app.processEvents()

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
