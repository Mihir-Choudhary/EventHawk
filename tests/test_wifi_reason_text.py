"""WiFi History shows Windows' own disconnect / failure reason, not an 802.11 guess.

Claude audit 4, L2-01 (Medium): the Disconnect Reason column decoded the
WLAN-AutoConfig ReasonCode as an IEEE 802.11 reason.  The codes are Windows'
own, and the event carries its own text: code 5 read "AP too busy" where
Windows said a policy disabled auto-connect (39 of 56 real disconnects), and
8002's "PSK mismatch suspected" (a wrong password) was lost.  The event's
Reason / FailureReason text is shown, with its code.

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_wifi_reason_text.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_wifi_reason_")
CHECKS = []
WLAN = "Microsoft-Windows-WLAN-AutoConfig/Operational"
IFACE = "{11111111-2222-3333-4444-555555555555}"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, rid, **data):
    d = {"InterfaceGuid": IFACE, "SSID": "LabNet", "ProfileName": "LabNet", "BSSID": "00:11:22:33:44:55"}
    d.update(data)
    return {"event_id": eid, "channel": WLAN, "computer": "WS1", "timestamp": ts, "record_id": rid,
            "source_file": "WLAN.evtx", "event_data": d}


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.main_window import _WifiHistoryDialog
    evs = [ev(8001, "2024-01-01T10:00:00.000000Z", 1),
           ev(8003, "2024-01-01T11:00:00.000000Z", 2, ReasonCode="5",
              Reason="The network is disconnected because of a policy disabling auto connect."),
           ev(8002, "2024-01-01T12:00:00.000000Z", 3, ReasonCode="294932",
              FailureReason="PSK mismatch suspected")]
    d = _WifiHistoryDialog(events=evs)
    reasons = [s.get("disconnect_reason", "") for s in d._all_sessions]
    print("  reasons:", reasons)
    check("a disconnect shows Windows' own reason", any("policy disabling auto connect" in r for r in reasons))
    check("…not the 802.11 reading of its code", not any("too busy" in r.lower() for r in reasons))
    check("a failed connection shows its FailureReason", any("PSK mismatch suspected" in r for r in reasons))
    d.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
