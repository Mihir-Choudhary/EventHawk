"""Logon sessions pair across host-name forms; the session filter keeps Sysmon events.

Gemini audit 4, GEM4-18 (reproduced by Claude): a 4624 from "HOST-A" and
its 4634 from "host-a" (or the FQDN) were two orphan sessions, and the
session filter missed half the events.  GEM4-17: "Filter to Selected
Session" dropped every Sysmon event, whose field is "LogonId" (2,834 real
Sysmon events of a session's 5,799).

Synthetic events through the real models.
Run: QT_QPA_PLATFORM=offscreen python tests/test_session_host_forms_sysmon.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_sesshost_")
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    from evtx_tool.analysis.logon_sessions import build_sessions
    from evtx_tool.gui.models import EventFilterProxyModel, EventTableModel
    on = {"event_id": 4624, "provider": SA, "channel": "Security", "computer": "HOST-A",
          "timestamp": "2024-01-01T10:00:00Z", "record_id": 1, "source_file": "Security.evtx",
          "event_data": {"TargetLogonId": "0x5a5", "LogonType": "2", "TargetUserName": "u1",
                         "TargetDomainName": "LAB"}}
    off = dict(on, event_id=4634, computer="host-a.corp.example", timestamp="2024-01-01T11:00:00Z", record_id=2,
               event_data={"TargetLogonId": "0x5a5", "LogonType": "2", "TargetUserName": "u1"})
    sy = {"event_id": 1, "provider": "Microsoft-Windows-Sysmon", "channel": "Microsoft-Windows-Sysmon/Operational",
          "computer": "HOST-A", "timestamp": "2024-01-01T10:30:00Z", "record_id": 3, "source_file": "Sysmon.evtx",
          "event_data": {"LogonId": "0x5a5", "Image": r"C:\Windows\System32\cmd.exe", "User": "LAB\\u1"}}
    ss = build_sessions([on, off])
    check("the logon and its logoff are one session", len(ss) == 1 and ss[0].get("logoff_ts"),
          [(s.get("computer"), s.get("logon_ts"), s.get("logoff_ts")) for s in ss])
    check("…shown with the host as logged", bool(ss) and ss[0].get("computer") == "HOST-A",
          [s.get("computer") for s in ss])
    m = EventTableModel()
    m.set_events([on, off, sy])
    px = EventFilterProxyModel()
    px.setSourceModel(m)
    px.set_session_filter("0x5a5", computer="HOST-A") if "computer" in px.set_session_filter.__code__.co_varnames \
        else px.set_session_filter("0x5a5")
    rows = sorted(m.get_event(px.mapToSource(px.index(r, 0)).row())["record_id"] for r in range(px.rowCount()))
    check("the session filter keeps the FQDN logoff and the Sysmon event", rows == [1, 2, 3], rows)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
