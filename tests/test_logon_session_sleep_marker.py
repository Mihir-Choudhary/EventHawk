"""Logon Sessions: a session the host slept through says so; its duration stays wall-clock.

Claude audit 4, L1-14 (reproduced: 1 real session, 34 h with 17 h asleep):
Logon Session durations include host sleep with no sign of it, while the
Wi-Fi and Remote Assistance browsers account for it.  A logged-on session
stays logged on while the host sleeps, so the duration is not reduced; the
cell says "(includes time asleep)" and its tooltip gives how long.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_logon_session_sleep_marker.py
"""
import os
import sys
import tempfile
from datetime import timedelta

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_lsleep_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    from test_sleep_downtime import sleep_pt
    from evtx_tool.gui.main_window import _LogonSessionDialog

    def sec(eid, s, lid):
        e = T.ev(r"C:\c\HOST-A-Security.evtx", 100 + s, "HOST-A", T.T0 + timedelta(seconds=s), eid,
                 data={"TargetLogonId": lid, "TargetUserName": "user1", "TargetDomainName": "HOST-A",
                       "LogonType": "2"})
        return e
    evs = [sec(4624, 0, "0x77"), sleep_pt("HOST-A", 1, 1000, 4600), sec(4634, 7200, "0x77"),
           sec(4624, 8000, "0x88"), sec(4634, 9000, "0x88")]
    d = _LogonSessionDialog(events=evs, on_filter_fn=lambda *a: None)
    try:
        tbl = d._tbl
        dcol = next(c for c in range(tbl.columnCount()) if tbl.horizontalHeaderItem(c).text().startswith("Duration"))
        cells = [(tbl.item(r, dcol).text(), tbl.item(r, dcol).toolTip()) for r in range(tbl.rowCount())]
        slept = [c for c in cells if "asleep" in c[0]]
        check("two sessions (not vacuous)", len(cells) == 2, cells)
        check("the one the host slept through says so", len(slept) == 1, cells)
        check("its duration is still the wall-clock 2h 00m 00s", slept and slept[0][0].startswith("2h 00m 00s"),
              slept)
        check("the tooltip gives the hour asleep", slept and "1h 00m 00s" in slept[0][1], slept)
        d2 = _LogonSessionDialog(events=evs, on_filter_fn=lambda *a: None, sessions=d._all_sessions)
        again = [d2._tbl.item(r, dcol).text() for r in range(d2._tbl.rowCount())]
        check("reopened on the same sessions, marked once", sum(t.count("asleep") for t in again) == 1, again)
        d2.close()
    finally:
        d.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
