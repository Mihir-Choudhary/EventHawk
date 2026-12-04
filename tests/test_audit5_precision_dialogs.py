"""View > Timestamp Precision reaches the open Logon Sessions and System Activity windows.

Gemini audit 5, GEM5-21 (reproduced by Claude): a precision change re-drew
the grids and the 2.0 views but not the open Logon Sessions, Wi-Fi, Remote
Assistance and System Activity windows; System Activity kept the digits it
was opened with for its filtering and exports too.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_precision_dialogs.py
"""
import os
import re
import sys
import tempfile
from datetime import timedelta

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_a5prec_")   # the change is saved
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402
from test_wifi_boot_barrier import kernel_boot                      # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


US = re.compile(r"\d\d:\d\d:\d\d\.\d{6}")


def cells(tbl):
    return " | ".join(tbl.item(r, c).text() for r in range(tbl.rowCount()) for c in range(tbl.columnCount())
                      if tbl.item(r, c) is not None)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.analysis import system_activity as sa
    from evtx_tool.gui.system_activity_dialog import SystemActivityDialog
    from evtx_tool.gui.models import set_ts_precision
    set_ts_precision(0)
    w = mw.MainWindow()
    set_ts_precision(0)
    sec = lambda eid, s, lid: T.ev(r"C:\c\HOST-A-Security.evtx", 100 + int(s), "HOST-A",           # noqa: E731
                                   T.T0 + timedelta(seconds=s), eid,
                                   data={"TargetLogonId": lid, "TargetUserName": "user1", "LogonType": "2"})
    logon = mw._LogonSessionDialog(events=[sec(4624, 0.123456, "0x77"), sec(4634, 60.654321, "0x77")],
                                   on_filter_fn=lambda *a: None)
    evs = [kernel_boot("HOST-A", 1, 0.123456, start=0), kernel_boot("HOST-A", 2, 3600.5, start=3600)]
    sysact = SystemActivityDialog(sa.build([e for e in evs if sa.relevant(e)]), digits=0, events=evs)
    try:
        logon.show()
        sysact.show()
        T.pump(100)
        before_l = cells(logon._tbl)
        check("seconds: no fraction in the Logon Sessions table (not vacuous)", not US.search(before_l), before_l[:120])
        w._on_ts_precision_changed(6)
        T.pump(100)
        after_l = cells(logon._tbl)
        check("microseconds: the open Logon Sessions window shows them", bool(US.search(after_l)), after_l[:160])
        check("the open System Activity window uses the new digits", sysact._digits == 6, sysact._digits)
        t = sysact._current_table()
        hdr = [t.horizontalHeaderItem(c).text() for c in range(t.columnCount())]
        sc = next((c for c, h in enumerate(hdr) if h.lower().startswith("start")), None)
        start = t.item(0, sc).text() if sc is not None and t.rowCount() else ""
        check("its Start column shows microseconds", bool(US.search(start)), (hdr, start))
    finally:
        set_ts_precision(0)
        logon.close()
        sysact.close()
        w.close()
        T.pump(100)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
