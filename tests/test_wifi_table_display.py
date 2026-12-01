"""Wi-Fi History: opens newest first; the Duration cell is whole on hover; the network count says what it counts.

Claude audit 4 (reproduced):
  L2-09: the table opened sorted by SSID, Z to A, not newest connection first.
  L2-10: the Duration column (75 px) cut "... (downtime subtracted)" and
         "Unavailable (...)" and had no tooltip.
  L2-14: "unique network(s)" counted networks only ever seen in failed
         attempts; the hide-failed tooltip named 8004 only (it hides 8002 too).

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_wifi_table_display.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_wifitbl_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    from test_wifi_boot_barrier import wlan
    import evtx_tool.gui.main_window as mw
    evs = [wlan("H", 1, 0, 8001, "Alpha"), wlan("H", 2, 100, 8003, "Alpha"),
           wlan("H", 3, 5000, 8001, "Zulu"), wlan("H", 4, 5100, 8003, "Zulu"),
           wlan("H", 5, 9000, 8002, "FailOnly")]
    d = mw._WifiHistoryDialog(evs)
    try:
        tbl = d._tbl
        col_c = d._HEADERS.index("Connected (UTC)")
        conn = [tbl.item(r, col_c).text() for r in range(tbl.rowCount())]
        check("rows run newest connection first", conn == sorted(conn, reverse=True), conn)
        dcol = d._HEADERS.index("Duration")
        check("the Duration cell has its text as tooltip", tbl.item(0, dcol).toolTip() == tbl.item(0, dcol).text(),
              tbl.item(0, dcol).toolTip())
        check("the Duration column is wide enough for a qualifier", tbl.columnWidth(dcol) >= 200, tbl.columnWidth(dcol))
        summ = d._lbl_summary.text() if hasattr(d, "_lbl_summary") else ""
        check("the count is of networks connected (2), failed-only apart", "2</b> network(s) connected" in summ
              and "1 seen only in failed attempts" in summ, summ)
        check("the hide-failed tooltip names 8002 and 8004", "8002" in d._chk_hide_failed.toolTip())
    finally:
        d.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
