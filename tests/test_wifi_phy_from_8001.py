"""Wi-Fi History shows the PHY that the connect event (8001) records.

Claude audit 4, L2-07 (reproduced: blank on all 146 rows of a real log,
though every 8001 carries PHYType): the PHY was read from 11001 only, whose
records often hold none.  8001's PHYType is used; an 11001 value still wins.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_wifi_phy_from_8001.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T                                   # noqa: F401
    from test_wifi_boot_barrier import wlan
    import evtx_tool.gui.main_window as mw
    c = wlan("H", 1, 0, 8001, "NetA")
    c["event_data"]["PHYType"] = "802.11ax"
    ss = mw._WifiHistoryDialog._build_sessions([c, wlan("H", 2, 100, 8003, "NetA")])
    check("one session (not vacuous)", len(ss) == 1, len(ss))
    check("its PHY is 8001's", ss and ss[0]["phy_label"] == "802.11ax", ss[0]["phy_label"] if ss else None)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
