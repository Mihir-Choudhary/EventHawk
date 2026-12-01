"""Wi-Fi durations are measured from the exact times, so a 60.879 s session is not "SHORT".

Claude audit 4, L2-11 (reproduced): measured durations came from whole-second
timestamps (up to 1 s off: 60.879 s stored as 60, 1.881 s as 1), enough to
put the SHORT_SESSION flag (under 60 s) on the wrong side.  The stored value
is exact now; the label at the default precision is still whole seconds.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_wifi_duration_exact.py
"""
import os
import sys
from datetime import timedelta

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    from test_wifi_boot_barrier import wlan
    import evtx_tool.gui.main_window as mw

    def at(e, secs):
        e["timestamp"] = T.iso(T.T0 + timedelta(seconds=secs))
        return e
    evs = [at(wlan("H", 1, 0, 8001, "NetA"), 0.2), at(wlan("H", 2, 61, 8003, "NetA"), 61.079),   # 60.879 s
           at(wlan("H", 3, 100, 8001, "NetB"), 100.9), at(wlan("H", 4, 160, 8003, "NetB"), 160.8)]  # 59.9 s
    ss = sorted(mw._WifiHistoryDialog._build_sessions(evs), key=lambda s: s["connect_ts"])
    check("two sessions (not vacuous)", len(ss) == 2, len(ss))
    a, b = ss
    check("60.879 s is stored exactly", abs(a["duration_secs"] - 60.879) < 1e-6, a["duration_secs"])
    check("...and is not flagged SHORT_SESSION", "SHORT_SESSION" not in a["anomaly_flags"], a["anomaly_flags"])
    check("59.9 s is flagged SHORT_SESSION", "SHORT_SESSION" in b["anomaly_flags"], (b["duration_secs"],
                                                                                       b["anomaly_flags"]))
    check("the default label is whole seconds", a["duration"] == "1m 00s", a["duration"])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
