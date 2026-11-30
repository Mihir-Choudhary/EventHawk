"""Wi-Fi: a session superseded after a sleep is not "host restarted".

Gemini audit 4, GEM4-73 (reproduced by Claude; synthetic -- 0 such on the
real corpus): when an open 8001 was superseded by the next 8001 after a
sleep (Power-Troubleshooter 1, no restart), the session read "Unavailable
(host restarted, no disconnect logged)" with the flag reboot_between, while
its Notes described the sleep.  Only a restart says restarted; a sleep keeps
"no disconnect logged", with the sleep in the Notes.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_wifi_superseded_sleep.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402,F401
from test_wifi_boot_barrier import wlan                             # noqa: E402
from test_sleep_downtime import sleep_pt                            # noqa: E402
from test_wifi_downtime import down_up                              # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def first(sessions, host):
    s = sorted(sessions, key=lambda x: x["connect_ts"])         # one host per dataset
    return s[0] if s else {}


def main() -> int:
    import evtx_tool.gui.main_window as mw
    evs = [wlan("HOST-Z", 1, 0, 8001, "NetZ"), sleep_pt("HOST-Z", 10, 1000, 1600), wlan("HOST-Z", 2, 2000, 8001, "NetZ")]
    s = first(mw._WifiHistoryDialog._build_sessions(evs), "HOST-Z")
    check("a sleep between: not 'host restarted'", "restarted" not in str(s.get("duration")), s.get("duration"))
    check("... and no reboot_between flag", "reboot_between" not in (s.get("anomaly_flags") or []),
          s.get("anomaly_flags"))
    evs = [wlan("HOST-R", 1, 0, 8001, "NetR"), *down_up("HOST-R", 10, 1000, 1600), wlan("HOST-R", 2, 2000, 8001, "NetR")]
    s = first(mw._WifiHistoryDialog._build_sessions(evs), "HOST-R")
    check("a restart between: still 'host restarted'", "restarted" in str(s.get("duration")), s.get("duration"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
