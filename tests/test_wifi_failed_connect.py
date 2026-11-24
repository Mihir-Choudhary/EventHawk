"""A failed Wi-Fi connection (8002) never ends another connection (Codex FUL-02).

WLAN-AutoConfig 8002 means "failed to connect"; 8003 means "disconnected".
The pairing treated both alike and closed the interface's open session on
either, even for a different profile: a failed attempt to reach network B
ended network A's live session, gave it a numeric duration and a disconnect
time the log never recorded, and left A's real 8003 orphaned and the failed
attempt unlisted.

Expected: an 8002 ends only a failed attempt (8004) on its own profile; an
8002 with nothing to end is listed as a failed connection with no duration;
an end event for another profile never closes a session.  Both modes use the
same builder (_WifiHistoryDialog._build_sessions; JM fetches the same events).
Synthetic events only.

Run: python tests/test_wifi_failed_connect.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

from test_wifi_boot_barrier import wlan                               # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def rows(evs):
    from evtx_tool.gui.main_window import _WifiHistoryDialog
    out = _WifiHistoryDialog._build_sessions(evs)
    return sorted(((s["ssid"], s["connect_ts"], bool(s["disconnect_ts"]), s["duration_secs"],
                    s["duration"]) for s in out), key=lambda r: (r[1], r[0]))


def main() -> int:
    print("=== A connected, B fails, A disconnects ===")
    r = rows([wlan("h", 1, 0, 8001, "NetA"), wlan("h", 2, 5, 8002, "NetB"), wlan("h", 3, 10, 8003, "NetA")])
    a = [x for x in r if x[0] == "NetA"]
    b = [x for x in r if x[0] == "NetB"]
    check("A's session ends at A's own disconnect: 10 s", len(a) == 1 and a[0][2] and a[0][3] == 10, r)
    check("B's failed attempt is listed", len(b) == 1, r)
    check("…with no numeric duration", len(b) == 1 and b[0][3] < 0, b)
    check("…and reads as a failed connection", len(b) == 1 and "fail" in b[0][4].lower(), b)

    print("\n=== A connected, B fails, no disconnect of A logged ===")
    r = rows([wlan("h", 1, 0, 8001, "NetA"), wlan("h", 2, 5, 8002, "NetB")])
    a = [x for x in r if x[0] == "NetA"]
    check("A stays open: no disconnect time, no duration", len(a) == 1 and not a[0][2] and a[0][3] < 0, a)

    print("\n=== an 8002 does not end a successful connection of the same profile ===")
    r = rows([wlan("h", 1, 0, 8001, "NetA"), wlan("h", 2, 5, 8002, "NetA"), wlan("h", 3, 20, 8003, "NetA")])
    a = [x for x in r if x[3] >= 0]
    check("the connection ends at the 8003: 20 s", len(a) == 1 and a[0][3] == 20, r)

    print("\n=== an 8003 for another profile does not close the session ===")
    r = rows([wlan("h", 1, 0, 8001, "NetA"), wlan("h", 2, 5, 8003, "NetB")])
    check("no numeric duration from another profile's disconnect", all(x[3] < 0 for x in r), r)

    print("\n=== unchanged: a failed attempt (8004) ended by its 8002, a plain 8001 -> 8003 ===")
    r = rows([wlan("h", 1, 0, 8004, "NetC"), wlan("h", 2, 3, 8002, "NetC")])
    check("8004 -> 8002 of the same profile still pairs (one row)", len(r) == 1 and r[0][2], r)
    r = rows([wlan("h", 1, 0, 8001, "NetA"), wlan("h", 2, 30, 8003, "NetA")])
    check("8001 -> 8003 still pairs: 30 s", len(r) == 1 and r[0][3] == 30, r)

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
