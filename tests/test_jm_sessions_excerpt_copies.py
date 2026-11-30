"""Juggernaut's Logon Sessions keep Event Viewer's record ID, so excerpt copies collapse.

Gemini audit 4, GEM4-19 (reproduced by Claude on the two real DonPapi
excerpts: 31 sessions -> 16, as Normal mode): the Juggernaut query and event
dicts left out event_record_id, so two excerpts of one Security log (header
record numbers renumbered from 1) doubled every session; Normal mode was
fixed for this in L1-01.

Synthetic rows only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_sessions_excerpt_copies.py
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_jmexc_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    from evtx_tool.analysis.logon_sessions import build_sessions
    from evtx_tool.gui.main_window import _jm_logon_row_event
    ed = json.dumps({"TargetLogonId": "0x51", "LogonType": "3", "TargetUserName": "u1"})
    SA = "Microsoft-Windows-Security-Auditing"
    # The same 4624 in two excerpts: header record 1 in one, 7 in the other;
    # Event Viewer's id 7883 in both.
    rows = [("a.evtx", 1, 4624, "H", "2024-01-01 10:00:00", ed, "Security", SA, 7883),
            ("b.evtx", 7, 4624, "H", "2024-01-01 10:00:00", ed, "Security", SA, 7883)]
    evs = [_jm_logon_row_event(r) for r in rows]
    check("the event dict carries Event Viewer's record ID", [e["event_record_id"] for e in evs] == [7883, 7883])
    ss = build_sessions(evs)
    check("the two copies are one session", len(ss) == 1, len(ss))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
