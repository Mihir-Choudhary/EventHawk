"""A Classic Remote Assistance session with a quiet spell stays one row with its duration.

Claude audit 4, L1-04 (Medium): a real session (16 begun, 21 control
granted, 8 minutes quiet, 18 remote disconnect, 19) appeared as two rows,
"Start logged (no end)" and "Partial (no start)", duration Unavailable,
although both ends were logged.  The events carry no LocalFQDNName or
UserName, so they were grouped by time within 120 s.  A begun, unended
session on the host now takes its later events (no restart between).

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_classic_ra_quiet_spell.py
"""
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_raqs_")
RA = "Microsoft-Windows-RemoteAssistance/Operational"
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, second, rid, chan=RA, prov="Microsoft-Windows-RemoteAssistance", ed=None):
    ts = (datetime(2024, 1, 1, 11, tzinfo=timezone.utc) + timedelta(seconds=second)).strftime(
        "%Y-%m-%dT%H:%M:%S.000000Z")
    return {"event_id": eid, "channel": chan, "provider": prov, "computer": "SYNTH-HOST", "timestamp": ts,
            "record_id": rid, "source_file": "synthetic.evtx", "event_data": dict(ed or {})}


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.main_window import _RemoteAssistanceDialog as D
    evs = [ev(16, 0, 1), ev(21, 30, 2), ev(18, 536, 3), ev(19, 579, 4)]
    ra = [r for r in D._build_sessions(evs) if r["type"] == "Classic RA"]
    check("one row for the session", len(ra) == 1, len(ra))
    # The app's rule for both ends logged: 16 to the later disconnect (19).
    check("…with the duration 16 -> last disconnect (579 s)", bool(ra) and ra[0].get("duration_secs") == 579,
          [r.get("duration_secs") for r in ra])
    # A restart in the quiet spell: the later events are not joined to it.
    kg = "Microsoft-Windows-Kernel-General"
    evs2 = evs[:2] + [ev(13, 200, 10, chan="System", prov=kg, ed={"StopTime": ""}),
                      ev(12, 300, 11, chan="System", prov=kg, ed={"StartTime": ""})] + evs[2:]
    for e in evs2:
        if e["event_id"] in (12, 13):
            e["event_data"] = {("StopTime" if e["event_id"] == 13 else "StartTime"): e["timestamp"]}
    ra2 = [r for r in D._build_sessions(evs2) if r["type"] == "Classic RA"]
    check("with a restart between, the halves stay apart (no duration)", len(ra2) == 2, len(ra2))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
