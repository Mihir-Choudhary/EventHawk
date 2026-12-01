"""Remote-access durations keep their fraction of a second (outbound, inbound).

Claude audit 4, L1-15 (reproduced): durations were cut to whole seconds by
int(): 10:00:00.250 to 10:10:00.750 read "10m 00s", a real 3.29 s read "3s",
a sub-second session "0s"; the stored value was exact.  They are shown
exactly now (whole seconds still read as before).

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ra_duration_fraction.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
CH = "Microsoft-Windows-TerminalServices-RDPClient/Operational"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ms):
    ts = (datetime(2024, 1, 1, 10, tzinfo=timezone.utc) + timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return {"event_id": eid, "channel": CH, "computer": "SYNTH-HOST", "timestamp": ts, "record_id": eid + ms,
            "source_file": "synthetic.evtx", "event_data": {"Value": "SYNTH-DEST"}}


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])          # noqa: F841
    from evtx_tool.gui.main_window import _RemoteAssistanceDialog as Dialog

    def dur(evs):
        rows = [r for r in Dialog._build_sessions(evs) if r["type"] == "RDP (Outbound)"]
        return rows[0]["duration"] if len(rows) == 1 else None
    d1 = dur([ev(1024, 0), ev(1025, 250), ev(1026, 600_750)])
    check("10:00:00.250 to 10:10:00.750 reads 10m 00.5s", d1 == "10m 00.5s", d1)
    d2 = dur([ev(1024, 0), ev(1025, 0), ev(1026, 3_290)])
    check("3.29 s reads 3.29s", d2 == "3.29s", d2)
    d3 = dur([ev(1024, 0), ev(1025, 0), ev(1026, 60_000)])
    check("whole seconds read as before (60 s -> 1m 00s)", d3 == "1m 00s", d3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
