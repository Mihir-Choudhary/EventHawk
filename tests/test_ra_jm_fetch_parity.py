"""Juggernaut's remote-access fetch reads what Normal reads: the Admin channels, and the user SID.

Claude audit 4:
  L1-05 (reproduced): Classic RA rows showed the event's user SID in Normal
        and nothing in Juggernaut: the Juggernaut query did not read user_id.
  L1-16 (synthetic): Normal builds rows from RemoteAssistance/Admin and
        TerminalServices-LocalSessionManager/Admin; Juggernaut listed the
        Operational channels only.

Synthetic dataset.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ra_jm_fetch_parity.py
"""
import json
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import pyarrow as pa
    import pyarrow.parquet as pq
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    from evtx_tool.core.heavyweight.engine import _MANIFEST_FILENAME, _make_schema
    from evtx_tool.gui.main_window import _RemoteAssistJMFetchWorker
    tmp = tempfile.mkdtemp(prefix="eh_rajm_")
    try:
        rows = []
        for i, ch in enumerate(("Microsoft-Windows-RemoteAssistance/Operational",
                                "Microsoft-Windows-RemoteAssistance/Admin",
                                "Microsoft-Windows-TerminalServices-LocalSessionManager/Admin"), 1):
            rows.append({"record_id": i, "event_record_id": i, "event_id": 1, "level": 4, "level_name": "Information",
                         "timestamp_utc": f"2026-01-01 10:00:0{i}", "channel": ch, "provider": ch.split("/")[0],
                         "computer": "H", "source_file": "ra.evtx", "event_data_json": json.dumps({}),
                         "user_id": "S-1-5-21-1-2-3-1001"})
        shard = os.path.join(tmp, "s0.parquet")
        pq.write_table(pa.Table.from_pylist(rows, schema=_make_schema()), shard)
        with open(os.path.join(tmp, _MANIFEST_FILENAME), "w", encoding="utf-8") as fh:
            json.dump([shard], fh)
        got = {}
        wk = _RemoteAssistJMFetchWorker(tmp)
        wk.finished.connect(lambda evs, _t: got.setdefault("evs", evs))
        wk.fetch_error.connect(lambda k, m: got.setdefault("err", (k, m)))
        wk.run()
        evs = got.get("evs") or []
        chans = sorted(e["channel"] for e in evs)
        check("the Operational channel is read (not vacuous)", any(c.endswith("RemoteAssistance/Operational")
                                                                  for c in chans), got.get("err"))
        check("L1-16: both Admin channels are read", sum(c.endswith("/Admin") for c in chans) == 2, chans)
        check("L1-05: the user SID is read", evs and all(e.get("user_id") == "S-1-5-21-1-2-3-1001" for e in evs),
              [e.get("user_id") for e in evs])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
