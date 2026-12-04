"""Juggernaut's date / hour expressions survive one unreadable timestamp in any time zone.

Gemini audit 5, GEM5-23 (reproduced by Claude): under a non-UTC display
zone the Timestamp date / hour expression CAST every timestamp_utc to a
TIMESTAMP; one malformed value made the whole query fail, so the date filter
failed open, the Timestamp popup did not open and every other column popup
failed through the cascade WHERE.  An unreadable time now shows its raw text,
as in Normal mode, and the others convert.

Synthetic Parquet.  Run: python tests/test_audit5_jm_bad_timestamp.py
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import duckdb
    import pyarrow as pa
    import pyarrow.parquet as pq
    from evtx_tool.core.heavyweight.engine import _make_schema
    from evtx_tool.gui import models
    from evtx_tool.gui.jm_col_worker import _timestamp_date_expr, _timestamp_hour_expr, build_cascade_where
    tmp = tempfile.mkdtemp(prefix="eh_a5ts_")
    saved = dict(models._tz_state)
    try:
        rows = [{"record_id": i, "event_id": 1, "timestamp_utc": t, "channel": "C", "provider": "P",
                 "computer": "H", "source_file": "s.evtx", "event_data_json": "{}"}
                for i, t in enumerate(["2024-01-01 20:00:00.000000", "garbage-time", "2024-01-02 01:00:00.000000"], 1)]
        shard = os.path.join(tmp, "s.parquet")
        pq.write_table(pa.Table.from_pylist(rows, schema=_make_schema()), shard)
        con = duckdb.connect()
        con.execute(f"CREATE VIEW events AS SELECT * FROM read_parquet('{shard}')".replace("\\", "/"))
        for label, st in (("Asia/Kolkata", {"mode": "specific", "specific": "Asia/Kolkata"}),
                          ("custom +05:30", {"mode": "custom", "custom_offset_min": 330})):
            models._tz_state.clear()
            models._tz_state.update(st)
            try:
                got = con.execute(f"SELECT record_id, {_timestamp_date_expr()}, {_timestamp_hour_expr()} "
                                  "FROM events ORDER BY record_id").fetchall()
                err = ""
            except Exception as e:                                       # noqa: BLE001
                got, err = [], repr(e)[:120]
            check(f"{label}: the date / hour query runs", not err, err)
            check(f"{label}: valid times convert (20:00Z -> 2024-01-02 01)",
                  bool(got) and got[0][1] == "2024-01-02" and got[0][2].startswith("2024-01-02 01"), got)
            check(f"{label}: the unreadable time shows its own text", bool(got) and str(got[1][1]).startswith("garbage"),
                  got)
            where, params = build_cascade_where("channel", [{"key": "timestamp_date", "value": "2024-01-02",
                                                              "include": True}])
            try:
                n = con.execute(f"SELECT count(*) FROM events WHERE {where}", params).fetchone()[0]
                err = ""
            except Exception as e:                                       # noqa: BLE001
                n, err = -1, repr(e)[:120]
            check(f"{label}: a date filter (cascade WHERE) runs and keeps the two 2024-01-02 rows", n == 2, err or n)
        con.close()
    finally:
        models._tz_state.clear()
        models._tz_state.update(saved)
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
