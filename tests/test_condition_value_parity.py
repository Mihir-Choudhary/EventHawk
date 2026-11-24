"""Boolean and repeated PID/TID field conditions preserve the selected evidence.

Synthetic typed values pass through both production extractors. Expected record
sets are explicit, independent of either filter implementation.
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path[:0] = [os.path.dirname(os.path.dirname(__file__)), os.path.dirname(__file__)]
import test_around_pivot as T


def main():
    import duckdb
    import pyarrow as pa
    import pyarrow.parquet as pq
    from evtx_tool.core.engine import _extract_event_inline
    from evtx_tool.core.heavyweight import engine as H
    from evtx_tool.core.filters import passes_filter, compile_filter
    from evtx_tool.core.heavyweight.filter_sql import filter_config_to_sql
    from evtx_tool.gui.models import EventTableModel, EventFilterProxyModel

    checks = []
    payloads = [
        {"Flag": True, "ProcessId": ["42", "43"], "ThreadId": ["42", "43"]},
        {"Flag": False, "ProcessId": "44", "ThreadId": "44"},
        {"Flag": "True", "ProcessId": [], "ThreadId": []},
        {"Flag": [False, True], "ProcessId": [None, "43"], "ThreadId": [None, "43"]},
        {},
    ]
    evs, rows = [], []
    for n, payload in enumerate(payloads, 1):
        stamp = f"2026-01-01T00:00:{n:02d}.000000Z"
        raw = {"Event": {"System": {"EventID": 1, "Level": 4,
               "TimeCreated": {"#attributes": {"SystemTime": stamp}},
               "Execution": {"#attributes": {"ProcessID": 99, "ThreadID": 99}},
               "EventRecordID": n, "Provider": {"#attributes": {"Name": "Provider"}},
               "Channel": "Channel", "Computer": "Computer"}, "EventData": payload}}
        evs.append(_extract_event_inline(raw, n, stamp, "synthetic.evtx"))
        rows.append(dict(zip(H._COL_NAMES, H._extract_and_filter(raw, "synthetic.evtx", None, n))))

    cases = [("Flag", "equals", "true", {1, 4}),
             ("Flag", "equals", "false", {2, 4}),
             ("Flag", "equals", "True", {3}),
             ("Flag", "not equals", "true", {2, 3, 5}),
             ("Flag", "starts with", "tr", {1, 4}),
             ("Flag", "regex", "^true$", {1, 4})]
    for field in ("ProcessId", "ThreadId"):
        cases += [(field, "equals", "42", {1}),
                  (field, "not equals", "42", {2, 3, 4, 5}),
                  (field, "contains", "43", {1, 4}),
                  (field, "not contains", "43", {2, 3, 5}),
                  (field, "starts with", "43", {1, 4}),
                  (field, "ends with", "43", {1, 4}),
                  (field, "greater than", "42", {1, 2, 4, 5}),
                  (field, "less than", "43", {1}),
                  (field, "regex", "^43$", {1, 4}),
                  (field, "equals", "99", {5}),
                  (field, "equals", "", {3, 4})]
    src = EventTableModel(); src.set_events(evs)
    proxy = EventFilterProxyModel(); proxy.setSourceModel(src)
    with tempfile.TemporaryDirectory(prefix="condition-parity-") as tmp:
        shard = os.path.join(tmp, "events.parquet")
        pq.write_table(pa.Table.from_pylist(rows, schema=H._make_schema()), shard)
        con = duckdb.connect()
        con.read_parquet(shard).create_view("events")
        try:
            for field, op, value, expected in cases:
                fc = {"case_sensitive": True, "conditions": [
                    {"name": field, "operator": op, "value": value}]}
                proxy.set_advanced_filter(fc)
                sql, params = filter_config_to_sql(fc)
                results = {
                    "CLI": {e["record_id"] for e in evs if passes_filter(e, fc)},
                    "compiled": {e["record_id"] for e in evs if compile_filter(fc)(e)},
                    "Normal": {src.get_event(proxy.mapToSource(proxy.index(r, 0)).row())["record_id"]
                               for r in range(proxy.rowCount())},
                    "JM": {r[0] for r in con.execute("SELECT record_id FROM events WHERE " + sql, params).fetchall()},
                }
                for engine, got in results.items():
                    ok = got == expected
                    checks.append(ok)
                    print(f"{'PASS' if ok else 'FAIL'} {field} {op} {value!r}: {engine} "
                          f"{sorted(got)} expected {sorted(expected)}", flush=True)
        finally:
            con.close()
    print(f"{sum(checks)}/{len(checks)} checks passed")
    return int(not all(checks))


if __name__ == "__main__":
    sys.exit(main())
