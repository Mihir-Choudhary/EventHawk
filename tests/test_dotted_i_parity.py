"""Case-insensitive text matching reads the dotted capital I the same in both modes.

Gemini audit 4 validation, VAL4-05 (reproduced by Claude): Python lowers
"İ" (dotted capital I) to "i" + U+0307, DuckDB to "i".  A plain search or
a contains / equals / starts-with condition for "İSTANBUL" matched in
Normal mode and found nothing in Juggernaut; "istanbul" did the reverse.  Both
modes now read "İ" as "i" when matching without case: both spellings find
both rows, in the CLI, the Normal grid and Juggernaut alike.

Synthetic events, extracted as both engines extract them.
Run: QT_QPA_PLATFORM=offscreen python tests/test_dotted_i_parity.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402,F401  (QApplication)

DOTTED = "İSTANBUL"


def main():
    import duckdb
    import pyarrow as pa
    import pyarrow.parquet as pq
    from evtx_tool.core.engine import _extract_event_inline
    from evtx_tool.core.heavyweight import engine as H
    from evtx_tool.core.filters import passes_filter
    from evtx_tool.core.heavyweight.filter_sql import filter_config_to_sql
    from evtx_tool.gui.models import EventTableModel, EventFilterProxyModel
    checks = []
    evs, rows = [], []
    for n, city in enumerate(("synthetic-" + DOTTED + "-route", "synthetic-istanbul-route", "elsewhere"), 1):
        stamp = f"2026-01-01T00:00:{n:02d}.000000Z"
        raw = {"Event": {"System": {"EventID": 1, "Level": 4,
               "TimeCreated": {"#attributes": {"SystemTime": stamp}},
               "Execution": {"#attributes": {"ProcessID": 9, "ThreadID": 9}},
               "EventRecordID": n, "Provider": {"#attributes": {"Name": "Provider"}},
               "Channel": "Channel", "Computer": "Computer"}, "EventData": {"City": city}}}
        evs.append(_extract_event_inline(raw, n, stamp, "synthetic.evtx"))
        rows.append(dict(zip(H._COL_NAMES, H._extract_and_filter(raw, "synthetic.evtx", None, n))))
    src = EventTableModel(); src.set_events(evs)
    proxy = EventFilterProxyModel(); proxy.setSourceModel(src)
    cases = []
    for q in (DOTTED, "istanbul", "ISTANBUL"):
        cases.append((f"text search {q!r}", {"text_search": [q], "search_mode": "AND"}, {1, 2}))
        cases.append((f"City contains {q!r}", {"conditions": [{"name": "City", "operator": "contains", "value": q}]},
                      {1, 2}))
    cases.append(("City starts with 'synthetic-İ'",
                  {"conditions": [{"name": "City", "operator": "starts with", "value": "synthetic-İ"}]}, {1, 2}))
    with tempfile.TemporaryDirectory(prefix="dotted-i-") as tmp:
        shard = os.path.join(tmp, "events.parquet")
        pq.write_table(pa.Table.from_pylist(rows, schema=H._make_schema()), shard)
        con = duckdb.connect()
        con.read_parquet(shard).create_view("events")
        try:
            for label, fc, expected in cases:
                fc = dict(fc, case_sensitive=False)
                proxy.set_advanced_filter(fc)
                sql, params = filter_config_to_sql(fc)
                results = {
                    "CLI": {e["record_id"] for e in evs if passes_filter(e, fc)},
                    "Normal": {src.get_event(proxy.mapToSource(proxy.index(r, 0)).row())["record_id"]
                               for r in range(proxy.rowCount())},
                    "JM": {r[0] for r in con.execute("SELECT record_id FROM events WHERE " + sql, params).fetchall()},
                }
                for engine, got in results.items():
                    ok = got == expected
                    checks.append(ok)
                    print(f"  {'PASS' if ok else 'FAIL'}  {label}: {engine} {sorted(got)} expected {sorted(expected)}",
                          flush=True)
        finally:
            con.close()
    print(f"\n{sum(checks)}/{len(checks)} checks passed")
    return int(not all(checks))


if __name__ == "__main__":
    sys.exit(main())
