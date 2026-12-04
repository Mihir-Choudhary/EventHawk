"""The dotted capital I and case_sensitive read alike in the Normal grid, the CLI and Juggernaut.

Gemini audit 5, reproduced by Claude:
- GEM5-01: the Normal grid's Advanced Filter lowered its needles with
  ci_lower ("İ" -> "i") and the event's fields with str.lower ("i" +
  U+0307), so even the exact computer name found nothing; the quick filter
  lowered with str.lower too.
- GEM5-18: applied profiles' sources / channels lowered with str.lower, so
  Normal and Juggernaut disagreed on "İ".
- GEM5-19: the categories (channel) filter ignored case_sensitive.

Synthetic events, extracted as both engines extract them.
Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_case_fold.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402,F401  (QApplication)

I = "İ"
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append(bool(cond))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main():
    import duckdb
    import pyarrow as pa
    import pyarrow.parquet as pq
    from evtx_tool.core.engine import _extract_event_inline
    from evtx_tool.core.heavyweight import engine as H
    from evtx_tool.core.filters import passes_filter
    from evtx_tool.core.heavyweight.filter_sql import filter_config_to_sql
    from evtx_tool.gui.models import EventTableModel, EventFilterProxyModel
    evs, rows = [], []
    spec = [(I + "STANBUL-PC", I + "STANBUL-Prov", "Security"), ("OTHER-PC", "Other-Prov", "System")]
    for n, (comp, prov, chan) in enumerate(spec, 1):
        stamp = f"2026-01-01T00:00:{n:02d}.000000Z"
        raw = {"Event": {"System": {"EventID": 1, "Level": 4,
               "TimeCreated": {"#attributes": {"SystemTime": stamp}},
               "Execution": {"#attributes": {"ProcessID": 9, "ThreadID": 9}},
               "EventRecordID": n, "Provider": {"#attributes": {"Name": prov}},
               "Channel": chan, "Computer": comp}, "EventData": {"X": "y"}}}
        evs.append(_extract_event_inline(raw, n, stamp, "synthetic.evtx"))
        rows.append(dict(zip(H._COL_NAMES, H._extract_and_filter(raw, "synthetic.evtx", None, n))))
    src = EventTableModel(); src.set_events(evs)
    proxy = EventFilterProxyModel(); proxy.setSourceModel(src)

    def normal():
        return {src.get_event(proxy.mapToSource(proxy.index(r, 0)).row())["record_id"]
                for r in range(proxy.rowCount())}

    cases = [
        ("computers exact", {"computers": [I + "STANBUL-PC"]}, {1}),
        ("computers ascii", {"computers": ["istanbul-pc"]}, {1}),
        ("sources dotted", {"sources": [I + "STANBUL-Prov"]}, {1}),
        ("profile source dotted", {"profile_groups": [{"sources": [I + "STANBUL-Prov"]}]}, {1}),
        ("profile source ascii", {"profile_groups": [{"sources": ["istanbul-prov"]}]}, {1}),
        ("categories case-sensitive 'security'", {"categories": ["security"], "case_sensitive": True}, set()),
        ("categories case-insensitive 'security'", {"categories": ["security"]}, {1}),
    ]
    with tempfile.TemporaryDirectory(prefix="a5-fold-") as tmp:
        shard = os.path.join(tmp, "events.parquet")
        pq.write_table(pa.Table.from_pylist(rows, schema=H._make_schema()), shard)
        con = duckdb.connect()
        con.read_parquet(shard).create_view("events")
        try:
            for label, fc, expected in cases:
                fc = dict({"case_sensitive": False}, **fc)
                proxy.set_advanced_filter(fc)
                sql, params = filter_config_to_sql(fc)
                got = {
                    "CLI": {e["record_id"] for e in evs if passes_filter(e, fc)},
                    "Normal": normal(),
                    "JM": {r[0] for r in con.execute("SELECT record_id FROM events WHERE " + sql, params).fetchall()},
                }
                for eng, g in got.items():
                    check(f"{label}: {eng}", g == expected, f"{sorted(g)} expected {sorted(expected)}")
        finally:
            con.close()
    proxy.set_advanced_filter({})
    for val in (I + "STANBUL-PC", "istanbul-pc"):
        proxy.clear_quick_filters()
        proxy.add_quick_filter("computer", val, True)
        check(f"quick filter computer = {ascii(val)}: Normal", normal() == {1}, sorted(normal()))
    proxy.clear_quick_filters()
    print(f"\n{sum(CHECKS)}/{len(CHECKS)} checks passed")
    return int(not all(CHECKS))


if __name__ == "__main__":
    sys.exit(main())
