"""A profile's conditions, levels, computers and users apply to that profile only.

Gemini audit 4, GEM4-04 (reproduced by Claude): profiles "4624" and "4688
with CommandLine contains powershell" applied together showed no 4624: the
second profile's condition was merged into the whole filter and ANDed onto
every event (likewise a profile's levels, computers and users).  Each now
applies inside its own profile, in every engine.

Synthetic records only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_profile_own_conditions.py
"""
import glob
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_profown_")
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import duckdb
    import pyarrow as pa
    import pyarrow.parquet as pq
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    from evtx_tool.core.engine import _extract_event_inline
    from evtx_tool.core.heavyweight import engine as H
    from evtx_tool.core.filters import compile_filter, passes_filter, empty_filter
    from evtx_tool.core.heavyweight.filter_sql import filter_config_to_sql
    from evtx_tool.gui.models import EventTableModel, EventFilterProxyModel
    from evtx_tool.profiles.manager import ProfileManager

    def raw(rid, eid, level, data):
        return {"Event": {"System": {
            "Provider": {"#attributes": {"Name": SA}}, "EventID": eid, "Level": level,
            "TimeCreated": {"#attributes": {"SystemTime": f"2026-01-01T00:00:0{rid}.000000Z"}},
            "EventRecordID": rid, "Channel": "Security", "Computer": "H"}, "EventData": data}}
    raws = [raw(1, 4624, 0, {"LogonType": "3"}),
            raw(2, 4688, 0, {"CommandLine": "powershell -c x"}),
            raw(3, 4688, 0, {"CommandLine": "notepad.exe"})]
    sf = r"C:\c\a.evtx"
    ts = "2026-01-01T00:00:00.000000Z"
    evs = [_extract_event_inline(r, i + 1, ts, sf) for i, r in enumerate(raws)]
    for e in evs:
        e["source_file"] = sf
    rows = [dict(zip(H._COL_NAMES, H._extract_and_filter(r, sf, None, i + 1))) for i, r in enumerate(raws)]
    tmp = tempfile.mkdtemp(prefix="eh_profown_p_")
    pq.write_table(pa.Table.from_pylist(rows, schema=H._make_schema()), os.path.join(tmp, "s0.parquet"))
    shards = [f.replace("\\", "/") for f in glob.glob(os.path.join(tmp, "*.parquet"))]
    con = duckdb.connect()
    con.execute(f"create view ev as select * from read_parquet({shards})")
    pa_ = os.path.join(tmp, "a.json")
    pb_ = os.path.join(tmp, "b.json")
    with open(pa_, "w", encoding="utf-8") as fh:
        json.dump({"name": "A synth", "description": "t", "event_ids": [4624], "sources": [SA]}, fh)
    with open(pb_, "w", encoding="utf-8") as fh:
        json.dump({"name": "B synth", "description": "t", "event_ids": [4688], "sources": [SA],
                   "conditions": [{"name": "CommandLine", "operator": "contains", "value": "powershell"}]}, fh)
    fc = ProfileManager(user_dir=tempfile.mkdtemp()).build_filter([pa_, pb_], base_filter=empty_filter(),
                                                                  strict=True)
    want = [1, 2]
    a = [e["record_id"] for e in evs if passes_filter(e, fc)]
    b = [e["record_id"] for e in evs if compile_filter(fc)(e)]
    src = EventTableModel()
    src.set_events(list(evs))
    px = EventFilterProxyModel()
    px.setSourceModel(src)
    px.set_advanced_filter(dict(fc))
    g = sorted(src.get_event(px.mapToSource(px.index(r, 0)).row())["record_id"] for r in range(px.rowCount()))
    where, params = filter_config_to_sql(fc)
    j = sorted(r[0] for r in con.execute(f"select record_id from ev where {where}", params).fetchall())
    check("each engine keeps profile A's 4624 and B's matching 4688 only", a == b == g == j == want,
          f"passes {a}, compile {b}, gui {g}, jm {j}")
    con.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
