"""Juggernaut finds notes, quick filters and cascades on "İ" hosts and on events with no time.

Gemini audit 4 validation, VAL4-09 (reproduced by Claude):
  1. A note or bookmark on an event with no <TimeCreated> resolved "loaded"
     in Normal mode and "not-loaded" in Juggernaut: the query bound '' against
     a NULL time.
  2. For a host named with "İ" (dotted capital I) every kind of note
     resolved "not-loaded" in Juggernaut, the right-click quick filter
     Include gave 0 rows (Exclude kept all), and the cascade counts were
     empty: DuckDB's lower() gives "i", Python's "i" + U+0307 (as VAL4-05).
  3. An "event-file" note (an event with no record ID at all) could never
     resolve: the resolver required the record ID such an event cannot have.

Synthetic events; a temp Juggernaut dataset.
Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_dotted_i_null_time_refs.py
"""
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []
HOST = "İSTANBUL-PC"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(rid, host, ts, eid=4624):
    return {"record_id": rid, "event_record_id": rid, "event_id": eid, "timestamp": ts, "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing", "computer": host, "source_file": "Security.evtx",
            "event_data": {"N": str(rid)}}


def main() -> int:
    from evtx_tool.case.attach import _jm_event_refs
    from evtx_tool.core.evidence_ref import ref_for_event, resolve, ResolveContext
    from evtx_tool.gui.heavyweight_model import ArrowTableModel
    from evtx_tool.gui.jm_col_worker import build_cascade_where
    import duckdb
    evs = [ev(1, HOST, "2024-01-01T10:00:00.000000Z"), ev(2, "OTHER", ""), ev(3, "OTHER", "2024-01-01T11:00:00.000000Z")]
    tmp = tempfile.mkdtemp(prefix="eh_val409_")
    try:
        table = T.write_jm(evs, tmp)
        # Notes as Juggernaut makes them: from its own rows
        from evtx_tool.analysis.process_index import _JM_COLS, _jm_query, _row_event
        rows = [_row_event(r) for r in _jm_query(tmp, f"SELECT {_JM_COLS} FROM {{src}} ORDER BY record_id", [])]
        r_host, r_null = ref_for_event(rows[0]), ref_for_event(rows[1])
        got = _jm_event_refs([r_host, r_null], tmp)
        states = [r.state for r in got.values()]
        check("Juggernaut: the note on the dotted-I host resolves loaded", got[r_host].state == "loaded", states)
        check("Juggernaut: the note on the event with no time resolves loaded", got[r_null].state == "loaded", states)
        m = ArrowTableModel(table, parquet_dir=tmp)
        T.wait_for(lambda: m.rowCount() == 3, 30)
        m.set_quick_filters([{"key": "computer", "value": HOST, "include": True}])
        T.wait_for(lambda: m.rowCount() != 3, 10)
        check("quick filter Include the dotted-I host: 1 row", m.rowCount() == 1, m.rowCount())
        m.set_quick_filters([{"key": "computer", "value": HOST, "include": False}])
        T.wait_for(lambda: m.rowCount() == 2, 10)
        check("quick filter Exclude it: 2 rows", m.rowCount() == 2, m.rowCount())
        where, params = build_cascade_where("channel", [{"key": "computer", "value": HOST, "include": True}])
        con = duckdb.connect()
        con.execute(f"CREATE VIEW events AS SELECT * FROM read_parquet('{os.path.join(tmp, 's0.parquet')}')".replace("\\", "/"))
        n = con.execute(f"SELECT count(*) FROM events WHERE {where}", params).fetchone()[0] if where else -1
        con.close()
        check("cascade counts under the dotted-I host's filter: 1 row", n == 1, n)
        m.close()                       # its worker thread must end before the interpreter does
        T.wait_for(lambda: False, 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # 3. an event with no record ID at all, Normal mode
    from evtx_tool.core.evidence_ref import file_digest
    fd = tempfile.mkdtemp(prefix="eh_val409f_")
    fp = os.path.join(fd, "x.evtx")
    with open(fp, "wb") as fh:
        fh.write(b"synthetic file for its digest")
    nid = {"event_id": 7, "timestamp": "2024-01-01T12:00:00.000000Z", "channel": "C", "provider": "P",
           "computer": "H", "source_file": fp, "event_data": {"N": "no-id"}}
    ref = ref_for_event(nid, file_digest=file_digest(fp))
    r = resolve(ref, ResolveContext(events=[nid]))
    check("an event with no record ID (event-file note) resolves loaded", r.state == "loaded", (ref.kind, r.state))
    # Gemini audit 5, GEM5-04: the same note in Juggernaut was always "not loaded"
    from types import SimpleNamespace
    from evtx_tool.case.attach import attach
    jd = tempfile.mkdtemp(prefix="eh_gem504_")
    try:
        T.write_jm([dict(nid, record_id=None, event_record_id=None),
                    dict(nid, record_id=None, event_record_id=None, event_data={"N": "other"})], jd)
        from evtx_tool.analysis.process_index import _JM_COLS, _jm_query, _row_event
        jrow = [_row_event(x) for x in _jm_query(jd, f"SELECT {_JM_COLS} FROM {{src}}", [])][0]
        jref = ref_for_event(jrow, file_digest=file_digest(fp))
        case = SimpleNamespace(notes=[SimpleNamespace(id="n1", ref=jref)], aliases={})
        got = attach(case, ResolveContext(events=[], extra={"parquet_dir": jd}))
        check("Juggernaut: the event-file note resolves loaded too", got["n1"].state == "loaded",
              (jref.kind, got["n1"].state))
        other = ref_for_event(dict(nid, event_data={"N": "absent"}), file_digest=file_digest(fp))
        case = SimpleNamespace(notes=[SimpleNamespace(id="n2", ref=other)], aliases={})
        got = attach(case, ResolveContext(events=[], extra={"parquet_dir": jd}))
        check("Juggernaut: an event-file note whose record is not there stays not loaded",
              got["n2"].state == "not-loaded", got["n2"].state)
    finally:
        shutil.rmtree(jd, ignore_errors=True)
        shutil.rmtree(fd, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
