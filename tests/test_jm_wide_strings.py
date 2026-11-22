"""Juggernaut grid: a text column past 2 GiB (32-bit Arrow offsets) must still filter.

Found 2026-11-22: three large Sysmon logs (4.56 million rows) put 2.16 GiB in
ed_values; every take() of the grid -- each filter, sort and popup -- failed
with "offset overflow while concatenating arrays" and the filter fell back to
showing ALL rows ("results are UNRELIABLE").  load_arrow_table widens such a
column to large_string (64-bit offsets).  Checked here with the threshold
lowered (a real 2 GiB column needs gigabytes of RAM); the corpus check is in
the commit message.

Run: python tests/test_jm_wide_strings.py
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import pyarrow as pa
    import pyarrow.parquet as pq
    import evtx_tool.core.heavyweight.engine as E
    tmp = tempfile.mkdtemp(prefix="wide_")
    try:
        rows = [{"record_id": i, "event_record_id": i, "event_id": 1 + i % 3, "level": 4, "level_name": "Information",
                 "timestamp_utc": f"2026-01-05 10:00:{i % 60:02d}.000000", "channel": "c", "provider": "p",
                 "computer": "h", "source_file": "s.evtx", "event_data_json": "{}",
                 "ed_values": f"value {i} " + "x" * 50} for i in range(3000)]
        shards = []
        for k in range(3):                                   # several shards: chunked columns, as the engine writes
            p = os.path.join(tmp, f"s{k}.parquet")
            pq.write_table(pa.Table.from_pylist(rows[k * 1000:(k + 1) * 1000], schema=E._make_schema()), p)
            shards.append(p)
        with open(os.path.join(tmp, E._MANIFEST_FILENAME), "w", encoding="utf-8") as fh:
            json.dump(shards, fh)
        old = getattr(E, "WIDE_STRING_BYTES", None)
        try:
            E.WIDE_STRING_BYTES = 100_000                    # ed_values ~190 KB: "large"; the rest ~12 KB
            t = E.load_arrow_table(tmp)
        finally:
            if old is not None:
                E.WIDE_STRING_BYTES = old
        typ = t.schema.field("ed_values").type
        check("a text column past the threshold is widened to large_string", pa.types.is_large_string(typ), typ)
        check("small text columns keep their type", not pa.types.is_large_string(t.schema.field("keywords").type),
              t.schema.field("keywords").type)
        ids = pa.array([2999, 0, 1500], type=pa.uint32())
        got = t.take(ids)["ed_values"].to_pylist()
        check("take() returns the same values, in the order asked",
              got == [rows[2999]["ed_values"], rows[0]["ed_values"], rows[1500]["ed_values"]], [g[:12] for g in got])
        import duckdb
        con = duckdb.connect()
        con.register("events", t)
        n = con.execute("SELECT count(*) FROM events WHERE ed_values LIKE '%value 17 %'").fetchone()[0]
        check("DuckDB filters the widened column", n == 1, n)
        check("default threshold is 1 GiB", getattr(E, "WIDE_STRING_BYTES", None) == 1 << 30,
              getattr(E, "WIDE_STRING_BYTES", None))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
