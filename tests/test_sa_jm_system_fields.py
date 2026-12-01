"""System Activity in Juggernaut reads the System fields its report's inspector shows.

Gemini audit 4, GEM4-115 (reproduced by Claude): the Juggernaut fetch read 9
columns, so the HTML report's event inspector had no Level, Task, Opcode,
Keywords, Version, PID, TID, User SID, Provider GUID, Correlation ID, Event
source or Qualifiers for any event (Normal mode had them).

Synthetic dataset.  Run: QT_QPA_PLATFORM=offscreen python tests/test_sa_jm_system_fields.py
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
    from evtx_tool.gui.system_activity_dialog import SystemActivityJMFetchWorker
    tmp = tempfile.mkdtemp(prefix="eh_sajm_")
    try:
        row = {"record_id": 1, "event_record_id": 1, "event_id": 12, "level": 4, "level_name": "Information",
               "timestamp_utc": "2026-01-01 08:00:00", "channel": "System",
               "provider": "Microsoft-Windows-Kernel-General", "computer": "PC1", "source_file": "System.evtx",
               "event_data_json": json.dumps({"StartTime": "2026-01-01T07:59:58.000000Z"}),
               "process_id": 4, "thread_id": 8, "user_id": "S-1-5-18", "task": 1, "opcode": 0,
               "keywords": "0x8000000000000000", "version": 2, "correlation_id": "",
               "provider_guid": "{00000000-0000-0000-0000-000000000001}", "qualifiers": None}
        shard = os.path.join(tmp, "s0.parquet")
        pq.write_table(pa.Table.from_pylist([row], schema=_make_schema()), shard)
        with open(os.path.join(tmp, _MANIFEST_FILENAME), "w", encoding="utf-8") as fh:
            json.dump([shard], fh)
        got = {}
        wk = SystemActivityJMFetchWorker(tmp)
        wk.finished.connect(lambda evs, _x: got.setdefault("evs", evs))
        wk.fetch_error.connect(lambda k, m: got.setdefault("err", (k, m)))
        wk.run()
        evs = got.get("evs") or []
        check("the start event is read (not vacuous)", len(evs) == 1, got.get("err"))
        e = evs[0] if evs else {}
        for k, want in (("level_name", "Information"), ("process_id", 4), ("thread_id", 8), ("user_id", "S-1-5-18"),
                        ("task", 1), ("version", 2), ("provider_guid", row["provider_guid"])):
            check(f"{k} is read", e.get(k) == want, e.get(k))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
