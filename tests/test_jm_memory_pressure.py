"""Juggernaut writes its Parquet shards early under memory pressure, and loses no row.

Gemini audit 4, GEM4-28 (second half, reproduced by Claude): Normal mode
pauses under memory pressure; Juggernaut had no memory check at all, and
held up to 50,000 rows before each write.  Under pressure it now writes
once it holds 2,000, says so in its log, and the row count is unchanged.

One corpus log, read only, parsed into a temp folder (EVTX_TEST_LOGS;
skipped without it).  Counts only.
Run: python tests/test_jm_memory_pressure.py
"""
import glob
import multiprocessing
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def parse(E, f, pressed):
    import duckdb
    out = tempfile.mkdtemp(prefix="eh_jmmem_")
    real = getattr(E, "_memory_pressed", None)
    if real is not None:
        E._memory_pressed = (lambda: True) if pressed else (lambda: False)
    try:
        pq = E.HeavyweightEngine(parquet_dir=out).run([f])
        shards = sorted(glob.glob(os.path.join(pq, "*.parquet")))
        n = duckdb.connect().execute(
            "SELECT count(*) FROM read_parquet(?)", [[s.replace("\\", "/") for s in shards]]).fetchone()[0] \
            if shards else 0
        return len(shards), n
    finally:
        if real is not None:
            E._memory_pressed = real
        shutil.rmtree(out, ignore_errors=True)


def main() -> int:
    root = os.environ.get("EVTX_TEST_LOGS", "")
    files = sorted((os.path.getsize(f), f) for f in glob.glob(os.path.join(root, "**", "*.evtx"), recursive=True)
                   if 3_000_000 < os.path.getsize(f) < 8_000_000) if root else []
    if not files:
        print("  (skipped: no 3-8 MB log under EVTX_TEST_LOGS)\n\n0/0 checks passed")
        return 0
    from evtx_tool.core.heavyweight import engine as E
    f = files[0][1]
    calm = parse(E, f, False)
    pressed = parse(E, f, True)
    check("the log gives more than 2,000 rows (not vacuous)", calm[1] > 2000, calm)
    check("under memory pressure: more, smaller shards", pressed[0] > calm[0], (calm, pressed))
    check("...and every row is still there", pressed[1] == calm[1], (calm[1], pressed[1]))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
