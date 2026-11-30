"""A damaged file header over only "unranged" chunks, or one cut-short chunk, is salvaged.

Gemini audit 4, GEM4-27 (reproduced by Claude): with the file header's magic
damaged, both modes salvage only when read_chunk_index() lists a VALID chunk.
A log whose chunks are all "unranged" (a sentinel record-ID header over an
occupied record area) or whose only chunk is cut short (a partial tail) has
none, so it became an open error and every record was lost, although
salvage reads exactly those chunks.  The gate now counts every chunk salvage
reads.

Real corpus log (EVTX_TEST_LOGS), copied to a temporary folder and altered
there; skipped without the corpus.  The expected counts come from salvaging
the same altered bytes with the file header intact.
Run: python tests/test_salvage_damaged_header_unranged.py
"""
import glob
import os
import shutil
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
CHECKS = []
HDR, CHUNK = 4096, 65536


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def salvaged(path):
    from evtx_tool.core.chunk_salvage import salvage_records_json
    gen, n = salvage_records_json(path), 0
    try:
        while True:
            next(gen)
            n += 1
    except StopIteration:
        pass
    return n


def main() -> int:
    from evtx_tool.core.engine import _worker_parse_file
    from evtx_tool.core.filters import empty_filter
    from test_salvage_damaged_header import jm_rows
    logs = os.environ.get("EVTX_TEST_LOGS", "")
    cands = sorted((f for f in glob.glob(os.path.join(logs, "*.evtx")) if 200_000 < os.path.getsize(f) < 3_000_000),
                   key=os.path.getsize) if logs else []
    if not cands:
        print("SKIP: no EVTX_TEST_LOGS log")
        return 0
    tmp = tempfile.mkdtemp(prefix="salv_unr_")
    try:
        with open(cands[0], "rb") as fh:
            data = bytearray(fh.read())
        n_chunks = (len(data) - HDR) // CHUNK
        unr = bytearray(data)
        for i in range(n_chunks):                       # every chunk: sentinel record-ID range
            off = HDR + i * CHUNK
            if unr[off:off + 8] == b"ElfChnk\x00":
                struct.pack_into("<QQ", unr, off + 24, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
        cut = bytearray(data[:HDR + 40000])               # the first chunk, cut short
        for name, body in (("unranged-only", unr), ("partial-tail-only", cut)):
            intact = os.path.join(tmp, f"{name}-intact.evtx")
            with open(intact, "wb") as fh:
                fh.write(body)
            want = salvaged(intact)
            check(f"{name}: salvage finds records with the header intact (not vacuous)", want > 0, want)
            bad = os.path.join(tmp, f"{name}-damaged.evtx")
            dmg = bytearray(body)
            dmg[0:8] = b"\x00" * 8
            with open(bad, "wb") as fh:
                fh.write(dmg)
            r = _worker_parse_file({"filepath": bad, "filter_config": empty_filter()})
            n = len(r.get("events") or [])
            check(f"{name}: Normal reads them with the header damaged", n == want and want > 0,
                  f"{n} of {want}; error {str(r.get('error'))[:80]}")
            rows, stats = jm_rows(bad)
            check(f"{name}: Juggernaut reads them too", rows == want and want > 0,
                  f"{rows} of {want}; {str(stats.get('open_error'))[:80]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
