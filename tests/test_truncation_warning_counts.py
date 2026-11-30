"""The truncation warning says how many of the cut chunk's records were recovered.

Gemini audit 4 validation, VAL4-18 (reproduced on 72ab59c; the wording was
corrected in 118b6e3, Codex C1-L01): the warning said the cut chunk's records
"are NOT read" although the partial-tail salvage (A3-01) reads the complete
ones.  It now gives the numbers: how many were recovered and how many lost.

A cut copy of a corpus log, written to a temp folder (EVTX_TEST_LOGS; skipped without it).
Run: python tests/test_truncation_warning_counts.py
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.core.parser import check_evtx_truncation
    from evtx_tool.core.chunk_salvage import complete_prefix_chunk
    import glob
    import struct
    src = None
    for cand in glob.glob(os.path.join(os.environ.get("EVTX_TEST_LOGS", ""), "**", "*.evtx"), recursive=True):
        if os.path.getsize(cand) >= 4096 + 2 * 65536:
            src = cand
            break
    if src is None:
        print("EVTX_TEST_LOGS has no EVTX of two chunks or more -- skipped")
        return 0
    with open(src, "rb") as fh:
        data = bytearray(fh.read(4096 + 65536 + 30000))  # one whole chunk, then part of the next
    struct.pack_into("<H", data, 0x2A, 1)                 # the header counts the whole chunk only
    data = bytes(data)
    d = tempfile.mkdtemp(prefix="eh_trunc_")
    p = os.path.join(d, "cut.evtx")
    with open(p, "wb") as fh:
        fh.write(data)
    try:
        msg = check_evtx_truncation(p) or ""
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)                # the cut copy does not stay
    got = complete_prefix_chunk(data[4096 + 65536:])
    n = got[1] if got else 0
    check("the warning names the cut chunk", "cut short" in msg, msg[:120])
    check(f"it says {n:,} record(s) were recovered", re.search(rf"\b{n:,} recovered", msg) is not None, msg[:220])
    check("it does not say the records are NOT read", "NOT read" not in msg)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
