"""A log whose file header is damaged still gives up its intact chunks, in both modes.

Gemini audit GEM-01, confirmed: with the first 8 bytes of the file header
zeroed, the parser refused to open the file ("Invalid EVTX file header magic"),
the open error skipped the chunk salvage, and every record was lost although
every chunk was intact.  Salvage itself could not help either: it built each
one-chunk temporary file from the damaged header, bad magic included, so the
parser refused those too (0 of 7 on a public sample).

Now an open error on a file that still holds valid chunks runs the salvage
(stated as a stream error naming the header), and the temporary file gets a
well-formed header.

Real corpus log (EVTX_TEST_LOGS), copied to a temporary folder and damaged
there; skipped without the corpus.  The undamaged copy's parse is the expected count.
Run: python tests/test_salvage_damaged_header.py
"""
import glob
import os
import queue
import shutil
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def finish() -> int:
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


def jm_rows(path):
    from evtx_tool.core.heavyweight.engine import _hw_worker_stream
    q = queue.Queue()
    _hw_worker_stream({"filepath": path, "filter_config": None}, q, threading.Event())
    rows, stats = 0, {}
    while not q.empty():
        kind, _src, payload = q.get()
        if kind == "TUPLES":
            rows += len(payload)
        elif kind == "DONE":
            stats = payload
    return rows, stats


def main() -> int:
    from evtx_tool.core.engine import _worker_parse_file
    from evtx_tool.core.filters import empty_filter
    from evtx_tool.core.chunk_salvage import salvage_records_json
    logs = os.environ.get("EVTX_TEST_LOGS", "")
    cands = sorted((f for f in glob.glob(os.path.join(logs, "*.evtx")) if 200_000 < os.path.getsize(f) < 3_000_000),
                   key=os.path.getsize) if logs else []
    if not cands:
        print("SKIP: no EVTX_TEST_LOGS log")
        return finish()
    tmp = tempfile.mkdtemp(prefix="salv_hdr_")
    try:
        good = os.path.join(tmp, "Intact.evtx")
        shutil.copyfile(cands[0], good)
        want = len(_worker_parse_file({"filepath": good, "filter_config": empty_filter()})["events"])
        bad = os.path.join(tmp, "HeaderDamaged.evtx")
        with open(good, "rb") as fh:
            data = bytearray(fh.read())
        data[0:8] = b"\x00" * 8
        with open(bad, "wb") as fh:
            fh.write(data)
        print(f"  intact copy: {want} records")
        check("the intact copy has records (not vacuous)", want > 0, str(want))

        gen = salvage_records_json(bad)
        got = []
        try:
            while True:
                got.append(next(gen))
        except StopIteration as stop:
            st = stop.value or {}
        check("salvage recovers every record of the intact chunks", len(got) == want, f"{len(got)} of {want}; {st}")

        r = _worker_parse_file({"filepath": bad, "filter_config": empty_filter()})
        n = len(r.get("events") or [])
        check("Normal: the damaged file's records are read", n == want, f"{n} of {want}; error {r.get('error')}")
        check("Normal: the damage is stated (stream error names the header)",
              "header" in str(r.get("stream_error") or "").lower(), str(r.get("stream_error"))[:160])

        rows, stats = jm_rows(bad)
        check("Juggernaut: the damaged file's records are read", rows == want, f"{rows} of {want}; {stats}")
        check("Juggernaut: the damage is stated", "header" in str(stats.get("stream_error") or "").lower(),
              str(stats.get("stream_error"))[:160])

        junk = os.path.join(tmp, "NotALog.evtx")
        with open(junk, "wb") as fh:
            fh.write(b"this is not an event log" * 400)
        r = _worker_parse_file({"filepath": junk, "filter_config": empty_filter()})
        check("a file with no valid chunk is still an open error", bool(r.get("error")) and not r.get("events"),
              str(r.get("error"))[:120])
        _rows, stats = jm_rows(junk)
        check("…in Juggernaut too", bool(stats.get("open_error")), str(stats)[:160])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
