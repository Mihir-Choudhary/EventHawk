"""A log cut inside its last chunk keeps every complete record of that chunk.

Codex audit A3-01 (High), confirmed: a real log cut 8 bytes before the end of
its last record returned 0 of its 17 complete records in both modes.  The
parser ignores a chunk shorter than 64 KiB without an error, so no salvage
ran, and the salvage itself skipped short chunks.  Now a short final chunk is
read record by record: every record whose size fields agree at both ends is
kept, the chunk header is rebuilt around them (last record, free-space
offset, checksums), and that chunk is parsed.  The cut record is not padded or
guessed: it is reported lost.

Real corpus log (EVTX_TEST_LOGS), copied and cut in a temporary folder;
skipped without the corpus.  Expected: the intact copy's records minus the
one that was cut.
Run: python tests/test_partial_final_chunk.py
"""
import glob
import os
import queue
import shutil
import struct
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
HDR, CHUNK = 4096, 65536


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def finish() -> int:
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


def jm_rows(path):
    from evtx_tool.core.heavyweight.engine import _hw_worker_stream
    q = queue.Queue()
    _hw_worker_stream({"filepath": path, "filter_config": None}, q, threading.Event())
    rows, stats = [], {}
    while not q.empty():
        kind, _src, payload = q.get()
        if kind == "TUPLES":
            rows += payload
        elif kind == "DONE":
            stats = payload
    return rows, stats


def main() -> int:
    from evtx_tool.core.engine import _worker_parse_file
    from evtx_tool.core.filters import empty_filter
    logs = os.environ.get("EVTX_TEST_LOGS", "")
    cands = sorted((f for f in glob.glob(os.path.join(logs, "*.evtx")) if 2 * CHUNK + HDR <= os.path.getsize(f)
                    < 3_000_000), key=os.path.getsize) if logs else []
    if not cands:
        print("SKIP: no EVTX_TEST_LOGS log")
        return finish()
    tmp = tempfile.mkdtemp(prefix="partial_chunk_")
    try:
        for src in cands[:6]:
            good = os.path.join(tmp, "Intact.evtx")
            shutil.copyfile(src, good)
            evs = _worker_parse_file({"filepath": good, "filter_config": empty_filter()})["events"]
            with open(good, "rb") as fh:
                data = fh.read()
            nchunks = (len(data) - HDR) // CHUNK
            # The last chunk that holds records: cut 8 bytes before its last record ends.
            for ci in range(nchunks - 1, -1, -1):
                off = HDR + ci * CHUNK
                if data[off:off + 8] == b"ElfChnk\x00":
                    free = struct.unpack_from("<I", data, off + 0x30)[0]
                    last_id = struct.unpack_from("<Q", data, off + 0x20)[0]
                    if 512 < free <= CHUNK and 0 < last_id < 2 ** 63:
                        break
            else:
                continue
            ids = {int(e["record_id"]) for e in evs}
            if last_id not in ids or len(evs) < 3:
                continue
            want = len(evs) - 1
            break
        else:
            print("SKIP: no suitable corpus log")
            return finish()
        cut = os.path.join(tmp, "CutShort.evtx")
        with open(cut, "wb") as fh:
            fh.write(data[:off + free - 8])
        print(f"  intact copy: {len(evs)} records; cut inside chunk {ci} (record {last_id} is incomplete)")

        r = _worker_parse_file({"filepath": cut, "filter_config": empty_filter()})
        got = r.get("events") or []
        got_ids = {int(e["record_id"]) for e in got}
        check("Normal: every complete record is read", len(got) == want, f"{len(got)} of {want}")
        check("Normal: the cut record is not invented", last_id not in got_ids)
        rows, stats = jm_rows(cut)
        check("Juggernaut: every complete record is read", len(rows) == want, f"{len(rows)} of {want}; {stats}")

        # Juggernaut splits large logs into shards: the partial tail must go
        # into the last shard, and its complete records come back from there.
        from evtx_tool.core.heavyweight import engine as HE
        saved_min = HE._EVTX_MIN_SPLIT
        HE._EVTX_MIN_SPLIT = 2
        try:
            shards = HE._split_evtx(cut, 2, tmp, "t")
        finally:
            HE._EVTX_MIN_SPLIT = saved_min
        n_split = 0
        for sh in shards:
            q = queue.Queue()
            HE._hw_worker_stream({"filepath": sh, "filter_config": None, "original_file": cut,
                                  "is_split": len(shards) > 1}, q, threading.Event())
            while not q.empty():
                kind, _s, payload = q.get()
                if kind == "TUPLES":
                    n_split += len(payload)
        check("Juggernaut, split into shards: every complete record is read",
              len(shards) > 1 and n_split == want, f"{len(shards)} shards, {n_split} of {want}")

        from evtx_tool.core.chunk_salvage import salvage_records_json
        gen = salvage_records_json(cut)
        recs = []
        try:
            while True:
                recs.append(next(gen))
        except StopIteration as stop:
            st = stop.value or {}
        check("salvage reports the partial chunk", st.get("partial_chunk_records", 0) > 0, str(st))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
