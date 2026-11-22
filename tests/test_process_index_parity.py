"""Process index: Juggernaut gives the same answers as Normal mode (2.0 plan, Task 4).

The same synthetic events go through Normal ``build`` and through a
Juggernaut Parquet set (``build_jm``: core loaded, activity counted in SQL and
paged on demand, null-GUID activity loaded for the PID fallback).  Node refs,
parents, section counts per side and the first two pages must be equal; the
worker follows the _jm_confirm_load contract and stops when asked.

Run: QT_QPA_PLATFORM=offscreen python tests/test_process_index_parity.py
"""
import os
import shutil
import sys
import tempfile
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_process_index as TP        # noqa: E402  (synthetic events)
import test_system_activity_gui as G   # noqa: E402  (write_jm)

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def dataset():
    T, s1, s5, act, ev, p4688 = TP.T, TP.s1, TP.s5, TP.act, TP.ev, TP.p4688
    evs = [s1(T(0), 1, 100, "C:\\W\\explorer.exe"), s1(T(1), 2, 200, "C:\\W\\cmd.exe", 1, 100),
           s1(T(3), 3, 300, "C:\\T\\b.exe", 2, 200), s1(T(2), 4, 400, "C:\\T\\a.exe", 2, 200),
           s5(T(9), 2, 200, "C:\\W\\cmd.exe")]
    evs += [TP.act(3, T(4, i), 3, 300, DestinationIp=f"192.0.2.{i}") for i in range(5)]
    evs += [act(11, T(5, i), 3, 300, TargetFilename=f"f{i}") for i in range(3)]
    evs += [ev(TP.SYS, 10, T(7), SourceProcessGUID=TP.G(4), SourceProcessId="400", TargetProcessGUID=TP.G(3),
               TargetProcessId="300", GrantedAccess="0x1010", SourceImage="C:\\T\\a.exe", TargetImage="C:\\T\\b.exe")]
    evs += [act(11, T(6), 77, 7700, Image="C:\\x\\orphan.exe", TargetFilename="o")]    # orphan
    # valid actor GUID, no target GUID: the target side goes through the PID fallback (corpus: 11 such)
    evs += [ev(TP.SYS, 10, T(7, 30), SourceProcessGUID=TP.G(3), SourceProcessId="300", TargetProcessGUID="",
               TargetProcessId="400", GrantedAccess="0x40")]
    nullg = act(3, T(8), None, 300, DestinationIp="192.0.2.99")                       # PID fallback
    evs.append(nullg)
    evs += [p4688(T(10), 0x1000, 0x4, "C:\\S\\one.exe"), p4688(T(11), 0x1001, 0x1000, "C:\\S\\two.exe"),
            ev(TP.KG, 12, T(20)), p4688(T(21), 0x1000, 0x4, "C:\\S\\again.exe")]
    copy = [dict(e, source_file="C:\\case\\Sysmon - Copy.evtx") for e in evs[5:8]]
    for e in evs + copy:                       # the System fields Juggernaut stores, as Normal mode has them
        e.setdefault("level", 4)
    return evs + copy


BIG_N = 1_000_000
BIG_VALID = BIG_N - BIG_N // 2000          # GUID number 0 is the null GUID: not attributable


def big_dataset() -> str:
    """A synthetic Juggernaut set of BIG_N Sysmon 11 events (2,000 processes on
    three hosts, every event distinct), written by DuckDB straight to Parquet."""
    import duckdb
    import json
    tmp = tempfile.mkdtemp(prefix="pidx_big_")
    shard = os.path.join(tmp, "s0.parquet")
    con = duckdb.connect()
    try:
        con.execute(
            "COPY (SELECT i::BIGINT AS record_id, i::BIGINT AS event_record_id, 11 AS event_id, "
            "TIMESTAMP '2026-01-05 10:00:00' + INTERVAL (i) MILLISECOND AS timestamp_utc, "
            "'Microsoft-Windows-Sysmon/Operational' AS channel, 'Microsoft-Windows-Sysmon' AS provider, "
            "'host-' || (i % 3) AS computer, 'C:/case/Sysmon.evtx' AS source_file, "
            "'{\"ProcessGuid\":\"{' || printf('%08X', i % 2000) || '-0000-0000-0000-000000000000}\",\"ProcessId\":\"' "
            "|| (i % 2000) || '\",\"Image\":\"C:/x.exe\",\"TargetFilename\":\"C:/f' || i || '.txt\"}' "
            "AS event_data_json, NULL::BIGINT AS process_id, NULL::BIGINT AS thread_id, NULL::VARCHAR AS user_id, "
            "4 AS level, NULL::BIGINT AS task, NULL::BIGINT AS opcode, NULL::VARCHAR AS keywords, "
            "NULL::BIGINT AS version, NULL::VARCHAR AS event_source_name, NULL::VARCHAR AS correlation_id "
            f"FROM range({BIG_N}) t(i)) TO '{shard}' (FORMAT parquet)")
    finally:
        con.close()
    with open(os.path.join(tmp, "parquet_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump([shard], fh)
    return tmp


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui.process_index_worker import ProcessIndexWorker
    evs = dataset()
    nrm = P.build(evs)
    tmp = tempfile.mkdtemp(prefix="pidx_jm_")
    try:
        G.write_jm(evs, tmp)
        jm = P.build_jm(tmp)
        check("same node refs", set(nrm.nodes) == set(jm.nodes),
              (len(nrm.nodes), len(jm.nodes), set(nrm.nodes) ^ set(jm.nodes)))
        check("same parents", all(nrm.nodes[r].parent_ref == jm.nodes[r].parent_ref for r in nrm.nodes if r in jm.nodes))
        check("same placeholder / orphan / inferred flags", all(
            (nrm.nodes[r].placeholder, nrm.nodes[r].orphan, nrm.nodes[r].inferred)
            == (jm.nodes[r].placeholder, jm.nodes[r].orphan, jm.nodes[r].inferred) for r in nrm.nodes if r in jm.nodes))
        diffs = []
        pages = []
        for r in nrm.nodes:
            for sec in P.SECTIONS:
                for d in ("as_actor", "as_target"):
                    a, b = nrm.section_count(r, sec, d), jm.section_count(r, sec, d)
                    if a != b:
                        diffs.append((nrm.nodes[r].image, sec, d, a, b))
                    for off in (0, 2):
                        pa = [e.ref for e in nrm.section_page(r, sec, off, 2, d)]
                        pb = [e.ref for e in jm.section_page(r, sec, off, 2, d)]
                        if pa != pb:
                            pages.append((nrm.nodes[r].image, sec, d, off, len(pa), len(pb)))
        check("same section counts per side (copies once, fallback included)", not diffs, diffs[:4])
        check("same first two pages", not pages, pages[:4])
        n3 = next(r for r, n in nrm.nodes.items() if n.pid == 300)
        inf = lambda idx: sorted(e.inferred for e in idx.section_page(n3, "network", 0, 10))  # noqa: E731
        check("the PID-fallback entry is the one inferred entry, in both", inf(nrm) == inf(jm) == [False] * 5 + [True],
              (inf(nrm), inf(jm)))
        check("fallback counted in both modes", nrm.section_count(n3, "network") == jm.section_count(n3, "network") == 6,
              (nrm.section_count(n3, "network"), jm.section_count(n3, "network")))

        print("review findings FH-04 / FH-02 in Juggernaut")
        T, s1, act = TP.T, TP.s1, TP.act
        two = [s1(T(0), 500, 50, "a.exe", host="HOST-A.example"), s1(T(0), 500, 50, "b.exe", host="HOST-B.example"),
               act(11, T(1), 500, 50, host="HOST-A.example", TargetFilename="old-on-A"),
               act(11, T(2), 500, 50, host="HOST-B.example", TargetFilename="new-on-B")]
        var = [s1(T(0), 501, 51, "v.exe"), act(11, T(3), 501, 51, TargetFilename="same")]
        var.append(dict(var[1], level=2))                        # same identity and data, another Level
        for e in two + var:
            e.setdefault("level", 4)
        tmp2 = tempfile.mkdtemp(prefix="pidx_jm2_")
        try:
            G.write_jm(two + var, tmp2)
            # write_jm stores level 4 for every row: put the variant's level in its own shard row
            import pyarrow.parquet as pq_, json as _j
            shard = _j.load(open(os.path.join(tmp2, "parquet_manifest.json")))[0]
            tbl = pq_.read_table(shard).to_pylist()
            tbl[-1]["level"] = 2
            import pyarrow as pa_
            pq_.write_table(pa_.Table.from_pylist(tbl, schema=pq_.read_schema(shard)), shard)
            j2 = P.build_jm(tmp2)
            n2 = P.build(two + var)
            ra = next(r for r, n in j2.nodes.items() if n.host == "host-a.example" and n.pid == 50)
            pg = j2.section_page(ra, "files", 0, 1)
            check("JM: the selected host's page is not starved by another host's newer rows (FH-04)",
                  len(pg) == 1 and pg[0].ev["event_data"]["TargetFilename"] == "old-on-A", [e.ev["event_data"] for e in pg])
            rv = next(r for r, n in n2.nodes.items() if n.pid == 51)
            check("a Level variant of one record counts twice in both modes (FH-02)",
                  n2.section_count(rv, "files") == 2 and j2.section_count(rv, "files") == 2,
                  (n2.section_count(rv, "files"), j2.section_count(rv, "files")))
        finally:
            shutil.rmtree(tmp2, ignore_errors=True)

        print("counting in passes (user report 2026-11-22: out of memory on a 4.8 GB Sysmon set)")
        old_rows = getattr(P, "DEDUP_ROWS_PER_PASS", None)
        try:
            P.DEDUP_ROWS_PER_PASS = 1                     # one pass per event: copies must still meet
            jp = P.build_jm(tmp)
        finally:
            P.DEDUP_ROWS_PER_PASS = old_rows
        pdiff = [(r, s, d) for r in nrm.nodes for s in P.SECTIONS for d in ("as_actor", "as_target")
                 if nrm.section_count(r, s, d) != jp.section_count(r, s, d)]
        check("counts split into many passes equal Normal mode (copies once)", not pdiff, pdiff[:3])
        check("no DuckDB spill files in the working folder", not os.path.exists(os.path.join(os.getcwd(), ".tmp")),
              os.getcwd())
        big = big_dataset()
        try:
            import duckdb
            con = duckdb.connect()
            P.configure(con)
            con.execute("SET memory_limit = '128MB'")      # the 1 GB budget scaled to a 1-million-event set
            try:
                jb = P.build_jm(big, con=con)
                err = None
            except Exception as exc:                       # noqa: BLE001
                jb, err = None, f"{type(exc).__name__}: {str(exc)[:90]}"
            finally:
                con.close()
            tot = sum(jb._jm_counts.values()) if jb is not None else None
            check("1,000,000 activity events build inside a 128 MB budget (old query: out of memory)",
                  err is None and tot == BIG_VALID, err or tot)
        finally:
            shutil.rmtree(big, ignore_errors=True)

        print("worker")
        got = {}
        w = ProcessIndexWorker(tmp, count_only=True)
        w.counted.connect(lambda n: got.setdefault("count", n))
        w.run()
        check("count mode: counted, a positive number", got.get("count", 0) > 0, got)
        w = ProcessIndexWorker(tmp)
        w.finished.connect(lambda idx, trunc: got.setdefault("idx", (idx, trunc)))
        w.fetch_error.connect(lambda k, m: got.setdefault("err", (k, m)))
        w.run()
        check("finished(index, False)", "idx" in got and got["idx"][1] is False and set(got["idx"][0].nodes)
              == set(jm.nodes), got.get("err"))
        w = ProcessIndexWorker(os.path.join(tmp, "nothing"))
        w.fetch_error.connect(lambda k, m: got.setdefault("err2", k))
        w.run()
        check("missing manifest: fetch_error, not a crash", got.get("err2") == "manifest_missing", got.get("err2"))
        w = ProcessIndexWorker(tmp)
        w.finished.connect(lambda *a: got.setdefault("late", True))
        w.start()
        w.request_stop()
        t0 = time.perf_counter()
        w.wait(5000)
        app.processEvents()
        check("Stop ends the worker within 2 s", w.isFinished() and time.perf_counter() - t0 < 2.0,
              round(time.perf_counter() - t0, 3))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
