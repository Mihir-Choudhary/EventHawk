"""Network Provenance: Juggernaut gives the same rows as Normal mode (2.0 plan, Task 12).

The synthetic events of test_net_provenance go through Normal (process index
build + net_provenance.build) and through a Juggernaut Parquet set (build_jm +
the fetch worker's RELEVANT_SQL).  Every row's match kind, domain, matched
address, connections, count and reference must be equal.

Run: QT_QPA_PLATFORM=offscreen python tests/test_net_provenance_parity.py
"""
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_net_provenance as TN       # noqa: E402
import test_process_index as TP        # noqa: E402
import test_system_activity_gui as G   # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def dataset():
    T, q, c = TN.T, TN.q, TN.c
    evs = [TP.s1(T(0), 1, 100, "C:\\x\\p.exe"), TP.s1(T(0), 2, 200, "C:\\x\\o.exe"),
           q(T(10), 1, 100, "a.example", "::ffff:192.0.2.1;"), c(T(11), 1, 100, "192.0.2.1"),
           c(T(400), 1, 100, "192.0.2.1", port="9443"), c(T(12), 1, 100, "192.0.2.1", initiated="false"),
           q(T(40), 2, 200, "d.example", "192.0.2.77;"), c(T(41), 1, 100, "192.0.2.77"),
           q(T(50), 1, 100, "fail.example", "", status="9003"), c(T(60), None, 100, "192.0.2.88")]
    evs.append(dict(evs[3], source_file="C:\\case\\copy.evtx"))
    for e in evs:
        e.setdefault("level", 4)
    return evs


def main() -> int:
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    from evtx_tool.analysis import net_provenance as N, process_index as P
    from evtx_tool.gui.jm_event_fetch import NetProvenanceJMFetchWorker
    evs = dataset()
    nrm = N.build(P.build(evs), evs)
    tmp = tempfile.mkdtemp(prefix="net_jm_")
    try:
        G.write_jm(evs, tmp)
        got = {}
        w = NetProvenanceJMFetchWorker(tmp)
        w.finished.connect(lambda e, t: got.setdefault("evs", e))
        w.run()
        jevs = got.get("evs") or []
        jm = N.build(P.build_jm(tmp), jevs)
        key = lambda r: sorted((x.match, x.domain, x.ip_hit, tuple(x.connections), x.count, x.ref)  # noqa: E731
                               for x in r.rows)
        check("same rows in both modes", key(nrm) == key(jm), set(key(nrm)) ^ set(key(jm)))
        check("dataset sanity: every kind present", {x.match for x in nrm.rows} >= {
            "same-process", "other-process", "dns-only", "connection-only", "inbound"}, {x.match for x in nrm.rows})
        check("the null-GUID connection is matched to its process by PID in both",
              any(x.match == "connection-only" and x.ip_hit == "192.0.2.88" and x.proc_ref is not None
                  for x in jm.rows) and any(x.match == "connection-only" and x.ip_hit == "192.0.2.88"
                                            and x.proc_ref is not None for x in nrm.rows))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
