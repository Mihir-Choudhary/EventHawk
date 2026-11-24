"""A missing working shard is a visible export failure, not unresolved evidence.

Synthetic source events and real Parquet reads; no injected read exception.
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path[:0] = [os.path.dirname(os.path.dirname(__file__)), os.path.dirname(__file__)]
import test_around_pivot as T


def main():
    from evtx_tool.case.model import Case
    from evtx_tool.case.attach import attach
    from evtx_tool.core.evidence_ref import ResolveContext, ref_for_event, snapshot
    from evtx_tool.output.case_sections import export_case_pack
    from test_jm_export_text_filter import write_jm
    import duckdb
    checks = []

    def check(name, ok):
        checks.append(bool(ok)); print(f"{'PASS' if ok else 'FAIL'} {name}", flush=True)

    e = T.ev("synthetic.evtx", 1, "Computer", T.T0, data={"Value": "inert"})
    case = Case.new("Synthetic case")
    case.add_note(ref_for_event(e), snapshot("event", e), text="Synthetic note")
    with tempfile.TemporaryDirectory(prefix="pack-read-") as tmp:
        write_jm([e], tmp)
        ctx = ResolveContext(extra={"parquet_dir": tmp})
        check("healthy reference resolves", list(attach(case, ctx).values())[0].state == "loaded")
        check("healthy case pack writes all three formats", len(export_case_pack(case, ctx, os.path.join(tmp, "ok"))) == 3)
        shard = os.path.join(tmp, "s0.parquet")
        os.rename(shard, shard + ".held")
        try:
            try:
                with duckdb.connect() as con: con.read_parquet(shard).fetchall()
                independent_failure = False
            except duckdb.Error:
                independent_failure = True
            check("independent DuckDB read confirms missing evidence", independent_failure)
            states = attach(case, ctx)
            check("read failure is distinct from an unmatched reference", list(states.values())[0].state == "read-error")
            from evtx_tool.gui.case_dock import CaseDock
            dock = CaseDock(); dock.case = case
            dock._render(); dock.set_states({k: v.state for k, v in states.items()})
            check("GUI note states explicitly say the evidence read failed", "read failed" in dock._find_item(case.notes[0].id).text(1))
            dock.close(); T.pump(20)
            error = None
            dest = os.path.join(tmp, "failed")
            try: export_case_pack(case, ctx, dest)
            except Exception as exc: error = exc
            check("pack reports the evidence read failure", error is not None and "read" in str(error).lower())
            check("no apparently successful pack files were written", not os.path.exists(dest) or not os.listdir(dest))
            check("the case note stays in memory", len(case.notes) == 1 and case.notes[0].text == "Synthetic note")
        finally:
            os.rename(shard + ".held", shard)
    print(f"{sum(checks)}/{len(checks)} checks passed")
    return int(not all(checks))


if __name__ == "__main__":
    sys.exit(main())
