"""The 2.0 view exports survive a lone surrogate; their CSVs open in Excel.

Gemini audit 4, GEM4-40 (reproduced by Claude): a lone UTF-16 surrogate (a
broken WCHAR string in a log, "\\ud800") crashed the Network Provenance and
Persistence CSV / JSON exports, the Process Dossier JSON / HTML export, and
Juggernaut's CSV / JSON export of custom columns (UnicodeEncodeError); and the
Network Provenance and Persistence CSVs had no UTF-8 BOM (non-ASCII names
garbled in Excel) and wrote the destination directly.  They write the
surrogate as the text \\uXXXX, as the other exports do, through export_open
(a temp file moved into place), with the BOM on CSV.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_exports_surrogate_bom.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")
CHECKS = []
BAD = "name-\ud800-x"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def run(label, fn, path, bom=None):
    try:
        fn(path)
        err = ""
    except Exception as e:                                          # noqa: BLE001
        err = repr(e)[:100]
    ok = not err and os.path.exists(path)
    if ok and bom is not None:
        with open(path, "rb") as fh:
            ok = fh.read(3) == b"\xef\xbb\xbf"
    check(label, ok, err)


def main() -> int:
    d = tempfile.mkdtemp(prefix="eh_surr_")
    from evtx_tool.analysis import process_index as P
    from evtx_tool.analysis import net_provenance as N
    from evtx_tool.analysis import persistence as PE
    from evtx_tool.output import net_provenance_export as NX, persistence_export as PX, dossier_export as DX
    BS = chr(92)
    sy = {"provider": "Microsoft-Windows-Sysmon", "channel": "Microsoft-Windows-Sysmon/Operational", "computer": "H",
          "source_file": "y.evtx"}
    g = "{11111111-1111-1111-1111-111111111111}"
    evs = [dict(sy, event_id=1, timestamp="2024-01-01T10:00:00Z", record_id=1,
                event_data={"ProcessGuid": g, "ProcessId": "9", "Image": "C:" + BS + BAD + ".exe", "CommandLine": BAD}),
           dict(sy, event_id=22, timestamp="2024-01-01T10:00:01Z", record_id=2,
                event_data={"ProcessGuid": g, "ProcessId": "9", "QueryName": BAD + ".example", "QueryResults": "198.51.100.5;"}),
           dict(sy, event_id=13, timestamp="2024-01-01T10:00:02Z", record_id=3,
                event_data={"ProcessGuid": g, "EventType": "SetValue", "Details": BAD,
                            "TargetObject": "HKLM" + BS + "SOFTWARE" + BS + "Microsoft" + BS + "Windows" + BS
                            + "CurrentVersion" + BS + "Run" + BS + BAD})]
    idx = P.build(evs)
    nres = N.build(idx, evs)
    pres = PE.build(evs, idx)
    for fmt in ("csv", "json"):
        run(f"Network Provenance {fmt}", lambda p, f=fmt: NX.export(nres, ["coverage " + BAD], p, f),
            os.path.join(d, f"n.{fmt}"), bom=(fmt == "csv") or None)
        run(f"Persistence {fmt}", lambda p, f=fmt: PX.export(pres, ["coverage " + BAD], p, f),
            os.path.join(d, f"p.{fmt}"), bom=(fmt == "csv") or None)
    node = next(n for n in idx.nodes.values() if not n.placeholder)
    for fmt in ("json", "html"):
        run(f"Process Dossier {fmt}", lambda p, f=fmt: DX.export_dossier(node, idx, ["coverage " + BAD], p, f),
            os.path.join(d, f"d.{fmt}"))
    # Juggernaut CSV / JSON with a custom column holding the surrogate
    import shutil
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui.heavyweight_model import ArrowTableModel
    from evtx_tool.core.custom_columns import CustomColumnSpec, compile_spec
    jd = tempfile.mkdtemp(prefix="eh_surrjm_")
    try:
        jev = dict(T.dataset()[0])
        # stored as the Juggernaut engine stores it (the surrogate as \uXXXX text)
        import json as _json
        from evtx_tool.core.heavyweight.engine import _dumps_compact
        jev["event_data"] = _json.loads(_dumps_compact({"A": BAD}))
        table = T.write_jm([jev], jd)
        model = ArrowTableModel(table, parquet_dir=jd)
        shards = model._get_shard_paths()
        model.close()
        cc = compile_spec(CustomColumnSpec(col_id=7, title="A", template="{Data[A]}", kind="text"))
        for ext in ("csv", "json"):
            out = os.path.join(jd, f"j.{ext}")
            w = mw._JMExportWorker(table, shards, "1=1", [], "record_id ASC", out, ext, 10 ** 9, custom_columns=[cc])
            errs = []
            w.failed.connect(errs.append)
            w.run()
            check(f"Juggernaut {ext} with a custom column holding a lone surrogate", not errs and os.path.exists(out),
                  errs)
        del table
    finally:
        shutil.rmtree(jd, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
