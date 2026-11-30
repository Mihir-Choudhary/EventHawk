"""Cancelling a Juggernaut HTML / XML export leaves an existing file as it was.

Gemini audit 4, GEM4-38 (reproduced by Claude): the HTML and XML exports were
written straight to the destination; a Cancel noticed after that replaced an
existing file there, while the message said "the partial file was deleted".
They are written to a temp file now and moved over the destination only if
the export was not cancelled.

Synthetic events; a temp Juggernaut dataset.
Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_export_cancel_keeps_file.py
"""
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    import evtx_tool.output.exporters as X
    from evtx_tool.gui.heavyweight_model import ArrowTableModel
    tmp = tempfile.mkdtemp(prefix="eh_jmcancel_")
    try:
        table = T.write_jm(T.dataset(), tmp)
        model = ArrowTableModel(table, parquet_dir=tmp)
        shards = model._get_shard_paths()
        model.close()
        for ext in ("html", "xml"):
            dest = os.path.join(tmp, f"report.{ext}")
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write("ORIGINAL")
            w = mw._JMExportWorker(table, shards, "1=1", [], "timestamp_utc ASC, source_file ASC, record_id ASC",
                                   dest, ext, 10 ** 9)
            real = X.export

            def cancelling(*a, _w=w, **k):          # the user cancels while the file is being written
                n = real(*a, **k)
                _w._cancel = True
                return n
            mw_export = getattr(sys.modules["evtx_tool.output.exporters"], "export")
            X.export = cancelling
            errs = []
            w.failed.connect(errs.append)
            try:
                w.run()
            finally:
                X.export = mw_export
            with open(dest, encoding="utf-8", errors="replace") as fh:
                body = fh.read()
            left = [f for f in os.listdir(tmp) if f.startswith(".eventhawk_export_")]
            check(f"{ext}: cancelled, the existing file is unchanged", body == "ORIGINAL" and errs == ["__cancelled__"],
                  (body[:20], errs))
            check(f"{ext}: no temp file left", not left, left)
        del table
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
