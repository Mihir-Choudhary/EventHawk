"""IOC export: a name with no extension is written in the format chosen.

Gemini audit 4, GEM4-39 (reproduced by Claude): choosing CSV, STIX 2.1, MISP
or YARA and typing a name with no extension wrote the plain text list
("# IPv4 ...") and reported "IOCs Exported".  The chosen format's extension
is now added, and a file of that name is not replaced without asking.

Synthetic events; settings in a temp folder.
Run: QT_QPA_PLATFORM=offscreen python tests/test_ioc_export_no_extension.py
"""
import json
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_iocext_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []
FILTERS = {"csv": "CSV — type + value + score (*.csv)", "stix": "STIX 2.1 Bundle (*.json)",
           "misp": "MISP Event JSON (*.json)", "yara": "YARA Rule (*.yar)"}


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from PySide6.QtWidgets import QFileDialog, QMessageBox
    QMessageBox.information = staticmethod(lambda *a, **k: None)
    QMessageBox.warning = staticmethod(lambda *a, **k: None)
    asked = []
    QMessageBox.question = staticmethod(lambda *a, **k: (asked.append(a[1]), QMessageBox.StandardButton.No)[1])
    out = tempfile.mkdtemp(prefix="eh_iocext_")
    e = T.ev(r"C:\c\a.evtx", 1, "HOST", T.T0, 4688, data={"IpAddress": "198.51.100.3"})
    w = mw.MainWindow()
    try:
        T.Mode(mw, False).load(w, [e])
        from evtx_tool.analysis.ioc_extractor import extract_iocs
        w._iocs = extract_iocs([e])
        for name, filt in FILTERS.items():
            base = os.path.join(out, name)
            QFileDialog.getSaveFileName = staticmethod(lambda *a, _b=base, _f=filt, **k: (_b, _f))
            w._on_export_iocs_clicked()
            written = [f for f in os.listdir(out) if f.startswith(name)]
            body = ""
            if written:
                with open(os.path.join(out, written[0]), encoding="utf-8-sig") as fh:
                    body = fh.read()
            if name == "csv":
                ok = body.lower().startswith("type") or "," in body.splitlines()[0] if body else False
            elif name in ("stix", "misp"):
                try:
                    json.loads(body)
                    ok = True
                except ValueError:
                    ok = False
            else:
                ok = "rule " in body
            check(f"{name}: written as {name} ({written})", ok and not body.startswith("# "), body[:40])
        # an existing file of the appended name is not replaced silently
        with open(os.path.join(out, "keep.csv"), "w", encoding="utf-8") as fh:
            fh.write("original")
        QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (os.path.join(out, "keep"), FILTERS["csv"]))
        w._on_export_iocs_clicked()
        with open(os.path.join(out, "keep.csv"), encoding="utf-8") as fh:
            kept = fh.read()
        check("an existing keep.csv is asked about, and kept on No", asked and kept == "original", (asked, kept[:20]))
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
