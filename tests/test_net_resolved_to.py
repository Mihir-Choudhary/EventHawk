"""Network Provenance: the DNS reply column reads "Resolved to" (user 2026-11-24: "Answers" was a weird name),
in the window, its header tooltip, the exports and the case report.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_net_resolved_to.py
"""
import csv
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_rt_"))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    import test_net_provenance_gui as NG
    from evtx_tool.analysis import process_index as P
    from evtx_tool.analysis import net_provenance as NP
    from evtx_tool.output import net_provenance_export as NX
    from evtx_tool.gui.net_provenance_window import NetProvenanceWindow

    check("export columns: 'Resolved to', no 'Answers'", "Resolved to" in NX.COLUMNS and "Answers" not in NX.COLUMNS,
          str(NX.COLUMNS))
    evs = NG.dataset()
    res = NP.build(P.build(evs), evs, NP.DEFAULT_WINDOW_S)
    w = NetProvenanceWindow(res, None)
    w.show()
    app.processEvents()
    hdr = w._tree.headerItem()
    i = NX.COLUMNS.index("Resolved to") if "Resolved to" in NX.COLUMNS else -1
    check("the window's header reads 'Resolved to'", i >= 0 and hdr.text(i) == "Resolved to",
          hdr.text(i) if i >= 0 else "missing")
    tip = hdr.toolTip(i) if i >= 0 else ""
    check("its header tooltip says what it holds", "DNS" in tip and "Sysmon 22" in tip, tip)
    check("the time-window tooltip does not say 'answers'", "answers" not in w._win.toolTip(), w._win.toolTip())
    w.close()
    import inspect
    src = inspect.getsource(NP)
    check("the case report field reads 'Resolved to'", '("Resolved to"' in src and '("Answers"' not in src)
    tmp = os.path.join(tempfile.mkdtemp(prefix="eh_rt_x_"), "n.csv")
    NX.export(res, [], tmp, "csv")
    with open(tmp, encoding="utf-8-sig") as f:
        heads = [r for r in csv.reader(f) if "Host" in r and "Status" in r]
    check("the CSV header row has 'Resolved to'", heads and "Resolved to" in heads[0], str(heads[:1]))
    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
