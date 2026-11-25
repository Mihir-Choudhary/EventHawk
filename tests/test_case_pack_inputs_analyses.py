"""The case pack records the input files and the analyses run.

Claude audit 4, L6-04 (Medium): every pack read "Input files: not recorded"
and "Analyses run: not recorded" (nothing ever filled them), so a pack
carried no names, sizes or times of the evidence it was made from; the
guide lists both.  The export now fills them from the loaded session.

Synthetic files in a temp folder.
Run: QT_QPA_PLATFORM=offscreen python tests/test_case_pack_inputs_analyses.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_cpin_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.main_window import MainWindow
    from evtx_tool.analysis.coverage import Inventory, FileOutcome
    d = tempfile.mkdtemp(prefix="eh_cpin_f_")
    files = []
    for n, size in (("Security.evtx", 4096), ("System.evtx", 2048)):
        p = os.path.join(d, n)
        with open(p, "wb") as fh:
            fh.write(b"\0" * size)
        files.append(p)
    w = MainWindow()
    try:
        w._last_parsed_files = list(files)
        w._parse_inventory = Inventory([FileOutcome(files[0], 1, 10), FileOutcome(files[1], 1, 0, error="not read")])
        w._iocs_ran, w._iocs = True, {}
        w._chains_ran = True
        w._attack_summary = {"total_tagged": 0, "by_tactic": {}, "by_technique": {}}
        got = {}
        import evtx_tool.output.case_sections as CS
        CS.export_case_pack = lambda case, *a, **k: (got.update(inputs=list(case.inputs),
                                                                analyses=list(case.analyses)) or [])
        w.current_coverage = lambda cb: cb(None)
        w._coverage_lines = lambda cov: ([], None)
        w._export_case_pack_to(tempfile.mkdtemp())
        ins = got.get("inputs") or []
        check("both input files are recorded", sorted(i.get("name") for i in ins) == sorted(files),
              [i.get("name") for i in ins])
        check("…with their sizes", sorted(i.get("size") for i in ins) == [2048, 4096], [i.get("size") for i in ins])
        check("…and modified times", bool(ins) and all(i.get("modified") for i in ins),
              [i.get("modified") for i in ins])
        check("a file that could not be read says so", any("not read" in str(i.get("note", "")) for i in ins),
              [i.get("note") for i in ins])
        an = got.get("analyses") or []
        check("the analyses run are recorded",
              {"IOC extraction", "Correlation", "ATT&CK mapping"} <= set(an), an)
    finally:
        w.close()
        app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
