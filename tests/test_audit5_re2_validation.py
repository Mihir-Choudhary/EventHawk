"""Juggernaut's Advanced Filter refuses a regex its engine (RE2) cannot run.

Gemini audit 5, GEM5-09 (reproduced by Claude): the dialog checked a regex
with Python's re only.  A lookaround or backreference passed, DuckDB refused
the query, and the Juggernaut view showed every row unfiltered.  Normal mode
(Python re) still accepts them.

Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_re2_validation.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_re2_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def errors(pattern, jm, where):
    from evtx_tool.gui.filter_dialog import FilterDialog
    cur = {"conditions": [{"name": "Image", "operator": "regex", "value": pattern}]} if where == "condition" else {}
    dlg = FilterDialog({}, current_filter=cur, juggernaut_mode=jm)
    try:
        if where == "text":
            dlg._inp_text.setText(pattern)
            dlg._chk_regex.setChecked(True)
        return [e for e in dlg._validate_inputs() if "RE2" in e or "regular expression" in e]
    finally:
        dlg.close()


def main() -> int:
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    for where in ("condition", "text"):
        for pat in ("(?=exe)exe", "(?!zzz)exe", r"(a)\1"):
            check(f"Juggernaut {where} {pat!r}: refused", errors(pat, True, where), errors(pat, True, where))
            check(f"Normal {where} {pat!r}: accepted (Python re runs it)", not errors(pat, False, where))
        check(f"Juggernaut {where} 'ab+c': accepted", not errors("ab+c", True, where))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
