"""Saving a case over an event log is refused in a case's own words.

Claude audit 4, L6-08 (reproduced): the refusal was the export message with
"export" replaced: "Refusing to case file to '...': a .evtx path is an event
log, not an case file (choose .csv, .json, .xml, .html or .pdf)".  It reads
as a case message now and advises .ehcase; the file is still untouched.

Run: python tests/test_case_refusal_message.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.case import store as S
    from evtx_tool.case.model import Case
    p = os.path.join(tempfile.mkdtemp(prefix="eh_caseref_"), "x.evtx")
    try:
        S.save(Case.new("Synthetic"), p)
        msg = ""
    except S.CaseFileError as e:
        msg = str(e)
    check("the save is refused (not vacuous)", bool(msg) and not os.path.exists(p), msg)
    check("the message is grammatical (no 'to case file to')", "to case file to" not in msg, msg)
    check("it advises .ehcase, not export formats", ".ehcase" in msg and ".csv" not in msg, msg)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
