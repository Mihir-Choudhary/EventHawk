"""The System Activity report never overwrites an event log, and leaves no half-written file.

Gemini audit 4, GEM4-07 (confirmed by Claude in the code): write_html_report
skipped the export guard, so a name ending in .evtx, or an existing file
holding an EVTX log under another name, was replaced by the HTML report; a
lone surrogate in the data crashed it and left "<name>.part" behind.

Synthetic files in a temp folder.
Run: python tests/test_report_never_over_evtx.py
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
    from evtx_tool.output import system_activity_report as R
    d = tempfile.mkdtemp(prefix="eh_repevtx_")
    log = os.path.join(d, "Security.evtx")
    renamed = os.path.join(d, "renamed.html")
    body = b"ElfFile\x00" + b"\x00" * 120
    for p in (log, renamed):
        with open(p, "wb") as fh:
            fh.write(body)
    R.render_html = lambda result, events=None, digits=0: "<!doctype html><p>report</p>"
    for p, what in ((log, "an .evtx name"), (renamed, "a log under another name")):
        try:
            R.write_html_report(p, {"rows": [], "points": []})
            refused = False
        except ValueError:
            refused = True
        with open(p, "rb") as fh:
            kept = fh.read() == body
        check(f"{what} is refused and left intact", refused and kept, (refused, kept))
    R.render_html = lambda result, events=None, digits=0: "<p>bad \ud800 char</p>"
    out = os.path.join(d, "report.html")
    try:
        R.write_html_report(out, {"rows": [], "points": []})
        wrote = True
    except Exception as exc:                                       # noqa: BLE001
        wrote = repr(exc)
    check("a lone surrogate is written, not a crash", wrote is True, wrote)
    check("…and no .part file is left", not os.path.exists(out + ".part"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
