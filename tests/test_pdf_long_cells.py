"""Long notes, command lines and chain descriptions do not stop the PDF or the case pack.

Gemini audit 4, GEM4-08 (reproduced by Claude): a case note of about 900
words made reportlab raise LayoutError ("tallest cell 4056 points, too large
on page"), and since the pack is all or nothing, no file was written at all
(HTML and JSON too); export_pdf failed the same way on a 10,000-character
chain description.  Table rows now split across pages.

Synthetic data only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_pdf_long_cells.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.case.model import Case
    from evtx_tool.core.evidence_ref import ResolveContext, ref_for_event, snapshot
    from evtx_tool.output.case_sections import export_case_pack
    from evtx_tool.output.pdf_exporter import export_pdf
    ev = {"event_id": 4688, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
          "computer": "H", "timestamp": "2024-01-01T00:00:00.000000Z", "record_id": 1, "event_record_id": 1,
          "source_file": "a.evtx", "event_data": {"CommandLine": "tool.exe -data " + "QQBB" * 1000}}
    c = Case.new("Synthetic")
    c.add_note(ref_for_event(ev), snapshot("event", ev), text=" ".join(["word"] * 900), tags=["t"])
    out = tempfile.mkdtemp(prefix="eh_pdflong_")
    try:
        paths = export_case_pack(c, ResolveContext(events=[ev]), out, ("html", "pdf", "json"))
        res = sorted(os.path.splitext(p)[1] for p in paths)
    except Exception as exc:                                       # noqa: BLE001
        res = repr(exc)[:120]
    check("a pack with a 900-word note is written (html, pdf, json)", res == [".html", ".json", ".pdf"], res)
    from evtx_tool.analysis.correlator import correlate
    clr = {"event_id": 1102, "provider": "Microsoft-Windows-Eventlog", "channel": "Security", "computer": "H",
           "timestamp": "2024-01-01T00:00:00Z", "record_id": 2, "source_file": "a.evtx", "event_data": {}}
    chain = dict(next(c2 for c2 in correlate([clr]) if "Log Clearing" in c2["rule_name"]))
    chain["description"] = "x " * 5000                           # a real chain, a 10,000-char description
    p = os.path.join(out, "r.pdf")
    try:
        export_pdf([ev], p, chains=[chain])
        ok_pdf = os.path.getsize(p) > 0
    except Exception as exc:                                       # noqa: BLE001
        ok_pdf = repr(exc)[:120]
    check("a PDF with a 10,000-character chain description is written", ok_pdf is True, ok_pdf)
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
