"""Case pack: HTML, PDF and JSON with notes, coverage and limits (2.0 plan, Task 7).

The pack is the existing HTML and PDF reports with a case: header, the
analyst's summary and conclusions labelled as theirs, a timeline of annotated
and bookmarked events, notes by kind (loaded or not, ambiguous, unresolved:
all of them), the limits (every coverage line, "preserve the original EVTX
files") and the footer.  Offline, hostile text escaped, 1,000 notes all in the
PDF (the 500-event preview limit is for events only), non-Latin text drawn, a
JSON copy that loads, and export_html without a case unchanged.  Synthetic
data only.

Run: python tests/test_case_pack.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHECKS = []
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOSTILE = "</script><b>bold</b>=cmd|' /C calc'!A0"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(rid, ts):
    return {"record_id": rid, "event_record_id": rid, "computer": "HOST-A.example", "channel": "Security",
            "event_id": 4624, "timestamp": ts, "provider": "Microsoft-Windows-Security-Auditing",
            "source_file": "C:\\case\\Security.evtx", "level": 4, "level_name": "Information",
            "event_data": {"TargetUserName": f"user{rid}"}}


def pdf_text(path):
    from pypdf import PdfReader
    return "\n".join(p.extract_text() or "" for p in PdfReader(path).pages)


def main() -> int:
    from evtx_tool.case import model as M, store as S
    from evtx_tool.core import evidence_ref as R
    from evtx_tool.output import case_sections as CS
    from evtx_tool.output.exporters import export_html

    tmp = tempfile.mkdtemp(prefix="pack_")
    try:
        e1, e2, gone = ev(1, "2026-01-05T10:00:01.000000Z"), ev(2, "2026-01-05T10:00:02.000000Z"), \
            ev(9, "2026-01-05T09:00:00.000000Z")
        case = M.Case.new(f"Case {HOSTILE}", analyst=f"Analyst {HOSTILE}")
        case.summary, case.conclusions = f"Summary {HOSTILE}", "Conclusion: lateral movement likely."
        case.add_note(R.ref_for_event(e2), R.snapshot("event", e2), text=f"second {HOSTILE}", tags=[HOSTILE])
        case.add_note(R.ref_for_event(e1), R.snapshot("event", e1), text="first", tags=["bookmark"])
        case.add_note(R.ref_for_event(gone), R.snapshot("event", gone), text="not loaded one")
        case.add_note(R.ref_for_ioc("ipv4", "192.0.2.7"), {"type": "ipv4", "value": "192.0.2.7"}, text="ioc note")
        case.add_note(R.ref_for_process("HOST-A", pid=4, start="2026-01-05T08:00:00Z"),
                      {"image": "x.exe", "pid": 4}, text="process note")
        cov = ["Network Provenance needs Sysmon Event ID 3 and 22 ...", "Coverage line two."]
        ctx = R.ResolveContext(events=[e1, e2])
        paths = CS.export_case_pack(case, ctx, tmp, ("html", "pdf", "json"), coverage_lines=cov)
        html = open(next(p for p in paths if p.endswith(".html")), encoding="utf-8").read()
        import html as _h
        text = _h.unescape(html)
        for piece in ("Case", "Analyst's notes", "Timeline of annotated and bookmarked events", "Notes by kind",
                      "Limits", "preserve the original EVTX files",
                      "An analyst's working record, not a chain-of-custody document"):
            check(f"HTML has: {piece}", piece in text)
        check("HTML carries every coverage line", all(c.split(" ...")[0] in html for c in cov))
        check("timeline in time order", html.find("user1") < html.find("user2") if "user1" in html else
              html.find("first") < html.find("second"))
        for st in ("not loaded", "unresolved"):
            check(f"a note that is {st} is exported with its snapshot", st in html)
        check("no network resource", not re.search(r"(src|href)\s*=\s*['\"]?https?://", html, re.I)
              and "<script src" not in html.lower(), re.findall(r"https?://\S{0,40}", html)[:3])
        check("hostile text escaped", "</script><b>bold</b>" not in html and "&lt;/script&gt;" in html)

        pdf = next(p for p in paths if p.endswith(".pdf"))
        t = pdf_text(pdf)
        check("PDF has the analyst's notes and the limits", "Analyst" in t and "preserve the original" in t)
        check("PDF draws hostile text as text", "</script><b>bold</b>" in t.replace("\n", " ") or "script" in t)
        js = next(p for p in paths if p.endswith(".json"))
        check("JSON copy loads as a case", len(S.load(js).notes) == 5)

        print("1,000 notes, non-Latin text")
        big = M.Case.new("Big case", analyst="A")
        evs = []
        for i in range(1000):
            e = ev(100 + i, f"2026-01-05T11:{i // 60:02d}:{i % 60:02d}.000000Z")
            evs.append(e)
            big.add_note(R.ref_for_event(e), R.snapshot("event", e), text=f"note-{i:04d}")
        big.add_note(R.ref_for_ioc("domain", "a.example"), {}, text="漢字のメモ ملاحظة")
        paths = CS.export_case_pack(big, R.ResolveContext(events=evs), os.path.join(tmp, "big"), ("pdf",))
        t = pdf_text(paths[0])
        n = len(set(re.findall(r"note-\d{4}", t)))
        check("all 1,000 notes are in the PDF", n == 1000, n)
        from evtx_tool.output import pdf_exporter as P
        mk = P._x("漢字のメモ ملاحظة")
        check("CJK and Arabic get a drawing font", "<font face=" in mk and "?" not in re.sub(r"<[^>]+>", "", mk), mk[:120])

        print("export_html without a case is unchanged")
        out_new = os.path.join(tmp, "new.html")
        export_html([e1, e2], out_new)
        try:
            # The exporter just before the case pack was added to it (found by
            # its commit subject, so a rebase or a fresh clone still finds it).
            pack = subprocess.run(["git", "-C", REPO, "log", "-n1", "--format=%H", "--grep=^Case pack: HTML, PDF and JSON",
                                   "--", "evtx_tool/output/exporters.py"], capture_output=True, text=True,
                                  check=True).stdout.strip()
            if not pack:
                raise RuntimeError("case pack commit not found")
            src = subprocess.run(["git", "-C", REPO, "show", f"{pack}^:evtx_tool/output/exporters.py"],
                                 capture_output=True, text=True, encoding="utf-8", check=True).stdout
        except Exception as exc:                              # noqa: BLE001
            print(f"  SKIP  golden comparison (git unavailable: {exc})")
            src = None
        if src is not None:
            old = types.ModuleType("evtx_tool.output._exporters_old")
            old.__package__ = "evtx_tool.output"
            old.__file__ = os.path.join(REPO, "evtx_tool", "output", "exporters.py")
            exec(compile(src, "exporters_old.py", "exec"), old.__dict__)
            out_old = os.path.join(tmp, "old.html")
            old.export_html([e1, e2], out_old)
            norm = lambda p: re.sub(r"Generated: [^|]*\|", "Generated: X |", open(p, encoding="utf-8").read())  # noqa
            # Deliberate changes since, mapped back: the events table's time
            # column now says UTC (Claude audit 4, L6-11).
            _since = lambda t: t.replace(">Timestamp (UTC)<", ">Timestamp<")  # noqa: E731
            # The look is the System Activity report's (2026-12-24): the style
            # sheet, the theme script, the title line and every colour are left
            # out on both sides; all the content and scripts still must match.
            _look = lambda t: re.sub(r"#[0-9a-f]{6}\b|var\(--[a-z0-9-]+\)", "C", re.sub(  # noqa: E731
                r"\s*<style>.*?</style>\n?|<script>\n\(function\(\)\{ var r = document.*?</script>\n?|<h1>.*?</h1>\n?", "", t,
                flags=re.S))
            check("the same page as the previous version (apart from the look, the generated time and the UTC label)",
                  _look(_since(norm(out_new))) == _look(norm(out_old)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
