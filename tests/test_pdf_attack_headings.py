"""PDF report: "ATT&CK" headings read right; technique names and tactics are whole and wrap.

Gemini audit 4, GEM4-106 (reproduced by Claude): the unescaped "&" turned
the heading into "MITRE ATT&CK; Coverage" and the summary into "ATT&CK;
techniques"; technique names were cut at 50 characters and tactics at 40,
and a long name ran across the Tactic column.  Names and tactics are now
whole, in cells that wrap.

Synthetic summary.  Run: python tests/test_pdf_attack_headings.py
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
    from pypdf import PdfReader
    from evtx_tool.output.pdf_exporter import export_pdf
    long_name = "Synthetic Technique With A Deliberately Long Name Endmarker"      # 59 characters
    summary = {"total_tagged": 3, "by_tactic": {"Execution": 3},
               "by_technique": {"T1059": {"name": long_name, "tactic": "Execution",
                                          "tactics": ["Execution", "Defense Evasion", "Persistence",
                                                      "Privilege Escalation"], "count": 3}}}
    ev = {"event_id": 1, "timestamp": "2026-01-01T00:00:00Z", "computer": "H", "channel": "System",
          "source_file": "s.evtx", "record_id": 1, "level_name": "Information", "event_data": {}}
    p = os.path.join(tempfile.mkdtemp(prefix="eh_pdfatt_"), "r.pdf")
    export_pdf([ev], p, attack_summary=summary)
    text = " ".join((pg.extract_text() or "") for pg in PdfReader(p).pages)
    flat = " ".join(text.split())
    check("the heading reads 'MITRE ATT&CK Coverage'", "MITRE ATT&CK Coverage" in flat, "ATT&CK;" in flat)
    check("no 'ATT&CK;' anywhere", "ATT&CK;" not in flat)
    check("the long technique name is whole", "Endmarker" in flat)
    check("every tactic is listed", "Privilege Escalation" in flat)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
