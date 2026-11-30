"""MISP export writes DLLs and computers, and names any kind it cannot write.

Gemini audit 4, GEM4-47 (reproduced by Claude): export_misp() had no MISP
type for the dlls and computers IOC kinds and left them out, while the GUI
said "Exported N MISP attributes" (the STIX export names what it leaves out).
DLLs are now MISP "filename" attributes and computers "target-machine"; a
kind still without a type is counted in *skipped*, as STIX does.

Run: python tests/test_misp_all_kinds.py
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.output.ioc_formats import export_misp
    iocs = {"ipv4": [{"value": "198.51.100.1", "score": 10}],
            "dlls": [{"value": "C:\\x\\evil.dll", "score": 40}],
            "computers": [{"value": "WS-SYNTH-01", "score": 0}],
            "made_up_kind": [{"value": "v", "score": 0}]}
    p = os.path.join(tempfile.mkdtemp(prefix="eh_misp_"), "m.json")
    skipped: dict = {}
    try:
        n = export_misp(iocs, p, skipped=skipped)
    except TypeError:
        n = export_misp(iocs, p)
    with open(p, encoding="utf-8") as fh:
        attrs = json.load(fh)["Event"]["Attribute"]
    vals = {a["value"]: a["type"] for a in attrs}
    check("the DLL is written", "C:\\x\\evil.dll" in vals, vals)
    check("the computer is written as a target machine", vals.get("WS-SYNTH-01") == "target-machine", vals)
    check("a kind with no MISP type is counted as left out", skipped.get("made_up_kind") == 1, skipped)
    check("the count returned is the attributes written", n == len(attrs) == 3, (n, len(attrs)))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
