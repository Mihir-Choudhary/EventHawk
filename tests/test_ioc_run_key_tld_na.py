"""IOC scoring of a bare Run key, suspicious TLDs extracted, "N/A" not a computer.

Gemini audit 4, GEM4-104 (reproduced by Claude), three of its parts:
  (c) the Run key itself (".../CurrentVersion/Run", no value name after it)
      scored 0: only "\\run\\" with a trailing backslash matched;
  (d) TLDs the scorer calls suspicious (.xxx, .quest, .bond ...) were not
      in the extractor's list, so those domains were never extracted
      (.zip and .mov stay out: every "archive.zip" would become a domain);
  (e) "N/A" was listed as a computer (the noise list is lower case).

Synthetic values.  Run: python tests/test_ioc_run_key_tld_na.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
B = chr(92)                                              # backslash


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.ioc_scorer import _score_registry
    from evtx_tool.analysis.ioc_extractor import _RE_DOMAIN, extract_iocs
    key = B.join(["HKLM", "Software", "Microsoft", "Windows", "CurrentVersion", "Run"])
    s, why = _score_registry(key)
    check("(c) the bare Run key scores above 0", s > 0, (s, why))
    s2, _ = _score_registry(key + B + "SynthValue")
    check("(c) a Run value still scores (not vacuous)", s2 > 0, s2)
    found = {m.group(0).lower() for m in _RE_DOMAIN.finditer("go to synth-a.quest and synth-b.bond then synth-c.xxx")}
    check("(d) .quest, .bond and .xxx domains are extracted",
          found == {"synth-a.quest", "synth-b.bond", "synth-c.xxx"}, sorted(found))
    check("(d) a file name ending .zip is not a domain", not _RE_DOMAIN.search("open archive.zip now"))
    evs = [{"event_id": 4624, "record_id": 1, "source_file": "s.evtx", "timestamp": "2026-01-01T00:00:00Z",
            "computer": "N/A", "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
            "event_data": {}}]
    comps = [e["value"] for e in extract_iocs(evs).get("computers") or []]
    check("(e) 'N/A' is not a computer IOC", "N/A" not in comps, comps)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
