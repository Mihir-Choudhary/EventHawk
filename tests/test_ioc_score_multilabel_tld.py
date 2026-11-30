"""Domain scoring reads the registrable label under ".co.uk" / ".com.au", not "co".

Gemini audit 4, GEM4-48 (reproduced by Claude): _score_domain took the label
before the last dot as the domain's name.  Under a country code with a
second level ("example.co.uk") that is "co": a random-looking
"xqztvmnk.co.uk" and the look-alike "micros0ft.co.uk" both scored 0, where
"xqztvmnk.xyz" scored high.  The label before such a suffix is scored now.

Run: python tests/test_ioc_score_multilabel_tld.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.ioc_scorer import _score_domain
    for dom in ("xqztvmnk.co.uk", "xqztvmnk.com.au"):
        s, r = _score_domain(dom)
        check(f"{dom}: the random-looking label is scored", s > 0 and any("DGA" in x for x in r), (s, r))
    s, r = _score_domain("micros0ft.co.uk")
    check("micros0ft.co.uk: the look-alike is found", s > 0, (s, r))
    s, r = _score_domain("bbc.co.uk")
    check("an ordinary name under .co.uk scores nothing", s == 0, (s, r))
    s1, _ = _score_domain("xqztvmnk.de")
    check("a plain country-code domain is scored as before", s1 > 0, s1)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
