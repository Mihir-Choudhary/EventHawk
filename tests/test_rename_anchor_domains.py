"""A 6011 rename is the logging computer's only when the names can be one machine.

Gemini audit 4 validation, VAL4-14 (reproduced by Claude): rename_anchored()
compared only the short name.  A 6011 logged by "ws1.corpa.example" naming
"ws1.corpb.example" -> "dc1.corpb.example" counted as that computer's own
rename, and two machines of another domain were merged into one.  Now a name
anchors only when it is the same full name, or the same short name with no
other domain on one side.

Run: python tests/test_rename_anchor_domains.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.core.host_identity import rename_anchored as A
    check("another domain's names are not this computer's rename",
          not A("ws1.corpa.example", "ws1.corpb.example", "dc1.corpb.example"))
    check("the same short name, no domains: anchored", A("WS1", "ws1", "ws2"))
    check("logged by the FQDN, the 6011 names the short name: anchored", A("ws1.corpa.example", "WS1", "WS9"))
    check("logged by the short name, the 6011 names the FQDN: anchored", A("ws1", "ws1.corpa.example", "ws9"))
    check("the new name is the logging computer's FQDN: anchored", A("ws2.corpa.example", "ws1", "ws2.corpa.example"))
    check("a 6011 naming two other computers is not anchored", not A("ws5", "ws1", "ws2"))
    check("a blank Computer anchors nothing", not A("", "ws1", "ws2"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
