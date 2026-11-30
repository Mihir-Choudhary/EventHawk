"""Juggernaut regex: inline flags, comments, \\Z and [\\b] match as in Normal mode.

Gemini audit 4 validation (reproduced by Claude):
  VAL4-04 (a regression of the C3-03 fix in 72ab59c): with "ignore case",
          re2_unicode stopped reading inline flags at "-" and widened the
          flag letter itself: "(?-i)abc" became "(?-[iI...])abc" and DuckDB
          raised InvalidInputException (Python refuses "(?-i)" alone, so it is
          now refused with a message, as in Normal mode); and letters inside a "(?-i:...)" span (case-sensitive
          there) were widened too.
  GEM4-30 (left open after C3-02 / C3-03): "(?#comment)", "\\Z" (end of
          text) and "[\\b]" (a backspace) went to RE2 unchanged and failed.
Every pattern below now gives the rows Python's re gives, or a clear refusal.

Run: python tests/test_re2_inline_flags.py
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
TEXTS = ["abc", "ABC", "info x", "INFO x", "Info x", "xy", "x y", "abc\n", "a\bb", "İnfo x", "ab"]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import duckdb
    from evtx_tool.core.heavyweight.filter_sql import re2_unicode
    con = duckdb.connect()
    cases = [("(?-i)abc", True), ("(?-i:info) x", True), ("(?i:info) x", False), ("x(?#a comment)y", True),
             ("abc\\Z", False), ("a[\\b]b", False), ("^(?-i:I)nfo", True), ("info", True),
             # GEM4-30: \b next to \d (a word class), also after "+", was refused
             ("\\b\\d+\\b", False), ("x\\d+\\b", False), ("\\bab+\\b", False)]
    TEXTS.extend(["port 4444 open", "x12 y", "abbb!", "ab_", "12ab"])
    for pat, ci in cases:
        try:
            want = sorted(t for t in TEXTS if re.search(pat, t, re.I if ci else 0))
        except re.error:
            # Normal mode refuses it ("(?-i)" alone is not Python syntax):
            # Juggernaut must refuse it too, with a message, not a DuckDB crash.
            try:
                re2_unicode(pat, ci=ci)
                refused = False
            except ValueError:
                refused = True
            check(f"{pat!r}: refused as Normal mode refuses it", refused)
            continue
        try:
            rp = re2_unicode(pat, ci=ci)
            got = sorted(t for t in TEXTS
                         if con.execute("SELECT regexp_matches(?, ?, ?)", [t, rp, "i" if ci else ""]).fetchone()[0])
            err = ""
        except Exception as e:                                     # noqa: BLE001
            got, err = None, repr(e)[:90]
        check(f"{pat!r} ignore-case={ci}: same rows as Python", got == want, err or (got, want))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
