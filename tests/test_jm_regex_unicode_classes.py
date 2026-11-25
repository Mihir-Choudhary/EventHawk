"""Juggernaut regex filters match Unicode word, digit and space classes as Normal mode does.

Codex audit A3-02, confirmed: Normal mode runs Python's re, where \\w, \\d, \\s
and \\b are Unicode-aware; Juggernaut runs DuckDB's RE2, where they are ASCII
only.  "^\\w+$" kept a Greek word in Normal and dropped it in Juggernaut, with
no warning; on a real log a "\\b<word>\\b" condition selected 1 record in
Normal and 0 in Juggernaut.  The pattern is now translated to RE2's Unicode
classes (\\p{L}, \\p{N}, \\p{Nd}, \\p{Z}); a \\b at the start or end of the
pattern is emulated (the filter only asks whether a match exists); a \\b / \\B
elsewhere, or a negated class inside [...], cannot be expressed in RE2 and is
refused with a stated error rather than matched differently.

Synthetic values only.
Run: python tests/test_jm_regex_unicode_classes.py
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
VALUES = ["κόσμε", "hello", "abc123", "٣٤٥", "x y", "a b", "foo-bar", "naïve", "café au lait",
          "under_score", "", "  ", "Ωmega99", "path\\to\\κόσμε.txt", "word κόσμε end", "tab\tsep", "a b"]
PATTERNS = [r"^\w+$", r"\d", r"^\d+$", r"\s", r"^\S+$", r"\W", r"[\w.]+", r"^[\w\s]+$", r"\D",
            r"\bκόσμε\b", r"\bfoo", r"bar\b", r"^\w", r"\w$", r"[^\d]", r"\\to\\"]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import duckdb
    from evtx_tool.core.heavyweight.filter_sql import re2_unicode
    con = duckdb.connect()
    for pat in PATTERNS:
        for flags, ddb_flag in ((0, None), (re.IGNORECASE, "i")):
            want = {v for v in VALUES if re.search(pat, v, flags)}
            try:
                t = re2_unicode(pat)
            except ValueError as exc:
                check(f"{pat!r}: translated", False, str(exc))
                continue
            got = set()
            for v in VALUES:
                q = "SELECT regexp_matches(?, ?" + (", 'i')" if ddb_flag else ")")
                if con.execute(q, [v, t]).fetchone()[0]:
                    got.add(v)
            check(f"{pat!r}{' (i)' if flags else ''}: same matches as Python", got == want,
                  f"only Python {sorted(want - got)}, only DuckDB {sorted(got - want)}")
    # Codex audit 4, C3-01: an edge \b is emulated only next to a word
    # character; "\b$" matched strings ending in a NON-word character (0 of
    # 40,963 real rows in Juggernaut).  These must be refused, not reversed.
    for pat in (r"a\bb", r"x\By", r"[\W]", r"[^\s\D]", r"\b$", r"foo-\b", r"\b\W", r"\b.*", r"(?:|a)\b"):
        try:
            re2_unicode(pat)
            check(f"{pat!r}: refused (cannot be expressed in RE2)", False, "translated")
        except ValueError as exc:
            check(f"{pat!r}: refused (cannot be expressed in RE2)", "Juggernaut" in str(exc), str(exc)[:100])

    from evtx_tool.core.heavyweight.filter_sql import filter_config_to_sql
    sql, params = filter_config_to_sql({"conditions": [{"name": "TargetUserName", "operator": "regex",
                                                        "value": r"^\w+$"}]})
    check("a field condition's regex reaches DuckDB translated", r"\p{L}" in " ".join(map(str, params)),
          str(params)[:120])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
