"""A case-insensitive regex in Juggernaut matches the same letters as Python's.

Codex audit 4, C3-03 (Medium): Python's re.IGNORECASE also matches U+0130
and U+0131 for "i", U+017F for "s" and U+212A (Kelvin) for "k"; RE2's 'i'
flag does not, so "^i$" over {U+0130, U+0131, i} found 3 in Python and 1
in Juggernaut, "^[a-z]$" 7 against 5.  The translation now adds those
letters to a case-insensitive pattern, as literals and in classes.

Synthetic strings through DuckDB only.
Run: python tests/test_jm_regex_case_equivalents.py
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
VALUES = ["i", "I", "İ", "ı", "s", "ſ", "k", "K", "a", "z", "é", "1", "is", "İſ"]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import duckdb
    from evtx_tool.core.heavyweight.filter_sql import re2_unicode
    con = duckdb.connect()
    con.execute("CREATE TABLE t(v VARCHAR)")
    con.executemany("INSERT INTO t VALUES (?)", [(v,) for v in VALUES])
    for pat in (r"^i$", r"^[a-z]$", r"^is$", r"^[^a-z]$", r"^k$", r"^[h-t]+$"):
        want = sorted(v for v in VALUES if re.search(pat, v, re.IGNORECASE))
        try:
            tr = re2_unicode(pat, ci=True)
        except TypeError:
            tr = re2_unicode(pat)
        got = sorted(r[0] for r in con.execute("SELECT v FROM t WHERE regexp_matches(v, ?, 'i')", [tr]).fetchall())
        check(f"{pat!r}: Juggernaut finds what Python finds", got == want,
              f"want {[hex(ord(x[0])) for x in want]} got {[hex(ord(x[0])) for x in got]}")
    # Case-sensitive: unchanged.
    tr = re2_unicode(r"^i$")
    got = [r[0] for r in con.execute("SELECT v FROM t WHERE regexp_matches(v, ?)", [tr]).fetchall()]
    check("case-sensitive '^i$' still finds only 'i'", got == ["i"], got)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
