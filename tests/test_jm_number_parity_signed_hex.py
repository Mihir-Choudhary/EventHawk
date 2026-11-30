"""Juggernaut reads field values as numbers the way Normal mode does.

Gemini audit 4, GEM4-33 (reproduced by Claude): "greater than" / "less than"
read "-0x10" as -16 in Normal mode (core.filters.condition_number) and as
nothing in Juggernaut, whose SQL cast takes neither a sign before hex nor
surrounding spaces: the same filter kept a row in one mode and dropped it in
the other.  The SQL now reads a sign and spaces as Normal mode does.  (Hex
wider than 64 bits stays unread in SQL; Windows logs none.)

Run: python tests/test_jm_number_parity_signed_hex.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


VALUES = ["-0x10", "+0x10", "0x10", "0X1F", " 0x10 ", "0xffffffffffffffff", "-0xffffffffffffffff",
          "12", "-12.5", " 7 ", "1e3", "0x", "0xZZ", "abc", "", "nan", "inf", "--0x10"]


def main() -> int:
    import duckdb
    from evtx_tool.core.filters import condition_number
    from evtx_tool.core.heavyweight.filter_sql import _sql_num
    con = duckdb.connect()
    rows = con.execute(f"SELECT i, {_sql_num('v')} FROM (SELECT unnest(?) AS v, generate_subscripts(?, 1) AS i)",
                       [VALUES, VALUES]).fetchall()
    sql = {VALUES[i - 1]: r for i, r in rows}
    for v in VALUES:
        want = condition_number(v)
        got = sql.get(v)
        check(f"{v!r}: Juggernaut reads {got}, Normal {want}", got == want)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
