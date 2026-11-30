"""Juggernaut keeps a record whose event data holds a lone surrogate.

Found while reproducing Gemini audit 4, GEM4-40 (Claude): the Juggernaut
engine stores event data with orjson, which refuses a lone UTF-16 surrogate
(a broken WCHAR string in a log): the record's row failed and it was counted
as skipped -- in Juggernaut only, Normal mode keeps it.  The surrogate is now
stored as the text \\uXXXX (the exports' convention), valid JSON for orjson,
DuckDB and the exports alike.

Run: python tests/test_jm_lone_surrogate_kept.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.core.heavyweight import engine as H
    raw = {"Event": {"System": {"EventID": 1, "Level": 4,
                                "TimeCreated": {"#attributes": {"SystemTime": "2024-01-01T00:00:00.000000Z"}},
                                "EventRecordID": 5, "Provider": {"#attributes": {"Name": "P"}},
                                "Channel": "C", "Computer": "H"},
                     "EventData": {"A": "name-\ud800-x", "B": "ok"}}}
    try:
        row = H._extract_and_filter(raw, "s.evtx", None, 5)
        err = ""
    except Exception as e:                                          # noqa: BLE001
        row, err = None, repr(e)
    check("the record gives a row (not skipped)", row not in (None, False), err)
    if row not in (None, False):
        d = dict(zip(H._COL_NAMES, row))
        ed = d.get("event_data_json") or ""
        try:
            parsed = json.loads(ed)
            ok = parsed.get("B") == "ok" and "\\ud800" in parsed.get("A", "")
        except ValueError as e:
            ok, parsed = False, repr(e)
        check("its event data is valid JSON with the surrogate as \\ud800 text", ok, parsed)
        import duckdb
        n = duckdb.connect().execute("SELECT len(json_keys(?::JSON))", [ed]).fetchone()[0]
        check("DuckDB reads it", n == 2, n)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
