"""Timestamp precision is applied to times only, never to "Unavailable".

Gemini audit 4, GEM4-69 (reproduced by Claude): at Milliseconds or
Microseconds precision, Remote Assistance (and every session browser using
_fmt_ts_precision) showed and exported an unlogged Start / End as
"Unavailable.000" / "Unavailable.000000".  A value that is not a time is now
shown as it is.

Run: QT_QPA_PLATFORM=offscreen python tests/test_ts_precision_keeps_words.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.gui.main_window import _fmt_ts_precision
    for word in ("Unavailable", "Unavailable (no logon in log)", "Active", "?"):
        for d in (0, 3, 6):
            got = _fmt_ts_precision(word, d)
            check(f"{word!r} at {d} digits stays {word!r}", got == word, got)
    check("a time still gets 3 digits", _fmt_ts_precision("2024-01-01T10:00:00.123456Z", 3) == "2024-01-01 10:00:00.123")
    check("a time still gets 6 digits", _fmt_ts_precision("2024-01-01T10:00:00Z", 6) == "2024-01-01 10:00:00.000000")
    check("a time at 0 digits is whole seconds", _fmt_ts_precision("2024-01-01 10:00:00.5", 0) == "2024-01-01 10:00:00")
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
