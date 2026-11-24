"""Every module compiles without a SyntaxWarning (Gemini audit GEM-04).

settings_store.py's docstring held "HKCU\\Software", an invalid escape: a
SyntaxWarning on Python 3.12, an error under -W error, and an error in a
future Python.  Every module of evtx_tool and sentinel is compiled here with
SyntaxWarning raised as an error.

Run: python tests/test_no_syntax_warnings.py
"""
import os
import pathlib
import sys
import warnings

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> int:
    bad = []
    n = 0
    for pkg in ("evtx_tool", "sentinel"):
        for p in sorted((ROOT / pkg).rglob("*.py")):
            n += 1
            with warnings.catch_warnings():
                warnings.simplefilter("error", SyntaxWarning)
                try:
                    compile(p.read_text(encoding="utf-8"), str(p), "exec")
                except (SyntaxError, SyntaxWarning) as exc:
                    bad.append(f"{p.relative_to(ROOT)}: {exc}")
    ok = n > 0 and not bad
    print(f"  {'PASS' if n > 0 else 'FAIL'}  modules found  -- {n}")
    print(f"  {'PASS' if not bad else 'FAIL'}  no module raises a SyntaxWarning" + (f"  -- {bad}" if bad else ""))
    print(f"\n{int(n > 0) + int(not bad)}/2 checks passed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
