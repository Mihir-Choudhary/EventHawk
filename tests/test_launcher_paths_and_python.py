"""Launchers keep relative paths the caller's; the launcher picks a usable Python.

Gemini audit 4 (reproduced by Claude):
  GEM4-91: EventHawk.exe (launcher.py) and run.bat switch to the app folder
           before starting the GUI, so ".\\case.evtx" was looked for in the
           app folder.  Both now say where they were called from
           (EVENTHAWK_CALLER_CWD) and the GUI resolves relative paths there.
  GEM4-92: _find_pythonw() ranked "3.12-32" above 3.12 (64-bit), accepted
           3.9, and picked 3.14 with no EventHawk packages over 3.12 with
           them.  It now compares major.minor, prefers 64-bit, needs 3.10+,
           and prefers a Python that has PySide6.
  GEM4-93: run.bat --cli ran the CLI with no package check (a traceback when
           missing).  "py -3" itself stays: users on 3.10-3.13 need it.

Run: python tests/test_launcher_paths_and_python.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.gui import app
    caller = tempfile.mkdtemp(prefix="eh_caller_")
    old = os.environ.get("EVENTHAWK_CALLER_CWD")
    os.environ["EVENTHAWK_CALLER_CWD"] = caller
    try:
        got = app.resolve_caller_paths([os.path.join(".", "case.evtx"), "C:\\abs\\x.evtx", "--flag"])
    except AttributeError as e:
        got = repr(e)
    finally:
        if old is None:
            os.environ.pop("EVENTHAWK_CALLER_CWD", None)
        else:
            os.environ["EVENTHAWK_CALLER_CWD"] = old
    check("a relative path is the caller's folder's", isinstance(got, list)
          and os.path.normcase(got[0]) == os.path.normcase(os.path.join(caller, "case.evtx")), got)
    check("an absolute path and an option are unchanged", isinstance(got, list) and got[1:] == ["C:\\abs\\x.evtx", "--flag"],
          got)
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "run.bat"),
               encoding="utf-8", errors="replace").read()
    check("run.bat records the caller's folder before it changes folder",
          "EVENTHAWK_CALLER_CWD" in src and src.index("EVENTHAWK_CALLER_CWD") < src.index('cd /d "%~dp0"'))

    cli = src[src.index(":cli"):]
    check("run.bat --cli checks its packages before running (GEM4-93)",
          "import click" in cli and cli.index("import click") < cli.index("evtx_tool.py"))
    import launcher
    rank = getattr(launcher, "_rank_python", None)
    if rank is None:
        check("the launcher ranks Pythons (helper present)", False, "no _rank_python")
    else:
        cands = [("3.12-32", True), ("3.12", True), ("3.9", True), ("3.14", False)]
        best = max((c for c in cands if rank(c[0], c[1]) is not None), key=lambda c: rank(c[0], c[1]))
        check("64-bit 3.12 with PySide6 beats 32-bit 3.12, 3.9 and a bare 3.14", best == ("3.12", True), best)
        check("3.9 is not accepted", rank("3.9", True) is None)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
