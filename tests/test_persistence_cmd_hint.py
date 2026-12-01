r"""Persistence: the "cmd /c" review hint is given for cmd.exe /c, not any path holding "cmd" and "/c".

Claude audit 4, L4-05 (synthetic): "cmd" and "/c" anywhere in what runs gave
the hint, so "...\Cmdtool\x.exe /config" and "...\cmder\app.exe /count"
read "what runs is a cmd /c command".  It needs cmd.exe (or %COMSPEC%) and a
/c or /k switch now.  Real attack samples: 255 -> 265 hints, none lost; the
10 new are 8 "%COMSPEC% /c" (no "cmd" in the text) and 2 "cmd /k".

Run: python tests/test_persistence_cmd_hint.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.persistence import Item, _hints
    from evtx_tool.core.evidence_ref import EvidenceRef
    B = chr(92)
    HINT = "what runs is a cmd /c or /k command"

    def hints(runs):
        it = Item(ref=EvidenceRef("persistence", ("h", "x")), host="h", mechanism="service", name="x", runs=runs)
        return _hints(it, [])
    for runs in ("C:" + B + "Cmdtool" + B + "x.exe /config", "C:" + B + "cmder" + B + "app.exe /count"):
        check(f"no hint for {runs!r}", HINT not in hints(runs), hints(runs))
    for runs in ("cmd.exe /c whoami", "C:" + B + "Windows" + B + "System32" + B + "cmd.exe /q /c x.bat",
                 "%COMSPEC% /c echo", '"C:' + B + 'Windows' + B + 'System32' + B + 'cmd.exe" /k x'):
        check(f"hint for {runs!r}", HINT in hints(runs), hints(runs))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
