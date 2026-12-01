"""The portable EventHawk.cmd starts the GUI in its own folder and passes the caller's folder.

Gemini audit 4, GEM4-123 (reproduced by Claude): build_standalone.ps1 wrote an
EventHawk.cmd that started the GUI in the CALLER's folder, so run from an
evidence folder it created profiles\\ there.  The .cmd now starts it in the
app folder (start /D) and sets EVENTHAWK_CALLER_CWD, so relative paths keep
their meaning (GEM4-91).

The .cmd text is taken from build_standalone.ps1 itself (PowerShell evaluates
the line), then run for real from another folder, with pythonw.exe and
eventhawk_gui.py swapped for this Python and a probe script.  Windows only.
Run: python tests/test_portable_cmd_cwd.py
"""
import os
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    if os.name != "nt":
        print("SKIP: Windows only")
        return 0
    ps1 = os.path.join(REPO, "build_standalone.ps1")
    line = next(ln for ln in open(ps1, encoding="utf-8") if ln.startswith('"@echo off') and "EventHawk.cmd" in ln)
    expr = line[:line.index(" | Set-Content")]
    text = subprocess.run(["powershell", "-NoProfile", "-Command", expr], capture_output=True, text=True).stdout
    check("the build script yields the .cmd text (not vacuous)", "@echo off" in text, text[:80])
    app = tempfile.mkdtemp(prefix="eh_app_")
    caller = tempfile.mkdtemp(prefix="eh_caller_")
    out = os.path.join(app, "probe_out.txt")
    with open(os.path.join(app, "eventhawk_gui.py"), "w", encoding="utf-8") as fh:
        fh.write("import os\nopen(%r, 'w', encoding='utf-8').write(os.getcwd() + '\\n' + "
                 "os.environ.get('EVENTHAWK_CALLER_CWD', ''))\n" % out)
    py = sys.executable
    body = text.replace('"%~dp0pythonw.exe"', f'"{py}"')
    with open(os.path.join(app, "EventHawk.cmd"), "w", encoding="ascii", newline="\r\n") as fh:
        fh.write(body)
    subprocess.run(["cmd", "/c", os.path.join(app, "EventHawk.cmd")], cwd=caller, capture_output=True)
    for _ in range(100):
        if os.path.exists(out) and os.path.getsize(out):
            break
        time.sleep(0.1)
    got = open(out, encoding="utf-8").read().splitlines() if os.path.exists(out) else []
    norm = lambda p: os.path.normcase(os.path.abspath(p.rstrip("\\.") or p))   # noqa: E731
    check("the GUI starts in the app folder, not the caller's", got and norm(got[0]) == norm(app), got)
    check("the caller's folder is passed on", len(got) > 1 and norm(got[1]) == norm(caller), got)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
