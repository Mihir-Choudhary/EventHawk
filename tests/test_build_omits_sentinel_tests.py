"""The standalone build leaves sentinel\\tests out of the app folder.

Gemini audit 4, GEM4-125 (reproduced by Claude): build_standalone.ps1 copied
the whole sentinel package, its 14 test files included, into every release.

The build needs a download and a signed Python, so this test runs the script's
own copy step (the lines between the step-3 marker and the next Copy-Item of
eventhawk_gui.py) in PowerShell against temporary folders.
Run: python tests/test_build_omits_sentinel_tests.py
"""
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    if os.name != "nt":
        print("SKIP: Windows only")
        return 0
    lines = open(os.path.join(REPO, "build_standalone.ps1"), encoding="utf-8").read().splitlines()
    i = next(k for k, ln in enumerate(lines) if ln.startswith('Copy-Item "$repo\\sentinel"'))
    j = next(k for k in range(i, len(lines)) if lines[k].startswith('Copy-Item "$repo\\eventhawk_gui.py"'))
    step = "\n".join(lines[i:j])
    dst = tempfile.mkdtemp(prefix="eh_build_")
    script = f"$repo = '{REPO}'\n$dst = '{dst}'\n{step}\n"
    r = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True)
    check("the copy step ran (not vacuous)", os.path.isdir(os.path.join(dst, "sentinel", "analysis")),
          r.stderr[:200])
    check("sentinel\\tests is not in the app folder", not os.path.exists(os.path.join(dst, "sentinel", "tests")))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
