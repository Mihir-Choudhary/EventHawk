"""The interactive wizard reports unreadable files and exits 1, as parse does.

parse prints every file it could not read and exits 1 (Gemini audit 11-02).
The interactive wizard parsed with the same engine but never printed those
errors and exited 0: a run that read nothing looked like a clean "no events".
Also: parse --help named "10 rules" for --correlate; the engine runs 13.

Synthetic input only (a file that is not an event log).
Run: python tests/test_cli_interactive_failures.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.environ.get("EH_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = []
sys.stdout.reconfigure(errors="backslashreplace")


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="cli_inter_")
    try:
        bad = os.path.join(tmp, "NotALog.evtx")
        with open(bad, "wb") as fh:
            fh.write(b"this is not an event log" * 200)
        env = dict(os.environ, PYTHONIOENCODING="utf-8", COLUMNS="200")
        # profiles: none; ATT&CK y; IOC n; correlate n; output: console; threads 1
        p = subprocess.run([sys.executable, os.path.join(ROOT, "evtx_tool.py"), "interactive", tmp],
                           input="\ny\nn\nn\n\n1\n", capture_output=True, text=True, encoding="utf-8",
                           errors="replace", cwd=tmp, env=env, timeout=300)
        out = p.stdout + p.stderr
        check("interactive: an unreadable file exits 1", p.returncode == 1, f"exit {p.returncode}")
        check("interactive: the run says files could not be read", "could not be read" in out, out[-300:])

        h = subprocess.run([sys.executable, os.path.join(ROOT, "evtx_tool.py"), "parse", "--help"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env=env, timeout=120)
        flat = " ".join(h.stdout.split())
        check("parse --help does not say 10 rules", "10 rules" not in flat and "--correlate" in flat, "")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
