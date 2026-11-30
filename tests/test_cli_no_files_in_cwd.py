"""The CLI writes nothing into the folder it is run from.

Gemini audit 4, GEM4-24 (reproduced by Claude): run from an evidence folder,
`evtx_tool.py profiles list` (and parse, diff, benchmark) created
./evtx_tool_logs/evtx_parser.log and ./profiles there.  They go to the
per-user folder now; an existing ./profiles is still used.

Subprocess in an empty temp folder, with a temp per-user folder.
Run: python tests/test_cli_no_files_in_cwd.py
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    cwd = tempfile.mkdtemp(prefix="eh_cwd_")
    lad = tempfile.mkdtemp(prefix="eh_lad_")
    env = dict(os.environ, LOCALAPPDATA=lad, PYTHONIOENCODING="utf-8",
               EVENTHAWK_SETTINGS_DIR=tempfile.mkdtemp(prefix="eh_cwd_s_"))
    p = subprocess.run([sys.executable, os.path.join(ROOT, "evtx_tool.py"), "profiles", "list"], cwd=cwd, env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    check("profiles list runs", p.returncode == 0, (p.returncode, (p.stderr or "")[-200:]))
    left = os.listdir(cwd)
    check("nothing is written into the folder it runs from", left == [], left)
    check("…the per-user folder is used instead", os.path.isdir(os.path.join(lad, "EventHawk")),
          os.listdir(lad))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
