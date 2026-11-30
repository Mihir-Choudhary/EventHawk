"""The CLI benchmark reports an unreadable input; diff refuses a nonsensical spike factor.

Codex audit 4, C6-03 (Low): `benchmark <invalid.evtx>` printed a normal row
of 0 records, no diagnostic and exit 0 (parse / interactive / diff exit 1).
C6-04 (Low): `diff --spike-factor 0` on two identical inputs reported 7
spikes and 7 drops at once and exported 23 "changes"; nan was accepted too.

Synthetic invalid file only; subprocesses.
Run: python tests/test_cli_benchmark_spike_inputs.py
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


def run(*args):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", EVENTHAWK_SETTINGS_DIR=tempfile.mkdtemp(prefix="eh_clib_"))
    p = subprocess.run([sys.executable, os.path.join(ROOT, "evtx_tool.py"), *args], cwd=ROOT, env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def main() -> int:
    d = tempfile.mkdtemp(prefix="eh_clib_f_")
    bad = os.path.join(d, "bad.evtx")
    with open(bad, "wb") as fh:
        fh.write(b"this is not an event log" * 50)
    rc, out = run("benchmark", bad, "--threads", "1")
    check("benchmark of an unreadable file exits non-zero", rc != 0, rc)
    check("…and says the file could not be read", "could not be read" in out.lower() or "error" in out.lower(),
          out[-200:])
    for bad_factor in ("0", "nan", "1"):
        rc, out = run("diff", bad, bad, "--spike-factor", bad_factor)
        check(f"diff --spike-factor {bad_factor} is refused", rc == 2, (rc, out[-160:]))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
