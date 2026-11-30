"""The CLI collects one physical file once, whatever case or junction names it.

Gemini audit 4, GEM4-26 (reproduced by Claude): `parse` given C:\\x\\a.evtx and
C:\\X\\A.EVTX, or a folder and a junction to it, parsed the file twice and
doubled every count; the GUI was fixed for case (C1-M01) and junctions
(GEM4-02), the CLI kept the exact string.

Synthetic files and a junction in a temp folder (Windows).
Run: python tests/test_cli_inputs_one_file_once.py
"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.cli import _collect_evtx_files
    base = tempfile.mkdtemp(prefix="eh_cli1_")
    real = os.path.join(base, "Real")
    os.makedirs(real)
    f = os.path.join(real, "a.evtx")
    with open(f, "wb") as fh:
        fh.write(b"synthetic")
    got = _collect_evtx_files([f, f.upper()])
    check("the same file in two cases is collected once", len(got) == 1, got)
    if os.name == "nt":
        link = os.path.join(base, "Link")
        r = subprocess.run(["cmd", "/c", "mklink", "/J", link, real], capture_output=True, text=True)
        if r.returncode == 0:
            got = _collect_evtx_files([real, link])
            check("a folder and its junction give one file", len(got) == 1, got)
            os.rmdir(link)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
