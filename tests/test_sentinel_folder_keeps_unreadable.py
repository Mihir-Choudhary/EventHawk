"""Sentinel folder discovery keeps an unreadable file, so it is reported as failed.

Codex audit 4, C7-03 (Medium): analysing two explicit files (one valid, one
unreadable) exited 1 and the report held 2 input hashes and 1 failure;
analysing their folder exited 0 with 1 hash and 0 failures: discovery
dropped the file it could not scan, so the parse never saw it.  The
unreadable file is now passed on, and the parse reports it.

Synthetic files only (the per-file scan is replaced; no log is read).
Run: python tests/test_sentinel_folder_keeps_unreadable.py
"""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from sentinel.analysis import parser as P
    d = Path(tempfile.mkdtemp(prefix="eh_sentdisc_"))
    for n in ("good.evtx", "bad.evtx", "other.evtx"):
        (d / n).write_bytes(b"synthetic")

    def fake_scan(path, _mod):
        if path.name == "bad.evtx":
            raise OSError("synthetic: cannot open")
        return {4688} if path.name == "good.evtx" else set()
    P._scan_file_for_target_ids = fake_scan
    found = [p.name for p in P.find_relevant_evtx_files(d)]
    check("the relevant file is found", "good.evtx" in found, found)
    check("the unreadable file is passed on (not dropped)", "bad.evtx" in found, found)
    check("a readable file without target events is still left out", "other.evtx" not in found, found)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
