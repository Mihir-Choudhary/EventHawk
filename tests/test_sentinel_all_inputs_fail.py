"""Sentinel: when no input can be read, say which, and write no empty report.

Gemini audit 4, GEM4-78 (reproduced by Claude): run_analysis() returned
early when nothing was parsed, without "failed_files", so the CLI did not
say which file could not be read; and the CLI still wrote an empty JSON
report, which reads as "nothing found".  The early return carries the
failures, and no report is written when nothing could be read.

The baseline is stubbed; the input is a real unreadable file in a temp folder.
Run: python tests/test_sentinel_all_inputs_fail.py
"""
import argparse
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import sentinel.analysis.engine as E
    import sentinel.cli as cli
    import sentinel.baseline.persistence as BP
    from sentinel.models import TierBoundaries
    d = Path(tempfile.mkdtemp(prefix="eh_sentfail_"))
    bad = d / "corrupt.evtx"
    bad.write_bytes(b"this is not an event log" * 50)
    (d / "base").mkdir()
    meta = SimpleNamespace(tier_boundaries=TierBoundaries().as_dict(), stability_score=0.9)
    real = (E.load_artifacts, BP.artifacts_exist, BP.load_artifacts)
    try:
        E.load_artifacts = lambda _d: (meta, None, None, None)
        scored, metrics = E.run_analysis([bad], d / "base", None)
        failed = metrics.get("failed_files") or []
        check("the engine names the unreadable file", any("corrupt.evtx" in str(f) for f in failed), failed)
        BP.artifacts_exist = lambda _d: True
        BP.load_artifacts = lambda _d: (meta, None, None, None)
        report = d / "r.json"
        ns = argparse.Namespace(evtx=[str(bad)], baseline=str(d / "base"), sigma=None, report=str(report), config=None)
        rc = cli._cmd_analyze(ns)
        check("the CLI exits 1", rc == 1, rc)
        check("no empty report is written", not report.exists(), report.exists())
    finally:
        E.load_artifacts, BP.artifacts_exist, BP.load_artifacts = real
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
