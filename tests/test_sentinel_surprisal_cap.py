"""Sentinel rejects a zero or negative surprisal cap instead of scoring with it.

Codex audit 4, C7-01 (Medium): {"max_surprisal": -100} and {"max_surprisal":
0} were accepted; every one of 511 real process creations then scored
negative or zero and was put in Tier 1 (suppressed), with exit 0 and a
normal-looking report.  The default scored 0-20.5 and kept 8 out of Tier 1.
A cap that is not a positive number is now a configuration error.

Synthetic configuration only.
Run: python tests/test_sentinel_surprisal_cap.py
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from pathlib import Path
    from sentinel.config import SentinelConfig, load_config
    for bad in (0.0, -100.0):
        try:
            SentinelConfig(max_surprisal=bad).validate()
            check(f"max_surprisal {bad} is rejected", False, "accepted")
        except ValueError as exc:
            check(f"max_surprisal {bad} is rejected", "max_surprisal" in str(exc), str(exc))
    p = Path(tempfile.mkdtemp(prefix="eh_sent_")) / "c.json"
    p.write_text(json.dumps({"max_surprisal": -100}), encoding="utf-8")
    try:
        load_config(p)
        check("a config file with a negative cap is rejected", False, "accepted")
    except ValueError as exc:
        check("a config file with a negative cap is rejected", True, str(exc)[:80])
    try:
        SentinelConfig().validate()
        check("the default configuration is still valid", True)
    except ValueError as exc:
        check("the default configuration is still valid", False, str(exc))
    for name, bad in (("drift_window_minutes", 0), ("stability_warn", 1.5)):
        try:
            SentinelConfig(**{name: bad}).validate()
            check(f"{name}={bad} is rejected", False, "accepted")
        except ValueError:
            check(f"{name}={bad} is rejected", True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
