"""Sentinel refuses scoring weights that are not finite numbers between 0 and 1.

Codex audit A3-04, confirmed: validate() checked only that the four weights
sum to 1.  {"weight_cmdline": "NaN"} loaded (a NaN sum is never "off by more
than 1e-6") and turned 165 of 511 real process creations critical; weights
-100 / 100.5 / 0.25 / 0.25 sum to 1 and gave 198 negative scores on a 0-100
scale.  Both runs wrote reports and exited 0.  Every weight and threshold must
now be finite, each weight within 0..1, and the sum 1.

Run: python tests/test_sentinel_weights_validated.py
"""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def load(cfg: dict):
    from sentinel.config import load_config
    p = Path(tempfile.mkdtemp(prefix="sent_w_")) / "c.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    try:
        return load_config(p), None
    except ValueError as exc:
        return None, str(exc)


def main() -> int:
    cfg, err = load({"weight_cmdline": "NaN"})
    check("a NaN weight is refused", cfg is None and err, err or "loaded")
    cfg, err = load({"weight_cmdline": -100, "weight_lineage": 100.5, "weight_trie": 0.25, "weight_ppid": 0.25})
    check("negative / above-1 weights that still sum to 1 are refused", cfg is None and err, err or "loaded")
    cfg, err = load({"weight_cmdline": "inf"})
    check("an infinite weight is refused", cfg is None and err, err or "loaded")
    cfg, err = load({"drift_bonus_weight": "NaN"})
    check("a NaN bonus weight is refused", cfg is None and err, err or "loaded")
    cfg, err = load({})
    check("the default configuration still loads", cfg is not None, err or "")
    cfg, err = load({"weight_cmdline": 0.4, "weight_lineage": 0.3, "weight_trie": 0.2, "weight_ppid": 0.1})
    check("valid custom weights still load", cfg is not None, err or "")
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
