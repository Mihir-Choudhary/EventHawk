"""Sentinel refuses bad config types and a bad shared key; baseline.db is signed.

Gemini audit 4 validation (reproduced by Claude):
  VAL4-07: load_config() said invalid values raise ValueError, but a value of
           the wrong type ("bad" for a number) was only warned about and the
           default used; a JSON true was taken as 1 / 1.0 (capping every
           surprisal at 1 bit).  An invalid SENTINEL_ARTIFACT_KEY (not hex,
           or too short) only logged a warning and signed with this computer's
           own secret, so the team's shared key was silently not used.
  VAL4-08: baseline.db (every baseline event: command lines, users, hosts)
           was written after the checksums and never signed: it could be
           changed without the check noticing.
Now: wrong types and booleans raise ValueError; a whole-number setting given
2.5 is refused (not cut to 2); a bad key is an error; baseline.db is signed.

Run: python tests/test_sentinel_config_key_db.py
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


def raises(fn):
    try:
        fn()
        return False
    except ValueError:
        return True


def main() -> int:
    from sentinel.config import load_config
    d = Path(tempfile.mkdtemp(prefix="eh_sentcfg_"))

    def cfg(obj):
        p = d / "c.json"
        p.write_text(json.dumps(obj), encoding="utf-8")
        return lambda: load_config(p)
    check("a text value for a number is refused", raises(cfg({"drift_window_minutes": "bad"})))
    check("true for a number is refused", raises(cfg({"max_surprisal": True})))
    check("2.5 for a whole-number setting is refused", raises(cfg({"drift_window_minutes": 2.5})))
    c = load_config(d / "c.json") if not raises(cfg({"drift_window_minutes": 30, "max_surprisal": 12})) else None
    check("good values still load (an int for a float setting too)", c is not None and c.max_surprisal == 12.0)

    from sentinel.baseline import persistence as P
    old = os.environ.get("SENTINEL_ARTIFACT_KEY")
    try:
        for bad in ("not-hex", "abcd"):
            os.environ["SENTINEL_ARTIFACT_KEY"] = bad
            check(f"SENTINEL_ARTIFACT_KEY={bad!r} is an error, not a silent fallback",
                  raises(lambda: P._artifact_key(d)))
        os.environ["SENTINEL_ARTIFACT_KEY"] = "00" * 32
        check("a valid key is used", P._artifact_key(d) == bytes(32))
    finally:
        if old is None:
            os.environ.pop("SENTINEL_ARTIFACT_KEY", None)
        else:
            os.environ["SENTINEL_ARTIFACT_KEY"] = old
    check("baseline.db is among the signed files", P._DB_FILE in P._SIGNED_FILES)
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
