"""Exporting all profiles keeps two profiles whose safe file names collide.

Codex audit 4, C6-01 (Medium): "C6:A" and "C6/A" are two stored profiles,
but export-all wrote both to the same safe file name, so the backup held 1
of the 2 while it reported 2 exported.  The export now gives the second a
distinct name, as saving already does.

Synthetic profiles only, in a temp folder.
Run: python tests/test_profile_export_all_collision.py
"""
import glob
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
    from evtx_tool.profiles.manager import ProfileManager
    user = tempfile.mkdtemp(prefix="eh_prof_u_")
    pm = ProfileManager(user_dir=user)
    for nm in ("C6:A", "C6/A"):
        pm.create({"name": nm, "description": "synthetic", "event_ids": [1], "sources": ["C6"]})
    dest = tempfile.mkdtemp(prefix="eh_prof_bk_")
    n = pm.export_all(dest)
    names = set()
    for f in glob.glob(os.path.join(dest, "*.json")):
        with open(f, encoding="utf-8") as fh:
            names.add(json.load(fh).get("name"))
    check("both colliding profiles are in the backup", {"C6:A", "C6/A"} <= names, sorted(n for n in names if n))
    check("the count reported equals the files written", n == len(glob.glob(os.path.join(dest, "*.json"))),
          (n, len(glob.glob(os.path.join(dest, "*.json")))))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
