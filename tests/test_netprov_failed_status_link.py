"""A "resolved and connected" link whose lookup status was not success says so.

Claude audit 4, L3-03 (Low-Medium): in the AD log 54 of the 274
same-process "Resolved and connected" rows came from lookups with a non-zero
QueryStatus (9003, 9501) that still carried addresses; the Match text said
nothing, and the "Failed lookups" filter said "the name did not resolve"
while those rows showed addresses and a link.  The link text now states the
status; the filter no longer claims nothing resolved.

Synthetic row only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_netprov_failed_status_link.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_npfs_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.net_provenance import Row
    r = Row(host="H", ts="2024-01-01T00:00:00Z", match="same-process", domain="x.example.org", status="9501",
            failed=True, answers=["198.51.100.9"])
    t = r.match_text
    check("the link names the lookup's status", "9501" in t, t)
    ok_row = Row(host="H", ts="2024-01-01T00:00:00Z", match="same-process", status="0", answers=["198.51.100.9"])
    check("a successful lookup's link is unchanged", "status" not in ok_row.match_text, ok_row.match_text)
    from evtx_tool.gui.net_provenance_window import FILTERS
    tip = FILTERS["Failed lookups"][0]
    check("the Failed lookups filter does not claim nothing resolved", "did not resolve" not in tip, tip)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
