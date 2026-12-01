"""Computer Normalisation counts files, not file names; a shared file is named once with its copies.

Claude audit 4, L4-09 (reproduced): a computer whose logs were loaded from
two folders (152 paths, 76 names) read "Source Files 76" while its Events
counted both copies, and the evidence read "shared file A.evtx, A.evtx".

Synthetic rows.  Run: QT_QPA_PLATFORM=offscreen python tests/test_normalisation_file_counts.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])          # noqa: F841
    from evtx_tool.core.host_identity import HostIdentity, Link, NameStat, link_reason
    from evtx_tool.gui.main_window import _ComputerNormalisationDialog as D
    B = chr(92)
    a, b = "C:" + B + "one" + B + "System.evtx", "C:" + B + "two" + B + "System.evtx"
    ts = "2026-01-01T00:00:00.000000Z"
    hi = HostIdentity.build([NameStat("PC1", a, 5, ts, ts), NameStat("PC1", b, 5, ts, ts)], [])
    rows = D._build_rows([{"computer": "PC1", "source_file": a, "n": 5},
                          {"computer": "PC1", "source_file": b, "n": 5}], hi)
    check("one machine (not vacuous)", len(rows) == 1, len(rows))
    check("two source files counted, not one name", rows and rows[0]["source_file_count"] == 2,
          rows[0]["source_file_count"] if rows else None)
    txt = link_reason(Link("same_file", "pc1", "pc1-old", (a, b)))
    check("a shared file is named once with its copies", txt == "shared file System.evtx (2 copies)", txt)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
