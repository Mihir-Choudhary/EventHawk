"""A Juggernaut HTML report of everything carries the analysis, as Normal mode's does.

Claude audit 4, L5-03 (High): the Juggernaut export worker always called
export(..., attack_summary=None, iocs=None, chains=[]): the HTML report said
"Attack Chains: 0" while the Chains tab listed chains.  Exporting the whole
dataset now passes the analysis the window holds (chains only when
correlation ran), as Normal mode's "All Files" export does; a partial scope
passes none, so no section claims an empty result.

Synthetic events through the real export worker.
Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_report_has_analysis.py
"""
import os
import sys
import tempfile
import time
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_jmrep_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def chain_card(html):
    """The number on the report's "Attack Chains" card."""
    import re
    m = re.search(r"<div class='num'>([^<]*)</div><div class='label'>Attack Chains</div>", html)
    return m.group(1) if m else None


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    import test_around_pivot as T
    from evtx_tool.gui import main_window as MW
    from evtx_tool.gui.heavyweight_model import ArrowTableModel
    tmp = tempfile.mkdtemp(prefix="eh_jmrep_data_")
    evs = [T.ev(r"C:\logs\Security.evtx", i + 1, "HOST", T.T0 + timedelta(seconds=i)) for i in range(3)]
    table = T.write_jm(evs, tmp)
    model = ArrowTableModel(table, parquet_dir=tmp)
    T.wait_for(lambda: model.rowCount() == 3, 30)
    chain = {"rule_name": "Test Rule", "tactic": "Execution", "severity": "high", "description": "a test chain",
             "events": evs[:2], "first_ts": evs[0]["timestamp"], "last_ts": evs[1]["timestamp"],
             "computers": ["HOST"], "users": [], "event_count": 2}
    for label, analysis, want in (("whole dataset", {"attack_summary": None, "iocs": None, "chains": [chain]}, True),
                                  ("partial scope", None, False)):
        out = os.path.join(tmp, f"r_{label.split()[0]}.html")
        w = MW._JMExportWorker(model._full_table, model._get_shard_paths(), "1=1", [], "timestamp_utc", out, "html", 10**9,
                               analysis=analysis)
        errs = []
        for sig in ("failed", "error", "export_failed"):
            if hasattr(w, sig):
                getattr(w, sig).connect(lambda *a, e=errs: e.append(a))
        w.run()
        if errs:
            print("  worker failed:", errs)
        with open(out, encoding="utf-8") as fh:
            html = fh.read()
        if want:
            check(f"{label}: the report lists the chain", "a test chain" in html, "")
            check(f"{label}: the Attack Chains card says 1", chain_card(html) == "1", chain_card(html))
        else:
            check(f"{label}: the Attack Chains card does not claim 0", chain_card(html) == "n/a", chain_card(html))
    model.close()
    T.pump(200)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
