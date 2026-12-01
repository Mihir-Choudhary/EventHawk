"""The IOC Correlation table fits its pane.

Gemini audit 4, GEM4-104 (a) (reproduced by Claude): its columns had fixed
widths adding up to 720 px inside a 340-470 px pane, so Shared Context and
IOC B were off to the right.  The values and the context now share the
width; the type columns take what they need.

Synthetic IOCs.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ioc_correlation_fits.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_corrfit_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    try:
        w._iocs = {"ipv4": [{"value": "203.0.113.1", "count": 1, "score": 30}],
                   "correlation": {"pairs": [{"a": "203.0.113.1", "a_type": "ipv4", "b": "synth.example",
                                              "b_type": "domains", "context": "same event"}]}}
        w._iocs_ran = True
        w._refresh_iocs_tab()
        corr = next((w._ioc_tabs.widget(i) for i in range(w._ioc_tabs.count())
                     if "Correl" in w._ioc_tabs.tabText(i)), None)
        check("a Correlation tab is shown (not vacuous)", corr is not None,
              [w._ioc_tabs.tabText(i) for i in range(w._ioc_tabs.count())])
        if corr is not None:
            corr.setParent(None)              # on its own, so the 420 px width applies (a hidden page ignores it)
            corr.resize(420, 200)
            corr.show()
            T.pump(50)
            total = sum(corr.columnWidth(c) for c in range(corr.columnCount()))
            check("its columns fit a 420 px pane", total <= corr.viewport().width() + 2,
                  (total, corr.viewport().width()))
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
