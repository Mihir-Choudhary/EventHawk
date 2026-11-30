"""Threat Intel scores reach every IOC view, sorted first, and the tables sort.

Gemini audit 4 (reproduced by Claude):
  GEM4-43: in the separate view with "This File" scope, the tab's own IOC
           list took the collection's scores once, when first built: a
           Threat Intel run afterwards (score 95, verdict) never reached it,
           on screen or in the export (_scoped_iocs had no copy at all).
  GEM4-46: a score raised to 95 by Threat Intel stayed below the score-0
           rows, and the IOC tables could not be sorted by a header click.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ioc_ti_scores_shown.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_iocti_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []
H1, H2 = "a" * 64, "b" * 64


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sha_table(w):
    for i in range(w._ioc_tabs.count()):
        if w._ioc_tabs.tabText(i).startswith("SHA-256"):
            return w._ioc_tabs.widget(i)
    return None


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    from evtx_tool.analysis.analysis_worker_proc import score_and_correlate_iocs
    sf = r"C:\c\Sysmon.evtx"
    evs = []
    for i, h in enumerate((H1, H1, H1, H2)):                   # H1 more often: it sorts first by count
        evs.append({"event_id": 1, "record_id": i + 1, "event_record_id": i + 1, "source_file": sf,
                    "timestamp": f"2026-01-01T00:00:0{i}.000000Z", "computer": "WS01",
                    "channel": "Microsoft-Windows-Sysmon/Operational", "provider": "Microsoft-Windows-Sysmon",
                    "level": 4, "level_name": "Information",
                    "event_data": {"Image": rf"C:\x\p{i}.exe", "Hashes": f"SHA256={h}"}})
    w = mw.MainWindow()
    try:
        T.Mode(mw, False).load(w, evs)
        T.pump(50)
        iocs = extract_iocs(evs)
        score_and_correlate_iocs(iocs)
        w._iocs, w._iocs_ran = iocs, True
        w._view_mode, w._analysis_scope = "separate", "file"
        w._active_file_tab = next(iter(w._file_tabs), None) or w._active_file_tab
        if w._active_file_tab is None:
            from evtx_tool.gui.main_window import FileTabState
            w._file_tabs[sf] = FileTabState(filepath=sf, display_name="Sysmon", events=evs, search_cache=None,
                                            model=None, proxy=None, table=None)
            w._active_file_tab = sf
        w._refresh_iocs_tab()                                   # builds the tab's own list (before TI)
        ent = next(e for e in iocs["sha256"] if e["value"] == H2)
        ent["score"], ent["threat_intel"] = 95, {"verdict": "malicious", "source": "offline"}
        ent["score_reasons"] = ["Threat intel match"]
        w._refresh_iocs_tab()
        tbl = sha_table(w)
        check("a SHA-256 table is shown (not vacuous)", tbl is not None and tbl.rowCount() == 2)
        top = tbl.item(0, 0).data(0x0100) if tbl is not None else None
        check("This File view: the 95 from Threat Intel is shown, first", top == H2,
              [(tbl.item(r, 0).text()[:6], tbl.item(r, 4).text()) for r in range(tbl.rowCount())] if tbl else None)
        sc = {e["value"]: e.get("score") for e in (w._scoped_iocs() or {}).get("sha256", [])}
        check("This File export (_scoped_iocs) carries the 95", sc.get(H2) == 95, sc)
        check("the IOC table sorts on a header click", tbl is not None and tbl.isSortingEnabled())
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
