"""Chains and Around-tab titles follow a time zone or precision change.

Codex audit 4, C4-01 (Medium): after View > Time Zone (UTC -> +05:30) and
View > Timestamp Precision, the grid and detail changed but a chain's First
Seen and its expanded event times kept the old UTC/seconds text (0/4 cells
refreshed).  C4-02 (Medium): an Around tab's title and its file-tree entry
kept the anchor time in the old zone (0/2 updated).  Both are re-drawn now.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_zone_change_chains_around.py
"""
import os
import sys
import tempfile
import time
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_zcca_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui import models as M
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    evs = [{"event_id": 4624, "channel": "Security", "computer": "H", "record_id": i, "source_file": r"C:\l\a.evtx",
            "timestamp": f"2024-01-01T05:30:0{i}.123456Z", "level_name": "Information", "event_data": {}}
           for i in range(0, 4)]
    w = MainWindow()
    try:
        w._tz_mode = "utc"
        w._apply_tz_to_all_models()
        w._on_parse_finished([dict(e) for e in evs], None, False, False, None)
        pump(0.6)
        w._chains = [{"rule_name": "Synthetic rule", "severity": "low", "computers": ["H"],
                      "events": [w._events[0], w._events[1]], "first_event_ts": evs[0]["timestamp"],
                      "description": "synthetic"}]
        w._chains_ran = True
        w._refresh_chains_tab()
        top = w._tree_chains.topLevelItem(0)
        top.setExpanded(True)
        pump(0.2)
        check("before: the chain reads the UTC time", top.text(4).startswith("2024-01-01 05:30:00"), top.text(4))
        w._open_around_tab(dict(w._events[1]), timedelta(minutes=5), timedelta(minutes=5), "all")
        pump(1.0)
        key = next(k for k in w._file_tabs if k.startswith("__around__"))
        tab = w._events_tab_widget.indexOf(w._file_tabs[key].table)
        check("before: the Around title has the UTC anchor", "05:30:01" in w._events_tab_widget.tabText(tab),
              w._events_tab_widget.tabText(tab))

        w._tz_mode, w._tz_custom_offset_min = "custom", 330
        w._apply_tz_to_all_models()
        w._on_ts_precision_changed(6)
        pump(0.5)
        top = w._tree_chains.topLevelItem(0)
        check("after: the chain's First Seen is in +05:30 with microseconds",
              top.text(4).startswith("2024-01-01 11:00:00.123456"), top.text(4))
        kids = [top.child(i) for i in range(top.childCount())]
        times = [k.text(4) for k in kids if "2024" in k.text(4)] + [k.text(0) for k in kids if "2024" in k.text(0)]
        check("after: the chain is still expanded", top.isExpanded())
        check("after: the expanded events show the new zone",
              bool(times) and all("11:00:0" in t for t in times), times)
        tab = w._events_tab_widget.indexOf(w._file_tabs[key].table)
        title = w._events_tab_widget.tabText(tab)
        check("after: the Around title has the anchor in +05:30", "11:00:01" in title, title)
        tree_titles = []

        def walk(it):
            for i in range(it.childCount()):
                c = it.child(i)
                if c.data(0, 0x0100) == key:
                    tree_titles.append(c.text(0))
                walk(c)
        walk(w._file_tree.invisibleRootItem())
        check("after: its file-tree entry too", bool(tree_titles) and all("11:00:01" in t for t in tree_titles),
              tree_titles)
    finally:
        M.set_tz_config("utc")
        try:
            w._on_ts_precision_changed(0)
        except Exception:                                           # noqa: BLE001
            pass
        w.close()
        pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
