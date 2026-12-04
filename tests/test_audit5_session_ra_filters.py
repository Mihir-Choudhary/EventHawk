"""Logon-session and remote-access filters replace each other cleanly; Clear clears both.

Gemini audit 5, GEM5-16 (reproduced by Claude): the two filters sit on
different layers in Normal mode and on one layer in Juggernaut, with one
badge.  RA then Session showed the RA filter's events under the session's
banner (Normal) and Clear left the session filter on with no badge; Session
then RA left the session filter under the RA filter, orphaned on Clear, and
the session browser still said it was filtering; in Juggernaut, Clear after
RA then Session skipped the browser.  A bookmark filter was replaced by an
RA filter without a word.

Synthetic data through the real MainWindow, Normal and Juggernaut.
Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_session_ra_filters.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402
from PySide6.QtWidgets import QMessageBox                           # noqa: E402

CHECKS = []
SEC = r"C:\synthetic\Security.evtx"
BASE = datetime(2024, 1, 1, tzinfo=timezone.utc)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def dataset():
    evs = []
    for i, (eid, sec) in enumerate([(4624, 0), (4672, 1), (4663, 2), (4688, 3), (4634, 4)]):
        evs.append(T.ev(SEC, i + 1, "SYNTH-HOST", BASE + timedelta(seconds=sec), eid,
                        data={"TargetLogonId": "0xa01", "SubjectLogonId": "0xa01",
                              "TargetUserName": "SYNTH-USER", "LogonType": "2"}))
    evs.append(T.ev(SEC, 9, "SYNTH-HOST", BASE + timedelta(seconds=2), 1149, data={"Param1": "x"}))
    return evs


def shown(w, jm):
    if jm:
        T.wait_for(lambda: w._hw_model._filter_thread._q.empty(), 30)
        T.pump(400)
        return sorted(w._hw_model._display_table["record_id"].to_pylist())
    T.pump(200)
    return sorted(w._proxy_model.get_source_event(r)["record_id"] for r in range(w._proxy_model.rowCount()))


def run(mw, jm):
    tag = "JM" if jm else "Normal"
    w = mw.MainWindow()
    T.Mode(mw, jm).load(w, dataset())
    w._on_show_logon_sessions()
    T.wait_for(lambda: getattr(w, "_logon_sessions_dlg", None) is not None, 20)
    dlg = w._logon_sessions_dlg
    s = next((x for x in dlg._all_sessions if x.get("lid") == "0xa01"), None)
    ra = frozenset({(SEC, 9)})
    badge = lambda: not dlg._filter_badge.isHidden()                # noqa: E731

    def session_on():
        dlg._on_filter_fn(s["lid"], s)
        dlg._filter_badge.setVisible(True)        # as _on_filter_clicked does after a filter applies

    def session_active():
        # Juggernaut keeps an RA filter's keys there too (for tabs opened later)
        return (bool(w._active_jm_session_keys) and not w._ra_filter_active) if jm else w._proxy_model.has_session_filter()
    # RA, then Session, then Clear
    w._set_ra_session_filter(ra, {"type": "Quick Assist"})
    check(f"{tag}: the RA filter shows its event", shown(w, jm) == [9], shown(w, jm))
    session_on()
    check(f"{tag}: RA then Session: the session's events, not the RA event", shown(w, jm) == [1, 2, 3, 4, 5],
          shown(w, jm))
    w._clear_session_filter()
    check(f"{tag}: ...Clear: every event, no session filter left", shown(w, jm) == [1, 2, 3, 4, 5, 9]
          and not session_active(), (shown(w, jm), session_active()))
    check(f"{tag}: ...and the session browser no longer says it filters", not badge())
    # Session, then RA, then Clear
    session_on()
    w._set_ra_session_filter(ra, {"type": "Quick Assist"})
    check(f"{tag}: Session then RA: the RA event only", shown(w, jm) == [9], shown(w, jm))
    check(f"{tag}: ...the session filter is gone and the browser says so", not session_active() and not badge(),
          (session_active(), badge()))
    w._clear_session_filter()
    check(f"{tag}: ...Clear: every event", shown(w, jm) == [1, 2, 3, 4, 5, 9], shown(w, jm))
    # A bookmark filter, then RA
    w._bookmarked_keys = {(SEC, 2)}
    w._filter_to_bookmarks()
    check(f"{tag}: the bookmark filter applies (not vacuous)", shown(w, jm) == [2], shown(w, jm))
    w._set_ra_session_filter(ra, {"type": "Quick Assist"})
    check(f"{tag}: an RA filter that replaces a bookmark filter says so",
          "bookmark" in w._lbl_status.text().lower(), w._lbl_status.text())
    w._clear_session_filter()
    try:
        dlg.close()
    except RuntimeError:
        pass
    w.close()
    T.pump(200)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    for name in ("warning", "critical", "information"):
        setattr(QMessageBox, name, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    for jm in (False, True):
        run(mw, jm)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
