"""A tool's "filter to this row" shows the row's log, in Normal and Juggernaut mode.

Reported on 2.0.0: with System.evtx in front, filtering to a logon session
left System.evtx in front, now with 0 rows; the session's events were in the
Security.evtx tab, or in no tab at all when it was not open.

Expected in Separate View: the row's own log comes to the front (its tab is
opened when closed) with the row's events; a row whose events are in several
logs shows All Events.  In Merged View the events table comes to the front.

Run: python tests/test_tool_filter_opens_log.py
"""
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
import _tool_windows as TW                                          # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402

NAMES = {TW.SEC: "Security", TW.SYS: "System", TW.RDP: "RDP", TW.WLAN: "WLAN"}


def front(w):
    i = w._events_tab_widget.currentWidget()
    for f, st in w._file_tabs.items():
        if st.table is i:
            return f
    return "All Events" if i is w._table else "?"


def rows(w, where):
    if where == "All Events":
        return w._hw_model.rowCount() if w._hw_model is not None else w._proxy_model.rowCount()
    return w._file_tabs[where].table.model().rowCount()


def status(w):
    return w._lbl_status.text() if hasattr(w, "_lbl_status") else w.statusBar().currentMessage()


def open_log(w, f):
    if w._hw_model is not None:
        w._open_jm_file_tab(f)
    else:
        w._create_file_tab(f)
    T.pump(150)


def settled(w, where, n):
    return T.wait_for(lambda: front(w) == where and rows(w, where) == n, 15)


def session_filter(w):
    d = TW.open_tool(w, "logon")
    d._tbl.selectRow(0)
    d._on_filter_clicked()
    return d


def session_filter_files(w, files):
    d = TW.open_tool(w, "logon")
    d._on_filter_fn("0x99", dict(d._all_sessions[0], source_files=files))
    d.close()


def builder():
    """The session browser names the logs a session's events are in, copies of a log not counted."""
    from evtx_tool.analysis.logon_sessions import build_sessions
    sec = [e for e in TW.events() if e["source_file"] == TW.SEC]
    s = build_sessions(sec)[0]
    check("builder: the session's log", s["source_files"] == [TW.SEC], str(s.get("source_files")))
    s = build_sessions(sec + [dict(e, source_file=r"C:\case\Security - Copy.evtx") for e in sec])[0]
    check("builder: a copy of the log is not a second log", len(s["source_files"]) == 1, str(s["source_files"]))
    split = [dict(e, source_file=r"C:\case\Archive.evtx") if e["event_id"] == 4634 else e for e in sec]
    s = build_sessions(split)[0]
    check("builder: a session that ends in another log names both", len(s["source_files"]) == 2, str(s["source_files"]))


def main() -> int:
    builder()
    import evtx_tool.gui.main_window as mw
    for jm in (False, True):
        m = "Juggernaut" if jm else "Normal"

        w = TW.load(mw, jm, separate=True)
        open_log(w, TW.SEC)
        open_log(w, TW.SYS)
        check(f"{m}: setup, System in front", front(w) == TW.SYS)
        d = session_filter(w)
        check(f"{m}: logon session: Security comes to the front with its 3 events", settled(w, TW.SEC, 3),
              f"{front(w)} {rows(w, front(w))}")
        check(f"{m}: the tool stays open on the tab switch", w._logon_sessions_dlg is d and d.isVisible())
        check(f"{m}: the other log is filtered too, not reset", T.wait_for(lambda: rows(w, TW.SYS) == 0, 10),
              str(rows(w, TW.SYS)))
        # Sysmon.evtx has one more event of the session (its process start names the logon ID).
        check(f"{m}: it says that All Events has more of the session", "All Events shows all 4" in status(w), status(w))
        open_log(w, TW.WLAN)
        check(f"{m}: a log opened while the filter is on is filtered too", T.wait_for(lambda: rows(w, TW.WLAN) == 0, 10),
              str(rows(w, TW.WLAN)))
        open_log(w, TW.SEC)
        d._on_clear_filter()
        T.pump(300)
        check(f"{m}: clearing stays on that log and shows all of it",
              settled(w, TW.SEC, 3) and T.wait_for(lambda: rows(w, TW.SYS) == 3, 10),
              f"{front(w)} {rows(w, TW.SYS)}")
        d.close()
        w.close()

        w = TW.load(mw, jm, separate=True)                          # opened, then closed again
        open_log(w, TW.SEC)
        open_log(w, TW.SYS)
        w._close_file_tab(TW.SEC)
        T.pump(50)
        try:
            session_filter(w).close()
            err = ""
        except Exception as e:                                      # noqa: BLE001
            err = f"{type(e).__name__}: {e}"
        check(f"{m}: a log closed earlier is opened again, filtered", TW.SEC in w._file_tabs and settled(w, TW.SEC, 3), err)
        check(f"{m}: ...with the filter's badge on", not w._session_filter_widget.isHidden())
        w.close()

        w = TW.load(mw, jm, separate=True)                          # Security's tab is not open
        open_log(w, TW.SYS)
        session_filter(w).close()
        check(f"{m}: a closed log is opened, filtered", settled(w, TW.SEC, 3) if TW.SEC in w._file_tabs else False,
              f"{[NAMES.get(f, f) for f in w._file_tabs]} front {NAMES.get(front(w), front(w))}")
        w.close()

        # A session that goes on in the next (archived) Security log.
        w = TW.load(mw, jm, separate=True)
        open_log(w, TW.SYS)
        w._set_session_filter("0x99", {"computer": TW.HOST, "source_files": [TW.SEC, r"C:\case\Archive.evtx"]}) \
            if not jm else session_filter_files(w, [TW.SEC, r"C:\case\Archive.evtx"])
        check(f"{m}: a session in two logs: All Events", settled(w, "All Events", 4), NAMES.get(front(w), front(w)))
        w.close()

        w = TW.load(mw, jm, separate=True)
        open_log(w, TW.SYS)
        d = TW.open_tool(w, "remote")
        d._filter_to_row(d._tbl.model().index(0, 0))
        T.pump(50)
        check(f"{m}: the Remote Assistance window stays open", w._ra_dlg is d)
        check(f"{m}: remote session: its RDP log opens with its 2 events",
              settled(w, TW.RDP, 2) if TW.RDP in w._file_tabs else False, NAMES.get(front(w), front(w)))
        open_log(w, TW.WLAN)
        check(f"{m}: ...and under a remote session's filter", T.wait_for(lambda: rows(w, TW.WLAN) == 0, 10),
              str(rows(w, TW.WLAN)))
        keys = frozenset((e["source_file"], e["record_id"]) for e in TW.events()
                         if e["source_file"] in (TW.RDP, TW.WLAN))
        w._set_ra_session_filter(keys, {"type": "RDP Session"})
        check(f"{m}: events in two logs: All Events, with all of them", settled(w, "All Events", 4),
              f"{NAMES.get(front(w), front(w))} {rows(w, 'All Events')}")
        d.close()
        w.close()

        # Computer Normalisation: a machine's events are in many logs.
        w = TW.load(mw, jm, separate=True)
        open_log(w, TW.SYS)
        d = TW.open_tool(w, "computers")
        r = d._all_rows[0]
        d._filter_events(r)
        T.pump(300)
        check(f"{m}: computer filter: a log in front that has the computer stays in front", front(w) == TW.SYS)
        w._apply_computer_norm_filter([TW.HOST], [TW.SEC])
        T.pump(300)
        check(f"{m}: computer filter: else the one log that has it", front(w) == TW.SEC, NAMES.get(front(w), front(w)))
        w._apply_computer_norm_filter([TW.HOST], [TW.WLAN, TW.RDP])
        T.pump(300)
        check(f"{m}: computer filter: several other logs: All Events", front(w) == "All Events")
        d.close()
        w.close()

        # Merged View, an "Around this event" tab in front (tool filters do not touch those).
        w = TW.load(mw, jm)
        ev = next(e for e in TW.events() if e["event_id"] == 4624)
        w._open_around_tab(ev, timedelta(minutes=5), timedelta(minutes=5), "host")
        T.pump(400)
        check(f"{m}: setup, an Around tab in front", front(w).startswith("__around__"))
        session_filter(w).close()
        check(f"{m}: Merged View: the events table comes to the front", settled(w, "All Events", 4),
              f"{front(w)[:12]} {rows(w, 'All Events')}")
        w.close()
        T.pump(100)

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
