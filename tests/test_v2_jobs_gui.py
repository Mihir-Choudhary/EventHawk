"""2.0 views: one job at a time, never a stale one (Codex half-B audit B-03, B-04, B-06, B-13, B-14).

* B-04: closing the pop-up when work completes is not Cancel; an old
  dataset's late build neither closes the new build's pop-up nor cancels it.
* B-03: a Juggernaut count that returns after the dataset changed does not
  resume the old continuation (old events shown as current).
* B-06: a result arriving after the window was closed opens nothing.
* B-14: a coverage failure arriving after Cancel shows no message.
* B-13: the pop-up's text follows View > Text Size.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_v2_jobs_gui.py
"""
import os
import sys
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402  (sets EVENTHAWK_SETTINGS_DIR)
import test_v2_busy_gui as VB          # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def busy(w):
    return getattr(w, "_v2_busy_dlg", None)


def new_window(mw, evs, warned):
    w = mw.MainWindow()
    w._warn_blocking = lambda title, text, **k: warned.append((title, str(text)))
    T.Mode(mw, False).load(w, evs)
    T.pump(150)
    return w


def main() -> int:
    import evtx_tool.gui.main_window as mw
    import evtx_tool.analysis.process_index as P
    import evtx_tool.analysis.persistence as PE
    import evtx_tool.analysis.coverage as C
    real_build, real_pbuild, real_cov = P.build, PE.build, C.Coverage.from_events
    evs = VB.events()
    warned = []

    print("B-04: a completed build is not Cancel")
    w = new_window(mw, evs, warned)
    try:
        PE.build = lambda *a, **k: (time.sleep(0.8), real_pbuild(*a, **k))[1]
        cancels = []
        real_cancel = w._v2_cancel
        w._v2_cancel = lambda: (cancels.append(1), real_cancel())[1]     # the pop-up connects to this
        w._on_show_persistence()
        T.wait_for(lambda: busy(w) is not None, 5)
        ok = T.wait_for(lambda: getattr(w, "_persistence_win", None) is not None, 20)
        T.pump(100)
        check("the view opens", ok)
        check("closing the pop-up on completion does not call Cancel", not cancels, len(cancels))
        w._v2_cancel = real_cancel

        print("B-04: an old dataset's late build does not end the new one")
        w._persistence_win.close()
        w._persistence_win = None
        if getattr(w, "_session_store", None) is not None:
            w._session_store.drop("persistence")     # this session's stored copy would open without a build
        state = {"n": 0}

        def staged(*a, **k):
            state["n"] += 1
            time.sleep(1.0 if state["n"] == 1 else 2.0)
            return real_pbuild(*a, **k)
        PE.build = staged
        w._on_show_persistence()                         # build 1: the old dataset
        T.wait_for(lambda: busy(w) is not None, 5)
        w._clear_results()
        T.Mode(mw, False).load(w, evs)                   # a new dataset
        w._on_show_persistence()                         # build 2
        T.pump(1300)                                     # build 1 has finished
        check("the new build's pop-up is still up after the old build finished", busy(w) is not None)
        ok = T.wait_for(lambda: getattr(w, "_persistence_win", None) is not None, 20)
        T.pump(100)
        check("the new build's view opens", ok)
        check("... and the pop-up is closed", busy(w) is None)
        PE.build = real_pbuild

        print("B-14: a coverage failure after Cancel")
        w._coverage_cache = None
        w._coverage_waiting = None

        def slow_fail(*a, **k):
            time.sleep(1.0)
            raise ValueError("coverage-after-cancel")
        C.Coverage.from_events = staticmethod(slow_fail)
        warned.clear()
        w._persistence_win = None
        w._on_show_persistence()
        T.wait_for(lambda: busy(w) is not None, 5)
        if busy(w) is not None:
            busy(w).btn_cancel.click()
        T.pump(1800)
        check("no message for the cancelled work", not warned, warned)
        C.Coverage.from_events = real_cov
    finally:
        PE.build, C.Coverage.from_events = real_pbuild, real_cov
        w.close()
        T.pump(100)

    print("B-06: a result after the window closed")
    w = new_window(mw, evs, warned)
    P.build = lambda *a, **k: (time.sleep(1.2), real_build(*a, **k))[1]
    try:
        w._on_show_process_dossier()
        T.wait_for(lambda: busy(w) is not None, 5)
        w.close()
        T.pump(2500)
        check("no Process Dossier opens after the window was closed", getattr(w, "_dossier_win", None) is None)
    finally:
        P.build = real_build
        T.pump(100)

    print("B-03: a Juggernaut count that returns after the dataset changed")
    import tempfile
    import shutil
    import test_net_provenance_gui as NG
    tmp = tempfile.mkdtemp(prefix="jobs_jm_")
    w = mw.MainWindow()
    w._warn_blocking = lambda title, text, **k: warned.append((title, str(text)))
    real_count = P.jm_core_count
    try:
        m = T.Mode(mw, True)
        m.load(w, NG.dataset())
        w._table.setModel(w._hw_model)
        T.pump(200)
        P.jm_core_count = lambda *a, **k: (time.sleep(1.5), real_count(*a, **k))[1]
        w._on_show_net_provenance()
        T.pump(600)                                      # the process-index count is pending
        w._clear_results()                               # the dataset changes meanwhile
        m2 = T.Mode(mw, True)
        m2.load(w, NG.dataset()[:3])                      # ... to another Juggernaut dataset
        w._table.setModel(w._hw_model)
        T.pump(3500)
        check("the old continuation opens no Network Provenance window", getattr(w, "_net_win", None) is None)
        check("... and leaves no pop-up", busy(w) is None)
    finally:
        P.jm_core_count = real_count
        w.close()
        T.pump(100)
        shutil.rmtree(tmp, ignore_errors=True)
        for mm in (m, locals().get("m2")):
            if mm is not None and mm.tmp:
                shutil.rmtree(mm.tmp, ignore_errors=True)

    print("B-13: the pop-up's text follows View > Text Size")
    from PySide6.QtWidgets import QApplication
    from evtx_tool.gui import text_size as TS
    from evtx_tool.gui.v2_busy import V2BusyDialog
    app = QApplication.instance()
    try:
        d0 = V2BusyDialog()
        d0.show()
        T.pump(50)
        base = d0.heading.font().pointSizeF()
        d0.close()
        TS.apply(app, 200)
        d = V2BusyDialog()
        d.show()
        T.pump(50)
        check("the heading doubles at 200 %", d.heading.font().pointSizeF() >= base * 1.9,
              (base, d.heading.font().pointSizeF()))
        d.close()
    finally:
        TS.apply(app, 100)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
