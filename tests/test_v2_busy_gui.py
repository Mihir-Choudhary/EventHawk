"""2.0 views: a 'Please wait' pop-up while they work, Cancel, and no silent dead ends.

User, 2026-11-22: other tools (System Activity, Logon Sessions) show a pop-up
while they work; the 2.0 views only wrote to the status bar, so an analyst who
did not look there could not tell anything was happening.  And "the process
dossier is not working": a failed Normal-mode index build was only logged (the
window never opened), and a failed coverage step left every view waiting for
ever.  Checks, Normal mode, synthetic data:

* a slow process index build shows the pop-up naming the tool and the step;
  the dossier opens and the pop-up closes;
* a second open (everything cached) shows no pop-up;
* Cancel (and Esc) closes the pop-up and the late result opens no window;
* a failing index build and a failing coverage step are reported, pop-up closed.

Run: QT_QPA_PLATFORM=offscreen python tests/test_v2_busy_gui.py
"""
import os
import sys
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402
import test_process_index as TP        # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def events():
    t, s1, act = TP.T, TP.s1, TP.act
    evs = [s1(t(0), 10, 1000, "C:\\x\\a.exe"), s1(t(1), 11, 1100, "C:\\x\\b.exe", 10, 1000),
           act(3, t(2), 10, 1000, DestinationIp="192.0.2.5", Initiated="true"),
           TP.ev(TP.SYS, 13, t(3), TargetObject="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\x",
                 EventType="SetValue", Details="C:\\x\\a.exe", ProcessGuid=TP.G(10), User="u")]
    for e in evs:
        e.setdefault("level", 4)
    return evs


def busy(w):
    d = getattr(w, "_v2_busy_dlg", None)
    return d


def main() -> int:
    import evtx_tool.gui.main_window as mw
    import evtx_tool.analysis.process_index as P
    import evtx_tool.analysis.persistence as PE
    import evtx_tool.analysis.coverage as C
    real_build, real_pbuild, real_cov = P.build, PE.build, C.Coverage.from_events
    warned = []
    w = mw.MainWindow()
    w._warn_blocking = lambda title, text, **k: warned.append((title, str(text)))
    T.Mode(mw, False).load(w, events())
    T.pump(200)
    try:
        print("slow process index: the pop-up says what is happening")
        P.build = lambda *a, **k: (time.sleep(1.5), real_build(*a, **k))[1]
        w._on_show_process_dossier()
        seen = T.wait_for(lambda: busy(w) is not None, 5)
        d = busy(w)
        texts = (d.heading.text(), d.detail.text()) if d is not None else ("", "")
        check("a pop-up appears while the dossier is being worked out", seen, texts)
        check("it names the tool", "Process Dossier" in texts[0], texts)
        T.wait_for(lambda: "process index" in (busy(w).detail.text() if busy(w) else ""), 5)
        check("it names the step (building the process index)",
              busy(w) is not None and "process index" in busy(w).detail.text(),
              busy(w).detail.text() if busy(w) else None)
        check("it has a Cancel button", busy(w) is not None and busy(w).btn_cancel.isEnabled())
        opened = T.wait_for(lambda: getattr(w, "_dossier_win", None) is not None, 30)
        T.pump(100)
        check("the dossier opens and the pop-up closes", opened and busy(w) is None, (opened, busy(w)))
        P.build = real_build

        print("cached: no pop-up")
        w._open_process_dossier_for()
        T.pump(600)
        check("a second open (index and coverage cached) shows no pop-up", busy(w) is None)

        print("Cancel")
        PE.build = lambda *a, **k: (time.sleep(2.0), real_pbuild(*a, **k))[1]
        w._persistence_win = None
        w._on_show_persistence()
        T.wait_for(lambda: busy(w) is not None, 5)
        d = busy(w)
        check("Persistence shows the pop-up while it works", d is not None and "Persistence" in d.heading.text(),
              d.heading.text() if d else None)
        if d is not None:
            d.btn_cancel.click()
        T.pump(50)
        check("Cancel closes the pop-up", busy(w) is None)
        check("the status bar says it was cancelled", "cancelled" in w._lbl_status.text().lower(),
              w._lbl_status.text())
        T.pump(2600)
        check("the result that arrives after Cancel opens no window", getattr(w, "_persistence_win", None) is None)
        w._on_show_persistence()
        T.wait_for(lambda: busy(w) is not None, 5)
        d = busy(w)
        if d is not None:
            d.reject()                                   # Esc
        T.pump(50)
        check("Esc cancels too", busy(w) is None)
        T.pump(2600)
        check("... and opens no window", getattr(w, "_persistence_win", None) is None)
        PE.build = real_pbuild

        print("failures are reported (were silent)")
        w._process_index_cache = None
        if getattr(w, "_session_store", None) is not None:
            w._session_store.drop("process_index")   # this session's stored copy would open without a build

        def boom(*a, **k):
            raise RuntimeError("index-test-failure")
        P.build = boom
        warned.clear()
        w._on_show_process_dossier()
        got = T.wait_for(lambda: any("index-test-failure" in t for _ti, t in warned), 10)
        T.pump(50)
        check("a failing Normal-mode index build is reported", got, warned)
        check("... and the pop-up is closed", busy(w) is None)
        P.build = real_build

        w._coverage_cache = None
        w._coverage_waiting = None

        def cboom(*a, **k):
            raise ValueError("coverage-test-failure")
        C.Coverage.from_events = staticmethod(cboom)
        warned.clear()
        w._on_show_persistence()
        got = T.wait_for(lambda: any("coverage-test-failure" in t for _ti, t in warned), 10)
        T.pump(50)
        check("a failing coverage step is reported (the view used to wait for ever)", got, warned)
        check("... and the pop-up is closed", busy(w) is None)
        C.Coverage.from_events = real_cov

        print("a message box during the work closes the pop-up first")
        from PySide6.QtWidgets import QMessageBox
        real_info = QMessageBox.information
        infos = []
        QMessageBox.information = staticmethod(lambda *a, **k: (infos.append((str(a[1]), busy(w) is not None)),
                                                                QMessageBox.StandardButton.Ok)[1])
        real_model, real_dir = w._hw_model, getattr(w, "_hw_db_path", None)
        try:
            w._v2_tool = "Process Dossier"
            w._v2_busy("Working out what the loaded logs can show (data coverage)…")
            T.pump(400)
            w._process_index_cache = None
            w._hw_model, w._hw_db_path = object(), None          # Juggernaut with no dataset folder
            w._with_process_index(lambda idx: None, lambda: None)
            T.pump(400)
        finally:
            w._hw_model, w._hw_db_path = real_model, real_dir
            QMessageBox.information = real_info
        check("'No Juggernaut dataset loaded' is shown with the pop-up already closed",
              infos and infos[0][1] is False, infos)
        check("... and the pop-up stays closed", busy(w) is None)
    finally:
        P.build, PE.build = real_build, real_pbuild
        C.Coverage.from_events = real_cov
        w.close()
        T.pump(100)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
