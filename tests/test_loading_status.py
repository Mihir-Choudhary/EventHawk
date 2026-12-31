"""Loading shows a bar, and its end is said: finished, stopped, failed or with problems.

* The status bar carries a progress bar while logs load, the analysis runs or a
  tool opens; afterwards a short line says how it ended and how long it took.
* An incomplete load never gets the green tick.
* The empty table draws the same progress where the analyst is looking.
* Logon Sessions and a Normal-mode export no longer freeze the window with
  nothing on screen (87,483 real events: 3.2 s for the sessions).
* The start-up window names the step it is on.

Run: QT_QPA_PLATFORM=offscreen python tests/test_loading_status.py
"""
import csv
import os
import sys
import tempfile
import threading
import time
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
from test_around_pivot import check, pump, wait_for, CHECKS    # noqa: E402

LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager"


def events(n=0):
    kg = "Microsoft-Windows-Kernel-General"
    rdp = {"EventXML": {"User": r"WS01\alex", "SessionID": "3", "Address": "192.0.2.7"}}
    d = {"TargetUserName": "alex", "TargetLogonId": "0x99", "LogonType": "2"}
    out = [dict(T.ev(T.SYS, 1, "WS01", T.T0, 12, kg, {"StartTime": T.iso(T.T0)}), channel="System"),
           T.ev(T.SEC, 2, "WS01", T.T0 + timedelta(minutes=1), 4624, data=d),
           T.ev(T.SEC, 3, "WS01", T.T0 + timedelta(minutes=9), 4634, data=d),
           dict(T.ev(T.APP, 4, "WS01", T.T0 + timedelta(minutes=2), 21, LSM, rdp), channel=LSM + "/Operational"),
           dict(T.ev(T.SYS, 5, "WS01", T.T0 + timedelta(hours=1), 13, kg,
                     {"StopTime": T.iso(T.T0 + timedelta(hours=1))}), channel="System")]
    return out + [T.ev(T.SEC, 100 + i, "WS01", T.T0 + timedelta(seconds=i), 5379) for i in range(n)]


def parts():
    from evtx_tool.gui.activity import ActivityBar
    a = ActivityBar()
    a.show()
    check("nothing is shown before any work", a.bar.isHidden() and a.note.isHidden())
    a.start("run")
    check("work of unknown length: a moving bar", not a.bar.isHidden() and a.bar.maximum() == 0)
    a.progress("run", 43)
    check("known progress: the percentage", a.bar.maximum() == 100 and a.bar.value() == 43 and a.bar.isTextVisible())
    a.start("tool", "Opening System Activity…")
    check("the newest work is the one shown", a.bar.maximum() == 0 and "System Activity" in a.note.text())
    a.finish("tool", "System Activity opened")
    check("work still going is shown again, not a tick", not a.bar.isHidden() and a.bar.value() == 43
          and "✓" not in a.note.text(), a.note.text())
    a.finish("run", "Loading finished")
    check("the end is said, with the time it took", a.bar.isHidden() and a.note.text().startswith("✓ Loading finished")
          and " s" in a.note.text(), a.note.text())
    a.start("run")
    check("the next work replaces it", not a.bar.isHidden() and "finished" not in a.note.text())
    a.finish("run", "Loading failed", "failed")
    check("a failure is not a tick", a.note.text().startswith("✕ Loading failed"), a.note.text())
    a.finish("never started", "x")
    check("an end without a start changes nothing", a.note.text().startswith("✕ Loading failed"))
    a.clear()
    check("clear() empties it", a.bar.isHidden() and a.note.isHidden())
    from evtx_tool.gui.activity import took
    check("durations read naturally", [took(0.2), took(11.24), took(59.96), took(125)]
          == ["0.2 s", "11.2 s", "1 min 0 s", "2 min 5 s"], str([took(x) for x in (0.2, 11.24, 59.96, 125)]))


def loads(mw):
    w = mw.MainWindow()
    w.resize(1400, 850)
    w.show()
    pump(100)
    a = w._activity
    check("the window starts with no bar", a.bar.isHidden() and a.note.isHidden())

    class _Worker:                                  # what the slots read of a parse worker
        parse_warnings = []
        parse_benign_warnings = []
        parse_errors = []
        parse_file_problems = []
        parse_file_outcomes = []
        running = True

        def isRunning(self):
            return self.running

        def request_stop(self):
            pass

    boxes = []
    w._warn_blocking = lambda t, m, **k: boxes.append(t)

    def run(warnings=(), stop=False, evs=None):
        w._clear_results()
        w._run_begin("Loading")
        w._parse_start_ts = time.monotonic()
        k = w._worker = _Worker()
        k.parse_warnings = list(warnings)
        w._on_parse_progress({"total_files": 7, "done_files": 0})
        w._shown0 = (a.bar.isHidden(), a.bar.maximum())
        w._on_parse_progress({"total_files": 7, "done_files": 3, "total_events_matched": 5, "events_per_sec": 9,
                              "elapsed_sec": 1})
        w._shown3 = (a.bar.isHidden(), a.bar.value())
        w._hint3 = w._table.empty_progress()
        if stop:
            w._on_stop_clicked()
        k.running = False
        w._on_parse_finished(events() if evs is None else evs, None, False, False, None)
        w._mid = (a.bar.isHidden(), a.note.text())
        ok = wait_for(lambda: w._analysis_runner is None, 30)
        pump(100)
        return ok and a.note.text()

    end = run()
    check("before the first file is done the bar moves without a number", w._shown0 == (False, 0), str(w._shown0))
    check("3 of 7 files: 42%", w._shown3 == (False, 42), str(w._shown3))
    check("the empty table gets the same progress", w._hint3 == 42, str(w._hint3))
    check("the bar stays while the analysis runs", w._mid[0] is False, str(w._mid))
    check("the empty table draws no bar once nothing loads", w._table.empty_progress() is None)
    check("then: loading finished", str(end).startswith("✓ Loading finished"), str(end))
    end = run(warnings=["Security.evtx: 4 record(s) could not be parsed"])
    check("damaged logs: finished with problems, no tick", "✓" not in str(end) and "problems" in str(end), str(end))
    end = run(stop=True)
    check("stopped by the user: said, no tick", "✓" not in str(end) and "stopped" in str(end), str(end))
    end = run()
    check("the next clean load gets its tick back", str(end).startswith("✓ Loading finished"), str(end))
    end = run(evs=[])
    check("no events: finished as well, no bar left", a.bar.isHidden() and "Loading finished" in str(end), str(end))
    # Stop pressed once the events are in: they ARE loaded; only the analysis stopped.
    w._clear_results()
    w._run_begin("Loading")
    w._on_stop_clicked()
    w._on_analysis_stopped()
    check("stopping only the analysis: loading finished, the analysis was stopped",
          a.note.text().startswith("⚠ Loading finished, the analysis was stopped"), a.note.text())
    w._run_begin("Analysis")
    w._on_analysis_stopped()
    check("an analysis of its own, stopped", a.note.text().startswith("■ Analysis stopped"), a.note.text())
    w._run_begin("Loading")
    w._activity.progress("run", 42)
    pump(50)
    x = a.bar.mapTo(w, a.bar.rect().topLeft()).x()
    check("the bar sits at the left edge, like the line after it", x < 20, f"x={x}")
    w._run_begin("Loading")
    w._on_parse_error("made up")
    check("a failed load is said to have failed", a.bar.isHidden() and a.note.text().startswith("✕ Loading failed"),
          a.note.text())
    w._run_begin("Loading")
    w._on_hw_cancelled()
    check("a stopped Juggernaut load too", a.bar.isHidden() and "stopped" in a.note.text(), a.note.text())
    w._clear_results()
    check("clearing the results clears the line", a.note.isHidden())

    # The bar in the empty table is really drawn (the hint alone proves nothing).
    w._worker = _Worker()

    def shot(done):
        w._on_parse_progress({"total_files": 10, "done_files": done})
        pump(40)
        return w._table.viewport().grab().toImage()
    from evtx_tool.gui.theme import COLORS
    from PySide6.QtGui import QColor
    acc = QColor(COLORS["accent"]).rgb()

    def longest(img):
        best = 0
        for y in range(img.height()):
            n = sum(img.pixel(x, y) == acc for x in range(0, img.width(), 2)) * 2
            best = max(best, n)
        return best
    lo, hi = longest(shot(2)), longest(shot(9))
    check("the table's bar grows with the progress", hi > 3 * lo > 0, f"{lo} px, {hi} px")
    w._worker = None
    w.close()
    pump(100)


TOOLS = (("Logon Sessions", "_on_show_logon_sessions", "_logon_sessions_dlg"),
         ("Remote Assistance", "_on_show_remote_assist", "_ra_dlg"),
         ("System Activity", "_on_show_system_activity", "_system_activity_dlg"),
         ("Process Dossier", "_on_show_process_dossier", "_dossier_win"),
         ("Computer Normalisation", "_on_show_computer_norm", "_computer_norm_dlg"))


def tools(mw, jm):
    m = "Juggernaut" if jm else "Normal"
    w = mw.MainWindow()
    T.Mode(mw, jm).load(w, events())
    w.resize(1400, 850)
    w.show()
    pump(100)
    boxes = []
    w._warn_blocking = lambda t, x, **k: boxes.append((t, x))
    a, seen = w._activity, []
    real = a.start
    a.start = lambda job, text="", pct=None: (seen.append(text), real(job, text, pct))[-1]
    for label, slot, attr in TOOLS:
        seen.clear()
        getattr(w, slot)()
        ok = wait_for(lambda: a.note.text().startswith(f"✓ {label} opened"), 30)
        win = getattr(w, attr, None)
        check(f"{m}: {label} says it is opening, then opened", ok and seen[:1] == [f"Opening {label}…"]
              and win is not None and win.isVisible() and a.bar.isHidden(), f"{seen[:1]} {a.note.text()}")
    # A tool asked for while another opens: both are said, one tick at the end.
    said = []
    fin = a.finish
    a.finish = lambda job, text="", outcome="done": (said.append(text), fin(job, text, outcome))[-1]
    w._on_show_system_activity()
    w._on_show_process_dossier()
    wait_for(lambda: a.note.text().startswith("✓"), 30)
    pump(500)
    check(f"{m}: two tools at once: each ends once, nothing left running",
          sorted(said) == ["Process Dossier opened", "System Activity opened"] and a.bar.isHidden()
          and a.note.text().startswith("✓ " + said[-1]), str(said))
    # Cancel in the 2.0 pop-up: its build may still end in the background, but it is not "opening".
    w._activity.start("Persistence", "Opening Persistence…")
    w._v2_tool = "Persistence"
    w._v2_cancel()
    check(f"{m}: a cancelled tool says cancelled at once", a.bar.isHidden()
          and a.note.text().startswith("■ Persistence cancelled"), a.note.text())
    w.close()
    pump(200)
    # Nothing for the tool in these logs: a message, no window -- and no tick, no bar left running.
    w = mw.MainWindow()
    T.Mode(mw, jm).load(w, events(20)[5:])
    w.show()
    pump(100)
    w._warn_blocking = lambda t, x, **k: boxes.append((t, x))
    boxes.clear()
    w._on_show_system_activity()
    pump(50)
    ok = wait_for(lambda: boxes and w._activity.bar.isHidden(), 20)
    check(f"{m}: a tool with nothing to show leaves no bar and no tick", ok and w._activity.note.isHidden(),
          f"{w._activity.note.text()} {boxes}")
    w.close()
    pump(200)


def export(mw):
    from PySide6.QtWidgets import QDialog, QFileDialog, QMessageBox
    from evtx_tool.output import exporters
    w = mw.MainWindow()
    n = 6000
    T.Mode(mw, False).load(w, events(n))
    w.resize(1400, 850)
    w.show()
    pump(100)
    out = os.path.join(tempfile.mkdtemp(), "e.csv")
    keep = (mw._ExportScopeDialog.exec, mw._ExportScopeDialog.selected_scope, mw._ExportScopeDialog.selected_format,
            QFileDialog.getSaveFileName, QMessageBox.information, QMessageBox.critical, exporters.export)
    mw._ExportScopeDialog.exec = lambda s: QDialog.DialogCode.Accepted
    mw._ExportScopeDialog.selected_scope = lambda s: "view"
    mw._ExportScopeDialog.selected_format = lambda s: "csv"
    QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (out, ""))
    box, seen = [], {}
    QMessageBox.information = staticmethod(lambda *a, **k: box.append((a[1], a[2], w._hw_loading_dlg is None)))
    QMessageBox.critical = staticmethod(lambda *a, **k: box.append((a[1], a[2], w._hw_loading_dlg is None)))

    def slow(*a, **k):
        seen["dialog"] = w._hw_loading_dlg is not None
        seen["own thread"] = threading.current_thread() is not threading.main_thread()
        return keep[-1](*a, **k)
    exporters.export = slow
    w._on_export_clicked()
    check("a large export shows Please Wait and leaves the window alive",
          seen == {"dialog": True, "own thread": True}, str(seen))
    with open(out, encoding="utf-8-sig", newline="") as f:
        rows = sum(1 for _ in csv.reader(f)) - 1
    check("every row is written", rows == n + 5, f"{rows}")
    check("the wait window is gone before the result is said", box and box[-1][0] == "Exported" and box[-1][2], str(box))
    check("the status bar says it too", w._activity.note.text().startswith("✓ Export finished"), w._activity.note.text())

    def broken(*a, **k):
        raise OSError("made-up disk error")
    exporters.export = broken
    w._on_export_clicked()
    check("a failed export: the reason, no wait window, no tick", box[-1][0] == "Export Failed" and box[-1][2]
          and "made-up disk error" in box[-1][1] and w._activity.note.text().startswith("✕ Export failed"),
          f"{box[-1]} {w._activity.note.text()}")
    (mw._ExportScopeDialog.exec, mw._ExportScopeDialog.selected_scope, mw._ExportScopeDialog.selected_format,
     QFileDialog.getSaveFileName, QMessageBox.information, QMessageBox.critical, exporters.export) = keep
    w.close()
    pump(100)


def speed():
    """One Computer name on 90,000 events is worked out once, not 360,000 times."""
    from evtx_tool.core import host_identity as H
    from evtx_tool.analysis.logon_sessions import build_sessions
    calls, real = [0], H.ipaddress.ip_address

    def counted(s):
        calls[0] += 1
        return real(s)
    evs = events(4000)
    H.ipaddress.ip_address = counted
    try:
        n = len(build_sessions(evs))
    finally:
        H.ipaddress.ip_address = real
    check("building sessions reads a host name once", n == 1 and calls[0] < 20, f"{n} session, {calls[0]} look-ups")
    check("host keys are unchanged", [H.name_key(x) for x in ("Host.Corp.", " 10.0.0.5 ", "", None, "[::1]")]
          == [("host.corp", "host"), ("10.0.0.5", "10.0.0.5"), (H.UNKNOWN, H.UNKNOWN), (H.UNKNOWN, H.UNKNOWN),
              ("[::1]", "[::1]")])


def splash():
    from evtx_tool.gui.splash import StartupSplash
    s = StartupSplash("9.9.9")
    s.step("Loading the program…", 20)
    a = s.grab().toImage()
    s.step("Building the window…", 75)
    check("the start-up window names its step", s.isVisible() and s.text.text() == "Building the window…"
          and s.bar.value() == 75 and s.grab().toImage() != a)
    from PySide6.QtWidgets import QWidget
    win = QWidget()
    win.show()
    s.finish(win)
    pump(50)
    check("it goes when the main window is up", not s.isVisible())
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evtx_tool", "gui", "app.py"),
               encoding="utf-8").read()
    check("it is up before the slow import", 0 < src.find("StartupSplash(") < src.find("from .main_window import MainWindow"))


def main():
    parts()
    speed()
    splash()
    import evtx_tool.gui.main_window as mw
    loads(mw)
    tools(mw, False)
    tools(mw, True)
    export(mw)
    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    for n, c, d in CHECKS:
        if not c:
            print(f"  FAILED: {n}  {d}")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
