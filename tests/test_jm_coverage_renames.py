"""Juggernaut data coverage knows a renamed computer is one machine, as Normal mode does.

Coverage in Juggernaut mode used the cached host identity only when Computer
Normalisation or "Around this event" had built it first; otherwise it grouped
the Computer names without the renames (EID 6011).  On a public baseline whose
machine was renamed, the old and new names were two hosts: the Process Dossier
said Sysmon covered "some hosts only" and Persistence listed four mechanisms as
"partly covered", while Normal mode, on the same logs, said both were covered.
The notes changed with the order the windows were opened in.

Real MainWindow, both modes, on the win7-x86 baseline (EVTX_TEST_LOGS_ONLINE);
skipped without it.
Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_coverage_renames.py
"""
import multiprocessing as mp
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def finish() -> int:
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


def main() -> int:
    root = os.environ.get("EVTX_TEST_LOGS_ONLINE", "")
    folder = os.path.join(root, "win7-x86")
    if not root or not os.path.isdir(folder):
        print("SKIP: EVTX_TEST_LOGS_ONLINE/win7-x86 not found")
        return finish()
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow
    from evtx_tool.analysis.coverage import need
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec, until=None):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)
            if until and until():
                return True
        return False

    got = {}
    for mode in ("Normal", "Juggernaut"):
        w = MainWindow()
        w._add_path(folder)
        if mode == "Normal":
            w._on_parse_clicked()
            pump(600, lambda: w._btn_parse.isEnabled() and w._worker is None and w._active_proxy is not None)
        else:
            w._launch_juggernaut_mode(w._collect_files())
            pump(600, lambda: w._hw_model is not None and w._hw_worker is None)
        pump(2)
        out = []
        w.current_coverage(out.append)           # no Computer Normalisation opened first
        pump(120, lambda: bool(out))
        cov = out[0] if out else None
        n = need(cov, "process", "overall") if cov else None
        got[mode] = (sorted(cov.hosts()) if cov else None, n.state.name if n else None,
                     sorted(n.limited_hosts) if n else None)
        print(f"  {mode}: hosts {len(got[mode][0] or [])}, process state {got[mode][1]}, "
              f"limited {len(got[mode][2] or [])}")
        w.close(); pump(1)
    check("Normal: the renamed machine is one host", got["Normal"][0] is not None and len(got["Normal"][0]) == 1,
          got["Normal"][0] and len(got["Normal"][0]))
    check("Juggernaut: the renamed machine is one host too", got["Juggernaut"][0] is not None
          and len(got["Juggernaut"][0]) == 1, got["Juggernaut"][0] and len(got["Juggernaut"][0]))
    check("both modes give the Process Dossier the same coverage",
          got["Normal"][1:] == got["Juggernaut"][1:], f"{got['Normal'][1:]} vs {got['Juggernaut'][1:]}")
    return finish()


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
