"""Threat Intel: closing the dialog mid-run pops no box over the main window; a cancel ends the wait.

Gemini audit 5, GEM5-27 (reproduced by Claude): closing the dialog (Esc /
X) while the lookup ran left its result slots connected, so the "Incomplete"
and error boxes opened, modal, from the hidden dialog; a cancel set the
progress to 100%; and a lookup waiting for VirusTotal's rate-limit slot slept
the whole 61 s before it noticed the cancel.

Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_ti_close_cancel.py
"""
import os
import sys
import tempfile
import threading
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_a5ti_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    QApplication.instance() or QApplication([])
    from evtx_tool.analysis import threat_intel as TI
    from evtx_tool.gui.threat_intel_dialog import ThreatIntelDialog

    # the rate-limit wait ends on a cancel
    lim = TI._RateLimiter(max_per_minute=1)
    lim.acquire()
    flag = [False]
    threading.Timer(0.3, lambda: flag.__setitem__(0, True)).start()
    t0 = time.monotonic()
    try:
        lim.acquire(lambda: flag[0])
        raised = False
    except TypeError:
        raised = None                         # acquire() takes no cancel: it would sleep 61 s
    except Exception:                                                   # noqa: BLE001
        raised = True
    took = time.monotonic() - t0
    check("a cancel ends the rate-limit wait within a second", raised is True and took < 1.5, (raised, round(took, 2)))

    # a cancelled run does not report 100%
    seen = []
    chk = TI.ThreatIntelChecker(api_key="")
    iocs = {"ipv4": [{"value": f"198.51.100.{i}"} for i in range(1, 6)]}
    calls = {"n": 0}

    def cancel():
        calls["n"] += 1
        return calls["n"] > 2
    chk.enrich_iocs(iocs, mode="offline", ioc_types=["ipv4"], progress_fn=lambda c, t, v: seen.append((c, t)),
                    cancel_fn=cancel)
    check("a run cancelled part-way never reports 100%", (5, 5) not in seen, seen)

    # results arriving after the dialog closed: no box, the status line says it
    boxes = []

    class FakeBox:
        Icon = QMessageBox.Icon
        StandardButton = QMessageBox.StandardButton

        def __init__(self, *a, **k):
            boxes.append(a[1] if len(a) > 1 else "box")

        def setDetailedText(self, *_):
            pass

        def exec(self):
            return 0
    import evtx_tool.gui.threat_intel_dialog as tid
    real_box, real_crit = tid.QMessageBox, QMessageBox.critical
    tid.QMessageBox = FakeBox
    FakeBox.critical = staticmethod(lambda *a, **k: boxes.append("critical"))

    class Parent:
        said = []

        def _set_status(self, t):
            self.said.append(t)

        def _refresh_iocs_tab(self):
            pass
    try:
        dlg = ThreatIntelDialog(parent=None)
        dlg._parent_win = Parent()
        dlg.show()
        dlg.reject()                                              # Esc while it runs
        dlg._on_finished({"total": 5, "checked": 2, "malicious": 0, "errors": 0, "not_checked": 3})
        dlg._on_error("synthetic failure")
        check("no box opens from the closed dialog", boxes == [], boxes)
        check("the result is said in the main window's status line",
              any("INCOMPLETE" in s for s in Parent.said) and any("synthetic failure" in s for s in Parent.said),
              Parent.said)
        dlg.close()
    finally:
        tid.QMessageBox = real_box
        QMessageBox.critical = real_crit
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
