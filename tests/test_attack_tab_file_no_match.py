"""A per-file ATT&CK tab for a file with no tagged event says so, not "mapping was not run".

Claude audit 4, L7-07 (Medium): in the per-file view, a log with no event
matching an ATT&CK technique read "ATT&CK mapping was not run. Tick ATT&CK
Mapping in the side panel and parse again" although mapping had run (77,712
events tagged in All Events).  It now reads "No events in this file matched
an ATT&CK technique."

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_attack_tab_file_no_match.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_atk_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    tag = {"tactic": "Execution", "tid": "T1059", "name": "Command and Scripting Interpreter"}
    a = {"event_id": 4688, "channel": "Security", "computer": "H", "record_id": 1, "source_file": r"C:\l\A.evtx",
         "timestamp": "2024-01-01T00:00:01Z", "event_data": {}, "attack_tags": [tag]}
    b = {"event_id": 7036, "channel": "System", "computer": "H", "record_id": 1, "source_file": r"C:\l\B.evtx",
         "timestamp": "2024-01-01T00:00:02Z", "event_data": {}, "attack_tags": []}
    w = MainWindow()
    w._chk_attack.setChecked(True)
    w._radio_separate.setChecked(True)
    w._view_mode = "separate"
    summary = MainWindow._derive_attack_summary([a, b])
    w._on_parse_finished([a, b], summary, False, False, None)
    pump(1)
    w._view_mode = "separate"
    w._analysis_scope = "file"
    key_b = next(k for k in w._per_file_data if k.endswith("B.evtx"))
    check("the file tab opens", w._create_file_tab(key_b) is not None or key_b in w._file_tabs)
    pump(0.3)
    w._view_mode = "separate"
    w._analysis_scope = "file"
    w._active_file_tab = key_b
    w._refresh_attack_tab()
    txt = w._lbl_attack_summary.text()
    check("the file with no tagged event does not say mapping was not run", "not run" not in txt, txt)
    check("…it says no event in this file matched", "No events in this file matched" in txt, txt)
    w.close()
    pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
