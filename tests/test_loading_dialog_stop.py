"""The loading dialog has its own Stop: the main window's Stop is behind the modal dialog.

Codex audit 4, C2-01 (Medium): the loading dialog is window-modal with no
buttons, so a real click on the main window's Stop did not request a stop
(stop flag false) and the analyst was told only "the window will unlock
when done".  The dialog now has a Stop button that does what the main Stop
does, enabled only while the main Stop is.

Run: QT_QPA_PLATFORM=offscreen python tests/test_loading_dialog_stop.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_ldstop_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QPushButton
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.main_window import MainWindow

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    w = MainWindow()
    w.show()
    calls = []
    w._on_stop_clicked = lambda *a: calls.append(1)       # what the main Stop runs
    w._btn_stop.setEnabled(True)
    w._show_hw_loading_dialog(heading="Please Wait", detail="Parsing…")
    pump(0.4)
    dlg = w._hw_loading_dlg
    btns = [b for b in dlg.findChildren(QPushButton) if b.text().replace("&", "") == "Stop"] if dlg else []
    check("the loading dialog has a Stop button", len(btns) == 1, len(btns))
    if btns:
        check("…enabled while the main Stop is", btns[0].isEnabled())
        QTest.mouseClick(btns[0], Qt.MouseButton.LeftButton)
        pump(0.2)
        check("clicking it requests the stop", calls == [1], calls)
        w._btn_stop.setEnabled(False)
        pump(0.5)
        check("…and it is disabled when there is nothing to stop", not btns[0].isEnabled())
    w._close_hw_loading_dialog()
    w.close()
    pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
