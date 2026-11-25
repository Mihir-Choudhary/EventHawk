"""A finished Sentinel baseline build hands Analysis the folder it was built into.

Codex audit 4, C7-02 (Medium): Output > Browse stayed usable during a
build; picking folder B while the build wrote 511 events to A sent
"baseline ready" for B (0 artifacts there) and Analysis selected B.  The
finished build now reports the folder it was started with.

Synthetic folders only (the build worker is replaced; nothing is parsed).
Run: QT_QPA_PLATFORM=offscreen python tests/test_sentinel_build_output_fixed.py
"""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_sbo_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import QObject, Signal
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from sentinel.gui import baseline_tab as BT

    class _Fake(QObject):
        progress = Signal(str, float)
        result = Signal(object)
        stopped = Signal()
        error = Signal(str)
        warning = Signal(str)

        def __init__(self, evtx_dir, output_dir, sigma_dir, parent=None):
            super().__init__(parent)
            self.output_dir = output_dir

        def start(self):
            pass

        def isRunning(self):
            return False
    BT._BuildWorker = _Fake
    src = Path(tempfile.mkdtemp(prefix="eh_sbo_src_"))
    (src / "x.evtx").write_bytes(b"synthetic")
    a = tempfile.mkdtemp(prefix="eh_sbo_A_")
    b = tempfile.mkdtemp(prefix="eh_sbo_B_")
    tab = BT.BaselineTab()
    got = []
    tab.baseline_ready.connect(lambda p: got.append(str(p)))
    tab._evtx_edit.setText(str(src))
    tab._output_edit.setText(a)
    tab._start_build()
    tab._output_edit.setText(b)                 # Browse during the build
    meta = type("M", (), {"event_count": 511, "stability_score": 0.64})()
    tab._on_finished(meta)
    check("the build was started", tab._worker is not None and str(tab._worker.output_dir) == a,
          getattr(tab._worker, "output_dir", None))
    check("baseline ready names the folder it was built into", got == [a], got)
    tab.close()
    app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
