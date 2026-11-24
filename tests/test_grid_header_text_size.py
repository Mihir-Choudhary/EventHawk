"""The main grid's column titles follow View > Text Size, in both modes.

Found driving the GUI at 200 %: the cells grew, the column titles stayed at
8 pt.  Both grid models (Normal's EventTableModel, Juggernaut's
ArrowTableModel) returned a fixed QFont("Segoe UI", 8) for the header, so
the titles ignored the text size the analyst chose.

Run: QT_QPA_PLATFORM=offscreen python tests/test_grid_header_text_size.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
# text_size.apply saves the size: never into the user's registry.
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_hdr_ts_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    from PySide6.QtCore import Qt
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui import text_size
    from evtx_tool.gui.models import EventTableModel
    from evtx_tool.gui.heavyweight_model import ArrowTableModel
    import tempfile as _tf
    from datetime import timedelta
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import test_around_pivot as T
    tmp = _tf.mkdtemp(prefix="eh_hdr_jm_")
    evs = [T.ev(r"C:\logs\Security.evtx", i + 1, "HOST", T.T0 + timedelta(seconds=i)) for i in range(2)]
    jm = ArrowTableModel(T.write_jm(evs, tmp), parquet_dir=tmp)
    T.wait_for(lambda: jm.rowCount() == 2, 30)      # its loader finishes before the test ends
    models = {"Normal": EventTableModel(), "Juggernaut": jm}
    saved = text_size.current()
    try:
        for pct in (100, 200, 150):
            text_size.apply(app, pct)
            for name, m in models.items():
                f = type(m).headerData(m, 1, Qt.Orientation.Horizontal, Qt.ItemDataRole.FontRole)
                want = round(8 * pct / 100, 1)
                check(f"{name} at {pct} %: header title is {want} pt", f is not None
                      and abs(f.pointSizeF() - want) < 0.05, f.pointSizeF() if f is not None else None)
                check(f"{name} at {pct} %: still bold", f is not None and f.bold())
    finally:
        text_size.apply(app, saved)
        jm.close()
        T.pump(200)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
