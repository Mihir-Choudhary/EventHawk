"""Small label fixes: busy-dialog contrast, no promised XML, text-size keys listed, "1 event".

Claude audit 4 (reproduced):
  L7-09: the busy dialog's "Working for m:ss" line was "gray" (3.48:1 on the
         light background).
  L7-10: the detail pane promised "the XML", which it never shows; Help >
         Keyboard Shortcuts left out Ctrl++ / Ctrl+- / Ctrl+0.
  L7-11: the count read "1 events".

Run: QT_QPA_PLATFORM=offscreen python tests/test_l7_labels.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_l7_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import inspect
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui import v2_busy
    check("L7-09: the busy dialog's elapsed line is not plain gray", "color: gray" not in inspect.getsource(v2_busy))
    w = mw.MainWindow()
    try:
        check("L7-10: the Full button promises no XML", "XML" not in w._btn_detail_full.toolTip(),
              w._btn_detail_full.toolTip())
        keys = [k for k, _ in mw.MainWindow.SHORTCUTS]
        check("L7-10: the text-size keys are listed", "Ctrl+0" in keys and "Ctrl+-" in keys, keys)
        T.Mode(mw, False).load(w, [T.ev(r"C:\c\a.evtx", 1, "H", T.T0)])
        T.pump(50)
        w._update_count_label()
        check("L7-11: one event reads '1 event'", w._lbl_count.text().endswith("1 event"), w._lbl_count.text())
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
