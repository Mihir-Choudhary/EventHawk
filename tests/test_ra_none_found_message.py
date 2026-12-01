"""Remote Assistance with no remote-access session: both modes say so; Normal opened an empty browser.

Claude audit 4, L1-10 (reproduced): with no remote-access events loaded,
Normal opened the browser on "Showing 0 of 0" while Juggernaut showed a
message naming what was checked.  Both show the message now.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ra_none_found_message.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_ranone_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    said = []
    try:
        w._warn_blocking = lambda title, text="", **k: said.append((title, text))
        T.Mode(mw, False).load(w, [T.ev(r"C:\c\System.evtx", 1, "H", T.T0, 7036, "Service Control Manager")])
        T.pump(50)
        w._on_remote_assist_clicked() if hasattr(w, "_on_remote_assist_clicked") else w._open_remote_assist_dialog(
            w._events)
        T.pump(50)
        check("Normal: no empty browser opens", getattr(w, "_ra_dlg", None) is None or not w._ra_dlg.isVisible())
        check("Normal: it says no session was found", any("No Remote Assistance" in t for _, t in said), said)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
