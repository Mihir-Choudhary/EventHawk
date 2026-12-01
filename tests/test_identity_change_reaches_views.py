"""Confirming a host link in Computer Normalisation reaches the views that group by machine.

Claude audit 4, L4-10 (reproduced): the dialog's on_identity_changed callback
was never passed, so after a confirmation (77 machines -> 76) Persistence,
reopened, still listed the old hosts from its stored result.  The window now
drops that result and the cached coverage, which are worked out again.

Run: QT_QPA_PLATFORM=offscreen python tests/test_identity_change_reaches_views.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_idchg_set_")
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
    try:
        T.Mode(mw, False).load(w, T.dataset())
        T.pump(50)
        dropped = []
        st = getattr(w, "_session_store", None)
        if st is not None:
            st.drop = lambda name: dropped.append(name)
        w._coverage_cache = ("gen", object())
        w._on_show_computer_norm() if hasattr(w, "_on_show_computer_norm") else None
        dlg = getattr(w, "_computer_norm_dlg", None)
        check("the Normalisation dialog opened (not vacuous)", dlg is not None)
        cb = getattr(dlg, "_on_identity_changed", None) if dlg is not None else None
        check("it was given the identity-changed callback", cb is not None)
        if cb is not None:
            cb()
        check("the stored Persistence result is dropped", "persistence" in dropped, dropped)
        check("the cached coverage is dropped", w._coverage_cache is None)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
