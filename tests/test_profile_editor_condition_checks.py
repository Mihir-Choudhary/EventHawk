"""The profile editor refuses an invalid regex or a non-numeric comparison, as the Advanced Filter does.

Gemini audit 4, GEM4-97 (reproduced by Claude): a profile condition with an
unclosed regex ("[unclosed-class") or "greater than" a word saved with no
warning; applied later, the GUI failed open (every event) and the CLI failed
closed (none).  The editor now checks them on save, with the Advanced
Filter's rules, and a valid profile still saves.

Run: QT_QPA_PLATFORM=offscreen python tests/test_profile_editor_condition_checks.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_pcond_set_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    os.chdir(tempfile.mkdtemp(prefix="pcond_"))        # user profiles go to ./profiles
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])  # noqa: F841
    warned = []
    QMessageBox.warning = staticmethod(lambda *a, **k: warned.append(a[2] if len(a) > 2 else ""))
    QMessageBox.critical = staticmethod(lambda *a, **k: warned.append(a[2] if len(a) > 2 else ""))
    from evtx_tool.gui.profile_editor import ProfileEditorDialog
    import evtx_tool.profiles.manager as PMm

    def attempt(op, val):
        warned.clear()
        d = ProfileEditorDialog(profile=None)
        d._inp_name.setText("T")
        d._add_condition({"name": "ProcessId", "operator": op, "value": val})
        saved = []
        orig = PMm.ProfileManager.create
        PMm.ProfileManager.create = lambda self, prof: saved.append(prof)
        try:
            d._on_save()
        finally:
            PMm.ProfileManager.create = orig
        return saved, list(warned)
    for op, val in (("regex", "[unclosed-class"), ("greater than", "many")):
        saved, w = attempt(op, val)
        check(f"{op} {val!r} is refused with a reason", not saved and w, f"saved {len(saved)}; {w[:1]}")
    saved, w = attempt("greater than", "0x10")
    check("a valid condition still saves (not vacuous)", len(saved) == 1 and not w, w[:1])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
