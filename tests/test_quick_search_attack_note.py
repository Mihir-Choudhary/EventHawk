"""A quick search for an ATT&CK ID, tactic or technique says ATT&CK tags are not searched.

Gemini audit 4, GEM4-49 (reproduced by Claude): typing "T1059.003",
"Command and Scripting Interpreter" or "OS Credential Dumping" in the quick
search returned 0 rows with tagged events loaded, and nothing said why.  The
search covers the event's own text, the same in both modes (Juggernaut stores
no ATT&CK tags), so the scope stays; the status line now says the tags are
not searched there and points to the ATT&CK tab, instead of a bare 0.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_quick_search_attack_note.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_qsatt_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    for jm in (False, True):
        tag = "JM" if jm else "Normal"
        w = mw.MainWindow()
        try:
            T.Mode(mw, jm).load(w, T.dataset())
            T.pump(50)
            for term in ("T1059.003", "command and scripting interpreter", "Credential Access"):
                w._quick_search.setText(term)
                w._apply_quick_search()
                T.wait_for(lambda: "ATT&CK" in w._lbl_status.text(), 10)
                check(f"{tag}: '{term}' says ATT&CK tags are not searched here",
                      "ATT&CK" in w._lbl_status.text(), w._lbl_status.text()[:120])
            w._quick_search.setText("WS01")
            w._apply_quick_search()
            T.pump(300)
            check(f"{tag}: an ordinary term gets no ATT&CK note", "ATT&CK" not in w._lbl_status.text(),
                  w._lbl_status.text()[:120])
        finally:
            w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
