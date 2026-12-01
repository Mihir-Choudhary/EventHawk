"""The ATT&CK tactic CSV export names the user, beside the SID.

Gemini audit 4, GEM4-105 (reproduced by Claude): the export's "User" column
is the event's user SID (as the grid's User column): a 4624 gave only a SID
and a Sysmon 1 gave nothing, though both name the account.  A "User Name"
column now carries the name as the event writes it; "User" is unchanged.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_tactic_csv_user_name.py
"""
import csv
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_tacu_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    tag = [{"tactic": "Execution", "tid": "T1059", "name": "x"}]
    evs = [{"event_id": 4624, "record_id": 1, "source_file": "s.evtx", "timestamp": "2026-01-01T00:00:01Z",
            "computer": "H", "channel": "Security", "user_id": "S-1-5-21-1-2-3-1001", "attack_tags": tag,
            "event_data": {"SubjectUserName": "-", "TargetUserName": "Synth.User", "TargetDomainName": "LAB"}},
           {"event_id": 1, "record_id": 2, "source_file": "s.evtx", "timestamp": "2026-01-01T00:00:02Z",
            "computer": "H", "channel": "Microsoft-Windows-Sysmon/Operational", "user_id": "",
            "attack_tags": tag, "event_data": {"User": r"LAB\Other.User", "Image": r"C:\x\a.exe"}}]
    out = os.path.join(tempfile.mkdtemp(prefix="eh_tacu_"), "t.csv")
    mw.QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (out, ""))
    mw.QMessageBox.information = staticmethod(lambda *a, **k: None)
    w = mw.MainWindow()
    try:
        T.Mode(mw, False).load(w, evs)
        w._export_tactic_csv("Execution")
    finally:
        w.close()
    with open(out, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    names = [r.get("User Name") for r in rows]
    check("the 4624 row names the logged-on user", r"LAB\Synth.User" in names, names)
    check("the Sysmon row names its user", r"LAB\Other.User" in names, names)
    check("the User column keeps the SID", rows and rows[0].get("User") == "S-1-5-21-1-2-3-1001",
          [r.get("User") for r in rows])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
