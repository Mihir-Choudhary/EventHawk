"""The ATT&CK summary counts events, keeps a technique under every tactic, and names it fairly.

Claude audit 4, L5-11 (Medium):
(a) the tactic "Events" column counted tags: Execution read 13,517 while
    filtering to it gave 13,337 events;
(b) a technique was stored under the tactic of its first event only: T1078
    seen under Initial Access, Persistence and Defense Evasion counted 4
    under Initial Access and the other two rows had no top technique (the
    HTML report lost the chips the same way);
(c) the name was the first event's: every T1027 row read one event's
    "(entropy 5.28)".

Synthetic tags only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_attack_summary_counts.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_atks_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def T(tactic, tid, name):
    return {"tactic": tactic, "tid": tid, "name": name}


def events():
    va = "Valid Accounts"
    return [
        {"attack_tags": [T("Execution", "T1059.001", "PowerShell"), T("Execution", "T1059", "Command Interpreter")]},
        {"attack_tags": [T("Initial Access", "T1078", va + ": Interactive Logon")]},
        {"attack_tags": [T("Persistence", "T1078", va + ": Network Logon")]},
        {"attack_tags": [T("Persistence", "T1078", va + ": Network Logon")]},
        {"attack_tags": [T("Defense Evasion", "T1078", va + ": Network Logon")]},
        {"attack_tags": [T("Defense Evasion", "T1027", "Obfuscated Files or Information (entropy 5.28)")]},
        {"attack_tags": [T("Defense Evasion", "T1027", "Obfuscated Files or Information (entropy 4.91)")]},
        {"attack_tags": []},
    ]


def run(label, s):
    bt, bta = s["by_technique"], s["by_tactic"]
    check(f"{label}: an event with two Execution tags counts once", bta.get("Execution") == 1, bta)
    check(f"{label}: total_tagged counts events", s["total_tagged"] == 7, s["total_tagged"])
    tac = bt["T1078"].get("tactics", {})
    check(f"{label}: T1078 is kept under each of its tactics with its own count",
          tac == {"Initial Access": 1, "Persistence": 2, "Defense Evasion": 1}, tac)
    check(f"{label}: T1027 is named without one event's entropy",
          bt["T1027"]["name"] == "Obfuscated Files or Information", bt["T1027"]["name"])
    check(f"{label}: T1078 is named by what its events share",
          bt["T1078"]["name"] == "Valid Accounts", bt["T1078"]["name"])


def main() -> int:
    from evtx_tool.analysis.attack_mapping import build_attack_summary
    run("parse-time summary", build_attack_summary(events()))
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.main_window import MainWindow
    run("GUI per-file summary", MainWindow._derive_attack_summary(events()))
    w = MainWindow()
    w._attack_summary = build_attack_summary(events())
    w._refresh_attack_tab()
    rows = {}
    for r in range(w._tbl_attack.rowCount()):
        it0, it3 = w._tbl_attack.item(r, 0), w._tbl_attack.item(r, 3)
        rows[it0.text().lower()] = it3.text() if it3 else ""
    check("the Persistence row names its top technique (T1078)", rows.get("persistence") == "T1078", rows)
    check("the Initial Access row names T1078 too", rows.get("initial access") == "T1078", rows)
    w.close()
    import re
    from evtx_tool.output.exporters import export_html
    out = os.path.join(tempfile.mkdtemp(prefix="eh_atkh_"), "r.html")
    evs = [dict(e, event_id=4624, channel="Security", computer="H", record_id=i, source_file="a.evtx",
                timestamp="2024-01-01T00:00:00Z", event_data={}) for i, e in enumerate(events())]
    export_html(evs, out, attack_summary=build_attack_summary(events()))
    html = open(out, encoding="utf-8").read()
    blocks = re.findall(r"<div class='attack-tactic'>(.*?)</div>", html, re.S)
    pers = next((b for b in blocks if "Persistence" in b), "")
    check("the HTML report lists T1078 under Persistence", "T1078" in pers, pers[:200])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
