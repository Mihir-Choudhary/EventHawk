"""Filter to Selected Session matches LogonIds as numbers and keeps a blank-host session to its file.

Gemini audit 5, GEM5-05 (reproduced by Claude): the session browser pairs
LogonIds as numbers (VAL4-10), but "Filter to Selected Session" compared the
raw text in both modes: a session logged as "0xabc" lost its "0xABC" event
and Sysmon's "0x0000000000000abc" event.  Two files with a blank Computer
and the same LogonId are two sessions in the browser; the filter showed
both files' events.

Synthetic data through the real MainWindow, Normal and Juggernaut.
Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_session_lid.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402
from PySide6.QtWidgets import QMessageBox                           # noqa: E402

CHECKS = []
SEC = r"C:\synthetic\Security.evtx"
SY = r"C:\synthetic\Sysmon.evtx"
B1 = r"C:\synthetic\blank-one.evtx"
B2 = r"C:\synthetic\blank-two.evtx"
BASE = datetime(2024, 1, 1, tzinfo=timezone.utc)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def dataset():
    at = lambda s: BASE + timedelta(seconds=s)               # noqa: E731
    sysmon = dict(T.ev(SY, 3, "SYNTH-HOST", at(2), 1, "Microsoft-Windows-Sysmon",
                       {"LogonId": "0x0000000000000abc", "Image": "C:" + chr(92) + "x.exe"}),
                  channel="Microsoft-Windows-Sysmon/Operational")
    return [
        T.ev(SEC, 1, "SYNTH-HOST", at(0), 4624, data={"TargetLogonId": "0xabc", "TargetUserName": "U",
                                                      "LogonType": "2"}),
        T.ev(SEC, 2, "SYNTH-HOST", at(1), 4663, data={"SubjectLogonId": "0xABC"}),
        sysmon,
        T.ev(SEC, 4, "SYNTH-HOST", at(4), 4634, data={"TargetLogonId": "0xabc", "TargetUserName": "U",
                                                      "LogonType": "2"}),
        T.ev(B1, 11, "", at(10), 4624, data={"TargetLogonId": "0x999", "TargetUserName": "U1", "LogonType": "2"}),
        T.ev(B1, 12, "", at(11), 4634, data={"TargetLogonId": "0x999", "TargetUserName": "U1", "LogonType": "2"}),
        T.ev(B2, 21, "", at(10), 4624, data={"TargetLogonId": "0x999", "TargetUserName": "U2", "LogonType": "2"}),
        T.ev(B2, 22, "", at(11), 4634, data={"TargetLogonId": "0x999", "TargetUserName": "U2", "LogonType": "2"}),
    ]


def shown(w, jm):
    if jm:
        T.wait_for(lambda: w._hw_model._filter_thread._q.empty(), 30)
        T.pump(500)
        return sorted(w._hw_model._display_table["record_id"].to_pylist())
    T.pump(200)
    return sorted(w._proxy_model.get_source_event(r)["record_id"] for r in range(w._proxy_model.rowCount()))


def run(mw, jm):
    tag = "JM" if jm else "Normal"
    m = T.Mode(mw, jm)
    w = mw.MainWindow()
    m.load(w, dataset())
    w._on_show_logon_sessions()
    T.wait_for(lambda: getattr(w, "_logon_sessions_dlg", None) is not None, 20)
    dlg = w._logon_sessions_dlg
    s = next((x for x in dlg._all_sessions if str(x.get("lid")).lower() == "0xabc"), None)
    check(f"{tag}: the browser lists the 0xabc session", s is not None)
    if s is not None:
        dlg._on_filter_fn(s["lid"], s)
        got = shown(w, jm)
        check(f"{tag}: its filter keeps the 0xABC and the zero-padded Sysmon events", got == [1, 2, 3, 4], got)
        w._clear_session_filter()
        T.pump(200)
    blank = [x for x in dlg._all_sessions if str(x.get("lid")).lower() == "0x999"]
    check(f"{tag}: two blank-host sessions, one per file", len(blank) == 2, len(blank))
    for x in blank:
        dlg._on_filter_fn(x["lid"], x)
        got = shown(w, jm)
        want = [11, 12] if (x.get("source_file") or "").endswith("blank-one.evtx") else [21, 22]
        check(f"{tag}: the blank-host session of {os.path.basename(x.get('source_file') or '')} shows its file only",
              got == want, got)
        w._clear_session_filter()
        T.pump(200)
    try:
        dlg.close()
    except RuntimeError:
        pass
    w.close()
    T.pump(200)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    for name in ("warning", "critical", "information"):
        setattr(QMessageBox, name, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    for jm in (False, True):
        run(mw, jm)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
