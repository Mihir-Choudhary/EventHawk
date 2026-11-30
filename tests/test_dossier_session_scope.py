"""Process Dossier session lookups respect reboots, blank hosts and seconds.

Gemini audit 4, GEM4-20 (reproduced by Claude):
  (a) Logon Sessions -> "Processes in this session" listed the processes of
      every session that reused the Logon ID (a LUID is unique only within a
      boot), not this session's;
  (b) the Dossier's "Same logon" looked only at 4624 / 4634 / 4647, so a
      session left open before a reboot took a process started after it;
  (c) on a log whose <Computer/> is blank, neither found anything, even with
      the logon and the process in one file;
  (d) a process started in the same second as the logoff, but before it
      (.500 vs .900), had "no logon session": the session ends at whole
      seconds and the process time was compared with its fraction.
A blank Computer in two different files stays two hosts: nothing proves they
are one machine.

Synthetic events only.
Run: python tests/test_dossier_session_scope.py
"""
import os
import sys
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"
SYS = "Microsoft-Windows-Sysmon"
N = [0]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sec(eid, ts, host="HOST-A", src=r"C:\case\Security.evtx", **ed):
    N[0] += 1
    return {"event_id": eid, "channel": "Security", "provider": SA, "computer": host, "timestamp": ts,
            "record_id": N[0], "source_file": src, "event_data": ed}


def proc(ts, pid, image, lid, host="HOST-A", src=r"C:\case\Sysmon.evtx"):
    N[0] += 1
    return {"event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational", "provider": SYS, "computer": host,
            "timestamp": ts, "record_id": N[0], "source_file": src,
            "event_data": {"ProcessGuid": "{%08X-0000-0000-0000-000000000000}" % pid, "ProcessId": str(pid),
                           "Image": image, "CommandLine": image, "LogonId": lid, "User": "HOST-A\\u"}}


def pids(win, host, lid, session):
    try:
        return [n.pid for n in win.open_logon(host, lid, session=session)]
    except TypeError as e:          # the pre-fix signature has no session
        return repr(e)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    from evtx_tool.analysis import logon_sessions as LS
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui.main_window import MainWindow
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    app = QApplication.instance() or QApplication([])

    # (a) one Logon ID, two boots: each session lists its own process.
    on1 = sec(4624, "2024-01-01T10:00:00.000000Z", TargetLogonId="0x777", LogonType="2", TargetUserName="a")
    p1 = proc("2024-01-01T10:05:00.000000Z", 1001, r"C:\p1.exe", "0x777")
    boot = sec(4608, "2024-01-01T11:00:00.000000Z")
    on2 = sec(4624, "2024-01-01T11:05:00.000000Z", TargetLogonId="0x777", LogonType="2", TargetUserName="b")
    p2 = proc("2024-01-01T11:10:00.000000Z", 1002, r"C:\p2.exe", "0x777")
    evs = [on1, p1, boot, on2, p2]
    idx = P.build(evs)
    sess = sorted((s for s in LS.build_sessions(evs) if s["lid"] == "0x777"), key=lambda s: s["scope_start_ts"])
    win = ProcessDossierWindow(idx)
    try:
        got = pids(win, "HOST-A", "0x777", sess[1])
        check("(a) the second session lists only its own process", got == [1002], got)
        got = pids(win, "HOST-A", "0x777", sess[0])
        check("(a) the first session lists only its own process", got == [1001], got)
    finally:
        win.close()

    # (b) the session before the reboot has no logoff; the process after it
    # has no session of its own.
    evs_b = [on1, boot, p2]
    idx_b = P.build(evs_b)
    node = next(n for n in idx_b.nodes.values() if n.pid == 1002)
    fake = SimpleNamespace(_hw_model=None, _events=evs_b, _dossier_win=None)
    got = MainWindow._session_for_node(fake, node)
    check("(b) a process after a reboot is not put in the session before it", got is None,
          got and got.get("start_ts"))
    node1 = next(iter(P.build([on1, p1, boot]).nodes.values()))
    got = MainWindow._session_for_node(SimpleNamespace(_hw_model=None, _events=[on1, p1, boot], _dossier_win=None),
                                       node1)
    check("(b) a process before the reboot still finds its session", got is not None)

    # (c) blank <Computer/>: one file holds the logon and the process.
    f = r"C:\case\blank.evtx"
    b_on = sec(4624, "2024-01-01T10:00:00.000000Z", host="", src=f, TargetLogonId="0x888", LogonType="2",
               TargetUserName="a")
    b_p = sec(4688, "2024-01-01T10:05:00.000000Z", host="", src=f, NewProcessId="0x3eb",
              NewProcessName=r"C:\blank.exe", ProcessId="0x4", SubjectLogonId="0x888", SubjectUserName="a")
    idx_c = P.build([b_on, b_p])
    bs = LS.build_sessions([b_on, b_p])
    node_c = next(n for n in idx_c.nodes.values() if not n.placeholder)
    got = LS.session_for(bs, node_c.host, "0x888", node_c.start, idx_c.hostmap)
    check("(c) blank Computer, one file: the process finds its session", got is not None)
    win = ProcessDossierWindow(idx_c)
    try:
        got = pids(win, "", "0x888", bs[0])
        check("(c) blank Computer, one file: the session lists its process", got == [0x3eb], got)
    finally:
        win.close()
    # two files with a blank Computer are not one host
    b_p2 = dict(b_p, source_file=r"C:\case\other.evtx", record_id=99)
    idx_c2 = P.build([b_on, b_p2])
    node_c2 = next(n for n in idx_c2.nodes.values() if not n.placeholder)
    got = LS.session_for(LS.build_sessions([b_on]), node_c2.host, "0x888", node_c2.start, idx_c2.hostmap)
    check("(c) blank Computer in another file is not joined", got is None)

    # (d) same second as the logoff, before it.
    s_on = sec(4624, "2024-01-01T10:00:00.100000Z", TargetLogonId="0x999", LogonType="2", TargetUserName="a")
    s_off = sec(4634, "2024-01-01T10:00:05.900000Z", TargetLogonId="0x999", TargetUserName="a")
    got = LS.session_for(LS.build_sessions([s_on, s_off]), "host-a", "0x999", "2024-01-01T10:00:05.500000Z")
    check("(d) a process in the logoff's second finds the session", got is not None)
    got = LS.session_for(LS.build_sessions([s_on, s_off]), "host-a", "0x999", "2024-01-01T10:00:06.000000Z")
    check("(d) a process a second after the logoff does not", got is None)

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
