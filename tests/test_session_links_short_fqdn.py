"""Same-logon links work when Security names the machine "WS1" and Sysmon "WS1.corp.example".

Claude audit 4, L3-02 (High): the process index keys a machine by its fully
qualified name; logon sessions keep the Computer the 4624 recorded (often the
short name).  session_for compared the two names exactly, so "Same logon" in
the Process Dossier found no session for 3,858 processes on a public baseline
(2,990 with the short name), and "Processes in this session" listed none for
all 70 sessions that had processes.  Both now treat a short name and its FQDN
as one machine, as the process index does.

Synthetic events only.
Run: python tests/test_session_links_short_fqdn.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
S = "Microsoft-Windows-Sysmon/Operational"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.logon_sessions import build_sessions, session_for
    from evtx_tool.analysis.process_index import build
    logon = {"event_id": 4624, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
             "computer": "WS1", "timestamp": "2024-01-01T10:00:00.000000Z", "record_id": 1,
             "source_file": "Security.evtx",
             "event_data": {"TargetLogonId": "0x3e7f1", "LogonType": "2", "TargetUserName": "analyst",
                            "TargetDomainName": "LAB"}}
    proc = {"event_id": 1, "channel": S, "provider": "Microsoft-Windows-Sysmon", "computer": "WS1.corp.example",
            "timestamp": "2024-01-01T10:05:00.000000Z", "record_id": 2, "source_file": "Sysmon.evtx",
            "event_data": {"ProcessGuid": "{aaaa0001-0000-0000-0000-000000000001}", "ProcessId": "4100",
                           "Image": r"C:\Tools\tool.exe", "LogonId": "0x3e7f1",
                           "ParentProcessGuid": "{bbbb0001-0000-0000-0000-000000000001}",
                           "ParentImage": r"C:\Windows\explorer.exe"}}
    sessions = build_sessions([logon])
    idx = build([logon, proc])
    node = next(n for n in idx.nodes.values() if str(n.image).lower().endswith("tool.exe"))
    print(f"  process host key: {node.host!r}; session computer: {sessions[0]['computer']!r}")
    s = session_for(sessions, node.host, node.logon_id, node.start, hostmap=idx.hostmap)
    check("Same logon: the process finds its session (FQDN process, short-name logon)", s is not None)
    # Two different FQDNs are two machines (a short name matches either).
    fq = build_sessions([dict(logon, computer="WS1.corp.example")])
    s2 = session_for(fq, "ws1.other.example", node.logon_id, node.start)
    check("a machine of another domain is not the same host", s2 is None)

    from PySide6.QtWidgets import QApplication
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    win = ProcessDossierWindow(idx)
    tab = getattr(win, "tab", None) or getattr(win, "_tab", None) or win
    open_logon = getattr(tab, "open_logon", None) or getattr(win, "open_logon", None)
    got = open_logon("WS1", "0x3e7f1") if open_logon else None
    check("Processes in this session: the short-name session lists the FQDN process",
          bool(got) and node in got, f"{len(got or [])} listed")
    win.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
