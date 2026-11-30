"""A Sysmon process without a command line takes its 4688's, one to one.

Gemini audit 4, GEM4-61 (reproduced by Claude): when Sysmon logs no command
line (command-line logging off in its configuration) and its 4688 is paired
with it one to one, the merged process kept "Unavailable" and the 4688's
command line was lost.  It is taken from the 4688 now, and the node says so.

Synthetic events.  Run: python tests/test_dossier_cmdline_from_4688.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis import process_index as P
    img = "C:" + BS + "Windows" + BS + "System32" + BS + "whoami.exe"
    sysmon = {"event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational", "provider": "Microsoft-Windows-Sysmon",
              "computer": "H", "timestamp": "2024-01-01T10:00:00.100000Z", "record_id": 1, "source_file": "y.evtx",
              "event_data": {"ProcessGuid": "{00000000-0000-0000-0000-0000000000a1}", "ProcessId": "500",
                             "Image": img, "ParentImage": "C:" + BS + "x" + BS + "p.exe", "User": "H" + BS + "u"}}
    sec = {"event_id": 4688, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing", "computer": "H",
           "timestamp": "2024-01-01T10:00:00.120000Z", "record_id": 2, "source_file": "s.evtx",
           "event_data": {"NewProcessId": "0x1f4", "NewProcessName": img, "CommandLine": "whoami /all",
                          "ProcessId": "0x10", "SubjectUserName": "u", "SubjectLogonId": "0x99"}}
    idx = P.build([sysmon, sec])
    nodes = [n for n in idx.nodes.values() if not n.placeholder]
    check("one process (the pair merged)", len(nodes) == 1, len(nodes))
    n = nodes[0] if nodes else None
    check("its command line is the 4688's", n is not None and n.cmdline == "whoami /all", n and n.cmdline)
    from evtx_tool.output.dossier_export import identity_pairs
    rows = dict(identity_pairs(n, idx)) if n is not None else {}
    check("the Dossier says where the command line came from", "4688" in rows.get("Command line from", ""),
          rows.get("Command line from"))
    idx2 = P.build([sysmon])
    n2 = [x for x in idx2.nodes.values() if not x.placeholder][0]
    check("without a 4688 it stays Unavailable (None)", n2.cmdline is None, n2.cmdline)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
