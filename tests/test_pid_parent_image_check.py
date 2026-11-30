"""A child is not attached by PID to a process whose image is not its recorded parent's.

Gemini audit 4, GEM4-16 (reproduced by Claude): with no Sysmon GUID (4688),
the parent was the process alive with that PID, whatever its image: a child
whose ParentProcessName was services.exe was attached to an older cmd.exe
that had held the same PID.  The parent image recorded by the child now
has to match; otherwise the parent is a placeholder named after it.

Synthetic events only.
Run: python tests/test_pid_parent_image_check.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def p(rid, s, pid, ppid, image, pimage):
    return {"event_id": 4688, "provider": SA, "channel": "Security", "computer": "WS1",
            "timestamp": f"2024-01-01T10:00:{s:02d}.000000Z", "record_id": rid, "source_file": "Security.evtx",
            "event_data": {"NewProcessId": hex(pid), "ProcessId": hex(ppid), "NewProcessName": image,
                           "ParentProcessName": pimage, "SubjectLogonId": "0x3e7"}}


def main() -> int:
    from evtx_tool.analysis.process_index import build as build_index
    cmd = p(1, 0, 0x500, 0x4, r"C:\Windows\System32\cmd.exe", r"C:\Windows\explorer.exe")
    child = p(2, 30, 0x600, 0x500, r"C:\Windows\System32\svchost.exe", r"C:\Windows\System32\services.exe")
    idx = build_index([cmd, child])
    nodes = list(idx.nodes.values())
    ch = next(n for n in nodes if n.start_ev is child)
    par = idx.nodes.get(ch.parent_ref)
    check("the child is not attached to the cmd.exe that held the PID",
          par is None or par.start_ev is not cmd, getattr(par, "image", None))
    check("…its parent is a placeholder named services.exe",
          par is not None and par.placeholder and "services.exe" in str(par.image).lower(),
          (getattr(par, "placeholder", None), getattr(par, "image", None)))
    good = p(3, 40, 0x700, 0x500, r"C:\Windows\System32\whoami.exe", r"C:\Windows\System32\cmd.exe")
    idx = build_index([cmd, good])
    g = next(n for n in idx.nodes.values() if n.start_ev is good)
    check("a child whose recorded parent matches is still attached", idx.nodes[g.parent_ref].start_ev is cmd)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
