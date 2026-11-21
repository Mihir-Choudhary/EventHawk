"""Persistence: Juggernaut gives the same items as Normal mode (2.0 plan, Task 9).

The synthetic events of test_persistence go through Normal ``build`` and
through a Juggernaut Parquet set read with RELEVANT_SQL by the fetch worker
(the SQL twin of ``relevant``, including its registry and Startup-folder path
filters).  Item refs, statuses, evidence counts and hints must be equal.

Run: QT_QPA_PLATFORM=offscreen python tests/test_persistence_parity.py
"""
import base64
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_persistence as TP          # noqa: E402
import test_system_activity_gui as G   # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def dataset():
    ev, T = TP.ev, TP.T
    enc = base64.b64encode("Write-Output hi".encode("utf-16-le")).decode()
    return [ev(TP.SCM, 7045, T(1), ServiceName="Svc1", ImagePath="C:\\Users\\Public\\a.exe", ServiceType="user mode service"),
            ev(TP.SCM, 7045, T(2), ServiceName="Drv1", ImagePath="x.sys", ServiceType="kernel mode driver"),
            ev(TP.SEC, 4698, T(3), TaskName="\\T1", TaskContent=f"<Command>powershell.exe</Command><Arguments>-enc {enc}"
                                                               "</Arguments>"),
            ev(TP.SEC, 4699, T(4), TaskName="\\T1"), ev(TP.TS, 106, T(5), TaskName="\\T1"),
            ev(TP.SYS, 13, T(6), TargetObject="HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\X", Details="a.exe",
               EventType="SetValue", ProcessGuid="{22222222-0000-0000-0000-000000000002}"),
            ev(TP.SYS, 13, T(6), TargetObject="HKLM\\Software\\Other\\Y", Details="b", EventType="SetValue"),
            ev(TP.SYS, 11, T(7), TargetFilename="C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"
                                                "\\Startup\\s.lnk"),
            ev(TP.SYS, 11, T(7), TargetFilename="C:\\Temp\\n.txt"),
            ev(TP.SEC, 4732, T(8), MemberSid="S-1-5-21-9", TargetUserName="Administrators", TargetSid="S-1-5-32-544"),
            ev(TP.SYS, 6, T(9), ImageLoaded="C:\\d.sys", Hashes="SHA256=BB"),
            ev(TP.BITS, 3, T(10), jobId="{J1}", jobTitle="j"), ev(TP.BITS, 5, T(11), jobId="{J1}", jobTitle="j")]


def main() -> int:
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    from evtx_tool.analysis import persistence as P
    from evtx_tool.gui.jm_event_fetch import PersistenceJMFetchWorker
    evs = dataset()
    nrm = P.build(evs)
    tmp = tempfile.mkdtemp(prefix="pers_jm_")
    try:
        G.write_jm(evs, tmp)
        got = {}
        w = PersistenceJMFetchWorker(tmp, count_only=True)
        w.counted.connect(lambda n: got.setdefault("n", n))
        w.run()
        w = PersistenceJMFetchWorker(tmp)
        w.finished.connect(lambda e, t: got.setdefault("evs", e))
        w.fetch_error.connect(lambda k, m: got.setdefault("err", m))
        w.run()
        jevs = got.get("evs") or []
        check("the SQL selects exactly the events relevant() selects", len(jevs) == sum(1 for e in evs if P.relevant(e))
              == got.get("n"), (len(jevs), sum(1 for e in evs if P.relevant(e)), got.get("n"), got.get("err")))
        jm = P.build(jevs)
        key = lambda r: {i.ref: (i.status, len(i.evidence), tuple(i.hints), i.runs) for i in r.items}  # noqa: E731
        check("same items, statuses, evidence, hints and what runs", key(nrm) == key(jm),
              set(key(nrm).items()) ^ set(key(jm).items()))
        check("dataset sanity: at least 8 items", len(nrm.items) >= 8, len(nrm.items))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
