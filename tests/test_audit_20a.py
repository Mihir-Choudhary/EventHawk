"""Claude's split 2.0 audit, half A (docs/shared/reviews/claude-audit-2.0a.md): A-1 .. A-9.

Synthetic events only.  Each check failed at be5fde3.

Run: python tests/test_audit_20a.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evtx_tool.analysis import coverage as C          # noqa: E402
from evtx_tool.analysis import net_provenance as N     # noqa: E402
from evtx_tool.analysis import persistence as PE       # noqa: E402
from evtx_tool.analysis import process_index as P      # noqa: E402
from evtx_tool.analysis.coverage_text import note      # noqa: E402
from evtx_tool.core.evidence_ref import ResolveContext, resolve  # noqa: E402

CHECKS = []
SYS, SEC, SCM = "Microsoft-Windows-Sysmon", "Microsoft-Windows-Security-Auditing", "Service Control Manager"
B = "\\"
_n = [0]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def T(m, s=0, ms=0):
    return f"2026-01-05T10:{m:02d}:{s:02d}.{ms:03d}000Z"


def G(k):
    return "{%08X-0000-0000-0000-000000000000}" % k


def ev(prov, eid, ts, host="ws1.corp.example", src=None, **ed):
    _n[0] += 1
    ch = {SYS: "Microsoft-Windows-Sysmon/Operational", SEC: "Security", SCM: "System"}[prov]
    return {"provider": prov, "event_id": eid, "timestamp": ts, "computer": host, "channel": ch,
            "source_file": src or f"C:{B}case{B}{host}{B}{ch.split('/')[0]}.evtx", "record_id": _n[0],
            "event_record_id": _n[0], "event_data": ed}


RUN = f"HKU{B}S-1-5-21-1{B}Software{B}Microsoft{B}Windows{B}CurrentVersion{B}Run{B}upd"


def a1():
    print("A-1: a value deleted, then set again")
    evs = [ev(SYS, 13, T(1), TargetObject=RUN, EventType="SetValue", Details=f"C:{B}a.exe", User="u"),
           ev(SYS, 12, T(2), TargetObject=RUN, EventType="DeleteValue", User="u"),
           ev(SYS, 13, T(3), TargetObject=RUN, EventType="SetValue", Details=f"C:{B}b.exe", User="u")]
    items = PE.build(evs).items
    st = [(i.status, i.runs) for i in items]
    check("the value set again is its own item, not the deleted one", len(items) == 2, st)
    check("the old item reads deleted, the new one says it was set again after the deletion",
          len(items) == 2 and items[0].status == "deleted" and items[1].status == "set again after the logged deletion"
          and items[1].recreated_from == items[0].ref, st)


def a2():
    print("A-2: a case note's process keeps resolving when other logs are loaded")
    s1 = ev(SYS, 1, T(0), "WS1.corp.example", ProcessGuid=G(1), ProcessId="5", Image=f"C:{B}a.exe")
    short = ev(SEC, 4624, T(0), "WS1")
    i_fqdn = P.build([s1])
    i_both = P.build([s1, short])
    ref_fqdn, ref_both = next(iter(i_fqdn.nodes)), next(iter(i_both.nodes))
    st1 = resolve(ref_fqdn, ResolveContext([], {"process_index": i_both})).state
    st2 = resolve(ref_both, ResolveContext([], {"process_index": i_fqdn})).state
    check("saved with the FQDN log only, resolved with the short-name log added", st1 == "loaded", (ref_fqdn.key, st1))
    check("saved with both, resolved with the FQDN log only", st2 == "loaded", (ref_both.key, st2))
    check("the host key does not change when the short-name log is added", ref_fqdn.key[0] == ref_both.key[0],
          (ref_fqdn.key[0], ref_both.key[0]))
    other = P.build([ev(SYS, 1, T(0), "ws1.other.example", ProcessGuid=G(1), ProcessId="5", Image="x")])
    st3 = resolve(ref_fqdn, ResolveContext([], {"process_index": other})).state
    check("never across domains: ws1.corp vs ws1.other with the same GUID", st3 != "loaded", st3)
    pe = [ev(SYS, 13, T(1), "WS1.corp.example", TargetObject=RUN, EventType="SetValue", Details="x", User="u")]
    pref = PE.build(pe).items[0].ref
    pe2 = [dict(pe[0], computer="WS1")]
    st4 = resolve(pref, ResolveContext([], {"persistence": PE.build(pe2)})).state
    check("a persistence note resolves when the item is keyed by the short name", st4 == "loaded", st4)


def a3():
    print("A-3: the dossier's coverage is the process's own host")
    evs = [ev(SYS, 1, T(1), "WS1.corp.example", ProcessGuid=G(1), ProcessId="10", Image=f"C:{B}a.exe"),
           ev(SEC, 4624, T(0), "WS1"),
           ev(SYS, 1, T(1), "SRV", ProcessGuid=G(2), ProcessId="10", Image=f"C:{B}b.exe"),
           ev(SYS, 11, T(2), "SRV", ProcessGuid=G(2), ProcessId="10", TargetFilename="x")]
    idx = P.build(evs)
    cov = C.Coverage.from_events(evs)
    node = idx.nodes[P.ref_for_process(P.host_of(evs[0], idx), guid=G(1))]
    hs = cov.hosts_for(idx.hostmap.key, node.host) if hasattr(cov, "hosts_for") else []
    nd = C.need(cov, "process", "files", hosts=hs or [node.host])
    check("the process's host is found in coverage through the host map", len(hs) == 1, (node.host, cov.hosts()))
    check("files on that host: unavailable (no Sysmon 11 there)", nd.state is C.State.UNAVAILABLE, nd.state)
    e1 = ev(SYS, 1, T(1), "", src=f"C:{B}case{B}a{B}Sysmon.evtx", ProcessGuid=G(3), ProcessId="5", Image="c")
    e2 = ev(SYS, 11, T(2), "", src=f"C:{B}case{B}b{B}Sysmon.evtx", ProcessGuid=G(4), ProcessId="6", TargetFilename="y")
    cov2 = C.Coverage.from_events([e1, e2])
    check("blank Computer: two folders' Sysmon.evtx are two coverage hosts", len(cov2.hosts()) == 2, cov2.hosts())


def a4():
    print("A-4: a lookup and a connection linked by a weaker row are not 'no observed'")
    q = ev(SYS, 22, T(1), QueryName="a.example", QueryResults="192.0.2.5;", QueryStatus="0", ProcessGuid="",
           ProcessId="77", Image="p")
    # Another PID: with no process start, the same PID is now "same process
    # (inferred)" (Gemini audit 4, GEM4-65); a weak link needs two PIDs.
    c = ev(SYS, 3, T(1, 5), DestinationIp="192.0.2.5", DestinationPort="443", Protocol="tcp", Initiated="true",
           ProcessGuid="", ProcessId="78", Image="p")
    rows = N.build(P.build([q, c]), [q, c]).rows
    kinds = sorted(r.match for r in rows)
    check("no 'Resolved, no observed connection' and no 'Connected, no prior lookup observed' beside the link",
          "dns-only" not in kinds and "connection-only" not in kinds and "process-unknown" in kinds, kinds)
    check("the lookup and the connection keep rows of their own (By process must not lose them), "
          "saying a weaker link exists", kinds == ["connection-weak", "dns-weak", "process-unknown"], kinds)
    weak = [r for r in rows if r.match.endswith("-weak")]
    check("their text points at the linked row and claims no absence",
          all("see that row" in r.match_text and "no observed" not in r.match_text.lower() for r in weak),
          [r.match_text for r in weak])
    q2 = ev(SYS, 22, T(2), QueryName="b.example", QueryResults="192.0.2.6;", QueryStatus="0", ProcessGuid=G(8),
            ProcessId="80")
    rows = N.build(P.build([q2]), [q2]).rows
    check("a lookup with no connection still reads 'Resolved, no observed connection'",
          [r.match for r in rows] == ["dns-only"], [r.match for r in rows])


def a5_a6():
    print("A-5 / A-6: Security 4657 value paths, both modes; ControlSet00N")
    import duckdb
    con = duckdb.connect()
    con.execute("CREATE TABLE t(provider VARCHAR, event_id INT, event_data_json VARCHAR)")
    cases = {"Winlogon Userinit": (f"{B}REGISTRY{B}MACHINE{B}SOFTWARE{B}Microsoft{B}Windows NT{B}CurrentVersion{B}Winlogon",
                                   "Userinit"),
             "AppInit_DLLs": (f"{B}REGISTRY{B}MACHINE{B}SOFTWARE{B}Microsoft{B}Windows NT{B}CurrentVersion{B}Windows",
                              "AppInit_DLLs"),
             "AutoRun": (f"{B}REGISTRY{B}MACHINE{B}SOFTWARE{B}Microsoft{B}Command Processor", "AutoRun"),
             "service ImagePath": (f"{B}REGISTRY{B}MACHINE{B}SYSTEM{B}ControlSet001{B}Services{B}svcx", "ImagePath")}
    for label, (on, vn) in cases.items():
        ed = {"ObjectName": on, "ObjectValueName": vn, "OperationType": "%%1905", "NewValue": "C:/x.dll",
              "SubjectUserName": "u"}
        normal = PE.relevant({"provider": SEC, "event_id": 4657, "event_data": ed})
        con.execute("DELETE FROM t")
        con.execute("INSERT INTO t VALUES (?, 4657, ?)", [SEC, json.dumps(ed)])
        jm = con.execute(f"SELECT count(*) FROM t WHERE {PE.RELEVANT_SQL}").fetchone()[0] == 1
        check(f"4657 {label}: Normal and Juggernaut both select it", normal and jm, (normal, jm))
    svc = ev(SEC, 4657, T(1), ObjectName=cases["service ImagePath"][0], ObjectValueName="ImagePath",
             OperationType="%%1905", NewValue=f"C:{B}Users{B}Public{B}x.exe", SubjectUserName="u")
    s13 = ev(SYS, 13, T(2), TargetObject=f"HKLM{B}System{B}ControlSet001{B}Services{B}svcy{B}ImagePath",
             EventType="SetValue", Details=f"C:{B}y.exe", ProcessGuid=G(9), User="u")
    items = PE.build([svc, s13]).items
    check("service values under ControlSet001 are service items", sorted((i.mechanism, i.name) for i in items)
          == [("services", "svcx"), ("services", "svcy")], [(i.mechanism, i.name) for i in items])
    con.execute("DELETE FROM t")
    con.execute("INSERT INTO t VALUES (?, 13, ?)", [SYS, json.dumps(s13["event_data"])])
    check("... and Juggernaut's SQL selects the Sysmon one",
          con.execute(f"SELECT count(*) FROM t WHERE {PE.RELEVANT_SQL}").fetchone()[0] == 1)


def a7():
    print("A-7: one service, two names")
    i = ev(SCM, 7045, T(1), ServiceName="Example Updater Service", ImagePath=f"C:{B}u.exe",
           ServiceType="user mode service", AccountName="LocalSystem")
    s = ev(SYS, 13, T(1, 1), TargetObject=f"HKLM{B}System{B}CurrentControlSet{B}Services{B}exupd{B}ImagePath",
           EventType="SetValue", Details=f"C:{B}u.exe", ProcessGuid=G(40), User="SYSTEM")
    items = PE.build([i, s]).items
    check("not merged (the logs do not prove it), each names the other",
          len(items) == 2 and all(any("possibly the same service" in h for h in it.hints) for it in items),
          [(it.name, it.hints) for it in items])


def a8():
    print("A-8: files from Sysmon 2 / 9 count as file coverage")
    s1 = ev(SYS, 1, T(1), ProcessGuid=G(30), ProcessId="400", Image="f")
    f2 = ev(SYS, 2, T(2), ProcessGuid=G(30), ProcessId="400", TargetFilename="t")
    nd = C.need(C.Coverage.from_events([s1, f2]), "process", "files")
    check("files section with Sysmon 2 only is covered", nd.state is C.State.FULL, note("process", "files", nd))


def a9():
    print("A-9: the second record of an end")
    s1 = ev(SYS, 1, T(1), ProcessGuid=G(20), ProcessId="300", Image=f"C:{B}z.exe")
    s5 = ev(SYS, 5, T(2), ProcessGuid=G(20), ProcessId="300", Image=f"C:{B}z.exe")
    e89 = ev(SEC, 4689, T(2, 0, 4), ProcessId="0x12c", ProcessName=f"C:{B}z.exe")
    idx = P.build([s1, s5, e89])
    n = idx.node_for_event(e89)
    check("the 4689 kept beside a Sysmon 5 opens its process", n is not None and n.guid is not None, n)


def main() -> int:
    for f in (a1, a2, a3, a4, a5_a6, a7, a8, a9):
        try:
            f()
        except Exception as exc:                                   # noqa: BLE001
            check(f"{f.__name__} ran", False, f"{type(exc).__name__}: {exc}")
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
