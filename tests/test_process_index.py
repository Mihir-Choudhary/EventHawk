"""Process index: every process event attributed or counted (2.0 plan, Task 4).

Synthetic Sysmon and Security events with hand-worked expectations: exact
Sysmon parents and lifetimes; activity attached to its actor (and for Sysmon 8
/ 10 also to its target, under both field spellings); placeholder parents;
orphan activity; the PID fallback for a null GUID; Security 4688 links by the
creator ProcessId (hex), inferred; PID reuse bounded by a reboot and by the
next start; ambiguous parents; a broken cycle; one-to-one corroboration of a
4688 with a Sysmon 1 inside 2 s; hosts never merged; copies once; bad events
counted, never raised; a 30,000-event section counted in full and paged.

Run: python tests/test_process_index.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


SYS, SEC = "Microsoft-Windows-Sysmon", "Microsoft-Windows-Security-Auditing"
KG = "Microsoft-Windows-Kernel-General"
N = [0]


def T(m, s=0, us=0):
    return f"2026-01-05T10:{m:02d}:{s:02d}.{us:06d}Z"


def G(n):
    return "{%08X-0000-0000-0000-000000000000}" % n


def ev(prov, eid, ts, host="HOST-A.example", src=None, **ed):
    N[0] += 1
    ch = {SYS: "Microsoft-Windows-Sysmon/Operational", SEC: "Security", KG: "System"}[prov]
    return {"provider": prov, "event_id": eid, "timestamp": ts, "computer": host, "channel": ch,
            "source_file": src or f"C:\\case\\{host}\\{ch.split('/')[0]}.evtx", "record_id": N[0],
            "event_record_id": N[0], "event_data": ed}


def s1(ts, guid, pid, image, pguid=None, ppid=None, pimage="", host="HOST-A.example", **kw):
    return ev(SYS, 1, ts, host, ProcessGuid=G(guid), ProcessId=str(pid), Image=image, CommandLine=image + " x",
              ParentProcessGuid=G(pguid) if pguid is not None else "", ParentProcessId=str(ppid or ""),
              ParentImage=pimage, User="HOST-A\\user1", LogonId="0x3e7", **kw)


def s5(ts, guid, pid, image, host="HOST-A.example"):
    return ev(SYS, 5, ts, host, ProcessGuid=G(guid), ProcessId=str(pid), Image=image)


def act(eid, ts, guid, pid, host="HOST-A.example", **kw):
    return ev(SYS, eid, ts, host, ProcessGuid=G(guid) if guid is not None else "", ProcessId=str(pid), **kw)


def p4688(ts, newpid, creator, image, host="HOST-A.example", cmd="x"):
    return ev(SEC, 4688, ts, host, NewProcessId=hex(newpid), ProcessId=hex(creator), NewProcessName=image,
              CommandLine=cmd, SubjectLogonId="0x3e7", SubjectUserName="user1")


def main() -> int:
    from evtx_tool.analysis import process_index as P
    from evtx_tool.core.evidence_ref import ref_for_process

    def node(idx, host, guid):
        return idx.nodes.get(ref_for_process(host, guid=G(guid)))

    print("Sysmon tree, lifetimes, activity")
    root = s1(T(0), 1, 100, "C:\\Windows\\explorer.exe")
    shell = s1(T(1), 2, 200, "C:\\Windows\\System32\\cmd.exe", 1, 100, "C:\\Windows\\explorer.exe")
    c1 = s1(T(3), 3, 300, "C:\\Tools\\b.exe", 2, 200)
    c2 = s1(T(2), 4, 400, "C:\\Tools\\a.exe", 2, 200)
    end2 = s5(T(9), 2, 200, "C:\\Windows\\System32\\cmd.exe")
    acts = [act(3, T(4), 3, 300, DestinationIp="192.0.2.1", Initiated="true"), act(7, T(4), 3, 300),
            act(11, T(5), 3, 300, TargetFilename="C:\\t\\f.txt"), act(22, T(4), 3, 300, QueryName="a.example"),
            ev(SYS, 8, T(6), SourceProcessGuid=G(3), SourceProcessId="300", TargetProcessGuid=G(4),
               TargetProcessId="400"),
            ev(SYS, 10, T(7), SourceProcessGUID=G(4), SourceProcessId="400", TargetProcessGUID=G(3),
               TargetProcessId="300", GrantedAccess="0x1010")]
    idx = P.build([root, shell, c1, c2, end2] + acts)
    n2, n3, n4 = node(idx, "HOST-A.example", 2), node(idx, "HOST-A.example", 3), node(idx, "HOST-A.example", 4)
    check("exact parent by ParentProcessGuid", n2 and n2.parent_ref == node(idx, "HOST-A.example", 1).ref
          and not n2.inferred)
    check("children in time order", [c.pid for c in idx.children(n2.ref)] == [400, 300],
          [c.pid for c in idx.children(n2.ref)])
    check("lifetime from the end event", n2.end and n2.end.startswith("2026-01-05T10:09") and n2.end_bound == "end",
          (n2.end, n2.end_bound))
    check("no end event: lifetime open", n3.end is None and n3.end_bound == "open", n3.end_bound)
    check("ancestors to the root", [a.pid for a in idx.ancestors(n3.ref)] == [200, 100])
    for sec, want in (("network", 1), ("images", 1), ("files", 1), ("dns", 1)):
        check(f"Sysmon {sec} attached to its actor", idx.section_count(n3.ref, sec) == want,
              idx.section_count(n3.ref, sec))
    check("Sysmon 8: actor side", idx.section_count(n3.ref, "injection", "as_actor") == 1)
    check("Sysmon 8: target side", idx.section_count(n4.ref, "injection", "as_target") == 1)
    check("Sysmon 10 (GUID spelled GUID): actor side", idx.section_count(n4.ref, "injection", "as_actor") == 1)
    check("Sysmon 10: target side", idx.section_count(n3.ref, "injection", "as_target") == 1)
    check("node_for_event finds the actor of an activity event", idx.node_for_event(acts[0]) is n3)

    print("placeholders, orphans, PID fallback")
    lone = s1(T(10), 20, 2000, "C:\\x\\child.exe", 21, 2100, "C:\\x\\gone.exe")
    orphan_act = act(11, T(11), 30, 3000, Image="C:\\x\\orphan.exe", TargetFilename="C:\\t\\o.txt")
    nullguid = act(3, T(12), None, 2000, DestinationIp="192.0.2.9")
    nullguid["event_data"]["ProcessGuid"] = "{00000000-0000-0000-0000-000000000000}"
    idx = P.build([lone, orphan_act, nullguid])
    ph = idx.nodes.get(node(idx, "HOST-A.example", 20).parent_ref)
    check("missing parent start: placeholder with what the child says", ph is not None and ph.placeholder
          and ph.image == "C:\\x\\gone.exe" and ph.pid == 2100, ph)
    on = node(idx, "HOST-A.example", 30)
    check("activity with a GUID and no start: orphan node", on is not None and on.orphan
          and idx.section_count(on.ref, "files") == 1 and on.end_bound == "open")
    n20 = node(idx, "HOST-A.example", 20)
    ent = idx.section_page(n20.ref, "network", 0, 10)
    check("null GUID + PID: attached by the PID fallback, inferred", len(ent) == 1 and ent[0].inferred, ent)

    print("Security 4688: inferred links, PID reuse, boots, ambiguity")
    a = p4688(T(0), 0x100, 0x4, "C:\\Windows\\explorer.exe")
    b = p4688(T(1), 0x200, 0x100, "C:\\Windows\\System32\\cmd.exe")
    boot = ev(KG, 12, T(5), StartTime=T(5))
    a2 = p4688(T(6), 0x100, 0x4, "C:\\Other\\reuse.exe")          # PID 0x100 reused after the reboot
    c = p4688(T(7), 0x300, 0x100, "C:\\Other\\kid.exe")
    idx = P.build([a, b, boot, a2, c])
    refs = {n.image: n for n in idx.nodes.values() if not n.placeholder}
    nb, nc = refs["C:\\Windows\\System32\\cmd.exe"], refs["C:\\Other\\kid.exe"]
    check("4688 child linked to the creator ProcessId (hex), inferred",
          nb.inferred and idx.nodes[nb.parent_ref].image == "C:\\Windows\\explorer.exe")
    check("a reused PID after a reboot: the process alive at the child's start",
          idx.nodes[nc.parent_ref].image == "C:\\Other\\reuse.exe")
    check("the earlier process ends at the reboot", refs["C:\\Windows\\explorer.exe"].end_bound == "boot",
          refs["C:\\Windows\\explorer.exe"].end_bound)
    x1 = p4688(T(20), 0x500, 0x4, "C:\\a\\one.exe")
    x2 = p4688(T(21), 0x500, 0x4, "C:\\a\\two.exe")    # same PID again, no end, no boot
    kid = p4688(T(22), 0x600, 0x500, "C:\\a\\kid.exe")
    idx = P.build([x1, x2, kid])
    one = next(n for n in idx.nodes.values() if n.image == "C:\\a\\one.exe")
    check("a PID started again ends the earlier one (next-start)", one.end_bound == "next-start", one.end_bound)
    nk = next(n for n in idx.nodes.values() if n.image == "C:\\a\\kid.exe")
    check("so the parent is the later one", idx.nodes[nk.parent_ref].image == "C:\\a\\two.exe")
    amb1 = s1(T(30), 40, 700, "C:\\a\\p1.exe")
    amb2 = s1(T(30), 41, 700, "C:\\a\\p2.exe")                       # same PID, same time, two GUIDs
    kid2 = p4688(T(31), 0x800, 700, "C:\\a\\k2.exe")
    idx = P.build([amb1, amb2, kid2])
    nk2 = next(n for n in idx.nodes.values() if n.image == "C:\\a\\k2.exe")
    check("two equally valid parents: ambiguous, both listed",
          nk2.parent_ref is None and len(nk2.ambiguous_parent) == 2, nk2.ambiguous_parent)
    cy1 = s1(T(40), 50, 900, "C:\\a\\c1.exe", 51, 901)
    cy2 = s1(T(41), 51, 901, "C:\\a\\c2.exe", 50, 900)
    idx = P.build([cy1, cy2])
    check("a parent cycle is broken and counted", idx.cycles == 1 and len(idx.ancestors(node(idx,
          "HOST-A.example", 51).ref)) <= 1, idx.cycles)

    print("corroboration, one to one")
    sy = s1(T(50, 0), 60, 0xA00, "C:\\a\\same.exe")
    for dt_name, ts, want in (("0 s", T(50, 0), True), ("exactly 2 s", T(50, 2), True),
                              ("2.001 s", T(50, 2, 1000), False)):
        idx = P.build([sy, p4688(ts, 0xA00, 0x4, "C:\\a\\same.exe")])
        nsy = node(idx, "HOST-A.example", 60)
        got = len(nsy.corroboration) == 1
        check(f"4688 at {dt_name}: {'corroborates' if want else 'separate'}", got == want
              and (len(idx.nodes) == 1) == want, (len(nsy.corroboration), len(idx.nodes)))
    idx = P.build([sy, p4688(T(50, 0), 0xA00, 0x4, "C:\\a\\same.exe"), p4688(T(50, 1), 0xA00, 0x4, "C:\\a\\same.exe")])
    nsy = node(idx, "HOST-A.example", 60)
    check("two 4688s for one Sysmon 1: ambiguous, no match", not nsy.corroboration
          and len(nsy.corroboration_ambiguous) == 2)
    sy2 = s1(T(50, 1), 61, 0xA00, "C:\\a\\same.exe")
    idx = P.build([sy, sy2, p4688(T(50, 0), 0xA00, 0x4, "C:\\a\\same.exe")])
    check("one 4688 for two Sysmon 1: ambiguous, no match",
          not node(idx, "HOST-A.example", 60).corroboration and not node(idx, "HOST-A.example", 61).corroboration)

    print("review findings FH-03 / FH-09 / FH-10")
    ba = s1(T(0), 300, 1, "a.exe", host="", src="C:\\one\\Sysmon.evtx")
    bb = s1(T(0), 300, 2, "b.exe", host="", src="C:\\two\\Sysmon.evtx")
    idx = P.build([ba, bb])
    check("blank Computer, same file name in two folders: two hosts, two processes (FH-03)",
          len([n for n in idx.nodes.values() if not n.placeholder]) == 2, len(idx.nodes))
    fq = s1(T(45, 0), 310, 0xC00, "C:\\a\\fq.exe", host="HOST-Q.example")
    sh = p4688(T(45, 1), 0xC00, 0x4, "C:\\a\\fq.exe", host="HOST-Q")
    act_short = act(11, T(45, 2), 310, 0xC00, host="host-q", TargetFilename="f")
    idx = P.build([fq, sh, act_short])
    nq = next(n for n in idx.nodes.values() if n.source == "sysmon")
    check("FQDN and short name of one machine: the 4688 corroborates the Sysmon start (FH-03)",
          len(nq.corroboration) == 1, [(n.host, n.source) for n in idx.nodes.values()])
    check("... and activity logged under the short name attaches to it", idx.section_count(nq.ref, "files") == 1)
    tl = ev(SEC, 4688, T(46), NewProcessId="0xd00", ProcessId="0x4", NewProcessName="C:\\a\\runas.exe",
            SubjectLogonId="0x3e7", SubjectUserName="creator", TargetLogonId="0x999", TargetUserName="other",
            CommandLine="x")
    idx = P.build([tl])
    nt = next(n for n in idx.nodes.values() if not n.placeholder)
    check("4688 run as another account: the target's Logon ID, not the creator's (FH-09)",
          nt.logon_id == "0x999" and nt.user == "other", (nt.logon_id, nt.user))
    r1 = p4688(T(47, 0), 0xE00, 0x4, "C:\\a\\first.exe")
    r2 = p4688(T(48, 0), 0xE00, 0x4, "C:\\a\\second.exe")
    idx = P.build([r1, r2])
    al = idx.alive("host-a.example", 0xE00, P.iso_z(r2["timestamp"]))
    check("at the instant the PID starts again only the new process is alive (FH-10)",
          [n.image for n in al] == ["C:\\a\\second.exe"], [n.image for n in al])

    print("two records of one end (Sysmon 5 and Security 4689)")
    s_ = s1(T(55, 0), 62, 0xB00, "C:\\a\\end.exe")
    st_ = p4688(T(55, 0), 0xB00, 0x4, "C:\\a\\end.exe")
    e5 = s5(T(56, 0), 62, 0xB00, "C:\\a\\end.exe")
    e4689 = ev(SEC, 4689, T(56, 0, 15000), ProcessId=hex(0xB00), ProcessName="C:\\a\\end.exe")
    for first, second in ((e5, e4689), (e4689, e5)):
        f2 = dict(first, record_id=1) if first is e4689 else first       # 4689 sorted first on a time tie
        idx = P.build([s_, st_, f2, second])
        n = node(idx, "HOST-A.example", 62)
        check(f"end logged twice ({first['event_id']} first): one end, the other corroborates, nothing unattributed",
              n.end is not None and n.end.startswith("2026-01-05T10:56") and len(n.end_corroboration) == 1
              and sum(idx.unattributed.values()) == 0, (n.end, len(n.end_corroboration), dict(idx.unattributed)))

    print("hosts, copies, bad input, size")
    idx = P.build([s1(T(0), 70, 1, "a.exe", host="HOST-A.example"), s1(T(0), 70, 1, "a.exe", host="HOST-B.example")])
    check("the same GUID on two hosts: two nodes", len(idx.nodes) == 2)
    b1 = s1(T(0), 71, 1, "a.exe", host="", src="C:\\x\\one.evtx")
    b2 = s1(T(0), 72, 2, "b.exe", host="", src="C:\\y\\two.evtx")
    idx = P.build([b1, b2])
    check("blank Computer in two files: two hosts", len({n.host for n in idx.nodes.values()}) == 2,
          {n.host for n in idx.nodes.values()})
    st = s1(T(0), 80, 1, "a.exe")
    a1 = act(11, T(1), 80, 1, TargetFilename="f")
    copies = [dict(st, source_file="C:\\case\\Sysmon - Copy.evtx"), dict(a1, source_file="C:\\case\\Sysmon - Copy.evtx")]
    idx = P.build([st, a1] + copies)
    check("a copied log: one node, one file entry", len(idx.nodes) == 1
          and idx.section_count(node(idx, "HOST-A.example", 80).ref, "files") == 1)
    bad = [{"provider": SYS, "event_id": 3, "timestamp": T(1), "computer": "HOST-A.example", "channel": "x",
            "source_file": "s", "record_id": 999901},
           act(11, T(1), None, "abc", TargetFilename="f"),
           ev(SYS, 1, T(1), ProcessGuid="not-a-guid-at-all", ProcessId="zz", Image="")]
    try:
        idx = P.build(bad)
        check("bad events never raise", True)
        check("and are counted by reason", sum(idx.unattributed.values()) >= 2, dict(idx.unattributed))
    except Exception as exc:                                  # noqa: BLE001
        check("bad events never raise", False, repr(exc))
    big = [s1(T(0), 90, 1, "big.exe")] + [act(7, T(1, i // 1000, i % 1000), 90, 1, ImageLoaded=f"d{i}.dll")
                                           for i in range(30000)]
    idx = P.build(big)
    nb = node(idx, "HOST-A.example", 90)
    check("30,000 image loads: the true count", idx.section_count(nb.ref, "images") == 30000)
    pg = idx.section_page(nb.ref, "images", 0, 200)
    check("pages of 200, newest first", len(pg) == 200 and pg[0].ts >= pg[-1].ts)
    check("the last page holds the rest", len(idx.section_page(nb.ref, "images", 29800, 200)) == 200
          and idx.section_page(nb.ref, "images", 30000, 200) == [])

    import time as _t
    wide = [s1(T(0), 900000, 1, "C:\\root.exe")] + [s1(T(1, i // 1000, i % 1000), 900001 + i, 10 + i, "c.exe", 900000, 1)
                                                    for i in range(20000)]
    idx = P.build(wide)
    root = node(idx, "HOST-A.example", 900000)
    t0 = _t.perf_counter()
    kids = idx.children(root.ref)
    sum(len(idx.children(k_.ref)) for k_ in kids)
    dt = _t.perf_counter() - t0
    check("a 20,000-child tree is walked in under 2 s (it scanned every node per call: minutes)",
          len(kids) == 20000 and dt < 2.0, round(dt, 2))

    print("PowerShell through the adapter")
    from evtx_tool.analysis import ps_adapter as A
    PS = "Microsoft-Windows-PowerShell"
    pwsh = s1(T(0), 95, 4242, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
    frags = [{"provider": PS, "event_id": 4104, "timestamp": T(1, i), "computer": "HOST-A.example",
              "channel": "Microsoft-Windows-PowerShell/Operational", "source_file": "C:\\case\\PS.evtx",
              "record_id": 5000 + i, "event_record_id": 5000 + i, "process_id": 4242,
              "event_data": {"MessageNumber": str(i + 1), "MessageTotal": "3", "ScriptBlockText": f"part{i + 1};",
                             "ScriptBlockId": "{11111111-2222-3333-4444-555555555555}", "Path": ""}}
             for i in range(3)]
    classic = [{"provider": "PowerShell", "event_id": e_, "timestamp": T(0, 30 + k), "computer": "HOST-A.example",
                "channel": "Windows PowerShell", "source_file": "C:\\case\\WPS.evtx", "record_id": 6000 + k,
                "event_record_id": 6000 + k, "process_id": 4242,
                "event_data": {"Data": {"#text": ["Available", "None",
                                                  "\tHostId=aaaa-bbbb\r\n\tHostApplication=powershell.exe\r\n"]}}}
               for k, e_ in enumerate((400, 403))]
    idx = P.build([pwsh])
    secs = A.ps_sections(idx, frags + classic)
    npw = node(idx, "HOST-A.example", 95)
    got = secs.get(npw.ref)
    check("PowerShell-only events fill the PowerShell section (no Sysmon needed for it)",
          got is not None and len(got.events) == 5, got and len(got.events))
    check("a 3-part 4104 block keeps three fragment refs", got and len(got.blocks) == 1
          and len(got.blocks[0].fragment_refs) == 3 and got.blocks[0].text == "part1;part2;part3;", got and got.blocks)
    check("400 / 403 pair seen as one engine session", got and got.sessions == 1, got and got.sessions)
    copies = [dict(f, source_file="C:\\case\\PS - Copy.evtx") for f in frags]
    secs2 = A.ps_sections(idx, frags + copies)
    g2 = secs2.get(npw.ref)
    check("a copied PowerShell log: events once, fragments once, text once (FH-15)",
          g2 and len(g2.events) == 3 and len(g2.blocks[0].fragment_refs) == 3
          and g2.blocks[0].text == "part1;part2;part3;", g2 and (len(g2.events), g2.blocks[0].text))

    ok = sum(1 for _, c_ in CHECKS if c_)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
