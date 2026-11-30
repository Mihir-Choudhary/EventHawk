"""One evidence reference for events, processes, IOCs, chains, sessions and items (2.0 plan, Task 3).

A reference must point at exactly one piece of evidence and survive copies of
a log and same-named files: the event key is the record identity plus a digest
of its content, so a copy matches and a different record with the same
identity does not.  Every kind round-trips through JSON and resolves to
loaded / not-loaded / ambiguous / unresolved, never raising.  Synthetic data.

Run: python tests/test_evidence_ref.py
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(rid, src="C:\\case\\HOST-A\\Security.evtx", host="HOST-A.example", eid=4624, ts="2026-01-05T10:00:00.000000Z",
       **ed):
    return {"record_id": rid, "event_record_id": rid, "computer": host, "channel": "Security", "event_id": eid,
            "timestamp": ts, "provider": "Microsoft-Windows-Security-Auditing", "source_file": src,
            "event_data": ed or {"TargetUserName": "user1"}, "description": "An account logged on"}


def main() -> int:
    from evtx_tool.core import evidence_ref as R

    a = ev(5)
    copy = dict(a, source_file="C:\\case\\HOST-A\\Security - Copy.evtx", record_id=1)   # an excerpt copy
    other_dir = ev(5, src="C:\\other\\HOST-A\\Security.evtx", ts="2026-02-01T09:00:00.000000Z")
    variant = ev(5, TargetUserName="user2")            # same identity, different content
    ra = R.ref_for_event(a)
    check("an event ref is kind 'event'", ra.kind == "event", ra)
    check("a copy of the log gives the same ref", R.ref_for_event(copy) == ra)
    check("a same-named file elsewhere with a different record: another ref", R.ref_for_event(other_dir) != ra)
    check("same identity, different content: another ref", R.ref_for_event(variant) != ra)
    check("Juggernaut's time form gives the same ref as Normal mode's",
          R.ref_for_event(dict(a, timestamp="2026-01-05 10:00:00.000000")) == ra)
    lv2 = dict(a, level=2)
    lv4 = dict(a, level=4)
    check("same identity and payload, a different System field (Level): different refs (FH-02)",
          R.ref_for_event(lv2) != R.ref_for_event(lv4))
    check("Juggernaut's filled-in defaults are not differences: task / opcode / version None vs 0, keywords None vs ''",
          R.ref_for_event(dict(lv4, task=None, opcode=None, version=None, keywords=None))
          == R.ref_for_event(dict(lv4, task=0, opcode=0, version=0, keywords="")))
    rv = R.resolve(R.ref_for_event(lv2), R.ResolveContext(events=[lv2, lv4]))
    check("resolving the Level-2 record finds it alone", rv.state == "loaded" and rv.matches == [lv2], rv)

    ctx = R.ResolveContext(events=[a, copy, other_dir, variant])
    res = R.resolve(ra, ctx)
    check("resolves loaded, with its copy listed", res.state == "loaded" and len(res.matches) == 2
          and {m["source_file"] for m in res.matches} == {a["source_file"], copy["source_file"]}, res)
    rv = R.resolve(R.ref_for_event(variant), ctx)
    check("the variant resolves to itself only", rv.state == "loaded" and rv.matches == [variant], rv)
    gone = R.resolve(R.ref_for_event(ev(99)), ctx)
    check("an event not loaded: not-loaded", gone.state == "not-loaded" and gone.matches == [], gone)

    tmp = tempfile.mkdtemp(prefix="evref_")
    try:
        f1 = os.path.join(tmp, "Security.evtx")
        with open(f1, "wb") as fh:
            fh.write(b"ElfFile\x00" + b"\x01" * 5000)
        hdr_only = dict(ev(None, src=f1), record_id=7, event_record_id=None)
        check("no XML record ID but a header number: an event ref (record_identity's fallback)",
              R.ref_for_event(hdr_only).kind == "event")
        noid2 = dict(hdr_only, record_id=None)
        rf2 = R.ref_for_event(noid2, file_digest=R.file_digest(f1))
        check("no record number at all: kind 'event-file'", rf2.kind == "event-file", rf2)
        # Found exactly by file, content, time, Event ID, channel and host
        # (VAL4-09: it could never resolve); never guessed: a record with the
        # same data at another time is not it, and a ref saved before those
        # parts were kept (3 parts) stays unresolved.
        other = dict(noid2, timestamp="2026-02-02T00:00:00.000000Z")
        res2 = R.resolve(rf2, R.ResolveContext(events=[other, noid2]))
        check("... and it resolves to exactly that record", res2.state == "loaded" and res2.matches == [noid2],
              res2.state)
        check("... not to a record with the same data at another time",
              R.resolve(rf2, R.ResolveContext(events=[other])).state == "not-loaded")
        old = R.EvidenceRef("event-file", rf2.key[:3])
        check("an event-file ref saved before (3 parts) stays unresolved, never guessed",
              R.resolve(old, R.ResolveContext(events=[noid2])).state == "unresolved")
        check("and still loads from a saved case", R.EvidenceRef.from_json(old.to_json()) == old)
        f2 = os.path.join(tmp, "b", "Security.evtx")
        os.makedirs(os.path.dirname(f2))
        with open(f2, "wb") as fh:
            fh.write(b"ElfFile\x00" + b"\x02" * 5000)        # same name, same size, other content
        check("same name and size, other content: other digest", R.file_digest(f1) != R.file_digest(f2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("processes, sessions, network rows, chains, IOCs")
    p1 = R.ref_for_process("HOST-A.example", guid="{ABCDEF01-0000-0000-0000-000000000001}")
    p2 = R.ref_for_process("host-a.example.", guid="abcdef01-0000-0000-0000-000000000001")
    check("GUID braces / case and host spelling do not matter", p1 == p2 and p1.kind == "process", (p1, p2))
    pn = R.ref_for_process("HOST-A", guid="{00000000-0000-0000-0000-000000000000}")
    check("the null GUID gives no process ref", pn is None)
    pi = R.ref_for_process("HOST-A", guid="{00000000-0000-0000-0000-000000000000}", pid=4321,
                           start="2026-01-05T10:00:00Z", start_ref=ra)
    check("null GUID with PID and start: an inferred process ref", pi is not None and pi.kind == "process-inferred")
    s1 = R.ref_for_session("HOST-A", "0x3E7", ra)
    s2 = R.ref_for_session("HOST-A", "0x3e7", ra)
    check("LogonId 0x3E7 == 0x3e7", s1 == s2)
    q1, q2, c1 = R.ref_for_event(ev(10, eid=22)), R.ref_for_event(ev(11, eid=22)), R.ref_for_event(ev(12, eid=3))
    n1 = R.ref_for_netrow("HOST-A", p1, q1, c1, 300)
    check("two lookups of one domain: two network rows", n1 != R.ref_for_netrow("HOST-A", p1, q2, c1, 300))
    check("one pair at window 300 and 600: two network rows", n1 != R.ref_for_netrow("HOST-A", p1, q1, c1, 600))
    ch1 = R.ref_for_chain("Rule X", [ra, q1, c1])
    check("a chain ref does not depend on member order", ch1 == R.ref_for_chain("Rule X", [c1, ra, q1]))
    io = R.ref_for_ioc("ipv4", "192.0.2.10")
    pe = R.ref_for_persistence("HOST-A", "tasks", ("\\Folder\\Task",))

    print("JSON")
    for r in (ra, rf2, p1, pi, io, ch1, s1, pe, n1):
        back = R.EvidenceRef.from_json(r.to_json())
        check(f"{r.kind}: JSON round trip", back == r and hash(back) == hash(r), (r.to_json(), back))
    for bad in ([], ["event"], ["x", 1], "event", ["process", "h"], None, ["chain", "r", "notalist"]):
        try:
            R.EvidenceRef.from_json(bad)
            check(f"from_json rejects {bad!r}", False)
        except ValueError:
            check(f"from_json rejects {bad!r}", True)

    print("resolution of other kinds")
    check("no resolver registered: unresolved, no exception", R.resolve(io, ctx).state == "unresolved")
    R.register_resolver("ioc", lambda ref, c: R.Resolved("loaded", {"value": ref.key[1]}, []))
    check("a registered resolver is used", R.resolve(io, ctx).state == "loaded")

    def boom(ref, c):
        raise RuntimeError("resolver bug")
    R.register_resolver("session", boom)
    check("a failing resolver gives unresolved, not an exception", R.resolve(s1, ctx).state == "unresolved")

    print("snapshots")
    sn = R.snapshot("event", a)
    check("event snapshot: time, host, event id, provider, file name, description",
          sn == {"time": a["timestamp"], "host": "HOST-A.example", "event_id": 4624,
                 "provider": "Microsoft-Windows-Security-Auditing", "file": "Security.evtx",
                 "description": "An account logged on"}, sn)
    sp = R.snapshot("process", {"image": "C:\\x\\a.exe", "pid": 4321, "start": "2026-01-05T10:00:00Z",
                                "host": "HOST-A", "extra": "dropped"})
    check("process snapshot keeps its own fields only", sp == {"image": "C:\\x\\a.exe", "pid": 4321,
                                                               "start": "2026-01-05T10:00:00Z", "host": "HOST-A"}, sp)
    check("snapshot of an unknown kind or a missing object never raises",
          R.snapshot("nonsense", None) == {} and R.snapshot("session", None) == {})

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
