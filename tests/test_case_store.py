"""Case file: notes on evidence, saved atomically, re-attached on load (2.0 plan, Task 5).

Save and load round-trip; the write is atomic (a failed replace leaves the old
file and no temporary file); EVTX destinations are refused by name and by
content; a read-only destination fails visibly; an older save never lands
after a newer one; damaged, newer and invalid files give a readable error;
notes re-attach to copies and excerpts, stay when their event is not loaded,
pick the right one of two same-named files, follow a process-inferred ref to
its Sysmon process once Sysmon is loaded, and attach the same in Normal mode
and Juggernaut.  Synthetic data only.

Run: python tests/test_case_store.py
"""
import json
import os
import shutil
import stat
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(rid, src="C:\\case\\HOST-A\\Security.evtx", ts="2026-01-05T10:00:00.000000Z", **ed):
    return {"record_id": rid, "event_record_id": rid, "computer": "HOST-A.example", "channel": "Security",
            "event_id": 4624, "timestamp": ts, "provider": "Microsoft-Windows-Security-Auditing", "source_file": src,
            "level": 4, "event_data": ed or {"TargetUserName": f"user{rid}"}}


def main() -> int:
    from evtx_tool.case import model as M, store as S, attach as A
    from evtx_tool.core import evidence_ref as R

    tmp = tempfile.mkdtemp(prefix="case_")
    try:
        e1, e2 = ev(1), ev(2)
        case = M.Case.new("Case 1", analyst="Analyst A")
        n1 = case.add_note(R.ref_for_event(e1), R.snapshot("event", e1), text="first <b>note</b>", tags=["suspicious"])
        n2 = case.add_note(R.ref_for_event(e2), R.snapshot("event", e2), text="")
        case.summary, case.conclusions = "Summary text", "Conclusions =cmd|' /C x'!A0"
        p = os.path.join(tmp, "case.ehcase")
        S.save(case, p, revision=1)
        back = S.load(p)
        check("save then load is equal", back.to_dict() == case.to_dict())
        check("notes keep refs, text, tags and times", back.notes[0].ref == n1.ref and back.notes[0].text
              == "first <b>note</b>" and back.notes[0].tags == ["suspicious"] and back.notes[0].created)
        check("schema version stored", json.load(open(p, encoding="utf-8"))["schema_version"] == M.SCHEMA_VERSION)

        print("atomic write, refusals, failures")
        before = open(p, "rb").read()
        case.summary = "changed"
        with mock.patch("os.replace", side_effect=OSError("disk full")):
            try:
                S.save(case, p, revision=2)
                check("a failed replace raises", False)
            except S.CaseFileError:
                check("a failed replace raises CaseFileError", True)
        check("... the old file is intact", open(p, "rb").read() == before)
        check("... and no temporary file is left", sorted(os.listdir(tmp)) == ["case.ehcase"], os.listdir(tmp))
        for name, content in (("evidence.evtx", None), ("looks.json", b"ElfFile\x00" + b"\0" * 100)):
            q = os.path.join(tmp, name)
            if content is not None:
                with open(q, "wb") as fh:
                    fh.write(content)
            try:
                S.save(case, q, revision=3)
                check(f"refuses {name}", False)
            except S.CaseFileError:
                check(f"refuses {name} (EVTX by {'name' if content is None else 'content'})", True)
        if content is not None:
            check("the EVTX-looking file is untouched", open(os.path.join(tmp, "looks.json"), "rb").read() == content)
        ro = os.path.join(tmp, "ro")
        os.makedirs(ro)
        rof = os.path.join(ro, "case.ehcase")
        with open(rof, "w") as fh:
            fh.write("{}")
        os.chmod(rof, stat.S_IREAD)
        msgs = []
        saver = S.CaseSaver(on_saved=lambda r: msgs.append(("saved", r)), on_failed=lambda m: msgs.append(("failed", m)))
        saver.save_now(case, rof, 5)
        os.chmod(rof, stat.S_IREAD | stat.S_IWRITE)
        check("read-only destination: save_failed with a message", msgs and msgs[0][0] == "failed" and msgs[0][1], msgs)
        check("... and the case in memory is unchanged", case.summary == "changed")
        msgs.clear()
        saver.save_now(case, p, 9)
        old = M.Case.from_dict(case.to_dict())
        old.summary = "older revision"
        saver.save_now(old, p, 7)                       # an older save finishing after a newer one
        check("an older revision never overwrites a newer one", S.load(p).summary == "changed"
              and msgs == [("saved", 9)], msgs)

        print("damaged and foreign files")
        cases = {"truncated JSON": '{"schema": "eventhawk-case", "schema_version": 1, "notes": [',
                 "a JSON list": "[1, 2, 3]",
                 "a newer schema": json.dumps(dict(case.to_dict(), schema_version=M.SCHEMA_VERSION + 1)),
                 "a note without ref": json.dumps(dict(case.to_dict(), notes=[{"id": "x", "text": "t"}])),
                 "not a case file": json.dumps({"hello": "world"}),
                 "a wrong type (inputs: 1) (FH-17)": json.dumps(dict(case.to_dict(), inputs=1)),
                 "aliases not a mapping": json.dumps(dict(case.to_dict(), aliases=[1, 2]))}
        for label, text in cases.items():
            q = os.path.join(tmp, "bad.ehcase")
            with open(q, "w", encoding="utf-8") as fh:
                fh.write(text)
            try:
                S.load(q)
                check(f"{label}: CaseFileError", False)
            except S.CaseFileError as exc:
                check(f"{label}: CaseFileError with a readable message", len(str(exc)) > 20, str(exc))
            except Exception as exc:                          # noqa: BLE001
                check(f"{label}: CaseFileError", False, repr(exc))

        print("re-attach")
        copy = dict(e1, source_file="C:\\case\\HOST-A\\Security - Copy.evtx", record_id=1)
        excerpt = dict(e1, source_file="C:\\elsewhere\\saved.evtx", record_id=77)     # header number differs
        res = A.attach(back, R.ResolveContext(events=[excerpt]))
        check("a note re-attaches to an excerpt of its log", res[n1.id].state == "loaded")
        res = A.attach(back, R.ResolveContext(events=[copy, e1]))
        check("... and to a copy, listed with its copy", len(res[n1.id].matches) == 2)
        check("a note whose event is not loaded: not-loaded", res[n2.id].state == "not-loaded")
        S.save(back, p, revision=20)
        check("... and it stays in the case after save/load", len(S.load(p).notes) == 2)
        same_a = ev(5, src="C:\\one\\Security.evtx", ts="2026-01-05T11:00:00.000000Z")
        same_b = ev(5, src="C:\\two\\Security.evtx", ts="2026-01-05T12:00:00.000000Z", TargetUserName="other")
        c2 = M.Case.new("two files")
        nb = c2.add_note(R.ref_for_event(same_b), R.snapshot("event", same_b), text="on b")
        res = A.attach(c2, R.ResolveContext(events=[same_a, same_b]))
        check("two same-named files: the note attaches to the right one",
              res[nb.id].state == "loaded" and res[nb.id].obj["source_file"] == "C:\\two\\Security.evtx")

        print("process-inferred note gains an alias when Sysmon is loaded")
        import test_process_index as TP
        from evtx_tool.analysis import process_index as P
        sec_start = TP.p4688(TP.T(50), 0xA00, 0x4, "C:\\a\\same.exe")
        idx1 = P.build([sec_start])
        inf = next(n for n in idx1.nodes.values() if not n.placeholder)
        c3 = M.Case.new("proc")
        nn = c3.add_note(inf.ref, R.snapshot("process", {"image": inf.image, "pid": inf.pid, "start": inf.start,
                                                         "host": inf.host}), text="this process")
        r1 = A.attach(c3, R.ResolveContext(events=[sec_start], extra={"process_index": idx1}))
        check("resolves to the 4688 process", r1[nn.id].state == "loaded")
        sy = TP.s1(TP.T(50), 60, 0xA00, "C:\\a\\same.exe")
        idx2 = P.build([sec_start, sy])
        r2 = A.attach(c3, R.ResolveContext(events=[sec_start, sy], extra={"process_index": idx2}))
        check("after adding Sysmon: still resolves, now to the Sysmon process", r2[nn.id].state == "loaded"
              and r2[nn.id].obj.ref.kind == "process", r2[nn.id])
        check("... and the case records the alias", c3.aliases.get(R._sort_key(inf.ref)) is not None, c3.aliases)

        print("Normal and Juggernaut attach alike")
        import test_system_activity_gui as G
        jdir = os.path.join(tmp, "jm")
        os.makedirs(jdir)
        G.write_jm([e1, copy, same_a, same_b], jdir)
        c4 = M.Case.new("parity")
        for e in (e1, e2, same_b):
            c4.add_note(R.ref_for_event(e), R.snapshot("event", e))
        rn = A.attach(c4, R.ResolveContext(events=[e1, copy, same_a, same_b]))
        rj = A.attach(c4, R.ResolveContext(extra={"parquet_dir": jdir}))
        check("same states in both modes", {k: v.state for k, v in rn.items()} == {k: v.state for k, v in rj.items()},
              ({k: v.state for k, v in rn.items()}, {k: v.state for k, v in rj.items()}))
        check("same match counts in both modes", {k: len(v.matches) for k, v in rn.items()}
              == {k: len(v.matches) for k, v in rj.items()})
        print("IOC, chain and session notes resolve (they read 'unresolved' for ever before)")
        c5 = M.Case.new("kinds")
        ni = c5.add_note(R.ref_for_ioc("ipv4", "192.0.2.10"), {})
        nc = c5.add_note(R.ref_for_chain("Rule X", [R.ref_for_event(e1), R.ref_for_event(same_b)]), {})
        nc2 = c5.add_note(R.ref_for_chain("Rule Y", [R.ref_for_event(e1), R.ref_for_event(e2)]), {})
        ns = c5.add_note(R.ref_for_session("HOST-A.example", "0x1", R.ref_for_event(same_b)), {})
        iocs = {"ipv4": [{"value": "192.0.2.10", "count": 2}]}
        for label, ctx in (("Normal", R.ResolveContext(events=[e1, copy, same_a, same_b], extra={"iocs": iocs})),
                           ("Juggernaut", R.ResolveContext(extra={"parquet_dir": jdir, "iocs": iocs}))):
            r = A.attach(c5, ctx)
            check(f"{label}: an IOC note in the extracted IOCs is loaded", r[ni.id].state == "loaded")
            check(f"{label}: a chain whose members are all loaded is loaded", r[nc.id].state == "loaded")
            check(f"{label}: a chain with a member not loaded is not loaded", r[nc2.id].state == "not-loaded")
            check(f"{label}: a session whose logon event is loaded is loaded", r[ns.id].state == "loaded")
        r = A.attach(c5, R.ResolveContext(events=[e1]))
        check("IOCs not extracted: the IOC note is unresolved, not 'not loaded'", r[ni.id].state == "unresolved")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
