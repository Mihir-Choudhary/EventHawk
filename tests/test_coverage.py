"""Data coverage: what each 2.0 view can see in the loaded logs (2.0 plan, Task 1).

Five synthetic datasets -- (a) full Sysmon plus Security / System / TaskScheduler,
(b) Security 4688 only, (c) no usable source, (d) Sysmon 1 only, (e) two hosts,
Sysmon on one -- each checked for the state and the exact note text of the
Process Dossier, Network Provenance and Persistence views.  Also: Sysmon is
recognised by provider only; empty and absent 4688 command lines; the
Juggernaut aggregate gives the same coverage as the events; host spellings;
blank computers; empty / failed files; copies; non-overlapping ranges; and no
note claims completeness or blames a Sysmon configuration.  Synthetic data only.

Run: python tests/test_coverage.py
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


SYS = "Microsoft-Windows-Sysmon"
SEC = "Microsoft-Windows-Security-Auditing"
SCM = "Service Control Manager"
TS = "Microsoft-Windows-TaskScheduler"
N = [0]


def ev(prov, eid, host="HOST-A.example", ts="2026-01-05T10:00:00.000000Z", src=None, **ed):
    N[0] += 1
    ch = {SYS: "Microsoft-Windows-Sysmon/Operational", SEC: "Security", SCM: "System",
          TS: "Microsoft-Windows-TaskScheduler/Operational"}.get(prov, "Application")
    return {"provider": prov, "event_id": eid, "computer": host, "timestamp": ts, "channel": ch,
            "source_file": src or f"C:\\case\\{host}\\{ch.split('/')[0]}.evtx",
            "record_id": N[0], "event_record_id": N[0], "event_data": ed}


def t(minute):
    return f"2026-01-05T10:{minute:02d}:00.000000Z"


def full_set(host="HOST-A.example"):
    return ([ev(SYS, 1, host, t(1), Image="a.exe", CommandLine="a.exe x"),
             ev(SYS, 3, host, t(2)), ev(SYS, 22, host, t(2)), ev(SYS, 7, host, t(3)),
             ev(SYS, 11, host, t(4)), ev(SYS, 12, host, t(5)), ev(SYS, 6, host, t(5)),
             ev(SYS, 19, host, t(6)), ev(SEC, 4688, host, t(1), CommandLine="a.exe x"),
             ev(SEC, 4698, host, t(7)), ev(SEC, 4624, host, t(0)), ev(SCM, 7045, host, t(8)),
             ev(TS, 106, host, t(7))])


def jm_aggregate(events):
    """What the Juggernaut aggregate query returns, computed here independently:
    rows (provider, event_id, computer, file_key, raw, unique, min_ts, max_ts) with
    file_key = source_file only for a blank computer, the timestamps in Juggernaut's
    "YYYY-MM-DD HH:MM:SS.ffffff" form; cmdline rows (computer, file_key, total, missing)."""
    g, cm = {}, {}
    for e in events:
        comp = e["computer"]
        fk = e["source_file"] if not comp.strip() else ""
        k = (e["provider"], e["event_id"], comp, fk)
        ts = e["timestamp"].replace("T", " ").rstrip("Z")
        r = g.setdefault(k, [0, set(), ts, ts])
        r[0] += 1
        r[1].add((comp.lower(), e["channel"].lower(), str(e["event_id"]), e["timestamp"], str(e["event_record_id"])))
        r[2], r[3] = min(r[2], ts), max(r[3], ts)
        if e["provider"] == SEC and e["event_id"] == 4688:
            c = cm.setdefault((comp, fk), [0, 0])
            c[0] += 1
            c[1] += 0 if str(e["event_data"].get("CommandLine") or "").strip() else 1
    rows = [(p, i, c, f, r[0], len(r[1]), r[2], r[3]) for (p, i, c, f), r in g.items()]
    return rows, [(c, f, t_, m) for (c, f), (t_, m) in cm.items()]


def main():
    from evtx_tool.analysis import coverage as C
    from evtx_tool.analysis.coverage_text import note, ALWAYS_PERSISTENCE

    def cov(events, inventory=None):
        return C.Coverage.from_events(events, inventory or C.Inventory([]))

    print("(a) full Sysmon + Security + System + TaskScheduler")
    a = cov(full_set())
    n = C.need(a, "process", "overall")
    check("process: Full", n.state is C.State.FULL, n)
    check("process note says observed, not complete",
          note("process", "overall", n) == "Data coverage: the event types this view uses were observed "
                                           "in the loaded logs.", note("process", "overall", n))
    check("network: Full", C.need(a, "network", "overall").state is C.State.FULL)
    check("persistence services: Full", C.need(a, "persistence", "services").state is C.State.FULL)
    check("persistence tasks: Full", C.need(a, "persistence", "tasks").state is C.State.FULL)
    check("dossier section dns: Full", C.need(a, "process", "dns").state is C.State.FULL)
    check("dossier section pipes (no 17/18): Unavailable",
          C.need(a, "process", "pipes").state is C.State.UNAVAILABLE)
    check("P3 text for pipes", note("process", "pipes", C.need(a, "process", "pipes"))
          == "Needs Sysmon Event ID 17 or 18, not in the loaded logs.",
          note("process", "pipes", C.need(a, "process", "pipes")))

    print("(b) Security 4688 only, with command lines")
    b = cov([ev(SEC, 4688, ts=t(1), CommandLine="x.exe /q"), ev(SEC, 4688, ts=t(2), CommandLine="y.exe")])
    n = C.need(b, "process", "overall")
    check("process: Partial", n.state is C.State.PARTIAL, n)
    P1 = ("No Sysmon events were found in the loaded logs. This view normally uses Sysmon for file, registry, "
          "network, DLL and injection activity. Process starts are shown from Security 4688 instead, so this "
          "picture is incomplete: no hashes, no activity sections, and parent links are less reliable. If Sysmon "
          "logs exist for these machines, add them and parse again.")
    check("P1 text", note("process", "overall", n) == P1, note("process", "overall", n))
    N1 = ("Network Provenance needs Sysmon Event ID 3 (network connection) and 22 (DNS query). No Sysmon events "
          "were found in the loaded logs, so this view cannot be used. Sysmon is not enabled on Windows by "
          "default. If you have Sysmon logs for these machines, add them and parse again.")
    n = C.need(b, "network", "overall")
    check("network: Unavailable", n.state is C.State.UNAVAILABLE)
    check("N1 text", note("network", "overall", n) == N1, note("network", "overall", n))
    n = C.need(b, "persistence", "autostart")
    check("autostart: Unavailable", n.state is C.State.UNAVAILABLE)
    check("S1 autostart text", note("persistence", "autostart", n)
          == "Run keys and other autostart registry entries: needs Sysmon Event ID 12, 13 or 14, not in the "
             "loaded logs, so this list may miss them.", note("persistence", "autostart", n))
    check("always-line for Persistence", ALWAYS_PERSISTENCE.startswith("The logs show changes inside the period"))

    print("4688 without command lines (empty and absent)")
    b2 = cov([ev(SEC, 4688, ts=t(1), CommandLine=""), ev(SEC, 4688, ts=t(2))])
    n = C.need(b2, "process", "overall")
    check("cmdline missing flagged", n.cmdline_missing, n)
    P2 = ("Security 4688 events here carry no command line. Recording it is a separate Windows audit setting "
          "(Include command line in process creation events), so command lines are Unavailable, not empty.")
    check("P1 then P2", note("process", "overall", n) == P1 + "\n" + P2, note("process", "overall", n))
    check("command lines present: no P2", not C.need(b, "process", "overall").cmdline_missing)

    print("(c) no usable source")
    c = cov([ev("Microsoft-Windows-Something", 7036)])
    n = C.need(c, "process", "overall")
    check("process: Unavailable", n.state is C.State.UNAVAILABLE)
    check("P5 text", note("process", "overall", n).startswith("No process start events (Sysmon 1 or Security "
                                                            "4688) were found in the loaded logs"))
    check("network: Unavailable", C.need(c, "network", "overall").state is C.State.UNAVAILABLE)
    check("tasks: Unavailable", C.need(c, "persistence", "tasks").state is C.State.UNAVAILABLE)

    print("(d) Sysmon 1 only")
    d = cov([ev(SYS, 1, ts=t(1))])
    check("process overall: Full (starts from Sysmon)", C.need(d, "process", "overall").state is C.State.FULL)
    for sec, ids in (("network", "3"), ("dns", "22"), ("images", "7"), ("files", "2, 9, 11, 15, 23 or 26")):
        n = C.need(d, "process", sec)
        check(f"section {sec}: Unavailable with its line", n.state is C.State.UNAVAILABLE
              and note("process", sec, n) == f"Needs Sysmon Event ID {ids}, not in the loaded logs.",
              note("process", sec, n))
    n = C.need(d, "network", "overall")
    check("network with Sysmon but no 3/22: Unavailable", n.state is C.State.UNAVAILABLE)
    check("N1 variant names no configuration", note("network", "overall", n)
          == "Sysmon events were found, but none of type 3 or 22 in the loaded logs, so this view cannot be used.",
          note("network", "overall", n))
    d3 = cov([ev(SYS, 3, ts=t(1))])
    n = C.need(d3, "network", "overall")
    check("Sysmon 3 only: Partial, N2", n.state is C.State.PARTIAL and note("network", "overall", n)
          == "No DNS query events (Sysmon 22) in the loaded logs: domain columns and both DNS-based filters are "
             "Unavailable. This is not evidence that no lookups happened.", note("network", "overall", n))
    d22 = cov([ev(SYS, 22, ts=t(1))])
    n = C.need(d22, "network", "overall")
    check("Sysmon 22 only: Partial, N3", n.state is C.State.PARTIAL and note("network", "overall", n)
          == "No network connection events (Sysmon 3) in the loaded logs: connection columns and 'Resolved, no "
             "observed connection' are Unavailable.", note("network", "overall", n))

    print("(e) two hosts, Sysmon on one")
    e = cov(full_set("HOST-A.example") + [ev(SEC, 4688, "HOST-B.example", t(3), CommandLine="z.exe")])
    n = C.need(e, "process", "overall")
    check("process: Partial", n.state is C.State.PARTIAL, n)
    check("per host: A full, B partial",
          n.per_host.get("HOST-A.example") is C.State.FULL and n.per_host.get("HOST-B.example") is C.State.PARTIAL,
          n.per_host)
    check("P4 text names the limited host", note("process", "overall", n).startswith(
        "Sysmon events were found for some hosts only") and "HOST-B.example" in note("process", "overall", n),
          note("process", "overall", n))
    n = C.need(e, "network", "overall")
    check("network: Partial per host", n.state is C.State.PARTIAL and n.per_host.get("HOST-B.example")
          is C.State.UNAVAILABLE, n.per_host)

    print("provider, hosts, copies, files, ranges")
    fake = cov([ev(SEC, 1, ts=t(1), ProcessGuid="{x}"), ev("Microsoft-Windows-Kernel-General", 22, ts=t(1))])
    check("event ID 1 / 22 from other providers is not Sysmon", not fake.has(SYS, 1) and not fake.has(SYS, 22)
          and C.need(fake, "process", "overall").state is C.State.UNAVAILABLE)
    hs = cov([ev(SYS, 1, "HOST-A", t(1)), ev(SYS, 1, "host-a.", t(2)), ev(SYS, 1, "Host-A", t(3))])
    check("HOST-A / host-a. / Host-A are one host", len(hs.hosts()) == 1, hs.hosts())
    bl = cov([ev(SYS, 1, "", t(1), src="C:\\x\\one.evtx"), ev(SYS, 1, "", t(1), src="C:\\y\\two.evtx")])
    check("blank computers in two files are two hosts", len(bl.hosts()) == 2, bl.hosts())
    one = ev(SYS, 1, ts=t(1))
    copy = dict(one, source_file="C:\\case\\HOST-A.example\\Sysmon - Copy.evtx")
    cp = cov([one, copy])
    check("a copy doubles raw rows, not records", cp.raw_count(SYS, 1) == 2 and cp.unique_count(SYS, 1) == 1,
          (cp.raw_count(SYS, 1), cp.unique_count(SYS, 1)))
    inv = C.Inventory([C.FileOutcome("C:\\case\\empty.evtx", 69632, 0, 0, False, None),
                       C.FileOutcome("C:\\case\\bad.evtx", 4096, 0, 0, False, "not an EVTX file"),
                       C.FileOutcome("C:\\case\\Sysmon.evtx", 1 << 20, 1, 0, False, None)])
    fi = cov([one], inv)
    check("empty file listed", [f.path for f in fi.empty_files()] == ["C:\\case\\empty.evtx"])
    check("failed file listed", [f.path for f in fi.failed_files()] == ["C:\\case\\bad.evtx"])
    gap = cov([ev(SYS, 3, ts="2026-01-05T10:30:00Z"), ev(SYS, 3, ts="2026-01-05T11:00:00Z"),
               ev(SYS, 22, ts="2026-01-05T12:00:00Z"), ev(SYS, 22, ts="2026-01-05T13:00:00Z")])
    h = gap.hosts()[0]
    check("spans kept per source, not unioned",
          gap.span(SYS, 3, h)[1].startswith("2026-01-05T11:00") and gap.span(SYS, 22, h)[0].startswith(
              "2026-01-05T12:00"), (gap.span(SYS, 3, h), gap.span(SYS, 22, h)))
    ranges, gaps = gap.overlap([(SYS, 3), (SYS, 22)], h)
    check("no overlap between 3 and 22", ranges == [], ranges)
    n = C.need(gap, "network", "overall")
    check("network without overlap: Partial with the overlap note", n.state is C.State.PARTIAL
          and "do not overlap in time" in note("network", "overall", n), note("network", "overall", n))
    check("'no observed' filters Unavailable without overlap", C.need(gap, "network", "no_observed").state
          is C.State.UNAVAILABLE)
    check("'no observed' filters Full with overlap", C.need(a, "network", "no_observed").state is C.State.FULL)

    print("Juggernaut aggregate equals the events")
    evs = full_set() + [ev(SEC, 4688, "HOST-B.example", t(3), CommandLine=""), copy]
    rows, cmd = jm_aggregate(evs)
    j = C.Coverage.from_rows(rows, cmd, C.Inventory([]))
    nrm = cov(evs)
    same = (nrm.hosts() == j.hosts() and all(
        nrm.has(p, i, hh) == j.has(p, i, hh) and nrm.span(p, i, hh) == j.span(p, i, hh)
        and nrm.unique_count(p, i, hh) == j.unique_count(p, i, hh)
        for hh in nrm.hosts() for p, i in nrm.keys()))
    check("from_rows == from_events (hosts, has, span, counts)", same, (nrm.hosts(), j.hosts()))
    check("cmdline missing per host survives the aggregate",
          C.need(j, "process", "overall").cmdline_missing == C.need(nrm, "process", "overall").cmdline_missing)

    print("review findings")
    split = cov([ev(SYS, 3, "HOST-A.example", t(1)), ev(SYS, 22, "HOST-B.example", t(1))])
    n = C.need(split, "network", "overall")
    check("3 on one host, 22 on another: Partial, and the sentence says no host has both (FH-14)",
          n.state is C.State.PARTIAL and note("network", "overall", n) != "Data coverage: the event types this view "
          "uses were observed in the loaded logs." and "HOST-A.example" in note("network", "overall", n),
          note("network", "overall", n))
    s13 = cov([ev(SYS, 13, ts=t(1), TargetObject="HKLM\\System\\CurrentControlSet\\Services\\x\\ImagePath")])
    check("Sysmon registry events only: services Partial, not 'not covered' (live audit)",
          C.need(s13, "persistence", "services").state is C.State.PARTIAL)
    from evtx_tool.analysis.coverage_text import inventory_lines
    bad_inv = C.Inventory([C.FileOutcome("C:\\case\\bad.evtx", 10, 0, 0, False, "not an EVTX file"),
                           C.FileOutcome("C:\\case\\cut.evtx", 10, 5, 3, True, None),
                           C.FileOutcome("[storage]", 0, 0, 7, False, "rows lost writing shards")])
    il = inventory_lines(cov([ev(SYS, 1, ts=t(1))], bad_inv))
    check("failed, cut and skipped inputs are stated (FH-06)",
          any("bad.evtx" in x and "could not be read" in x for x in il) and any("cut.evtx" in x for x in il)
          and any("lost" in x for x in il), il)
    from evtx_tool.analysis.coverage import inventory_from_jm_stats
    jinv = inventory_from_jm_stats({"__shard_write_loss__": {"rows_lost_to_write_failure": 7}})
    check("Juggernaut shard-write loss reaches the inventory (FH-06)", any(f.skipped == 7 for f in jinv.files), jinv)

    print("wording rules")
    texts = []
    for ds in (a, b, b2, c, d, d3, d22, e, gap):
        for feat, secs in C.SECTIONS.items():
            for s in secs:
                texts.append(note(feat, s, C.need(ds, feat, s)))
    check("no note claims completeness", not any(re.search(r"\bcomplete\b", x, re.I) for x in texts),
          [x for x in texts if re.search(r"\bcomplete\b", x, re.I)][:2])
    check("no note blames a Sysmon configuration", not any("configuration" in x.lower() for x in texts))
    check("every note is non-empty plain text", all(x and "<" not in x for x in texts))

    ok = sum(1 for _, c_ in CHECKS if c_)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
