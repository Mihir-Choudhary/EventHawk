"""Network Provenance: DNS query to connection to process (2.0 plan, Task 12).

QueryResults parsing (CNAMEs, IPv4, IPv4-mapped and plain IPv6, unknown
tokens kept); a query and later outbound connections to an answered address
inside the window link (300 s at exactly 300 s yes, 300.001 s no, but yes at
600); a connection before the lookup never links; an inbound connection is
listed, never linked; IPv4-mapped and plain forms match; copies give no extra
rows; outside the overlap of the Sysmon 3 and 22 ranges the "no observed"
filters are Unavailable; one IP answered for two names gives two links; an
answer from another process is a separate weaker row; Sysmon 3 or 22 alone
mark the other side Unavailable; failed lookups filter; hostile names kept;
per-host spans.  Synthetic data only.

Run: python tests/test_net_provenance.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_process_index as TP   # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def T(s, us=0):
    return f"2026-01-05T10:{s // 60:02d}:{s % 60:02d}.{us:06d}Z"


def q(ts, guid, pid, name, results, status="0", host="HOST-A.example"):
    return TP.act(22, ts, guid, pid, host=host, QueryName=name, QueryResults=results, QueryStatus=status,
                  Image="C:\\x\\p.exe")


def c(ts, guid, pid, ip, port="443", initiated="true", host="HOST-A.example"):
    return TP.act(3, ts, guid, pid, host=host, DestinationIp=ip, DestinationPort=port, Protocol="tcp",
                  Initiated=initiated, SourceIp="10.0.0.5", SourcePort="50000", Image="C:\\x\\p.exe")


def main() -> int:
    from evtx_tool.analysis import net_provenance as N
    from evtx_tool.analysis import process_index as P
    from evtx_tool.analysis import coverage as C

    print("QueryResults")
    r = N.parse_query_results("type:  5 cdn.a.example;::ffff:192.0.2.1;192.0.2.2;")
    check("CNAME, mapped IPv4, plain IPv4", r.cnames == ["cdn.a.example"] and r.ips == ["192.0.2.1", "192.0.2.2"]
          and r.unknown == [], r)
    r6 = N.parse_query_results("2001:db8::1;")
    check("IPv6", r6.ips == ["2001:db8::1"], r6)
    check("empty string", N.parse_query_results("") == N.QR([], [], []))
    rg = N.parse_query_results("garbage;;")
    check("unknown tokens kept, not dropped", rg.unknown == ["garbage"], rg)

    print("matching")
    start = TP.s1(T(0), 1, 100, "C:\\x\\p.exe")
    other = TP.s1(T(0), 2, 200, "C:\\x\\o.exe")
    evs = [start, other,
           q(T(10), 1, 100, "a.example", "::ffff:192.0.2.1;"),
           c(T(11), 1, 100, "192.0.2.1"), c(T(20), 1, 100, "192.0.2.1"),
           c(T(310), 1, 100, "192.0.2.1", port="8443"),                    # exactly 300 s after
           c(T(310, 1000), 1, 100, "192.0.2.1", port="9443"),              # 300.001 s after
           c(T(5), 1, 100, "192.0.2.1", port="7443"),                      # before the lookup
           c(T(12), 1, 100, "192.0.2.1", port="6443", initiated="false"),  # inbound
           q(T(30), 1, 100, "b.example", "192.0.2.50;"), q(T(31), 1, 100, "c.example", "192.0.2.50;"),
           c(T(32), 1, 100, "192.0.2.50"),
           q(T(40), 2, 200, "d.example", "192.0.2.77;"), c(T(41), 1, 100, "192.0.2.77"),
           q(T(50), 1, 100, "fail.example", "", status="9003")]
    evs.append(dict(evs[3], source_file="C:\\case\\copy.evtx"))           # a copy
    idx = P.build(evs)
    res = N.build(idx, evs)
    a = [x for x in res.rows if x.domain == "a.example" and x.match.startswith("same-process")]
    ports = sorted({p for x in a for (_ip, p, _pr) in x.connections})
    check("one query, connections inside the window link (exactly 300 s included)",
          len(a) == 1 and ports == ["443", "8443"] and a[0].count == 3, (ports, a and a[0].count))
    check("300.001 s after is not linked at 300 s", "9443" not in ports)
    res600 = N.build(idx, evs, window_s=600)
    a6 = [x for x in res600.rows if x.domain == "a.example" and x.match.startswith("same-process")]
    check("... and is at 600 s", a6 and "9443" in {p for x in a6 for (_i, p, _r) in x.connections})
    check("a connection before the lookup never links", "7443" not in ports)
    inbound = [x for x in res.rows if x.match == "inbound"]
    check("an inbound connection is listed, never linked", len(inbound) == 1 and "6443" not in ports)
    check("copies give no extra rows or counts", a and a[0].count == 3)
    two = sorted(x.domain for x in res.rows if x.ip_hit == "192.0.2.50" and x.match.startswith("same-process"))
    check("one IP answered for two names: two links", two == ["b.example", "c.example"], two)
    oth = [x for x in res.rows if x.domain == "d.example"]
    check("another process's answer: a separate 'other-process' row, never same-process",
          any(x.match == "other-process" for x in oth) and not any(x.match.startswith("same") for x in oth),
          [x.match for x in oth])
    check("the match column reads as an association", all("returned" in x.match_text or x.match in
                                                           ("dns-only", "connection-only", "inbound")
                                                           for x in res.rows))
    fl = [x for x in res.rows if x.failed]
    check("failed lookups are flagged", [x.domain for x in fl] == ["fail.example"])
    check("delay from the lookup to the first connection", a and a[0].delay_s == 1.0, a and a[0].delay_s)

    print("coverage")
    sp = res.spans.get("host-a.example")
    check("per-host spans of 3 and 22, and their overlap", sp and sp["3"][0].startswith("2026-01-05T10:00:05")
          and sp["22"][1].startswith("2026-01-05T10:00:50") and sp["overlap"] is not None, sp)
    gap_evs = [start, q(T(10), 1, 100, "x.example", "192.0.2.9;"), c(T(400), 1, 100, "192.0.2.200")]
    gres = N.build(P.build(gap_evs), gap_evs)
    lone = [x for x in gres.rows if x.match in ("dns-only", "connection-only")]
    check("outside the overlap the 'no observed' filters are Unavailable",
          lone and all(x.no_observed == "Unavailable" for x in lone), [(x.match, x.no_observed) for x in lone])
    only3 = [start, c(T(11), 1, 100, "192.0.2.1")]
    cov3 = C.Coverage.from_events(only3)
    r3 = N.build(P.build(only3), only3, coverage=cov3)
    check("Sysmon 3 only: DNS columns Unavailable", all(x.domain == "Unavailable" for x in r3.rows)
          and r3.coverage.state is C.State.PARTIAL)
    only22 = [start, q(T(10), 1, 100, "a.example", "192.0.2.1;")]
    r22 = N.build(P.build(only22), only22, coverage=C.Coverage.from_events(only22))
    check("Sysmon 22 only: connection columns Unavailable", all(x.connections_text == "Unavailable"
                                                                for x in r22.rows))
    hostile = [start, q(T(10), 1, 100, "<script>.example", "=1+1;")]
    rh = N.build(P.build(hostile), hostile)
    check("hostile domain and answer kept literally", rh.rows and rh.rows[0].domain == "<script>.example"
          and rh.rows[0].unknown == ["=1+1"], rh.rows and (rh.rows[0].domain, rh.rows[0].unknown))
    dga = [start, q(T(10), 1, 100, "xkqzvbnmrtplk.example", "192.0.2.3;")]
    rd = N.build(P.build(dga), dga)
    check("review priority with reasons from the IOC scorer", rd.rows and rd.rows[0].priority > 0
          and rd.rows[0].reasons, rd.rows and (rd.rows[0].priority, rd.rows[0].reasons))
    # No process start for either: never "another process" (FH-13).  The same
    # PID on the host within the window is "same process, matched by PID:
    # inferred" (Gemini audit 4, GEM4-65); another PID stays "not identified".
    unk = [q(T(10), None, 4444, "u.example", "192.0.2.44;"), c(T(11), None, 4444, "192.0.2.44")]
    ru = N.build(P.build(unk), unk)
    check("no process start, one PID: 'same process (inferred)', never 'another process' (FH-13, GEM4-65)",
          not any(x.match == "other-process" for x in ru.rows)
          and any(x.match == "same-process-inferred" for x in ru.rows), [x.match for x in ru.rows])
    unk2 = [q(T(10), None, 4444, "u.example", "192.0.2.44;"), c(T(11), None, 5555, "192.0.2.44")]
    ru2 = N.build(P.build(unk2), unk2)
    check("no process start, two PIDs: 'process not identified', never 'another process' (FH-13)",
          not any(x.match == "other-process" for x in ru2.rows)
          and any(x.match == "process-unknown" for x in ru2.rows), [x.match for x in ru2.rows])
    from evtx_tool.gui.net_provenance_window import FILTERS
    onlyq = [start, q(T(10), 1, 100, "a.example", "192.0.2.1;")]
    r22b = N.build(P.build(onlyq), onlyq)
    sel = [x for x in r22b.rows if FILTERS["Resolved, no observed connection"][1](x, set())]
    check("a row whose 'no observed' status is Unavailable is not selected by that filter (FH-14)", sel == [],
          [(x.match, x.no_observed) for x in sel])

    import time as _t
    big = [start] + [q(T(i % 3000, i), 1, 100, f"n{i}.example", f"192.0.{i // 250 % 250}.{i % 250};") for i in range(20000)] \
        + [c(T(i % 3000, i + 1), 1, 100, f"198.51.{i // 250 % 250}.{i % 250}") for i in range(20000)]
    bidx = P.build(big)
    t0 = _t.perf_counter()
    rb = N.build(bidx, big)
    dt = _t.perf_counter() - t0
    check("20,000 lookups x 20,000 connections joined in under 15 s (every lookup was compared with every "
          "connection)", dt < 15 and len(rb.rows) == 40000, (round(dt, 1), len(rb.rows)))
    ok = sum(1 for _, c_ in CHECKS if c_)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
