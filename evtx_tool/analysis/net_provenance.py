"""Network Provenance: which process looked up which name, then connected to which address.

Sysmon 22 (DNS query) and Sysmon 3 (network connection), joined per host:

* A link is a time association, not proof: an outbound connection (Initiated
  true) whose destination is one of the addresses a lookup returned, from the
  same process (by ProcessGuid; by host + PID + time when the GUID is missing:
  "inferred"), at or after the lookup and at most *window_s* seconds later
  (default 300 s, adjustable; TTL is not logged).  A connection opened before
  the lookup never matches, whatever the window.
* Every link is kept (many-to-many).  A connection to an address that only
  another process's lookup returned is its own weaker "other-process" row.
* Lookups with no same-process connection ("Resolved, no observed connection")
  and outbound connections with no prior lookup ("Connected, no prior lookup
  observed") are leads, not findings; outside the time both sources were
  observed on the host their "no observed" status is Unavailable.
* Inbound connections are listed, never linked.  Addresses are normalised
  (IPv4-mapped IPv6 to IPv4) on both sides.  Copies of a log count once.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from evtx_tool.core.evidence_ref import ref_for_event, ref_for_netrow
from evtx_tool.core.host_identity import iso_z

SYSMON = "microsoft-windows-sysmon"
DEFAULT_WINDOW_S = 300
RELEVANT_SQL = f"(lower(provider) = '{SYSMON}' AND event_id IN (3, 22))"
MATCH_TEXT = {
    "same-process": "connected to an address this lookup returned (same process)",
    "same-process-inferred": "connected to an address this lookup returned (same process, matched by PID: inferred)",
    "other-process": "connected to an address another process's lookup returned (weaker)",
    "process-unknown": "connected to an address this lookup returned; the process of the lookup or the connection "
                       "could not be identified (no process start in the loaded logs)",
    "dns-only": "Resolved, no observed connection",
    "dns-weak": "Resolved; a connection to an address it returned was observed only from another or an "
                "unidentified process (see that row)",
    "connection-weak": "Connected; the address was returned only by another or an unidentified process's lookup "
                       "(see that row)",
    "connection-only": "Connected, no prior lookup observed",
    "inbound": "inbound connection (not linked to lookups)",
}


def relevant(ev) -> bool:
    try:
        return str(ev.get("provider") or "").strip().lower() == SYSMON and int(ev.get("event_id")) in (3, 22)
    except (TypeError, ValueError):
        return False


@dataclass
class QR:
    cnames: list
    ips: list
    unknown: list


def norm_ip(s) -> str | None:
    t = str(s or "").strip().strip("[]")
    if t.lower().startswith("::ffff:") and "." in t:
        t = t[7:]
    try:
        return str(ipaddress.ip_address(t))
    except ValueError:
        return None


def parse_query_results(s) -> QR:
    """Sysmon's QueryResults: ';'-separated; 'type:  5 name' is a CNAME, an
    address may be IPv4-mapped IPv6.  Unknown tokens are kept, never dropped."""
    out = QR([], [], [])
    import re as _re
    # ";" or "," between answers; a "type: N value" token is a CNAME only for
    # type 5 -- type 1 (A) and 28 (AAAA) give addresses (Gemini audit 4,
    # GEM4-64: commas gave no address, and every "type:" read as a CNAME).
    for tok in _re.split(r"[;,]", str(s or "")):
        tok = tok.strip()
        if not tok:
            continue
        if tok.lower().startswith("type:"):
            parts = tok.split()
            # "type: 5 host" and "type:5 host" (no space after the colon): the
            # second was read as an address and fell into unknown (GEM5-13).
            spaced = parts[0].lower() == "type:"
            if len(parts) >= (3 if spaced else 2):
                rtype = parts[1] if spaced else parts[0].split(":", 1)[-1]
                if rtype == "5":
                    out.cnames.append(parts[-1])
                    continue
                if rtype in ("1", "28"):
                    tok = parts[-1]
                else:
                    out.unknown.append(tok)
                    continue
        ip = norm_ip(tok)
        if ip:
            out.ips.append(ip)
        else:
            out.unknown.append(tok)
    return out


@dataclass
class Row:
    host: str
    ts: str                      # lookup time, or first connection time
    match: str
    domain: str = ""
    status: str = ""
    failed: bool = False
    answers: list = field(default_factory=list)
    cnames: list = field(default_factory=list)
    unknown: list = field(default_factory=list)
    ip_hit: str = ""
    connections: list = field(default_factory=list)     # (ip, port, protocol)
    first: str = ""
    last: str = ""
    count: int = 0
    delay_s: float | None = None
    proc_ref: object = None
    proc_image: str = ""
    user: str = ""
    no_observed: str = ""        # "" (applies) | "Unavailable" (outside the time both sources were observed)
    priority: int = 0
    reasons: list = field(default_factory=list)
    query_ev: dict | None = None
    conn_evs: list = field(default_factory=list)
    connections_text: str = ""
    ref: object = None

    @property
    def match_text(self) -> str:
        t = MATCH_TEXT.get(self.match, self.match)
        # A link through a lookup whose status was not success: its answers
        # may be cached or stale; the text said nothing (Claude audit 4,
        # L3-03: 54 of 274 such rows in one real log).
        if self.failed and self.answers and self.match != "dns-only":
            t += (f"; the lookup's status was {self.status or 'not success'}, not success, although it "
                  "logged addresses")
        return t


@dataclass
class NetResult:
    rows: list
    by_process: dict
    by_domain: dict
    coverage: object
    spans: dict
    window_s: int


def _ed(ev):
    return ev.get("event_data") if isinstance(ev.get("event_data"), dict) else {}


def _secs(a, b) -> float | None:
    from evtx_tool.analysis.process_index import _dt
    x, y = _dt(a), _dt(b)
    return None if x is None or y is None else round((y - x).total_seconds(), 6)


def build(index, events, window_s: int = DEFAULT_WINDOW_S, coverage=None) -> NetResult:
    from evtx_tool.analysis.ioc_scorer import score_domain
    from evtx_tool.analysis.process_index import _get, host_of
    from evtx_tool.core.record_identity import collapse_copies
    evs, _c = collapse_copies([e for e in events if relevant(e)])
    evs.sort(key=lambda e: (iso_z(e.get("timestamp")), int(e.get("record_id") or 0)))
    queries, conns = [], []
    spans: dict = {}

    def proc_of(e):
        n = index.node_for_event(e) if index is not None else None
        g = str(_get(_ed(e), "ProcessGuid") or "").strip().strip("{}").lower()
        # The all-zero GUID is no GUID: a match through it is by PID, inferred
        # (Gemini audit 4, GEM4-67: it was labelled "same-process").
        has_guid = bool(g) and g.strip("0-") != ""
        inferred = n is not None and not (has_guid and n.guid)
        return n, inferred

    for e in evs:
        h, ts, ed = host_of(e, index), iso_z(e.get("timestamp")), _ed(e)
        eid = int(e.get("event_id"))
        sp = spans.setdefault(h, {"3": None, "22": None, "overlap": None})
        k = "3" if eid == 3 else "22"
        sp[k] = (min(sp[k][0], ts), max(sp[k][1], ts)) if sp[k] else (ts, ts)
        n, inf = proc_of(e)
        if eid == 22:
            qr = parse_query_results(_get(ed, "QueryResults"))
            queries.append({"ev": e, "host": h, "ts": ts, "node": n, "inferred": inf, "qr": qr,
                            "name": str(_get(ed, "QueryName") or ""), "status": str(_get(ed, "QueryStatus") or "")})
        else:
            conns.append({"ev": e, "host": h, "ts": ts, "node": n, "inferred": inf,
                          "ip": norm_ip(_get(ed, "DestinationIp")) or str(_get(ed, "DestinationIp") or ""),
                          "port": str(_get(ed, "DestinationPort") or ""), "proto": str(_get(ed, "Protocol") or ""),
                          "out": str(_get(ed, "Initiated") or "").strip().lower() in ("true", "1"),
                          "user": str(_get(ed, "User") or "")})
    for sp in spans.values():
        if sp["3"] and sp["22"]:
            lo, hi = max(sp["3"][0], sp["22"][0]), min(sp["3"][1], sp["22"][1])
            sp["overlap"] = (lo, hi) if lo <= hi else None

    def _pid_of(e):
        try:
            return int(str(_get(_ed(e), "ProcessId") or "").strip(), 0)
        except ValueError:
            return None

    def _guid_of(e):
        g = str(_get(_ed(e), "ProcessGuid") or "").strip().strip("{}").lower()
        return "" if not g or set(g) <= {"0", "-"} else g

    def within(c, q):
        d = _secs(q["ts"], c["ts"])
        return d is not None and 0 <= d <= window_s

    rows = []
    matched_conns: set = set()
    weak_conns: set = set()          # in a weaker link only (other / unidentified process)
    by_q: dict = {}
    # Outbound connections by (host, address): each lookup looks only at its own
    # answers (comparing every lookup with every connection took 103 s for
    # 20,000 x 20,000).
    by_hip: dict = {}
    for ci, c in enumerate(conns):
        if c["out"]:
            by_hip.setdefault((c["host"], c["ip"]), []).append(ci)
    for qi, q in enumerate(queries):
        if not q["qr"].ips:
            continue
        cands = sorted({ci for ip in set(q["qr"].ips) for ci in by_hip.get((q["host"], ip), ())})
        for ci in cands:
            c = conns[ci]
            if not within(c, q):
                continue
            same = q["node"] is not None and c["node"] is not None and q["node"].ref == c["node"].ref
            # "Another process" needs two identified, different processes; when
            # either side has no process the logs do not say which (FH-13).
            if same:
                kind = "same-process-inferred" if (q["inferred"] or c["inferred"]) else "same-process"
            elif (q["node"] is None and c["node"] is None and _guid_of(q["ev"]) and _guid_of(c["ev"])
                  and _guid_of(q["ev"]) != _guid_of(c["ev"])):
                # Two different ProcessGuids are two processes, whatever the
                # PIDs: a reused PID was taken for one process (Gemini audit 5,
                # GEM5-08).
                kind = "other-process"
            elif (q["node"] is None and c["node"] is None and _pid_of(q["ev"]) is not None
                  and _pid_of(q["ev"]) == _pid_of(c["ev"])):
                # No process start in the logs for either, but one host and one
                # PID within the window: the same process, by PID -- inferred,
                # and labelled so (GEM4-65: it read "process-unknown").
                kind = "same-process-inferred"
                same = True
            elif q["node"] is None or c["node"] is None:
                kind = "process-unknown"
            else:
                kind = "other-process"
            ced = _ed(c["ev"])
            actor = c["node"].ref if c["node"] else ("unidentified", str(_get(ced, "ProcessGuid") or ""),
                                                      str(_get(ced, "ProcessId") or ""))
            by_q.setdefault((qi, kind, actor), []).append(ci)
            if same:
                matched_conns.add(ci)
            else:
                weak_conns.add(ci)

    has3 = {h for h, sp in spans.items() if sp["3"]}
    has22 = {h for h, sp in spans.items() if sp["22"]}

    def no_obs(h, ts):
        ov = spans[h]["overlap"]
        return "" if ov and ov[0] <= ts <= ov[1] else "Unavailable"

    def score(name):
        try:
            return score_domain(name) if name else (0, [])
        except Exception:                                          # noqa: BLE001
            return 0, []

    linked_q = {qi for (qi, kind, _r) in by_q if kind.startswith("same")}
    # A lookup or a connection in a weaker link only keeps its own row (its
    # process's group must show it) but is not "no observed": 433 lookups and
    # 181 connections in the public samples read so beside the row linking them (A-4).
    weak_q = {qi for (qi, kind, _r) in by_q if not kind.startswith("same")}
    for (qi, kind, cref), cis in by_q.items():
        q = queries[qi]
        cs = [conns[i] for i in cis]
        node = cs[0]["node"]
        pr, rs = score(q["name"])
        r = Row(q["host"], q["ts"], kind, q["name"], q["status"], q["status"] not in ("", "0"), q["qr"].ips,
                q["qr"].cnames, q["qr"].unknown, cs[0]["ip"],
                sorted({(c["ip"], c["port"], c["proto"]) for c in cs}), cs[0]["ts"], cs[-1]["ts"], len(cs),
                _secs(q["ts"], cs[0]["ts"]), node.ref if node else None,
                node.image if node else str(_get(_ed(cs[0]["ev"]), "Image") or ""),
                cs[0]["user"] or (node.user if node else ""), "", pr, rs, q["ev"], [c["ev"] for c in cs])
        rows.append(r)
    for qi, q in enumerate(queries):
        if qi in linked_q:
            continue
        pr, rs = score(q["name"])
        n = q["node"]
        weak = qi in weak_q
        rows.append(Row(q["host"], q["ts"], "dns-weak" if weak else "dns-only", q["name"], q["status"],
                        q["status"] not in ("", "0"),
                        q["qr"].ips, q["qr"].cnames, q["qr"].unknown, proc_ref=n.ref if n else None,
                        proc_image=n.image if n else str(_get(_ed(q["ev"]), "Image") or ""),
                        user=str(_get(_ed(q["ev"]), "User") or ""),
                        no_observed="" if weak else no_obs(q["host"], q["ts"]),
                        priority=pr, reasons=rs, query_ev=q["ev"]))
    groups: dict = {}
    for ci, c in enumerate(conns):
        if ci in matched_conns:
            continue
        kind = ("connection-weak" if ci in weak_conns else "connection-only") if c["out"] else "inbound"
        key = (c["host"], kind, c["node"].ref if c["node"] else None, c["ip"], c["port"], c["proto"])
        groups.setdefault(key, []).append(c)
    for (h, kind, pref, ip, port, proto), cs in groups.items():
        node = cs[0]["node"]
        rows.append(Row(h, cs[0]["ts"], kind, ip_hit=ip, connections=[(ip, port, proto)], first=cs[0]["ts"],
                        last=cs[-1]["ts"], count=len(cs), proc_ref=pref,
                        proc_image=node.image if node else str(_get(_ed(cs[0]["ev"]), "Image") or ""),
                        user=cs[0]["user"], no_observed=no_obs(h, cs[0]["ts"]) if kind == "connection-only" else "",
                        conn_evs=[c["ev"] for c in cs]))
    by_process: dict = {}
    by_domain: dict = {}
    for r in rows:
        if r.host not in has22:
            r.domain = "Unavailable"
        if r.host not in has3:
            r.connections_text = "Unavailable"
        elif not r.connections_text:
            r.connections_text = ", ".join(f"{ip}:{p}/{pr}" for ip, p, pr in r.connections)
        r.ref = ref_for_netrow(r.host, r.proc_ref, ref_for_event(r.query_ev) if r.query_ev else None,
                               ref_for_event(r.conn_evs[0]) if r.conn_evs else None, window_s)
        bp = by_process.setdefault(r.proc_ref, {"image": r.proc_image, "domains": set(), "ips": set()})
        if r.domain and r.domain != "Unavailable":
            bp["domains"].add(r.domain)
            bd = by_domain.setdefault(r.domain, {"processes": set(), "ips": set()})
            bd["processes"].add(r.proc_image)
            bd["ips"].update(r.answers)
        bp["ips"].update(ip for ip, _p, _pr in r.connections)
    rows.sort(key=lambda r: (r.ts, r.host, r.domain))
    cov = None
    if coverage is not None:
        from evtx_tool.analysis.coverage import need
        cov = need(coverage, "network", "overall")
    return NetResult(rows, by_process, by_domain, cov, spans, int(window_s))


def first_seen(rows) -> set:
    """Ids of rows that are the first lookup of their domain on their host."""
    seen, out = set(), set()
    for r in sorted(rows, key=lambda r: r.ts):
        if r.domain and r.domain != "Unavailable" and (r.host, r.domain.lower()) not in seen:
            seen.add((r.host, r.domain.lower()))
            out.add(id(r))
    return out


# ── case notes: resolving and rendering network rows ─────────────────────────

def _resolve(ref, ctx):
    from evtx_tool.core.evidence_ref import Resolved
    res = ctx.extra.get("netprov") if ctx is not None else None
    if res is None:
        return Resolved("unresolved")
    hit = [r for r in res.rows if r.ref == ref]
    if not hit:                      # saved with other logs loaded: the host named otherwise (A-2)
        from evtx_tool.analysis.process_index import hosts_compatible
        hit = [r for r in res.rows if r.ref.key[2:] == ref.key[2:] and hosts_compatible(ref.key[0], r.ref.key[0])]
        if len(hit) > 1:
            return Resolved("ambiguous", None, hit)
    return Resolved("loaded", hit[0], hit) if hit else Resolved("not-loaded")


def _render(note, resolved, ctx):
    r = getattr(resolved, "obj", None) if resolved is not None and resolved.state == "loaded" else None
    if r is None:
        return [("State", "the Network Provenance view was not open for this pack; snapshot shown above")]
    return [("Link", r.match_text), ("Domain", r.domain or "Unavailable"), ("Resolved to", "; ".join(r.answers) or "none"),
            ("Connections", r.connections_text or "none"), ("Count", str(r.count)), ("First", r.first or r.ts),
            ("Last", r.last or ""), ("Process", r.proc_image or "Unavailable"), ("Window", "the join's window")]


def _register():
    from evtx_tool.core.evidence_ref import register_resolver
    from evtx_tool.output.case_sections import register
    register_resolver("netrow", _resolve)
    register("netrow", _render)


_register()
