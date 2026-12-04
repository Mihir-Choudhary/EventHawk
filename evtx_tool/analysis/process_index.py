"""Process index: one pass that attributes every process event, for the 2.0 views.

Process Dossier, Network Provenance and Persistence read this one index
instead of each rescanning the events.  ``_GuidIndex`` in correlator.py is left
alone: correlation rules use it, and it indexes Sysmon 1 only.

Identity (spec 2.3):
* Sysmon 1 starts a node keyed (host, ProcessGuid): exact.
* Security 4688 starts a node keyed (host, PID, start, start event): inferred.
  4688 has no GUID; its creator is ``ProcessId`` and the new process
  ``NewProcessId``, both hex.
* A 4688 for the same host, PID and image as a Sysmon 1 within CORROBORATE_S
  (2 s, a documented candidate window, not a measured rule) is listed on that
  node as an inferred corroboration -- only when the match is one to one;
  otherwise both stay separate and the candidates are listed as ambiguous.
* Lifetimes are bounded: the end event (Sysmon 5 by GUID, 4689 by PID), else
  the next boot marker on the host (Kernel-General 12, Security 4608), else the
  next start of the same PID; else open.  A PID belongs to a process only
  inside that window, which is how 4688 parents and null-GUID activity are
  matched.  Several candidates: "ambiguous", never a guess.
* A parent that is not loaded is a placeholder node carrying what the child
  says about it; activity with a GUID but no loaded start is an orphan node,
  so its events stay inspectable.  A parent cycle is cut and counted.
* Never across hosts; a blank Computer is its own host per source file.
  Copies of a log are collapsed first.  Events that cannot be attributed are
  counted by reason in ``unattributed``; nothing raises.

Field names per event ID were verified on public sample logs (spec 2.4):
Sysmon 10 spells SourceProcessGUID / TargetProcessGUID, Sysmon 8
SourceProcessGuid / TargetProcessGuid; lookups ignore case.  Sysmon 6 and
19-21 name no process: they are not attributed here (Persistence reads them).
"""
from __future__ import annotations

import ntpath
import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from evtx_tool.core.evidence_ref import NULL_GUID, EvidenceRef, ref_for_event, ref_for_process
from evtx_tool.core.host_identity import UNKNOWN, iso_z, name_key
from evtx_tool.core.record_identity import collapse_copies

SYSMON = "microsoft-windows-sysmon"
SECURITY = "microsoft-windows-security-auditing"
KERNEL_GENERAL = "microsoft-windows-kernel-general"
CORROBORATE_S = 2.0

# Sysmon activity: event ID -> (section, actor GUID field, actor PID field,
#                               target GUID field, target PID field)
FIELD_MAP = {
    2: ("files", "ProcessGuid", "ProcessId", None, None),
    3: ("network", "ProcessGuid", "ProcessId", None, None),
    7: ("images", "ProcessGuid", "ProcessId", None, None),
    8: ("injection", "SourceProcessGuid", "SourceProcessId", "TargetProcessGuid", "TargetProcessId"),
    9: ("files", "ProcessGuid", "ProcessId", None, None),
    10: ("injection", "SourceProcessGUID", "SourceProcessId", "TargetProcessGUID", "TargetProcessId"),
    11: ("files", "ProcessGuid", "ProcessId", None, None),
    12: ("registry", "ProcessGuid", "ProcessId", None, None),
    13: ("registry", "ProcessGuid", "ProcessId", None, None),
    14: ("registry", "ProcessGuid", "ProcessId", None, None),
    15: ("files", "ProcessGuid", "ProcessId", None, None),
    17: ("pipes", "ProcessGuid", "ProcessId", None, None),
    18: ("pipes", "ProcessGuid", "ProcessId", None, None),
    22: ("dns", "ProcessGuid", "ProcessId", None, None),
    23: ("files", "ProcessGuid", "ProcessId", None, None),
    25: ("injection", "ProcessGuid", "ProcessId", None, None),
    26: ("files", "ProcessGuid", "ProcessId", None, None),
}
SECTIONS = ("files", "registry", "network", "dns", "images", "injection", "pipes")


def _prov(ev) -> str:
    return str(ev.get("provider") or "").strip().lower()


def _eid(ev):
    try:
        return int(ev.get("event_id"))
    except (TypeError, ValueError):
        return None


def relevant_core(ev) -> bool:
    p, e = _prov(ev), _eid(ev)
    return ((p == SYSMON and e in (1, 5)) or (p == SECURITY and e in (4688, 4689, 4608))
            or (p == KERNEL_GENERAL and e == 12))


def relevant_activity(ev) -> bool:
    return _prov(ev) == SYSMON and _eid(ev) in FIELD_MAP


def relevant(ev) -> bool:
    return relevant_core(ev) or relevant_activity(ev)


def _get(ed, name):
    if not isinstance(ed, dict) or not name:
        return None
    if name in ed:
        return ed[name]
    low = name.lower()
    for k, v in ed.items():
        if str(k).lower() == low:
            return v
    return None


def _guid(v):
    g = str(v or "").strip().strip("{}").lower()
    if len(g) != 36 or g.count("-") != 4 or g == NULL_GUID:
        return None
    try:
        int(g.replace("-", ""), 16)
    except ValueError:
        return None
    return g


def _pid(v):
    s = str(v if v is not None else "").strip().lower()
    if not s:
        return None
    try:
        return int(s, 16) if s.startswith("0x") else int(s)
    except ValueError:
        return None


def _unknown_key(source_file) -> str:
    # The whole path: two folders' Sysmon.evtx are two machines (FH-03).
    return f"{UNKNOWN} {os.path.normcase(str(source_file or '')) or 'no file'}"


def host_of(ev, index=None) -> str:
    """The host key of an event: through *index*'s host map when given (the
    names host identity links, e.g. FQDN and short name, are one key);
    otherwise the Computer normalised (case, trailing dot).  A blank Computer
    is its own host per source file."""
    if index is not None and getattr(index, "hostmap", None) is not None:
        return index.hostmap.key(ev.get("computer"), ev.get("source_file"))
    key = name_key(str(ev.get("computer") or ""))[0]
    if key == UNKNOWN:
        return _unknown_key(ev.get("source_file"))
    return key


class HostMap:
    """One key per machine for the process index: the host-identity groups of
    the Computer names seen (domain suffix, unambiguous FQDN / short name), the
    group's smallest full name as its key, so the key does not depend on which
    spelling came first."""

    def __init__(self, pairs, identity=None):
        """*identity*: a HostIdentity to use (the window's, which knows the
        renames) instead of one built from the names alone."""
        from evtx_tool.core.host_identity import HostIdentity, NameStat
        names = {}
        self._blank_files: set = set()
        for comp, sf in pairs:
            c = str(comp or "")
            if name_key(c)[0] != UNKNOWN:
                names[(c, str(sf or ""))] = names.get((c, str(sf or "")), 0) + 1
            else:
                self._blank_files.add(str(sf or ""))
        self._hi = identity if identity is not None else HostIdentity.build(
            [NameStat(c, sf, n, "", "") for (c, sf), n in names.items()], [])
        self._cache: dict = {}
        self._raw = {c for c, _sf in names}

    def __getstate__(self):
        # The lookup cache is filled while a window uses the index; it is not
        # written with it (a background write raced it, audit 2.0i I-2).
        d = dict(self.__dict__)
        d["_cache"] = {}
        return d

    @staticmethod
    def _pick(members) -> str:
        """The group's key: its most qualified name (most labels, then longest,
        then first in order), so loading a log that names the machine by its
        short name too does not change the key -- a case note's reference keeps
        resolving (A-2; the smallest name did change).  An IP literal (three
        dots) comes after every name (C-3)."""
        from evtx_tool.core.host_identity import is_ip_literal
        keys = {name_key(m)[0] for m in members}
        return sorted(keys, key=lambda k: (is_ip_literal(k), -k.count("."), -len(k), k))[0]

    def raw_names(self, key) -> tuple:
        """(Computer spellings, blank-Computer source files) that map to *key*:
        the SQL restriction of a Juggernaut page to one host."""
        if key.startswith(UNKNOWN):
            return (), tuple(sorted(f for f in self._blank_files if _unknown_key(f) == key))
        return tuple(sorted(c for c in self._raw if self.key(c, "") == key)), ()

    def key(self, computer, source_file) -> str:
        c = str(computer or "")
        full = name_key(c)[0]
        if full == UNKNOWN:
            return _unknown_key(source_file)
        k = self._cache.get(full)
        if k is None:
            try:
                g = self._hi.group_of(c)
                k = self._pick(g.members) if g.members else full
            except Exception:                                      # noqa: BLE001
                k = full
            self._cache[full] = k
        return k


def _dt(ts):
    s = iso_z(ts)
    if not s:
        return None
    try:
        return datetime.strptime(s[:26], "%Y-%m-%dT%H:%M:%S.%f")
    except ValueError:
        return None


@dataclass
class Entry:
    """One event in a process's section."""
    ev: dict
    ts: str
    direction: str = "as_actor"      # as_actor | as_target
    inferred: bool = False           # attributed by PID and time, not by GUID

    @property
    def ref(self) -> EvidenceRef:
        return ref_for_event(self.ev)


@dataclass
class ProcessNode:
    ref: EvidenceRef
    host: str
    image: str = ""
    pid: int | None = None
    guid: str | None = None
    start: str | None = None                 # ISO UTC; None for placeholders / orphans
    end: str | None = None
    end_bound: str = "open"                  # end | boot | next-start | open
    alive_until: str | None = None
    parent_ref: EvidenceRef | None = None
    inferred: bool = False                   # identity or parent link not from a GUID
    placeholder: bool = False                # parent not in the loaded logs
    orphan: bool = False                     # activity without a loaded start
    start_ev: dict | None = None
    end_ev: dict | None = None
    cmdline: str | None = None               # None = Unavailable (not logged)
    cmdline_source: str = ""                 # "" = the start event's own; else where it came from
    user: str = ""
    logon_id: str = ""
    parent_image: str = ""
    corroboration: list = field(default_factory=list)            # 4688 events, inferred match
    end_corroboration: list = field(default_factory=list)        # a second record of the end (5 / 4689)
    corroboration_ambiguous: list = field(default_factory=list)  # candidates that did not pair 1:1
    ambiguous_parent: list = field(default_factory=list)         # parent candidates (refs)
    sections: dict = field(default_factory=dict)                 # name -> [Entry]
    source: str = ""                                             # sysmon | security


class ProcessIndex:
    def __init__(self) -> None:
        self.nodes: dict[EvidenceRef, ProcessNode] = {}
        self.unattributed: Counter = Counter()
        self.cycles = 0
        self._by_hostpid: dict = {}          # (host, pid) -> [node] by start
        self._sorted: set = set()
        self._event_actor: dict = {}         # id(event) -> node ref
        self.hostmap = None                  # HostMap of the dataset

    # ── queries ──────────────────────────────────────────────────────────────

    def children(self, ref) -> list:
        """Children of *ref* in time order.  A parent -> children map built once
        (it scanned every node per call: a whole tree cost N squared)."""
        cm = getattr(self, "_child_map", None)
        if cm is None or getattr(self, "_child_map_n", -1) != len(self.nodes):
            cm = {}
            for n in self.nodes.values():
                if n.parent_ref is not None:
                    cm.setdefault(n.parent_ref, []).append(n)
            for lst in cm.values():
                lst.sort(key=lambda n: (n.start or "", n.pid or 0))
            self._child_map, self._child_map_n = cm, len(self.nodes)
        return list(cm.get(ref, []))

    def ancestors(self, ref) -> list:
        out, seen = [], {ref}
        n = self.nodes.get(ref)
        while n is not None and n.parent_ref is not None and n.parent_ref not in seen:
            seen.add(n.parent_ref)
            n = self.nodes.get(n.parent_ref)
            if n is None:
                break
            out.append(n)
        return out

    def _entries(self, ref, name, direction=None) -> list:
        n = self.nodes.get(ref)
        if n is None:
            return []
        lst = n.sections.get(name, [])
        key = (ref, name)
        if key not in self._sorted:
            lst.sort(key=lambda e: (e.ts, int(e.ev.get("record_id") or 0)), reverse=True)
            self._sorted.add(key)
        return lst if direction is None else [e for e in lst if e.direction == direction]

    def section_count(self, ref, name, direction=None) -> int:
        n = len(self._entries(ref, name, direction))
        if self._jm_dir is not None:
            dirs = ("as_actor", "as_target") if direction is None else (direction,)
            n += sum(self._jm_counts.get((ref, name, d), 0) for d in dirs)
        return n

    def section_page(self, ref, name, offset, limit, direction=None) -> list:
        if self._jm_dir is not None:
            return self._jm_entries(ref, name, direction, offset + limit)[offset:offset + limit]
        return self._entries(ref, name, direction)[offset:offset + limit]

    def alive(self, host, pid, ts) -> list:
        """Nodes on *host* with *pid* alive at *ts* (ISO)."""
        out = []
        for n in self._by_hostpid.get((host, pid), []):
            if n.start is None or n.start > ts:
                continue
            # A next start or a boot ends the old lifetime at that instant (half-open,
            # FH-10); an end event's own instant still belongs to the process.
            if n.alive_until is not None and (ts > n.alive_until or (ts == n.alive_until and n.end_bound in
                                                                       ("boot", "next-start"))):
                continue
            out.append(n)
        return out

    def node_for_event(self, ev):
        """The process an event belongs to (its actor), or None."""
        r = self._event_actor.get(id(ev))
        if r is not None:
            return self.nodes.get(r)
        ed = ev.get("event_data") if isinstance(ev.get("event_data"), dict) else {}
        h, ts, eid, p = host_of(ev, self), iso_z(ev.get("timestamp")), _eid(ev), _prov(ev)
        if p == SYSMON and (eid in (1, 5) or eid in FIELD_MAP):
            gfield, pfield = ("ProcessGuid", "ProcessId") if eid in (1, 5) else FIELD_MAP[eid][1:3]
            g = _guid(_get(ed, gfield))
            if g is not None:
                return self.nodes.get(ref_for_process(h, guid=g))
            pid = _pid(_get(ed, pfield))
        elif p == SECURITY and eid == 4688:
            pid = _pid(_get(ed, "NewProcessId"))
        elif p == SECURITY and eid == 4689:
            pid = _pid(_get(ed, "ProcessId"))
        else:
            pid = _pid(ev.get("process_id"))
        c = self.alive(h, pid, ts) if pid is not None else []
        return c[0] if len(c) == 1 else None

    # ── Juggernaut: counts from SQL, pages on demand ─────────────────────────
    _jm_dir: str | None = None
    _jm_counts: dict = {}

    def _jm_page(self, ref, name, n, direction):
        """The newest *n* GUID-attributed entries of *ref*'s section, from the shards."""
        node = self.nodes.get(ref)
        if self._jm_dir is None or node is None or not node.guid:
            return []
        eids = [e for e, spec in FIELD_MAP.items() if spec[0] == name]
        want = []
        for e in eids:
            spec = FIELD_MAP[e]
            if direction in (None, "as_actor"):
                want.append((e, spec[1], "as_actor"))
            if spec[3] and direction in (None, "as_target"):
                want.append((e, spec[3], "as_target"))
        out = []
        comps, files = self.hostmap.raw_names(node.host) if self.hostmap is not None else ((), ())
        hparts, hparams = [], []
        if comps:
            hparts.append(f"computer IN ({', '.join('?' * len(comps))})")
            hparams += list(comps)
        if files:
            hparts.append(f"(trim(coalesce(computer, '')) = '' AND source_file IN ({', '.join('?' * len(files))}))")
            hparams += list(files)
        hsql = f" AND ({' OR '.join(hparts)})" if hparts else ""
        for e, gfield, dirn in want:
            # The host restriction comes before ORDER BY / LIMIT: another host's
            # newer rows of the same GUID must not take the page (FH-04).
            rows = _jm_query(self._jm_dir, (
                f"SELECT {_JM_COLS} FROM {{src}} WHERE lower(provider) = '{SYSMON}' AND event_id = {int(e)} "
                f"AND {_guid_sql(gfield)} = ?{hsql} QUALIFY row_number() OVER (PARTITION BY {_IDENT_SQL} "
                f"ORDER BY source_file) = 1 ORDER BY timestamp_utc DESC, record_id DESC LIMIT {int(n)}"),
                [node.guid] + hparams)
            for row in rows:
                ev = _row_event(row)
                if host_of(ev, self) == node.host:
                    out.append(Entry(ev, iso_z(ev.get("timestamp")), dirn, False))
        return out

    def _jm_entries(self, ref, name, direction, upto):
        mem = [e for e in self.nodes[ref].sections.get(name, []) if direction is None or e.direction == direction] \
            if ref in self.nodes else []
        lst = mem + self._jm_page(ref, name, upto, direction)
        lst.sort(key=lambda e: (e.ts, int(e.ev.get("record_id") or 0)), reverse=True)
        return lst


def _new_node(idx, ref, host, **kw) -> ProcessNode:
    n = ProcessNode(ref=ref, host=host, **kw)
    idx.nodes[ref] = n
    return n


def _cmd(ed):
    c = _get(ed, "CommandLine")
    return None if c is None or not str(c).strip() else str(c)


def build(core_events, activity_events=None, names=None) -> ProcessIndex:
    """The index of *core_events* (starts, ends, boot markers) and
    *activity_events* (Sysmon activity); Normal mode passes all its events as
    *core_events* and both are filtered here."""
    idx = ProcessIndex()
    if names is None:
        names = [(e.get("computer"), e.get("source_file")) for e in list(core_events) + list(activity_events or [])]
    idx.hostmap = HostMap(names)
    if activity_events is None:
        evs = [e for e in core_events if relevant(e)]
    else:
        evs = [e for e in core_events if relevant_core(e)] + [e for e in activity_events if relevant_activity(e)]
    evs, _copies = collapse_copies(evs)
    evs.sort(key=lambda e: (iso_z(e.get("timestamp")), int(e.get("record_id") or 0)))

    boots: dict = {}
    sys_starts, sec_starts, ends, acts = [], [], [], []
    for e in evs:
        p, eid = _prov(e), _eid(e)
        if (p == KERNEL_GENERAL and eid == 12) or (p == SECURITY and eid == 4608):
            boots.setdefault(host_of(e, idx), []).append(iso_z(e.get("timestamp")))
        elif p == SYSMON and eid == 1:
            sys_starts.append(e)
        elif p == SECURITY and eid == 4688:
            sec_starts.append(e)
        elif (p == SYSMON and eid == 5) or (p == SECURITY and eid == 4689):
            ends.append(e)
        elif p == SYSMON and eid in FIELD_MAP:
            acts.append(e)

    # ── starts ───────────────────────────────────────────────────────────────
    for e in sys_starts:
        ed = e.get("event_data")
        if not isinstance(ed, dict):
            idx.unattributed["no event data"] += 1
            continue
        h, g, pid = host_of(e, idx), _guid(_get(ed, "ProcessGuid")), _pid(_get(ed, "ProcessId"))
        ts = iso_z(e.get("timestamp"))
        if g is None:
            idx.unattributed["process start without a usable ProcessGuid"] += 1
            continue
        ref = ref_for_process(h, guid=g)
        if ref in idx.nodes and not idx.nodes[ref].placeholder:
            idx.unattributed["second start for one ProcessGuid"] += 1
            continue
        _new_node(idx, ref, h, image=str(_get(ed, "Image") or ""), pid=pid, guid=g, start=ts, start_ev=e,
                  cmdline=_cmd(ed), user=str(_get(ed, "User") or ""), logon_id=str(_get(ed, "LogonId") or ""),
                  parent_image=str(_get(ed, "ParentImage") or ""), source="sysmon")
    for e in sec_starts:
        ed = e.get("event_data")
        if not isinstance(ed, dict):
            idx.unattributed["no event data"] += 1
            continue
        h, pid, ts = host_of(e, idx), _pid(_get(ed, "NewProcessId")), iso_z(e.get("timestamp"))
        if pid is None or not ts:
            idx.unattributed["process start without a usable PID"] += 1
            continue
        ref = ref_for_process(h, pid=pid, start=ts, start_ref=ref_for_event(e))
        tuser, tlid = str(_get(ed, "TargetUserName") or ""), str(_get(ed, "TargetLogonId") or "")
        use_target = tuser.strip() not in ("", "-")
        user = tuser if use_target else str(_get(ed, "SubjectUserName") or "")
        # The process runs in the target's logon session when one is named (run as
        # another account, FH-09); 0x0 / "-" mean none recorded: the creator's.
        lid = tlid if use_target and tlid.strip().lower() not in ("", "-", "0x0", "0") \
            else str(_get(ed, "SubjectLogonId") or "")
        _new_node(idx, ref, h, image=str(_get(ed, "NewProcessName") or ""), pid=pid, start=ts, start_ev=e,
                  cmdline=_cmd(ed), user=user, logon_id=lid,
                  parent_image=str(_get(ed, "ParentProcessName") or ""), inferred=True, source="security")

    # ── one-to-one corroboration of 4688 with Sysmon 1 ───────────────────────
    sys_by: dict = {}
    for n in idx.nodes.values():
        if n.source == "sysmon":
            sys_by.setdefault((n.host, n.pid), []).append(n)
    cand_sec: dict = {}
    cand_sys: dict = {}
    for n in [x for x in idx.nodes.values() if x.source == "security"]:
        t = _dt(n.start)
        for s in sys_by.get((n.host, n.pid), []):
            ts_ = _dt(s.start)
            if t is None or ts_ is None or s.image.lower() != n.image.lower():
                continue
            if abs((t - ts_).total_seconds()) <= CORROBORATE_S:
                cand_sec.setdefault(n.ref, []).append(s)
                cand_sys.setdefault(s.ref, []).append(n)
    for sref, secs in cand_sys.items():
        s = idx.nodes[sref]
        if len(secs) == 1 and len(cand_sec.get(secs[0].ref, [])) == 1:
            s.corroboration.append(secs[0].start_ev)
            if s.cmdline is None and secs[0].cmdline is not None:
                # Sysmon logged no command line, its 4688 did: one process,
                # paired one to one, so it is this process's (Gemini audit 4,
                # GEM4-61: it was lost).  Where it came from is kept.
                s.cmdline = secs[0].cmdline
                s.cmdline_source = "Security 4688 (corroborated)"
            if not s.logon_id and secs[0].logon_id:
                s.logon_id = secs[0].logon_id
            del idx.nodes[secs[0].ref]
        else:
            s.corroboration_ambiguous.extend(x.start_ev for x in secs)
    for nref, syss in cand_sec.items():
        if nref in idx.nodes and len(syss) > 1:
            idx.nodes[nref].corroboration_ambiguous.extend(x.start_ev for x in syss)

    # ── lifetimes ────────────────────────────────────────────────────────────
    for n in idx.nodes.values():
        idx._by_hostpid.setdefault((n.host, n.pid), []).append(n)
    for lst in idx._by_hostpid.values():
        lst.sort(key=lambda n: n.start or "")

    def _bound(n):
        nxt_boot = next((b for b in sorted(boots.get(n.host, [])) if b > n.start), None)
        nxt_start = next((m.start for m in idx._by_hostpid.get((n.host, n.pid), []) if m.start and m.start > n.start),
                         None)
        if nxt_boot is not None and (nxt_start is None or nxt_boot <= nxt_start):
            return nxt_boot, "boot"
        if nxt_start is not None:
            return nxt_start, "next-start"
        return None, "open"

    for n in idx.nodes.values():
        if n.start:
            n.alive_until, n.end_bound = _bound(n)
    for e in ends:
        ed = e.get("event_data") if isinstance(e.get("event_data"), dict) else {}
        h, ts = host_of(e, idx), iso_z(e.get("timestamp"))
        if _prov(e) == SYSMON:
            g = _guid(_get(ed, "ProcessGuid"))
            if g is None:
                idx.unattributed["process end without a usable ProcessGuid"] += 1
                continue
            n = idx.nodes.get(ref_for_process(h, guid=g))
            if n is None:
                n = _new_node(idx, ref_for_process(h, guid=g), h, image=str(_get(ed, "Image") or ""),
                              pid=_pid(_get(ed, "ProcessId")), guid=g, orphan=True, source="sysmon")
        else:
            pid = _pid(_get(ed, "ProcessId"))
            cands = [c for c in idx.alive(h, pid, ts)] if pid is not None else []
            img = str(_get(ed, "ProcessName") or "").lower()
            if img:
                cands = [c for c in cands if not c.image or c.image.lower() == img] or cands
            if not cands and pid is not None:
                # The same end logged twice: a Sysmon 5 just before closed the
                # process, so this 4689 (milliseconds later) found nothing alive
                # and was counted unattributed (1,128 of 1,265 on a public log).
                t = _dt(ts)
                near = [c for c in idx._by_hostpid.get((h, pid), []) if c.end and t is not None
                        and _dt(c.end) is not None and abs((_dt(c.end) - t).total_seconds()) <= CORROBORATE_S
                        and (not img or not c.image or c.image.lower() == img)]
                if len(near) == 1:
                    near[0].end_corroboration.append(e)
                    continue
            if len(cands) != 1:
                idx.unattributed["process end matching no single process" if cands == [] else
                                 "process end matching several processes"] += 1
                continue
            n = cands[0]
        if n.end is None:
            n.end, n.end_ev, n.end_bound, n.alive_until = ts, e, "end", ts
            # An end stamped before the start (the clock was changed): keep it
            # as evidence, but it cannot bound the lifetime -- it gave a negative
            # "Lifetime" and an empty PID window (Claude audit 4, L3-01).
            if n.start is not None and _dt(ts) is not None and _dt(n.start) is not None                     and _dt(ts) < _dt(n.start):
                # It keeps the bound it has without that end (the next boot or
                # the PID's next start): with none it stayed alive forever and
                # made the children of a later process with its PID ambiguous
                # (Gemini audit 4, GEM4-66).
                n.alive_until, n.end_bound = _bound(n)
        else:
            n.end_corroboration.append(e)        # a second record of the same end

    # ── parents ──────────────────────────────────────────────────────────────
    for n in list(idx.nodes.values()):
        if n.placeholder or n.orphan or n.start_ev is None:
            continue
        ed = n.start_ev.get("event_data") or {}
        if n.source == "sysmon":
            pg = _guid(_get(ed, "ParentProcessGuid"))
            if pg is not None:
                pref = ref_for_process(n.host, guid=pg)
                if pref not in idx.nodes:
                    _new_node(idx, pref, n.host, image=str(_get(ed, "ParentImage") or ""),
                              pid=_pid(_get(ed, "ParentProcessId")), guid=pg, placeholder=True, source="sysmon")
                n.parent_ref = pref
                continue
            ppid = _pid(_get(ed, "ParentProcessId"))
            pimg = str(_get(ed, "ParentImage") or "")
        else:
            ppid = _pid(_get(ed, "ProcessId"))
            pimg = str(_get(ed, "ParentProcessName") or "")
        if ppid is None:
            continue
        cands = [c for c in idx.alive(n.host, ppid, n.start) if c.ref != n.ref and not c.placeholder]
        # The parent image the child recorded has to match: by PID alone a
        # child of services.exe was attached to an older cmd.exe that had held
        # the PID (Gemini audit 4, GEM4-16).  No recorded image: as before.
        _pb = ntpath.basename(pimg.strip().strip('"')).lower() if pimg else ""
        if _pb:
            cands = [c for c in cands
                     if not getattr(c, "image", "") or ntpath.basename(str(c.image)).lower() == _pb]
        if len(cands) == 1:
            n.parent_ref, n.inferred = cands[0].ref, True
        elif len(cands) > 1:
            n.ambiguous_parent = [c.ref for c in cands]
        else:
            pref = ref_for_process(n.host, pid=ppid, start=f"before {n.start}", start_ref=None)
            _new_node(idx, pref, n.host, image=pimg, pid=ppid, placeholder=True, inferred=True, source=n.source)
            n.parent_ref, n.inferred = pref, True

    # ── cycles ───────────────────────────────────────────────────────────────
    done: set = set()
    for n in sorted(idx.nodes.values(), key=lambda x: x.start or ""):
        path, cur = [], n
        while cur is not None and cur.ref not in done:
            if cur.ref in path:
                last = idx.nodes[path[-1]]
                last.parent_ref = None
                idx.cycles += 1
                break
            path.append(cur.ref)
            cur = idx.nodes.get(cur.parent_ref) if cur.parent_ref is not None else None
        done.update(path)

    # ── activity ─────────────────────────────────────────────────────────────
    def _attach(e, h, ts, section, gfield, pfield, direction):
        ed = e["event_data"]
        g = _guid(_get(ed, gfield))
        if g is not None:
            ref = ref_for_process(h, guid=g)
            n = idx.nodes.get(ref)
            if n is None:
                img = ("SourceImage" if gfield.startswith("Source") else
                       "TargetImage" if gfield.startswith("Target") else "Image")
                n = _new_node(idx, ref, h, image=str(_get(ed, img) or ""),
                              pid=_pid(_get(ed, pfield)), guid=g, orphan=True, source="sysmon")
            n.sections.setdefault(section, []).append(Entry(e, ts, direction, False))
            return n
        pid = _pid(_get(ed, pfield))
        if pid is None:
            return "no process fields"
        cands = idx.alive(h, pid, ts)
        if len(cands) == 1:
            cands[0].sections.setdefault(section, []).append(Entry(e, ts, direction, True))
            return cands[0]
        return "PID matches several processes" if cands else "no loaded process with that PID at that time"

    for e in acts:
        ed = e.get("event_data")
        if not isinstance(ed, dict) or not ed:
            idx.unattributed["no event data"] += 1
            continue
        section, ag, ap, tg, tp = FIELD_MAP[_eid(e)]
        h, ts = host_of(e, idx), iso_z(e.get("timestamp"))
        sides = e.get("_sides") or ("as_actor", "as_target")    # Juggernaut: the side(s) SQL did not count
        if "as_actor" in sides:
            r = _attach(e, h, ts, section, ag, ap, "as_actor")
            if isinstance(r, str):
                idx.unattributed[r] += 1
            else:
                idx._event_actor[id(e)] = r.ref
        if tg and "as_target" in sides:
            r2 = _attach(e, h, ts, section, tg, tp, "as_target")
            if isinstance(r2, str):
                idx.unattributed[f"target: {r2}"] += 1
    for n in idx.nodes.values():
        if n.start_ev is not None:
            idx._event_actor[id(n.start_ev)] = n.ref
        if n.end_ev is not None:
            idx._event_actor[id(n.end_ev)] = n.ref
        for c in n.corroboration:
            idx._event_actor[id(c)] = n.ref
        for c in n.end_corroboration:          # the second record of an end (A-9)
            idx._event_actor[id(c)] = n.ref
    return idx


# ── Juggernaut ────────────────────────────────────────────────────────────────
# The core (starts, ends, boot markers) is loaded; activity is counted with one
# GROUP BY per side and fetched a page at a time; only activity without a
# usable GUID (rare) is loaded, for the PID fallback.  Copies count once
# (identity + event data, as collapse_copies).

_JM_COLS = ("record_id, event_record_id, event_id, timestamp_utc, channel, provider, computer, source_file, "
            "event_data_json, process_id, thread_id, user_id, level, task, opcode, keywords, version, "
            "event_source_name, correlation_id")
_JM_NAMES = [c.strip() for c in _JM_COLS.split(",")]
_IDENT_SQL = ("lower(trim(coalesce(computer, ''))), lower(trim(coalesce(channel, ''))), event_id, timestamp_utc, "
              "coalesce(CAST(event_record_id AS VARCHAR), CAST(record_id AS VARCHAR)), event_data_json, "
              # the System content record_identity compares, normalised as content_digest
              # does: a Level / UserID / PID variant is another record, not a copy (FH-02)
              + ", ".join(f"coalesce(nullif(lower(trim(CAST({f} AS VARCHAR))), '0'), '')" for f in
                          ("provider", "event_source_name", "level", "task", "opcode", "keywords", "version",
                           "user_id", "process_id", "thread_id", "correlation_id")))

CORE_SQL = (f"(lower(provider) = '{SYSMON}' AND event_id IN (1, 5)) OR "
            f"(lower(provider) = '{SECURITY}' AND event_id IN (4688, 4689, 4608)) OR "
            f"(lower(provider) = '{KERNEL_GENERAL}' AND event_id = 12)")


def _guid_sql(field_name: str) -> str:
    return f"lower(trim(BOTH '{{}}' FROM coalesce(json_extract_string(event_data_json, '$.{field_name}'), '')))"


def _row_event(row) -> dict:
    import json
    d = dict(zip(_JM_NAMES, row))
    try:
        ed = json.loads(d.pop("event_data_json") or "{}")
    except ValueError:
        ed = {}
    d["event_data"] = ed if isinstance(ed, dict) else {}
    d["timestamp"] = d.pop("timestamp_utc")
    return d


def _shards(parquet_dir):
    import json
    with open(os.path.join(parquet_dir, "parquet_manifest.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _jm_query(parquet_dir, sql, params=None, con=None):
    import duckdb
    from evtx_tool.core.heavyweight.sql_paths import sql_path_list
    shards = _shards(parquet_dir)
    if not shards:
        return []
    own = con is None
    con = con or duckdb.connect()
    if own:
        configure(con)
    try:
        # replace, not format: the SQL holds literal braces ('{}' trims, '{36}' in a regex)
        return con.execute(sql.replace("{src}", f"parquet_scan({sql_path_list(shards)})"), params or []).fetchall()
    finally:
        if own:
            con.close()


_SPILL_DIR: str | None = None


def spill_dir() -> str:
    """A private folder for DuckDB's spill files, removed at exit.  DuckDB's
    default is ".tmp" in the current folder (wherever the app was started)."""
    global _SPILL_DIR
    if _SPILL_DIR is None or not os.path.isdir(_SPILL_DIR):
        import atexit
        import shutil
        import tempfile
        _SPILL_DIR = tempfile.mkdtemp(prefix="eventhawk_pidx_")
        atexit.register(shutil.rmtree, _SPILL_DIR, True)
    return _SPILL_DIR


def configure(con) -> None:
    """Bound DuckDB's memory for the index scans (every Sysmon row's JSON is
    read): without it one 2 GB log took 2.3 GB; above the cap it spills to a
    private temp folder."""
    for stmt in ("SET threads = 2", "SET memory_limit = '1GB'", "SET preserve_insertion_order = false",
                 "SET temp_directory = '" + spill_dir().replace("'", "''") + "'"):
        try:
            con.execute(stmt)
        except Exception:                                   # noqa: BLE001
            pass


def _valid_guid_sql(expr: str) -> str:
    return (f"(length({expr}) = 36 AND {expr} <> '{NULL_GUID}' "
            f"AND regexp_full_match({expr}, '[0-9a-f-]{{36}}'))")


def _case_sql(side: str, what: str) -> str:
    """The JSON field of *what* (guid | pid | image) for *side*, chosen per event ID
    from FIELD_MAP, as one CASE expression: one scan serves every event ID."""
    idx = {("as_actor", "guid"): 1, ("as_actor", "pid"): 2, ("as_target", "guid"): 3, ("as_target", "pid"): 4}
    whens = []
    for e, spec in sorted(FIELD_MAP.items()):
        if what == "image":
            f = spec[1] if side == "as_actor" else spec[3]
            if f is None:
                continue
            f = "SourceImage" if f.startswith("Source") else ("TargetImage" if f.startswith("Target") else "Image")
        else:
            f = spec[idx[(side, what)]]
            if f is None:
                continue
        whens.append(f"WHEN {int(e)} THEN json_extract_string(event_data_json, '$.{f}')")
    return f"(CASE event_id {' '.join(whens)} END)"


def _gnorm(expr: str) -> str:
    return f"lower(trim(BOTH '{{}}' FROM coalesce({expr}, '')))"


_ACT_IDS = ", ".join(str(e) for e in sorted(FIELD_MAP))
_TGT_IDS = ", ".join(str(e) for e, s in sorted(FIELD_MAP.items()) if s[3])


def jm_core_count(parquet_dir, con=None) -> int:
    """Rows Juggernaut loads for the index: the core plus activity without a usable GUID."""
    rows = _jm_query(parquet_dir, f"SELECT count(*) FROM {{src}} WHERE {CORE_SQL}", con=con)
    if not rows:                    # a dataset with no shard (no event was read)
        return 0
    return int(rows[0][0]) + len(_fallback_rows(parquet_dir, con, count_only=True))


def _fallback_rows(parquet_dir, con=None, count_only=False):
    """Activity rows with a side whose GUID is unusable (SQL cannot attribute
    that side), with ``_sides`` naming those sides."""
    ga, gt = _gnorm(_case_sql("as_actor", "guid")), _gnorm(_case_sql("as_target", "guid"))
    a_bad = f"NOT {_valid_guid_sql(ga)}"
    t_bad = f"(event_id IN ({_TGT_IDS}) AND NOT {_valid_guid_sql(gt)})"
    cols = "record_id" if count_only else _JM_COLS
    rows = _jm_query(parquet_dir, (
        f"SELECT {cols}, a_bad, t_bad FROM (SELECT *, {a_bad} AS a_bad, {t_bad} AS t_bad FROM {{src}} "
        f"WHERE lower(provider) = '{SYSMON}' AND event_id IN ({_ACT_IDS})) WHERE a_bad OR t_bad"), con=con)
    if count_only:
        return rows
    out = []
    for row in rows:
        ev = _row_event(row[:-2])
        ev["_sides"] = tuple(s for s, bad in (("as_actor", row[-2]), ("as_target", row[-1])) if bad)
        out.append(ev)
    return out


# Distinct events one counting pass groups at most (about 40 bytes each in
# DuckDB's hash table): passes split the events by their hash, so memory stays
# inside configure()'s 1 GB whatever the dataset's size.
DEDUP_ROWS_PER_PASS = 2_000_000


def _jm_side_counts(parquet_dir, side, ids, should_stop=lambda: False, con=None):
    """[(computer, file key, event ID, GUID, distinct events, image, PID)] for
    one side's activity, copies of a record counted once -- or None if stopped.

    Copies count once: distinct 64-bit hashes of identity + event data.  Not
    count(DISTINCT h) over text keys: DuckDB keeps a DISTINCT aggregate's hash
    sets in memory, and a 4.8 GB Sysmon set (4.5 million events) ran out of
    its 1 GB budget (user report 2026-11-22).  One scan stores two integers
    per event -- the process key k and the content hash h -- in a temporary
    table (16 bytes an event, which DuckDB can move to disk); it is grouped in
    passes split by h, so copies (equal h) always meet in one pass.  The text
    of each key comes from one query grouped per process."""
    import duckdb
    from evtx_tool.core.heavyweight.sql_paths import sql_path_list
    g = _gnorm(_case_sql(side, "guid"))
    sf = "CASE WHEN trim(coalesce(computer, '')) = '' THEN source_file ELSE '' END"
    where = f"WHERE lower(provider) = '{SYSMON}' AND event_id IN ({ids})"
    shards = _shards(parquet_dir)
    if not shards:
        return []
    own = con is None
    if own:
        con = duckdb.connect()
        configure(con)
    src = f"parquet_scan({sql_path_list(shards)})"
    table = f"pidx_kh_{'a' if side == 'as_actor' else 't'}"
    try:
        meta = con.execute(
            f"SELECT hash(computer, sf, event_id, g), computer, sf, event_id, g, any_value(img), any_value(pid) "
            f"FROM (SELECT computer, {sf} AS sf, event_id, {g} AS g, {_case_sql(side, 'image')} AS img, "
            f"{_case_sql(side, 'pid')} AS pid FROM {src} {where}) WHERE {_valid_guid_sql('g')} "
            f"GROUP BY computer, sf, event_id, g").fetchall()
        keys = {}
        for k, *rest in meta:
            if k in keys:      # two processes with one 64-bit key: their counts would merge
                raise RuntimeError("process index: two processes share a 64-bit key; counts cannot be kept apart")
            keys[k] = rest
        if should_stop():
            return None
        con.execute(f"CREATE OR REPLACE TEMP TABLE {table} AS SELECT k, h FROM ("
                    f"SELECT hash(computer, {sf}, event_id, {g}) AS k, {g} AS g, hash({_IDENT_SQL}) AS h "
                    f"FROM {src} {where}) WHERE {_valid_guid_sql('g')}")
        total = con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        passes = max(1, -(-int(total) // DEDUP_ROWS_PER_PASS))
        counts: dict = {}
        for i in range(passes):
            if should_stop():
                return None
            part = f" WHERE h % {passes} = {i}" if passes > 1 else ""
            for k, n in con.execute(f"SELECT k, count(*) FROM (SELECT k, h FROM {table}{part} GROUP BY k, h) "
                                    f"GROUP BY k").fetchall():
                counts[k] = counts.get(k, 0) + int(n)
    finally:
        try:
            con.execute(f"DROP TABLE IF EXISTS {table}")
        except Exception:                                          # noqa: BLE001
            pass
        if own:
            con.close()
    missing = set(counts) - set(keys)
    if missing:
        raise RuntimeError(f"process index: {len(missing):,} counted key(s) have no process row")
    return [(c, f, e, gg, counts.get(k, 0), img, pid) for k, (c, f, e, gg, img, pid) in keys.items()]


def build_jm(parquet_dir, should_stop=lambda: False, con=None) -> ProcessIndex | None:
    """The same index from a Juggernaut dataset.  Returns None when stopped."""
    core = [_row_event(r) for r in _jm_query(parquet_dir, f"SELECT {_JM_COLS} FROM {{src}} WHERE {CORE_SQL}",
                                             con=con)]
    if should_stop():
        return None
    fb = _fallback_rows(parquet_dir, con)
    if should_stop():
        return None
    # Every Computer spelling of the dataset (and blank-Computer files), so
    # the host map joins the names host identity links, as in Normal mode.
    names = _jm_query(parquet_dir, ("SELECT DISTINCT computer, CASE WHEN trim(coalesce(computer, '')) = '' "
                                    "THEN source_file ELSE '' END FROM {src}"), con=con)
    idx = build(core, fb, names=names)
    idx._jm_dir = parquet_dir
    idx._jm_counts = {}
    for side, ids in (("as_actor", _ACT_IDS), ("as_target", _TGT_IDS)):
        if should_stop():
            return None
        rows = _jm_side_counts(parquet_dir, side, ids, should_stop, con)
        if rows is None:
            return None
        for comp, sf, eid, guid, n, image, pid in rows:
            h = host_of({"computer": comp, "source_file": sf}, idx)
            ref = ref_for_process(h, guid=guid)
            node = idx.nodes.get(ref)
            if node is None:
                node = _new_node(idx, ref, h, image=str(image or ""), pid=_pid(pid), guid=guid, orphan=True,
                                 source="sysmon")
            sec = FIELD_MAP[int(eid)][0]
            idx._jm_counts[(ref, sec, side)] = idx._jm_counts.get((ref, sec, side), 0) + int(n)
    return idx


def duration_text(n: ProcessNode) -> str:
    """Lifetime in words: Unavailable unless an end event exists."""
    if n.start is None or n.end is None:
        return "Unavailable (no end event in the loaded logs)"
    a, b = _dt(n.start), _dt(n.end)
    if a is None or b is None:
        return "Unavailable"
    if b < a:
        return "Unavailable (the end is logged before the start: the clock was probably changed)"
    return str(timedelta(seconds=round((b - a).total_seconds(), 3)))


# ── resolving process references (case notes, links between views) ───────────

def hosts_compatible(a, b, hostmap=None) -> bool:
    """True when host keys *a* and *b* can name one machine: equal, joined by
    the dataset's host map, or one the short name of the other ("ws1" and
    "ws1.corp.example"; never "ws1.a" and "ws1.b").  A reference saved with
    other logs loaded keeps resolving (A-2)."""
    a, b = str(a or ""), str(b or "")
    if a == b:
        return True
    if a.startswith(UNKNOWN) or b.startswith(UNKNOWN):
        return False
    if hostmap is not None:
        try:
            if hostmap.key(a, "") == b or hostmap.key(b, "") == a:
                return True
        except Exception:                                          # noqa: BLE001
            pass
    from evtx_tool.core.host_identity import is_ip_literal
    (fa, sa), (fb, sb) = name_key(a), name_key(b)
    if is_ip_literal(fa) or is_ip_literal(fb):
        return False
    return sa == sb and ("." not in fa or "." not in fb)


def _resolve_process(ref, ctx):
    """A process ref against ctx.extra["process_index"]: the node, or -- for a
    Security 4688 process now folded into its Sysmon process -- that Sysmon
    node (the case records the alias).  A ref saved while other logs were
    loaded (the host key then named the machine differently) matches the same
    GUID, or the same PID / start / start event, on a compatible host."""
    from evtx_tool.core.evidence_ref import Resolved
    idx = ctx.extra.get("process_index") if ctx is not None else None
    if idx is None:
        return Resolved("unresolved")
    n = idx.nodes.get(ref)
    if n is not None:
        return Resolved("loaded", n, [n])
    hm = getattr(idx, "hostmap", None)
    if ref.kind == "process":
        alt = [m for r, m in idx.nodes.items() if r.kind == "process" and r.key[1] == ref.key[1]
               and hosts_compatible(ref.key[0], r.key[0], hm)]
    else:
        alt = [m for r, m in idx.nodes.items() if r.kind == "process-inferred" and r.key[1:] == ref.key[1:]
               and hosts_compatible(ref.key[0], r.key[0], hm)]
    if len(alt) == 1:
        return Resolved("loaded", alt[0], alt)
    if len(alt) > 1:
        return Resolved("ambiguous", None, alt)
    if ref.kind == "process-inferred" and ref.key[3] is not None:
        hits = [m for m in idx.nodes.values() if any(ref_for_event(c) == ref.key[3] for c in m.corroboration)]
        if len(hits) == 1:
            return Resolved("loaded", hits[0], hits)
        if len(hits) > 1:
            return Resolved("ambiguous", None, hits)
    return Resolved("not-loaded")


def _register_resolvers():
    from evtx_tool.core.evidence_ref import register_resolver
    register_resolver("process", _resolve_process)
    register_resolver("process-inferred", _resolve_process)


_register_resolvers()


# ── search and the per-program summary (Process Dossier) ─────────────────────

@dataclass
class Group:
    image: str
    cmdline: str | None
    instances: list                      # ProcessNode, by start
    first: str = ""
    last: str = ""
    parents: list = field(default_factory=list)
    users: list = field(default_factory=list)
    hosts: list = field(default_factory=list)


@dataclass
class Aggregate:
    image: str
    instances: int
    cmdlines: list
    parents: list
    users: list
    hosts: list
    first: str
    last: str
    section_totals: dict
    start_unknown: int = 0               # instances whose start is not in the logs (L3-11)


def _hashes(n: ProcessNode) -> str:
    ed = (n.start_ev or {}).get("event_data") or {}
    return str(_get(ed, "Hashes") or "").lower()


def _matches(n: ProcessNode, q: str) -> bool:
    ql = q.lower()
    # A number is a PID: "4" matched 6,486 processes by any "4" in a path or
    # command line, 23 of them PID 4 (Claude audit 4, L3-08).
    import re as _re
    if _re.fullmatch(r"\d+|0x[0-9a-f]+", ql):
        p = _pid(q)
        return p is not None and n.pid == p
    img = (n.image or "").lower()
    if ql in img or ql == os.path.basename(img.replace("\\", "/")):
        return True
    if n.cmdline and ql in n.cmdline.lower():
        return True
    if len(ql) in (32, 40, 64) and all(c in "0123456789abcdef" for c in ql) and ql in _hashes(n):
        return True
    if "=" in ql:
        # "SHA256=<hex>", or a whole Sysmon Hashes value pasted in: the hash
        # was searched with its prefix and matched nothing (Gemini audit 4,
        # GEM4-110).  Any of the given hashes matches.
        import re as _re
        hs = _hashes(n)
        for algo, val in _re.findall(r"([a-z0-9-]+)\s*=\s*([0-9a-f]+)", ql):
            if (algo.replace("-", "") in ("md5", "sha1", "sha256", "imphash")
                    and len(val) in (32, 40, 64) and val in hs):
                return True
    p = _pid(q)
    if p is not None and n.pid == p and (q.lower().startswith("0x") or q.isdigit()):
        return True
    g = _guid(q)
    return g is not None and n.guid == g


def _uniq(xs):
    return sorted({x for x in xs if x})


def search(index: ProcessIndex, query: str) -> list:
    """Processes matching an image name or path, command-line text, a hash, a
    PID (decimal or hex) or a GUID, grouped by image and identical command line."""
    q = str(query or "").strip()
    if not q:
        return []
    groups: dict = {}
    for n in index.nodes.values():
        if n.placeholder or not _matches(n, q):
            continue
        groups.setdefault(((n.image or "").lower(), n.cmdline), []).append(n)
    out = []
    for (_img, cmd), nodes in groups.items():
        nodes.sort(key=lambda n: n.start or "")
        starts = [n.start for n in nodes if n.start]
        parents = [index.nodes[n.parent_ref].image if n.parent_ref in index.nodes else "" for n in nodes]
        out.append(Group(nodes[0].image, cmd, nodes, min(starts) if starts else "", max(starts) if starts else "",
                         _uniq(parents), _uniq(n.user for n in nodes), _uniq(n.host for n in nodes)))
    out.sort(key=lambda g: (-len(g.instances), g.image.lower(), g.cmdline or ""))
    return out


def aggregate(index: ProcessIndex, image: str) -> Aggregate:
    """Everything one program did: every instance whose image (or file name) is *image*."""
    il = str(image or "").strip().lower()
    nodes = [n for n in index.nodes.values() if not n.placeholder and n.image
             and (n.image.lower() == il or os.path.basename(n.image.lower().replace("\\", "/")) == il)]
    starts = [n.start for n in nodes if n.start]
    totals = {}
    for sec in SECTIONS:
        t = sum(index.section_count(n.ref, sec) for n in nodes)
        if t:
            totals[sec] = t
    return Aggregate(image, len(nodes), _uniq(n.cmdline for n in nodes),
                     _uniq(index.nodes[n.parent_ref].image if n.parent_ref in index.nodes else "" for n in nodes),
                     _uniq(n.user for n in nodes), _uniq(n.host for n in nodes),
                     min(starts) if starts else "", max(starts) if starts else "", totals,
                     sum(1 for n in nodes if not n.start))


def _render_process(note, resolved, ctx):
    """Case pack: a compact copy of a referenced process."""
    from evtx_tool.output.dossier_export import identity_pairs
    idx = ctx.extra.get("process_index") if ctx is not None else None
    n = getattr(resolved, "obj", None) if resolved is not None and resolved.state == "loaded" else None
    if n is None or idx is None:
        return [("State", "the process index was not built for this pack; snapshot shown above")]
    rows = [(k, v) for k, v in identity_pairs(n, idx) if k in ("Image", "Host", "PID", "Identity", "Command line",
                                                             "User", "Start", "End", "Lifetime", "Parent image")]
    rows.append(("Activity", ", ".join(f"{s} {idx.section_count(n.ref, s):,}" for s in SECTIONS
                                       if idx.section_count(n.ref, s)) or "none in the loaded logs"))
    return rows


def _register_renderers():
    from evtx_tool.output.case_sections import register
    register("process", _render_process)
    register("process-inferred", _render_process)


_register_renderers()
