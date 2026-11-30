"""What the loaded logs can show: data coverage for the 2.0 views.

Process Dossier, Network Provenance and Persistence depend on event types that
are often absent: Sysmon is not installed on Windows by default, its
configuration decides which event IDs it writes, and several Security events
need an audit policy.  Every view therefore asks this module, per host and per
section, whether its inputs were observed, and says so in words
(coverage_text).  Nothing here reads event data beyond the 4688 command line.

* Sysmon is recognised only by provider ``Microsoft-Windows-Sysmon``, never by
  channel or file name (Windows Event Forwarding moves it into
  ForwardedEvents).
* Hosts are the host-identity groups the joins use; a blank Computer is its
  own host per source file, never one shared "(unknown)" machine.
* Counts are kept raw and once per record (copies of a log collapse on
  ``record_identity``); first / last times are kept per source and event ID,
  never as one union span: presence and range do not prove the source logged
  continuously, so "Full" means "the event types were observed".
* Files that loaded nothing, failed or were cut short come from the input
  inventory, which both modes pass in.

Normal mode: ``Coverage.from_events(events, inventory)``.  Juggernaut:
``Coverage.from_rows(rows, cmdline_rows, inventory)`` over ``COVERAGE_SQL`` /
``CMDLINE_SQL``, so it never loads events.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum

from evtx_tool.core.host_identity import UNKNOWN, HostIdentity, inputs_from_events, iso_z, name_key
from evtx_tool.core.record_identity import record_identity

SYSMON = "microsoft-windows-sysmon"
SECURITY = "microsoft-windows-security-auditing"
SCM = "service control manager"
TASKSCHED = "microsoft-windows-taskscheduler"
WMI = "microsoft-windows-wmi-activity"
BITS = "microsoft-windows-bits-client"
PS = "microsoft-windows-powershell"
PS_CLASSIC = "powershell"


class State(Enum):
    FULL = "full"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class FileOutcome:
    path: str
    size: int
    events: int
    skipped: int = 0
    truncated: bool = False
    error: str | None = None


@dataclass
class Inventory:
    files: list = field(default_factory=list)


def inventory_from_outcomes(outcomes) -> Inventory:
    """Normal mode: the engine's per-file outcomes (ProcessingEngine.state.file_outcomes)."""
    return Inventory([FileOutcome(str(o.get("path") or ""), int(o.get("size") or 0), int(o.get("records") or 0),
                                  int(o.get("skipped") or 0), bool(o.get("cut")), o.get("error") or None)
                      for o in outcomes or []])


def inventory_from_jm_stats(stats: dict) -> Inventory:
    """Juggernaut: the engine's per-source parse stats (HeavyweightEngine.last_parse_stats)."""
    files = []
    for path, v in (stats or {}).items():
        if not isinstance(v, dict):
            continue
        if path == "__shard_write_loss__":
            # Rows parsed but lost writing the shards: evidence the dataset does
            # not hold, so it is part of the inventory (FH-06).
            lost = int(v.get("rows_lost_to_write_failure") or 0)
            if lost:
                files.append(FileOutcome("[Juggernaut storage]", 0, 0, lost, False,
                                         f"{lost:,} parsed rows were lost writing the Parquet shards"))
            continue
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        files.append(FileOutcome(path, size, int(v.get("iterated") or 0),
                                 int(v.get("json_errors") or 0) + int(v.get("extract_errors") or 0)
                                 + int(v.get("missing_vs_expected") or 0),
                                 bool(v.get("stream_error") or v.get("truncation")),
                                 v.get("open_error") or None))
    return Inventory(files)


@dataclass(frozen=True)
class Source:
    """One input: a provider and the event IDs that count for it."""
    provider: str
    eids: frozenset
    label: str          # how the notes name it, e.g. "Sysmon Event ID 12, 13 or 14"


def _ids(eids) -> str:
    s = [str(i) for i in sorted(eids)]
    return s[0] if len(s) == 1 else ", ".join(s[:-1]) + " or " + s[-1]


def _src(provider, eids, what="Sysmon"):
    eids = frozenset(eids)
    return Source(provider, eids, f"{what} Event ID {_ids(eids)}")


S = {
    "sysmon_start": _src(SYSMON, {1}),
    "sec_start": _src(SECURITY, {4688}, "Security"),
    "files": _src(SYSMON, {2, 9, 11, 15, 23, 26}),      # the dossier's files section (A-8)
    "registry": _src(SYSMON, {12, 13, 14}),
    "network": _src(SYSMON, {3}),
    "dns": _src(SYSMON, {22}),
    "images": _src(SYSMON, {7}),
    "injection": _src(SYSMON, {8, 10, 25}),
    "pipes": _src(SYSMON, {17, 18}),
    "sysmon_wmi": _src(SYSMON, {19, 20, 21}),
    "ps": Source(PS, frozenset({4103, 4104}), "PowerShell Event ID 4103 or 4104"),
    "ps_classic": Source(PS_CLASSIC, frozenset({400, 403, 600, 800}), "Windows PowerShell Event ID 400-800"),
    "logon": _src(SECURITY, {4624}, "Security"),
    "scm": Source(SCM, frozenset({7045, 7040}), "System Event ID 7045 or 7040"),
    "scm_install": Source(SCM, frozenset({7045}), "System Event ID 7045"),
    "sec_service": _src(SECURITY, {4697}, "Security"),
    "sec_tasks": Source(SECURITY, frozenset({4698, 4699, 4700, 4701, 4702}), "Security Event ID 4698-4702"),
    "ts_tasks": Source(TASKSCHED, frozenset({106, 140, 141}), "the TaskScheduler log (106, 140, 141)"),
    "accounts": Source(SECURITY, frozenset({4720, 4722, 4724, 4725, 4726, 4738}),
                       "Security Event ID 4720, 4722, 4724, 4725, 4726 or 4738"),
    "groups": _src(SECURITY, {4728, 4729, 4732, 4733, 4756, 4757}, "Security"),
    "sec_registry": _src(SECURITY, {4657}, "Security"),
    "wmi_activity": Source(WMI, frozenset({5861}), "WMI-Activity Event ID 5861"),
    "driver_loads": _src(SYSMON, {6}),
    "startup": _src(SYSMON, {11}),
    # Deletions alone: Sysmon logs each event type by its own rule, so 23 / 26
    # do not prove file creations are logged (audit 2.0j J-1).
    "startup_del": Source(SYSMON, frozenset({23, 26}), "Sysmon Event ID 23 or 26 (file deletions only)"),
    "bits": Source(BITS, frozenset({3, 4, 5, 59, 60, 61, 16403}), "the BITS client log"),
}


@dataclass(frozen=True)
class Requirement:
    full: tuple            # any of these sources present -> Full
    partial: tuple = ()    # else any of these -> Partial
    label: str = ""        # the mechanism / section as the notes name it


REQUIREMENTS = {
    ("process", "overall"): Requirement(("sysmon_start",), ("sec_start",), "process starts"),
    ("process", "files"): Requirement(("files",)),
    ("process", "registry"): Requirement(("registry",)),
    ("process", "network"): Requirement(("network",)),
    ("process", "dns"): Requirement(("dns",)),
    ("process", "images"): Requirement(("images",)),
    ("process", "injection"): Requirement(("injection",)),
    ("process", "pipes"): Requirement(("pipes",)),
    ("process", "wmi"): Requirement(("sysmon_wmi",)),
    ("process", "powershell"): Requirement(("ps", "ps_classic")),
    ("process", "session"): Requirement(("logon",)),
    ("network", "connections"): Requirement(("network",)),
    ("network", "dns"): Requirement(("dns",)),
    # Sysmon registry events show service ImagePath / Start changes (live audit:
    # 88 such services sat beside "not covered").
    ("persistence", "services"): Requirement(("scm",), ("sec_service", "registry"), "Services"),
    ("persistence", "tasks"): Requirement(("sec_tasks",), ("ts_tasks",), "Scheduled tasks"),
    ("persistence", "accounts"): Requirement(("accounts",), (), "Accounts"),
    ("persistence", "groups"): Requirement(("groups",), (), "Group membership"),
    ("persistence", "autostart"): Requirement(("registry",), ("sec_registry",),
                                              "Run keys and other autostart registry entries"),
    ("persistence", "wmi"): Requirement(("sysmon_wmi",), ("wmi_activity",), "WMI event subscriptions"),
    ("persistence", "driver_services"): Requirement(("scm_install",), ("sec_service",), "Driver services"),
    ("persistence", "driver_loads"): Requirement(("driver_loads",), (), "Driver loads"),
    ("persistence", "startup"): Requirement(("startup",), ("startup_del",), "Startup-folder files"),
    ("persistence", "bits"): Requirement(("bits",), (), "BITS jobs"),
}

SECTIONS = {
    "process": ["overall", "files", "registry", "network", "dns", "images", "injection", "pipes", "wmi",
                "powershell", "session"],
    "network": ["overall", "connections", "dns", "no_observed"],
    "persistence": ["services", "tasks", "accounts", "groups", "autostart", "wmi", "driver_services",
                    "driver_loads", "startup", "bits"],
}

# Juggernaut: one aggregate over the shards.  file_key keeps a blank Computer
# apart per source file; unique counts the record identity once across copies.
COVERAGE_SQL = (
    "SELECT provider, event_id, computer, "
    "CASE WHEN trim(coalesce(computer, '')) = '' THEN source_file ELSE '' END AS file_key, "
    "count(*) AS raw, "
    "count(DISTINCT (lower(trim(coalesce(computer, ''))), lower(trim(coalesce(channel, ''))), event_id, "
    "timestamp_utc, coalesce(CAST(event_record_id AS VARCHAR), CAST(record_id AS VARCHAR)))) AS uniq, "
    "min(timestamp_utc), max(timestamp_utc) "
    "FROM parquet_scan({src}) GROUP BY 1, 2, 3, 4")
CMDLINE_SQL = (
    "SELECT computer, CASE WHEN trim(coalesce(computer, '')) = '' THEN source_file ELSE '' END AS file_key, "
    "count(*), count(*) FILTER (WHERE trim(coalesce(json_extract_string(event_data_json, '$.CommandLine'), "
    "'')) = '') FROM parquet_scan({src}) WHERE event_id = 4688 AND lower(provider) = '" + SECURITY + "' "
    "GROUP BY 1, 2")


def jm_rows(parquet_dir: str):
    """(rows, cmdline_rows) for Coverage.from_rows, from a Juggernaut dataset.
    Raises OSError / ValueError when the manifest cannot be read."""
    import json
    import duckdb
    from evtx_tool.core.heavyweight.sql_paths import sql_path_list
    with open(os.path.join(parquet_dir, "parquet_manifest.json"), encoding="utf-8") as fh:
        shards = json.load(fh)
    if not shards:
        return [], []
    src = sql_path_list(shards)
    con = duckdb.connect()
    try:
        # Spill (under memory pressure) to a private temp folder, never ".tmp"
        # in the folder EventHawk was started from -- possibly beside the evidence (C-2).
        from evtx_tool.analysis.process_index import spill_dir
        con.execute("SET temp_directory = '" + spill_dir().replace("'", "''") + "'")
        return (con.execute(COVERAGE_SQL.format(src=src)).fetchall(),
                con.execute(CMDLINE_SQL.format(src=src)).fetchall())
    finally:
        con.close()


@dataclass
class Need:
    state: State
    missing: list = field(default_factory=list)        # source keys absent everywhere
    present: list = field(default_factory=list)        # source keys present somewhere
    per_host: dict = field(default_factory=dict)       # host -> State
    limited_hosts: list = field(default_factory=list)  # hosts not Full while others are
    cmdline_missing: str = ""                          # "" | "some" | "all"
    no_overlap_hosts: list = field(default_factory=list)
    sysmon_seen: bool = False
    one_type_hosts: list = field(default_factory=list)   # network: hosts with only one of Sysmon 3 / 22


class Coverage:
    def __init__(self) -> None:
        self._stats: dict = {}          # (host, provider, eid) -> [raw, unique, first, last]
        self._cmd: dict = {}            # host -> [total 4688, without command line]
        self._members: dict = {}        # host -> {(Computer, source file)} it stands for
        self.inventory = Inventory([])

    # ── construction ────────────────────────────────────────────────────────

    @staticmethod
    def _host_fn(hosts: HostIdentity | None):
        def host(computer, source_file):
            comp = str(computer or "").strip()
            if name_key(comp)[0] == UNKNOWN:
                # The whole path, as the process index: two folders' Sysmon.evtx
                # are two machines (A-3, as FH-03).
                return f"{UNKNOWN} {os.path.normcase(str(source_file or '')) or 'no file'}"
            if hosts is not None and hosts.knows(comp):
                return hosts.group_of(comp).display_name
            return comp.rstrip(".")
        return host

    @classmethod
    def from_events(cls, events, inventory: Inventory | None = None,
                    hosts: HostIdentity | None = None) -> "Coverage":
        events = list(events)
        if hosts is None:
            hosts = HostIdentity.build(*inputs_from_events(events))
        host = cls._host_fn(hosts)
        self = cls()
        self.inventory = inventory or Inventory([])
        seen: dict = {}
        for ev in events:
            prov = str(ev.get("provider") or "").strip().lower()
            try:
                eid = int(ev.get("event_id"))
            except (TypeError, ValueError):
                continue
            h = host(ev.get("computer"), ev.get("source_file"))
            self._members.setdefault(h, set()).add((ev.get("computer"), ev.get("source_file")))
            ts = iso_z(ev.get("timestamp"))
            k = (h, prov, eid)
            st = self._stats.get(k)
            if st is None:
                st = self._stats[k] = [0, 0, ts, ts]
            st[0] += 1
            ident = record_identity(ev)
            ids = seen.setdefault(k, set())
            if ident is None or ident not in ids:
                st[1] += 1
                if ident is not None:
                    ids.add(ident)
            if ts and (not st[2] or ts < st[2]):
                st[2] = ts
            if ts > st[3]:
                st[3] = ts
            if prov == SECURITY and eid == 4688:
                c = self._cmd.setdefault(h, [0, 0])
                c[0] += 1
                ed = ev.get("event_data") or {}
                if not str((ed.get("CommandLine") if isinstance(ed, dict) else "") or "").strip():
                    c[1] += 1
        return self

    @classmethod
    def from_rows(cls, rows, cmdline_rows, inventory: Inventory | None = None,
                  hosts: HostIdentity | None = None) -> "Coverage":
        """*rows*: (provider, event_id, computer, file_key, raw, unique, min_ts, max_ts);
        *cmdline_rows*: (computer, file_key, total, missing)."""
        rows = list(rows)
        if hosts is None:
            from evtx_tool.core.host_identity import NameStat
            names = [NameStat(str(c or ""), str(f or ""), int(raw), iso_z(lo), iso_z(hi))
                     for _p, _i, c, f, raw, _u, lo, hi in rows]
            hosts = HostIdentity.build(names, [])
        host = cls._host_fn(hosts)
        self = cls()
        self.inventory = inventory or Inventory([])
        for prov, eid, comp, fk, raw, uniq, lo, hi in rows:
            try:
                eid = int(eid)
            except (TypeError, ValueError):
                continue
            k = (host(comp, fk), str(prov or "").strip().lower(), eid)
            self._members.setdefault(k[0], set()).add((comp, fk))
            lo, hi = iso_z(lo), iso_z(hi)
            st = self._stats.get(k)
            if st is None:
                self._stats[k] = [int(raw), int(uniq), lo, hi]
            else:       # one host, several spellings or files
                st[0] += int(raw)
                st[1] += int(uniq)
                st[2] = min(x for x in (st[2], lo) if x) if (st[2] or lo) else ""
                st[3] = max(st[3], hi)
        for comp, fk, total, missing in cmdline_rows:
            c = self._cmd.setdefault(host(comp, fk), [0, 0])
            c[0] += int(total)
            c[1] += int(missing)
        return self

    # ── queries ─────────────────────────────────────────────────────────────

    def hosts(self) -> list:
        return sorted({h for h, _p, _i in self._stats}, key=str.casefold)

    def hosts_for(self, key_fn, key) -> list:
        """The coverage hosts whose names *key_fn(computer, source_file)* maps to
        *key* -- how a view keyed otherwise (the process index's host map) finds
        its host here (A-3: matched by lower-case name, a miss fell back to every
        host and the note described the dataset, not the process's host)."""
        return sorted((h for h, ms in self._members.items() if any(key_fn(c, f) == key for c, f in ms)),
                      key=str.casefold)

    def keys(self) -> set:
        return {(p, i) for _h, p, i in self._stats}

    def _rows(self, provider, eid, host=None):
        p = str(provider).lower()
        return [v for (h, pp, i), v in self._stats.items()
                if pp == p and i == int(eid) and (host is None or h == host)]

    def has(self, provider, eid, host=None) -> bool:
        return bool(self._rows(provider, eid, host))

    def raw_count(self, provider, eid, host=None) -> int:
        return sum(v[0] for v in self._rows(provider, eid, host))

    def unique_count(self, provider, eid, host=None) -> int:
        return sum(v[1] for v in self._rows(provider, eid, host))

    def span(self, provider, eid, host):
        r = self._rows(provider, eid, host)
        if not r:
            return None
        firsts = [v[2] for v in r if v[2]]
        return (min(firsts) if firsts else "", max(v[3] for v in r))

    def overlap(self, sources, host):
        """(ranges, gaps): the time where every (provider, eid) in *sources* was
        observed on *host* -- one range or none -- and the parts of their union
        outside it."""
        spans = [self.span(p, i, host) for p, i in sources]
        if any(s is None or not s[0] for s in spans):
            return [], []
        lo, hi = max(s[0] for s in spans), min(s[1] for s in spans)
        u_lo, u_hi = min(s[0] for s in spans), max(s[1] for s in spans)
        if lo > hi:
            return [], [(u_lo, u_hi)]
        gaps = [g for g in ((u_lo, lo), (hi, u_hi)) if g[0] < g[1]]
        return [(lo, hi)], gaps

    def source_present(self, key, host=None) -> bool:
        s = S[key]
        return any(self.has(s.provider, i, host) for i in s.eids)

    def sysmon_seen(self) -> bool:
        return any(p == SYSMON for _h, p, _i in self._stats)

    def cmdline(self, host=None):
        """(4688 total, without command line) on *host* or everywhere."""
        vals = [v for h, v in self._cmd.items() if host is None or h == host]
        return sum(v[0] for v in vals), sum(v[1] for v in vals)

    def empty_files(self) -> list:
        return [f for f in self.inventory.files if not f.error and f.events == 0]

    def failed_files(self) -> list:
        return [f for f in self.inventory.files if f.error]

    def cut_files(self) -> list:
        return [f for f in self.inventory.files if f.truncated or f.skipped]


def _combine(per_host: dict) -> State:
    states = set(per_host.values())
    if not states or states == {State.UNAVAILABLE}:
        return State.UNAVAILABLE
    if states == {State.FULL}:
        return State.FULL
    return State.PARTIAL


def _req_state(cov: Coverage, req: Requirement, host) -> State:
    if any(cov.source_present(k, host) for k in req.full):
        return State.FULL
    if any(cov.source_present(k, host) for k in req.partial):
        return State.PARTIAL
    return State.UNAVAILABLE


def need(cov: Coverage, feature: str, section: str, hosts=None) -> Need:
    """What *feature* / *section* can show from *cov*, per host and overall."""
    hs = list(hosts) if hosts is not None else cov.hosts()
    n = Need(State.UNAVAILABLE, sysmon_seen=cov.sysmon_seen())
    if feature == "network" and section in ("overall", "no_observed"):
        pair = [(SYSMON, 3), (SYSMON, 22)]
        for h in hs:
            c, d = cov.has(SYSMON, 3, h), cov.has(SYSMON, 22, h)
            if c and d:
                if cov.overlap(pair, h)[0]:
                    n.per_host[h] = State.FULL
                else:
                    n.per_host[h] = State.PARTIAL if section == "overall" else State.UNAVAILABLE
                    n.no_overlap_hosts.append(h)
            elif section == "overall" and (c or d):
                n.per_host[h] = State.PARTIAL
                n.one_type_hosts.append(h)
            else:
                n.per_host[h] = State.UNAVAILABLE
        keys = ("network", "dns")
    else:
        req = REQUIREMENTS[(feature, section)]
        for h in hs:
            n.per_host[h] = _req_state(cov, req, h)
        keys = req.full + req.partial
    n.state = _combine(n.per_host)
    n.present = [k for k in keys if cov.source_present(k)]
    n.missing = [k for k in keys if not cov.source_present(k)]
    if n.state is State.PARTIAL and any(s is State.FULL for s in n.per_host.values()):
        n.limited_hosts = [h for h, s in n.per_host.items() if s is not State.FULL]
    if feature == "process" and section == "overall":
        total, missing = cov.cmdline()
        if total and missing == total:
            n.cmdline_missing = "all"
        elif missing:
            n.cmdline_missing = "some"
    return n
