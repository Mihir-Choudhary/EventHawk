"""
Event Correlation Engine — detect attack chains from sorted event lists.

Approach:
  - Input: list of events already sorted by timestamp (from main process)
  - Builds a pre-index by (computer, event_id) for O(1) sub-list lookups
  - Runs the correlation rules (the _rule_* functions) using the index: time-window rules and three LogonId-session rules
  - Returns list of Chain objects describing detected attack sequences
  - Performance: O(n) index build + O(subset * R) rule scan

correlate(events) -> list[dict]  (each dict = one detected chain)

Perf fixes applied:
  #1 — Pre-index by (computer, event_id): rules do O(1) lookups, not O(n) scans
  #2 — LRU-cached _ts(): avoids re-parsing the same timestamp across rules
  #4 — Removed redundant _sort_by_ts: sub-lists inherit parent sort order

LogonId Session Tracking (3 additional rules):
  - _LogonSessionIndex maps every LogonId to its full session events
  - _rule_logonid_privesc: 4624+4672 matched by exact LogonId (zero overlap FP)
  - _rule_logonid_process_chain: network logon -> process creation via LogonId
  - _rule_multi_host_lateral_movement: same user on 3+ hosts within 30 min
"""

from __future__ import annotations

import logging
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache

from .event_descriptions import LOGON_TYPE_LABEL as _LOGON_TYPE_LABEL

logger = logging.getLogger(__name__)

# ── Timestamp parser (cached) ────────────────────────────────────────────────
# Perf fix #2: LRU cache avoids re-parsing the same timestamp string across
# multiple rules. Timestamps are immutable strings so caching is safe.

@lru_cache(maxsize=65536)
def _ts(ts_str: str) -> datetime | None:
    if not ts_str:
        return None
    # Both "YYYY-MM-DDTHH:MM:SS.ffffffZ" and Juggernaut's "YYYY-MM-DD HH:MM:SS",
    # with the fraction and any UTC offset: cutting them off made two events
    # in one second equal (an effect "at" its cause) and an offset hours off
    # (Gemini audit 7-04).  Same parser as the Around window.
    from evtx_tool.core.time_window import parse_event_ts
    return parse_event_ts(ts_str)


def _ts_key(ts) -> tuple:
    """Sort key for a timestamp string by the instant it names (a naive time is
    UTC); an unreadable one sorts last.  min / max / sorted on the text put
    "15:00+09:00" (06:00Z) after "06:05Z": first and last seen swapped, a
    brute force missed and one 4719 burst split in two (Gemini audit 4,
    GEM4-57)."""
    t = _ts(ts)
    if t is None:
        return (1, 0.0, str(ts or ""))
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (0, t.timestamp(), "")


def _ts_delta(a: str, b: str) -> float:
    """Seconds between two ISO timestamp strings. Returns large number on error."""
    ta, tb = _ts(a), _ts(b)
    if ta is None or tb is None:
        return 9999999.0
    return abs((tb - ta).total_seconds())


def _ts_ge(a: str, b: str) -> bool:
    """Return True if timestamp a >= b using proper datetime comparison."""
    ta, tb = _ts(a), _ts(b)
    if ta is None or tb is None:
        return a >= b  # fallback to string comparison only if parsing fails
    return ta >= tb


# Events whose TargetUserName is the account that logged on / authenticated /
# was locked out; their SubjectUserName is the local caller ("-" on a network
# logon, HOST$ otherwise).  Taking the subject first made "-" one "user" across
# every host (a false lateral-movement chain) (Gemini audit 7-01).
_TARGET_USER_FIRST = frozenset({4624, 4625, 4634, 4647, 4648, 4740, 4768, 4769, 4771, 4776, 4778, 4779})


def _event_fields(ev: dict) -> dict:
    """The event's fields, with those nested in <UserData> (1102 / 104 keep
    Channel and SubjectUserName in <LogFileCleared>) lifted to the top; a
    top-level field wins a name clash, as in the IOC extractor (GEM4-44).
    Real clears read "its name is not logged" and no user (Gemini audit 5,
    GEM5-02)."""
    ed = ev.get("event_data", {}) or {}
    if not isinstance(ed, dict):
        return {}
    if any(isinstance(v, dict) for v in ed.values()):
        from evtx_tool.core.filters import _flatten_fields_into
        flat: dict = {}
        _flatten_fields_into(ed, flat)
        ed = {**flat, **{k: v for k, v in ed.items() if not isinstance(v, dict)}}
    return ed


def _get_user(ev: dict) -> str:
    ed = _event_fields(ev)
    try:
        eid = int(ev.get("event_id") or 0)
    except (TypeError, ValueError):
        eid = 0
    order = (("TargetUserName", "SubjectUserName", "UserName") if eid in _TARGET_USER_FIRST
             else ("SubjectUserName", "TargetUserName", "UserName"))
    for k in order:
        v = str(ed.get(k) or "").strip()
        if v and v != "-":          # "-" is "no account", never a user
            return v.lower()
    # Sysmon's "DOMAIN\user": every Sysmon chain read users [] (Gemini
    # audit 4, GEM4-13).  The name part, as the Security fields give it.
    v = str(ed.get("User") or "").strip()
    if v and v != "-":
        return v.rsplit("\\", 1)[-1].lower()
    return ""


def _get_logon_type(ev: dict) -> str:
    ed = ev.get("event_data", {}) or {}
    return str(ed.get("LogonType", "")).strip()


def _get_auth_pkg(ev: dict) -> str:
    ed = ev.get("event_data", {}) or {}
    return str(ed.get("AuthenticationPackageName", "") or
               ed.get("PackageName", "")).lower()


def _get_ticket_enc(ev: dict) -> str:
    ed = ev.get("event_data", {}) or {}
    return str(ed.get("TicketEncryptionType", "")).lower()


# ── False-positive reduction helpers ─────────────────────────────────────────
# These are shared across rules to apply consistent, well-documented filtering
# decisions rather than ad-hoc per-rule checks.

# Built-in Windows system/service identity names.  These accounts legitimately
# produce events that look exactly like attack patterns (dangerous privileges at
# every service startup, NTLM network logons, scheduled tasks, etc.).
_SYSTEM_ACCOUNT_NAMES = frozenset({
    "system", "local service", "network service", "anonymous logon",
    "iusr", "network", "local system", "defaultaccount", "wdagutilityaccount",
})


def _is_system_user(user: str) -> bool:
    """True for built-in system/service identities that should be skipped in most rules."""
    u = user.lower().strip()
    if u in _SYSTEM_ACCOUNT_NAMES:
        return True
    # NT AUTHORITY\ and NT SERVICE\ prefix accounts (e.g. "nt authority\\system")
    if u.startswith("nt authority\\") or u.startswith("nt service\\"):
        return True
    # Computer/machine accounts always end with $ in Active Directory -- also
    # written as a UPN ("dc01$@corp.example") or "DOMAIN\dc01$": those fired
    # Kerberoasting chains on machine accounts (Gemini audit 4, GEM4-55).
    if u.endswith("$") or u.split("@", 1)[0].endswith("$"):
        return True
    # Windows' per-session virtual accounts: Window Manager (DWM-n) and Font
    # Driver Host (UMFD-n), logged on with high privileges at every boot.
    if re.fullmatch(r"(dwm|umfd)-\d+", u):
        return True
    return False


def _get_substatus(ev: dict) -> str:
    """Return normalised SubStatus hex string from a 4625 failure event (empty if absent)."""
    ed = ev.get("event_data", {}) or {}
    return str(ed.get("SubStatus", "") or "").strip().lower()


def _is_suspicious_service_path(path: str) -> bool:
    """
    Return True when a service binary path falls outside expected Windows / Program
    Files directories.  Legitimate services nearly always live in System32, SysWOW64,
    Windows dir, or Program Files.  Malicious services frequently land in Temp, AppData,
    ProgramData, or user-writable locations.

    Returns False (not suspicious) when path is empty — the calling rule should still
    flag such events and let an analyst investigate.
    """
    if not path:
        return False
    p = (path.lower()
         .replace("\\", "/")
         .strip('"')
         .replace("%systemroot%", "c:/windows")
         .replace("%windir%",     "c:/windows")
         .replace("%programfiles%", "c:/program files"))
    _LEGIT = (
        "c:/windows/system32/",
        "c:/windows/syswow64/",
        "c:/windows/",
        "c:/program files/",
        "c:/program files (x86)/",
    )
    for prefix in _LEGIT:
        if p.startswith(prefix):
            return False
    _SUSPECT = ("/temp/", "/tmp/", "/appdata/", "/programdata/",
                "/users/", "/desktop/", "/downloads/", "/recycle")
    return any(d in p for d in _SUSPECT)


def _format_ts(ts: str) -> str:
    return ts.replace("T", " ").replace("Z", "").replace(" UTC", "")[:19]


# ── Pre-computed event index ─────────────────────────────────────────────────
# Perf fix #1: Build once in correlate(), pass to all rules. Each rule does O(1)
# dict lookups instead of O(n) list comprehensions over the full event list.
# Events arrive pre-sorted by timestamp; sub-lists inherit that order (fix #4).

@lru_cache(maxsize=65536)
def _hk(raw) -> str:
    """The host a correlation rule matches on (see _EventIndex)."""
    from evtx_tool.analysis.host_power import host_key
    return host_key(raw)


class _EventIndex:
    """Pre-indexed view of the sorted event list for fast sub-list lookups."""

    __slots__ = ("by_eid", "by_computer_eid", "by_computer", "all_events")

    def __init__(self, events: list[dict]):
        self.all_events = events
        # Index by event_id -> list[dict] (preserves sort order)
        self.by_eid: dict[int, list[dict]] = defaultdict(list)
        # Index by (computer, event_id) -> list[dict]
        self.by_computer_eid: dict[tuple[str, int], list[dict]] = defaultdict(list)
        # FINDING-20: index by computer -> list[dict] for _rule_log_clearing().
        # Without this, each clearing event triggered an O(n) full scan of
        # all_events to find prior activity on the same computer.  With this
        # index the scan is bounded to events_per_computer, which is typically
        # 100-1000× smaller than the full event list.
        self.by_computer: dict[str, list[dict]] = defaultdict(list)

        # Hosts by host_key (short name, case-folded): a Security log naming
        # "HOST-A.corp.example" and a System log naming "host-a" were two
        # hosts, so the cross-log rules found nothing (Gemini audit 4,
        # GEM4-12).  Lookups go through _hk too.
        for ev in events:
            eid = ev.get("event_id", 0)
            comp = _hk(ev.get("computer", ""))
            self.by_eid[eid].append(ev)
            self.by_computer_eid[(comp, eid)].append(ev)
            self.by_computer[comp].append(ev)

    def get_by_eid(self, *eids: int) -> list[dict]:
        """Get events matching any of the given event IDs."""
        if len(eids) == 1:
            return self.by_eid.get(eids[0], [])
        result: list[dict] = []
        for eid in eids:
            result.extend(self.by_eid.get(eid, []))
        return result

    def get_by_computer_eid(self, computer: str, *eids: int) -> list[dict]:
        """Get events on a specific computer matching any of the given event IDs."""
        computer = _hk(computer)
        if len(eids) == 1:
            return self.by_computer_eid.get((computer, eids[0]), [])
        result: list[dict] = []
        for eid in eids:
            result.extend(self.by_computer_eid.get((computer, eid), []))
        return result

    def get_by_computer(self, computer: str) -> list[dict]:
        return self.by_computer.get(_hk(computer), [])


# ── LogonId Session Index ─────────────────────────────────────────────────────

class _LogonSessionIndex:
    """
    Second index built from the event list.

    Maps every LogonId to its full session: the 4624 logon event, any 4672
    privilege-assignment events, any 4688 process-creation events spawned
    under that session, and the 4647 / 4634 logoff event.

    LogonId field names per event type:
      4624 (logon)      -> TargetLogonId
      4647 (user logoff)-> TargetLogonId
      4634 (logoff)     -> TargetLogonId
      4672 (privs)      -> SubjectLogonId
      4688 (proc)       -> SubjectLogonId

    LogonId 0x0 / 0 / "" are skipped (system noise with no meaningful session).
    """

    __slots__ = ("sessions",)

    _SKIP_IDS = frozenset({"0x0", "0", "", "0x00000000"})

    @staticmethod
    def _norm_lid(raw) -> str:
        """A LogonId compared as a number: "0x4F120" == "0x4f120" == "0x0004f120"."""
        t = str(raw or "").strip().lower()
        try:
            return hex(int(t, 16)) if t.startswith("0x") else (hex(int(t)) if t.isdigit() else t)
        except ValueError:
            return t

    def __init__(self, events: list[dict]):
        # sessions: unique session key -> {"logon": ev|None, "privs": [], "procs": [], "logoff": ev|None}
        #
        # A LogonId is unique per HOST and boot, not globally: sessions are keyed
        # by (computer, LogonId), and a 4624 that reuses a LogonId starts a NEW
        # session.  Events attach to the session open for their key at their
        # time (events are time-ordered), so a process never joins a logon on
        # another host or a logon that came after it (Gemini audit 7-02: keyed
        # by the raw LogonId text, a reused id replaced the earlier logon and
        # took its processes).
        self.sessions: dict[str, dict] = {}
        current: dict[tuple, str] = {}
        counter = [0]

        def _new(k: tuple) -> dict:
            counter[0] += 1
            sk = f"{k[0]}|{k[1]}|{counter[0]}"
            current[k] = sk
            return self.sessions.setdefault(sk, {"logon": None, "privs": [], "procs": [], "logoff": None})

        def _get(k: tuple) -> dict:
            sk = current.get(k)
            return self.sessions[sk] if sk is not None else _new(k)

        def _closed_before(sess: dict, ev: dict) -> bool:
            # *ev* comes after the session's 4634: the LogonId was destroyed,
            # so the event belongs to a later session that reused it, not to
            # this one (Gemini audit 8-07: a process started after the logoff
            # joined the closed session's chain).  A 4647 is only the user's
            # request; logoff work still runs under the session.
            off = sess.get("logoff")
            if off is None or off.get("event_id") != 4634:
                return False
            return not _ts_ge(off.get("timestamp", ""), ev.get("timestamp", ""))

        # In time order: which session an event joins depends on what came
        # before it, and the caller's list is not always sorted.  A stable
        # sort.  One event whose time cannot be read, or naive and aware times
        # mixed, left the whole list unsorted, for every host (Gemini audit 4,
        # GEM4-56): times are compared as instants (a naive time is UTC, as
        # the logs store it) and an unreadable one goes last, in its order.
        _rel = [ev for ev in events if ev.get("event_id", 0) in (4624, 4672, 4688, 4634, 4647)]

        def _instant(ev):
            t = _ts(ev.get("timestamp", ""))
            if t is None:
                return None
            if t.tzinfo is None:
                t = t.replace(tzinfo=timezone.utc)
            return t.timestamp()
        _keys = [_instant(ev) for ev in _rel]
        _rel = [ev for _k, _i, ev in sorted(zip(_keys, range(len(_rel)), _rel),
                                            key=lambda t: (t[0] is None, t[0] or 0.0, t[1]))]
        for ev in _rel:
            eid = ev.get("event_id", 0)
            ed  = ev.get("event_data", {}) or {}
            field = "TargetLogonId" if eid in (4624, 4634, 4647) else "SubjectLogonId"
            raw = str(ed.get(field, "")).strip()
            if raw in self._SKIP_IDS:
                continue
            lid = self._norm_lid(raw)
            if lid in ("0x0", "0"):
                continue
            # One host however it is written (FQDN, short, case): GEM5-07.
            k = (_hk(ev.get("computer") or ""), lid)
            if eid == 4624:
                sess = _get(k)
                if sess["logon"] is not None:
                    sess = _new(k)          # LogonId reused: a new session
                elif sess["privs"] or sess["procs"] or sess["logoff"]:
                    # Events under this LogonId came before this logon: they
                    # belong to an earlier session whose logon is not in the
                    # logs, not to this one -- a 4688 five minutes before the
                    # 4624 was chained as "logon -> process" (Gemini audit 4,
                    # GEM4-01).  Events just before the logon move with it:
                    # Windows writes its 4672 up to ~3.3 s earlier; 1 s left
                    # those privileges off the logon (Gemini audit 4
                    # validation, VAL4-10).  Same window as Logon Sessions.
                    from evtx_tool.analysis.logon_sessions import PRIV_BEFORE_LOGON_SECS
                    old = sess
                    sess = _new(k)
                    t_on = _ts(ev.get("timestamp", ""))
                    for kind in ("privs", "procs"):
                        keep, move = [], []
                        for x in old[kind]:
                            t_x = _ts(x.get("timestamp", ""))
                            d = (t_on - t_x).total_seconds() if t_on is not None and t_x is not None else None
                            # the 4672 window for privileges; a process start
                            # keeps the logon's own second (GEM4-01)
                            same = d is not None and (0.0 <= d <= PRIV_BEFORE_LOGON_SECS if kind == "privs"
                                                      else abs(d) <= 1.0)
                            (move if same else keep).append(x)
                        old[kind], sess[kind] = keep, move
                sess["logon"] = ev
            elif eid in (4672, 4688):
                sess = _get(k)
                if _closed_before(sess, ev):
                    sess = _new(k)          # after the logoff: a later session
                sess["privs" if eid == 4672 else "procs"].append(ev)
            else:
                # 4647 (the user logged off; ignored before, Gemini 8-07) or
                # 4634.  The 4634 Windows writes when the session is destroyed
                # replaces a 4647 as the end; a second end starts a new session.
                sess = _get(k)
                off = sess.get("logoff")
                if off is not None and (off.get("event_id") == 4634 or eid == 4647):
                    sess = _new(k)
                sess["logoff"] = ev


# ── Sysmon ProcessGuid correlation ────────────────────────────────────────────

# Known-bad parent→child spawn pairs (process basename → set of suspicious children).
# Flagging office/browser spawning shells is one of the strongest phishing indicators.
_SUSPICIOUS_SPAWN: dict[str, frozenset] = {
    "winword.exe":  frozenset({"cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","wmic.exe"}),
    "excel.exe":    frozenset({"cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","wmic.exe"}),
    "powerpnt.exe": frozenset({"cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe"}),
    "outlook.exe":  frozenset({"cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe"}),
    "iexplore.exe": frozenset({"cmd.exe","powershell.exe","pwsh.exe","mshta.exe","wscript.exe","cscript.exe"}),
    "msedge.exe":   frozenset({"cmd.exe","powershell.exe","pwsh.exe","mshta.exe"}),
    "chrome.exe":   frozenset({"cmd.exe","powershell.exe","pwsh.exe","mshta.exe"}),
    "acrord32.exe": frozenset({"cmd.exe","powershell.exe","pwsh.exe","wscript.exe"}),
    "acrobat.exe":  frozenset({"cmd.exe","powershell.exe","pwsh.exe","wscript.exe"}),
    "mshta.exe":    frozenset({"cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe"}),
    "wscript.exe":  frozenset({"cmd.exe","powershell.exe","pwsh.exe","mshta.exe"}),
    "cscript.exe":  frozenset({"cmd.exe","powershell.exe","pwsh.exe","mshta.exe"}),
}


def _proc_guid(v) -> str:
    """A Sysmon process GUID as one key: no braces, lower case; "" when unknown.

    The parser stores GUIDs without braces, and Sysmon writes the all-zero GUID
    when it does not know a parent.  Compared in its braced form only, the
    all-zero GUID was a real process: every process with an unknown parent, on
    every host and date, became the child of one invented parent and one
    "Suspicious Spawn Chain".  A braced and an unbraced GUID did not link."""
    g = str(v or "").strip().strip("{}").strip().lower()
    return "" if not g or g.replace("0", "").replace("-", "") == "" else g


def _proc_key(ev: dict, field: str):
    """(host, GUID) of *field* of *ev*, or None when the GUID is unknown.

    A parent links only the children on its own host: keyed on the GUID alone,
    one parent GUID seen on several hosts (cloned machines, or the same value
    in two collections) made one tree, and one chain, across hosts."""
    g = _proc_guid((ev.get("event_data") or {}).get(field))
    if not g:
        return None
    from evtx_tool.analysis.host_power import host_key
    return (host_key(ev.get("computer")), g)


class _GuidIndex:
    """
    Indexes Sysmon EID 1 / Windows EID 4688 events by ProcessGuid and
    ParentProcessGuid to enable exact parent→child process tree reconstruction.

    Built in O(n) with a single pass over all events.
    bool(guid_idx) is False when no Sysmon-style ProcessGuid data is found,
    so the rule that depends on it is never invoked on non-Sysmon datasets
    (zero overhead for pure Windows Security log datasets).
    """
    __slots__ = ("guid_to_event", "children", "_has_data")
    _PROC_EIDS = frozenset({1, 4688})

    def __init__(self, events: list[dict]) -> None:
        self.guid_to_event: dict[str, dict] = {}        # ProcessGuid → creation event
        self.children:      dict[str, list[dict]] = {}  # ParentProcessGuid → child events
        self._has_data = False

        for ev in events:
            ed    = ev.get("event_data", {}) or {}
            guid  = _proc_key(ev, "ProcessGuid")
            pguid = _proc_key(ev, "ParentProcessGuid")

            if not guid:
                continue
            if ev.get("event_id") in self._PROC_EIDS:
                self._has_data = True
                # Keep first seen — if GUID reused across reboots, first is most relevant
                if guid not in self.guid_to_event:
                    self.guid_to_event[guid] = ev
                # Only process-creation events represent actual child processes.
                # Other Sysmon EIDs (7, 10, 11, etc.) use ProcessGuid to identify
                # the *initiating* process, not a new child — exclude them.
                if pguid and pguid != guid:
                    self.children.setdefault(pguid, []).append(ev)

    def __bool__(self) -> bool: return self._has_data
    def __len__(self)  -> int:  return len(self.guid_to_event)


def _rule_guid_process_tree(idx: _EventIndex, guid_idx: _GuidIndex) -> list[dict]:
    """
    Detect suspicious parent→child process chains using Sysmon ProcessGuid linking.

    Only runs when guid_idx is truthy (Sysmon EID 1 data present).
    Severity tiers (highest takes precedence):
      critical — office/browser process spawns a shell (phishing/macro dropper)
      high     — LOLBAS binary appears as a descendant
      medium   — descendant process lands in a suspicious filesystem path

    No bounds: every suspicious tree is a chain and every descendant is in it
    (user, 2026-11-06: "dont hide anything").  It used to stop at 50 chains,
    depth 5 and 20 events per chain, silently.  A visited set still stops cycles.
    """
    from evtx_tool.analysis.ioc_scorer import _LOLBAS, _SUSP_PROC_PATHS

    chains:  list[dict] = []
    emitted: set[str]   = set()

    def _base(ev: dict) -> str:
        ed  = ev.get("event_data", {}) or {}
        img = str(ed.get("Image") or ed.get("NewProcessName") or "").lower()
        return os.path.basename(img)

    def _in_susp_path(ev: dict) -> bool:
        ed  = ev.get("event_data", {}) or {}
        img = str(ed.get("Image") or ed.get("NewProcessName") or "").lower()
        return any(frag in img for frag in _SUSP_PROC_PATHS)

    def _walk(guid: str) -> list[dict]:
        """Every descendant, depth-first in the same order as before (a child,
        then its subtree, then the next child).  Iterative, so no depth can hit
        Python's recursion limit; the visited set prevents duplicate events if
        a GUID is reused across reboots or appears in several places."""
        visited: set = {guid}
        result: list[dict] = []
        stack = [iter(guid_idx.children.get(guid, []))]
        while stack:
            child = next(stack[-1], None)
            if child is None:
                stack.pop()
                continue
            result.append(child)
            cg = _proc_key(child, "ProcessGuid")
            if cg and cg not in visited:
                visited.add(cg)
                stack.append(iter(guid_idx.children.get(cg, [])))
        return result

    def _parent_base(c: dict) -> str:
        """The parent's image name: its own EID 1 when logged, else the
        ParentImage the child event carries (Sysmon records it)."""
        ed = c.get("event_data") or {}
        pg = _proc_key(c, "ParentProcessGuid")
        pev = guid_idx.guid_to_event.get(pg)
        if pev is not None:
            return _base(pev)
        return os.path.basename(str(ed.get("ParentImage") or "").lower())

    # Roots: every logged process, AND every parent GUID that has children but
    # no EID 1 of its own -- a process started before the log (a long-running
    # Office app or browser).  Only logged ones were visited, so their spawns
    # made no chain (Gemini audit 7-10).
    _roots = list(guid_idx.guid_to_event.items())
    _roots += [(pg, None) for pg in guid_idx.children if pg not in guid_idx.guid_to_event]

    for guid, root_ev in _roots:
        if guid in emitted or not guid_idx.children.get(guid):
            continue
        if root_ev is None and all(
                _proc_key(c, "ProcessGuid") in emitted
                for c in guid_idx.children[guid]):
            continue        # an unlogged parent whose trees were already reported

        children  = _walk(guid)
        if not children:
            continue
        root_base = _base(root_ev) if root_ev is not None else _parent_base(guid_idx.children[guid][0])

        severity: str | None = None
        desc:     str | None = None

        # ── Pattern 1: office/browser → shell (critical) ──────────────────────
        # Any parent -> child pair in the tree, not only the root's: a
        # WINWORD -> powershell under an explorer that also started certutil
        # was reported as only "high" (Gemini audit 7-03).
        # The root's own spawn too, when its parent is not logged: an Office
        # app started before the log -> cmd -> certutil was reported from cmd's
        # tree as only "high", and the unlogged WINWORD was then skipped as
        # already reported -- the critical winword -> cmd pair was lost
        # whenever cmd started anything (Gemini audit GEM3-01).
        _own = ([root_ev] if root_ev is not None
                and _proc_key(root_ev, "ParentProcessGuid") not in guid_idx.guid_to_event else [])
        bad_pairs = [(_parent_base(c), c) for c in _own + children
                     if _base(c) in _SUSPICIOUS_SPAWN.get(_parent_base(c), frozenset())]
        if bad_pairs:
            severity = "critical"
            desc = (
                "Suspicious process spawned: "
                + ", ".join(sorted({f"{pb} -> {_base(c)}" for pb, c in bad_pairs}))
                + " — common phishing/macro dropper pattern"
            )

        # ── Pattern 2: LOLBAS as a descendant (high) ──────────────────────────
        if severity is None:
            lolbas_kids = [c for c in children if _base(c) in _LOLBAS]
            if lolbas_kids:
                severity = "high"
                desc = (
                    f"LOLBAS binary spawned under {root_base}: "
                    + ", ".join(sorted({_base(c) for c in lolbas_kids}))
                )

        # ── Pattern 3: descendant in suspicious path (medium) ─────────────────
        if severity is None:
            susp_kids = [c for c in children if _in_susp_path(c)]
            if susp_kids:
                severity = "medium"
                desc = (
                    f"Child process in suspicious path under {root_base}: "
                    + ", ".join(sorted({_base(c) for c in susp_kids}))
                )

        if severity is None:
            continue                 # benign tree, skip

        chains.append(_chain(
            name        = "Sysmon ProcessGuid — Suspicious Spawn Chain",
            tactic      = "Execution",
            severity    = severity,
            description = desc,
            events      = ([root_ev] if root_ev is not None else []) + children,
        ))
        # Mark root AND all descendant GUIDs so intermediate nodes that are
        # also roots (have their own children) don't spawn duplicate sub-chains.
        emitted.add(guid)
        for _ev in children:
            _cg = _proc_key(_ev, "ProcessGuid")
            if _cg:
                emitted.add(_cg)

    # A chain whose events are all in another, larger chain of this rule is a
    # repeat: an unlogged parent's chain holds the subtree already reported
    # (5 of 7 real win7 chains were such subsets; Gemini audit 4, GEM4-14).
    # Only strict subsets go, so every event stays in a chain.
    _sets = [frozenset(id(e) for e in c.get("events") or ()) for c in chains]
    chains = [c for i, c in enumerate(chains)
              if not any(j != i and _sets[i] < _sets[j] for j in range(len(chains)))]
    return chains


# ── Correlation rule definitions ──────────────────────────────────────────────

def _chain(name: str, tactic: str, severity: str, description: str,
           events: list[dict], extra: dict | None = None) -> dict:
    """Build a standardised chain result dict."""
    ts_list = [ev.get("timestamp", "") for ev in events if ev.get("timestamp")]
    first_ts = min(ts_list, key=_ts_key) if ts_list else ""
    last_ts  = max(ts_list, key=_ts_key) if ts_list else ""
    computers = sorted({ev.get("computer", "") for ev in events if ev.get("computer")})
    users     = sorted({u for ev in events if (u := _get_user(ev))})
    c = {
        "rule_name":   name,
        "tactic":      tactic,
        "severity":    severity,
        "description": description,
        "events":      events,
        "first_ts":    first_ts,
        "last_ts":     last_ts,
        "computers":   computers,
        "users":       users,
        "event_count": len(events),
    }
    if extra:
        c.update(extra)
    return c


# ── Rule implementations ──────────────────────────────────────────────────────
# All rules now receive an _EventIndex instead of the raw event list.
# Sub-lists from the index are already sorted (inheriting parent sort order,
# perf fix #4), so no _sort_by_ts() calls are needed.

# Kerberos pre-authentication failed with a wrong password (4771 Status 0x18)
# and NTLM validation with a wrong password (4776 Status 0xC000006A): the
# brute-force and spray rules read 4625 only (Gemini audit 4, GEM4-126).
_KRB_BAD_PW = frozenset({"0x18"})
_NTLM_BAD_PW = frozenset({"0xc000006a"})


def _eid_list(evs) -> str:
    """"4625" or "4625 / 4771" etc.: which failure records a chain holds."""
    return " / ".join(str(e) for e in sorted({ev.get("event_id") for ev in evs if ev.get("event_id")}))


def _failed_auths(idx: _EventIndex, keep) -> list[dict]:
    """Failed authentications: 4625 passing *keep*, plus Security 4771 / 4776
    with a wrong-password status.  A 4771 / 4776 within 2 s of a 4625 for the
    same account on the same computer is the same attempt (a domain
    controller logs both) and counted once.  In time order."""
    base = [ev for ev in idx.get_by_eid(4625) if keep(ev)]
    extra = []
    for ev in idx.get_by_eid(4771, 4776):
        if not _is_security_channel(ev):
            continue
        st = str((_event_fields(ev).get("Status") or "")).strip().lower()
        if st not in (_KRB_BAD_PW if ev.get("event_id") == 4771 else _NTLM_BAD_PW):
            continue
        user = _get_user(ev)
        if not user or _is_system_user(user):
            continue
        extra.append(ev)
    if extra:
        seen = defaultdict(list)
        for ev in base:
            seen[(_hk(ev.get("computer") or ""), _get_user(ev))].append(ev.get("timestamp", ""))
        extra = [ev for ev in extra
                 if not any(_ts_delta(t, ev.get("timestamp", "")) <= 2
                            for t in seen.get((_hk(ev.get("computer") or ""), _get_user(ev)), ()))]
    return sorted(base + extra, key=lambda e: _ts_key(e.get("timestamp", "")))


def _rule_brute_force_success(idx: _EventIndex) -> list[dict]:
    """
    5+ Event 4625 (failed logons) from same computer+user within 5 min,
    followed by 4624 (success) within 2 min of last failure.

    False-positive reductions:
    - Machine and system accounts excluded: service credential re-auth after
      a password rotation produces an identical 5-failure burst legitimately.
    - Soft SubStatus filter: when the field is present, only genuine wrong-password
      codes (0xC000006A, 0xC000006D) count toward the threshold.  Codes for
      disabled / expired / time-restricted accounts are excluded (different
      operational problem, not active brute force).  When SubStatus is absent
      the event is counted anyway for parser compatibility.
    """
    # STATUS_WRONG_PASSWORD (0xC000006A) — the clearest brute-force signal.
    # STATUS_LOGON_FAILURE  (0xC000006D) — generic but almost always wrong password.
    # STATUS_ACCESS_DENIED  (0xC0000022) — seen in some NTLM failure scenarios.
    _WRONG_PW_SS = frozenset({"0xc000006a", "0xc000006d", "0xc0000022"})

    chains: list[dict] = []
    # Group failures by computer+user, applying account and SubStatus filters
    groups: dict[tuple, list[dict]] = defaultdict(list)

    def _keep(ev):
        user = _get_user(ev)
        if not user or _is_system_user(user):
            return False
        ss = _get_substatus(ev)
        return not (ss and ss not in _WRONG_PW_SS)   # present but not a wrong-password code: skip
    for ev in _failed_auths(idx, _keep):
        key = (ev.get("computer", ""), _get_user(ev))
        groups[key].append(ev)

    for (computer, user), failures in groups.items():
        if len(failures) < 5:
            continue
        # Sub-list is already sorted (perf fix #4 — inherits parent sort order)
        # Sliding 5-minute windows
        i = 0
        while i < len(failures):
            window = [failures[i]]
            j = i + 1
            while j < len(failures):
                if _ts_delta(failures[i]["timestamp"], failures[j]["timestamp"]) <= 300:
                    window.append(failures[j])
                    j += 1
                else:
                    break
            if len(window) >= 5:
                # A success after the fifth failure, within 2 minutes of the
                # last failure BEFORE it.  "After the window's last failure"
                # let one failure after the success cancel the whole chain
                # (Gemini audit 4, GEM4-15).
                # Perf fix #1: use index lookup instead of full scan
                success_events = idx.get_by_computer_eid(computer, 4624)
                matching_success = []
                for ev in success_events:
                    if _get_user(ev) != user or not _ts_ge(ev["timestamp"], window[4]["timestamp"]):
                        continue
                    before = [f for f in window if _ts_ge(ev["timestamp"], f["timestamp"])]
                    if len(before) >= 5 and _ts_delta(before[-1]["timestamp"], ev["timestamp"]) <= 120:
                        matching_success.append(ev)
                if matching_success:
                    first_ok = min(matching_success, key=lambda e: _ts_key(e["timestamp"]))
                    window = [f for f in window if _ts_ge(first_ok["timestamp"], f["timestamp"])]
                    chain_events = window + matching_success
                    chains.append(_chain(
                        name        = "Brute Force -> Successful Logon",
                        tactic      = "Credential Access -> Initial Access",
                        severity    = "high",
                        description = (
                            f"{len(window)} failed logons ({_eid_list(window)}) followed by "
                            f"{len(matching_success)} success(es) (4624) "
                            f"on {computer} user={user or '?'} within 5-min window. "
                            f"Indicates credential stuffing, brute force, or password spray."
                        ),
                        events      = chain_events,
                    ))
                    i = j
                    continue
            i += 1
    return chains


def _rule_network_logon_service_install(idx: _EventIndex) -> list[dict]:
    """
    4624 LogonType=3 (Network) + 7045/4697 (Service Installed) within 2 min on same computer.
    Classic PSExec / Impacket lateral movement pattern.
    """
    chains: list[dict] = []
    net_logons = [ev for ev in idx.get_by_eid(4624) if _get_logon_type(ev) == "3"]

    for logon in net_logons:
        computer = logon.get("computer", "")
        logon_ts = logon.get("timestamp", "")
        ed_logon = logon.get("event_data", {}) or {}

        # Skip loopback source — PSExec / admin tools running locally on the same
        # machine are common legitimate operations, not lateral movement.
        # Or SourceNetworkAddress, where some logons give the source (GEM4-59)
        src_ip = str(ed_logon.get("IpAddress", "") or ed_logon.get("SourceNetworkAddress", "") or "").strip()
        if src_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "-", ""):
            continue

        # Perf fix #1: lookup by computer instead of scanning all service installs
        svc_installs = idx.get_by_computer_eid(computer, 7045, 4697)
        matches = [
            svc for svc in svc_installs
            if _ts_delta(logon_ts, svc.get("timestamp", "")) <= 120
            and _ts_ge(svc.get("timestamp", ""), logon_ts)
        ]
        if not matches:
            continue

        # Prefer matches where the service binary path looks suspicious.
        # Fall back to all matches when path info was not extracted by the parser
        # (empty path ≠ safe — analyst should still review).
        suspicious = [
            svc for svc in matches
            if _is_suspicious_service_path(
                (svc.get("event_data") or {}).get("ImagePath", "")
                or (svc.get("event_data") or {}).get("ServiceFileName", "")
            )
        ]

        svc_names = ", ".join(filter(None, [
            (svc.get("event_data") or {}).get("ServiceName", "")
            for svc in matches
        ])) or "?"
        sus_names = ", ".join(filter(None, [
            (svc.get("event_data") or {}).get("ServiceName", "")
            for svc in suspicious
        ])) or "?"
        path_note = (f"Suspicious binary path: {sus_names}. " if suspicious
                     else "No suspicious binary path found (or not extracted) — verify manually. ")

        chains.append(_chain(
            name        = "Network Logon -> Service Install (PSExec/Impacket Pattern)",
            tactic      = "Lateral Movement -> Persistence",
            severity    = "high",
            description = (
                f"Network logon (4624 Type 3) from {src_ip} on {computer} followed by "
                f"service installation (7045/4697) within 2 minutes. "
                f"Service(s): {svc_names}. {path_note}"
                f"Matches PSExec, Impacket SMBExec, or smbexec patterns."
            ),
            events      = [logon] + matches,
        ))
    return chains


_DANGEROUS_PRIVILEGES = frozenset({
    "SeTcbPrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege", "SeLoadDriverPrivilege",
    "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
})


def _rule_privilege_escalation_chain(idx: _EventIndex) -> list[dict]:
    """
    4624 (logon) + 4672 (special privileges assigned) within 30s, same user.
    Only triggers when PrivilegeList contains a genuinely dangerous privilege
    (e.g. SeTcbPrivilege, SeDebugPrivilege) to avoid flooding on normal admin logons.
    """
    chains: list[dict] = []
    logons = idx.get_by_eid(4624)
    # BUG 12 fix: only include 4672 events with dangerous privileges
    dangerous_privs: list[dict] = []
    for ev in idx.get_by_eid(4672):
        priv_list = str((ev.get("event_data") or {}).get("PrivilegeList", ""))
        if any(dp in priv_list for dp in _DANGEROUS_PRIVILEGES):
            dangerous_privs.append(ev)

    if not dangerous_privs:
        return chains

    # Perf fix #1: group dangerous privs by computer for faster lookup
    privs_by_computer: dict[str, list[dict]] = defaultdict(list)
    for p in dangerous_privs:
        privs_by_computer[p.get("computer", "")].append(p)

    # Type 4 (Batch) and Type 5 (Service) logons are excluded.
    # Service accounts and scheduled tasks receive dangerous privileges
    # (SeImpersonatePrivilege, SeDebugPrivilege) at every startup by design —
    # including them produces constant high-volume noise with zero investigative value.
    _SKIP_TYPES = frozenset({"4", "5"})

    for logon in logons:
        computer = logon.get("computer", "")
        user     = _get_user(logon)
        logon_ts = logon.get("timestamp", "")
        if not user or _is_system_user(user):
            continue
        if _get_logon_type(logon) in _SKIP_TYPES:
            continue
        matches = [
            p for p in privs_by_computer.get(computer, [])
            if _get_user(p) == user
            and _ts_delta(logon_ts, p.get("timestamp", "")) <= 30
            # _ts_delta() is ABSOLUTE, so the window alone also matches a
            # privilege assignment up to 30 s BEFORE the logon — reporting an
            # effect that preceded its cause. Every other directional rule
            # pairs the window with _ts_ge; these two were omissions.
            and _ts_ge(p.get("timestamp", ""), logon_ts)
        ]
        if matches:
            found_privs = set()
            for p in matches:
                pl = str((p.get("event_data") or {}).get("PrivilegeList", ""))
                found_privs.update(dp for dp in _DANGEROUS_PRIVILEGES if dp in pl)
            chains.append(_chain(
                name        = "Logon + Dangerous Special Privileges (Privilege Escalation)",
                tactic      = "Privilege Escalation",
                severity    = "high",
                description = (
                    f"Logon (4624) immediately followed by assignment of sensitive "
                    f"privileges (4672) for {user} on {computer}. "
                    f"Privileges: {', '.join(sorted(found_privs))}."
                ),
                events      = [logon] + matches,
            ))
    return chains


def _is_rc4(enc) -> bool:
    t = str(enc or "").strip().lower()
    if t == "rc4":
        return True
    try:
        return (int(t, 16) if t.startswith("0x") else int(t)) == 0x17
    except ValueError:
        return False


def _status_ok(status) -> bool:
    """A 4769 Status of success (0x0; a missing Status is taken as issued)."""
    t = str(status if status is not None else "0").strip().lower()
    try:
        return (int(t, 16) if t.startswith("0x") else int(t)) == 0
    except ValueError:
        return False


def _rule_kerberoasting(idx: _EventIndex) -> list[dict]:
    """
    3+ Event 4769 with TicketEncryptionType=0x17 (RC4) within 5 minutes.
    RC4 on an AES domain = Kerberoasting indicator.
    """
    chains: list[dict] = []
    rc4_tickets = [
        ev for ev in idx.get_by_eid(4769)
        # RC4 however it is written ("0x17", "0x00000017", "23"), and only a
        # ticket the KDC issued (Status 0x0): a failed request gives the
        # attacker nothing to crack (Gemini audit 7-11).
        if _is_rc4(_get_ticket_enc(ev))
        and _status_ok((ev.get("event_data") or {}).get("Status"))
        # Requesting user must not be a machine/system account
        and _get_user(ev) and not _is_system_user(_get_user(ev))     # "-" is no user (GEM4-59)
        # Service name (SPN) must not be a machine account or built-in principal.
        # Machine SPNs end with $ (e.g. "HOST/DC01$"); krbtgt is a TGT renewal.
        # These produce benign RC4 tickets and should never trigger Kerberoasting.
        and not str((ev.get("event_data") or {}).get("ServiceName", "")).strip().endswith("$")
        and str((ev.get("event_data") or {}).get("ServiceName", "")).strip().lower()
            not in ("krbtgt", "", "kadmin/changepw", "krbtgt/")
        # A cross-realm TGT ("krbtgt/SUB.CORP") is a trust ticket (GEM4-59)
        and not str((ev.get("event_data") or {}).get("ServiceName", "")).strip().lower().startswith("krbtgt/")
    ]

    if len(rc4_tickets) < 3:
        return chains

    # Group by computer
    by_computer: dict[str, list[dict]] = defaultdict(list)
    for ev in rc4_tickets:
        by_computer[ev.get("computer", "")].append(ev)

    for computer, tickets in by_computer.items():
        # Already sorted (perf fix #4 — inherits parent sort order)
        i = 0
        while i < len(tickets):
            window = [tickets[i]]
            j = i + 1
            while j < len(tickets):
                if _ts_delta(tickets[i]["timestamp"], tickets[j]["timestamp"]) <= 300:
                    window.append(tickets[j])
                    j += 1
                else:
                    break
            if len(window) >= 3:
                users = list({_get_user(ev) for ev in window})
                chains.append(_chain(
                    name        = "Kerberoasting (RC4 Ticket Requests)",
                    tactic      = "Credential Access",
                    severity    = "high",
                    description = (
                        f"{len(window)} Kerberos service ticket requests (4769) with "
                        f"RC4 encryption (0x17) on {computer} within 5 minutes. "
                        f"Indicates Kerberoasting — attacker requesting RC4-encrypted "
                        f"tickets to crack offline. Users: {', '.join(users) or '?'}"
                    ),
                    events      = window,
                ))
                i = j
                continue
            i += 1
    return chains


def _rule_pass_the_hash(idx: _EventIndex) -> list[dict]:
    """
    4624 LogonType=3 + NTLM auth + non-machine account from a remote IP.
    4776 (NTLM validation) immediately before/after — PTH indicator.
    """
    chains: list[dict] = []
    ntlm_net_logons = [
        ev for ev in idx.get_by_eid(4624)
        if _get_logon_type(ev) == "3"
        and "ntlm" in _get_auth_pkg(ev)
    ]

    for ev in ntlm_net_logons:
        user = _get_user(ev)
        if not user or _is_system_user(user):
            continue

        ed  = ev.get("event_data", {}) or {}
        ip  = str(ed.get("IpAddress", "") or ed.get("SourceNetworkAddress", "") or "").strip()
        if not ip or ip in ("-", "127.0.0.1", "::1", "::ffff:127.0.0.1", ""):
            continue

        # ── KeyLength = 0: the strongest single PTH discriminator ────────────
        # In Pass-the-Hash the attacker supplies the NTLM hash directly — no
        # plaintext password means no session key can be derived.  Windows logs
        # KeyLength = 0.  Legitimate NTLM logons negotiate a session key:
        #   NTLMv2 → KeyLength = 128
        #   NTLMv1 → KeyLength = 56
        # Only flag when the field is explicitly "0"; skip events where the
        # parser did not extract it to avoid FP from incomplete parses.
        key_len = str(ed.get("KeyLength", "")).strip()
        if key_len != "0":
            # Non-zero: a session key was negotiated.  Blank: the log does not
            # say -- the chain claimed "KeyLength=0" for it (Gemini audit 7-13).
            continue

        # ── LmPackageName must confirm NTLM (not Negotiate falling back) ─────
        # When present, must contain "ntlm" (e.g. "NTLM V2", "NTLM V1").
        # A Kerberos or SPNEGO package appearing here means the auth is not NTLM.
        lm_pkg = str(ed.get("LmPackageName", "") or "").lower()
        if lm_pkg and "ntlm" not in lm_pkg:
            continue

        computer = ev.get("computer", "?")
        chains.append(_chain(
            name        = "Pass-the-Hash Indicator",
            tactic      = "Lateral Movement -> Credential Access",
            severity    = "high",
            description = (
                f"Network logon (4624 Type=3) with NTLM and KeyLength=0 for "
                f"'{user}' from {ip} on {computer}. "
                f"KeyLength=0 means no session key was negotiated — the hash was "
                f"used directly (Pass-the-Hash pattern). "
                f"Verify whether NTLM from this source is expected."
            ),
            events      = [ev],
        ))
    return chains


def _is_security_channel(ev: dict) -> bool:
    """
    Return True only when an event genuinely originates from the Windows Security
    event log.

    Why this matters: many Windows components reuse small integer EIDs that happen
    to collide with Security-log EIDs.  For example:
      - EID 1102 in Security = "Audit log was cleared" (real threat indicator)
      - EID 1102 in ShellCommon-StartLayoutPopulation/Operational = Start Menu layout
      - EID 5007 in Windows Defender/Operational = Defender config change
    Without channel validation these benign operational events are misclassified as
    evidence-tampering / audit-policy changes (false positives).

    The Security event log is identified by channel name "Security" (Windows sets this
    verbatim; the provider is Microsoft-Windows-Security-Auditing).
    """
    ch = str(ev.get("channel") or ev.get("log") or "").strip().lower()
    # Accept "Security" and the fully-qualified provider name as fallback
    return ch == "security" or ch == "microsoft-windows-security-auditing"


def _rule_log_clearing(idx: _EventIndex) -> list[dict]:
    """
    1102 (Security log cleared) or 4719 (audit policy changed) after any other activity.

    Channel validation:
      EID 1102 / 517  must come from the "Security" channel.
        - Multiple unrelated Windows components recycle EID 1102 for their own
          purposes (e.g. ShellCommon-StartLayoutPopulation uses it for Start Menu
          layout events).  Matching on EID alone causes high false-positive rates.
      EID 4719 (audit policy change) is exclusive to the Security channel in
        normal Windows deployments.

    Prior-activity filter:
      Only Security-channel events are used as "prior activity" when the clearing
      event itself is from Security.  Operational / diagnostic logs (WER-Diag,
      Privacy-Auditing, Defender) have no security relevance to log-clearing
      detection and are excluded to prevent noise.
    """
    chains: list[dict] = []

    # Only accept clearing/policy events that genuinely originate from Security log
    clear_events = [
        ev for ev in idx.get_by_eid(1102, 517, 4719)
        if _is_security_channel(ev)
    ]
    # System 104 (Microsoft-Windows-Eventlog): another log was cleared --
    # System, Application or an operational one.  Ignored before (Gemini
    # audit 4, GEM4-11).
    sys_clears = [
        ev for ev in idx.get_by_eid(104)
        # Forwarded (WEF) copies keep the System event's provider (GEM5-02).
        if str(ev.get("channel") or "").strip().lower() in ("system", "forwardedevents")
        and "eventlog" in str(ev.get("provider") or "").lower()
    ]
    for clr in sys_clears:
        ed = _event_fields(clr)
        which = str(ed.get("Channel") or ed.get("param2") or "").strip() or "a log (its name is not logged)"
        chains.append(_chain(
            name        = "Log Clearing / Audit Policy Change (Evidence Tampering)",
            tactic      = "Defense Evasion",
            severity    = "critical",
            description = (
                f"System event 104 on {clr.get('computer', '')}: {which} was cleared"
                + (f" by {ed.get('SubjectUserName')}" if ed.get("SubjectUserName") else "")
                + ". Attackers clear logs to remove forensic evidence."
            ),
            events      = [clr],
        ))

    # Every 1102 / 517 is reported: a cleared log BEGINS with the clear, so
    # requiring earlier activity hid 56 of 69 real clears (Claude audit 4,
    # L5-01).  4719 (audit policy changed) is routine (Group Policy, updates):
    # Medium, one chain per host per burst of changes less than 10 minutes
    # apart, not one critical chain each (L5-02).
    def _prior(computer, ts):
        return [ev for ev in idx.get_by_computer(computer)
                if ev.get("event_id") not in (1102, 517, 4719)
                and _is_security_channel(ev)
                and _ts_delta(ev.get("timestamp", ""), ts) <= 1800
                and not _ts_ge(ev.get("timestamp", ""), ts)]

    policy: dict = {}
    for clr in clear_events:
        if clr.get("event_id") == 4719:
            policy.setdefault(clr.get("computer", ""), []).append(clr)
            continue
        computer = clr.get("computer", "")
        clr_ts   = clr.get("timestamp", "")
        prior = _prior(computer, clr_ts)
        eid_label = {1102: "1102 (log cleared)", 517: "517 (log cleared, legacy)"}.get(clr.get("event_id", 0), "?")
        context = (f"after {len(prior)} Security-channel events within 30 minutes" if prior else
                   "with no earlier Security events in the loaded logs (the log begins with the clear)")
        chains.append(_chain(
            name        = "Log Clearing / Audit Policy Change (Evidence Tampering)",
            tactic      = "Defense Evasion",
            severity    = "critical",
            description = (
                f"Security event {eid_label} on {computer} {context}. "
                f"Attackers clear logs to remove forensic evidence. "
                f"(Channel-validated: operational/diagnostic logs excluded.)"
            ),
            events      = prior + [clr],
        ))

    for computer, evs in policy.items():
        evs = sorted(evs, key=lambda e: _ts_key(e.get("timestamp", "")))
        bursts, cur = [], [evs[0]]
        for e in evs[1:]:
            if _ts_delta(e.get("timestamp", ""), cur[-1].get("timestamp", "")) < 600:
                cur.append(e)
            else:
                bursts.append(cur)
                cur = [e]
        bursts.append(cur)
        for b in bursts:
            prior = _prior(computer, b[0].get("timestamp", ""))
            if not prior:
                continue          # as before: a policy change with nothing around it is not reported
            chains.append(_chain(
                name        = "Log Clearing / Audit Policy Change (Evidence Tampering)",
                tactic      = "Defense Evasion",
                severity    = "medium",
                description = (
                    f"{len(b)} audit policy change(s) (4719) on {computer} after {len(prior)} Security-channel "
                    f"events within 30 minutes. Often routine (Group Policy, updates); an attacker may "
                    f"disable auditing before acting."
                ),
                events      = prior + b,
            ))
    return chains


def _rule_scheduled_task_after_logon(idx: _EventIndex) -> list[dict]:
    """
    4624 + 4698 (task created) within 5 min on same computer — persistence.

    False-positive reductions:
    - Type 4 (Batch) and Type 5 (Service) logons excluded: scheduled tasks and
      service accounts routinely create or update tasks themselves (Windows Update,
      Defender, software deployment agents) — they are the noisiest FP source.
    - System/machine accounts excluded for the same reason.
    """
    chains: list[dict] = []
    logons = idx.get_by_eid(4624)

    # Service and Batch logons produce constant task-creation events legitimately
    _SKIP_TYPES = frozenset({"4", "5"})

    for logon in logons:
        computer = logon.get("computer", "")
        user     = _get_user(logon)
        logon_ts = logon.get("timestamp", "")
        if not user or _is_system_user(user):
            continue
        if _get_logon_type(logon) in _SKIP_TYPES:
            continue
        # Perf fix #1: lookup tasks on this computer only
        tasks = idx.get_by_computer_eid(computer, 4698, 4702)
        matches  = [
            t for t in tasks
            if _ts_delta(logon_ts, t.get("timestamp", "")) <= 300
            and _ts_ge(t.get("timestamp", ""), logon_ts)
        ]
        if matches:
            chains.append(_chain(
                name        = "Logon -> Scheduled Task Creation (Persistence)",
                tactic      = "Persistence",
                severity    = "medium",
                description = (
                    f"Scheduled task created (4698/4702) on {computer} within 5 minutes "
                    f"of logon by {user or '?'}. Common persistence mechanism."
                ),
                events      = [logon] + matches,
            ))
    return chains


def _rule_account_created_after_recon(idx: _EventIndex) -> list[dict]:
    """
    4798/4799 (group enumeration) + 4720 (account created) within 10 min — account takeover prep.
    """
    chains: list[dict] = []
    recons = idx.get_by_eid(4798, 4799)

    for recon in recons:
        computer    = recon.get("computer", "")
        recon_ts    = recon.get("timestamp", "")
        # The subject that enumerated: a blank one cannot be the same actor as
        # anyone, and SYSTEM -> SYSTEM is the machine's own work (GEM4-59).
        _rs = str((recon.get("event_data") or {}).get("SubjectUserName") or "").strip()
        recon_actor = "" if _rs in ("", "-") else _rs.lower()
        if not recon_actor or _is_system_user(recon_actor):
            continue
        # Perf fix #1: lookup creates on this computer only
        creates = idx.get_by_computer_eid(computer, 4720)
        # Same-actor filter: require the subject performing the group enumeration
        # to also be the one creating the account.  This eliminates the very common
        # IT-workflow FP where an admin checks group memberships (4798/4799) and
        # then a separate provisioning service creates the account moments later.
        matches  = [
            c for c in creates
            if _ts_delta(recon_ts, c.get("timestamp", "")) <= 600
            and _ts_ge(c.get("timestamp", ""), recon_ts)
            and _get_user(c) == recon_actor
        ]
        if matches:
            chains.append(_chain(
                name        = "Group Reconnaissance -> Account Created",
                tactic      = "Discovery -> Persistence",
                severity    = "medium",
                description = (
                    f"Local group enumeration (4798/4799) by '{recon_actor or '?'}' "
                    f"followed by account creation (4720) by the same actor "
                    f"on {computer} within 10 minutes. "
                    f"Attacker may be establishing persistence via a new account. "
                    f"(Same-actor validated — provisioning-service FP eliminated.)"
                ),
                events      = [recon] + matches,
            ))
    return chains


def _rule_password_spray(idx: _EventIndex) -> list[dict]:
    """
    20+ 4625 failures across DIFFERENT users from same source IP within 60s.
    Distinct from brute-force (same user) — this hits many accounts.
    """
    chains: list[dict] = []

    # Group by computer using the index.
    # Type 2 (Interactive) failures are excluded: a user mistyping a password at
    # the console is not a spray.  Password spray uses network authentication
    # (Type 3 Network, Type 8 NetworkCleartext, Type 10 RDP) or no type field.
    # System/machine accounts are excluded as they produce constant auth noise.
    by_computer: dict[str, list[dict]] = defaultdict(list)

    def _keep(ev):
        if _get_logon_type(ev) == "2":
            return False  # interactive console failure — not spray
        user = _get_user(ev)
        return bool(user) and not _is_system_user(user)      # "-" is no user (GEM4-59)
    for ev in _failed_auths(idx, _keep):
        # And by source IP, as the rule says: grouped by computer only, twenty
        # users' typos from twenty workstations read as one spray (Gemini 7-11).
        # Failures with no source IP stay a group of their own (a 4776 names
        # the workstation instead).
        _f = _event_fields(ev)
        _ip = str(_f.get("IpAddress") or _f.get("Workstation") or "").strip()
        if _ip.lower().startswith("::ffff:"):
            _ip = _ip[7:]
        _ip = "" if _ip in ("-", "::1", "127.0.0.1") else _ip.lower()
        by_computer[(ev.get("computer", ""), _ip)].append(ev)

    for (computer, _src_ip), evts in by_computer.items():
        # Already sorted (perf fix #4)
        i = 0
        while i < len(evts):
            window = [evts[i]]
            j = i + 1
            while j < len(evts):
                if _ts_delta(evts[i]["timestamp"], evts[j]["timestamp"]) <= 60:
                    window.append(evts[j])
                    j += 1
                else:
                    break
            if len(window) >= 20:
                distinct_users = {_get_user(ev) for ev in window}
                if len(distinct_users) >= 5:  # multiple different targets
                    chains.append(_chain(
                        name        = "Password Spray Attack",
                        tactic      = "Credential Access",
                        severity    = "high",
                        description = (
                            f"{len(window)} failed logons ({_eid_list(window)}) against "
                            f"{len(distinct_users)} different accounts on {computer} "
                            f"within 60 seconds. "
                            f"Indicates a password spray attack — one password tried "
                            f"against many accounts to avoid lockout."
                        ),
                        events      = window,
                        extra       = {"distinct_users": len(distinct_users)},
                    ))
                    i = j
                    continue
            i += 1
    return chains


def _rule_ps_exec_chain(idx: _EventIndex) -> list[dict]:
    """
    4688 (cmd/powershell spawned by unusual parent) + 4104 (PS script block) within 60s.
    """
    chains: list[dict] = []
    # Security 4688 and Sysmon 1 (Image / ParentImage): on a host that records
    # process starts with Sysmon alone the rule never fired (Gemini audit
    # GEM-02).  ID 1 only from Sysmon: Kernel-General's 1 is a time change.
    from evtx_tool.analysis.event_scope import in_scope as _in_scope
    proc_events = [(pe, "NewProcessName", "ParentProcessName") for pe in idx.get_by_eid(4688)]
    proc_events += [(pe, "Image", "ParentImage") for pe in idx.get_by_eid(1)
                    if _in_scope(pe, "microsoft-windows-sysmon/operational", ("microsoft-windows-sysmon",))
                    and (pe.get("event_data") or {}).get("Image")]
    # One spawn logged by both Security and Sysmon is one chain: same host,
    # same program and parent, same second.
    seen_spawns: list = []         # (host, child, parent), PID, time

    for pe, _img_key, _parent_key in proc_events:
        ed = pe.get("event_data", {}) or {}
        # A repeated <Data Name=...> is a list: read as text (VAL4-03: .lower()
        # on it ended correlation).
        new_proc, parent = (" ".join(str(x) for x in v if x is not None) if isinstance(v, (list, tuple))
                            else str(v or "") for v in (ed.get(_img_key), ed.get(_parent_key)))
        new_proc, parent = new_proc.lower(), parent.lower()
        _np_base = new_proc.replace("/", "\\").rsplit("\\", 1)[-1]
        if not ("powershell" in _np_base or _np_base == "pwsh.exe" or "cmd" in _np_base):
            continue      # pwsh.exe is PowerShell 7 (Gemini audit 7-13)
        # Processes that should never legitimately spawn cmd/PowerShell.
        # "explorer" is intentionally excluded: a user clicking a .ps1 file in
        # Windows Explorer spawns PowerShell with explorer as parent — this is
        # completely normal and was one of the most common FP sources.
        # "svchost" is retained because WMI execution (T1047) and WinRM (T1021.006)
        # abuse svchost as a launch pad — though it can also be a FP for Group
        # Policy scripts; analysts should check the specific service hosted.
        suspicious_parents = ("wmiprvse", "wscript", "mshta", "svchost", "dllhost",
                              "winword", "excel", "outlook", "msiexec")
        # The parent's program name, not any part of its path: a folder named
        # "wscript_user" matched "wscript" (Gemini audit 4, GEM4-58).
        _pb = parent.replace("/", "\\").rsplit("\\", 1)[-1]
        if (_pb[:-4] if _pb.endswith(".exe") else _pb) not in suspicious_parents:
            continue

        computer = pe.get("computer", "")
        pe_ts    = pe.get("timestamp", "")
        # Perf fix #1: lookup PS blocks on this computer only
        ps_blocks = idx.get_by_computer_eid(computer, 4104)
        related_ps = [
            b for b in ps_blocks
            # The `0 <=` here was dead: _ts_delta() returns abs(), never
            # negative. Without an explicit ordering test a script block up to
            # 60 s BEFORE the spawn was chained as "spawn -> PowerShell",
            # inventing a causal link the log does not support.
            if _ts_delta(pe_ts, b.get("timestamp", "")) <= 60
            and _ts_ge(b.get("timestamp", ""), pe_ts)
            # A PowerShell script block, not any provider's event ID 4104
            # (Gemini audit 7-13); a 4104 with no provider is kept.
            and (not b.get("provider") or "powershell" in str(b.get("provider")).lower())
        ]
        if related_ps:
            # One spawn: the host, programs and PID within a second.  "The same
            # second" merged two spawns at .100 and .200 and split one logged
            # at .999 (4688) and .002 (Sysmon) (GEM4-58).  4688's PID is hex,
            # Sysmon's decimal: compared as numbers.
            _pid_raw = ed.get("NewProcessId") if _img_key == "NewProcessName" else ed.get("ProcessId")
            try:
                _pid = int(str(_pid_raw).strip(), 0) if str(_pid_raw or "").strip() else None
            except ValueError:
                _pid = None
            _key = (_hk(computer), _np_base, _pb)     # FQDN = short (GEM5-07)
            _t = _ts(pe_ts)
            dup = False
            for k2, pid2, t2 in seen_spawns:
                if k2 != _key or (_pid is not None and pid2 is not None and _pid != pid2):
                    continue
                if _t is not None and t2 is not None and abs((_t - t2).total_seconds()) <= 1.0:
                    dup = True
                    break
            if dup:
                continue
            seen_spawns.append((_key, _pid, _t))
            chains.append(_chain(
                name        = "Suspicious Process Spawn -> PowerShell Execution",
                tactic      = "Execution",
                severity    = "high",
                description = (
                    f"PowerShell/cmd spawned by suspicious parent process "
                    f"'{parent}' on {computer}, followed by PS script block logging (4104). "
                    f"Matches WMI execution, macro-based attacks, or living-off-the-land."
                ),
                events      = [pe] + related_ps,
            ))
    return chains


# ── LogonId-session rules (accept both idx and session_idx) ──────────────────

def _logon_id_text(logon_ev: dict) -> str:
    """The LogonId as the 4624 recorded it, for a chain description.  The
    session index's own key ("host|0x...|n") was printed instead since
    da4b78d, a value no log holds (found with Gemini audit 8-07)."""
    ed = (logon_ev or {}).get("event_data", {}) or {}
    return str(ed.get("TargetLogonId", "") or "").strip() or "Unavailable"


def _rule_logonid_privesc(idx: _EventIndex, session_idx: _LogonSessionIndex) -> list[dict]:
    """
    4624 (logon) + 4672 (dangerous special privileges) matched by exact LogonId.

    Advantage over _rule_privilege_escalation_chain: uses the precise LogonId
    field instead of a (user + 30-second) time window, so concurrent sessions
    for the same user on the same box never cross-contaminate results.
    Only fires when PrivilegeList contains at least one genuinely dangerous
    privilege (same filter as the time-window rule).
    """
    chains: list[dict] = []

    # Service (Type 5) and Batch (Type 4) logons always receive dangerous privileges
    # at startup — same rationale as the time-window rule above.  Unlock (7)
    # reuses the session it unlocks, already reported (Claude audit 4, L5-05:
    # 16 of 55 benign-laptop chains).
    _SKIP_TYPES = frozenset({"4", "5", "7"})
    # An administrator signing in at the keyboard gets the admin token: not
    # escalation by itself.  Medium for local interactive logons (2, 11);
    # High stays for network / remote / other logons (L5-05).
    _LOCAL_TYPES = frozenset({"2", "11"})

    for lid, session in session_idx.sessions.items():
        logon_ev = session.get("logon")
        if not logon_ev:
            continue
        if _get_logon_type(logon_ev) in _SKIP_TYPES:
            continue

        dangerous: list[dict] = []
        for p in session.get("privs", []):
            priv_list = str((p.get("event_data") or {}).get("PrivilegeList", ""))
            if any(dp in priv_list for dp in _DANGEROUS_PRIVILEGES):
                dangerous.append(p)

        if not dangerous:
            continue

        user = _get_user(logon_ev)
        if not user or _is_system_user(user):
            continue

        computer    = logon_ev.get("computer", "")
        logon_type  = _get_logon_type(logon_ev)
        type_label = _LOGON_TYPE_LABEL.get(logon_type, f"Type {logon_type}") if logon_type else "Unknown"

        found_privs: set[str] = set()
        for p in dangerous:
            pl = str((p.get("event_data") or {}).get("PrivilegeList", ""))
            found_privs.update(dp for dp in _DANGEROUS_PRIVILEGES if dp in pl)

        chains.append(_chain(
            name        = "Logon + Dangerous Privileges (LogonId-Confirmed)",
            tactic      = "Privilege Escalation",
            severity    = "medium" if logon_type in _LOCAL_TYPES else "high",
            description = (
                f"Logon (4624 {type_label}) linked to dangerous privilege assignment (4672) "
                f"via LogonId {_logon_id_text(logon_ev)} for '{user}' on {computer}. "
                f"Privileges: {', '.join(sorted(found_privs))}. "
                f"Exact LogonId match eliminates false positives from concurrent sessions."
            ),
            events      = [logon_ev] + dangerous,
        ))

    return chains


def _rule_logonid_process_chain(idx: _EventIndex, session_idx: _LogonSessionIndex) -> list[dict]:
    """
    4624 network logon (Type=3) matched to 4688 (process creation) via LogonId.

    Provides high-confidence evidence that specific processes were spawned
    under a particular network session — useful for lateral-movement + execution
    attribution without relying on imprecise time windows.

    False-positive reductions:
    - Machine/system accounts excluded (automated processes constantly create
      child processes under their own network sessions).
    - Common benign Windows runtime processes filtered out: if ALL processes
      under the session are Windows-internal helpers (conhost, dllhost, svchost,
      etc.) the chain is not fired — these are always spawned by Windows itself
      and are not attacker-controlled.
    """
    # Windows creates these processes automatically as helpers / COM surrogates /
    # console hosts — they are NOT evidence of attacker activity on their own.
    _BENIGN_PROCS = frozenset({
        "conhost.exe", "dllhost.exe", "svchost.exe", "taskhost.exe",
        "taskhostw.exe", "backgroundtaskhost.exe", "runtimebroker.exe",
        "wermgr.exe", "werfault.exe", "msiexec.exe", "sihost.exe",
        "ctfmon.exe", "fontdrvhost.exe", "dwm.exe", "winlogon.exe",
    })

    chains: list[dict] = []

    for lid, session in session_idx.sessions.items():
        logon_ev = session.get("logon")
        if not logon_ev:
            continue
        if _get_logon_type(logon_ev) != "3":   # network logon only
            continue

        user = _get_user(logon_ev)
        if not user or _is_system_user(user):
            continue

        procs = session.get("procs", [])
        if not procs:
            continue

        computer = logon_ev.get("computer", "")

        proc_names: list[str] = []
        interesting_procs: list[dict] = []
        for p in procs:
            ed   = p.get("event_data", {}) or {}
            name = (ed.get("NewProcessName") or "").replace("\\", "/").split("/")[-1].lower()
            if name:
                proc_names.append(name)
                if name not in _BENIGN_PROCS:
                    interesting_procs.append(p)

        # Only fire when at least one non-benign process was spawned.
        # If ALL processes are Windows-internal helpers, this is not attacker activity.
        if not interesting_procs:
            continue

        chains.append(_chain(
            name        = "Network Logon -> Process Execution (LogonId-Linked)",
            tactic      = "Lateral Movement -> Execution",
            severity    = "medium",
            description = (
                f"Network logon (4624 Type=3) for '{user or '?'}' on {computer} "
                f"spawned {len(procs)} process(es) under LogonId {_logon_id_text(logon_ev)} "
                f"({len(interesting_procs)} non-benign). "
                f"Processes: {', '.join(proc_names) or '?'}. "
                f"LogonId linking provides direct session-to-execution attribution."
            ),
            # Every process of the session: the benign filter decides whether
            # the chain fires, not what it shows.
            events      = [logon_ev] + procs,
        ))

    return chains


def _rule_multi_host_lateral_movement(idx: _EventIndex, session_idx: _LogonSessionIndex) -> list[dict]:
    """
    Same user appears in 4624 (success logon) events on 3+ different computers
    within a 30-minute sliding window.

    Only counts remote/network logon types — interactive (Type 2) console logons
    are excluded because a user sitting at 3 workstations is not lateral movement:
      Type 3  — Network (SMB, WMI, PSExec, Impacket)
      Type 8  — NetworkCleartext (WinRM cleartext, legacy)
      Type 9  — NewCredentials (RunAs /netonly; used in pass-the-hash)
      Type 10 — RemoteInteractive (RDP)

    Machine accounts ($), built-in service identities (SYSTEM, LOCAL SERVICE, NETWORK
    SERVICE, NT AUTHORITY/ prefixed, NT SERVICE/ prefixed), and blank users are excluded
    via _is_system_user() to avoid noise from legitimate automated processes.
    Each window triggers at most one chain (deduplicated by the correlate() caller).
    """
    _WINDOW_SECS    = 1800   # 30 minutes
    _MIN_HOSTS      = 3
    _REMOTE_TYPES   = frozenset({"3", "8", "9", "10"})

    chains: list[dict] = []

    # Group 4624 remote-logon events by user
    by_user: dict[str, list[dict]] = defaultdict(list)
    for ev in idx.get_by_eid(4624):
        if _get_logon_type(ev) not in _REMOTE_TYPES:
            continue
        user = _get_user(ev)
        if not user or _is_system_user(user):
            continue
        by_user[user].append(ev)

    for user, logons in by_user.items():
        # Sub-list inherits parent sort order (perf fix #4)
        i = 0
        while i < len(logons):
            window = [logons[i]]
            j = i + 1
            while j < len(logons):
                if _ts_delta(logons[i]["timestamp"], logons[j]["timestamp"]) <= _WINDOW_SECS:
                    window.append(logons[j])
                    j += 1
                else:
                    break

            # One host however it is written: "HOST-01", "host-01" and
            # "HOST-01.corp.example" were three computers (Gemini audit 7-13).
            distinct_computers = {str(ev.get("computer", "") or "").strip().lower().split(".")[0]
                                  for ev in window}
            distinct_computers.discard("")

            if len(distinct_computers) >= _MIN_HOSTS:
                sorted_hosts  = sorted(distinct_computers)
                seen_types = sorted({
                    _LOGON_TYPE_LABEL.get(_get_logon_type(ev), f"Type {_get_logon_type(ev)}")
                    for ev in window
                })
                chains.append(_chain(
                    name        = "Multi-Host Lateral Movement",
                    tactic      = "Lateral Movement",
                    severity    = "high",
                    description = (
                        f"User '{user}' made remote logons to {len(distinct_computers)} different "
                        f"computer(s) ({', '.join(sorted_hosts)}) within "
                        f"{_WINDOW_SECS // 60} minutes via {', '.join(seen_types)}. "
                        f"Indicates lateral movement via credential reuse or pass-the-hash."
                    ),
                    events      = window,
                    extra       = {"distinct_hosts": len(distinct_computers)},
                ))
                i = j
                continue
            i += 1

    return chains


# ── Public API ────────────────────────────────────────────────────────────────

_RULES = [
    _rule_brute_force_success,
    _rule_network_logon_service_install,
    # _rule_privilege_escalation_chain is intentionally omitted: it is fully
    # superseded by _rule_logonid_privesc (below), which matches the same
    # 4624+4672 pair via the exact LogonId field instead of a ±30-second
    # time window.  Running both rules produces duplicate alerts for every
    # privileged logon session, adding noise without additional signal.
    # The time-window rule is kept in the source as a reference / fallback
    # in case LogonId extraction ever fails at the parser level.
    _rule_kerberoasting,
    _rule_pass_the_hash,
    _rule_log_clearing,
    _rule_scheduled_task_after_logon,
    _rule_account_created_after_recon,
    _rule_password_spray,
    _rule_ps_exec_chain,
]

# Rules that require both _EventIndex and _LogonSessionIndex
_LOGON_SESSION_RULES = [
    _rule_logonid_privesc,
    _rule_logonid_process_chain,
    _rule_multi_host_lateral_movement,
]


def _collapse_copies(events: list[dict]) -> list[dict]:
    """Drop repeats of the same physical record, keeping the first.

    A collection folder often holds "Security.evtx" next to "Security -
    Copy.evtx".  Every rule counts records, so each copy counted again: with
    the same log loaded four times, TWO failed logons and a success became
    "Brute Force -> Successful Logon", and five failed users became "Password
    Spray Attack" -- detections of attacks that never happened.  See
    core.record_identity (the rule Logon Sessions and Remote Assistance use).
    """
    from evtx_tool.core.record_identity import collapse_copies
    return collapse_copies(events)[0]


def correlate(events: list[dict], progress_fn: object = None,
              rule_errors: "list[str] | None" = None) -> list[dict]:
    """
    Run all correlation rules against a list of events.

    Parameters
    ----------
    events : list[dict]
        Parsed event dicts (should be timestamp-sorted).
    progress_fn : callable(int) or None
        Called with percentage (0-100) after each rule completes.

    The events list should already be sorted by timestamp (done in CLI post-parse).
    Events are NOT re-sorted here to allow the caller to control sorting once.

    Perf fix #1: builds an _EventIndex once, passes to all rules for O(1) lookups.
    Also builds a _LogonSessionIndex once for the 3 LogonId-session rules.

    Returns a list of chain dicts, sorted by severity then first_ts.
    """
    if not events:
        return []

    events = _collapse_copies(events)
    # IDs above 25 count only from the provider that defines them: an
    # application writing 4624 / 4799 / 4720 fired the Security rules (Gemini
    # audit 4, GEM4-59).  By provider, not channel: forwarded Security events
    # sit in ForwardedEvents.  A blank provider is kept (it cannot be told).
    from evtx_tool.analysis.attack_mapping import provider_defines as _pdef

    def _defined(e):
        try:
            eid = int(e.get("event_id") or 0)
        except (TypeError, ValueError):
            return True
        return eid <= 25 or _pdef(eid, str(e.get("provider") or ""))
    events = [e for e in events if _defined(e)]

    # Perf fix #1: build index once, shared across all rules
    idx = _EventIndex(events)

    # Build LogonId session index once for the 3 session-tracking rules
    session_idx = _LogonSessionIndex(events)

    # Build ProcessGuid index for Sysmon-based tree correlation.
    # Zero-cost on non-Sysmon datasets: bool(guid_idx) is False, so
    # _GUID_RULES stays empty and no extra loop iterations occur.
    guid_idx   = _GuidIndex(events)
    _GUID_RULES = [_rule_guid_process_tree] if guid_idx else []

    # Clear the LRU cache from any previous run to avoid stale data
    _ts.cache_clear()

    all_chains: list[dict] = []

    total_rules = len(_RULES) + len(_LOGON_SESSION_RULES) + len(_GUID_RULES)
    rule_idx = 0

    for rule_fn in _RULES:
        try:
            chains = rule_fn(idx)
            all_chains.extend(chains)
        except Exception as exc:
            logger.warning("Correlation rule %s failed: %s", rule_fn.__name__, exc)
            # A failed rule's chains are missing: tell the caller, so the
            # analysis is not shown as complete (it was only logged).
            if rule_errors is not None:
                rule_errors.append(f"{rule_fn.__name__}: {type(exc).__name__}: {exc}")
        rule_idx += 1
        if progress_fn:
            progress_fn(int(rule_idx / total_rules * 100))

    for rule_fn in _LOGON_SESSION_RULES:
        try:
            chains = rule_fn(idx, session_idx)
            all_chains.extend(chains)
        except Exception as exc:
            logger.warning("Correlation rule %s failed: %s", rule_fn.__name__, exc)
            # A failed rule's chains are missing: tell the caller, so the
            # analysis is not shown as complete (it was only logged).
            if rule_errors is not None:
                rule_errors.append(f"{rule_fn.__name__}: {type(exc).__name__}: {exc}")
        rule_idx += 1
        if progress_fn:
            progress_fn(int(rule_idx / total_rules * 100))

    for rule_fn in _GUID_RULES:
        try:
            chains = rule_fn(idx, guid_idx)
            all_chains.extend(chains)
        except Exception as exc:
            logger.warning("GUID rule %s failed: %s", rule_fn.__name__, exc)
            # A failed rule's chains are missing: tell the caller, so the
            # analysis is not shown as complete (it was only logged).
            if rule_errors is not None:
                rule_errors.append(f"{rule_fn.__name__}: {type(exc).__name__}: {exc}")
        rule_idx += 1
        if progress_fn:
            progress_fn(int(rule_idx / total_rules * 100))

    # Merge only chains that hold exactly the same events (the same rule found
    # the same evidence twice).  This merged every chain with the same rule,
    # hosts and start MINUTE, so different process trees or logons starting in
    # the same minute were silently dropped (39 Sysmon chains -> 23 on the
    # public samples; user, 2026-11-06: "dont hide anything").
    def _ev_key(ev: dict) -> tuple:
        return (str(ev.get("source_file") or ""), str(ev.get("record_id") or ""),
                str(ev.get("timestamp") or ""), str(ev.get("event_id") or ""))
    seen: set = set()
    unique: list[dict] = []
    for chain in all_chains:
        key = (chain["rule_name"], tuple(sorted(_ev_key(e) for e in chain.get("events") or [])))
        if key not in seen:
            seen.add(key)
            unique.append(chain)

    # Sort by severity desc, then first_ts asc
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    unique.sort(key=lambda c: (-sev_order.get(c["severity"], 0), _ts_key(c["first_ts"])))

    logger.info("Correlation engine: %d chains found from %d events", len(unique), len(events))
    return unique
