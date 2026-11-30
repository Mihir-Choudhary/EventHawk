"""One stable reference to a piece of evidence, for the 2.0 views and case notes.

A note, a link between views or an exported row points at evidence through an
``EvidenceRef(kind, key)``.  The key never holds a file path, so it survives
copies of a log, an excerpt saved elsewhere and a re-parse:

  event             record_identity (host, channel, event ID, exact time,
                    EventRecordID) + a digest of the record's content -- a
                    true copy matches, a different record that happens to share
                    the identity (collapse_copies keeps those apart) does not
  event-file        a record with no record ID: (digest of the file's first MiB
                    and size, header record number); "unresolved" until the
                    digest is known, never guessed
  process           (host, ProcessGuid)
  process-inferred  (host, PID, start time, start event ref): Security 4688 or a
                    null GUID; always labelled inferred
  ioc               (type, value)
  chain             (rule name, sorted member event refs): chain IDs are not
                    stable between runs
  session           (host, LogonId, logon event ref)
  persistence       (host, mechanism, mechanism key)
  netrow            (host, process ref, query ref, connection ref, window s)

``host`` is the Computer normalised with ``name_key`` (case, one trailing dot),
not a host-identity group: a stored key must not change when the analyst later
confirms or rejects a host link.  ``resolve`` finds what a ref points at in the
loaded data; kinds other than events are resolved by the view that owns them
(``register_resolver``).  Snapshots are the small readable copy stored next to
a reference so a note stays readable when nothing is loaded.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass, field

from evtx_tool.core.host_identity import iso_z, name_key
from evtx_tool.core.record_identity import record_identity

logger = logging.getLogger(__name__)

NULL_GUID = "00000000-0000-0000-0000-000000000000"

# kind -> number of key parts, and which parts are nested refs / ref lists
# "event-file": 3 parts in cases saved before VAL4-09, 7 since (time, Event ID,
# channel and host added, so the record can be found exactly).
_ARITY = {"event": 6, "event-file": (3, 7), "process": 2, "process-inferred": 4, "ioc": 2, "chain": 2,
          "session": 3, "persistence": 3, "netrow": 5}
_REF_PARTS = {"process-inferred": (3,), "session": (2,), "netrow": (1, 2, 3)}
_REF_LIST_PARTS = {"chain": (1,)}
_TUPLE_PARTS = {"persistence": (2,)}


@dataclass(frozen=True)
class EvidenceRef:
    kind: str
    key: tuple

    def to_json(self) -> list:
        out = [self.kind]
        for i, part in enumerate(self.key):
            if i in _REF_LIST_PARTS.get(self.kind, ()):
                out.append([r.to_json() for r in part])
            elif i in _REF_PARTS.get(self.kind, ()):
                out.append(part.to_json() if part is not None else None)
            elif i in _TUPLE_PARTS.get(self.kind, ()):
                out.append(list(part))
            else:
                out.append(part)
        return out

    @classmethod
    def from_json(cls, data) -> "EvidenceRef":
        if not isinstance(data, list) or not data or not isinstance(data[0], str):
            raise ValueError(f"not an evidence reference: {data!r}")
        kind, parts = data[0], data[1:]
        _n = _ARITY.get(kind)
        if _n is None or len(parts) not in (_n if isinstance(_n, tuple) else (_n,)):
            raise ValueError(f"not an evidence reference: {data!r}")
        key = []
        for i, part in enumerate(parts):
            if i in _REF_LIST_PARTS.get(kind, ()):
                if not isinstance(part, list):
                    raise ValueError(f"bad member list in {data!r}")
                key.append(tuple(sorted((cls.from_json(p) for p in part), key=_sort_key)))
            elif i in _REF_PARTS.get(kind, ()):
                key.append(cls.from_json(part) if part is not None else None)
            elif i in _TUPLE_PARTS.get(kind, ()):
                if not isinstance(part, list):
                    raise ValueError(f"bad item key in {data!r}")
                key.append(tuple(part))
            elif isinstance(part, (list, dict)):
                raise ValueError(f"bad key part in {data!r}")
            else:
                key.append(part)
        return cls(kind, tuple(key))


def _sort_key(r: EvidenceRef) -> str:
    return json.dumps(r.to_json(), sort_keys=True, default=str)


def _host(raw) -> str:
    return name_key(raw)[0]


def _norm_sys(v) -> str:
    """One form for a System field's value (see content_digest)."""
    if v is None:
        return ""
    t = str(v).strip().lower()
    return "" if t in ("", "0") else t


def content_digest(ev: dict) -> str:
    """SHA-1 of the content a true copy shares with its original: the event
    data and the System content fields record_identity compares (Level,
    UserID, Execution PID / TID, CorrelationID, ...).  Two records that share
    an identity but differ in any of them are two pieces of evidence (FH-02).

    Each System value is normalised so that one record's two representations
    give one digest: the Juggernaut grid's event fills a missing task / opcode
    / version with 0 and keywords with "", the stored row keeps NULL -- so
    None, "", 0 and "0" are one value, and text is compared trimmed and
    case-folded."""
    from evtx_tool.core.record_identity import _SYSTEM_CONTENT
    ed = ev.get("event_data") or {}
    sysv = [_norm_sys(ev.get(f)) for f in _SYSTEM_CONTENT]
    blob = json.dumps([sysv, ed], sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha1(blob.encode("utf-8", "surrogatepass")).hexdigest()


def file_digest(path: str) -> str | None:
    """Digest of a file's first MiB plus its size, or None when unreadable."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(1 << 20)
    except OSError:
        return None
    return hashlib.sha1(head + str(size).encode()).hexdigest()


def _identity(ev: dict):
    """record_identity with the time in one form: Normal mode stores the event's
    ISO text, Juggernaut "YYYY-MM-DD HH:MM:SS.ffffff"; a ref must be equal in both."""
    ident = record_identity(ev)
    if ident is None:
        return None
    return (ident[0], ident[1], ident[2], iso_z(ident[3]), ident[4])


def ref_for_event(ev: dict, file_digest: str | None = None) -> EvidenceRef:
    ident = _identity(ev)
    if ident is not None:
        return EvidenceRef("event", tuple(ident) + (content_digest(ev),))
    rid = ev.get("record_id")
    # With its time, Event ID, channel and host: the content digest leaves
    # those out, so two records with the same data could not be told apart
    # and the ref could never resolve without guessing (VAL4-09).
    return EvidenceRef("event-file", (file_digest, None if rid in (None, "") else int(rid), content_digest(ev),
                                      iso_z(ev.get("timestamp")), str(ev.get("event_id") or ""),
                                      str(ev.get("channel") or "").strip().lower(),
                                      str(ev.get("computer") or "").strip().lower()))


def _guid(g) -> str:
    return str(g or "").strip().strip("{}").lower()


def ref_for_process(host, guid=None, pid=None, start=None, start_ref: EvidenceRef | None = None):
    g = _guid(guid)
    if g and g != NULL_GUID:
        return EvidenceRef("process", (_host(host), g))
    try:
        p = int(str(pid), 0) if isinstance(pid, str) else int(pid)
    except (TypeError, ValueError):
        return None
    if not start:
        return None
    return EvidenceRef("process-inferred", (_host(host), p, str(start), start_ref))


def ref_for_ioc(ioc_type: str, value: str) -> EvidenceRef:
    return EvidenceRef("ioc", (str(ioc_type), str(value)))


def ref_for_chain(rule: str, member_refs) -> EvidenceRef:
    return EvidenceRef("chain", (str(rule), tuple(sorted(member_refs, key=_sort_key))))


def _logon_id(v) -> str:
    s = str(v or "").strip().lower()
    try:
        return hex(int(s, 16 if s.startswith("0x") else 10))
    except ValueError:
        return s


def ref_for_session(host, logon_id, logon_ref: EvidenceRef | None) -> EvidenceRef:
    return EvidenceRef("session", (_host(host), _logon_id(logon_id), logon_ref))


def ref_for_persistence(host, mechanism: str, mech_key: tuple) -> EvidenceRef:
    return EvidenceRef("persistence", (_host(host), str(mechanism), tuple(mech_key)))


def ref_for_netrow(host, proc_ref, query_ref, conn_ref, window_s) -> EvidenceRef:
    return EvidenceRef("netrow", (_host(host), proc_ref, query_ref, conn_ref, int(window_s)))


# ── resolution ────────────────────────────────────────────────────────────────

@dataclass
class Resolved:
    state: str                  # loaded | not-loaded | ambiguous | unresolved | read-error
    obj: object = None
    matches: list = field(default_factory=list)


class ResolveContext:
    """What refs are resolved against: Normal mode's events (Juggernaut batches
    its event refs through evtx_tool.case.attach), plus whatever the views put
    in ``extra`` (process index, sessions, persistence and network results)."""

    def __init__(self, events=None, extra: dict | None = None):
        self.events = list(events or [])
        self.extra = dict(extra or {})
        self._by_ident = None
        self._file_digests: dict = {}

    def by_identity(self) -> dict:
        if self._by_ident is None:
            m: dict = {}
            for e in self.events:
                ident = _identity(e)
                if ident is not None:
                    m.setdefault(tuple(ident), []).append(e)
            self._by_ident = m
        return self._by_ident

    def file_digest(self, path: str):
        if path not in self._file_digests:
            self._file_digests[path] = file_digest(path)
        return self._file_digests[path]


_RESOLVERS: dict = {}


def register_resolver(kind: str, fn) -> None:
    """*fn(ref, ctx) -> Resolved* for refs of *kind*; set by the view that owns them."""
    _RESOLVERS[kind] = fn


def _resolve_event(ref: EvidenceRef, ctx: ResolveContext) -> Resolved:
    ident, digest = ref.key[:5], ref.key[5]
    matches = [e for e in ctx.by_identity().get(tuple(ident), []) if content_digest(e) == digest]
    return Resolved("loaded", matches[0], matches) if matches else Resolved("not-loaded")


def _resolve_event_file(ref: EvidenceRef, ctx: ResolveContext) -> Resolved:
    """A record with no record ID, found by its file, its content, and its time,
    Event ID, channel and host -- exactly, never guessed.  A ref saved before
    those were kept (3 parts) cannot be told from another record with the same
    data, and stays "unresolved" (Gemini audit 4 validation, VAL4-09: no
    event-file ref could ever resolve)."""
    if len(ref.key) < 7:
        return Resolved("unresolved")
    fdig, rid, digest, ts, eid, ch, host = ref.key[:7]
    if fdig is None:
        return Resolved("unresolved")
    matches = [e for e in ctx.events
               if record_identity(e) is None and content_digest(e) == digest
               and iso_z(e.get("timestamp")) == ts and str(e.get("event_id") or "") == eid
               and str(e.get("channel") or "").strip().lower() == ch
               and str(e.get("computer") or "").strip().lower() == host
               and ctx.file_digest(str(e.get("source_file") or "")) == fdig]
    return Resolved("loaded", matches[0], matches) if matches else Resolved("not-loaded")


def resolve(ref: EvidenceRef, ctx: ResolveContext) -> Resolved:
    """What *ref* points at in *ctx*; never raises."""
    try:
        if ref.kind == "event":
            return _resolve_event(ref, ctx)
        if ref.kind == "event-file":
            return _resolve_event_file(ref, ctx)
        fn = _RESOLVERS.get(ref.kind)
        if fn is None:
            return Resolved("unresolved")
        out = fn(ref, ctx)
        return out if isinstance(out, Resolved) else Resolved("unresolved")
    except Exception:                                   # noqa: BLE001 -- a note must stay usable
        logger.exception("resolving %s failed", ref.kind)
        return Resolved("unresolved")


# ── snapshots ────────────────────────────────────────────────────────────────

_SNAP_FIELDS = {
    "process": ("image", "pid", "start", "host"),
    "process-inferred": ("image", "pid", "start", "host"),
    "session": ("account", "logon_id", "logon_time", "host"),
    "persistence": ("mechanism", "name", "status", "host"),
    "netrow": ("domain", "ip", "process", "first", "last", "host"),
    "ioc": ("type", "value"),
    "chain": ("rule", "events", "first", "last"),
}


def snapshot(kind: str, obj) -> dict:
    """The small readable copy stored with a reference (never whole events)."""
    if obj is None:
        return {}
    try:
        if kind in ("event", "event-file"):
            return {"time": obj.get("timestamp"), "host": obj.get("computer"), "event_id": obj.get("event_id"),
                    "provider": obj.get("provider"),
                    "file": os.path.basename(str(obj.get("source_file") or "")),
                    "description": obj.get("description") or ""}
        fields = _SNAP_FIELDS.get(kind)
        if not fields:
            return {}
        get = obj.get if isinstance(obj, dict) else (lambda k: getattr(obj, k, None))
        return {f: get(f) for f in fields if get(f) is not None}
    except Exception:                                   # noqa: BLE001
        return {}


# ── resolvers for IOC, chain and session notes ──────────────────────────────

def _member(ref, ctx) -> Resolved:
    pre = ctx.extra.get("event_states") if ctx is not None else None
    if pre is not None and ref in pre:
        return pre[ref]
    return resolve(ref, ctx)


def _resolve_ioc(ref, ctx) -> Resolved:
    """Loaded when the value is in the current IOC results; unresolved when IOCs were not extracted."""
    iocs = ctx.extra.get("iocs") if ctx is not None else None
    if not isinstance(iocs, dict):
        return Resolved("unresolved")
    typ, value = ref.key
    for e in iocs.get(typ) or []:
        v = e.get("value") if isinstance(e, dict) else e
        if str(v) == value:
            return Resolved("loaded", e, [e])
    return Resolved("not-loaded")


def _resolve_chain(ref, ctx) -> Resolved:
    """Loaded when every member event is loaded; not loaded otherwise (members listed)."""
    members = [_member(r, ctx) for r in ref.key[1]]
    found = [m.obj for m in members if m.state == "loaded"]
    if members and len(found) == len(members):
        return Resolved("loaded", {"rule": ref.key[0], "events": found}, found)
    return Resolved("not-loaded", None, found)


def _resolve_session(ref, ctx) -> Resolved:
    """Loaded when the session's logon event is loaded."""
    logon = ref.key[2]
    if logon is None:
        return Resolved("unresolved")
    m = _member(logon, ctx)
    return Resolved(m.state, m.obj, m.matches) if m.state in ("loaded", "not-loaded") else Resolved("unresolved")


register_resolver("ioc", _resolve_ioc)
register_resolver("chain", _resolve_chain)
register_resolver("session", _resolve_session)
