"""Re-attach a case's notes to the loaded evidence, in both modes.

Every note's reference goes through evidence_ref.resolve.  Juggernaut event
references are resolved in batches with one query per batch on the identity
columns, then the content digest is compared, so a copy matches and a
different record does not.  A note is never dropped: it reads loaded, not
loaded, ambiguous or unresolved.  When a reference now resolves through
another one (a Security 4688 process later matched to its Sysmon process), the
case records the alias.
"""
from __future__ import annotations

import logging

from evtx_tool.core.evidence_ref import (EvidenceRef, Resolved, ResolveContext, _sort_key, content_digest,
                                         resolve)

_BATCH = 500
logger = logging.getLogger(__name__)


def _jm_event_refs(refs, parquet_dir) -> dict:
    """{ref: Resolved} for Juggernaut event refs, batched."""
    from evtx_tool.analysis.process_index import _JM_COLS, _jm_query, _row_event
    out = {}
    refs = list(refs)
    for i in range(0, len(refs), _BATCH):
        part = refs[i:i + _BATCH]
        conds, params = [], []
        from evtx_tool.core.filters import ci_lower
        for r in part:
            host, ch, eid, ts, rid = r.key[:5]
            # The host as DuckDB's lower() reads it: "İ" is "i" there, "i" +
            # U+0307 in Python, and every note on such a host was "not loaded";
            # an event with no time is NULL in the Parquet, and '' never
            # equals NULL (Gemini audit 4 validation, VAL4-09).
            t_sql = "timestamp_utc = ?" if ts else "timestamp_utc IS NULL"
            conds.append("(lower(trim(coalesce(computer, ''))) = ? AND lower(trim(coalesce(channel, ''))) = ? "
                         f"AND event_id = ? AND {t_sql} "
                         "AND coalesce(CAST(event_record_id AS VARCHAR), CAST(record_id AS VARCHAR)) = ?)")
            params += [ci_lower(host), ci_lower(ch), int(eid)] + ([ts.replace("T", " ").rstrip("Z")] if ts else []) \
                + [str(rid)]
        rows = _jm_query(parquet_dir, f"SELECT {_JM_COLS} FROM {{src}} WHERE {' OR '.join(conds)}", params)
        evs = [_row_event(row) for row in rows]
        for r in part:
            ms = [e for e in evs if content_digest(e) == r.key[5]
                  and _same_ident(e, r)]
            out[r] = Resolved("loaded", ms[0], ms) if ms else Resolved("not-loaded")
    return out


def _jm_event_file_refs(refs, parquet_dir, ctx) -> dict:
    """{ref: Resolved} for Juggernaut records with no record ID (event-file
    refs), batched: the same exact match as evidence_ref._resolve_event_file
    -- file, content, time, Event ID, channel and host -- on the Parquet rows.
    They fell through to the Normal resolver, which reads the (empty) loaded
    list, and were always "not loaded" in Juggernaut (Gemini audit 5,
    GEM5-04).  A ref saved before VAL4-09 (3 parts) stays "unresolved"."""
    from evtx_tool.analysis.process_index import _JM_COLS, _jm_query, _row_event
    from evtx_tool.core.evidence_ref import iso_z
    from evtx_tool.core.filters import ci_lower
    from evtx_tool.core.record_identity import record_identity
    out = {}
    todo = []
    for r in refs:
        if len(r.key) < 7 or r.key[0] is None:
            out[r] = Resolved("unresolved")
        else:
            todo.append(r)
    for i in range(0, len(todo), _BATCH):
        part = todo[i:i + _BATCH]
        conds, params = [], []
        for r in part:
            _fdig, _rid, _dig, ts, eid, ch, host = r.key[:7]
            t_sql = "timestamp_utc = ?" if ts else "timestamp_utc IS NULL"
            e_sql = "event_id = ?" if str(eid).strip() else "event_id IS NULL"
            conds.append("(lower(trim(coalesce(computer, ''))) = ? AND lower(trim(coalesce(channel, ''))) = ? "
                         f"AND {e_sql} AND {t_sql})")
            params += [ci_lower(host), ci_lower(ch)] + ([int(eid)] if str(eid).strip() else []) \
                + ([ts.replace("T", " ").rstrip("Z")] if ts else [])
        rows = _jm_query(parquet_dir, f"SELECT {_JM_COLS} FROM {{src}} WHERE ({' OR '.join(conds)}) "
                                      "AND event_record_id IS NULL AND record_id IS NULL", params)
        evs = [e for e in (_row_event(row) for row in rows) if record_identity(e) is None]
        for r in part:
            _fdig, _rid, digest, ts, eid, ch, host = r.key[:7]
            ms = [e for e in evs if content_digest(e) == digest
                  and iso_z(e.get("timestamp")) == ts and str(e.get("event_id") or "") == eid
                  and str(e.get("channel") or "").strip().lower() == ch
                  and str(e.get("computer") or "").strip().lower() == host
                  and ctx.file_digest(str(e.get("source_file") or "")) == _fdig]
            out[r] = Resolved("loaded", ms[0], ms) if ms else Resolved("not-loaded")
    return out


def _same_ident(e, r) -> bool:
    from evtx_tool.core.evidence_ref import _identity
    return tuple(_identity(e) or ()) == tuple(r.key[:5])


def attach(case, ctx: ResolveContext, *, strict: bool = False) -> dict:
    """{note id: Resolved} for every note in *case*.

    A failed JM read is distinct from a reference missing in readable data.
    Reports use strict mode to abort before writing an incomplete pack.
    """
    jm = ctx.extra.get("parquet_dir") if not ctx.events else None
    pre = {}
    if jm:
        # Event refs of event notes and the events inside chain and session refs,
        # in one batched lookup; the chain / session resolvers read it.
        evrefs = {n.ref for n in case.notes if n.ref.kind == "event"}
        for n in case.notes:
            if n.ref.kind == "chain":
                evrefs.update(r for r in n.ref.key[1] if r.kind == "event")
            elif n.ref.kind == "session" and n.ref.key[2] is not None and n.ref.key[2].kind == "event":
                evrefs.add(n.ref.key[2])
        evfile = {n.ref for n in case.notes if n.ref.kind == "event-file"}
        try:
            pre = _jm_event_refs(evrefs, jm)
            pre.update(_jm_event_file_refs(evfile, jm, ctx))
        except Exception as exc:                             # noqa: BLE001 -- notes stay, read failure stated
            if strict:
                raise RuntimeError("Referenced event evidence could not be read; the case pack was not written.") from exc
            logger.exception("Case event evidence could not be read")
            pre = {r: Resolved("read-error") for r in evrefs | evfile}
        ctx.extra["event_states"] = pre
    out = {}
    for n in case.notes:
        res = pre.get(n.ref) if n.ref in pre else resolve(n.ref, ctx)
        if res.state != "loaded":
            alias = case.aliases.get(_sort_key(n.ref))
            if alias:
                try:
                    a = resolve(EvidenceRef.from_json(alias), ctx)
                    if a.state == "loaded":
                        res = a
                except ValueError:
                    pass
        obj_ref = getattr(res.obj, "ref", None)
        if res.state == "loaded" and isinstance(obj_ref, EvidenceRef) and obj_ref != n.ref:
            case.aliases[_sort_key(n.ref)] = obj_ref.to_json()
        out[n.id] = res
    return out
