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
        try:
            pre = _jm_event_refs(evrefs, jm)
        except Exception as exc:                             # noqa: BLE001 -- notes stay, read failure stated
            if strict:
                raise RuntimeError("Referenced event evidence could not be read; the case pack was not written.") from exc
            logger.exception("Case event evidence could not be read")
            pre = {r: Resolved("read-error") for r in evrefs}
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
