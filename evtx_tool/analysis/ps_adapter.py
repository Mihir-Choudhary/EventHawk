"""PowerShell activity for the Process Dossier, from the window's event dicts.

The PowerShell extractor works on raw pyevtx records; this adapter rebuilds
that shape from Normal / Juggernaut event dicts (``to_ps_records``) so the
extractor's own parsers read them, and attaches each PowerShell event to the
process that wrote it: same host, the System Execution PID, inside that
process's bounded lifetime (process_index.alive).  Script blocks (4104) are
reassembled in MessageNumber order and keep every fragment's event, so a
dossier can show the whole block and still open each fragment.  The section
needs PowerShell logs, not Sysmon.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from evtx_tool.core.host_identity import iso_z

PS = "microsoft-windows-powershell"
PS_CLASSIC = "powershell"
# The IDs the PowerShell extractor reads, per provider -- PowerShell 7
# ("PowerShellCore") and 4100 / 4102 / 53504 / 300 too: the Dossier dropped
# them (Gemini audit 4, GEM4-84).
_OPERATIONAL = (4100, 4102, 4103, 4104, 53504)
PS_EIDS = {PS: _OPERATIONAL, "powershellcore": _OPERATIONAL, PS_CLASSIC: (300, 400, 403, 600, 800)}


def ps_sql_clause() -> str:
    """The DuckDB condition for the same events (Juggernaut's Dossier query)."""
    return "(" + " OR ".join(f"(lower(provider) = '{p}' AND event_id IN ({', '.join(map(str, ids))}))"
                             for p, ids in PS_EIDS.items()) + ")"


def is_ps(ev) -> bool:
    try:
        return int(ev.get("event_id")) in PS_EIDS.get(str(ev.get("provider") or "").strip().lower(), ())
    except (TypeError, ValueError):
        return False


def to_ps_record(ev: dict) -> dict:
    """One event dict in the raw-record shape the extractor's parsers read."""
    return {"Event": {"System": {"EventID": ev.get("event_id"), "Computer": ev.get("computer") or "",
                                 "Channel": ev.get("channel") or "", "Level": ev.get("level", 4),
                                 "TimeCreated": {"#attributes": {"SystemTime": ev.get("timestamp") or ""}},
                                 "Execution": {"#attributes": {"ProcessID": "" if ev.get("process_id") is None
                                                               else str(ev.get("process_id")),
                                                               "ThreadID": "" if ev.get("thread_id") is None
                                                               else str(ev.get("thread_id"))}},
                                 "Security": {"#attributes": {"UserID": ev.get("user_id") or ""}}},
                      "EventData": ev.get("event_data") or {}},
            "_record_id": ev.get("event_record_id") or ev.get("record_id") or 0,
            "_source_file": ev.get("source_file") or ""}


def to_ps_records(events) -> list:
    return [to_ps_record(e) for e in events if is_ps(e)]


@dataclass
class Block:
    script_block_id: str
    text: str
    total: int
    fragment_refs: list          # one per fragment, in MessageNumber order
    complete: bool
    conflicts: int = 0           # message slots logged with two different texts (not complete)


@dataclass
class PSSection:
    events: list = field(default_factory=list)       # every PowerShell event of the process
    blocks: list = field(default_factory=list)
    sessions: int = 0                                # distinct engine HostIds (400)


def ps_sections(index, events) -> dict:
    """{process ref: PSSection} for the PowerShell events in *events*."""
    from evtx_tool.analysis.process_index import host_of, _pid
    from evtx_tool.analysis.ps_extractor.event_parsers import parse_400, parse_4104
    from evtx_tool.core.evidence_ref import ref_for_event
    from evtx_tool.core.record_identity import collapse_copies
    out: dict = {}
    frags: dict = {}
    hosts: dict = {}
    # A copy of a log is the same evidence: once (FH-15).
    events, _copies = collapse_copies([e for e in events if is_ps(e)])
    for e in events:
        pid = _pid(e.get("process_id"))
        if pid is None:
            continue
        cands = index.alive(host_of(e, index), pid, iso_z(e.get("timestamp")))
        if len(cands) != 1:
            continue
        ref = cands[0].ref
        sec = out.setdefault(ref, PSSection())
        sec.events.append(e)
        eid = int(e.get("event_id"))
        if eid == 4104:
            p = parse_4104(to_ps_record(e))
            if p.get("script_block_id"):
                frags.setdefault((ref, p["script_block_id"]), []).append((p, e))
        elif eid == 400:
            hid = parse_400(to_ps_record(e)).get("host_id") or ""
            hosts.setdefault(ref, set()).add(hid)
    for (ref, sbid), lst in frags.items():
        lst.sort(key=lambda pe: (pe[0]["message_number"], iso_z(pe[1].get("timestamp"))))
        total = max(p["message_total"] for p, _e in lst)
        # One fragment per message slot.  The same slot logged again with the
        # same text (overlapping excerpts) is one fragment; with a different
        # text it is a conflict -- the first is shown, the block is not complete.
        slots: dict = {}
        conflicts = 0
        for p, e in lst:
            got = slots.get(p["message_number"])
            if got is None:
                slots[p["message_number"]] = (p, e)
            elif got[0]["script_block_text"] != p["script_block_text"]:
                conflicts += 1
        chosen = [slots[k] for k in sorted(slots)]
        out[ref].blocks.append(Block(sbid, "".join(p["script_block_text"] for p, _e in chosen), total,
                                     [ref_for_event(e) for _p, e in chosen],
                                     set(slots) == set(range(1, total + 1)) and not conflicts, conflicts))
    for ref, hs in hosts.items():
        out[ref].sessions = len(hs)
    for sec in out.values():
        sec.events.sort(key=lambda e: iso_z(e.get("timestamp")), reverse=True)
    return out
