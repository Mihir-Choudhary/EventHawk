"""Identity of one physical event record, for collapsing copies of a log.

A collection folder often holds "Security.evtx" next to "Security - Copy.evtx";
loaded together, every record appears once per copy.  The event table shows
each (they are distinct rows from distinct files), but anything that COUNTS
records -- correlation thresholds, IOC occurrence counts -- must count the
record once, or copies fabricate evidence: a brute-force chain from two failed
logons, an IOC seen four times as often as it was.

EventRecordID is unique within a log, so host + channel + event id + exact
timestamp + record id is the same record seen twice.  Two genuinely distinct
events cannot collide: within one log the record id differs, across hosts the
computer differs.  An event with no record id is never treated as a copy.
"""
from __future__ import annotations


def record_identity(ev: dict) -> tuple | None:
    # The XML EventRecordID Windows assigned, which a saved excerpt keeps; the
    # header number (record_id) restarts at 1 in an excerpt, so it would miss
    # an excerpt overlapping its original.  Header number only when no XML ID.
    rid = ev.get("event_record_id")
    if rid is None or str(rid).strip() == "":
        rid = ev.get("record_id")
    if rid is None or str(rid).strip() == "":
        return None
    return (str(ev.get("computer") or "").strip().lower(),
            str(ev.get("channel") or "").strip().lower(),
            str(ev.get("event_id") or ""),
            str(ev.get("timestamp") or "").strip(),
            str(rid).strip())


# <System> fields a true copy shares with its original.  Two records that
# match on identity and event_data but differ in one of these are different
# records, and both are evidence (Gemini audit 1-05).
_SYSTEM_CONTENT = ("provider", "event_source_name", "level", "task", "opcode",
                   "keywords", "version", "user_id", "process_id", "thread_id",
                   "correlation_id")


def _same_content(a: dict, b: dict) -> bool:
    if (a.get("event_data") or {}) != (b.get("event_data") or {}):
        return False
    return all(a.get(f) == b.get(f) for f in _SYSTEM_CONTENT)


same_content = _same_content       # public: the session tools use it (Gemini audit 8-09)


def collapse_copies(events: list[dict]) -> tuple[list[dict], dict[int, list[dict]]]:
    """Return (events with copies removed, {id(kept event): [its copies]}).

    Of a record and its copies, the one kept (and cited as the evidence) is the
    one not named as a Windows copy ("X - Copy.evtx"), then the first file by
    path, then record number -- not the first in input
    order, which differs between Normal and Juggernaut: 21 persistence items
    and 31 chains cited another copy in each mode (Claude audit 4, L4-11 /
    L5-18).  It keeps the place of the first occurrence.
    """
    # Same identity is a copy only when the payload is the same too.  Two
    # records sharing the identity but not the content are both evidence:
    # collapsing them lost one record's indicators and credited the other's to
    # its file (Codex release audit C1).  They are kept, and logged.  The
    # payload is compared only on an identity collision, so this costs nothing
    # on data without copies.
    first: dict[tuple, list[dict]] = {}
    copies: dict[int, list[dict]] = {}
    out: list[dict] = []
    conflicts = 0
    for ev in events:
        ident = record_identity(ev)
        if ident is None:
            out.append(ev)
            continue
        variants = first.get(ident)
        if variants is None:
            first[ident] = [ev]
            out.append(ev)
            continue
        kept = next((k for k in variants if _same_content(k, ev)), None)
        if kept is not None:
            copies.setdefault(id(kept), []).append(ev)
        else:
            variants.append(ev)
            out.append(ev)
            conflicts += 1
    if copies:
        import os as _os

        import re as _re
        _copy_name = _re.compile(r" - copy( \(\d+\))?(?=( - copy| \(\d+\))*\.evtx$)", _re.I)

        def _rank(e):
            try:
                rid = int(e.get("record_id") or 0)
            except (TypeError, ValueError):
                rid = 0
            sf = str(e.get("source_file") or e.get("_source_file") or "")
            # An original before a file named as a Windows copy ("X - Copy.evtx",
            # "X - Copy (2).evtx"), then by path and record number.
            return (bool(_copy_name.search(_os.path.basename(sf))), _os.path.normcase(sf), rid)
        pos = {id(e): i for i, e in enumerate(out)}
        new_copies: dict[int, list[dict]] = {}
        for kid, cps in copies.items():
            i = pos[kid]
            group = [out[i]] + cps
            rep = min(group, key=_rank)
            out[i] = rep
            new_copies[id(rep)] = [e for e in group if e is not rep]
        copies = new_copies
    if conflicts:
        import logging
        logging.getLogger(__name__).warning(
            "%d record(s) share host, channel, event ID, time and record ID with another record "
            "but differ in content; kept as separate records, not as copies", conflicts)
    return out, copies
