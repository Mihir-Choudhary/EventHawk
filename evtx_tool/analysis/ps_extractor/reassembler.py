"""
PowerShell forensic extraction — script block fragment reassembler.

Groups EID 4104 records by ScriptBlockId and reassembles multi-fragment
script blocks in correct MessageNumber order.
"""

from __future__ import annotations

import logging

from .constants import ZERO_GUID
from .models import ScriptBlockAccumulator, ScriptFragment

logger = logging.getLogger(__name__)


def _safe_int(val, default: int = 0) -> int:
    """Convert to int, returning *default* on failure (empty str, non-numeric)."""
    try:
        return int(val)
    except (ValueError, TypeError):
        return default


def _host_key(ev: dict) -> str:
    """The key of *ev*'s block, always host- and channel-qualified."""
    sbid = str(ev.get("script_block_id", "") or "")
    if sbid and sbid != ZERO_GUID:
        return f"{sbid}_{ev.get('computer', '')}_{ev.get('channel', '')}"
    return (f"{sbid or 'NO-SCRIPTBLOCKID'}_{ev.get('computer', '')}_{ev.get('channel', '')}"
            f"_{ev.get('event_record_id', 0)}")


def block_key(ev: dict, index: dict | None = None) -> str:
    """The script-block index key of a parsed 4104, used by every writer.

    A real ScriptBlockId groups fragments, but only on one host and channel:
    two hosts can log the same ID, and keyed on the ID alone their fragments
    made one "complete" block of both hosts' text (Codex FUL-03).  The index
    keys a block by its ID alone when only one host and channel logged that
    ID (so the file stays scriptblock_<ID>.txt), else by ID, host and
    channel; pass *index* to resolve which.  Without it the qualified key is
    returned (unique per block).  A zero or missing ID cannot group
    fragments, so each record is its own block, keyed by host, channel and
    record ID (Gemini audit 9-03; 9-04: a missing ID was skipped).
    """
    q = _host_key(ev)
    sbid = str(ev.get("script_block_id", "") or "")
    if index is not None and sbid and sbid != ZERO_GUID and sbid in index:
        return sbid
    return q


def build_script_block_index(
    events_4104: list[dict],
) -> dict[str, ScriptBlockAccumulator]:
    """
    First pass: group all EID 4104 records by ScriptBlockId.

    Special cases handled:
    - Duplicate MessageNumber for same ScriptBlockId: keep the longer text
    - Zero GUID (00000000-...): degenerate single-fragment; keyed as
      "{zero_guid}_{record_id}" to prevent incorrect cross-event grouping
    - Empty ScriptBlockId: logged and skipped

    Returns:
        dict mapping ScriptBlockId (or synthetic key) → ScriptBlockAccumulator
    """
    index: dict[str, ScriptBlockAccumulator] = {}
    plain_of: dict[str, str] = {}        # qualified key -> the bare ID it may use

    for ev in events_4104:
        sbid = ev.get("script_block_id", "")
        record_id = int(ev.get("event_record_id", 0))
        key = _host_key(ev)
        if sbid and str(sbid) != ZERO_GUID:
            plain_of[key] = str(sbid)

        if key not in index:
            index[key] = ScriptBlockAccumulator(
                script_block_id=sbid,
                path=ev.get("path", ""),
                computer=ev.get("computer", ""),
            )

        acc = index[key]

        # Update path if this fragment has it and the accumulator doesn't
        path = ev.get("path", "")
        if path and not acc.path:
            acc.path = path

        msg_num = ev.get("message_number", 1)
        msg_total = ev.get("message_total", 1)

        if msg_num in acc.fragments:
            # Duplicate: same ScriptBlockId + MessageNumber seen twice.  The
            # same text (a copy of the log) is one fragment.  A different text
            # is conflicting evidence: both are kept, the longer in the
            # assembly and the other listed as a conflict, and the block is
            # not complete (Codex FUL-03: the other text was dropped).
            existing = acc.fragments[msg_num]
            new_text = ev.get("script_block_text", "")
            if new_text != existing.text:
                loser = existing if len(new_text) > len(existing.text) else ScriptFragment(
                    message_number=msg_num, message_total=msg_total, text=new_text,
                    timestamp=ev.get("timestamp", ""), record_id=record_id,
                    level=_safe_int(ev.get("level", 5), default=5), pid=ev.get("pid", ""),
                    activity_id=ev.get("activity_id", ""), channel=ev.get("channel", ""))
                if not any(c.message_number == msg_num and c.text == loser.text for c in acc.conflicts):
                    acc.conflicts.append(loser)
            if len(new_text) > len(existing.text):
                logger.debug(
                    "ScriptBlockId %s fragment %d duplicated — keeping longer text",
                    sbid, msg_num,
                )
                acc.fragments[msg_num] = ScriptFragment(
                    message_number=msg_num,
                    message_total=msg_total,
                    text=new_text,
                    timestamp=ev.get("timestamp", ""),
                    record_id=record_id,
                    level=_safe_int(ev.get("level", 5), default=5),
                    pid=ev.get("pid", ""),
                    activity_id=ev.get("activity_id", ""),
                    channel=ev.get("channel", ""),
                )
            # else: keep existing (longer)
        else:
            acc.fragments[msg_num] = ScriptFragment(
                message_number=msg_num,
                message_total=msg_total,
                text=ev.get("script_block_text", ""),
                timestamp=ev.get("timestamp", ""),
                record_id=record_id,
                level=_safe_int(ev.get("level", 5), default=5),
                pid=ev.get("pid", ""),
                activity_id=ev.get("activity_id", ""),
                channel=ev.get("channel", ""),
            )

    # An ID logged on one host and channel only keeps the bare ID as its key.
    uses: dict[str, int] = {}
    for q, plain in plain_of.items():
        uses[plain] = uses.get(plain, 0) + 1
    index = {(plain_of[q] if q in plain_of and uses[plain_of[q]] == 1 else q): acc
             for q, acc in index.items()}

    logger.debug(
        "build_script_block_index: %d unique script blocks from %d EID 4104 events",
        len(index), len(events_4104),
    )
    return index


def classify_accumulators(
    index: dict[str, ScriptBlockAccumulator],
) -> tuple[list[ScriptBlockAccumulator], list[ScriptBlockAccumulator]]:
    """
    Classify accumulators into complete and partial (missing fragments).

    Returns:
        (complete_list, partial_list)
    """
    complete: list[ScriptBlockAccumulator] = []
    partial: list[ScriptBlockAccumulator] = []

    for acc in index.values():
        if not acc.fragments:
            continue
        if acc.is_complete:
            complete.append(acc)
        else:
            partial.append(acc)

    return complete, partial
