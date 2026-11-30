"""
EVTX Parser — Core parsing module.

Backend: pyevtx-rs (evtx.PyEvtxParser) — Rust-speed, ~91K records/sec.

Worker-safe: all functions are module-level and picklable for ProcessPoolExecutor.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Generator, Iterator

from evtx_tool.core._json_compat import fast_loads
from evtx_tool.core.record_json import load_record, pick_payload, unwrap_system_scalars

logger = logging.getLogger(__name__)

# ── Backend detection ─────────────────────────────────────────────────────────

try:
    from evtx import PyEvtxParser as _RustParser  # type: ignore
    BACKEND = "rust"
except ImportError:
    _RustParser = None
    BACKEND = "none"

if BACKEND == "none":
    raise ImportError(
        "pyevtx-rs not found.\n"
        "Install with:  pip install evtx"
    )

# ── Level mappings ─────────────────────────────────────────────────────────────

# Level 0 reads "Information", as Windows Event Viewer shows it (the user, 2026-11-12).
# The level NUMBER is kept on the event, so 0 and 4 can still be told apart.
LEVEL_NAMES: dict[int, str] = {
    0: "Information",
    1: "Critical",
    2: "Error",
    3: "Warning",
    4: "Information",
    5: "Verbose",
}

LEVEL_COLORS: dict[int, str] = {
    0: "white",
    1: "bold red",
    2: "red",
    3: "yellow",
    4: "green",
    5: "dim white",
}

# ── Event extraction ──────────────────────────────────────────────────────────

def _extract_from_json(data: dict, record_id: int, timestamp: str, source_file: str) -> dict:
    """Extract structured fields from a pyevtx-rs JSON record dict."""
    event = data.get("Event", {})
    system = event.get("System", {})
    system = unwrap_system_scalars(system)   # attributed tags (Gemini 1-08)

    provider_attrs = system.get("Provider", {})
    if isinstance(provider_attrs, dict):
        attrs = provider_attrs.get("#attributes", {})
        provider_name = attrs.get("Name", "")
        provider_guid = attrs.get("Guid", "")
        # Classic providers carry a SECOND name: Provider@EventSourceName
        # (Name="Microsoft-Windows-Winlogon" EventSourceName="Wlclntfy").  It was
        # never captured, so the legacy source string older tooling and docs call
        # the "Source" was unsearchable on ~5% of a real corpus.
        event_source_name = attrs.get("EventSourceName", "")
    else:
        provider_name = ""
        provider_guid = ""
        event_source_name = ""

    time_created = system.get("TimeCreated", {})
    if isinstance(time_created, dict):
        ts_str = time_created.get("#attributes", {}).get("SystemTime", timestamp)
    else:
        ts_str = timestamp

    event_data_raw = pick_payload(event)   # Gemini 1-09
    event_data: dict = {}
    if isinstance(event_data_raw, dict):
        event_data = {k: v for k, v in event_data_raw.items() if not k.startswith("#")}

    security = system.get("Security")
    user_id = ""
    if isinstance(security, dict):
        user_id = security.get("#attributes", {}).get("UserID", "")

    level = system.get("Level", 4)
    if not isinstance(level, int):
        try:
            level = int(level)
        except (ValueError, TypeError):
            level = 4

    event_id_raw = system.get("EventID", 0)
    qualifiers = None
    if isinstance(event_id_raw, dict):
        # {"#text": N, "#attributes": {"Qualifiers": Q}}
        qualifiers = event_id_raw.get("#attributes", {}).get("Qualifiers")
        event_id_raw = event_id_raw.get("#text", 0) or event_id_raw.get("Value", 0)
    try:
        event_id = int(event_id_raw)
    except (ValueError, TypeError):
        event_id = 0

    execution = system.get("Execution", {})
    exec_attrs = execution.get("#attributes", {}) if isinstance(execution, dict) else {}

    correlation = system.get("Correlation", {})
    correlation_id = ""
    if isinstance(correlation, dict):
        correlation_id = correlation.get("#attributes", {}).get("ActivityID", "")

    # The XML EventRecordID beside the record header number (record_id), as
    # EvtxECmd shows RecordNumber and EventRecordId (user, 2026-11-05).  They
    # differ in a file saved as part of a larger log.  None when absent.
    _xml_rid = system.get("EventRecordID")
    if isinstance(_xml_rid, dict):
        _xml_rid = _xml_rid.get("#text")
    try:
        event_record_id = int(_xml_rid) if _xml_rid not in (None, "") else None
    except (ValueError, TypeError):
        event_record_id = None

    return {
        "record_id":      record_id,
        "event_record_id": event_record_id,
        "event_id":       event_id,
        "qualifiers":     qualifiers,
        "timestamp":      ts_str,
        "channel":        system.get("Channel") or "",    # <Channel/> is null (Gemini 1-10)
        "provider":       provider_name,
        "event_source_name": event_source_name,
        "provider_guid":  provider_guid,
        "computer":       system.get("Computer") or "",
        "level":          level,
        "level_name":     LEVEL_NAMES.get(level, str(level)),
        "task":           system.get("Task", 0),
        "opcode":         system.get("Opcode", 0),
        "keywords":       system.get("Keywords") or "",
        "version":        system.get("Version", 0),
        "process_id":     exec_attrs.get("ProcessID"),
        "thread_id":      exec_attrs.get("ThreadID"),
        "correlation_id": correlation_id,
        "user_id":        user_id,
        "event_data":     event_data,
        "source_file":    source_file,
    }


# ── Public parsing interface ──────────────────────────────────────────────────

def check_evtx_truncation(filepath: str) -> "str | None":
    """Detect a truncated EVTX acquisition from header-vs-size mismatch.

    The file header (offset 0x2A) declares the chunk count.  A DIRTY log's
    header count may be STALE-LOW (fewer than the chunks actually present) —
    that is normal for live-copied files and is NOT flagged.  But a header
    count HIGHER than the file size can hold means the file was cut short
    (interrupted copy, imaging error, partial carve) — records the header
    promises are physically absent.

    Returns a human-readable warning string, or None if the file looks intact.
    Never raises.
    """
    try:
        size = os.path.getsize(filepath)
        with open(filepath, "rb") as fh:
            hdr = fh.read(48)
    except OSError:
        return None   # unreadable files are reported elsewhere (open_error)
    if hdr[:8] != b"ElfFile\x00":
        return None   # unopenable/garbage files are reported elsewhere
    if size < 4096:
        # Shorter than the header block: no chunk can be in it (Gemini 1-06).
        return (f"file appears TRUNCATED — only {size:,} byte(s), less than the "
                f"4,096-byte header block; it holds no readable records")
    import struct as _struct
    hdr_chunks = _struct.unpack_from("<H", hdr, 0x2A)[0] if len(hdr) >= 44 else 0
    size_chunks = max(0, (size - 4096) // 65536)
    if hdr_chunks > size_chunks:
        return (
            f"file appears TRUNCATED — header declares {hdr_chunks} chunk(s) "
            f"but the file only contains {size_chunks} (acquisition may be incomplete)"
        )
    tail = (size - 4096) % 65536
    if tail:
        # The last chunk is cut short.  No parser reads a partial chunk, so its
        # records are lost; say which ones its header declares (Gemini 1-06).
        what = ""
        try:
            with open(filepath, "rb") as fh:
                fh.seek(4096 + size_chunks * 65536)
                part = fh.read(tail)
            ch = part[:0x28]
            if len(ch) >= 0x28 and ch[:8] == b"ElfChnk\x00":
                lo, hi = _struct.unpack_from("<QQ", ch, 24)
                if 0 < lo <= hi < 2 ** 63:
                    # Its complete records are recovered (Codex audit A3-01);
                    # "which are NOT read" contradicted the records shown
                    # (Codex audit 4, C1-L01).  How many, by the same salvage
                    # that reads them (Gemini audit 4 validation, VAL4-18).
                    declared = hi - lo + 1
                    try:
                        from evtx_tool.core.chunk_salvage import complete_prefix_chunk
                        got = complete_prefix_chunk(part)
                        n = got[1] if got else 0
                        counts = (f"{n:,} recovered, {max(declared - n, 0):,} cut off by the "
                                  f"truncation and lost")
                    except Exception:                                    # noqa: BLE001
                        counts = "the complete ones are recovered, any cut off by the truncation are lost"
                    what = (f"; that chunk declares records {lo:,}-{hi:,} "
                            f"({declared:,} record(s)): {counts}")
        except OSError:
            pass
        return (f"file appears TRUNCATED — its last chunk is cut short "
                f"({tail:,} of 65,536 bytes present){what} (acquisition may be incomplete)")
    return None


def iter_events(filepath: str) -> Generator[dict, None, None]:
    """Parse an EVTX file using pyevtx-rs. Yields event dicts."""
    parser = _RustParser(filepath)
    skipped = 0
    for record in parser.records_json():
        if isinstance(record, Exception):
            # pyevtx-rs yields an exception OBJECT for a record it cannot
            # decode; count it and go on to the next record (Gemini 1-03).
            skipped += 1
            logger.debug("Skipping undecodable record in %s: %s", filepath, record)
            continue
        try:
            data = load_record(record["data"])   # keeps repeated names (FO-1)
            yield _extract_from_json(data, record["event_record_id"], record["timestamp"], filepath)
        except Exception as exc:
            skipped += 1
            logger.debug("Skipping malformed record %s in %s: %s", record.get("event_record_id"), filepath, exc)
    if skipped:
        # Surface at WARNING — an unparsed-record count is a forensic finding.
        logger.warning("%s: %d record(s) could not be parsed and were skipped", filepath, skipped)


def event_to_text(event: dict) -> str:
    """Convert event to searchable flat text string."""
    parts = [str(event.get(k) if event.get(k) is not None else "")
             for k in ("event_id", "channel", "provider", "computer", "level_name", "user_id")]
    ed = event.get("event_data", {})
    if isinstance(ed, dict):
        parts.extend(str(v) for v in ed.values() if v is not None)
    return " ".join(parts).lower()


def count_records(filepath: str) -> int:
    """Count total records in an EVTX file."""
    return sum(1 for _ in _RustParser(filepath).records())


def get_backend() -> str:
    return BACKEND
