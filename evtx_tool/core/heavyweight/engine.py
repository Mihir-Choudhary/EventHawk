"""
HeavyweightEngine — parse EVTX files into Parquet shards, then load into
an in-memory Arrow table for instant O(1) scroll access (Architecture 1).

Architecture:

Parse Phase — streaming EVTX → Parquet shards
  • Process pool: real parallelism (pyevtx-rs does NOT release the GIL)
  • Large files split at 65 536-byte EVTX chunk boundaries
  • Streaming producer→consumer queue: parse overlaps Parquet write
  • Per-worker Parquet files (zstd, zone maps, dictionary encoding)
  • parquet_manifest.json lists shard paths for load_arrow_table()

Load Phase — load_arrow_table()
  • Reads all shards into a single in-memory pa.Table (~114 MB for 6M rows)
  • Excludes event_data_json (lazy-loaded on row selection from Parquet)
  • Dictionary-encodes 6 low-cardinality string columns (9× memory reduction)
  • Adds 0-based row_id column for display row numbers

Query Phase — ArrowTableModel + _FilterThread
  • data() reads directly from Arrow buffers: O(1), zero I/O
  • Single background QThread runs DuckDB SQL on the Arrow table for filters
  • No concurrent workers, no file locks, no OOM from simultaneous allocations
"""

from __future__ import annotations

import atexit
import binascii
import gc
import io
import itertools
import logging
import os
import multiprocessing
import queue
import shutil
import struct
import tempfile
import threading
import time
import re as _re
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

def _scrubbed(obj):
    """*obj* with each lone UTF-16 surrogate written as the text \\uXXXX (the
    exports' convention, output.exporters._scrub_surrogates).  orjson refuses
    a lone surrogate, and the record was skipped in Juggernaut only; stored
    this way it is valid JSON for orjson, DuckDB and the exports."""
    from evtx_tool.output.exporters import _scrub_surrogates
    return _scrub_surrogates(obj)


try:
    import orjson as _orjson

    def _dumps_compact(obj) -> str:
        try:
            return _orjson.dumps(obj).decode()
        except TypeError:           # a lone surrogate (found reproducing GEM4-40)
            return _orjson.dumps(_scrubbed(obj)).decode()
except ImportError:      # optional; requirements.txt promises a stdlib fallback (Gemini 2-06)
    import json as _json_std

    def _dumps_compact(obj) -> str:
        # Same text orjson writes: no spaces, non-ASCII kept; a lone surrogate
        # as \uXXXX text, as with orjson.
        s = _json_std.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        try:
            s.encode("utf-8")
        except UnicodeEncodeError:
            s = _json_std.dumps(_scrubbed(obj), separators=(",", ":"), ensure_ascii=False)
        return s

from evtx_tool.core.record_json import load_record, pick_payload, unwrap_system_scalars

from evtx_tool.core.filters import flatten_searchable_values, flatten_fields, event_description_text

# A trailing "+HH:MM" / "-HH:MM" UTC offset on an ISO timestamp.
_TZ_OFFSET_RE = _re.compile(r"[+-]\d\d:\d\d$")

logger = logging.getLogger(__name__)

# ── Column order (22 non-PK columns, matches Arrow schema) ───────────────────
_COL_NAMES = (
    "record_id", "event_id", "level", "level_name", "timestamp_utc",
    "channel", "provider", "event_source_name", "computer", "user_id", "keywords",
    "correlation_id", "source_file", "task", "opcode",
    "process_id", "thread_id",
    "ed_subject_user", "ed_target_user", "ed_ip_address",
    "ed_logon_type", "ed_new_process", "event_data_json",
    "qualifiers", "ed_subject_sid", "ed_target_sid", "ed_values", "ed_flat_json",
    "provider_guid", "version", "description",
    "event_record_id",
)

# ── Arrow schema (imported lazily to avoid hard dep at import time) ───────────
def _make_schema():
    import pyarrow as pa
    return pa.schema([
        ("record_id",       pa.int64()),
        ("event_id",        pa.int32()),
        ("level",           pa.int8()),
        ("level_name",      pa.string()),
        ("timestamp_utc",   pa.string()),   # stored as ISO-8601 text; DuckDB casts on query
        ("channel",         pa.string()),
        ("provider",        pa.string()),
        # Classic providers carry TWO names: Provider@Name and
        # Provider@EventSourceName (e.g. Name="Microsoft-Windows-Winlogon",
        # EventSourceName="Wlclntfy").  Only Name was captured, so ~5% of
        # records in a real corpus had a legacy source string that no search
        # could ever find.
        ("event_source_name", pa.string()),
        ("computer",        pa.string()),
        ("user_id",         pa.string()),
        ("keywords",        pa.string()),
        ("correlation_id",  pa.string()),
        ("source_file",     pa.string()),
        ("task",            pa.int32()),
        ("opcode",          pa.int32()),
        ("process_id",      pa.int32()),
        ("thread_id",       pa.int32()),
        ("ed_subject_user", pa.string()),
        ("ed_target_user",  pa.string()),
        ("ed_ip_address",   pa.string()),
        ("ed_logon_type",   pa.string()),
        ("ed_new_process",  pa.string()),
        ("event_data_json", pa.string()),
        ("qualifiers",      pa.int32()),   # classic-provider Qualifiers; NULL for manifest providers
        ("ed_subject_sid",  pa.string()),  # SubjectUserSid — enables SID user-filter parity with normal mode
        ("ed_target_sid",   pa.string()),  # TargetUserSid
        ("ed_values",       pa.string()),  # all EventData VALUES (no field names) — values-only text search
        ("ed_flat_json",    pa.string()),  # flattened {field:value} — nested-aware field-conditions (json_extract)
        # System header fields normal mode keeps on every event.  Without them a
        # field condition or text search on a provider GUID or event version
        # matched nothing in JM while normal mode matched.  Parquet-only, like
        # qualifiers.
        ("provider_guid",   pa.string()),
        ("version",         pa.int32()),
        # The description shown in the event details plus the decoded labels
        # (core.filters.event_description_text), so a text search finds the
        # same events here as in Normal mode.  Parquet-only, like ed_flat_json.
        ("description",     pa.string()),
        # XML <System><EventRecordID>; record_id is the record header number.
        # NULL when the XML has none (never a made-up number).
        ("event_record_id", pa.int64()),
    ])


# Search text SQL expression — shared between the VIEW and the persistent TABLE.
# Keeping one definition prevents the two from drifting apart.
_SEARCH_TEXT_EXPR = (
    "lower("
    "CAST(event_id AS VARCHAR) || ' ' || "
    "COALESCE(level_name, '') || ' ' || "
    "COALESCE(channel, '') || ' ' || "
    "COALESCE(provider, '') || ' ' || "
    "COALESCE(computer, '') || ' ' || "
    "COALESCE(user_id, '') || ' ' || "
    "COALESCE(source_file, '') || ' ' || "
    "COALESCE(event_data_json, '')"
    ")"
)

BATCH_SIZE         = 50_000   # rows accumulated in consumer before one Parquet write (controls shard size)
# Under memory pressure the accumulator is written once it holds this many
# rows instead of BATCH_SIZE: Juggernaut had no memory check at all (Normal
# mode pauses; Gemini audit 4, GEM4-28).
PRESSURE_FLUSH_ROWS = 2_000
RAM_PRESSURE_PCT    = 90.0    # as the Normal engine's ResourceMonitor
_mem_check = {"t": 0.0, "pressed": False}


def _memory_pressed() -> bool:
    """System RAM above RAM_PRESSURE_PCT, read at most once a second."""
    now = time.monotonic()
    if now - _mem_check["t"] >= 1.0:
        _mem_check["t"] = now
        try:
            import psutil
            _mem_check["pressed"] = psutil.virtual_memory().percent > RAM_PRESSURE_PCT
        except Exception:                                   # noqa: BLE001
            _mem_check["pressed"] = False
    return _mem_check["pressed"]
_WORKER_PUSH_SIZE  =  5_000   # rows per queue message from each worker (controls in-flight RAM)

_LEVEL_MAP = {0: "Information", 1: "Critical", 2: "Error", 3: "Warning",   # 0: as Event Viewer
              4: "Information", 5: "Verbose"}

# ── Tier 5: EVTX file-header constants ───────────────────────────────────────
_EVTX_FILE_HDR   = 128       # size of the file-header *structure* (checksummed region + flags)
_EVTX_HDR_BLOCK  = 4_096     # size of the header *block* — chunk 0 starts at this offset
_EVTX_CHUNK_SZ   = 65_536
_EVTX_MIN_SPLIT  = 8

_HDR_OLDEST_CHUNK  = 0x08
_HDR_CURRENT_CHUNK = 0x10
_HDR_CHUNK_COUNT   = 0x2A
_HDR_CHECKSUM      = 0x7C


# ── Helpers ───────────────────────────────────────────────────────────────────

def _safe_int(val, default: int = 0) -> int:
    """Convert val to int; handle dict (EventID quirk) and None."""
    if val is None:
        return default
    if isinstance(val, dict):
        # "#text" then "Value" — mirrors core/parser.py exactly so an EventID
        # shaped {"Value": N} cannot resolve to a different number in
        # Juggernaut than in normal mode. No such record exists in the sample
        # corpus (210,234 dict EventIDs, all with "#text"), so this closes a
        # latent parity gap rather than a live bug.
        # "is not None", not "or": {"#text": 0} is 0 (LogAlways), not the
        # default; an empty or non-numeric #text gives the default instead of
        # raising and dropping the event (Gemini audit 2-03).
        val = val.get("#text") if val.get("#text") is not None else val.get("Value")
        if val is None or val == "":
            return default
    try:
        return int(val)
    except (ValueError, TypeError):
        return default


# ── Tier 5: GPU detection ─────────────────────────────────────────────────────

def _gpu_log() -> None:
    """Log GPU acceleration status at startup (informational only)."""
    try:
        import cudf  # RAPIDS cuDF  # noqa: F401
        logger.info(
            "GPU: RAPIDS cuDF %s available — JSON/DataFrame ops GPU-accelerated",
            cudf.__version__,
        )
        return
    except ImportError:
        pass

    try:
        import subprocess
        r = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"],
            capture_output=True, text=True, timeout=3,
        )
        if r.returncode == 0 and r.stdout.strip():
            gpu_name = r.stdout.strip().split("\n")[0].strip()
            if os.name == "nt":
                logger.info(
                    "GPU detected: %s — RAPIDS cuDF is Linux-only; "
                    "running CPU-only mode on Windows (Tier 5 threading active)",
                    gpu_name,
                )
            else:
                logger.info(
                    "GPU detected: %s — install RAPIDS cuDF for GPU acceleration: "
                    "pip install cudf-cu12 --extra-index-url=https://pypi.nvidia.com",
                    gpu_name,
                )
            return
    except Exception:
        pass

    logger.info("GPU: not detected — running CPU-only mode")


# ── Tier 5: EVTX chunk splitter ──────────────────────────────────────────────

def _split_evtx(filepath: str, n_parts: int, tmp_dir: str, tag: str = "0") -> list[str]:
    """
    Split a large EVTX file into *n_parts* sub-files at chunk boundaries.

    *tag* must be unique per source file within one engine run.  Sub-file
    names previously were ``_hw_split_{i}_{pid}.evtx`` — identical for every
    source file in the same run (same index range, same PID).  When multiple
    >64 MB files were parsed together, each file's split OVERWROTE the
    previous file's sub-files before any worker read them (all splitting
    happens up front in run()'s task loop), so every task ended up parsing
    the LAST file's chunks.  Symptom: N Security.evtx parsed together → only
    the final file's events displayed, attributed to all N filenames.

    Returns a list of sub-file paths, or [filepath] when splitting is not
    worthwhile (too few chunks, or n_parts <= 1, or on any I/O error).
    """
    try:
        size = os.path.getsize(filepath)
        # Chunks begin AFTER the 4096-byte header *block*, not the 128-byte
        # header structure.  Using _EVTX_FILE_HDR here shifted every sub-file's
        # data window 3 968 bytes left of the true chunk boundaries, truncating
        # the last chunk of every shard and silently dropping its records
        # (~50-70 records lost per split boundary — hit Security.evtx hardest
        # since it is usually the only file large enough to be split).
        n_chunks = (size - _EVTX_HDR_BLOCK) // _EVTX_CHUNK_SZ
        if n_chunks < _EVTX_MIN_SPLIT or n_parts <= 1:
            return [filepath]
        # A trailing partial chunk goes into the last shard: the parser skips
        # it, but the salvage recovers its complete records (Codex audit
        # A3-01), on a shard as on a whole file.

        per = max(1, n_chunks // n_parts)
        sub_files: list[str] = []

        with open(filepath, "rb") as src:
            # Copy the FULL 4096-byte header block so chunk 0 of each sub-file
            # lands at offset 0x1000 where pyevtx-rs expects it.
            orig_hdr = bytearray(src.read(_EVTX_HDR_BLOCK))

            for i in range(n_parts):
                start  = i * per
                end    = (i + 1) * per if i < n_parts - 1 else n_chunks
                n_this = end - start
                if n_this <= 0:
                    break

                hdr = bytearray(orig_hdr)
                struct.pack_into("<Q", hdr, _HDR_OLDEST_CHUNK,  start)
                struct.pack_into("<Q", hdr, _HDR_CURRENT_CHUNK, start + n_this - 1)
                struct.pack_into("<H", hdr, _HDR_CHUNK_COUNT,   n_this)
                crc = binascii.crc32(bytes(hdr[:120])) & 0xFFFFFFFF
                struct.pack_into("<I", hdr, _HDR_CHECKSUM, crc)

                tmp_path = os.path.join(tmp_dir, f"_hw_split_{tag}_{i}_{os.getpid()}.evtx")
                with open(tmp_path, "wb") as dst:
                    dst.write(hdr)
                    src.seek(_EVTX_HDR_BLOCK + start * _EVTX_CHUNK_SZ)
                    # The last shard runs to the end of the file (a partial tail).
                    dst.write(src.read(n_this * _EVTX_CHUNK_SZ) if i < n_parts - 1 and end < n_chunks
                              else src.read())

                sub_files.append(tmp_path)

        logger.info(
            "Split %s (%d chunks) → %d sub-files for parallel parsing",
            os.path.basename(filepath), n_chunks, len(sub_files),
        )
        return sub_files or [filepath]

    except Exception as exc:
        logger.warning(
            "_split_evtx failed for %s (%s) — using original file",
            filepath, exc,
        )
        return [filepath]


# ── Tier 4: Fused extract-filter-convert ─────────────────────────────────────

def _extract_and_filter(parsed: dict, source_file: str, _passes,
                        record_number: "int | None" = None,
                        record_ts: "str | None" = None) -> "tuple | bool | None":
    """
    Single-pass extract → filter → row-tuple conversion.

    Returns:
      tuple — accepted row
      False — valid event, rejected by the pre-filter
      None  — parse/extract error (counted as a skipped record)
    """
    try:
        event  = parsed.get("Event", parsed)
        system = unwrap_system_scalars(event.get("System") or {})   # Gemini 1-08
        ed_raw = pick_payload(event)   # Gemini 1-09

        # ── Flatten EventData ONCE (shared with normal mode) ──────────────────
        # flatten_fields() hoists nested container fields + named <Data> to a
        # flat {name: value} map.  Used for the pre-extracted ed_* columns AND
        # (serialized) as ed_flat_json for field-conditions — the SAME function
        # normal mode uses, so extraction and field-conditions match in both
        # modes and reach nested fields.  event_data_json keeps the ORIGINAL
        # nested shape (display/export fidelity); this is only the flat view.
        flat_ed = flatten_fields(ed_raw)

        # ── Extract shared fields ONCE ────────────────────────────────────────
        eid      = _safe_int(system.get("EventID", 0))
        level    = _safe_int(system.get("Level"), 4)
        channel  = str(system.get("Channel", "") or "")
        computer = str(system.get("Computer", "") or "")
        task_val = _safe_int(system.get("Task"))

        tc = system.get("TimeCreated") or {}
        if isinstance(tc, dict):
            ts_str = (tc.get("#attributes") or {}).get("SystemTime", "") or tc.get("SystemTime", "")
        else:
            ts_str = str(tc)
        if not ts_str and record_ts:
            # No <TimeCreated>: the record header's own timestamp, as Normal
            # mode uses (Gemini audit 2-05; this stored NULL).
            ts_str = str(record_ts)

        prov = system.get("Provider") or {}
        if isinstance(prov, dict):
            _pattrs = prov.get("#attributes") or {}
            provider_name = _pattrs.get("Name", "") or prov.get("Name", "")
            event_source_name = (_pattrs.get("EventSourceName", "")
                                 or prov.get("EventSourceName", "") or "")
            provider_guid = str(_pattrs.get("Guid", "") or "")
        else:
            provider_name = str(prov)
            event_source_name = ""
            provider_guid = ""

        # ── Extract user_id BEFORE the pre-filter ─────────────────────────────
        # Previously extracted after filtering with user_id="" passed to the
        # filter dict — a user/SID filter matching only System.Security.UserID
        # silently excluded events in JM that normal mode included.
        sec     = system.get("Security") or {}
        user_id = ""
        if isinstance(sec, dict):
            user_id = (sec.get("#attributes") or {}).get("UserID", "") or sec.get("UserID", "")

        # ── Pre-filter (reuse already-extracted values) ───────────────────────
        if _passes is not None:
            filter_dict = {
                "event_id":   eid,
                "level":      level,
                "channel":    channel,
                "provider":   provider_name,
                "computer":   computer,
                "user_id":    user_id,
                "task":       task_val,
                "timestamp":  ts_str,
                "event_data": flat_ed,
                # Normal mode's filter sees these too (Gemini audit 2-05).
                "keywords":   str(system.get("Keywords", "") or ""),
                "event_source_name": event_source_name,
            }
            if not _passes(filter_dict):
                return False   # False = filtered out; None = parse error

        # ── Full row tuple (only for accepted events) ─────────────────────────
        # Timestamp: keep FULL sub-second precision, normalized to a fixed-width
        # 'YYYY-MM-DD HH:MM:SS.ffffff' (26 chars).  The old [:19] truncation
        # destroyed microseconds — ~95% of Security events share a whole-second
        # timestamp, making intra-second ordering non-deterministic and breaking
        # logon-chain sequence reconstruction.  Fixed width keeps lexical string
        # comparison == chronological comparison for both DuckDB and Arrow sorts.
        # Missing timestamps are stored as NULL (previously a 1970-01-01 epoch
        # sentinel that sorted to the top and looked like real data).
        if ts_str and _TZ_OFFSET_RE.search(ts_str):
            # A "+05:30"-style offset: convert to UTC.  Padding or cutting the
            # text below turned it into "...+05:300" or dropped the offset
            # without converting (Gemini audit 2-05).
            try:
                _dt = datetime.fromisoformat(ts_str).astimezone(timezone.utc)
                ts_str = _dt.strftime("%Y-%m-%d %H:%M:%S.%f")
            except ValueError:
                pass
        if ts_str:
            ts_db = ts_str.replace("T", " ").replace("Z", "")[:26]
            _n = len(ts_db)
            if _n == 19:
                ts_db += ".000000"          # no fraction present
            elif 20 < _n < 26:
                ts_db += "0" * (26 - _n)    # short fraction — zero-pad
            # _n < 19 (malformed) is stored as-is; still sortable text
        else:
            ts_db = None
        # A level with no standard name shows its number, as Normal mode does.
        # "Information" here gave 4,672 real Level-16 events a severity the
        # log never recorded, in the grid and every export (Codex audit-5b).
        level_name = _LEVEL_MAP.get(level, str(level))
        # Two IDs, as EvtxECmd has them (user, 2026-11-05; Codex E5-16):
        # record_id is the record HEADER number -- unique within the file, the
        # one Normal mode uses, so (file, record_id) names exactly one event --
        # and event_record_id is the XML EventRecordID, the number Windows gave
        # the event (what Event Viewer shows).  They differ in a file saved as
        # part of a larger log.  record_id was the XML number here, so a
        # bookmark on an XML number that repeats in one file selected 2 events.
        _xml_rid   = system.get("EventRecordID")
        event_record_id = _safe_int(_xml_rid, None) if _xml_rid not in (None, "") else None
        record_id  = record_number if record_number is not None else event_record_id
        keywords   = str(system.get("Keywords", "") or "")
        opcode_val = _safe_int(system.get("Opcode"))

        # Qualifiers (classic-provider events) — previously dropped in JM.
        # A present Qualifiers="0" is a value, not an absence: "or None" here
        # stored NULL for it, so JM showed and exported no qualifier where the
        # log (and Normal mode) has 0.
        eid_raw    = system.get("EventID")
        qualifiers = None
        if isinstance(eid_raw, dict):
            _q = (eid_raw.get("#attributes") or {}).get("Qualifiers")
            if _q is not None and str(_q).strip() != "":
                try:
                    qualifiers = int(_q)
                except (ValueError, TypeError):
                    qualifiers = None

        # A missing ProcessID/ThreadID stays missing (None, as in Normal mode).
        # _safe_int's default of 0 recorded PID 0 / TID 0 -- the System Idle
        # Process -- for records that carry no IDs (Codex release audit C5).
        exe = system.get("Execution") or {}
        if isinstance(exe, dict):
            attrs = exe.get("#attributes") or exe
            pid   = _safe_int(attrs.get("ProcessID"), None)
            tid   = _safe_int(attrs.get("ThreadID"), None)
        else:
            pid, tid = None, None

        corr    = system.get("Correlation") or {}
        corr_id = ""
        if isinstance(corr, dict):
            corr_id = (corr.get("#attributes") or {}).get("ActivityID", "") or corr.get("ActivityID", "")

        # F3 fix: store the ORIGINAL EventData — nested structure preserved, only
        # top-level '#'-prefixed XML-metadata keys stripped — IDENTICAL to normal
        # mode's event_data (parser.py._extract_from_json).  Previously JM stored
        # the FLATTENED dict for nested events, which dropped container elements
        # (e.g. {"ServiceShutdown":{}} -> null) and diverged from normal mode in
        # display, export, and field-conditions.  flat_ed is still used for the
        # ed_* columns and ed_values walks ed_raw, so those are unaffected.
        if isinstance(ed_raw, dict):
            _ed_clean = {k: v for k, v in ed_raw.items()
                         if not (isinstance(k, str) and k.startswith("#"))}
        else:
            _ed_clean = {}
        ed_json = _dumps_compact(_ed_clean) if _ed_clean else None

        return (
            record_id, eid, level, level_name, ts_db,
            channel, provider_name, event_source_name, computer, user_id, keywords,
            corr_id, source_file, task_val, opcode_val,
            pid, tid,
            str(flat_ed.get("SubjectUserName", "") or ""),
            str(flat_ed.get("TargetUserName",  "") or ""),
            str(flat_ed.get("IpAddress",       "") or ""),
            str(flat_ed.get("LogonType",       "") or ""),
            str(flat_ed.get("NewProcessName",  "") or ""),
            ed_json,
            qualifiers,
            str(flat_ed.get("SubjectUserSid", "") or ""),
            str(flat_ed.get("TargetUserSid",  "") or ""),
            # Values-only search blob: every EventData VALUE (no field names),
            # from the RAW EventData so nested/named <Data> values are all
            # captured.  Same extractor as normal mode → identical text-search
            # scope in both modes; Parquet-only so the Arrow table stays lean.
            " ".join(flatten_searchable_values(ed_raw)),
            # Flattened {field: value} JSON for nested-aware field-conditions
            # (json_extract).  Same flatten_fields() normal mode uses → field
            # conditions resolve nested fields identically.  Parquet-only.
            (_dumps_compact(flat_ed) if flat_ed else None),
            provider_guid,
            _safe_int(system.get("Version")),   # normal mode: Version, default 0
            event_description_text({
                "event_id": eid, "provider": provider_name, "channel": channel,
                "keywords": keywords, "event_data": _ed_clean,
            }, owned=True) or None,
            event_record_id,
        )
    except Exception as exc:
        logger.debug("_extract_and_filter error: %s", exc)
        return None


# ── Parquet writer helper ─────────────────────────────────────────────────────

def _write_parquet_batch(rows: list[tuple], out_path: str, schema) -> None:
    """Write a list of row tuples to a Parquet file using PyArrow.

    Rows are sorted by *timestamp_utc* (index 5 in _COL_NAMES) before writing.
    Pre-sorted shards let DuckDB perform a cheap O(shards) k-way merge for
    ORDER BY timestamp_utc queries instead of a full O(N log N) sort across
    all rows — eliminating the largest sort spike on the most common column.
    Other ORDER BY columns (event_id, level, computer …) still sort correctly;
    DuckDB re-sorts those, but starts from zone-map-pruned row groups.
    """
    import pyarrow as pa
    import pyarrow.parquet as pq

    # PRE-EXISTING BUG FIX: this was 5, which is 'channel' — shards were being
    # sorted by CHANNEL, silently defeating the zone-map / k-way-merge
    # optimization described above AND any timestamp tiebreaking.
    _TS_IDX = _COL_NAMES.index("timestamp_utc")   # derived — can never drift again

    # Sort rows by timestamp_utc (None rows go last)
    try:
        rows = sorted(
            rows,
            key=lambda r: (r[_TS_IDX] is None, r[_TS_IDX] or "", r[0]),
        )  # r[0]=record_id tiebreaker — deterministic order for same-timestamp rows
    except Exception:
        pass  # if sort fails (type mismatch) write unsorted — still correct

    # Transpose rows (list of tuples) → column arrays
    n = len(_COL_NAMES)
    cols = [[] for _ in range(n)]
    for row in rows:
        for i, val in enumerate(row):
            cols[i].append(val)

    arrays = []
    for i, field in enumerate(schema):
        try:
            arrays.append(pa.array(cols[i], type=field.type))
        except Exception:
            # Fallback: cast to string for any type that fails
            arrays.append(pa.array([str(v) if v is not None else None for v in cols[i]], type=pa.string()))

    # strict=True: arrays is built one-per-schema-field just above, so a
    # mismatch is impossible today — but zip() would silently DROP the extra
    # columns rather than complain, and a Parquet table quietly missing a
    # column is lost evidence. Fail loud instead.
    table = pa.table(dict(zip([f.name for f in schema], arrays, strict=True)),
                     schema=schema)

    pq.write_table(
        table, out_path,
        compression="zstd",
        compression_level=3,
        row_group_size=65_536,  # 64K rows/group — finer zone-map granularity for sorted data
        write_statistics=True,  # enables zone maps (min/max per row-group)
        use_dictionary=True,    # dictionary-encode low-cardinality string cols
    )



# ── Arrow in-memory loader ────────────────────────────────────────────────────

_MANIFEST_FILENAME = "parquet_manifest.json"

# String columns with low cardinality — dictionary-encode for 9× memory savings.
# e.g. "Microsoft-Windows-Security-Auditing" (36 bytes) → 1-byte integer index.
_DICT_COLS = frozenset({
    "level_name", "channel", "provider", "event_source_name", "computer", "user_id", "source_file",
    "ed_subject_sid", "ed_target_sid",
})

# Columns loaded into the Arrow table.  event_data_json is intentionally
# excluded — it averages ~500 bytes/row and is lazy-loaded from Parquet on
# row selection (<20 ms on SSD).  The extracted ed_* columns cover all
# commonly-searched event_data fields.
_ARROW_COLS = [
    "record_id", "event_id", "level", "level_name", "timestamp_utc",
    "channel", "provider", "event_source_name", "computer", "user_id", "keywords",
    "correlation_id", "source_file", "task", "opcode",
    "process_id", "thread_id",
    "ed_subject_user", "ed_target_user", "ed_ip_address",
    "ed_logon_type", "ed_new_process",
    # SIDs loaded so the user filter can match SubjectUserSid/TargetUserSid in
    # Phase 1 (parity with normal mode).  Low cardinality → dict-encoded below.
    "ed_subject_sid", "ed_target_sid",
    # ed_values (values-only blob of ALL EventData values) loaded so the quick
    # toolbar text search (Phase 1, Arrow) covers every data value — not just
    # metadata + a few ed_* columns.  High cardinality (not dict-encoded); adds
    # memory, but guarantees no value is ever missed by any search path.
    "ed_values",
    "event_record_id",
]


# A string column larger than this is loaded as large_string (see load_arrow_table).
WIDE_STRING_BYTES = 1 << 30


def load_arrow_table(parquet_dir: str) -> "pa.Table":
    """
    Read all Parquet shards into a single in-memory Apache Arrow table.

    Memory profile — MEASURED 2026-08-21, not extrapolated.  The old figures
    here (1M rows ~19 MB) predated ed_values being loaded into Arrow and
    understated reality by ~13x, which matters now that the RAM gates quote
    numbers to the analyst.

      Arrow logical size : ~261 B/row  (459,178 rows -> 120 MB)
        of which ed_values ~110 B/row (42%) — the values-only blob that lets
        Phase 1 search every EventData value without touching Parquet.
      Resident set growth: ~1 KB/row observed end-to-end on 1.7M rows
        (1,466 MB of EVTX -> ~1.7 GB RSS), i.e. roughly 1.2x the on-disk size,
        because loading also holds Parquet read buffers and DuckDB state.

    Rule of thumb for sizing a machine: Juggernaut needs about the size of the
    .evtx set again in RAM; Normal Mode needs about 4.5x (see
    MainWindow._RAM_PER_EVTX_BYTE).

    The returned table is registered with an in-memory DuckDB connection in
    ArrowTableModel._FilterThread for zero-copy SQL filtering.  Parquet shards
    are kept on disk for lazy event_data_json lookup on row selection.
    """
    import json as _json
    import pyarrow as pa
    import pyarrow.parquet as pq

    manifest_file = os.path.join(parquet_dir, _MANIFEST_FILENAME)
    if not os.path.isfile(manifest_file):
        raise FileNotFoundError(
            f"parquet_manifest.json not found in {parquet_dir!r}. "
            f"Has the engine run yet?"
        )
    with open(manifest_file, "r", encoding="utf-8") as fh:
        parquet_files: list[str] = _json.load(fh)

    if not parquet_files:
        raise ValueError(f"parquet_manifest.json in {parquet_dir!r} lists zero shards.")

    missing = [p for p in parquet_files if not os.path.isfile(p)]
    if missing:
        raise FileNotFoundError(
            f"{len(missing)} shard(s) missing from manifest: {missing[:3]}"
        )

    # Read metadata columns only — event_data_json excluded intentionally.
    # Use pyarrow.dataset to stream shards one-at-a-time instead of loading
    # all N shards into a list then calling concat_tables (which peaks at 2×
    # the unencoded table size, ~3.3 GB for 6M rows).  The dataset scanner
    # reads each file in batches and assembles the result incrementally.
    import pyarrow.dataset as _ds
    dataset = _ds.dataset(parquet_files, format="parquet")
    combined = dataset.to_table(columns=_ARROW_COLS)

    # Apply dictionary encoding to low-cardinality string columns.
    # This reduces the Arrow table from ~1.7 GB (unencoded) to ~830 MB.
    for name in _DICT_COLS:
        if name not in combined.schema.names:
            continue
        idx = combined.schema.get_field_index(name)
        arr = combined.column(idx)
        if pa.types.is_string(arr.type) or pa.types.is_large_string(arr.type):
            combined = combined.set_column(idx, name, arr.dictionary_encode())

    # A plain string column holds at most 2 GiB in one array (32-bit offsets).
    # The grid's take() -- every filter, sort and popup -- joins the chunks of
    # each column: three large Sysmon logs (4.56 million rows) put 2.16 GiB in
    # ed_values, every take() failed with "offset overflow", and each filter
    # fell back to showing ALL rows.  Such a column becomes large_string
    # (64-bit offsets; the other columns keep the smaller type).
    for i, field in enumerate(combined.schema):
        if pa.types.is_string(field.type) and combined.column(i).nbytes > WIDE_STRING_BYTES:
            combined = combined.set_column(i, field.name, combined.column(i).cast(pa.large_string()))

    # Add 0-based row_id column used for display row numbers.
    # uint32 is sufficient (max ~4.3B rows) and halves memory vs int64.
    row_id_col = pa.array(range(len(combined)), type=pa.uint32())
    combined = combined.append_column("row_id", row_id_col)

    logger.info(
        "Arrow table loaded: %d rows, %d columns, %.1f MB",
        len(combined),
        combined.num_columns,
        combined.nbytes / 1024 / 1024,
    )
    return combined


def empty_arrow_table() -> "pa.Table":
    """Return a 0-row Arrow table with the same schema ``load_arrow_table``
    produces (the ``_ARROW_COLS`` subset plus the ``row_id`` uint32 column).

    Used when a Juggernaut run completes with **zero shards** — a filter that
    matched nothing, or every file failing — in which case the engine writes no
    manifest and ``load_arrow_table`` would raise ``FileNotFoundError``.  The GUI
    renders this empty table so a legitimate 0-event result shows as "0 events"
    instead of a frozen window.  The ``row_id`` column is included so the
    quick-filter ``SELECT row_id …`` path works against the empty table.
    """
    import pyarrow as pa
    full = _make_schema()
    fields = [full.field(n) for n in _ARROW_COLS if n in full.names]
    fields.append(pa.field("row_id", pa.uint32()))
    return pa.schema(fields).empty_table()



# ── Tier 5: Streaming worker ──────────────────────────────────────────────────

def _hw_worker_loop(in_q, out_q, stop_event) -> None:
    """Pull tasks off *in_q* until the sentinel; run each through
    _hw_worker_stream.  Used unchanged by BOTH the process pool and the thread
    fallback, so the consumer sees exactly one protocol.

    Contract: every task MUST produce exactly one ("DONE", src, stats) message.
    The consumer loops ``while done_tasks < total_tasks``, so a task that
    vanished without a DONE would hang the parse forever.  _hw_worker_stream
    emits DONE on its own error paths, but an unexpected exception escaping it
    (or a worker process dying) previously left the count short; the except
    below closes that hole.
    """
    # In a worker PROCESS, give its warnings a file (a no-op in the thread
    # fallback, which runs inside the GUI process and its log).
    from evtx_tool.core.logsetup import setup_child_logging
    setup_child_logging("jm-worker")
    while True:
        try:
            task = in_q.get()
        except (EOFError, OSError, KeyboardInterrupt):
            return
        if task is None:
            return
        src = task.get("original_file") or task.get("filepath") or "?"
        if stop_event.is_set():
            out_q.put(("DONE", src, {
                "iterated": 0, "json_errors": 0, "extract_errors": 0,
                "filtered": 0, "rows": 0, "stopped": True,
            }))
            continue
        try:
            _hw_worker_stream(task, out_q, stop_event)
        except Exception as exc:                      # noqa: BLE001
            # A crashed worker must still account for its file, and the failure
            # must be visible in parse_stats -- a file that silently produced no
            # rows is a forensic hole, not a tidy no-op.
            try:
                out_q.put(("DONE", src, {
                    "iterated": 0, "json_errors": 0, "extract_errors": 0,
                    "filtered": 0, "rows": 0, "stream_error": repr(exc),
                }))
            except Exception:
                pass


def _hw_worker_stream(
    task: dict,
    out_queue: "queue.Queue[tuple]",
    stop_event: threading.Event,
) -> None:
    """
    Parse one EVTX (sub-)file and push tuple batches to *out_queue*.

    Queue message protocol:
      ("TUPLES", src_path, list_of_row_tuples)  — parsed rows (src = full source path)
      ("DONE",   src_path, stats_dict)          — sentinel: per-file integrity counters
    """
    from evtx import PyEvtxParser          # type: ignore[import]
    from evtx_tool.core.filters import compile_filter

    fpath = task["filepath"]
    # Use original_file when present so split shards (_hw_split_N_PID.evtx) are
    # recorded under the real source path.  Full path (not basename) is stored
    # so same-named files from different directories keep distinct identities —
    # bookmarks, per-file tabs, and missing-record-ID analysis all key on this.
    src   = task.get("original_file") or fpath

    _passes = None
    if task.get("filter_config"):
        try:
            _passes = compile_filter(task["filter_config"])
        except Exception as exc:
            # Fail closed: streaming every event as if it matched would hand
            # the examiner unfiltered results labelled as filtered (Gemini 2-09).
            logger.warning("compile_filter failed for %s: %s", src, exc)
            out_queue.put(("DONE", src, {
                "iterated": 0, "json_errors": 0, "extract_errors": 0,
                "filtered": 0, "rows": 0,
                "open_error": f"the filter could not be applied: {exc}",
            }))
            return

    _open_exc = None
    try:
        parser = PyEvtxParser(fpath)
    except Exception as exc:
        # A damaged FILE header with intact chunks: salvage them, stated as a
        # stream error naming the header (Gemini audit GEM-01).  No valid
        # chunk: an open error, as before.
        from evtx_tool.core.chunk_salvage import has_salvageable_chunks
        _has_chunks = has_salvageable_chunks(fpath)                 # GEM4-27
        if not _has_chunks:
            logger.warning("Cannot open EVTX %s: %s", fpath, exc)
            out_queue.put(("DONE", src, {
                "iterated": 0, "json_errors": 0, "extract_errors": 0,
                "filtered": 0, "rows": 0, "open_error": str(exc),
            }))
            return
        logger.warning("EVTX header unreadable, salvaging the chunks of %s: %s", fpath, exc)
        parser, _open_exc = None, exc

    # ── Diagnostic counters ───────────────────────────────────────────────
    n_iterated       = 0
    n_json_errors    = 0
    n_idless         = 0   # undecodable records (exception objects, no record ID)
    n_extract_nones  = 0   # parse/extract ERRORS only (skipped records)
    n_filtered       = 0   # valid events rejected by the pre-filter
    n_rows           = 0
    first_json_err   = None
    first_extract_err = None

    rows: list[tuple] = []
    stream_error = (f"the file header could not be read ({_open_exc}); records were recovered "
                    f"from the intact chunks") if _open_exc is not None else None
    from evtx_tool.core.chunk_salvage import IdRuns
    emitted = IdRuns()   # record IDs seen (for salvage de-dup + expected-count)

    def _process(record) -> int:
        """Process one raw record into rows[]. Returns 1 if a row was produced.

        Shared by the primary iterator and the chunk-salvage pass so both apply
        identical extraction/filter logic and identical counters.
        """
        nonlocal n_json_errors, n_extract_nones, n_filtered, first_json_err, first_extract_err
        nonlocal n_idless
        if isinstance(record, Exception):
            # pyevtx-rs yields an exception OBJECT for a record it cannot
            # decode.  Count it as unparsed and go on: raising here used to
            # abort the whole stream (Gemini audit 2-01).
            n_json_errors += 1
            n_idless += 1
            if first_json_err is None:
                first_json_err = str(record)
                logger.warning("[%s] Undecodable record (#%d): %s", src, n_iterated, record)
            return 0
        rid = record.get("event_record_id")
        if rid is not None:
            emitted.add(rid)
        try:
            parsed = load_record(record["data"])   # keeps repeated names (FO-1)
        except Exception as exc:
            n_json_errors += 1
            if first_json_err is None:
                first_json_err = str(exc)
                logger.warning(
                    "[%s] First JSON parse error (record #%d): %s — data[:200]=%s",
                    src, n_iterated, exc, str(record.get("data", ""))[:200],
                )
            return 0

        row = _extract_and_filter(parsed, src, _passes, rid, record.get("timestamp"))
        if row is False:            # valid event, rejected by pre-filter
            n_filtered += 1
            return 0
        if row is None:             # parse/extract error — a SKIPPED record
            n_extract_nones += 1
            if first_extract_err is None:
                top_keys = list(parsed.keys())[:5] if isinstance(parsed, dict) else type(parsed).__name__
                first_extract_err = f"top_keys={top_keys}"
                logger.warning(
                    "[%s] First _extract_and_filter returned None (record #%d): %s",
                    src, n_iterated, first_extract_err,
                )
            return 0

        rows.append(row)
        return 1

    try:
        for record in (parser.records_json() if parser is not None else ()):
            if stop_event.is_set():
                break
            n_iterated += 1
            n_rows += _process(record)

            if len(rows) >= _WORKER_PUSH_SIZE:
                out_queue.put(("TUPLES", src, rows))
                rows = []

        # NOTE: the tail batch is flushed once, after the finally block, by the
        # single "Flush any rows still buffered" site below — covering both the
        # primary loop and the salvage pass.  Do NOT flush here as well, or the
        # last partial batch is emitted twice (rows is not cleared on this path).

    except Exception as exc:
        stream_error = str(exc)
        logger.warning("Parse error in %s (partial results): %s", src, exc)
    finally:
        del parser   # release Rust file handle immediately; do not rely on GC timing

    # ── Chunk-isolated salvage after an abort ─────────────────────────────────
    # Runs for SPLIT SHARDS TOO.  This used to be gated on `not is_split`, on
    # the reasoning that splitting already isolates damage — a bad chunk only
    # aborts its own sub-file.  True, but not sufficient: measured on a 100 MB
    # file with ONE corrupted chunk, splitting recovered 177,983 of 193,435
    # records and still dropped 15,452 (8%) — the whole shard that contained
    # the bad chunk. Those records are individually intact and recoverable, and
    # for one damaged chunk in an AD Security.evtx that is thousands of events
    # of real evidence thrown away.
    #
    # Salvage is safe on a shard: it reads the chunk index of the FILE IT IS
    # GIVEN, isolates each chunk into its own single-chunk file, and dedupes
    # against `already_emitted` by record ID. Nothing in that depends on the
    # shard being a whole log.
    #
    # Expected-vs-actual accounting below runs for shards too: expected_ranges()
    # reads the chunk headers IN the file it is given, and a shard holds only
    # its own chunks, so its ranges are exactly the shard's (Gemini audit 2-02;
    # it used to be skipped on every shard, hiding silent skips in >64 MB logs).
    n_salvaged = 0
    salvage_unrec = 0
    # Also with no error when the last chunk is cut short: the parser ignores
    # it silently, with all its complete records (Codex A3-01).
    from evtx_tool.core.chunk_salvage import partial_tail as _partial_tail
    if stream_error or _partial_tail(fpath) is not None:
        try:
            from evtx_tool.core.chunk_salvage import salvage_records_json
            gen = salvage_records_json(fpath, already_emitted=emitted)
            while True:
                try:
                    rec = next(gen)
                except StopIteration as _stop:
                    _ss = _stop.value or {}
                    salvage_unrec = _ss.get("chunks_unrecoverable", 0)
                    _unread = _ss.get("records_unreadable", 0)
                    n_json_errors += _unread
                    n_idless += _unread
                    break
                if stop_event.is_set():
                    break
                n_iterated += 1
                produced = _process(rec)
                n_rows += produced
                n_salvaged += produced
                if len(rows) >= _WORKER_PUSH_SIZE:
                    out_queue.put(("TUPLES", src, rows))
                    rows = []
        except Exception as exc:
            logger.warning("[%s] Salvage pass failed: %s", src, exc)

    # Flush any rows still buffered (from primary or salvage)
    if rows:
        out_queue.put(("TUPLES", src, rows))

    # ── Expected-vs-actual accounting (detects silent single-record skips) ────
    missing_vs_expected = 0
    try:
        from evtx_tool.core.chunk_salvage import expected_ranges
        # Only IDs read inside the declared ranges count (see the Normal
        # engine): records with no declared range cannot hide lost ones.
        _ranges = expected_ranges(fpath)
        _expected = sum(hi - lo + 1 for lo, hi in _ranges)
        _got = emitted.count_within(_ranges)
        if _expected > 0 and _got < _expected:
            # ID-less undecodable records are already in json_errors.
            missing_vs_expected = max(0, _expected - _got - n_idless)
    except Exception:
        pass

    log_fn = logger.warning if n_rows == 0 and n_iterated > 0 else logger.info
    log_fn(
        "[%s] Worker summary: iterated=%d, json_errors=%d, "
        "extract_errors=%d, filtered=%d, rows_produced=%d, salvaged=%d",
        src, n_iterated, n_json_errors, n_extract_nones, n_filtered, n_rows, n_salvaged,
    )
    out_queue.put(("DONE", src, {
        "iterated":       n_iterated,
        "json_errors":    n_json_errors,
        "extract_errors": n_extract_nones,
        "filtered":       n_filtered,
        "rows":           n_rows,
        "stream_error":   stream_error,
        "salvaged":       n_salvaged,
        "salvage_unrecoverable": salvage_unrec,
        "missing_vs_expected":   missing_vs_expected,
    }))


# ── Engine ────────────────────────────────────────────────────────────────────

ProgressCallback = Callable[[int, int, int, float], None]


class HeavyweightEngine:
    """
    Parse EVTX files into DuckDB over Parquet using streaming threads.

    Blueprint v2 architecture:
      • Process pool — pyevtx-rs holds the GIL, so threads gave zero scaling
      • EVTX files >64 MB split at chunk boundaries for N-way single-file parallelism
      • Streaming queue.Queue producer→consumer: parse overlaps Parquet write
      • Per-worker Parquet files (zstd compressed, zone maps, dictionary encoding)
      • DuckDB registers all Parquet files as a view — no index build needed
      • Returns parquet_dir string — caller opens DuckDB from that directory
    """

    def __init__(
        self,
        parquet_dir: str | None = None,
        on_progress: ProgressCallback | None = None,
    ):
        self._parquet_dir = parquet_dir  # None → auto temp dir
        self._on_progress = on_progress
        self._stop        = threading.Event()
        self._tmp_dir: str | None = None   # temp dir for EVTX chunk splits
        self.last_parse_stats: dict = {}   # per-source integrity counters from last run()
        # Registered for the run only: registered for life, every engine of a
        # session stayed referenced by atexit until exit (Gemini audit 12-10).

    def stop(self) -> None:
        """Signal all streaming workers to stop at next record boundary."""
        self._stop.set()

    def _atexit_cleanup(self) -> None:
        """Best-effort cleanup of temp chunk dir on unexpected exit."""
        if self._tmp_dir and os.path.isdir(self._tmp_dir):
            try:
                shutil.rmtree(self._tmp_dir, ignore_errors=True)
            except Exception:
                pass

    # ── main entry point ──────────────────────────────────────────────────────

    def run(self, files: list[str], filter_config: dict | None = None) -> str:
        """Parse *files* (see _run).  A stop() made before run() is honoured:
        the flag is cleared only when the run ends (Gemini audit 2-08; it was
        cleared at the start, so a stop that came first was lost)."""
        atexit.register(self._atexit_cleanup)
        try:
            return self._run(files, filter_config)
        finally:
            self._stop.clear()
            self._atexit_cleanup()
            atexit.unregister(self._atexit_cleanup)

    def _run(
        self,
        files: list[str],
        filter_config: dict | None = None,
    ) -> str:
        """
        Parse *files* into Parquet and register with DuckDB.
        Returns the *parquet_dir* path — caller opens DuckDB from it.

        The parquet_dir contains:
          • N .parquet shard files (one per stream worker)
          • evtx_session.duckdb  — DuckDB database file (small; holds the VIEW)
        """

        # Dependency guard
        try:
            from evtx import PyEvtxParser  # noqa: F401
        except ImportError:
            raise RuntimeError(
                "Juggernaut Mode requires pyevtx-rs (pip install evtx).\n"
                "If installed but failing, check for an Evtx/ vs evtx/ case conflict:\n"
                "  pip uninstall evtx python-evtx -y && pip install evtx"
            )

        try:
            import pyarrow  # noqa: F401
        except ImportError:
            raise RuntimeError(
                "Juggernaut Mode requires pyarrow (pip install pyarrow).\n"
                "Install with: pip install pyarrow duckdb"
            )

        try:
            import duckdb  # noqa: F401
        except ImportError:
            raise RuntimeError(
                "Juggernaut Mode requires duckdb (pip install duckdb).\n"
                "Install with: pip install duckdb pyarrow"
            )

        _gpu_log()

        # ── Set up output Parquet directory ───────────────────────────────────
        if self._parquet_dir:
            pq_dir = self._parquet_dir
            os.makedirs(pq_dir, exist_ok=True)
            # Remove stale Parquet shards and manifest from previous runs so
            # os.listdir() at the end only picks up freshly written files.
            for _f in os.listdir(pq_dir):
                if _f.endswith(".parquet") or _f == _MANIFEST_FILENAME:
                    try:
                        os.remove(os.path.join(pq_dir, _f))
                    except OSError:
                        pass
        else:
            pq_dir = tempfile.mkdtemp(prefix="evtx_jm_")

        schema = _make_schema()

        # ── Build task list ───────────────────────────────────────────────────
        cpu       = os.cpu_count() or 4
        n_workers = max(1, min(cpu - 1, 16))
        tmp_dir   = tempfile.mkdtemp(prefix="evtx_hw_")
        self._tmp_dir = tmp_dir

        tmp_sub_files: list[str] = []
        all_tasks:     list[dict] = []
        # Acquisition-integrity pre-check results, merged into parse_stats after
        # the run so truncated-but-parseable files are still flagged.
        truncation_flags: dict[str, str] = {}

        for file_idx, fp in enumerate(files):
            if self._stop.is_set():
                break           # splitting a big log takes a while; stop here
            try:
                from evtx_tool.core.parser import check_evtx_truncation
                _trunc = check_evtx_truncation(fp)
                if _trunc:
                    truncation_flags[fp] = _trunc
                    logger.warning("Parse integrity: %s: %s", os.path.basename(fp), _trunc)
            except Exception:
                pass
            try:
                size_mb = os.path.getsize(fp) / (1024 * 1024)
            except OSError:
                size_mb = 0.0

            if size_mb > 64 and n_workers > 1:
                # tag=file_idx keeps sub-file names unique per source file —
                # without it, every large file's split overwrites the previous
                # one's sub-files (same index range + same PID in one run).
                subs = _split_evtx(fp, n_workers, tmp_dir, tag=str(file_idx))
                for s in subs:
                    all_tasks.append({
                        "filepath": s,
                        "filter_config": filter_config,
                        "is_split": len(subs) > 1,   # informational; [fp] when not split
                        # Keep the original FULL path (not basename) so two
                        # same-named files from different directories (e.g.
                        # host1/Security.evtx + host2/Security.evtx) never merge
                        # identities — display layers basename() for readability.
                        "original_file": fp,
                    })
                    if s != fp:
                        tmp_sub_files.append(s)
            else:
                all_tasks.append({"filepath": fp, "filter_config": filter_config})

        total_tasks    = len(all_tasks)
        actual_workers = max(1, min(n_workers, total_tasks)) if total_tasks > 0 else 1

        logger.info(
            "Juggernaut v2 (DuckDB/Parquet): %d source file(s) → %d task(s) / %d worker thread(s)",
            len(files), total_tasks, actual_workers,
        )

        if total_tasks == 0:
            logger.warning("No EVTX tasks to process — returning empty parquet dir")
            self._tmp_dir = None
            self.last_parse_stats = {}   # don't leak a previous run's stats
            return pq_dir

        # ── Streaming thread pool ─────────────────────────────────────────────
        # maxsize = actual_workers * 2:
        #   each worker can have at most 2 batches of _WORKER_PUSH_SIZE rows buffered.
        #   peak in-flight RAM = actual_workers * 2 * _WORKER_PUSH_SIZE * ~750 B/row
        #   e.g. 8 workers → 80K rows in-flight ≈ ~60 MB (was 3.2M rows / ~2.4 GB with *8/50K)
        # ── Worker pool: PROCESSES, not threads ───────────────────────────────
        # The old comment here claimed "ThreadPoolExecutor -- no spawn overhead,
        # no pickle, GIL-free Rust parsing".  Measured, the GIL-free half is
        # false for this binding: parsing the 1.4 GB / 1616-file corpus took
        # 1.62 s on one thread and 1.68 s on eleven -- zero scaling -- because
        # pyevtx-rs's records_json() holds the GIL, and the per-record orjson
        # decode and field extraction are plain Python on top of it.  The same
        # work across 11 processes takes 1.59 s (4.6x).
        #
        # Rows still stream through a queue rather than being written by each
        # worker: measured, the whole corpus is ~0.1 GB and ~1.1 s of pickling,
        # which is cheap enough to keep the single-writer Parquet path, the
        # shard sizing, and the integrity accounting exactly as they were.
        use_processes = True
        try:
            # "forkserver" where available (POSIX): unlike "spawn" it does NOT
            # re-import __main__ in the child, so a caller that forgot an
            # if __name__ == "__main__" guard cannot re-run its own script in
            # every worker.  Unlike plain "fork" it does not clone a process
            # that already has Qt threads running, which is its own hazard.
            # Windows has neither, so "spawn" is the fallback there.
            _mp_ctx = None
            for _method in ("forkserver", "spawn"):
                if _method in multiprocessing.get_all_start_methods():
                    _mp_ctx = multiprocessing.get_context(_method)
                    break
            if _mp_ctx is None:
                raise RuntimeError("no safe multiprocessing start method")
            out_queue = _mp_ctx.Queue(maxsize=actual_workers * 2)
            in_queue  = _mp_ctx.Queue()
            stop_evt  = _mp_ctx.Event()
        except Exception as exc:                      # noqa: BLE001
            logger.warning(
                "Multiprocessing unavailable (%s) — falling back to threads; "
                "parsing will be GIL-bound and roughly %dx slower", exc, 4)
            use_processes = False
            out_queue = queue.Queue(maxsize=actual_workers * 2)
            in_queue  = queue.Queue()
            stop_evt  = threading.Event()

        for task in all_tasks:
            in_queue.put(task)
        for _ in range(actual_workers):
            in_queue.put(None)                       # one sentinel per worker

        workers: list = []
        if use_processes:
            try:
                for _ in range(actual_workers):
                    pr = _mp_ctx.Process(
                        target=_hw_worker_loop,
                        args=(in_queue, out_queue, stop_evt),
                        daemon=True,
                    )
                    pr.start()
                    workers.append(pr)
            except Exception as exc:                  # noqa: BLE001
                # Frozen builds / restricted sandboxes: degrade to threads
                # rather than failing the parse outright.
                logger.warning("Could not start worker processes (%s) — "
                               "falling back to threads", exc)
                for pr in workers:
                    try:
                        pr.terminate()
                    except Exception:
                        pass
                workers = []
                use_processes = False
                out_queue = queue.Queue(maxsize=actual_workers * 2)
                in_queue  = queue.Queue()
                stop_evt  = threading.Event()
                for task in all_tasks:
                    in_queue.put(task)
                for _ in range(actual_workers):
                    in_queue.put(None)

        if not use_processes:
            for _ in range(actual_workers):
                th = threading.Thread(
                    target=_hw_worker_loop,
                    args=(in_queue, out_queue, stop_evt),
                    daemon=True,
                )
                th.start()
                workers.append(th)

        # ── Consumer loop: drain queue → accumulate → write Parquet ──────────
        # Each worker streams TUPLES into a shared accumulator.  When the
        # accumulator reaches BATCH_SIZE rows we flush to a new Parquet shard.
        # This amortises Parquet write overhead (schema init, compression) across
        # large chunks while keeping memory bounded to ~BATCH_SIZE rows.

        shard_idx    = 0
        accum_rows: list[tuple] = []
        total_events = 0
        done_tasks   = 0
        t0           = time.monotonic()
        # Per-source parse integrity stats (split shards of one file are summed).
        # Persisted to parse_stats.json so the examiner can document how many
        # records were iterated / skipped / filtered — a skipped-record count
        # is itself a forensic finding and must never be silent.
        parse_stats: dict[str, dict] = {}
        write_lost_rows = 0   # rows dropped because a Parquet shard failed to write
        pressure_noted = False   # the memory-pressure note, once (GEM4-28)

        def _flush_shard():
            nonlocal shard_idx, write_lost_rows
            if not accum_rows:
                return
            shard_path = os.path.join(pq_dir, f"shard_{shard_idx:05d}.parquet")
            try:
                _write_parquet_batch(accum_rows, shard_path, schema)
            except Exception as exc:
                logger.warning("Parquet shard write failed (shard %d): %s", shard_idx, exc)
                # Delete the partially-written file so parquet_scan never sees a corrupt shard.
                try:
                    os.remove(shard_path)
                except OSError:
                    pass
                # These rows parsed successfully but did NOT reach the DB — that
                # is a data-loss event and must be surfaced, not swallowed.
                write_lost_rows += len(accum_rows)
            shard_idx += 1
            accum_rows.clear()

        # Tasks per source file, and DONEs received per source file: a worker
        # that dies (crash, OOM kill) never sends DONE for the task it held.
        from collections import Counter as _Counter
        tasks_per_src = _Counter(t.get("original_file") or t["filepath"] for t in all_tasks)
        done_per_src: "_Counter[str]" = _Counter()
        workers_gone = False
        try:
            while done_tasks < total_tasks:
                if self._stop.is_set():
                    stop_evt.set()      # propagate to worker processes
                if stop_evt.is_set():
                    break
                try:
                    kind, src, data = out_queue.get(timeout=1.0)
                except queue.Empty:
                    # Every worker has ended but tasks are unreported: they
                    # died with them.  One more empty wait drains what they
                    # sent first, then stop waiting (Gemini audit 2-07: this
                    # loop used to wait forever).
                    if workers_gone:
                        break
                    if not any(_w.is_alive() for _w in workers):
                        workers_gone = True
                    continue

                if kind == "DONE":
                    done_tasks += 1
                    done_per_src[src] += 1
                    if isinstance(data, dict):
                        agg = parse_stats.setdefault(src, {
                            "iterated": 0, "json_errors": 0,
                            "extract_errors": 0, "filtered": 0, "rows": 0,
                        })
                        for _k in ("iterated", "json_errors", "extract_errors",
                                   "filtered", "rows", "salvaged",
                                   "salvage_unrecoverable", "missing_vs_expected"):
                            agg[_k] = agg.get(_k, 0) + data.get(_k, 0)
                        for _ek in ("stream_error", "open_error"):
                            if data.get(_ek):
                                agg[_ek] = data[_ek]

                    elapsed = time.monotonic() - t0
                    eps     = total_events / elapsed if elapsed > 0 else 0.0
                    if self._on_progress:
                        approx_done = max(0, int(done_tasks / total_tasks * len(files)))
                        self._on_progress(approx_done, len(files), total_events, eps)

                elif kind == "TUPLES":
                    accum_rows.extend(data)
                    total_events += len(data)

                    # Flush when accumulator is large enough for a good Parquet shard
                    if len(accum_rows) >= PRESSURE_FLUSH_ROWS and len(accum_rows) < BATCH_SIZE \
                            and _memory_pressed():
                        # Memory is short: write what is held now (smaller
                        # shards), and say so once (GEM4-28).
                        if not pressure_noted:
                            pressure_noted = True
                            logger.warning("Memory pressure: writing Parquet shards early (smaller shards) "
                                           "to keep the parse's memory down")
                        _flush_shard()
                        gc.collect()
                    if len(accum_rows) >= BATCH_SIZE:
                        _flush_shard()

                        elapsed = time.monotonic() - t0
                        eps     = total_events / elapsed if elapsed > 0 else 0.0
                        if self._on_progress:
                            approx_done = max(0, int(done_tasks / total_tasks * len(files)))
                            self._on_progress(approx_done, len(files), total_events, eps)

            if workers_gone and done_tasks < total_tasks:
                for _src, _n in tasks_per_src.items():
                    _lost = _n - done_per_src.get(_src, 0)
                    if _lost <= 0:
                        continue
                    _msg = (f"a worker process ended before finishing this file "
                            f"({_lost} of {_n} part(s) not read); its events are incomplete")
                    logger.error("Parse integrity: %s: %s", os.path.basename(_src), _msg)
                    parse_stats.setdefault(_src, {
                        "iterated": 0, "json_errors": 0,
                        "extract_errors": 0, "filtered": 0, "rows": 0,
                    })["stream_error"] = _msg
        finally:
            stop_evt.set()              # release any worker still blocked
            # Join with ONE shared deadline while draining out_queue.  A worker
            # stopped mid-file is usually blocked in out_queue.put() on a full
            # queue that nobody reads any more, so it never reaches its next
            # stop check: joining each worker for 10 s in turn made Stop take
            # 11 x 10 s = 111 s on the corpus (Codex audit-5b A5B-CANCEL).
            # Draining frees them; the rows drained here are discarded because
            # a stopped run is not loaded.  On a normal finish the queue is
            # already empty and every worker has exited, so this costs nothing.
            _deadline = time.monotonic() + 10.0
            while time.monotonic() < _deadline and any(_w.is_alive() for _w in workers):
                try:
                    while True:
                        out_queue.get_nowait()
                except Exception:
                    pass
                for _w in workers:
                    try:
                        _w.join(timeout=0.05)
                    except Exception:
                        pass
            for _w in workers:
                if use_processes and _w.is_alive():
                    logger.warning("Worker %s did not exit — terminating", _w.pid)
                    try:
                        _w.terminate()
                    except Exception:
                        pass
            if use_processes:
                for _q in (in_queue, out_queue):
                    try:
                        _q.close()
                        _q.cancel_join_thread()
                    except Exception:
                        pass

            # ── Cleanup temp sub-files ─────────────────────────────────────────
            for f in tmp_sub_files:
                try:
                    os.unlink(f)
                except Exception:
                    pass
            try:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            except Exception:
                pass
            self._tmp_dir = None

        # Flush any remaining rows
        if accum_rows:
            _flush_shard()

        # ── Collect Parquet shard paths ───────────────────────────────────────
        parquet_files = sorted(
            os.path.join(pq_dir, f)
            for f in os.listdir(pq_dir)
            if f.endswith(".parquet")
        )

        elapsed = time.monotonic() - t0
        logger.info(
            "Juggernaut parse complete: %d events / %d files / %.1fs / %.0f ev·s⁻¹ / %d shards",
            total_events, len(files), elapsed,
            total_events / max(elapsed, 0.001),
            len(parquet_files),
        )


        # ── Persist parse-integrity stats (ALWAYS — especially on total failure) ──
        for _fp, _tmsg in truncation_flags.items():
            parse_stats.setdefault(_fp, {
                "iterated": 0, "json_errors": 0, "extract_errors": 0,
                "filtered": 0, "rows": 0,
            })["truncation"] = _tmsg
        self.last_parse_stats = parse_stats
        if write_lost_rows:
            # Record shard-write loss as a synthetic top-level entry so it can
            # never be mistaken for a per-file parse count yet is impossible to miss.
            parse_stats["__shard_write_loss__"] = {
                "iterated": 0, "json_errors": 0, "extract_errors": 0,
                "filtered": 0, "rows": 0, "rows_lost_to_write_failure": write_lost_rows,
            }
        total_skipped = sum(
            v.get("json_errors", 0) + v.get("extract_errors", 0)
            for v in parse_stats.values()
        )
        stream_errors = [
            f"{os.path.basename(k)}: {v['stream_error']}"
            for k, v in parse_stats.items() if v.get("stream_error")
        ]
        open_errors = [
            f"{os.path.basename(k)}: {v['open_error']}"
            for k, v in parse_stats.items() if v.get("open_error")
        ]
        if total_skipped or stream_errors or open_errors or write_lost_rows:
            logger.warning(
                "Parse integrity: skipped=%d, write_lost=%d, stream_errors=%s, open_errors=%s "
                "— see parse_stats.json. These counts are themselves forensic findings.",
                total_skipped, write_lost_rows, stream_errors or "none", open_errors or "none",
            )
        try:
            import json as _json2
            with open(os.path.join(pq_dir, "parse_stats.json"), "w", encoding="utf-8") as _sf:
                _json2.dump(parse_stats, _sf, indent=2)
        except Exception as exc:
            logger.warning("parse_stats.json write failed: %s", exc)

        if not parquet_files:
            logger.warning("No Parquet shards written — parquet_dir is empty: %s", pq_dir)
            return pq_dir

        # ── Write parquet manifest (list of shard paths) ─────────────────────
        # load_arrow_table() reads this manifest to find all shards.
        # Shards are kept on disk — they serve as the persistence layer and
        # are used for lazy event_data_json lookup on row selection.
        try:
            import json as _json
            manifest_file = os.path.join(pq_dir, _MANIFEST_FILENAME)
            # Atomic write: write to a temp file then rename so a crash mid-write
            # never leaves a corrupted manifest that load_arrow_table() can't parse.
            tmp_fd, tmp_path = tempfile.mkstemp(dir=pq_dir, suffix=".tmp")
            try:
                with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
                    _json.dump(parquet_files, f)
                os.replace(tmp_path, manifest_file)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            logger.info(
                "Parquet manifest written: %d events across %d shards → %s",
                total_events, len(parquet_files), manifest_file,
            )
        except Exception as exc:
            logger.error("Manifest write failed: %s", exc)

        return pq_dir
