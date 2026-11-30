"""
PowerShell forensic extraction — PSExtractor main pipeline.

Pure Python, no Qt dependencies. Designed to be called from PSWorker.run().

Input:
    records: Iterable[dict] of raw pyevtx-rs record dicts:
             {"event_record_id": int, "timestamp": str, "data": str|dict}
    output_dir: Path — must exist and be writable
    source_files: list[str] — file paths for summary header

Output (written to output_dir):
    ps_commands.txt
    scriptblock_<GUID>.txt  × N
    ps_extraction_summary.txt
    ps_extraction.json
    ps_timeline.xlsx

Returns:
    Summary dict for display in GUI completion dialog.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Callable, Iterable

from .constants import ALL_PS_CHANNELS, RELEVANT_EVENT_IDS

# The providers that write PowerShell's events (PS 5.1 Operational, the
# classic "Windows PowerShell" log, PowerShell 7), whatever log holds them.
_PS_PROVIDERS = frozenset({"microsoft-windows-powershell", "powershell", "powershellcore"})
from .content_analysis import analyze_script_block
from .event_parsers import (
    parse_300, parse_400, parse_403, parse_4100, parse_4102, parse_4103, parse_4104,
    parse_53504, parse_600, parse_800,
)
from .models import ContentAnalysisResult, ScriptBlockAccumulator
from .reassembler import build_script_block_index
from .session_builder import build_sessions
from .writer import (
    write_commands_file, write_csv_timeline,
    write_json_export, write_scriptblock_files, write_summary,
)

logger = logging.getLogger(__name__)

# EID → parser function mapping
_PARSERS = {
    4100: parse_4100,
    4102: parse_4102,
    4103: parse_4103,
    53504: parse_53504,
    300:  parse_300,
    4104: parse_4104,
    400:  parse_400,
    403:  parse_403,
    600:  parse_600,
    800:  parse_800,
}


class PSExtractor:
    """
    Main PowerShell forensic extraction pipeline.

    Usage:
        extractor = PSExtractor(records, output_dir, source_files)
        extractor.progress_callback = lambda step, pct: ...
        extractor.cancel_check = lambda: False
        summary = extractor.run()

    ``records`` may be any Iterable[dict] — a list, a generator, or any
    lazy sequence.  The pipeline consumes it in a single pass (L3: streaming).
    """

    def __init__(
        self,
        records: Iterable[dict],
        output_dir: Path,
        source_files: list[str] | None = None,
        total_hint: int = 0,
    ) -> None:
        self.records = records
        self.output_dir = Path(output_dir)
        self.source_files: list[str] = source_files or []
        # total_hint: used for progress % when records is a generator
        self.total_hint: int = total_hint
        self.progress_callback: Callable[[str, float], None] = lambda s, p: None
        self.cancel_check: Callable[[], bool] = lambda: False
        self._errors: list[str] = []
        # PowerShell-channel events with an ID that is not extracted: {eid: count}
        self._not_extracted: dict[int, int] = {}
        # Copies of a log (same record loaded twice): counted once (Gemini
        # audit 9-03).  identity -> digests of the contents seen.
        self._seen_records: dict[tuple, set] = {}
        self.copies_collapsed = 0

    def add_error(self, message: str) -> None:
        """Record a problem found outside the pipeline (e.g. while reading the
        source files) so it is counted and written like the pipeline's own."""
        self._errors.append(message)

    @property
    def errors(self) -> list[str]:
        return list(self._errors)

    def _emit(self, step: str, pct: float) -> None:
        try:
            self.progress_callback(step, pct)
        except Exception:
            pass

    def _is_cancelled(self) -> bool:
        try:
            return self.cancel_check()
        except Exception:
            return False

    def run(self) -> dict:
        """
        Execute the full extraction pipeline.
        Returns summary dict.
        """
        # A folder that already holds an extraction gets a fresh subfolder:
        # stale script-block files of an earlier run sat beside this run's,
        # uncounted (Gemini audit 9-12).  Nothing earlier is deleted.
        self.output_dir = self._prepare_output_dir()
        try:
            self._before = set(os.listdir(self.output_dir))
        except OSError:
            self._before = set()
        self._emit("Scanning events for PowerShell telemetry...", 0.0)

        # Step 1: Classify and parse PS events — O(n) single pass (0.0 → 0.25)
        # Uses total_hint for progress %; falls back to event-count reporting
        buckets, total = self._classify_events()
        if self._is_cancelled():
            return self._cancelled_summary(total)

        # Step 2: Build session timeline from 400/403/600/800 (0.25 → 0.40)
        self._emit("Reconstructing PowerShell sessions...", 0.25)
        sessions = build_sessions(buckets)
        if self._is_cancelled():
            return self._cancelled_summary(total)

        # Step 3: Reassemble script blocks from 4104 fragments (0.40 → 0.55)
        self._emit("Reassembling script block fragments...", 0.40)
        sb_index = build_script_block_index(buckets.get(4104, []))
        if self._is_cancelled():
            return self._cancelled_summary(total)

        # Step 4: Content analysis on all assembled blocks (0.55 → 0.70)
        self._emit("Running content analysis on script blocks...", 0.55)
        analysis_results = self._analyze_all_blocks(sb_index)
        if self._is_cancelled():
            return self._cancelled_summary(total)

        # Step 5: Write ps_commands.txt (0.70 → 0.76)
        self._emit("Writing ps_commands.txt...", 0.70)
        try:
            write_commands_file(
                sessions=sessions,
                buckets=buckets,
                sb_index=sb_index,
                analysis_results=analysis_results,
                output_path=self.output_dir / "ps_commands.txt",
                source_files=self.source_files,
            )
        except Exception as exc:
            self._errors.append(f"ps_commands.txt write failed: {type(exc).__name__}: {exc}")
            logger.error("write_commands_file failed", exc_info=True)

        if self._is_cancelled():
            return self._cancelled_summary(total)

        # Step 6: Write scriptblock_<GUID>.txt files (0.76 → 0.86)
        self._emit("Writing script block files...", 0.76)
        try:
            write_scriptblock_files(
                sb_index=sb_index,
                analysis_results=analysis_results,
                output_dir=self.output_dir,
                progress_cb=self._emit,
                errors=self._errors,
                cancel_check=self._is_cancelled,
            )
        except Exception as exc:
            self._errors.append(f"scriptblock files write failed: {type(exc).__name__}: {exc}")
            logger.error("write_scriptblock_files failed", exc_info=True)

        if self._is_cancelled():
            return self._cancelled_summary(total)

        # Step 7: Write summary (0.86 → 0.91)
        self._emit("Writing extraction summary...", 0.86)
        summary = {}
        try:
            summary = write_summary(
                buckets=buckets,
                sb_index=sb_index,
                sessions=sessions,
                analysis_results=analysis_results,
                output_path=self.output_dir / "ps_extraction_summary.txt",
                source_files=self.source_files,
                total_scanned=total,
                errors=self._errors,
                not_extracted=self._not_extracted,
            )
        except Exception as exc:
            self._errors.append(f"ps_extraction_summary.txt write failed: {type(exc).__name__}: {exc}")
            logger.error("write_summary failed", exc_info=True)
            from .reassembler import classify_accumulators
            from .writer import _is_ghost_session as _is_ghost
            _complete, _partial = classify_accumulators(sb_index)
            real_sessions = [s for s in sessions if s.host_id != "_unsessioned"]
            summary = {
                "total_scanned":   total,
                "total_ps_events": sum(len(v) for v in buckets.values()),
                "script_blocks":   len(sb_index),
                "sessions":        len(real_sessions),
                "sessions_without_metadata": sum(1 for s in real_sessions if _is_ghost(s)),
                "partial_blocks":  len(_partial),
                "safety_net":      sum(1 for a in sb_index.values() if a.was_safety_net_triggered),
                "ps_core_blocks":  0,
                "parse_errors":    len(self._errors),
            }

        if self._is_cancelled():
            return self._cancelled_summary(total)

        # Step 8: Write ps_timeline.xlsx (0.91 → 0.96) -- before the JSON, so
        # the JSON's summary and errors include a failure here (9-09).
        self._emit("Writing ps_timeline.xlsx...", 0.91)
        try:
            write_csv_timeline(
                sessions=sessions,
                output_path=self.output_dir / "ps_timeline.xlsx",
                sb_index=sb_index,
            )
        except Exception as exc:
            self._errors.append(f"ps_timeline.xlsx write failed: {type(exc).__name__}: {exc}")
            logger.error("write_csv_timeline failed", exc_info=True)

        if self._is_cancelled():
            return self._cancelled_summary(total)

        # Step 9: Write ps_extraction.json (0.96 → 1.00)
        self._emit("Writing ps_extraction.json...", 0.96)
        summary["parse_errors"] = len(self._errors)
        try:
            write_json_export(
                sessions=sessions,
                sb_index=sb_index,
                analysis_results=analysis_results,
                summary=summary,
                output_path=self.output_dir / "ps_extraction.json",
                source_files=self.source_files,
                errors=self._errors,
            )
        except Exception as exc:
            self._errors.append(f"ps_extraction.json write failed: {type(exc).__name__}: {exc}")
            logger.error("write_json_export failed", exc_info=True)

        # The summary text again, now that every file is written: its error
        # count and file list were from before the last two files (9-09).
        try:
            write_summary(
                buckets=buckets,
                sb_index=sb_index,
                sessions=sessions,
                analysis_results=analysis_results,
                output_path=self.output_dir / "ps_extraction_summary.txt",
                source_files=self.source_files,
                total_scanned=total,
                errors=self._errors,
                not_extracted=self._not_extracted,
            )
        except Exception as exc:
            self._errors.append(f"ps_extraction_summary.txt final write failed: {type(exc).__name__}: {exc}")
            logger.error("final write_summary failed", exc_info=True)
        summary["parse_errors"] = len(self._errors)

        self._emit("PowerShell extraction complete.", 1.0)
        logger.info(
            "PSExtractor done: scanned=%d ps_events=%d script_blocks=%d errors=%d",
            total,
            summary.get("total_ps_events", 0),
            summary.get("script_blocks", 0),
            len(self._errors),
        )
        summary["copies_collapsed"] = self.copies_collapsed
        summary["output_dir"] = str(self.output_dir)
        summary["new_subfolder"] = bool(getattr(self, "_made_subfolder", False))
        return summary

    def _classify_events(self) -> tuple[dict[int, list[dict]], int]:
        """
        Single-pass O(n) scan: filter by channel, parse by EID.

        L3: Accepts self.records as any Iterable — list, generator, or lazy
        sequence. Uses self.total_hint for progress % if provided; otherwise
        emits indeterminate progress (pct stays at ~0.0–0.25 range without
        a denominator). Returns (buckets, total_scanned).
        """
        buckets: dict[int, list[dict]] = {eid: [] for eid in sorted(RELEVANT_EVENT_IDS)}
        total = 0
        total_hint = self.total_hint
        CHUNK = max(1, total_hint // 20) if total_hint > 0 else 50_000
        # Track which source files actually yielded PS-relevant events so we can
        # report only those files in headers rather than every loaded EVTX.
        seen_files: set[str] = set()

        for i, raw in enumerate(self.records):
            if self._is_cancelled():
                break

            total += 1

            if i % CHUNK == 0:
                if total_hint > 0:
                    pct = min((i / total_hint) * 0.25, 0.24)
                    self._emit(f"Scanning events ({i:,}/{total_hint:,})...", pct)
                else:
                    # No total hint — emit indeterminate-style progress
                    self._emit(f"Scanning events ({i:,} processed)...", -0.05)

            try:
                data = raw.get("data")
                raw_text = data if isinstance(data, str) else None
                if isinstance(data, str):
                    try:
                        # As the parse engines read it: every value of a
                        # repeated name is kept (json.loads kept the last; 9-05).
                        from evtx_tool.core.record_json import load_record
                        data = load_record(data)
                    except ValueError as exc:
                        rid = raw.get("event_record_id", "?")
                        self._errors.append(f"record {rid}: undecodable event JSON ({exc})")
                        continue
                if not isinstance(data, dict):
                    continue

                sys_data = data.get("Event", {}).get("System", {})

                # Extract channel: a <Channel> with XML attributes is
                # {"#text": ...}.  PowerShell's records are taken by channel or
                # by provider: one forwarded by Windows Event Forwarding sits in
                # "ForwardedEvents", and both kinds were skipped while
                # Collection Health said PowerShell was there (Gemini audit 4
                # validation, VAL4-12).
                channel_raw = sys_data.get("Channel", "")
                if isinstance(channel_raw, dict):
                    channel_raw = channel_raw.get("#text", "")
                channel = channel_raw if isinstance(channel_raw, str) else str(channel_raw)
                if channel not in ALL_PS_CHANNELS:
                    _prov = sys_data.get("Provider")
                    _pname = (_prov.get("#attributes", {}).get("Name", "") if isinstance(_prov, dict)
                              else str(_prov or ""))
                    if str(_pname).strip().lower() not in _PS_PROVIDERS:
                        continue

                # This record is from a PS channel — record its source file.
                src = raw.get("_source_file", "")
                if src:
                    seen_files.add(src)

                # Extract EventID (may be nested dict or plain int/str)
                eid_raw = sys_data.get("EventID", 0)
                if isinstance(eid_raw, dict):
                    eid_val = eid_raw.get("#text", eid_raw.get("Value", 0))
                else:
                    eid_val = eid_raw
                try:
                    eid = int(eid_val)
                except (ValueError, TypeError):
                    continue

                if eid not in RELEVANT_EVENT_IDS:
                    self._not_extracted[eid] = self._not_extracted.get(eid, 0) + 1
                    continue

                # The same record (host, channel, ID, time, record ID) with the
                # same content is a copy of a log: skip it.  Different content
                # under one identity is two records, both kept (record_identity).
                # Windows' EventRecordID first: a saved excerpt renumbers the
                # header record number from 1 and keeps the XML one, so the
                # original and its excerpt were two events (VAL4-12; as
                # core.record_identity, Claude audit 4, L1-01).
                _rid = sys_data.get("EventRecordID")
                if isinstance(_rid, dict):
                    _rid = _rid.get("#text")
                if _rid is None or str(_rid).strip() == "":
                    _rid = raw.get("event_record_id")
                if _rid is not None and str(_rid).strip() != "":
                    _tc = sys_data.get("TimeCreated")
                    _st = _tc.get("#attributes", {}).get("SystemTime", "") if isinstance(_tc, dict) else _tc
                    _ident = (str(sys_data.get("Computer", "")).strip().lower(), channel.lower(), eid,
                              str(_st or ""), str(_rid).strip())
                    import hashlib
                    _dig = hashlib.blake2b((raw_text if raw_text is not None else
                                            json.dumps(data, sort_keys=True, default=str)).encode("utf-8", "replace"),
                                           digest_size=16).digest()
                    _seen = self._seen_records.setdefault(_ident, set())
                    if _dig in _seen:
                        self.copies_collapsed += 1
                        continue
                    _seen.add(_dig)

                # Shallow-copy to avoid mutating input record dict
                data = dict(data)
                data["_record_id"] = raw.get("event_record_id", 0)

                parser = _PARSERS.get(eid)
                if parser:
                    parsed = parser(data)
                    # -EncodedCommand decoded wherever a host application is
                    # logged, not only on a classic 400: PowerShell 7 writes
                    # none, nor does an Operational-only collection (9-02).
                    if parsed and parsed.get("host_application") and not parsed.get("encoded_command"):
                        from .event_parsers import _extract_encoded_command
                        parsed["encoded_command"] = _extract_encoded_command(str(parsed["host_application"]))
                    if parsed:  # parsers return {} on malformed records
                        # Its own file: the exports named only the files of the
                        # whole run, so an event with no session could not be
                        # told to a host or file (Codex audit 4, C8-03).
                        parsed.setdefault("source_file", src)
                        buckets[eid].append(parsed)

            except Exception as exc:
                rid = raw.get("event_record_id", "?")
                self._errors.append(f"record {rid}: {exc}")

        # Trim source_files to only files that actually contained PS events,
        # preserving original order. Falls back to full list if nothing was tagged
        # (e.g., records came from a source that didn't set _source_file).
        if seen_files:
            self.source_files = [f for f in self.source_files if f in seen_files]

        return buckets, total

    def _analyze_all_blocks(
        self,
        sb_index: dict[str, ScriptBlockAccumulator],
    ) -> dict[str, ContentAnalysisResult]:
        """
        Run content analysis on every assembled script block.
        Returns dict: key → ContentAnalysisResult.
        """
        results: dict[str, ContentAnalysisResult] = {}
        total = len(sb_index)
        if total == 0:
            return results

        chunk = max(1, total // 10)
        for i, (key, acc) in enumerate(sb_index.items()):
            if self._is_cancelled():
                break
            if i % chunk == 0:
                pct = 0.55 + (i / total) * 0.15
                self._emit(f"Analysing script blocks ({i}/{total})...", pct)
            try:
                assembled = acc.assemble()
                results[key] = analyze_script_block(assembled)
            except Exception as exc:
                self._errors.append(f"content_analysis for {key}: {exc}")

        return results

    _ARTIFACTS = ("ps_commands.txt", "ps_extraction.json", "ps_extraction_summary.txt", "ps_timeline.xlsx")

    @classmethod
    def _is_artifact(cls, name: str) -> bool:
        return name in cls._ARTIFACTS or (name.startswith("scriptblock_") and name.endswith(".txt"))

    def _prepare_output_dir(self) -> Path:
        d = Path(self.output_dir)
        d.mkdir(parents=True, exist_ok=True)
        self._made_subfolder = False
        try:
            busy = any(self._is_artifact(n) for n in os.listdir(d))
        except OSError:
            busy = False
        if not busy:
            return d
        from datetime import datetime, timezone
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        sub, k = d / f"ps_extraction_{stamp}", 2
        while sub.exists():
            sub, k = d / f"ps_extraction_{stamp}_{k}", k + 1
        sub.mkdir()
        self._made_subfolder = True
        return sub

    def _discard_partial(self) -> int:
        """A cancelled run removes the files IT wrote (never anything that
        was there before), so no partial extraction is left (9-12)."""
        n = 0
        before = getattr(self, "_before", None)
        if before is None:
            return 0
        try:
            names = os.listdir(self.output_dir)
        except OSError:
            return 0
        for name in names:
            if name not in before and self._is_artifact(name):
                try:
                    os.remove(os.path.join(self.output_dir, name))
                    n += 1
                except OSError as exc:
                    self._errors.append(f"could not remove partial {name}: {exc}")
        if getattr(self, "_made_subfolder", False):
            try:
                os.rmdir(self.output_dir)
            except OSError:
                pass
        return n

    def _cancelled_summary(self, total: int = 0) -> dict:
        removed = self._discard_partial()
        return {
            "partial_files_removed": removed,
            "output_dir":      str(self.output_dir),
            "total_scanned":   total,
            "total_ps_events": 0,
            "script_blocks":   0,
            "sessions":        0,
            "partial_blocks":  0,
            "safety_net":      0,
            "ps_core_blocks":  0,
            "parse_errors":    0,
            "cancelled":       True,
        }
