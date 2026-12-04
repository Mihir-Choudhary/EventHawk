"""
Processing engine — orchestrates multi-process EVTX parsing with resource safety.

Architecture:
  - ProcessPoolExecutor (default: CPU-1 workers, user-configurable)
  - Semaphore-based submission backpressure (2x worker count queue depth)
  - ResourceMonitor daemon thread: throttles on CPU>85% for 3 polls
  - Per-file worker: parse + filter inline → returns only matching events
  - BrokenProcessPool recovery: recreate executor and continue
  - Graceful shutdown: Ctrl+C sets stop_event → cancel futures → cleanup

Worker function (_worker_parse_file) is module-level for pickle compatibility.
Uses initializer to set sys.path in each worker process (Windows spawn method).
"""

from __future__ import annotations

import gc
import logging
import os
import signal
import sys
import threading
import time
from concurrent.futures import (
    BrokenExecutor,
    Future,
    ProcessPoolExecutor,
    TimeoutError as FuturesTimeout,
    as_completed,
)
from dataclasses import dataclass, field
from typing import Callable

from .resource_monitor import ResourceMonitor, ResourceStats
from .record_json import pick_payload, unwrap_system_scalars
from .filters import passes_filter, compile_filter

logger = logging.getLogger(__name__)

# ─── Worker initializer (runs once per subprocess) ─────────────────────────────

_PKG_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _worker_init(pkg_root: str) -> None:
    """Called once per worker process to make the package importable."""
    if pkg_root not in sys.path:
        sys.path.insert(0, pkg_root)
    # A warning raised in a worker process used to reach no file at all.
    from evtx_tool.core.logsetup import setup_child_logging
    setup_child_logging("parse-worker")
    # Pre-import heavy modules so they're cached for subsequent calls
    try:
        from evtx_tool.core._json_compat import fast_loads  # noqa: F401 — pre-warm orjson/json
        from evtx import PyEvtxParser  # noqa: F401
    except Exception:
        pass


# ─── Worker function (module-level, picklable) ─────────────────────────────────

def _worker_parse_file(task: dict) -> dict:
    """
    Worker: parse one EVTX file, apply filters inline, return matching events.
    Runs in a separate process. All exceptions caught — never crashes the pool.
    """
    filepath: str = task["filepath"]
    filter_config: dict = task["filter_config"]
    pkg_root: str = task.get("pkg_root", "")

    # Ensure package is importable (in case initializer wasn't used)
    if pkg_root and pkg_root not in sys.path:
        sys.path.insert(0, pkg_root)

    try:
        from evtx_tool.core._json_compat import fast_loads
        from evtx_tool.core.record_json import load_record
        from evtx_tool.core.filters import compile_filter as _compile_filter
        from evtx import PyEvtxParser

        try:
            parser = PyEvtxParser(filepath)
            _open_exc = None
        except Exception as _exc:
            # A damaged FILE header: the chunks may still be intact and
            # self-contained.  Salvage them, stated as a stream error naming
            # the header, rather than lose every record (Gemini audit GEM-01).
            # A file with no valid chunk stays an open error.
            from evtx_tool.core.chunk_salvage import has_salvageable_chunks
            _has_chunks = has_salvageable_chunks(filepath)          # GEM4-27
            if not _has_chunks:
                raise
            parser, _open_exc = None, _exc
        matching: list[dict] = []
        total = 0
        skipped = 0
        stream_error = (f"the file header could not be read ({_open_exc}); records were recovered "
                        f"from the intact chunks") if _open_exc is not None else None

        # Perf fix #10: compile filter once per file instead of checking
        # fc.get() on every event. The callable embeds only active conditions.
        _passes = _compile_filter(filter_config)

        from evtx_tool.core.chunk_salvage import IdRuns
        emitted = IdRuns()   # track record IDs so a salvage pass never dupes

        # The record loop gets its OWN try so a mid-file iterator abort (e.g.
        # one corrupt chunk — pyevtx-rs stops the whole iteration) returns the
        # PARTIAL results already parsed instead of discarding everything.
        # Previously the outer except returned events=[]: one bad chunk at
        # position 179/180 threw away 99% of perfectly good records.
        # Records the parser could not decode at all come back as exception
        # objects with no record ID.  They are counted in `skipped`; because
        # their IDs never reach `emitted`, the expected-vs-actual check would
        # count them a second time, so they are subtracted there (Gemini 1-03).
        idless_skipped = 0
        try:
            for record in (parser.records_json() if parser is not None else ()):
                total += 1
                if isinstance(record, Exception):
                    skipped += 1
                    idless_skipped += 1
                    continue
                try:
                    emitted.add(record["event_record_id"])
                    data = load_record(record["data"])   # keeps repeated names (FO-1)
                    event = _extract_event_inline(
                        data, record["event_record_id"], record["timestamp"], filepath
                    )
                    if _passes(event):
                        matching.append(event)
                except Exception:
                    skipped += 1  # malformed record — MUST be counted, never silent
        except Exception as exc:
            stream_error = str(exc)

        # ── Chunk-isolated salvage ────────────────────────────────────────────
        # If the primary pass aborted mid-file, recover every remaining pristine
        # chunk one-by-one (each EVTX chunk is self-contained).  Matches the
        # chunk-isolation behaviour of EvtxECmd / libevtx / Chainsaw --skip-errors,
        # which the pyevtx-rs binding otherwise lacks.
        salvaged = 0
        salvage_unrecoverable = 0
        salvage_error = None   # forwarded to the parent so it lands in the log FILE
        # Also with no error when the last chunk is cut short: the parser
        # ignores it silently, with all its complete records (Codex A3-01).
        from evtx_tool.core.chunk_salvage import partial_tail as _partial_tail
        if stream_error or _partial_tail(filepath) is not None:
            try:
                from evtx_tool.core.chunk_salvage import salvage_records_json
                gen = salvage_records_json(filepath, already_emitted=emitted)
                while True:
                    try:
                        record = next(gen)
                    except StopIteration as _stop:
                        _sstats = _stop.value or {}
                        salvage_unrecoverable = _sstats.get("chunks_unrecoverable", 0)
                        _unread = _sstats.get("records_unreadable", 0)
                        skipped += _unread
                        idless_skipped += _unread
                        break
                    total += 1
                    salvaged += 1
                    emitted.add(record["event_record_id"])
                    try:
                        data = load_record(record["data"])   # keeps repeated names (FO-1)
                        event = _extract_event_inline(
                            data, record["event_record_id"], record["timestamp"], filepath
                        )
                        if _passes(event):
                            matching.append(event)
                    except Exception:
                        skipped += 1
            except Exception as exc:
                # This runs in a WORKER PROCESS — its own logger has no file/
                # console handler, so log locally (surfaces on the child's
                # stderr) AND forward the message so the parent re-logs it into
                # the shared log file + terminal.
                salvage_error = str(exc)
                logger.warning("Salvage pass failed for %s: %s", filepath, exc)

        # ── Expected-vs-actual accounting (catches SILENT single-record skips) ─
        # Chunk headers declare each chunk's record-ID range; their sum is what
        # the file itself says it holds.  A live log's active chunk can only be
        # stale-LOW, so (iterated + salvaged) < expected reliably means records
        # physically present were skipped by the parser (e.g. one corrupt record
        # inside an otherwise-valid chunk — invisible to every per-record hook).
        missing_vs_expected = 0
        try:
            from evtx_tool.core.chunk_salvage import expected_ranges
            # Only IDs read inside the declared ranges count: a record with no
            # declared range (salvaged from a sentinel-header chunk) must not
            # offset a declared one that was lost.
            _ranges = expected_ranges(filepath)
            _expected = sum(hi - lo + 1 for lo, hi in _ranges)
            _got = emitted.count_within(_ranges)
            if _expected > 0 and _got < _expected:
                missing_vs_expected = max(0, _expected - _got - idless_skipped)
        except Exception:
            pass

        return {
            "filepath": filepath,
            "events": matching,
            "total_records": total,
            "matched_records": len(matching),
            "skipped_records": skipped,
            "stream_error": stream_error,
            "salvaged_records": salvaged,
            "salvage_unrecoverable_chunks": salvage_unrecoverable,
            "salvage_error": salvage_error,
            "missing_vs_expected": missing_vs_expected,
            "error": None,
        }

    except Exception as exc:
        return {
            "filepath": filepath,
            "events": [],
            "total_records": 0,
            "matched_records": 0,
            "skipped_records": 0,
            "error": str(exc),
        }


def _extract_event_inline(data: dict, record_id: int, timestamp: str, source_file: str) -> dict:
    """Inline event extraction — no imports from parent package needed."""
    LEVEL_NAMES = {0: "Information", 1: "Critical", 2: "Error", 3: "Warning",   # 0: as Event Viewer
                   4: "Information", 5: "Verbose"}

    event = data.get("Event", {})
    system = event.get("System", {})
    system = unwrap_system_scalars(system)   # attributed tags (Gemini 1-08)

    provider_attrs = system.get("Provider", {})
    pname = ""
    provider_guid = ""
    event_source_name = ""
    if isinstance(provider_attrs, dict):
        pname         = provider_attrs.get("#attributes", {}).get("Name", "")
        provider_guid = provider_attrs.get("#attributes", {}).get("Guid", "")
        # Classic providers' second name (Provider@EventSourceName), stored by
        # core/parser.py and Juggernaut but not by this inline extractor -- the
        # one the GUI and CLI run (Codex release audit C4).
        event_source_name = provider_attrs.get("#attributes", {}).get("EventSourceName", "")

    tc = system.get("TimeCreated", {})
    ts_str = timestamp
    if isinstance(tc, dict):
        ts_str = tc.get("#attributes", {}).get("SystemTime", timestamp)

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
        qualifiers   = event_id_raw.get("#attributes", {}).get("Qualifiers")
        event_id_raw = event_id_raw.get("#text", 0) or event_id_raw.get("Value", 0)
    try:
        event_id = int(event_id_raw)
    except (ValueError, TypeError):
        event_id = 0

    execution = system.get("Execution", {})
    exec_attrs = execution.get("#attributes", {}) if isinstance(execution, dict) else {}
    pid = exec_attrs.get("ProcessID")
    tid = exec_attrs.get("ThreadID")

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
        "provider":       pname,
        "event_source_name": event_source_name,   # same place as Juggernaut's export
        "provider_guid":  provider_guid,
        "computer":       system.get("Computer") or "",
        "level":          level,
        "level_name":     LEVEL_NAMES.get(level, str(level)),
        "task":           system.get("Task", 0),
        "opcode":         system.get("Opcode", 0),
        "keywords":       system.get("Keywords") or "",
        "version":        system.get("Version", 0),
        "process_id":     pid,
        "thread_id":      tid,
        "correlation_id": correlation_id,
        "user_id":        user_id,
        "event_data":     event_data,
        "source_file":    source_file,
    }


# ─── Engine state (shared with TUI) ────────────────────────────────────────────

@dataclass
class EngineState:
    """Thread-safe state snapshot updated by the engine, read by the TUI."""
    total_files: int = 0
    done_files: int = 0
    failed_files: int = 0
    total_records_processed: int = 0
    total_events_matched: int = 0
    events_per_sec: float = 0.0
    elapsed_sec: float = 0.0
    active_workers: int = 0
    max_workers: int = 0
    current_files: list[str] = field(default_factory=list)
    recent_events: list[dict] = field(default_factory=list)  # last 20 matches
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # Warnings that are NOT evidence-loss findings: user-initiated stops and
    # performance notices.  Classified HERE, at the call site that writes the
    # message, rather than by substring-matching in the GUI.  A matcher drifts
    # from the message the moment either side is reworded -- and it did: the
    # GUI whitelisted "ABORTED" while the engine wrote "aborted", so
    # "parse aborted mid-file" (every record after the failure point missing)
    # never reached the analyst.  Anything not listed here is treated as an
    # integrity finding and shown, so a NEW warning fails loud, not silent.
    benign_warnings: list[str] = field(default_factory=list)
    # The same findings per log, for the table the window shows: (path,
    # records not recovered as text, what happened).
    file_problems: list = field(default_factory=list)
    # One outcome per input file (path, size, records, skipped, cut, error), so
    # data coverage can name a file that loaded nothing or failed -- Juggernaut
    # keeps the same in its parse stats.
    file_outcomes: list[dict] = field(default_factory=list)
    resource_stats: ResourceStats | None = None
    is_running: bool = False
    is_throttling: bool = False
    phase: str = "idle"  # idle | running | throttled | done | error

    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def update(self, **kwargs) -> None:
        with self._lock:
            for k, v in kwargs.items():
                if hasattr(self, k):
                    setattr(self, k, v)

    def append_error(self, msg: str) -> None:
        """Append to errors list inside the lock (avoids read-outside-lock race)."""
        with self._lock:
            self.errors = self.errors + [msg]

    def append_warning(self, msg: str, benign: bool = False) -> None:
        """Append to warnings list inside the lock (avoids read-outside-lock race).

        benign=True marks a message that is NOT evidence loss (throttling, RAM
        pressure, user-initiated stop).  Everything else is an integrity
        finding and MUST reach the examiner.
        """
        with self._lock:
            self.warnings = self.warnings + [msg]
            if benign:
                self.benign_warnings = self.benign_warnings + [msg]

    def append_problem(self, path: str, not_recovered: str, what: str) -> None:
        """One row of the damaged-logs table (the warning text says it too)."""
        with self._lock:
            self.file_problems = self.file_problems + [(path, not_recovered, what)]

    def snapshot(self) -> dict:
        """Return a plain dict copy (for TUI reads)."""
        with self._lock:
            return {
                "total_files": self.total_files,
                "done_files": self.done_files,
                "failed_files": self.failed_files,
                "total_records_processed": self.total_records_processed,
                "total_events_matched": self.total_events_matched,
                "events_per_sec": self.events_per_sec,
                "elapsed_sec": self.elapsed_sec,
                "active_workers": self.active_workers,
                "max_workers": self.max_workers,
                "current_files": list(self.current_files),
                "recent_events": list(self.recent_events[-20:]),
                "errors": list(self.errors[-50:]),
                "warnings": list(self.warnings[-20:]),
                "resource_stats": self.resource_stats,
                "is_running": self.is_running,
                "is_throttling": self.is_throttling,
                "phase": self.phase,
            }


# ─── Main engine ───────────────────────────────────────────────────────────────

class ProcessingEngine:
    """
    Orchestrates multi-process EVTX parsing with resource management.

    Parameters
    ----------
    max_workers : int | None
        Maximum worker processes. Defaults to os.cpu_count() - 1.
    cpu_limit : float
        CPU % threshold above which throttling activates (default 85).
    ram_limit : float
        RAM % threshold above which memory pressure activates (default 90).
    file_timeout : float
        Per-file timeout in seconds. Files exceeding this are skipped (default 300).
    on_event : callable | None
        Optional callback(event_dict) called for each matched event (in main thread).
    on_progress : callable | None
        Optional callback(state_snapshot) called after each file completes.
    """

    MAX_QUEUE_DEPTH_FACTOR = 2  # semaphore = max_workers * factor

    def __init__(
        self,
        max_workers: int | None = None,
        cpu_limit: float = 85.0,
        ram_limit: float = 90.0,
        file_timeout: float = 300.0,
        on_event: Callable[[dict], None] | None = None,
        on_progress: Callable[[dict], None] | None = None,
    ):
        if max_workers is None:
            cpu_count = os.cpu_count() or 2
            max_workers = max(1, cpu_count - 1)

        self.max_workers = max_workers
        self.file_timeout = file_timeout
        self._on_event = on_event
        self._on_progress = on_progress

        self.state = EngineState(max_workers=max_workers)
        self._stop_event = threading.Event()
        self._cpu_limit = cpu_limit
        self._ram_limit = ram_limit
        self._monitor = ResourceMonitor(cpu_limit=cpu_limit, ram_limit=ram_limit)
        self._all_events: list[dict] = []
        self._events_lock = threading.Lock()
        # The Ctrl+C handler is installed by run() for the length of the run
        # only, and the caller's handler is put back afterwards: installing it
        # here, for good, left Ctrl+C dead in the whole process (Gemini 1-07).

    def _sigint_handler(self, sig, frame) -> None:
        logger.warning("SIGINT received — initiating graceful shutdown")
        self.state.append_warning("Ctrl+C detected — stopping...", benign=True)
        self._stop_event.set()

    # ── Public run method ────────────────────────────────────────────────────────

    def run(
        self,
        files: list[str],
        filter_config: dict,
        result_callback: Callable[[list[dict]], None] | None = None,
    ) -> list[dict]:
        """
        Parse all files, apply filter_config, return matched events.

        Parameters
        ----------
        files          : list of EVTX file paths to process
        filter_config  : dict from filters.py (fully picklable)
        result_callback: optional callback(all_events_list) called on completion

        Returns
        -------
        list of matched event dicts
        """
        if not files:
            return []

        # A run starts with a clean report: errors and warnings of an earlier
        # run on this engine are not this run's (Gemini audit 1-07).
        with self.state._lock:
            self.state.errors = []
            self.state.warnings = []
            self.state.benign_warnings = []
            self.state.file_outcomes = []
        # A monitor thread can be started once; a second run needs a new one.
        if self._monitor.ident is not None:
            self._monitor = ResourceMonitor(cpu_limit=self._cpu_limit, ram_limit=self._ram_limit)
        # Do NOT clear _stop_event here: a stop() that came before run() must
        # be honoured (Gemini audit 1-02).  It is cleared when run() ends, so
        # the engine can be run again.
        self._all_events.clear()

        self.state.update(
            total_files=len(files),
            done_files=0,
            failed_files=0,
            total_records_processed=0,
            total_events_matched=0,
            events_per_sec=0.0,
            is_running=True,
            phase="running",
            max_workers=self.max_workers,
        )

        start_time = time.monotonic()
        _prev_sigint = None
        _sigint_set = False
        try:
            # Ctrl+C handler only in the main thread (signal.signal raises
            # ValueError elsewhere, e.g. in the GUI's worker thread).
            try:
                _prev_sigint = signal.signal(signal.SIGINT, self._sigint_handler)
                _sigint_set = True
            except ValueError:
                pass
            self._monitor.start()
            self._run_pool(files, filter_config, start_time)
        finally:
            if _sigint_set:
                try:
                    signal.signal(signal.SIGINT, _prev_sigint)
                except (ValueError, TypeError):
                    pass
            if self._monitor.ident is not None:   # it may not have started
                self._monitor.stop()
            self._stop_event.clear()
            elapsed = time.monotonic() - start_time
            matched = len(self._all_events)
            eps = matched / elapsed if elapsed > 0 else 0.0
            self.state.update(
                is_running=False,
                phase="done",
                elapsed_sec=elapsed,
                events_per_sec=eps,
                total_events_matched=matched,
            )
            logger.info(
                "Engine done: %d files, %d matched events, %.1f events/sec, %.1fs elapsed",
                len(files), matched, eps, elapsed,
            )

        if result_callback:
            result_callback(self._all_events)

        return self._all_events

    # ── Pool management ─────────────────────────────────────────────────────────

    def _run_pool(self, files: list[str], filter_config: dict, start_time: float) -> None:
        """Submit files to pool, collect results, handle throttling."""
        workers = self.max_workers
        semaphore = threading.Semaphore(workers * self.MAX_QUEUE_DEPTH_FACTOR)
        active_futures: dict[Future, str] = {}
        active_lock = threading.Lock()
        submitted = 0

        def _make_executor(n_workers: int) -> ProcessPoolExecutor:
            import functools
            return ProcessPoolExecutor(
                max_workers=n_workers,
                initializer=_worker_init,
                initargs=(_PKG_ROOT,),
            )

        def _submit_file(executor: ProcessPoolExecutor, filepath: str) -> Future:
            # Acquisition-integrity pre-check: header-declared chunks vs file size.
            try:
                from evtx_tool.core.parser import check_evtx_truncation
                _trunc = check_evtx_truncation(filepath)
                if _trunc:
                    _tmsg = f"{os.path.basename(filepath)}: {_trunc}"
                    self.state.append_warning(_tmsg)
                    logger.warning("Parse integrity: %s", _tmsg)
            except Exception:
                pass
            task = {
                "filepath": filepath,
                "filter_config": filter_config,
                "pkg_root": _PKG_ROOT,
            }
            fut = executor.submit(_worker_parse_file, task)

            def _release_sem(f):
                semaphore.release()
                with active_lock:
                    active_futures.pop(f, None)
                    self.state.update(active_workers=len(active_futures))

            fut.add_done_callback(_release_sem)
            with active_lock:
                active_futures[fut] = filepath
                self.state.update(active_workers=len(active_futures))
            return fut

        executor = _make_executor(workers)
        futures_to_file: dict[Future, str] = {}
        _mem_gave_up = False     # pauses ran out under lasting memory pressure (GEM4-28)
        _mem_warned = False      # its warning, once per run

        try:
            for filepath in files:
                if self._stop_event.is_set():
                    break

                # Backpressure: block until queue has room
                acquired = False
                while not acquired:
                    if self._stop_event.is_set():
                        break
                    acquired = semaphore.acquire(timeout=0.5)

                if self._stop_event.is_set():
                    if acquired:
                        semaphore.release()
                    break

                # Memory pressure: pause and GC (up to 3 pauses), then submit
                # THIS file anyway.  The pause used to `continue` the loop, on
                # to the NEXT file: the file being submitted was never parsed,
                # with no error or warning (Claude audit 4, L7-01: 129,206 of
                # 130,028 events, "from 129 files").
                # Once the pauses have run out, lasting pressure does not pause
                # every later file again (3 x 2 s each, and the same warning
                # once per file: Gemini audit 4, GEM4-28); it pauses again only
                # after it has cleared.
                mem_pauses = 0
                if not self._monitor.has_memory_pressure():
                    _mem_gave_up = False
                while (not _mem_gave_up and self._monitor.has_memory_pressure()
                       and not self._stop_event.is_set()):
                    mem_pauses += 1
                    if mem_pauses > 3:
                        # Proceed after the pauses -- warn but don't block forever
                        _mem_gave_up = True
                        logger.warning("Memory pressure persists — proceeding anyway to avoid stalling")
                        if not _mem_warned:
                            _mem_warned = True
                            self.state.append_warning(
                                "RAM pressure persists — continuing with reduced throughput", benign=True)
                        break
                    logger.warning("Memory pressure — pausing submissions, collecting garbage (attempt %d/3)",
                                   mem_pauses)
                    self.state.update(phase="throttled")
                    gc.collect()
                    time.sleep(2.0)
                if self._stop_event.is_set():
                    semaphore.release()
                    break

                # CPU throttling: fewer files in flight, never cancelled work.
                # It used to shut the pool down with cancel_futures=True and
                # start a smaller one, cancelling files already submitted;
                # restoring the count did not rebuild the pool, so the next
                # spike cancelled again: files lost, or the parse hung on
                # as_completed (Gemini audit 1-01).  The pool now stays as it
                # is and submissions wait while `workers` files are running.
                if self._monitor.is_throttling():
                    reduced = max(1, workers // 2)
                    if reduced < workers:
                        logger.warning("CPU throttle: reducing workers %d → %d", workers, reduced)
                        self.state.update(phase="throttled", is_throttling=True)
                        self.state.append_warning(
                            f"CPU > {self._monitor._cpu_limit:.0f}% — throttled to {reduced} workers",
                            benign=True
                        )
                        workers = reduced
                elif workers < self.max_workers:
                    # Throttle cleared: back to full speed
                    self.state.update(phase="running", is_throttling=False)
                    workers = self.max_workers
                if workers < self.max_workers:
                    while not self._stop_event.is_set():
                        with active_lock:
                            in_flight = len(active_futures)
                        if in_flight < workers:
                            break
                        time.sleep(0.1)
                    if self._stop_event.is_set():
                        semaphore.release()
                        break

                try:
                    fut = _submit_file(executor, filepath)
                    futures_to_file[fut] = filepath
                    submitted += 1
                except BrokenExecutor:
                    logger.error("Executor broken — recreating and retrying %s", filepath)
                    try:
                        executor.shutdown(wait=False, cancel_futures=True)
                    except Exception:
                        pass
                    executor = _make_executor(workers)
                    fut = _submit_file(executor, filepath)
                    futures_to_file[fut] = filepath
                    submitted += 1

            # Collect results from all submitted futures
            for fut in as_completed(futures_to_file.keys()):
                if self._stop_event.is_set():
                    break
                filepath = futures_to_file[fut]
                self._collect_result(fut, filepath, start_time)

        except BrokenExecutor as exc:
            logger.error("ProcessPool permanently broken: %s", exc)
            self.state.update(phase="error")
            self.state.append_error(str(exc))
        finally:
            # On Stop the workers are ended: they stayed alive for seconds,
            # still reading (holding the log files open), after the window was
            # idle again (Gemini audit 4, GEM4-94).  A finished run's workers
            # are idle and exit on their own.
            _procs = (list((getattr(executor, "_processes", None) or {}).values())
                      if self._stop_event.is_set() else [])
            try:
                executor.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
            for _p in _procs:
                try:
                    _p.terminate()
                except Exception:                                  # noqa: BLE001
                    pass
            for _p in _procs:
                try:
                    _p.join(timeout=2)
                except Exception:                                  # noqa: BLE001
                    pass

    def _note_outcome(self, filepath: str, records: int = 0, skipped: int = 0,
                      cut: bool = False, error: str | None = None) -> None:
        try:
            size = os.path.getsize(filepath)
        except OSError:
            size = 0
        with self.state._lock:
            self.state.file_outcomes.append({"path": filepath, "size": size, "records": int(records or 0),
                                             "skipped": int(skipped or 0), "cut": bool(cut), "error": error})

    def _collect_result(self, fut: Future, filepath: str, start_time: float) -> None:
        """Collect and process the result from a completed future."""
        try:
            result: dict = fut.result(timeout=self.file_timeout)
        except FuturesTimeout:
            msg = f"Timeout ({self.file_timeout:.0f}s): {os.path.basename(filepath)}"
            logger.warning(msg)
            self._note_outcome(filepath, error=msg)
            self.state.update(
                failed_files=self.state.failed_files + 1,
                done_files=self.state.done_files + 1,
            )
            self.state.append_error(msg)
            return
        except Exception as exc:
            msg = f"Worker exception for {os.path.basename(filepath)}: {exc}"
            logger.error(msg)
            self._note_outcome(filepath, error=msg)
            self.state.update(
                failed_files=self.state.failed_files + 1,
                done_files=self.state.done_files + 1,
            )
            self.state.append_error(msg)
            return

        # Process result
        error = result.get("error")
        if error:
            msg = f"Parse error {os.path.basename(filepath)}: {error}"
            logger.warning(msg)
            self._note_outcome(filepath, error=str(error))
            self.state.update(
                failed_files=self.state.failed_files + 1,
                done_files=self.state.done_files + 1,  # BUG 3 fix: count failed files in progress
            )
            self.state.append_error(msg)
            # Done here: falling through counted the file done a second time,
            # so progress passed 100% (Gemini audit 1-11).
            if self._on_progress:
                try:
                    self._on_progress(self.state.snapshot())
                except Exception:
                    pass
            return

        events: list[dict] = result.get("events", [])
        total_rec: int = result.get("total_records", 0)
        skipped_rec: int = result.get("skipped_records", 0)
        _stream_err = result.get("stream_error")
        _salvaged = result.get("salvaged_records", 0)
        _salvage_unrec = result.get("salvage_unrecoverable_chunks", 0)
        _missing_exp = result.get("missing_vs_expected", 0)
        # Cut also when the file ends inside a chunk or holds fewer chunks than
        # its header declares: no stream error is raised then, and Missing
        # Record IDs called the file "complete" (Claude audit 4, L6-01).
        _cut = bool(_stream_err)
        if not _cut:
            try:
                from evtx_tool.core.chunk_salvage import partial_tail as _pt
                from evtx_tool.core.parser import check_evtx_truncation as _ct
                _cut = _pt(filepath) is not None or bool(_ct(filepath))
            except Exception:                                      # noqa: BLE001
                pass
        self._note_outcome(filepath, records=total_rec, skipped=(skipped_rec or 0) + (_missing_exp or 0),
                           cut=_cut)
        _fname = os.path.basename(result.get("filepath", "?"))
        # Re-log a worker-process salvage failure here in the PARENT so it
        # reaches the shared log file + terminal (the child's own logger has
        # no handlers attached).
        _salvage_err = result.get("salvage_error")
        if _salvage_err:
            logger.warning("Parse integrity: %s: salvage pass failed: %s",
                           _fname, _salvage_err)
        if _stream_err:
            _recovered = (
                f" — RECOVERED {_salvaged:,} record(s) via chunk-isolated salvage"
                + (f", {_salvage_unrec} chunk(s) unrecoverable"
                   if _salvage_unrec else "")
                if _salvaged or _salvage_unrec else ""
            )
            _msg = (
                f"{_fname}: parse aborted mid-file ({_stream_err}){_recovered}"
            )
            self.state.append_warning(_msg)
            self.state.append_problem(
                filepath,
                (f"{_salvage_unrec:,} damaged chunk(s)" if _salvage_unrec
                 else ("none (all recovered)" if _salvaged else "unknown")),
                "damaged chunk: reading stopped there"
                + (f"; {_salvaged:,} record(s) recovered from the intact chunks" if _salvaged else ""))
            logger.warning("Parse integrity: %s", _msg)
        if _missing_exp:
            _msg2 = (
                f"{_fname}: {_missing_exp:,} record(s) declared in chunk headers "
                f"were not parsed (likely individually corrupt records the parser "
                f"skipped silently) — see Missing Record IDs for the exact gaps"
            )
            self.state.append_warning(_msg2)
            self.state.append_problem(filepath, f"{_missing_exp:,} record(s)",
                                      "damaged records: the log declares them but they cannot be read "
                                      "(see Missing Record IDs)")
            logger.warning("Parse integrity: %s", _msg2)
        if skipped_rec:
            # A skipped-record count is itself a forensic finding — never silent.
            _msg = (
                f"{os.path.basename(result.get('filepath', '?'))}: "
                f"{skipped_rec} record(s) could not be parsed and were skipped"
            )
            self.state.append_warning(_msg)
            self.state.append_problem(filepath, f"{skipped_rec:,} record(s)", "records that cannot be decoded")
            logger.warning("Parse integrity: %s", _msg)

        with self._events_lock:
            self._all_events.extend(events)

        # Call per-event callback
        if self._on_event:
            for ev in events:
                try:
                    self._on_event(ev)
                except Exception:
                    pass

        elapsed = time.monotonic() - start_time
        matched_total = len(self._all_events)
        eps = matched_total / elapsed if elapsed > 0 else 0.0

        # Update recent events (keep last 20)
        recent = self.state.recent_events
        recent.extend(events)
        recent = recent[-20:]

        self.state.update(
            done_files=self.state.done_files + 1,
            total_records_processed=self.state.total_records_processed + total_rec,
            total_events_matched=matched_total,
            events_per_sec=eps,
            elapsed_sec=elapsed,
            recent_events=recent,
            resource_stats=self._monitor.get_stats(),
        )

        if self._on_progress:
            try:
                self._on_progress(self.state.snapshot())
            except Exception:
                pass

        logger.debug(
            "Done: %s | %d records | %d matched | total matched: %d",
            os.path.basename(filepath), total_rec, len(events), matched_total,
        )

    def stop(self) -> None:
        """Request graceful shutdown."""
        self._stop_event.set()

    def get_all_events(self) -> list[dict]:
        with self._events_lock:
            return list(self._all_events)
