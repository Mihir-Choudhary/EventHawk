"""
ParseWorker + AnalysisWorker — two-phase pipeline for responsive GUI.

Architecture:
  Main thread (Qt event loop)
      ├── ParseWorker(QThread)          ← Phase 1: parse + sort + ATT&CK
      │       └── engine.run()          ← blocks, uses ProcessPoolExecutor
      │       → events appear in table IMMEDIATELY
      │
      └── AnalysisWorker(QThread)       ← Phase 2: IOC + Correlate + Metadata
              → tabs update when done

Signals are emitted from QThreads and automatically queued to the main
thread by Qt's signal/slot mechanism — 100% thread-safe, GUI stays responsive.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
import traceback
from pathlib import Path

from PySide6.QtCore import QThread, Signal

logger = logging.getLogger(__name__)


class ParseWorker(QThread):
    """
    Phase 1: Parse files + sort + ATT&CK enrichment.

    Emits events as soon as they are ready for display.
    IOC / Correlation / Metadata are handled by AnalysisWorker.

    Signals
    -------
    progress(state_dict)
        Emitted after each file completes.
    finished(events, attack_summary, do_ioc, do_correlate, search_cache)
        Emitted when parse + ATT&CK are done. Events ready for display.
    error(message)
        Emitted on unrecoverable exception.
    """

    progress = Signal(object)
    finished = Signal(object, object, object, object, object)
    error    = Signal(str)

    def __init__(
        self,
        files:          list[str],
        filter_config:  dict,
        do_attack:      bool = True,
        do_ioc:         bool = False,
        do_correlate:   bool = False,
        max_workers:    int | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self._files         = files
        self._filter_config = filter_config
        self._do_attack     = do_attack
        self._do_ioc        = do_ioc
        self._do_correlate  = do_correlate
        self._max_workers   = max_workers
        self._stop_event    = threading.Event()
        self._engine        = None
        self.parse_warnings: list[str] = []   # engine integrity warnings (read after finished)
        self.parse_file_problems: list = []   # the same, per log: (path, not recovered, what happened)
        # Subset of parse_warnings the engine tagged as NOT evidence loss
        # (throttling / RAM / Ctrl+C).  Everything else must reach the examiner.
        self.parse_benign_warnings: list[str] = []
        self.parse_errors: list[str] = []     # engine fatal errors (surfaced via error signal)

    def run(self) -> None:
        try:
            self._run_pipeline()
        except Exception:
            tb = traceback.format_exc()
            logger.exception("ParseWorker pipeline failed")
            self.error.emit(tb)

    def _run_pipeline(self) -> None:
        pkg_root = str(Path(__file__).resolve().parents[2])
        if pkg_root not in sys.path:
            sys.path.insert(0, pkg_root)

        from evtx_tool.core.engine import ProcessingEngine

        engine = ProcessingEngine(max_workers=self._max_workers)
        self._engine = engine

        def _on_progress(state):
            if not self._stop_event.is_set():
                self.progress.emit(state.snapshot() if hasattr(state, "snapshot") else state)

        engine._on_progress = _on_progress
        if self._stop_event.is_set():
            # STOP arrived before the engine existed: hand it on, so run()
            # parses nothing (Gemini audit 1-02).
            engine.stop()

        # ── 1. Parse ──────────────────────────────────────────────────────────
        events: list[dict] = engine.run(self._files, self._filter_config)
        try:
            self.parse_warnings = list(engine.state.warnings)
        except Exception:
            self.parse_warnings = []
        try:
            self.parse_file_problems = list(getattr(engine.state, "file_problems", []) or [])
        except Exception:
            self.parse_file_problems = []
        try:
            self.parse_benign_warnings = list(
                getattr(engine.state, "benign_warnings", []) or [])
        except Exception:
            # Fail LOUD: if the benign list cannot be read, classify nothing as
            # benign so every warning is shown rather than silently filtered.
            self.parse_benign_warnings = []
        try:
            self.parse_errors = list(engine.state.errors)
        except Exception:
            self.parse_errors = []
        try:
            self.parse_file_outcomes = list(getattr(engine.state, "file_outcomes", []) or [])
        except Exception:
            self.parse_file_outcomes = []

        if self._stop_event.is_set():
            # A stopped parse is PART of the evidence.  Say so, loudly (not a
            # benign warning), and still sort and index what was read below,
            # so the table never shows an unsorted, unsearchable partial set
            # (Gemini audit 1-02 / 12-01).
            _st = engine.state
            self.parse_warnings.append(
                f"Parse stopped by the user: {_st.done_files} of {_st.total_files} "
                f"file(s) were read ({_st.failed_files} failed). The loaded events are "
                f"incomplete: files not read are missing.")

        # ── Hard engine failure → surface it, don't emit an empty result ─────
        # The engine reports a fatal condition (e.g. "ProcessPool permanently
        # broken" — seen when the app is launched via a windowed pythonw.exe
        # with no console and the normal-mode ProcessPoolExecutor can't spawn
        # workers) by populating state.errors and returning []. Previously the
        # worker forwarded only state.warnings and emitted finished([]), so a
        # failed parse was indistinguishable from "0 matching events": no
        # dialog, no crash, nothing — exactly the silent failure users hit on a
        # single small file (the first time the normal-mode path is exercised).
        # Route real errors to error() so _on_parse_error shows a dialog.
        if self.parse_errors and not events:
            from evtx_tool.core.open_errors import explain_open_errors, engine_error_text
            _why = explain_open_errors(engine_error_text(x) for x in self.parse_errors)
            self.error.emit(
                "Parsing failed — no events were produced.\n\n"
                + "\n".join(self.parse_errors[:15])
                + ("\n…" if len(self.parse_errors) > 15 else "")
                + (f"\n\n{_why}" if _why else "")
                + "\n\nDetails are in eventhawk_gui.log, in "
                + __import__("evtx_tool.core.logsetup", fromlist=["log_directory"]).log_directory()
                + " (Help > Open Log Folder)."
            )
            return

        # ── 2. Sort by timestamp ──────────────────────────────────────────────
        if events:
            # Multi-key: timestamp, then source_file, then record_id — makes
            # same-timestamp ordering deterministic and reproducible across runs
            # (worker completion order previously leaked into display order).
            # By instant, not text (Gemini audit 8-05): see ts_sort_key.
            from evtx_tool.core.time_window import ts_sort_key
            events.sort(
                key=lambda e: (
                    ts_sort_key(e.get("timestamp")),
                    e.get("source_file", "") or "",
                    e.get("record_id", 0) or 0,
                )
            )

        # ── 3. ATT&CK enrichment (fast O(n), mutates events in-place) ────────
        # FINDING-16: use enrich_and_summarize() — single O(n) pass that both
        # adds attack_tags to each event AND builds the summary dict, replacing
        # the old two-call pattern (enrich_with_attack + build_attack_summary).
        attack_summary = None
        if self._do_attack:
            try:
                from evtx_tool.analysis.attack_mapping import enrich_and_summarize
                attack_summary = enrich_and_summarize(events)
                _nf = (attack_summary or {}).get("context_rule_failures")
                if _nf:
                    self.parse_warnings.append(
                        f"ATT&CK context rules could not read {_nf:,} event(s); those events keep their "
                        "plain ATT&CK tags (see the log)")
            except Exception as exc:                            # noqa: BLE001
                # It was only logged: the ATT&CK tab sat on its placeholder
                # and every event had no tags, with no warning (VAL4-03).
                logger.warning("ATT&CK enrichment failed", exc_info=True)
                self.parse_warnings.append(f"ATT&CK mapping failed; no event was tagged: {exc}")

        # ── 4.5. Semantic normalization (non-destructive _desc keys) ─────────
        # Translates raw hex/int codes to human-readable descriptions.
        # Runs AFTER ATT&CK so correlation rules see the same raw values they
        # were written against.  Adds only new *_desc keys — never mutates raw.
        if events:
            try:
                from evtx_tool.analysis.normalizer import SemanticNormalizer
                SemanticNormalizer.get().enrich_events(events)
            except Exception:
                logger.warning("Semantic normalization failed", exc_info=True)

        # ── 5. Build search cache (runs in THIS thread, not GUI thread) ──────
        # Perf: building 400K search strings takes ~5s. Doing it here keeps
        # the GUI responsive. The cache is passed to set_events().
        search_cache: list[str] = []
        if events:
            from evtx_tool.gui.models import EventTableModel
            # Interned here, in this thread: set_events then skips its own
            # pass (~2 s of frozen window on 460k events).
            EventTableModel.intern_events(events)
            search_cache = [EventTableModel._build_search_str(ev) for ev in events]

        # Emit immediately — events are ready for display!
        # Pass flags so MainWindow knows whether to launch AnalysisWorker.
        self.finished.emit(
            events, attack_summary,
            self._do_ioc, self._do_correlate,
            search_cache,
        )

    def request_stop(self) -> None:
        """Signal the worker to abort as soon as possible."""
        self._stop_event.set()
        if self._engine is not None:
            self._engine.stop()


class AnalysisWorker(QThread):
    """
    Phase 2: Run heavy analysis (IOC, Correlation, Metadata) in background.

    Events are already displayed in the table — this populates the
    analysis tabs when done.

    Signals
    -------
    progress(step_name)
        Emitted when starting each analysis step.
    finished(iocs, chains, metadata)
        Emitted when all analysis is complete.
    error(message)
        Emitted on unrecoverable exception.
    """

    progress = Signal(str)                       # step name
    finished = Signal(object, object, object)    # iocs, chains, metadata
    error    = Signal(str)
    stopped  = Signal()                          # ended by request_stop (GEM4-29)

    def __init__(
        self,
        events:       list[dict],
        do_ioc:       bool = False,
        do_correlate: bool = False,
        parent=None,
    ):
        super().__init__(parent)
        self._events       = events
        self._do_ioc       = do_ioc
        self._do_correlate = do_correlate
        self._stop_event   = threading.Event()

    def run(self) -> None:
        try:
            self._run_analysis()
        except Exception:
            tb = traceback.format_exc()
            logger.exception("AnalysisWorker pipeline failed")
            self.error.emit(tb)

    def _run_analysis(self) -> None:
        pkg_root = str(Path(__file__).resolve().parents[2])
        if pkg_root not in sys.path:
            sys.path.insert(0, pkg_root)

        iocs:     dict | None = None
        chains:   list | None = None     # None = correlation not run (the PDF says n/a)
        metadata: dict        = {}

        # ── Metadata (fast, needed for column filter dropdowns) ───────────────
        if not self._stop_event.is_set():
            self.progress.emit("Building metadata…")
            try:
                from evtx_tool.gui.metadata import build_metadata
                metadata = build_metadata(self._events)
            except Exception:
                logger.warning("Metadata build failed", exc_info=True)

        # ── IOC Extraction ────────────────────────────────────────────────────
        if self._do_ioc and not self._stop_event.is_set():
            self.progress.emit("Extracting IOCs…")
            try:
                from evtx_tool.analysis.ioc_extractor import extract_iocs
                iocs = extract_iocs(self._events)
                from evtx_tool.analysis.analysis_worker_proc import score_and_correlate_iocs
                score_and_correlate_iocs(iocs)  # as the analysis process does (Gemini 7-16)
            except Exception:
                logger.warning("IOC extraction failed", exc_info=True)

        # ── Correlation ───────────────────────────────────────────────────────
        if self._do_correlate and not self._stop_event.is_set():
            self.progress.emit("Running correlation rules…")
            try:
                from evtx_tool.analysis.correlator import correlate
                self.rule_errors = []
                chains = correlate(self._events, rule_errors=self.rule_errors)
            except Exception:
                logger.warning("Correlation failed", exc_info=True)

        if not self._stop_event.is_set():
            self.finished.emit(iocs, chains, metadata)
        else:
            # Stopped: say so, or the window waits on "Stopping..." for good
            # (Gemini audit 4, GEM4-29).
            self.stopped.emit()

    def request_stop(self) -> None:
        """Signal the analysis worker to abort."""
        self._stop_event.set()
