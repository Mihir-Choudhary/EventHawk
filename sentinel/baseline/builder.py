"""
Baseline build orchestrator (Phase 0).

Coordinates:
  0.1  Parser (via sentinel.analysis.parser)
  0.2  Stability validation
  0.3  Sigma pre-tagging
  0.4  Normalization
  0.5  Frequency model construction
  0.6  Ancestry trie construction
  0.7  Fuse filter construction
  0.8  Artifact persistence

Progress is reported via an optional callback: progress_cb(step: str, pct: float)
where pct is 0.0–1.0.
"""
from __future__ import annotations

import logging
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from sentinel.analysis.normalizer import normalize_cmdline, normalize_procname
from sentinel.baseline.freq_model import build_freq_model, build_process_distribution
from sentinel.baseline.fuse_store import FuseStore
from sentinel.baseline.persistence import save_artifacts
from sentinel.baseline.stability import (
    ABORT_THRESHOLD,
    WARN_THRESHOLD,
    baseline_stability,
)
from sentinel.baseline.trie import AncestryTrie
from sentinel.models import BaselineMeta, NormalizedEvent, RawEvent, TierBoundaries

logger = logging.getLogger(__name__)

_MAX_ANCESTRY_DEPTH = 5


def build_baseline(
    evtx_paths: list[Path],
    output_dir: Path,
    sigma_rules_dir: Path | None = None,
    progress_cb: Callable[[str, float], None] | None = None,
    config_path: Path | None = None,
) -> BaselineMeta:
    """
    Full Phase 0 pipeline.

    Args:
        evtx_paths:     List of .evtx files to parse as baseline.
        output_dir:     Where to write all artifact files.
        sigma_rules_dir: Optional path to Sigma rules directory for pre-tagging.
        progress_cb:    Optional callback (step_name, 0.0–1.0).

    Returns:
        BaselineMeta describing the built baseline.

    Raises:
        ValueError: if stability is below ABORT_THRESHOLD.
    """
    def _cb(step: str, pct: float) -> None:
        if progress_cb:
            progress_cb(step, pct)
        logger.debug("build_baseline [%.0f%%] %s", pct * 100, step)

    # ── 0.1  Parse ────────────────────────────────────────────────────────────
    # The Sigma rules load before any parsing: a missing pySigma or rules
    # folder is reported at once, not after the whole parse.
    tagger = None
    if sigma_rules_dir:
        if not sigma_rules_dir.exists():
            raise FileNotFoundError(f"Sigma rules folder not found: {sigma_rules_dir}")
        from sentinel.analysis.sigma_tagger import SigmaTagger
        _cb("Loading Sigma rules", 0.0)
        tagger = SigmaTagger(sigma_rules_dir)          # SigmaUnavailable: not skipped silently

    # F11/S5: Hash input files before parsing for forensic chain-of-custody
    _cb("Hashing input EVTX files", 0.0)
    from sentinel.analysis.parser import hash_evtx_files, parse_evtx_files
    input_file_hashes = hash_evtx_files(evtx_paths)
    logger.info("Baseline input file hashes: %s", input_file_hashes)

    _cb("Parsing EVTX files", 0.02)
    # Per-file progress, which is also where a stop request is honoured
    # (Gemini audit 12-02: parsing is most of a build).
    raw_events: list[RawEvent] = parse_evtx_files(
        evtx_paths, progress_cb=lambda step, pct: _cb(step, 0.02 + 0.03 * pct))
    logger.info("Parsed %d raw events from %d files", len(raw_events), len(evtx_paths))
    if not raw_events:
        # Run diagnostic to give the user a meaningful error message
        from sentinel.analysis.parser import diagnose_evtx_files
        diag = diagnose_evtx_files(evtx_paths)
        top_ids = diag.get("top_event_ids", [])
        top_str = ", ".join(f"EID {eid}×{cnt}" for eid, cnt in top_ids[:8]) or "none"
        raise ValueError(
            f"No process-creation events found (Event IDs 4688/1) in the provided EVTX files.\n\n"
            f"Top event IDs in your files: {top_str}\n\n"
            f"Sentinel requires Security.evtx (Event ID 4688) or Sysmon.evtx (Event ID 1).\n"
            f"Application.evtx, System.evtx, and other logs are not supported."
        )

    # ── 0.2  Stability validation ──────────────────────────────────────────────
    _cb("Validating baseline stability", 0.05)
    # The config's thresholds and cap (Gemini audit 10-10: fixed 0.3 / 0.6).
    from sentinel.config import load_config
    cfg = load_config(config_path)
    stability = baseline_stability(raw_events, normalize_fn=normalize_cmdline,
                                   abort_threshold=cfg.stability_abort, warn_threshold=cfg.stability_warn)
    if stability < cfg.stability_abort:
        raise ValueError(
            f"Baseline stability {stability:.2f} is below abort threshold "
            f"{cfg.stability_abort}. Baseline is too short or potentially compromised."
        )

    # ── 0.3  Sigma pre-tagging ────────────────────────────────────────────────
    _cb("Sigma pre-tagging", 0.10)
    if tagger is not None:
        for ev in raw_events:
            ev.attck_tags = tagger.tag(ev)
        logger.info("%s", tagger.summary())
        _cb(tagger.summary(), 0.12)
    else:
        logger.info("No Sigma rules directory provided; skipping pre-tagging")

    # ── 0.4  Normalization ────────────────────────────────────────────────────
    # Filter to process-create events only before building models.
    # Terminate/access events (4689, 5, 8, 10) have no cmdline or parent info;
    # including them pollutes the freq model with empty-parent entries that
    # suppress alerts for processes launched without a resolvable lineage.
    _cb("Normalizing events", 0.15)
    normalized: list[NormalizedEvent] = _normalize_all(raw_events)

    # ── 0.5  Frequency model ──────────────────────────────────────────────────
    _cb("Building frequency model", 0.40)
    freq_model = build_freq_model(normalized)

    # ── 0.6  Ancestry trie ────────────────────────────────────────────────────
    _cb("Building ancestry trie", 0.60)
    trie = _build_trie(normalized)

    # ── 0.7  Fuse filter ──────────────────────────────────────────────────────
    _cb("Building fuse filter", 0.75)
    fuse = FuseStore()
    fuse.build(normalized)

    # ── Tier calibration (score baseline events, compute percentiles) ──────────
    _cb("Calibrating tier boundaries", 0.85)
    tier_boundaries = _calibrate_tiers(normalized, freq_model, trie, cfg)

    # ── Process distribution for JSD ─────────────────────────────────────────
    process_dist = build_process_distribution(freq_model)

    # ── Timestamps ────────────────────────────────────────────────────────────
    timestamps = sorted(ev.raw.timestamp for ev in normalized)
    start_ts = timestamps[0].isoformat() if timestamps else ""
    end_ts = timestamps[-1].isoformat() if timestamps else ""

    meta = BaselineMeta(
        host=_dominant_host(raw_events),
        start_ts=start_ts,
        end_ts=end_ts,
        stability_score=round(stability, 4),
        event_count=len(normalized),
        build_ts=datetime.now(timezone.utc).isoformat(),
        tier_boundaries={
            "suppress_max":  round(tier_boundaries.suppress_max, 2),
            "aggregate_max": round(tier_boundaries.aggregate_max, 2),
            "highlight_max": round(tier_boundaries.highlight_max, 2),
        },
        baseline_process_dist=process_dist,
        input_file_hashes=input_file_hashes,
    )

    # ── 0.8  Persist ──────────────────────────────────────────────────────────
    _cb("Saving artifacts", 0.90)
    save_artifacts(output_dir, meta, freq_model, trie, fuse, normalized)
    _cb("Done", 1.0)

    logger.info(
        "Baseline build complete. %d events, stability=%.2f, tiers=%s",
        len(normalized), stability, meta.tier_boundaries,
    )
    return meta


# ── Helpers ───────────────────────────────────────────────────────────────────

def _normalize_all(raw_events: list[RawEvent]) -> list[NormalizedEvent]:
    """Normalize the process-create events, resolving lineage exactly as
    analysis does (engine.run_analysis).

    The baseline used to store [proc, parent] only, while analysis rebuilds
    up to five levels with the lineage tracker -- so a boot process scored as
    a one-third ancestry miss against its own baseline (lsass > wininit > smss
    matched 2 of 3).  Feeding every event (terminations too) in time order to
    the same tracker makes both phases build the same chains.
    """
    from sentinel.analysis.lineage import PerHostLineageTracker

    tracker = PerHostLineageTracker()
    normalized = []
    for ev in sorted(raw_events, key=lambda e: e.timestamp):
        resolved_parent = tracker.process_event(ev)
        if ev.event_id not in (4688, 1):
            continue
        proc_norm = normalize_procname(ev.process_name)
        # As the scorer names it: a spoofed parent (PPID_MISMATCH) is not
        # recorded as a real lineage in the baseline (VAL4-11).
        from sentinel.analysis.engine import scored_parent
        parent_norm = scored_parent(resolved_parent, ev)
        cmdline_norm = normalize_cmdline(ev.cmdline)
        chain = tracker.get_ancestry_chain(ev, proc_norm, parent_norm)
        normalized.append(NormalizedEvent(
            raw=ev,
            proc_norm=proc_norm,
            parent_norm=parent_norm,
            cmdline_norm=cmdline_norm,
            ancestry_chain=chain,
        ))
    return normalized


def _build_trie(normalized: list[NormalizedEvent]) -> AncestryTrie:
    trie = AncestryTrie()
    for ev in normalized:
        chain = ev.ancestry_chain[:_MAX_ANCESTRY_DEPTH]
        if chain:
            trie.insert(chain)
    return trie


def _calibrate_tiers(
    normalized: list[NormalizedEvent],
    freq_model,
    trie: AncestryTrie,
    cfg=None,
) -> TierBoundaries:
    from sentinel.analysis.scorer import composite_score, trie_depth_score
    from sentinel.baseline.freq_model import surprisal_cmdline, surprisal_lineage

    scores = []
    for ev in normalized:
        _ms = cfg.max_surprisal if cfg is not None else 20.0
        s_cmd = surprisal_cmdline(freq_model, ev.proc_norm, ev.cmdline_norm, max_s=_ms)
        s_lin = surprisal_lineage(freq_model, ev.proc_norm, ev.parent_norm, max_s=_ms)
        depth, scored_len = trie.query_scored(ev.ancestry_chain)
        t_score = trie_depth_score(depth, scored_len)  # B17: use shared formula
        score = composite_score(s_cmd, s_lin, t_score, 0.0, 0.0, cfg=cfg)
        scores.append(score)

    if not scores:
        return TierBoundaries()

    arr = sorted(scores)
    n = len(arr)

    def _pct(p: float) -> float:
        idx = min(int(n * p), n - 1)
        return arr[idx]

    return TierBoundaries(
        suppress_max=_pct(0.90),
        aggregate_max=_pct(0.97),
        highlight_max=_pct(0.998),
    )


def _dominant_host(events: list) -> str:
    """The host of the process creations (10-04: all events counted, so a
    log of another host's exits could name the baseline); a baseline whose
    creations come from more than one host is reported -- a baseline
    describes one computer."""
    evs = [getattr(e, "raw", e) for e in events]
    created = [e for e in evs if e.event_id in (4688, 1)] or evs
    if not created:
        return ""
    c: Counter = Counter(e.host for e in created)
    if len(c) > 1:
        logger.warning("Baseline holds process creations of %d hosts (%s); a baseline should describe "
                       "one computer", len(c), ", ".join(f"{h or '(blank)'}: {n}" for h, n in c.most_common()))
    return c.most_common(1)[0][0]
