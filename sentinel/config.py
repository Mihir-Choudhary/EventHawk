"""
Sentinel global configuration.

All numeric knobs that drive detection sensitivity are collected here so they
can be tuned via a JSON file rather than requiring code changes.

Usage:
    from sentinel.config import SentinelConfig, load_config

    # Default (all baseline values):
    cfg = SentinelConfig()

    # From a JSON file:
    cfg = load_config(Path("my_sentinel_config.json"))
"""
from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class SentinelConfig:
    """All tunable parameters for Sentinel detection and scoring."""

    # ── Surprisal caps ────────────────────────────────────────────────────────
    max_surprisal: float = 20.0
    """Bits of surprisal above which cmdline/lineage scores are capped."""

    # ── Composite score weights (must sum to 1.0) ─────────────────────────────
    weight_cmdline: float = 0.35
    """Weight for command-line surprisal in the composite score."""
    weight_lineage: float = 0.25
    """Weight for parent-lineage surprisal in the composite score."""
    weight_trie: float = 0.25
    """Weight for ancestry-trie depth mismatch in the composite score."""
    weight_ppid: float = 0.15
    """Weight for PPID mismatch (spoofing) signal in the composite score."""

    # ── Bonus signal weights ──────────────────────────────────────────────────
    drift_bonus_weight: float = 0.10
    """Multiplicative host-drift bonus: raw_score × drift_jsd × this weight."""
    hash_bonus_weight: float = 0.10
    """Additive image-hash-mismatch bonus: 0–1 × this weight."""

    # ── Host drift monitor ────────────────────────────────────────────────────
    drift_window_minutes: int = 30
    """Rolling window size (in minutes) for the HostDriftMonitor."""
    drift_mild_threshold: float = 0.15
    """JSD above which drift is labeled 'mild'."""
    drift_significant_threshold: float = 0.35
    """JSD above which drift is labeled 'significant'."""

    # ── Baseline stability gate ───────────────────────────────────────────────
    stability_abort: float = 0.3
    """Baseline stability below this aborts the build."""
    stability_warn: float = 0.6
    """Baseline stability below this triggers a warning."""

    def validate(self) -> None:
        # Every number finite, every weight within 0..1: only the sum was
        # checked, so a "NaN" weight (its sum is never "off") or -100 / 100.5
        # weights that still sum to 1 were accepted, and produced critical or
        # negative scores on the 0-100 scale (Codex audit A3-04).
        import math
        for name, val in asdict(self).items():
            if isinstance(val, float) and not math.isfinite(val):
                raise ValueError(f"Config value {name} must be a finite number (got {val!r}).")
        for name in ("weight_cmdline", "weight_lineage", "weight_trie", "weight_ppid",
                     "drift_bonus_weight", "hash_bonus_weight"):
            val = getattr(self, name)
            if not 0.0 <= val <= 1.0:
                raise ValueError(f"Scoring weight {name} must be between 0 and 1 (got {val!r}).")
        # A zero or negative surprisal cap made every score <= 0, so all 511
        # real process creations went to Tier 1 with exit 0 (Codex audit 4,
        # C7-01); the other bounds are checked the same way.
        if not self.max_surprisal > 0:
            raise ValueError(f"max_surprisal must be a positive number (got {self.max_surprisal!r}).")
        if not self.drift_window_minutes > 0:
            raise ValueError(f"drift_window_minutes must be positive (got {self.drift_window_minutes!r}).")
        for name in ("drift_mild_threshold", "drift_significant_threshold", "stability_abort", "stability_warn"):
            val = getattr(self, name)
            if not 0.0 <= val <= 1.0:
                raise ValueError(f"{name} must be between 0 and 1 (got {val!r}).")
        if self.drift_mild_threshold > self.drift_significant_threshold:
            raise ValueError("drift_mild_threshold must not be above drift_significant_threshold.")
        if self.stability_abort > self.stability_warn:
            raise ValueError("stability_abort must not be above stability_warn.")
        weight_sum = self.weight_cmdline + self.weight_lineage + self.weight_trie + self.weight_ppid
        if abs(weight_sum - 1.0) > 1e-6:
            raise ValueError(
                f"Scoring weights must sum to 1.0 (got {weight_sum:.4f}). "
                "Adjust weight_cmdline, weight_lineage, weight_trie, weight_ppid."
            )


def load_config(path: Path | None = None) -> SentinelConfig:
    """Load a SentinelConfig from a JSON file, or return defaults if path is None.

    Unknown keys in the JSON are ignored (forward-compatible).
    Invalid values raise ValueError after loading.
    """
    if path is None:
        return SentinelConfig()

    try:
        with open(path, encoding="utf-8") as fh:
            data: dict = json.load(fh)
    except FileNotFoundError:
        logger.warning("Config file not found: %s — using defaults", path)
        return SentinelConfig()
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in config file {path}: {exc}") from exc

    cfg = SentinelConfig()
    defaults = asdict(cfg)
    for key, val in data.items():
        if key in defaults:
            # Invalid values raise, as this function says: a wrong type was
            # only warned about and the default used; JSON true was taken as
            # 1 / 1.0; 2.5 for a whole number became 2 (Gemini audit 4
            # validation, VAL4-07).
            want = type(defaults[key])
            ok = ((want is bool and isinstance(val, bool))
                  or (want is int and isinstance(val, int) and not isinstance(val, bool))
                  or (want is float and isinstance(val, (int, float)) and not isinstance(val, bool))
                  or (want is str and isinstance(val, str)))
            if want is int and isinstance(val, float) and val.is_integer():
                val, ok = int(val), True
            if not ok:
                raise ValueError(f"Config key '{key}' in {path} must be {want.__name__} (got {val!r}).")
            setattr(cfg, key, want(val))
        else:
            logger.debug("Unknown config key ignored: %s", key)

    cfg.validate()
    logger.info("Loaded Sentinel config from %s", path)
    return cfg


def save_default_config(path: Path) -> None:
    """Write a default config JSON to path for user customization."""
    cfg = SentinelConfig()
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(asdict(cfg), fh, indent=2)
    logger.info("Default Sentinel config written to %s", path)
