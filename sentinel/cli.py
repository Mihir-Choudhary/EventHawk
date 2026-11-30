"""
Sentinel CLI — standalone command-line interface.

Usage:
  python -m sentinel.cli build  --evtx <folder> --output <dir> [--sigma <dir>]
  python -m sentinel.cli analyze --evtx <files...> --baseline <dir> [--report <file>]
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
from sentinel.analysis.sigma_tagger import SigmaUnavailable  # noqa: E402  (no pySigma import)

logger = logging.getLogger("sentinel.cli")


def _cmd_build(args: argparse.Namespace) -> int:
    from sentinel.analysis.parser import find_relevant_evtx_files
    from sentinel.baseline.builder import build_baseline
    import os

    evtx_dir = Path(args.evtx).resolve()
    output_dir = Path(args.output).resolve()
    sigma_dir = Path(args.sigma).resolve() if args.sigma else None

    # S2: Validate paths before use
    if not evtx_dir.exists():
        logger.error("EVTX folder does not exist: %s", evtx_dir)
        return 1
    if not evtx_dir.is_dir():
        logger.error("EVTX path is not a directory: %s", evtx_dir)
        return 1
    if sigma_dir and not sigma_dir.exists():
        logger.error("Sigma rules directory does not exist: %s", sigma_dir)
        return 1

    # S1: Warn if no explicit artifact key is configured
    if not os.environ.get("SENTINEL_ARTIFACT_KEY"):
        # What persistence._artifact_key does (Codex audit A3-05: this said
        # "path-derived key", the scheme it replaced).
        logger.warning(
            "SENTINEL_ARTIFACT_KEY env var not set. The artifact checksums are keyed with "
            "this analyst's own secret (kept in the user profile, %LOCALAPPDATA%\\EventHawk) "
            "and the baseline folder's path: loading needs the same profile. Set "
            "SENTINEL_ARTIFACT_KEY to a shared hexadecimal key (16 bytes or more) to build "
            "and load across profiles or machines."
        )

    def _cb(step: str, pct: float) -> None:
        bar = "#" * int(pct * 30)
        print(f"\r[{bar:<30}] {int(pct*100):3d}%  {step:<40}", end="", flush=True)

    logger.info("Scanning %s for relevant EVTX files ...", evtx_dir)
    evtx_paths = find_relevant_evtx_files(evtx_dir, progress_cb=_cb)
    print()
    if not evtx_paths:
        logger.error(
            "No EVTX files containing process-creation events (EID 4688/1) found in: %s\n"
            "Sentinel requires Security.evtx (EID 4688) or Sysmon.evtx (EID 1).",
            evtx_dir,
        )
        return 1

    logger.info("Found %d relevant EVTX file(s) — building baseline ...", len(evtx_paths))

    try:
        meta = build_baseline(evtx_paths, output_dir, sigma_dir, progress_cb=_cb,
                              config_path=Path(args.config) if getattr(args, "config", None) else None)
        print()
        logger.info(
            "Baseline built: %d events, stability=%.2f, output=%s",
            meta.event_count, meta.stability_score, output_dir,
        )
        return 0
    except SigmaUnavailable as exc:
        print()
        logger.error("Build failed: %s", exc)
        return 1
    except ValueError as exc:
        print()
        logger.error("Build failed: %s", exc)
        return 1


def _cmd_analyze(args: argparse.Namespace) -> int:
    from sentinel.analysis.engine import run_analysis
    from sentinel.baseline.persistence import artifacts_exist, load_artifacts
    from sentinel.report.generator import generate_report

    baseline_dir = Path(args.baseline).resolve()
    # S2: Validate baseline dir
    if not baseline_dir.exists() or not baseline_dir.is_dir():
        logger.error("Baseline directory does not exist: %s", baseline_dir)
        return 1
    if not artifacts_exist(baseline_dir):
        logger.error("Baseline artifacts not found in: %s", baseline_dir)
        return 1

    sigma_dir = Path(args.sigma).resolve() if args.sigma else None
    if sigma_dir and not sigma_dir.exists():
        logger.error("Sigma rules directory does not exist: %s", sigma_dir)
        return 1

    def _cb(step: str, pct: float) -> None:
        bar = "#" * int(pct * 30)
        print(f"\r[{bar:<30}] {int(pct*100):3d}%  {step:<40}", end="", flush=True)

    # Folders and files, any mix: every folder is scanned (Gemini audit 10-08:
    # only a single folder argument was, so "--evtx A B" read nothing).
    raw_evtx = [Path(f) for f in args.evtx]
    missing = [p for p in raw_evtx if not p.exists()]
    if missing:
        for p in missing:
            logger.error("File not found: %s", p)
        return 1
    from sentinel.analysis import parser as _sp
    target_paths = []
    for p in raw_evtx:
        if p.is_dir():
            logger.info("Scanning %s for relevant EVTX files ...", p)
            found = _sp.find_relevant_evtx_files(p, progress_cb=_cb)
            print()
            if not found:
                logger.error("No EVTX files containing process-creation events found in: %s", p)
                return 1
            logger.info("Found %d relevant file(s) in %s", len(found), p)
            target_paths.extend(found)
        else:
            target_paths.append(p)

    try:
        scored, metrics = run_analysis(target_paths, baseline_dir, sigma_dir, progress_cb=_cb,
                                       config_path=Path(args.config) if getattr(args, "config", None) else None)
    except SigmaUnavailable as exc:
        print()
        logger.error("Analysis failed: %s", exc)
        return 1
    except ValueError as exc:                 # e.g. an invalid --config (as build does)
        print()
        logger.error("Analysis failed: %s", exc)
        return 1
    print()

    # Nothing could be read: no report.  An empty one read as "nothing found"
    # (Gemini audit 4, GEM4-78); the failures are named and the run fails.
    failed = metrics.get("failed_files") or []
    if failed and not metrics.get("events_scored", 0) and not metrics.get("events_raw_total", 0):
        for path, why in failed:
            logger.error("Could not read %s: %s", path, why)
        logger.error("No input could be read: no report was written")
        return 1

    # Load meta for report
    meta, _, _, _ = load_artifacts(baseline_dir)

    report_path = Path(args.report) if args.report else None
    if report_path is not None and report_path.suffix.lower() == ".csv":
        # A .csv report was written as JSON (Gemini audit 4, GEM4-22).
        from sentinel.report.generator import generate_csv_report
        generate_csv_report(scored, metrics, meta, report_path)
        report = generate_report(scored, metrics, meta, None)
    else:
        report = generate_report(scored, metrics, meta, report_path)

    t4 = metrics.get("tier4_critical", 0)
    t3 = metrics.get("tier3_highlight", 0)
    print(f"\n{'='*60}")
    print(f"  Events scored:    {metrics.get('events_scored', 0)}")
    print(f"  Suppressed (T1):  {metrics.get('tier1_suppressed', 0)} "
          f"({metrics.get('suppression_rate_pct', 0):.1f}%)")
    print(f"  Aggregate (T2):   {metrics.get('tier2_aggregate', 0)}")
    print(f"  Edge cases (T3):  {t3}")
    print(f"  Critical (T4):    {t4}")
    if metrics.get("sigma"):
        print(f"  {metrics['sigma']['summary']}")
    print(f"{'='*60}")

    if t4 > 0:
        print(f"\n*** {t4} CRITICAL ALERT(S) DETECTED ***")
        for section in report["critical_alerts"]:
            print(f"\n  [{section['technique']}]  {section['event_count']} event(s)")
            for ev in section["events"][:3]:
                print(f"    {ev['timestamp']}  {ev['process']} <- {ev['parent']}")
                print(f"    Score={ev['score']}  {ev['justification']}")

    if report_path:
        print(f"\nFull JSON report saved to: {report_path}")

    # Not a success when evidence was not read or nothing was scored (10-08).
    failed = metrics.get("failed_files") or []
    for path, why in failed:
        logger.error("Could not read %s: %s", path, why)
    if failed:
        logger.error("%d file(s) could not be read: the analysis is incomplete", len(failed))
        return 1
    if not metrics.get("events_scored", 0):
        logger.error("No process-creation events were scored")
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Sentinel Baseline Engine — deterministic EVTX differential analysis",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # build sub-command
    bp = sub.add_parser("build", help="Build a baseline from clean EVTX files")
    bp.add_argument("--evtx", required=True, help="Folder containing baseline .evtx files")
    bp.add_argument("--output", required=True, help="Output directory for artifacts")
    bp.add_argument("--sigma", default=None, help="Optional Sigma rules directory")
    bp.add_argument("--config", default=None, help="Optional SentinelConfig JSON file")

    # analyze sub-command
    ap = sub.add_parser("analyze", help="Analyze target EVTX files against a baseline")
    ap.add_argument("--evtx", required=True, nargs="+", help="Target .evtx files")
    ap.add_argument("--baseline", required=True, help="Baseline artifacts directory")
    ap.add_argument("--sigma", default=None, help="Optional Sigma rules directory")
    ap.add_argument("--report", default=None, help="Output JSON report file path")
    ap.add_argument("--config", default=None, help="Optional SentinelConfig JSON file")

    args = parser.parse_args()

    if args.command == "build":
        return _cmd_build(args)
    elif args.command == "analyze":
        return _cmd_analyze(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
