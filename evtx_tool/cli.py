"""
CLI entry point for EventHawk v2.0.

Commands:
  parse       - Parse EVTX files with profiles/filters + analysis pipeline
  diff        - Compare baseline vs incident EVTX sets
  profiles    - Manage DFIR profiles (list/show/create/delete/import/export)
  benchmark   - Benchmark parsing speed
  interactive - Interactive wizard

New flags on parse:
  --attack / --no-attack     MITRE ATT&CK tagging (default: ON)
  --ioc                      Extract IOCs after parsing
  --correlate                Run attack-chain correlation engine
  --timeline-anchor TEXT     Set pivot time for timeline investigation
  --timeline-before INT      Minutes before anchor (default 5)
  --timeline-after  INT      Minutes after anchor  (default 30)
"""

from __future__ import annotations

import logging
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

def _BY_TIMESTAMP(ev):
    """Sort key: the event's instant (text order put "+05:30" after a later
    "Z" time; a None time raised TypeError: Gemini audit 4, GEM4-122)."""
    from evtx_tool.core.time_window import ts_sort_key
    return ts_sort_key(ev.get("timestamp"))

import click
from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.markup import escape as _escape

import io
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

_PKG_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)

from evtx_tool.core.engine import ProcessingEngine
from evtx_tool.core.filters import empty_filter, load_filter, save_filter, filter_from_dict
from evtx_tool.core.parser import get_backend
from evtx_tool.output.exporters import export, EXPORT_FORMATS
from evtx_tool.profiles.manager import ProfileManager
from evtx_tool.tui import EVTXParserTUI

console = Console(legacy_windows=False, emoji=False)


# ── Logging ───────────────────────────────────────────────────────────────────

def _setup_logging(verbose: bool) -> None:
    # A read-only working folder: the per-user folder, else console only
    # (Gemini audit 11-05: it crashed).
    # The per-user folder first: run from an evidence folder, the log went
    # into it as ./evtx_tool_logs (Gemini audit 4, GEM4-24).
    handlers = []
    for log_dir in (Path(os.environ.get("LOCALAPPDATA", "")) / "EventHawk" / "logs"
                    if os.environ.get("LOCALAPPDATA") else None,
                    Path("evtx_tool_logs")):
        if log_dir is None:
            continue
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            handlers = [logging.FileHandler(log_dir / "evtx_parser.log", encoding="utf-8")]
            break
        except OSError:
            continue
    if verbose:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers, force=True,
    )


# ── File collection ───────────────────────────────────────────────────────────

def _collect_evtx_files(paths: list[str], recursive: bool = True) -> list[str]:
    files: list[str] = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            pattern = "**/*.evtx" if recursive else "*.evtx"
            files.extend(sorted(str(f) for f in path.glob(pattern)))
        elif path.is_file() and path.suffix.lower() == ".evtx":
            files.append(str(path))
        elif "*" in p or "?" in p:
            import glob as _glob
            matches = sorted(_glob.glob(p, recursive=recursive))
            # Only regular .evtx files are event logs: a text file or a folder
            # matched by the wildcard must not reach the engine (Gemini 1-04).
            logs = [m for m in matches
                    if os.path.isfile(m) and m.lower().endswith(".evtx")]
            files.extend(logs)
            if not matches:
                console.print(f"[yellow]Warning: {_escape(str(p))} matched nothing[/yellow]")
            elif len(logs) < len(matches):
                console.print(
                    f"[yellow]Warning: {_escape(str(p))}: {len(matches) - len(logs)} match(es) "
                    f"skipped (not .evtx files)[/yellow]")
        else:
            console.print(f"[yellow]Warning: {_escape(str(p))} not found or not an EVTX file[/yellow]")
    # One physical file once: a path written in another case, or reached
    # through a junction or symlink, was parsed twice and every count doubled
    # (Gemini audit 4, GEM4-26; the GUI's C1-M01 / GEM4-02).
    def _key(f):
        try:
            return os.path.normcase(os.path.realpath(f))
        except (OSError, ValueError):
            return os.path.normcase(os.path.abspath(f))
    seen: set[str] = set()
    result: list[str] = []
    for f in files:
        k = _key(f)
        if k not in seen:
            seen.add(k)
            result.append(f)
    return result


# ── Filter builder ────────────────────────────────────────────────────────────

def _cli_dt(value: str, what: str):
    """An aware UTC datetime from an ISO 8601 date/time: 'Z' or an offset is
    converted to UTC (it was stripped, choosing the wrong interval: Codex
    DOC-2); no offset means UTC."""
    s = str(value).strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        raise click.BadParameter(f"Cannot read {what} '{value}'. Use e.g. 2026-02-21T14:30:00, "
                                 "optionally with Z or an offset such as +02:00.")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _cli_bound(value: str, what: str) -> str:
    """A --date-from / --date-to bound as whole-second UTC text.  The date filter
    compares whole seconds, so a fraction would be silently dropped: refuse it."""
    dt = _cli_dt(value, what)
    if dt.microsecond:
        raise click.BadParameter(f"{what} '{value}' has a fraction of a second; the date filter compares "
                                 "whole seconds. Give whole seconds.")
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def _build_filter(
    event_id, level, date_from, date_to,
    user, computer, source, search, search_mode,
    exclude_id, filter_file,
) -> dict:
    fc = load_filter(filter_file) if filter_file else empty_filter()

    neg: list[int] = []
    if event_id:
        ids: list[int] = []
        for spec in ",".join(event_id).split(","):
            spec = spec.strip()
            if spec.startswith("!") and spec[1:].strip().isdigit():
                # "-e !4624": an exclusion, as in the GUI's Event ID box
                # (Gemini audit 11-12: it was skipped, and with nothing left
                # every event matched).
                neg.append(int(spec[1:].strip()))
                continue
            if "-" in spec and spec.count("-") == 1 and not spec.startswith("-"):
                lo, hi = spec.split("-", 1)
                try:
                    lo_i, hi_i = int(lo), int(hi)
                except ValueError:
                    raise click.BadParameter(f"'{spec}' is not a range of Event IDs",
                                             param_hint="--event-id")
                if hi_i < lo_i:
                    # An empty range left no Event ID restriction at all:
                    # every event matched (Gemini audit 3-04).
                    raise click.BadParameter(
                        f"'{spec}' is written high-to-low; did you mean {hi_i}-{lo_i}?",
                        param_hint="--event-id")
                ids.extend(range(lo_i, hi_i + 1))
            elif spec.isdigit():
                ids.append(int(spec))
            elif spec:
                # BUG 27 fix: warn on unrecognised event-ID specs instead of silently dropping
                click.echo(f"Warning: unrecognised event-ID spec '{spec}' — skipped", err=True)
        if ids:
            fc["event_ids"] = ids
            # --event-id REPLACES a saved filter's Event IDs.  Keeping the
            # preset's expression too made an event need both: 0 matched
            # (Gemini audit 3-09).
            fc["event_id_expr"] = ""
            fc["event_id_exclude"] = False
        elif not neg:
            raise click.BadParameter("no valid Event ID in " + ", ".join(event_id)
                                     + " -- nothing would be filtered", param_hint="--event-id")

    if exclude_id:
        # Ranges too, as for --event-id (a range excluded nothing: Codex DOC-3).
        excl: list[int] = []
        for spec in ",".join(exclude_id).split(","):
            spec = spec.strip()
            if "-" in spec:
                lo, hi = spec.split("-", 1)
                try:
                    lo_i, hi_i = int(lo), int(hi)
                except ValueError:
                    click.echo(f"Warning: unrecognised event-ID spec '{spec}' — skipped", err=True)
                    continue
                if hi_i < lo_i:
                    raise click.BadParameter(
                        f"'{spec}' is written high-to-low; did you mean {hi_i}-{lo_i}?",
                        param_hint="--exclude-id")
                excl.extend(range(lo_i, hi_i + 1))
            elif spec.isdigit():
                excl.append(int(spec))
            elif spec:
                click.echo(f"Warning: unrecognised event-ID spec '{spec}' — skipped", err=True)
        neg.extend(excl)
    if neg:
        # Added to the saved filter's exclusions, never replacing them (11-12).
        fc["exclude_event_ids"] = list(dict.fromkeys(list(fc.get("exclude_event_ids") or []) + neg))

    level_map = {
        "critical": [1], "error": [2], "warning": [3], "warn": [3],
        # Information is level 0 and level 4, as in Event Viewer; a number
        # (--level 4) is that level exactly.
        "information": [0, 4], "info": [0, 4], "verbose": [5], "logalways": [0],
    }
    # Audit Success / Failure are Keywords bits, matched by name.
    audit_map = {"audit success": "Audit Success", "auditsuccess": "Audit Success",
                 "audit failure": "Audit Failure", "auditfailure": "Audit Failure"}
    if level:
        levels: list = []
        for lvl in level.lower().split(","):
            lvl = lvl.strip()
            if not lvl:
                continue
            if lvl in level_map:
                levels.extend(level_map[lvl])
            elif lvl in audit_map:
                levels.append(audit_map[lvl])
            elif lvl.isdigit():
                levels.append(int(lvl))
            else:
                # An unknown word was dropped; with nothing left, no level
                # filter was set and EVERY level matched (Gemini 3-09 / 11-04).
                raise click.BadParameter(
                    f"unknown level '{lvl}' (use critical, error, warning, information, "
                    f"verbose, logalways, audit success, audit failure or a number)",
                    param_hint="--level")
        if levels:
            fc["levels"] = list(dict.fromkeys(levels))

    if date_from or date_to:
        _to_range_mode(fc)
    if date_from: fc["date_from"] = _cli_bound(date_from, "--date-from")
    if date_to:   fc["date_to"]   = _cli_bound(date_to, "--date-to")
    if date_from or date_to:
        # A start after the end matched nothing and exited 0 as "0 events
        # matched" (Gemini audit 4, GEM4-86): refused, as a high-to-low ID range.
        from evtx_tool.core.time_window import parse_event_ts
        lo, hi = parse_event_ts(fc.get("date_from") or ""), parse_event_ts(fc.get("date_to") or "")
        if lo is not None and hi is not None and lo > hi:
            raise click.BadParameter(
                f"the start ({fc['date_from']}) is after the end ({fc['date_to']})",
                param_hint="--date-from / --date-to")
    if user:      fc["users"]     = list(user)
    if computer:  fc["computers"] = list(computer)
    if source:    fc["sources"]   = list(source)
    if search:
        fc["text_search"] = list(search)
        fc["search_mode"] = search_mode.upper()
    return fc


def _to_range_mode(fc: dict) -> dict:
    """A saved GUI filter's date mode, as plain from / to bounds, before the
    command line's own bounds join it.  A date-only filter kept its flag, so
    the CLI's --date-from / --timeline-anchor times were cut to whole days and
    every event of those days leaked in (Gemini audit 4, GEM4-25).  A
    time-of-day or "separately" filter cannot be combined exactly with
    command-line times: refused."""
    from evtx_tool.core.filters import _date_mode
    mode = _date_mode(fc)
    if mode in ("time_only", "separate"):
        raise click.UsageError(
            "the filter file filters by time of day (or date and time separately); it cannot be combined "
            "with --date-from / --date-to / --timeline-anchor. Remove one of them.")
    if mode == "date_only":
        if fc.get("date_from"):
            fc["date_from"] = str(fc["date_from"])[:10] + "T00:00:00.000000Z"
        if fc.get("date_to"):
            fc["date_to"] = str(fc["date_to"])[:10] + "T23:59:59.999999Z"
    for k in ("date_enabled", "time_enabled", "separately_enabled", "specific_day_enabled"):
        fc.pop(k, None)
    return fc


def _intersect_window(fc: dict, anchor_bounds, user_from, user_to) -> dict:
    """fc's dates = the anchor's window within --date-from/--date-to and the
    saved filter's dates (latest start, earliest end); an empty result is an
    error, never a silent "everything"."""
    from evtx_tool.core.time_window import parse_event_ts
    _to_range_mode(fc)
    starts = [anchor_bounds[0]] + ([_cli_bound(user_from, "--date-from")] if user_from else []) \
        + ([fc["date_from"]] if fc.get("date_from") else [])
    ends = [anchor_bounds[1]] + ([_cli_bound(user_to, "--date-to")] if user_to else []) \
        + ([fc["date_to"]] if fc.get("date_to") else [])
    key = lambda v: parse_event_ts(v) or parse_event_ts(str(v) + "Z")      # noqa: E731
    lo = max(starts, key=key)
    hi = min(ends, key=key)
    if key(lo) and key(hi) and key(lo) > key(hi):
        raise click.UsageError(f"the timeline window and the date range do not overlap ({lo} > {hi})")
    fc["date_from"], fc["date_to"] = lo, hi
    return fc


def _resolve_timeline(anchor: str, before_mins: int, after_mins: int) -> tuple[str, str]:
    """Parse anchor timestamp + window into ISO date_from / date_to."""
    # Offsets are converted to UTC (they were rejected: Codex DOC-2).
    dt = _cli_dt(anchor, "timeline anchor")
    date_from = (dt - timedelta(minutes=before_mins)).strftime("%Y-%m-%dT%H:%M:%S")
    date_to   = (dt + timedelta(minutes=after_mins)).strftime("%Y-%m-%dT%H:%M:%S")
    return date_from, date_to


def _set_priority(priority: str) -> None:
    try:
        import psutil
        proc    = psutil.Process(os.getpid())
        mapping = {
            "low":    getattr(psutil, "BELOW_NORMAL_PRIORITY_CLASS",
                              getattr(psutil, "IDLE_PRIORITY_CLASS", 0)),
            "normal": psutil.NORMAL_PRIORITY_CLASS,
            "high":   psutil.HIGH_PRIORITY_CLASS,
        }
        proc.nice(mapping.get(priority.lower(), psutil.NORMAL_PRIORITY_CLASS))
    except Exception:
        pass


# ── Post-parse analysis pipeline ──────────────────────────────────────────────

def _run_analysis(
    events: list[dict],
    do_attack:    bool,
    do_ioc:       bool,
    do_correlate: bool,
) -> tuple[dict | None, dict | None, list[dict] | None]:
    """
    All steps run in the main process on the already-collected events list.
    Zero impact on parse worker performance.
    Returns (attack_summary, iocs, chains).
    """
    attack_summary: dict | None       = None
    iocs:           dict | None       = None
    chains:         list[dict] | None = None

    # 1. ATT&CK tagging — sigma rules + context enrichment in one pass
    if do_attack:
        from evtx_tool.analysis.attack_mapping import enrich_and_summarize
        attack_summary = enrich_and_summarize(events)
        console.print(
            f"[cyan]ATT&CK:[/cyan] {attack_summary.get('total_tagged',0):,} tagged | "
            f"{len(attack_summary.get('by_tactic',{}))} tactics | "
            f"{len(attack_summary.get('by_technique',{}))} techniques"
        )

    # 3. IOC extraction (opt-in)
    if do_ioc:
        from evtx_tool.analysis.ioc_extractor import extract_iocs
        t0   = time.monotonic()
        iocs = extract_iocs(events)
        from evtx_tool.analysis.analysis_worker_proc import score_and_correlate_iocs
        score_and_correlate_iocs(iocs)          # as the GUI does (Gemini 7-16)
        elapsed = time.monotonic() - t0
        s    = iocs.get("summary", {})
        console.print(
            f"[cyan]IOCs:[/cyan] extracted in {elapsed:.2f}s -- "
            f"IPv4:{s.get('ipv4',0)}  SHA256:{s.get('sha256',0)}  "
            f"MD5:{s.get('md5',0)}  Users:{s.get('users',0)}  "
            f"Computers:{s.get('computers',0)}  Processes:{s.get('processes',0)}"
        )

    # 4. Correlation engine (opt-in, O(n log n) already sorted)
    if do_correlate:
        from evtx_tool.analysis.correlator import correlate
        t0     = time.monotonic()
        _rule_errs: list = []
        chains = correlate(events, rule_errors=_rule_errs)
        elapsed = time.monotonic() - t0
        for _re_msg in _rule_errs:
            # Its chains are missing from what follows: say so.
            console.print(f"[red]Correlation rule failed (its chains are missing): {_escape(str(_re_msg))}[/red]")
        crit   = sum(1 for c in chains if c["severity"] == "critical")
        high   = sum(1 for c in chains if c["severity"] == "high")
        console.print(
            f"[cyan]Correlation:[/cyan] {len(chains)} chains in {elapsed:.2f}s "
            f"({crit} critical, {high} high)"
        )
        sev_col = {"critical": "red", "high": "yellow", "medium": "magenta", "low": "cyan"}
        for chain in chains:
            sc = sev_col.get(chain["severity"], "white")
            console.print(
                f"  [{sc}][{chain['severity'].upper()}][/{sc}] "
                f"{_escape(str(chain['rule_name']))} -- "
                f"{', '.join(chain['computers']) or '?'}"
            )

    return attack_summary, iocs, chains


# ── CLI root ──────────────────────────────────────────────────────────────────

@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option("2.0.0", prog_name="EventHawk")
def cli():
    """EventHawk v2.0 -- High-performance DFIR EVTX analysis."""
    pass


# ── parse command ─────────────────────────────────────────────────────────────

@cli.command("parse")
@click.argument("paths", nargs=-1, required=True, metavar="FILE_OR_DIR...")
# Profile / filter
@click.option("--profile",     "-p", multiple=True,
              help="DFIR profile (repeat or use 'all').")
@click.option("--filter-file", "-F", default=None, help="Load filter from JSON file.")
@click.option("--event-id",    "-e", multiple=True,
              help="Filter Event IDs: '4624,4625' or '4600-4650'.")
@click.option("--exclude-id",        multiple=True, help="Exclude Event IDs.")
@click.option("--level",       "-l", default=None,
              help="Level: critical,error,warning,info,verbose.")
@click.option("--date-from",         default=None, help="Start datetime (ISO).")
@click.option("--date-to",           default=None, help="End datetime (ISO).")
@click.option("--user",        "-u", multiple=True, help="Filter by username/SID.")
@click.option("--computer",    "-c", multiple=True, help="Filter by computer name.")
@click.option("--source",      "-s", multiple=True, help="Filter by source/provider.")
@click.option("--search",      "-q", multiple=True, help="Free-text search terms.")
@click.option("--search-mode",       default="AND", show_default=True,
              type=click.Choice(["AND", "OR", "NOT"], case_sensitive=False))
# Timeline
@click.option("--timeline-anchor",  default=None,
              help="Pivot time (e.g. '2026-02-21T14:30:00'). Sets a time window.")
@click.option("--timeline-before",  default=5, show_default=True, type=click.IntRange(min=0),
              help="Minutes before the timeline anchor.")
@click.option("--timeline-after",   default=30, show_default=True, type=click.IntRange(min=0),
              help="Minutes after the timeline anchor.")
# Output
@click.option("--output", "-o",     default=None,
              help="Output file (.html .csv .json .xml .pdf).")
@click.option("--format", "fmt",
              type=click.Choice(list(EXPORT_FORMATS.keys()), case_sensitive=False),
              default=None, help="Override output format.")
@click.option("--save-filter",      "save_filter_path", default=None,
              help="Save active filter config to JSON file.")
# Analysis pipeline (all run post-parse in main process -- zero parse overhead)
@click.option("--attack/--no-attack", default=True, show_default=True,
              help="MITRE ATT&CK tagging on every matched event.")
@click.option("--ioc",               is_flag=True, default=False,
              help="Extract IOCs (IPs, hashes, users, commands, paths).")
@click.option("--correlate",         is_flag=True, default=False,
              help="Run the attack-chain correlation rules (13 rules).")
# Engine
@click.option("--max-threads",       type=click.IntRange(min=1), default=None,
              help="Max worker processes (default: CPU-1).")
@click.option("--cpu-limit",         type=float, default=85.0, show_default=True)
@click.option("--ram-limit",         type=float, default=90.0, show_default=True)
@click.option("--priority",
              type=click.Choice(["low", "normal", "high"], case_sensitive=False),
              default="normal", show_default=True)
@click.option("--no-recursive",      is_flag=True, default=False)
@click.option("--limit",             type=click.IntRange(min=1), default=None,
              help="Cap output at N events (1 or more).")
@click.option("--no-tui",            is_flag=True, default=False)
@click.option("--verbose",    "-v",  is_flag=True, default=False)
def parse_cmd(
    paths, profile, filter_file, event_id, exclude_id, level,
    date_from, date_to, user, computer, source, search, search_mode,
    timeline_anchor, timeline_before, timeline_after,
    output, fmt, save_filter_path,
    attack, ioc, correlate,
    max_threads, cpu_limit, ram_limit, priority,
    no_recursive, limit, no_tui, verbose,
):
    """Parse EVTX files -- profiles, filters, ATT&CK, IOC, correlation, timeline."""
    _setup_logging(verbose)
    _set_priority(priority)

    files = _collect_evtx_files(list(paths), recursive=not no_recursive)
    if not files:
        console.print("[red]No EVTX files found.[/red]")
        raise SystemExit(1)
    console.print(
        f"[cyan]Found {len(files)} EVTX file(s)[/cyan] | "
        f"Backend: [green]{get_backend()}[/green]"
    )

    # ── Timeline mode ─────────────────────────────────────────────────────
    timeline_mode = bool(timeline_anchor)
    user_from, user_to = date_from, date_to
    if timeline_mode:
        date_from, date_to = _resolve_timeline(
            timeline_anchor, timeline_before, timeline_after
        )
        console.print(
            f"[cyan]Timeline window:[/cyan] {date_from} --> {date_to} "
            f"({timeline_before}m before, {timeline_after}m after anchor)"
        )
        if not profile and not event_id:
            console.print(
                "[dim]Timeline mode: no profile/event-id filter -- "
                "showing ALL events in window sorted by time[/dim]"
            )

    # ── Build filter ──────────────────────────────────────────────────────
    anchor_bounds = (date_from, date_to) if timeline_mode else None
    fc = _build_filter(
        event_id, level, None if timeline_mode else date_from, None if timeline_mode else date_to,
        user, computer, source, search, search_mode,
        exclude_id, filter_file,
    )
    if timeline_mode:
        # The anchor's window INTERSECTS --date-from/--date-to and a saved
        # filter's dates; it overwrote them (Gemini audit 11-16).
        fc = _intersect_window(fc, anchor_bounds, user_from, user_to)

    # ── Apply profiles ────────────────────────────────────────────────────
    pm            = ProfileManager()
    profile_names = list(profile)
    if any(p.lower() == "all" for p in profile_names):
        profile_names = pm.list_names()
    if profile_names:
        try:
            fc = pm.build_filter(profile_names, base_filter=fc, strict=True)
        except ValueError as exc:
            # Never parse on with no profile when one was asked for (Codex C6-1).
            console.print(f"[red]{_escape(str(exc))}[/red]  (use a profile name from 'profiles list' or a profile .json file)")
            sys.exit(2)
        console.print(f"[magenta]Profiles: {', '.join(profile_names)}[/magenta]")
        _pids = {e for g in fc.get("profile_groups") or [] for e in g.get("event_ids") or []}
        if _pids:
            console.print(f"[dim]Profile event IDs: {len(_pids)} "
                          f"(an event must match one profile as a whole)[/dim]")

    if save_filter_path:
        save_filter(fc, save_filter_path)
        console.print(f"[dim]Filter saved -> {save_filter_path}[/dim]")

    # ── Filter description for TUI ────────────────────────────────────────
    filter_parts: list[str] = []
    if timeline_mode:
        filter_parts.append(f"Timeline: {date_from}..{date_to}")
    if fc.get("event_ids"):
        sample = fc["event_ids"][:5]
        more   = f"+{len(fc['event_ids'])-5}" if len(fc["event_ids"]) > 5 else ""
        filter_parts.append(f"EventID: {','.join(map(str,sample))}{more}")
    if fc.get("profile_groups"):
        filter_parts.append(f"Profiles: {len(fc['profile_groups'])}")
    if fc.get("users"):
        filter_parts.append(f"User: {','.join(fc['users'])}")
    if fc.get("computers"):
        filter_parts.append(f"Computer: {','.join(fc['computers'])}")
    if fc.get("text_search"):
        filter_parts.append(
            f"Search: {' '.join(fc['text_search'])} [{fc.get('search_mode','AND')}]"
        )
    filter_str = " | ".join(filter_parts) if filter_parts else "None (all events)"

    # ── Engine ────────────────────────────────────────────────────────────
    engine = ProcessingEngine(
        max_workers=max_threads,
        cpu_limit=cpu_limit,
        ram_limit=ram_limit,
    )

    if no_tui:
        console.print(f"[dim]Processing {len(files)} files...[/dim]")
        all_events = engine.run(files, fc)
        console.print(f"[green]Done: {len(all_events):,} events matched[/green]")
    else:
        tui = EVTXParserTUI(console=console)
        tui.set_context(profiles=profile_names, filters=filter_str)
        engine._on_progress = tui.update_state
        tui.start()
        # A failure in the engine was hidden: the finally block read
        # all_events, never set, and raised UnboundLocalError instead
        # (Gemini audit 4, GEM4-90).  The summary is printed after a run.
        all_events, _ran = [], False
        try:
            all_events = engine.run(files, fc)
            _ran = True
        finally:
            state_snap = engine.state.snapshot()
            tui.stop()
            time.sleep(0.4)
            if _ran:
                tui.print_summary(all_events, state_snap)
    n_failed = _print_engine_problems(engine)

    # ── Sort by timestamp (always -- required for timeline + correlation) ─
    if all_events:
        all_events.sort(key=_BY_TIMESTAMP)

    # ── Limit output (BUG 26 fix: apply BEFORE analysis so IOCs/chains reflect
    #    the same events shown in the report table) ─────────────────────────
    if limit and len(all_events) > limit:
        console.print(
            f"[dim]Limiting to first {limit:,} events (--limit) before analysis[/dim]"
        )
        all_events = all_events[:limit]

    # ── Post-parse analysis ───────────────────────────────────────────────
    attack_summary, iocs_result, chains = _run_analysis(
        all_events,
        do_attack    = attack,
        do_ioc       = ioc,
        do_correlate = correlate,
    )

    # ── Export ────────────────────────────────────────────────────────────
    if output:
        count = _export_or_exit(
            all_events, output, fmt,
            attack_summary = attack_summary,
            iocs           = iocs_result,
            chains         = chains,
        )
        console.print(f"[green]Exported {count:,} events -> {_escape(str(output))}[/green]")
    elif all_events:
        if len(all_events) <= 100:
            _print_events_table(all_events)
        else:
            console.print(
                f"[dim]{len(all_events):,} events matched. "
                f"Use --output to save.[/dim]"
            )
    if n_failed:
        # The events that were read are still exported / shown above; the exit
        # code says the result is incomplete.
        console.print(f"[red]{n_failed} file(s) could not be read: the results above do not include "
                      f"them.[/red]")
        raise SystemExit(1)


def _print_engine_problems(engine, label: str = "") -> int:
    """Print the engine's errors and non-benign warnings; return how many
    files failed (at least 1 when there are errors).

    The engine records a file it cannot open in state.errors / failed_files
    and carries on; the GUI shows them, the command line printed nothing and
    exited 0 (Gemini audit 11-02).
    """
    st = engine.state
    errors = list(getattr(st, "errors", None) or [])
    benign = set(getattr(st, "benign_warnings", None) or [])
    warnings = [w for w in (getattr(st, "warnings", None) or []) if w not in benign]
    prefix = f"{label}: " if label else ""
    for e in errors:
        console.print(f"{prefix}Error: {e}", style="red", markup=False)
    for w in warnings:
        console.print(f"{prefix}Warning: {w}", style="yellow", markup=False)
    failed = int(getattr(st, "failed_files", 0) or 0)
    return max(failed, 1 if errors else 0)


def _diff_stop_if_unreadable(engine, side: str) -> None:
    """A diff over a set with an unreadable log compares against events that
    were never read: its event IDs come out as MISSING ("possible log
    clearing?") or NEW.  Stop instead (Gemini audit 11-02)."""
    if _print_engine_problems(engine, side):
        console.print(f"[red]{side}: a log could not be read, so the comparison would report its events as "
                      f"missing or new. Diff stopped.[/red]")
        raise SystemExit(1)


# ── diff command ──────────────────────────────────────────────────────────────

@cli.command("diff")
@click.argument("baseline", metavar="BASELINE_PATH")
@click.argument("incident", metavar="INCIDENT_PATH")
@click.option("--profile",     "-p", multiple=True,
              help="Profiles to apply to both sets (or 'all').")
@click.option("--output",      "-o", default=None,
              help="Output file (.html / .json / .csv).")
@click.option("--format",      "fmt",
              type=click.Choice(list(EXPORT_FORMATS.keys()), case_sensitive=False),
              default=None)
@click.option("--spike-factor",      default=3.0, show_default=True,
              type=click.FloatRange(min=1.0, min_open=True),
              help="Volume spike threshold (incident/baseline ratio), above 1.")
@click.option("--max-threads",       type=click.IntRange(min=1), default=None)
@click.option("--verbose",     "-v", is_flag=True, default=False)
def diff_cmd(baseline, incident, profile, output, fmt, spike_factor, max_threads, verbose):
    # 0 (or below 1) made identical inputs "spike" and "drop" at once; nan made
    # every comparison false (Codex audit 4, C6-04).
    import math as _math
    if not _math.isfinite(spike_factor):
        console.print("[red]--spike-factor must be a number above 1.[/red]")
        raise SystemExit(2)
    """
    Compare baseline vs incident EVTX sets.

    Highlights NEW event types, MISSING event types, and VOLUME SPIKES/DROPS.
    """
    _setup_logging(verbose)

    baseline_files = _collect_evtx_files([baseline])
    incident_files = _collect_evtx_files([incident])

    if not baseline_files:
        console.print(f"[red]No EVTX files in baseline: {baseline}[/red]")
        raise SystemExit(1)
    if not incident_files:
        console.print(f"[red]No EVTX files in incident: {incident}[/red]")
        raise SystemExit(1)

    console.print(
        f"[cyan]Baseline:[/cyan] {len(baseline_files)} files  "
        f"[cyan]Incident:[/cyan] {len(incident_files)} files"
    )

    # Build shared filter
    fc = empty_filter()
    pm = ProfileManager()
    profile_names = list(profile)
    if any(p.lower() == "all" for p in profile_names):
        profile_names = pm.list_names()
    if profile_names:
        try:
            fc = pm.build_filter(profile_names, base_filter=fc, strict=True)
        except ValueError as exc:
            console.print(f"[red]{_escape(str(exc))}[/red]  (use a profile name from 'profiles list' or a profile .json file)")
            sys.exit(2)

    # Parse both sets sequentially (each uses full thread pool)
    console.print("[dim]Parsing baseline...[/dim]")
    engine_b   = ProcessingEngine(max_workers=max_threads)
    base_events = engine_b.run(baseline_files, fc)
    console.print(f"[dim]  Baseline: {len(base_events):,} events[/dim]")
    _diff_stop_if_unreadable(engine_b, "Baseline")

    console.print("[dim]Parsing incident...[/dim]")
    engine_i   = ProcessingEngine(max_workers=max_threads)
    inc_events  = engine_i.run(incident_files, fc)
    console.print(f"[dim]  Incident: {len(inc_events):,} events[/dim]")
    _diff_stop_if_unreadable(engine_i, "Incident")

    # Copies of one log (a folder holding "Security.evtx" and its copy) were
    # counted twice: every Event ID "spiked" (Gemini audit 4 validation,
    # VAL4-01).  Each side counts a record once.
    from evtx_tool.core.record_identity import collapse_copies
    base_events, _bc = collapse_copies(base_events)
    inc_events, _ic = collapse_copies(inc_events)
    for _label, _cp in (("Baseline", _bc), ("Incident", _ic)):
        _n = sum(len(v) for v in _cp.values())
        if _n:
            console.print(f"[dim]  {_label}: {_n:,} copies of the same records counted once[/dim]")

    # An Event ID means something only with its provider: Application's EID 1
    # hid every Sysmon EID 1 (process creation) of the incident (VAL4-01).
    def _key(ev: dict) -> tuple:
        prov = str(ev.get("provider") or ev.get("channel") or "").strip()
        return (prov.casefold(), ev.get("event_id", 0))

    def _count_eids(evts: list[dict]) -> dict[tuple, int]:
        d: dict[tuple, int] = {}
        for ev in evts:
            k = _key(ev)
            d[k] = d.get(k, 0) + 1
        return d

    names: dict[tuple, str] = {}
    for ev in (*base_events, *inc_events):
        names.setdefault(_key(ev), str(ev.get("provider") or ev.get("channel") or "").strip())

    def _prov(k) -> str:
        return _escape(names.get(k) or "(no provider)")

    base_cnt = _count_eids(base_events)
    inc_cnt  = _count_eids(inc_events)
    base_set = set(base_cnt)
    inc_set  = set(inc_cnt)

    _order = lambda k: (str(k[1]), k[0]) if not isinstance(k[1], int) else (f"{k[1]:010d}", k[0])  # noqa: E731
    new_eids     = sorted(inc_set - base_set, key=_order)
    missing_eids = sorted(base_set - inc_set, key=_order)
    common       = sorted(base_set & inc_set, key=_order)

    spikes = sorted(
        [(e, base_cnt[e], inc_cnt[e]) for e in common
         if inc_cnt[e] >= base_cnt[e] * spike_factor],
        key=lambda x: -(x[2] / max(x[1], 1))
    )
    drops = sorted(
        [(e, base_cnt[e], inc_cnt[e]) for e in common
         if base_cnt[e] >= inc_cnt[e] * spike_factor],
        key=lambda x: -(x[1] / max(x[2], 1))
    )

    # ── Display results ───────────────────────────────────────────────────
    console.print("\n[bold cyan]== DIFF REPORT ==[/bold cyan]")
    console.print(f"  Baseline: {len(base_events):,} events | {len(base_set)} unique provider + Event IDs")
    console.print(f"  Incident: {len(inc_events):,} events | {len(inc_set)} unique provider + Event IDs\n")

    if new_eids:
        t = Table(title=f"NEW Event IDs ({len(new_eids)}) -- in incident only",
                  header_style="bold red", border_style="red")
        t.add_column("EventID", style="bold")
        t.add_column("Provider")
        t.add_column("Count", justify="right")
        for k in new_eids:
            t.add_row(str(k[1]), _prov(k), f"{inc_cnt[k]:,}")
        console.print(t)

    if missing_eids:
        t = Table(
            title=f"MISSING Event IDs ({len(missing_eids)}) -- in baseline only "
                  f"(possible log clearing?)",
            header_style="bold yellow", border_style="yellow"
        )
        t.add_column("EventID", style="bold")
        t.add_column("Provider")
        t.add_column("Baseline Count", justify="right")
        for k in missing_eids:
            t.add_row(str(k[1]), _prov(k), f"{base_cnt[k]:,}")
        console.print(t)

    if spikes:
        t = Table(
            title=f"VOLUME SPIKES ({len(spikes)}) -- {spike_factor}x+ increase",
            header_style="bold magenta", border_style="magenta"
        )
        t.add_column("EventID", style="bold")
        t.add_column("Provider")
        t.add_column("Baseline",  justify="right")
        t.add_column("Incident",  justify="right")
        t.add_column("Ratio",     justify="right")
        for k, b, i in spikes:
            t.add_row(str(k[1]), _prov(k), f"{b:,}", f"{i:,}", f"{i/max(b,1):.1f}x")
        console.print(t)

    if drops:
        t = Table(
            title=f"VOLUME DROPS ({len(drops)}) -- {spike_factor}x+ decrease",
            header_style="bold blue", border_style="blue"
        )
        t.add_column("EventID", style="bold")
        t.add_column("Provider")
        t.add_column("Baseline", justify="right")
        t.add_column("Incident", justify="right")
        for k, b, i in drops:
            t.add_row(str(k[1]), _prov(k), f"{b:,}", f"{i:,}")
        console.print(t)

    # Diff events = new + spiking provider + Event IDs from incident
    picked = set(new_eids) | {k for k, _, _ in spikes}
    diff_events = [ev for ev in inc_events if _key(ev) in picked]
    diff_events.sort(key=_BY_TIMESTAMP)
    console.print(
        f"\n[green]{len(diff_events):,} diff events "
        f"(new + spiking EIDs from incident)[/green]"
    )

    if output:
        count = _export_or_exit(diff_events, output, fmt)
        console.print(f"[green]Exported {count:,} events -> {_escape(str(output))}[/green]")


# ── profiles command group ────────────────────────────────────────────────────

def _export_or_exit(*args, **kwargs) -> int:
    """export(), with a refused or failed write as one line and exit 1: writing
    onto an .evtx file (refused, to protect evidence) dumped a traceback
    (Gemini audit 4 validation, VAL4-06)."""
    try:
        return export(*args, **kwargs)
    except (ValueError, OSError) as exc:
        console.print(f"[red]Export failed: {_escape(str(exc))}[/red]")
        raise SystemExit(1)


def _profile_error(exc) -> None:
    """A profile command's failure as one line and exit 1: a missing profile or
    file, or a name that exists, dumped a Python traceback (GEM4-87)."""
    msg = exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc)
    console.print(f"[red]{_escape(str(msg))}[/red]")
    raise SystemExit(1)


@cli.group("profiles")
def profiles_cmd():
    """Manage DFIR profiles."""
    pass


@profiles_cmd.command("list")
@click.option("--tag",    default=None, help="Filter by tag.")
@click.option("--search", default=None, help="Search by name substring.")
def profiles_list(tag, search):
    """List all available profiles."""
    pm  = ProfileManager()
    all_profiles = pm.list_profiles()
    if tag:
        all_profiles = [p for p in all_profiles
                        if tag.lower() in [t.lower() for t in p.get("tags", [])]]
    if search:
        all_profiles = [p for p in all_profiles
                        if search.lower() in p["name"].lower()]
    t = Table(title=f"DFIR Profiles ({len(all_profiles)})",
              header_style="bold cyan", border_style="cyan")
    t.add_column("#", width=4, justify="right", style="dim")
    t.add_column("Name", style="bold")
    t.add_column("IDs",  width=5, justify="right")
    t.add_column("Sources", width=25)
    t.add_column("Tags")
    t.add_column("Type", width=8)
    for i, p in enumerate(all_profiles, 1):
        ptype = "[yellow]custom[/yellow]" if p.get("_user_defined") else "[dim]built-in[/dim]"
        t.add_row(str(i), Text(str(p["name"])), str(len(p.get("event_ids", []))),
                  Text(", ".join(p.get("sources", [])[:2])),
                  Text(", ".join(p.get("tags", [])[:3])), ptype)
    console.print(t)


@profiles_cmd.command("show")
@click.argument("name")
def profiles_show(name):
    """Show details of a specific profile."""
    pm      = ProfileManager()
    profile = pm.get(name)
    if profile is None:
        matches = pm.get_by_partial_name(name)
        profile = matches[0] if matches else None
    if not profile:
        console.print(f"[red]Profile '{_escape(name)}' not found.[/red]")
        raise SystemExit(1)
    console.print(f"\n[bold cyan]{_escape(str(profile['name']))}[/bold cyan]")
    console.print(f"[dim]{_escape(str(profile.get('description', '')))}[/dim]\n")
    t = Table(show_header=False, box=None, padding=(0, 2))
    t.add_column(style="dim", width=18)
    t.add_column()
    _t = lambda v: Text(str(v))     # profile text is printed as it is, never as markup (VAL4-06)  # noqa: E731
    t.add_row("Version",     _t(profile.get("version", "")))
    t.add_row("Author",      _t(profile.get("author", "")))
    t.add_row("Tags",        _t(", ".join(profile.get("tags", []))))
    t.add_row("Sources",     _t(", ".join(profile.get("sources", []))))
    t.add_row("Target Logs", _t(", ".join(profile.get("target_logs", []))))
    ids = profile.get("event_ids", [])
    t.add_row("Event IDs", f"[cyan]{', '.join(map(str, sorted(ids)))}[/cyan]")
    t.add_row("Total IDs",   str(len(ids)))
    if profile.get("keywords"):
        t.add_row("Keywords", _t(", ".join(profile["keywords"])))
    console.print(t)


@profiles_cmd.command("create")
@click.option("--name",        prompt="Profile name")
@click.option("--description", prompt="Description", default="")
@click.option("--event-ids",   prompt="Event IDs (comma-separated)")
@click.option("--sources",     prompt="Sources (comma-separated)", default="")
@click.option("--tags",        default="custom")
def profiles_create(name, description, event_ids, sources, tags):
    """Create a new custom profile."""
    pm   = ProfileManager()
    from evtx_tool.core.filters import event_id_list_from_expression
    ids, errs = event_id_list_from_expression(event_ids)
    if errs:
        # A dropped token left [] -- every Event ID (Gemini audit 11-03).
        raise click.BadParameter("; ".join(errs), param_hint="--event-ids")
    srcs = [s.strip() for s in sources.split(",") if s.strip()]
    tlst = [t.strip() for t in tags.split(",") if t.strip()]
    try:
        p = pm.create({"name": name, "description": description,
                       "event_ids": ids, "sources": srcs, "tags": tlst})
    except (ValueError, OSError) as exc:
        _profile_error(exc)
    console.print(f"[green]Created profile: {_escape(str(p['name']))}[/green]")


@profiles_cmd.command("delete")
@click.argument("name")
@click.confirmation_option(prompt="Delete this profile?")
def profiles_delete(name):
    """Delete a custom profile."""
    pm = ProfileManager()
    if pm.delete(name):
        console.print(f"[green]Deleted: {_escape(name)}[/green]")
    else:
        # It exited 0, as if deleted (Gemini audit 4, GEM4-87).
        console.print(f"[red]Cannot delete '{_escape(name)}' (not found or built-in).[/red]")
        raise SystemExit(1)


@profiles_cmd.command("export")
@click.argument("name")
@click.argument("dest")
def profiles_export_cmd(name, dest):
    """Export a profile to a JSON file."""
    try:
        ProfileManager().export_profile(name, dest)
    except (KeyError, ValueError, OSError) as exc:
        _profile_error(exc)
    console.print(f"[green]Exported '{_escape(name)}' -> {_escape(str(dest))}[/green]")


@profiles_cmd.command("import")
@click.argument("src")
@click.option("--overwrite", is_flag=True, default=False)
def profiles_import_cmd(src, overwrite):
    """Import a profile from a JSON file."""
    try:
        p = ProfileManager().import_profile(src, overwrite=overwrite)
    except (KeyError, ValueError, OSError) as exc:       # json errors are ValueErrors
        _profile_error(exc)
    console.print(f"[green]Imported: {_escape(str(p['name']))}[/green]")


@profiles_cmd.command("export-all")
@click.argument("dest_dir")
def profiles_export_all(dest_dir):
    """Export all profiles to a directory."""
    try:
        count = ProfileManager().export_all(dest_dir)
    except (ValueError, OSError) as exc:
        _profile_error(exc)
    console.print(f"[green]Exported {count} profiles -> {_escape(str(dest_dir))}[/green]")


# ── benchmark command ─────────────────────────────────────────────────────────

@cli.command("benchmark")
@click.argument("paths", nargs=-1, required=True, metavar="FILE_OR_DIR...")
@click.option("--threads", multiple=True, type=click.IntRange(min=1),
              help="Thread counts to test (repeat flag for multiple).")
def benchmark(paths, threads):
    """Benchmark parsing speed."""
    _setup_logging(False)
    files = _collect_evtx_files(list(paths))
    if not files:
        console.print("[red]No EVTX files found.[/red]")
        raise SystemExit(1)

    total_mb = sum(os.path.getsize(f) for f in files) / 1024 / 1024
    console.print(f"[cyan]Benchmark: {len(files)} files, {total_mb:.1f} MB[/cyan]")
    console.print(f"[dim]Backend: {get_backend()}[/dim]\n")

    cpu_count     = os.cpu_count() or 2
    thread_counts = list(threads) if threads else [1, max(1, cpu_count//2), max(1, cpu_count-1)]
    fc            = empty_filter()

    t = Table(title="Benchmark Results", header_style="bold cyan", border_style="cyan")
    t.add_column("Threads",  justify="right")
    t.add_column("Time (s)", justify="right")
    t.add_column("Records",  justify="right")
    t.add_column("Rec/sec",  justify="right")
    t.add_column("MB/sec",   justify="right")

    failed_any = 0
    for n in thread_counts:
        console.print(f"[dim]Testing {n} thread(s)...[/dim]")
        engine  = ProcessingEngine(max_workers=n)
        t0      = time.monotonic()
        engine.run(files, fc)
        elapsed = time.monotonic() - t0
        records = engine.state.total_records_processed
        rps     = records / elapsed if elapsed > 0 else 0
        mbps    = total_mb / elapsed if elapsed > 0 else 0
        # An unreadable input was hidden: 0 records, no message, exit 0
        # (Codex audit 4, C6-03).
        failed = _print_engine_problems(engine, f"{n} thread(s)")
        failed_any = max(failed_any, failed)
        t.add_row(str(n) + (" (incomplete)" if failed else ""), f"{elapsed:.2f}", f"{records:,}",
                  f"{rps:,.0f}", f"{mbps:.1f}")
    console.print(t)
    if failed_any:
        console.print(f"[red]{failed_any} file(s) could not be read: these timings do not cover all the "
                      f"input.[/red]")
        raise SystemExit(1)


# ── interactive command ───────────────────────────────────────────────────────

@cli.command("interactive")
@click.argument("paths", nargs=-1, metavar="FILE_OR_DIR...")
def interactive(paths):
    """Interactive wizard: select profiles and filters, then parse."""
    pm        = ProfileManager()
    all_names = pm.list_names()

    console.print("[bold cyan]EventHawk v2.0 -- Interactive Mode[/bold cyan]\n")

    if not paths:
        path_input = click.prompt("Path to EVTX file(s) or directory")
        paths      = [path_input]

    files = _collect_evtx_files(list(paths))
    if not files:
        console.print("[red]No EVTX files found.[/red]")
        raise SystemExit(1)
    console.print(f"[green]Found {len(files)} EVTX file(s)[/green]\n")

    console.print("[bold]Available profiles:[/bold]")
    for i, name in enumerate(all_names, 1):
        console.print(f"  {i:2}. {name}")

    profile_input = click.prompt(
        "\nSelect profiles (numbers, 'all', or blank for none)", default=""
    )
    selected: list[str] = []
    bad = [p.strip() for p in profile_input.split(",")
           if p.strip() and p.strip().lower() != "all"
           and not (p.strip().isdigit() and 1 <= int(p.strip()) <= len(all_names))]
    if bad:
        # Not silently ignored, leaving no filter at all (Gemini audit 11-04).
        raise click.UsageError(f"not a profile number: {', '.join(bad)} (1-{len(all_names)}, 'all' or blank)")
    if profile_input.strip().lower() == "all":
        selected = all_names
    elif profile_input.strip():
        for part in profile_input.split(","):
            part = part.strip()
            if part.isdigit():
                idx = int(part) - 1
                if 0 <= idx < len(all_names):
                    selected.append(all_names[idx])

    fc = empty_filter()
    if selected:
        fc = pm.build_filter(selected, fc)
        console.print(f"[magenta]Profiles: {', '.join(selected)}[/magenta]")

    do_attack    = click.confirm("Enable ATT&CK tagging?",   default=True)
    do_ioc       = click.confirm("Extract IOCs?",             default=False)
    do_correlate = click.confirm("Run correlation engine?",   default=False)

    output = click.prompt("Output file (blank for console)", default="")
    fmt    = None
    if output:
        ext = Path(output).suffix.lstrip(".").lower()
        if ext not in EXPORT_FORMATS:
            fmt = click.prompt("Format",
                               type=click.Choice(list(EXPORT_FORMATS.keys())),
                               default="html")

    cpu_count   = os.cpu_count() or 2
    # 0 or fewer threads was accepted (GEM4-90): asked again until 1 or more.
    max_threads = click.prompt("Max threads", default=max(1, cpu_count-1), type=click.IntRange(min=1))

    console.print("\n[dim]Starting analysis...[/dim]\n")
    engine = ProcessingEngine(max_workers=max_threads)
    tui    = EVTXParserTUI(console=console)
    tui.set_context(profiles=selected, filters="")
    engine._on_progress = tui.update_state
    tui.start()
    all_events, _ran = [], False                  # GEM4-90, as in parse
    try:
        all_events = engine.run(files, fc)
        _ran = True
    finally:
        state = engine.state.snapshot()
        tui.stop()
        time.sleep(0.4)
        if _ran:
            tui.print_summary(all_events, state)
    # Unreadable files are named, and the run exits 1, as parse does: the
    # wizard printed nothing and exited 0 (a run that read nothing looked
    # like a clean "no events").
    n_failed = _print_engine_problems(engine)

    all_events.sort(key=_BY_TIMESTAMP)
    attack_summary, iocs_result, chains = _run_analysis(
        all_events, do_attack, do_ioc, do_correlate
    )

    if output:
        count = _export_or_exit(all_events, output, fmt,
                       attack_summary=attack_summary,
                       iocs=iocs_result, chains=chains)
        console.print(f"[green]Exported {count:,} events -> {_escape(str(output))}[/green]")
    else:
        # "blank for console": the events are shown, as parse does (11-14).
        _print_events_table(all_events)
    if n_failed:
        console.print(f"[red]{n_failed} file(s) could not be read: the results above do not include "
                      f"them.[/red]")
        raise SystemExit(1)


# ── gui command ───────────────────────────────────────────────────────────────

@cli.command("gui")
@click.argument("paths", nargs=-1, required=False, metavar="[FILE_OR_DIR...]")
def gui_cmd(paths):
    """Launch the graphical interface (PySide6 dark-theme DFIR GUI)."""
    try:
        from evtx_tool.gui.app import launch
    except ImportError:
        console.print(
            "[red]PySide6 is not installed.[/red]\n"
            "Install it with:  py -3 -m pip install PySide6"
        )
        raise SystemExit(1)
    launch(list(paths))


# ── Helpers ───────────────────────────────────────────────────────────────────

def _print_events_table(events: list[dict]) -> None:
    t = Table(show_header=True, header_style="bold cyan", border_style="dim")
    t.add_column("Timestamp", width=20)
    t.add_column("EventID",   width=8,  justify="right")
    t.add_column("Level",     width=12)
    t.add_column("Channel",   width=22)
    t.add_column("Computer",  width=15)
    t.add_column("ATT&CK",    width=16)
    t.add_column("Source",    width=22)
    color_map = {
        "Critical": "red", "Error": "red", "Warning": "yellow",
        "Information": "green", "Verbose": "dim",
    }
    for ev in events[:200]:
        lvl  = ev.get("level_name") or ""                  # None: a damaged record (GEM4-122)
        ts   = str(ev.get("timestamp") or "").replace("T", " ").replace("Z", "")[:19]
        tags = ev.get("attack_tags") or []
        atk  = tags[0]["tid"] if tags else ""
        # Log text as Text, never markup ("[x]" vanished or raised; Gemini
        # audit 11-08), and a missing source file is "" (11-21: None raised).
        t.add_row(
            ts, str(ev.get("event_id", "")),
            Text(str(lvl or ""), style=color_map.get(lvl, "white")),
            Text(str(ev.get("channel") or "")),
            Text(str(ev.get("computer") or "")),
            Text(str(atk or "")),
            Text(os.path.basename(str(ev.get("source_file") or ""))),
        )
    console.print(t)
    if len(events) > 200:
        console.print(
            f"[dim]... and {len(events)-200:,} more. Use --output to save all.[/dim]"
        )
