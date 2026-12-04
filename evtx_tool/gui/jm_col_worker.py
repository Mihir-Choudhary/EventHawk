"""
ColValueWorker — background QThread for Juggernaut Mode column filter popups.

Runs the GROUP BY COUNT(*) query on its own DuckDB connection so the main
thread is never blocked waiting for the result.  The popup is shown only
after the worker emits its finished signal.
"""

from __future__ import annotations

import functools
import logging
import os

from PySide6.QtCore import QThread, Signal

from evtx_tool.core.filters import ci_lower

logger = logging.getLogger(__name__)


# Whitelist of col_key → SQL expression.
# Used by both ColValueWorker (JM/Arrow GROUP BY) and NormalColValueWorker
# (_ALLOWED_KEYS check only — the actual lookup uses ev.get(col_key) directly).
_COL_MAP: dict[str, str] = {
    # ── Default visible columns ────────────────────────────────────────────
    "event_id":       "CAST(event_id AS VARCHAR)",
    "level_name":     "level_name",
    "computer":       "computer",
    "channel":        "channel",
    "user_id":        "user_id",
    "source_file":    "source_file",
    # timestamp_date is intentionally absent here — its expression depends on
    # the runtime display-TZ state.  Use ``resolve_col_expr()`` instead so
    # popup values and filters BOTH show display-TZ dates that match what the
    # user sees in the event table.
    # ── Extended columns ──────────────────────────────────────────────────
    "provider":       "provider",
    "keywords":       "keywords",
    # opcode is int32 in the JM schema; cast to string for display/compare.
    "opcode":         "CAST(opcode AS VARCHAR)",
    # JM schema has no separate "log" column; channel is the display fallback.
    "log":            "channel",
    "process_id":     "CAST(process_id AS VARCHAR)",
    "thread_id":      "CAST(thread_id AS VARCHAR)",
    # processor_id / session_id have no JM counterpart — omitted intentionally.
    "correlation_id": "correlation_id",
    "record_id":      "CAST(record_id AS VARCHAR)",
    "event_record_id": "CAST(event_record_id AS VARCHAR)",   # Gemini 3-03
}


def _tz_offset_seconds() -> int:
    """Return current display-TZ offset in seconds (0 for UTC / unknown).

    Read at every call so a TZ change is reflected on the next filter or
    popup rebuild — without this, the JM ``timestamp_date`` quick filter
    silently fell back to UTC and the popup values disagreed with the
    table's display-TZ dates.
    """
    try:
        from evtx_tool.gui.models import _tz_state
    except Exception:
        return 0
    mode = _tz_state.get("mode", "utc")
    try:
        if mode == "utc":
            return 0
        if mode == "specific":
            from zoneinfo import ZoneInfo
            from datetime import datetime as _dt
            tz = ZoneInfo(_tz_state.get("specific", "UTC") or "UTC")
            off = _dt.now(tz).utcoffset()
            return int(off.total_seconds()) if off is not None else 0
        if mode == "local":
            from datetime import datetime as _dt
            off = _dt.now().astimezone().utcoffset()
            return int(off.total_seconds()) if off is not None else 0
        if mode == "custom":
            return int(_tz_state.get("custom_offset_min", 0) or 0) * 60
    except Exception:
        return 0
    return 0


@functools.lru_cache(maxsize=1)
def _system_tz_name() -> "str | None":
    """Best-effort IANA name for the system timezone, e.g. "America/New_York".

    Needed because a bare UTC OFFSET cannot express DST: the offset is only
    correct for the moment it was read, so grouping a year of events by it puts
    every event on the wrong side of a DST boundary by an hour.  A zone NAME
    lets DuckDB's AT TIME ZONE resolve each event in its own DST period, the
    same way "specific" mode already does.

    Returns None when the name cannot be determined (caller falls back to the
    fixed-offset expression, which is what this code did unconditionally
    before).
    """
    import os as _os
    tz = _os.environ.get("TZ")
    if tz:
        return tz
    link = "/etc/localtime"
    try:
        if _os.path.islink(link):
            target = _os.path.realpath(link)
            if "/zoneinfo/" in target:
                return target.split("/zoneinfo/", 1)[1]
    except OSError:
        pass
    try:
        with open("/etc/timezone", encoding="utf-8") as fh:
            name = fh.read().strip()
            if name:
                return name
    except OSError:
        pass
    # Windows (and any other OS without /etc/localtime or /etc/timezone).
    # Every check above is POSIX-only, so on Windows this used to return None
    # and the caller fell back to a single fixed UTC offset — reintroducing,
    # on Windows only, the very DST error this function exists to prevent:
    # a year of events grouped by today's offset puts everything on the far
    # side of a DST boundary an hour out.  It went unnoticed because it was
    # only ever exercised on Linux.
    #
    # DuckDB is already required for Juggernaut Mode and its ICU extension
    # carries the Windows->IANA zone mapping, so ask it.  ICU may return a
    # legacy alias (e.g. "Asia/Calcutta" for "Asia/Kolkata"); that is still a
    # valid IANA name for AT TIME ZONE.
    try:
        import duckdb as _duckdb
        _con = _duckdb.connect()
        try:
            # LOAD only.  "INSTALL icu" downloads the extension from the
            # internet; an offline forensic tool must never do that on its
            # own (Gemini audit 4-08).  Without ICU the fixed-offset fallback
            # is used.
            _con.execute("LOAD icu")
            _name = _con.execute(
                "SELECT current_setting('TimeZone')").fetchone()[0]
        finally:
            _con.close()
        # Accept only an IANA-style "Area/Location" name.  A bare "UTC" (no
        # slash) falls through to None and the fixed-offset fallback, which
        # is exact for a zone with no DST.
        if _name and "/" in str(_name):
            return str(_name)
    except Exception:
        pass
    return None


def _timestamp_label_expr(fmt: str, n: int) -> str:
    """DuckDB expression for a date (``%Y-%m-%d``, 10) or hour (``%Y-%m-%d %H``, 13)
    label in the display timezone.

    Mode-specific strategy:

      * ``utc``        — no conversion needed; return the cheap string slice.
      * ``specific``   — use DuckDB's ``AT TIME ZONE`` (ICU extension) so each
                         event's offset is computed in its OWN DST period.
                         INTERVAL arithmetic with a single offset would be off
                         by 1 hour at DST boundaries.
      * ``local``      — resolved to the system's IANA zone name and handled
                         by ``AT TIME ZONE`` exactly like ``specific``, so each
                         event is converted in its OWN DST period.  Previously
                         this used a single offset read at call time, which put
                         events an hour out on the far side of a DST boundary;
                         only if the zone name cannot be determined does it
                         fall back to that offset.
      * ``custom``     — fixed offset by definition.

    Falls back to the UTC string slice on any error so a malformed TZ state
    cannot break the popup / quick-filter pipeline.
    """
    try:
        from evtx_tool.gui.models import _tz_state as _state
    except Exception:
        return f"LEFT(CAST(timestamp_utc AS VARCHAR), {n})"
    mode = _state.get("mode", "utc")

    if mode == "utc":
        return f"LEFT(CAST(timestamp_utc AS VARCHAR), {n})"

    if mode in ("specific", "local"):
        if mode == "local":
            _sys = _system_tz_name()
            if not _sys:
                tz_name = None          # fall through to the offset form below
            else:
                tz_name = _sys.replace("'", "''")
        else:
            tz_name = (_state.get("specific") or "UTC").replace("'", "''")
        # CAST string → naive TIMESTAMP
        # AT TIME ZONE 'UTC' → TIMESTAMPTZ (treat the naive value as UTC)
        # AT TIME ZONE '<name>' → TIMESTAMP in that zone (DST-aware per event)
        # strftime → 'YYYY-MM-DD'
        # TRY_CAST, the raw text when it cannot be read (as Normal mode shows
        # it): one malformed time made CAST fail the whole query -- the date
        # filter failed open and every column popup failed (Gemini audit 5,
        # GEM5-23).
        if tz_name:
            return (
                "coalesce(strftime("
                "TRY_CAST(timestamp_utc AS TIMESTAMP) AT TIME ZONE 'UTC' "
                f"AT TIME ZONE '{tz_name}', "
                f"'{fmt}'), LEFT(CAST(timestamp_utc AS VARCHAR), {n}))"
            )

    # local / custom — offset-based fallback (no per-event DST awareness).
    off = _tz_offset_seconds()
    if off == 0:
        return f"LEFT(CAST(timestamp_utc AS VARCHAR), {n})"
    sign = "+" if off > 0 else "-"
    return (
        "coalesce(strftime("
        f"TRY_CAST(timestamp_utc AS TIMESTAMP) {sign} INTERVAL '{abs(off)} seconds', "
        f"'{fmt}'), LEFT(CAST(timestamp_utc AS VARCHAR), {n}))"
    )


def _timestamp_date_expr() -> str:
    return _timestamp_label_expr("%Y-%m-%d", 10)


def _timestamp_hour_expr() -> str:
    """``YYYY-MM-DD HH`` in the display time zone: the date tree's hour level."""
    return _timestamp_label_expr("%Y-%m-%d %H", 13)


# The date tree filters on the date, or -- for a day with only some hours
# ticked -- on the hour: both are that one column's own filter, so a popup for
# it must suspend both, or reopening it would only offer the filtered hours.
DATE_FILTER_KEYS = frozenset({"timestamp_date", "timestamp_hour"})


def same_filter_column(a: str, b: str) -> bool:
    """True when quick-filter keys *a* and *b* belong to the same column."""
    return a == b or (a in DATE_FILTER_KEYS and b in DATE_FILTER_KEYS)


def merge_quick_filter(filters: list, key: str, value, include: bool) -> list:
    """*filters* with a right-click quick filter on column *key* added.

    Include: the column's filters are replaced (two inclusions of one column
    ANDed match nothing); the date and hour keys are one column, so a date
    filter no longer leaves a stale hour one (Gemini audit 4, GEM4-96).
    Exclude: a value the column's inclusion set (a multi-value popup choice)
    holds is taken out of it; the rest of the set and other exclusions stay.
    The exclusion replaced the whole column, so "A, B, C" then "exclude B"
    showed everything but B instead of A and C (GEM4-96)."""
    from evtx_tool.core.filters import ci_lower
    v = ci_lower(str(value))
    same = [f for f in filters if same_filter_column(f.get("key", ""), key)]
    rest = [f for f in filters if not same_filter_column(f.get("key", ""), key)]
    new = {"key": key, "value": value, "include": include}
    if include:
        return rest + [new]
    own = [f for f in same if f.get("key") == key and ci_lower(str(f.get("value", ""))) != v]
    # The other key of the date column stays: excluding a day dropped every
    # hour filter and widened the view to all hours of the other days
    # (Gemini audit 5, GEM5-30).  Hours of the excluded day go with it.
    other = [f for f in same if f.get("key") != key]
    if key == "timestamp_date":
        other = [f for f in other if not ci_lower(str(f.get("value", ""))).startswith(v)]
    incl = [f for f in own if f.get("include")]
    excl = [f for f in own if not f.get("include")]
    if incl:
        return rest + other + incl + excl  # the set without the value already leaves it out
    return rest + other + excl + [new]


def hour_counts(arrow_table, day: str, where_sql: "str | None" = None,
                where_params: "list | None" = None) -> "dict[str, int]":
    """``{"HH": count}`` for display day *day* (``YYYY-MM-DD``) in *arrow_table*,
    within *where_sql*.  The date tree's hour level, loaded when a day is
    first expanded: one grouped query over one day, cheap even on millions of
    rows, so it runs on the GUI thread."""
    import duckdb
    con = duckdb.connect()
    try:
        con.register("events", arrow_table)
        date_e, hour_e = _timestamp_date_expr(), _timestamp_hour_expr()
        cond = f"{date_e} = ?" + (f" AND ({where_sql})" if where_sql else "")
        rows = con.execute(
            f"SELECT {hour_e}, COUNT(*) FROM events WHERE {cond} GROUP BY 1",
            [day, *(where_params or [])]).fetchall()
    finally:
        con.close()
    return {str(h)[11:13]: int(c) for h, c in rows if h and len(str(h)) >= 13}


def resolve_col_expr(col_key: str) -> str | None:
    """Return the DuckDB expression for a quick-filter column key.

    Wraps ``_COL_MAP`` so the dynamic ``timestamp_date`` expression (which
    depends on the live display-TZ state) is built fresh on every lookup.
    Returns ``None`` for unknown keys (mirrors ``_COL_MAP.get`` semantics).
    """
    if col_key == "timestamp_date":
        return _timestamp_date_expr()
    if col_key == "timestamp_hour":
        return _timestamp_hour_expr()
    if col_key.startswith("custom:"):
        return f"cc_{col_key[7:]}"          # a custom column's Arrow column
    return _COL_MAP.get(col_key)


# ── No-op shim kept for any external code that imports _register_regexp ────────
def _register_regexp(con) -> None:  # noqa: D401
    """No-op for DuckDB — regexp_matches() is built-in."""
    pass


def build_cascade_where(
    exclude_col_key: str,
    quick_filters: list[dict],
) -> tuple[str | None, list]:
    """Build a DuckDB WHERE clause from active quick filters, excluding one column.

    Used by ColValueWorker so the GROUP BY only counts values that are
    actually visible in the current filtered view (cascading filter).
    The current column's own filter is excluded so the popup still shows
    all of its possible values — not just the ones already selected.

    Returns (where_sql, params), or (None, []) if nothing to cascade.
    """
    include_by_expr: dict[str, list[str]] = {}
    exclude_by_expr: dict[str, list[str]] = {}

    for f in quick_filters:
        k = f.get("key", "")
        if same_filter_column(k, exclude_col_key):
            continue                 # skip this column's own filter
        # Use resolve_col_expr so the dynamic timestamp_date expression
        # (display-TZ aware) is picked up here too.
        expr = resolve_col_expr(k)
        if not expr:
            continue
        v = ci_lower(str(f.get("value", "")))  # always lower, as DuckDB does (VAL4-09) — JM doesn't enforce it on insert
        if f.get("include", True):
            include_by_expr.setdefault(expr, []).append(v)
        else:
            exclude_by_expr.setdefault(expr, []).append(v)

    parts:  list[str] = []
    params: list      = []

    for expr, values in include_by_expr.items():
        placeholders = ", ".join("?" for _ in values)
        parts.append(f"LOWER(CAST({expr} AS VARCHAR)) IN ({placeholders})")
        params.extend(values)

    for expr, values in exclude_by_expr.items():
        placeholders = ", ".join("?" for _ in values)
        parts.append(f"LOWER(CAST({expr} AS VARCHAR)) NOT IN ({placeholders})")
        params.extend(values)

    if not parts:
        return None, []
    return " AND ".join(parts), params


# ── How many values a column popup lists (user, 2026-11-06: option A) ────────
# The popup lists the POPUP_LIMIT most common values of a column and SAYS SO when
# there are more ("Showing the 1,000 most common of 14,342 values"); its search
# box queries every value.  Dates and hours are never capped (a few hundred to a
# few thousand at most, and a missing day in the date tree reads as "no events
# that day").  Each listed value is a checkbox, so a popup of 200,000 record
# numbers would take ~20 s to draw: that is why the list is capped, not the data.
POPUP_LIMIT = 1000
_UNCAPPED_KEYS = frozenset({"timestamp_date", "timestamp_hour"})


class ColValues(dict):
    """{value: count} for a column popup, plus ``total``: how many different
    values the column has in this view (more than len() when capped)."""

    def __init__(self, *args, total=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.total = len(self) if total is None else total


def popup_limit(col_key: str, search_term: str = "") -> "int | None":
    """How many values to list: None (all) for dates / hours and for a search."""
    if search_term or col_key in _UNCAPPED_KEYS:
        return None
    return POPUP_LIMIT


class NormalColValueWorker(QThread):
    """Count distinct column values from an in-memory event list on a background thread.

    Used by normal (non-Juggernaut) mode so the main thread is never blocked
    waiting for the count loop to finish.  Same interface as ColValueWorker —
    emits ``finished(dict)`` with ``{value_str: count_int}``.

    ``cascade_filters`` mirrors the proxy's _quick_filters list (minus the
    current column) so only values visible in the current view are counted.
    """

    finished = Signal(object)       # ColValues -- object keeps .total (a dict signal would not)

    # timestamp_date is intentionally not in _COL_MAP (it's dynamic — see
    # _timestamp_date_expr).  Re-add it here so the NormalColValueWorker
    # gate still recognises it as a valid quick-filter key.
    _ALLOWED_KEYS: frozenset = frozenset({*_COL_MAP.keys(), "timestamp_date", "timestamp_hour"})

    def __init__(
        self,
        events: list,
        col_key: str,
        cascade_filters: list[dict] | None = None,
        search_term: str = "",
        parent=None,
        cancel_check=None,
    ):
        super().__init__(parent)
        # Polled every 2,048 events: a stale sweep must stop within a column,
        # not only between columns (see NormalColValuePrewarmWorker).
        self._cancel_check = cancel_check
        self._events  = events
        self._col_key = col_key
        # When set, only values whose (lower-cased) string contains this term
        # are counted — used by the popup's "search the full dataset" path so a
        # rare value outside the default top-1000 can still be found & selected.
        self._search_term = (search_term or "").strip().lower()
        # Pre-build O(1) lookup sets from cascade_filters —
        # mirrors filterAcceptsRow Layer 4 logic in the proxy model.
        self._cascade_excludes: dict[str, set[str]] = {}
        self._cascade_includes: dict[str, set[str]] = {}
        for f in (cascade_filters or []):
            k = f.get("key", "")
            v = str(f.get("value", ""))   # already lower-cased
            if f.get("include", True):
                self._cascade_includes.setdefault(k, set()).add(v)
            else:
                self._cascade_excludes.setdefault(k, set()).add(v)

    @staticmethod
    def _ev_val(ev: dict, key: str) -> str:
        """Return the lower-cased quick-filter value for *key* from *ev*.

        "timestamp_date" is a virtual key that yields the display-timezone date
        (YYYY-MM-DD) so cascade filtering matches the popup values shown to the
        user, even after a timezone change.
        "log" falls back to channel if the raw log field is absent.
        """
        if key == "timestamp_date":
            return NormalColValueWorker._display_date(ev.get("timestamp", ""))
        if key == "timestamp_hour":
            from evtx_tool.gui.models import display_hour
            return display_hour(ev.get("timestamp", ""))
        if key.startswith("custom:"):
            from evtx_tool.gui.models import custom_value
            return custom_value(ev, int(key[7:])).lower()
        if key == "log":
            return str(ev.get("log") or ev.get("channel", "")).lower()
        v = ev.get(key)
        return ("" if v is None else str(v)).lower()   # None is not "none" (Gemini 3-14)

    @staticmethod
    def _display_date(raw_ts: str) -> str:
        """Convert a raw UTC ISO timestamp to display-timezone YYYY-MM-DD (lowercased)."""
        if not raw_ts:
            return ""
        try:
            # Shared, memoised conversion: the proxy's date filter fills it, so a
            # popup sweep after a filter change converts nothing again.
            from evtx_tool.gui.models import display_date as _display_date
            return _display_date(raw_ts)
        except Exception:
            return str(raw_ts)[:10].lower()

    def run(self) -> None:
        if self._col_key not in self._ALLOWED_KEYS and not self._col_key.startswith("custom:"):
            self.finished.emit(ColValues())
            return
        try:
            counts: dict[str, int] = {}
            has_excl = bool(self._cascade_excludes)
            has_incl = bool(self._cascade_includes)
            custom_id = (int(self._col_key[7:]) if self._col_key.startswith("custom:") else None)
            if custom_id is not None:
                from evtx_tool.gui.models import custom_value as _custom_value
            _cancel = self._cancel_check
            for _i, ev in enumerate(self._events):
                if _cancel is not None and not (_i & 2047) and _cancel():
                    return
                # ── Cascade filter (same AND logic as proxy filterAcceptsRow) ──
                if has_excl:
                    skip = False
                    for k, excl_set in self._cascade_excludes.items():
                        if self._ev_val(ev, k) in excl_set:
                            skip = True
                            break
                    if skip:
                        continue
                if has_incl:
                    skip = False
                    for k, incl_set in self._cascade_includes.items():
                        if self._ev_val(ev, k) not in incl_set:
                            skip = True
                            break
                    if skip:
                        continue
                # Extract the column value; virtual keys need special treatment.
                if self._col_key == "timestamp_date":
                    # Use display-timezone date so popup values match the table.
                    s = self._display_date(ev.get("timestamp", ""))
                elif self._col_key == "timestamp_hour":
                    # The date tree's hour level; read ev["timestamp_hour"],
                    # which no event has, so it came back empty (Gemini 3-18).
                    from evtx_tool.gui.models import display_hour
                    s = display_hour(ev.get("timestamp", ""))
                elif self._col_key == "log":
                    s = str(ev.get("log") or ev.get("channel", ""))
                elif custom_id is not None:
                    s = _custom_value(ev, custom_id)
                else:
                    raw = ev.get(self._col_key)
                    if raw is None:
                        continue
                    s = str(raw)
                # Full-dataset search filter: skip values that don't contain the
                # search term (case-insensitive substring), so the top-1000 cap
                # is applied to MATCHING values rather than all distinct values.
                if self._search_term and self._search_term not in s.lower():
                    continue
                # A custom column's empty value is information (the event lacks
                # the field, or is outside the column's filter), so it is
                # offered as "(empty)" to filter on.  So is an empty field
                # (a blank Computer, Channel or User): Juggernaut's popup
                # counts it ("WHERE ... IS NOT NULL" keeps ''), this one left
                # it out, so those events could not be picked here and the
                # counts did not add up (Gemini audit 5-10 part 2).  A missing
                # field (None, NULL in Juggernaut) and an unreadable time stay
                # out in both.
                if s or custom_id is not None or self._col_key not in ("timestamp_date", "timestamp_hour"):
                    counts[s] = counts.get(s, 0) + 1
            lim = popup_limit(self._col_key, self._search_term)
            items = sorted(counts.items(), key=lambda x: -x[1])
            self.finished.emit(ColValues(items if lim is None else items[:lim], total=len(counts)))
        except Exception as exc:
            logger.warning("NormalColValueWorker: col_key=%r  error: %s",
                           self._col_key, exc)
            self.finished.emit(ColValues())


class NormalColValuePrewarmWorker(QThread):
    """Normal-mode equivalent of ColValuePrewarmWorker: all columns, ONE thread.

    Deliberately sequential.  Starting one thread per filterable column meant
    ~15 threads each iterating the whole visible event list in Python; they
    contend on the GIL and stutter the very UI this prewarm exists to keep
    smooth.  One pass, one thread, results emitted per column.
    """

    column_ready = Signal(str, object)    # (col_key, ColValues)
    finished_all = Signal()

    def __init__(self, events_by_col: dict, parent=None):
        super().__init__(parent)
        # {col_key: [events]} — the caller resolves the visible slice per
        # column, because a column's own quick filter is excluded from it.
        self._events_by_col = dict(events_by_col)
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    def run(self) -> None:
        try:
            for col_key, events in self._events_by_col.items():
                if self._cancel:
                    return
                # Reuse NormalColValueWorker's counting verbatim rather than
                # copying it: two implementations of "what values does this
                # column have" would drift, and the popup would then disagree
                # with itself depending on whether it came from the cache.
                # run() is called directly, so it executes on THIS thread.
                try:
                    sub = NormalColValueWorker(events, col_key, cancel_check=lambda: self._cancel)
                    box: list = []
                    sub.finished.connect(box.append)
                    sub.run()
                    vals = box[0] if box else ColValues()
                except Exception as exc:
                    logger.warning("normal prewarm: col=%r error: %s", col_key, exc)
                    continue
                if self._cancel:
                    return
                self.column_ready.emit(col_key, vals)
        finally:
            try:
                self.finished_all.emit()
            except RuntimeError:
                pass


def _grouped_sql(expr: str, where: str, limit: "int | None") -> str:
    """{value, count, number of distinct values} -- COUNT(*) OVER () counts the
    groups before LIMIT, so the popup can say how many values exist."""
    return (f"SELECT {expr}, COUNT(*), COUNT(*) OVER () FROM events WHERE {where} "
            f"GROUP BY {expr} ORDER BY COUNT(*) DESC" + (f" LIMIT {int(limit)}" if limit else ""))


def _col_values(rows) -> ColValues:
    return ColValues({(str(r[0]) if r[0] is not None else ""): r[1] for r in rows},
                     total=(rows[0][2] if rows else 0))


class ColValuePrewarmWorker(QThread):
    """Compute column-popup values for MANY columns up front, on one thread.

    Clicking a column header used to start a query and only show the popup when
    it came back.  Each query is fast (20-130 ms on 1.7M rows), but the click
    path also builds up to 1000 checkboxes on the GUI thread (~99 ms), and
    nothing at all appears in between -- so the popup feels like it lags.

    Running the queries once when a filter settles, into a cache keyed by the
    exact cascade, removes the query from the click path entirely.  One
    connection is reused for every column; results are emitted per column so
    the earliest ones are usable before the sweep finishes.
    """

    column_ready = Signal(str, object)   # (col_key, ColValues)
    finished_all = Signal()

    def __init__(self, arrow_table: "pa.Table", col_keys: list,
                 where_sql: "str | None" = None,
                 where_params: "list | None" = None,
                 parent=None):
        super().__init__(parent)
        self._table        = arrow_table
        self._col_keys     = list(col_keys)
        self._where_sql    = where_sql
        self._where_params = list(where_params or [])
        self._cancel       = False
        self._con          = None

    def cancel(self) -> None:
        """Stop the sweep, including a query already running inside DuckDB.

        The flag alone is only read between queries, so a long GROUP BY ran to
        its end after cancel() -- past the window's teardown, which then
        destroyed a running thread (native abort on Exit, Codex audit-5b
        A5B-PREWARM-EXIT).  interrupt() makes the running execute() raise."""
        self._cancel = True
        con = self._con
        if con is not None:
            try:
                con.interrupt()
            except Exception:
                pass

    def run(self) -> None:
        con = None
        try:
            import duckdb
            con = duckdb.connect()
            self._con = con
            if self._cancel:
                return
            con.register("events", self._table)
            for col_key in self._col_keys:
                if self._cancel:
                    return
                expr = resolve_col_expr(col_key)
                if not expr:
                    continue
                try:
                    clauses = []
                    params  = list(self._where_params)
                    if self._where_sql:
                        clauses.append(f"({self._where_sql})")
                    clauses.append(f"{expr} IS NOT NULL")
                    rows = con.execute(_grouped_sql(expr, " AND ".join(clauses),
                                                    popup_limit(col_key)), params).fetchall()
                except Exception as exc:
                    if self._cancel:
                        return              # interrupted by cancel(): not an error
                    # One bad column must not abandon the rest of the sweep.
                    logger.warning("prewarm: col_key=%r error: %s", col_key, exc)
                    continue
                if self._cancel:
                    return
                self.column_ready.emit(col_key, _col_values(rows))
        except Exception as exc:
            logger.warning("ColValuePrewarmWorker failed: %s", exc)
        finally:
            self._con = None
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
            try:
                self.finished_all.emit()
            except RuntimeError:
                pass


class ColValueWorker(QThread):
    """
    Run GROUP BY COUNT(*) on a background thread using an in-memory DuckDB
    connection registered against the Arrow table from ArrowTableModel.

    Accepts a pa.Table (not a parquet_dir string) — no file I/O, no lock
    conflicts, no dependency on the defunct open_session_duck() function.
    """

    finished = Signal(object)   # ColValues

    def __init__(self, arrow_table: "pa.Table", col_key: str,
                 where_sql: "str | None" = None,
                 where_params: "list | None" = None,
                 search_term: str = "",
                 parent=None):
        super().__init__(parent)
        self._table        = arrow_table
        self._col_key      = col_key
        self._where_sql    = where_sql
        self._where_params = list(where_params or [])
        # When set, an extra LIKE clause restricts the GROUP BY to values that
        # contain this term, so the top-1000 cap applies to MATCHING values —
        # letting the popup's search surface rare values (e.g. a specific
        # correlation_id) that fall outside the default top-1000.
        self._search_term  = (search_term or "").strip().lower()

    def run(self) -> None:
        # resolve_col_expr handles timestamp_date specially — its expression
        # depends on the current display-TZ state and must be rebuilt fresh.
        expr = resolve_col_expr(self._col_key)
        if not expr:
            self.finished.emit(ColValues())
            return
        try:
            import duckdb
            con = duckdb.connect()
            con.register("events", self._table)
            try:
                clauses: list[str] = []
                params:  list      = list(self._where_params)
                if self._where_sql:
                    clauses.append(f"({self._where_sql})")
                clauses.append(f"{expr} IS NOT NULL")
                if self._search_term:
                    # Escape LIKE metacharacters so the user's literal text is
                    # matched verbatim (a correlation_id may contain '_').
                    esc = (self._search_term.replace("\\", "\\\\")
                                            .replace("%", "\\%")
                                            .replace("_", "\\_"))
                    clauses.append(
                        f"LOWER(CAST({expr} AS VARCHAR)) LIKE ? ESCAPE '\\'"
                    )
                    params.append(f"%{esc}%")
                where = " AND ".join(clauses)
                rows = con.execute(_grouped_sql(expr, where, popup_limit(self._col_key, self._search_term)),
                                   params).fetchall()
                self.finished.emit(_col_values(rows))
            finally:
                con.close()
        except Exception as exc:
            logger.warning("ColValueWorker: col_key=%r  error: %s", self._col_key, exc)
            self.finished.emit(ColValues())
