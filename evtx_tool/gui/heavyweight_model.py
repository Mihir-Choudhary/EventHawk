"""
ArrowTableModel — in-memory Apache Arrow QAbstractTableModel (Architecture 1).

Data flow:
  1. load_arrow_table(parquet_dir) reads Parquet shards into a single pa.Table
     (~114 MB for 6M rows with dictionary-encoded string columns).
  2. ArrowTableModel wraps that table. data() reads Arrow buffers directly —
     O(1) per cell, zero I/O, zero background threads during scroll.
  3. _FilterThread (single QThread) owns one in-memory DuckDB connection
     registered against the full Arrow table. Filter changes are dispatched to
     the thread's queue; stale results are discarded via generation counter.
  4. event_data_json is lazy-loaded from Parquet on row selection (<20 ms on
     SSD). An LRU cache of 100 entries avoids repeated Parquet I/O.

This eliminates every failure mode of the previous worker-per-scroll design:
  no file lock conflicts, no OOM from concurrent allocations, no scroll storms.
"""

from __future__ import annotations

import json
import logging
import os
import queue as _queue_module
from collections import OrderedDict
from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel, QModelIndex, Qt, QThread, Signal, Slot,
)
from PySide6.QtGui import QFont

logger = logging.getLogger(__name__)

# ── Shared column/colour imports from the normal-mode model ───────────────────

from evtx_tool.gui.models import (
    COLUMNS,
    COL_ATTACK,
    COL_CHANNEL,
    COL_COMPUTER,
    COL_CORR_ID,
    COL_EID,
    COL_KERN_TIME,
    COL_KEYWORDS,
    COL_LEVEL,
    COL_LOG,
    COL_NUM,
    COL_OPCODE,
    COL_PID,
    COL_PROC_ID,
    COL_PROC_TIME,
    COL_PROVIDER,
    COL_RECORD_ID,
    COL_EVENT_RECORD_ID,
    COL_SID,
    COL_SOURCE,
    COL_TID,
    COL_TS,
    COL_USER,
    COL_USER_TIME,
    apply_tz,
)

# ── Colour palette ─────────────────────────────────────────────────────────────

def _refresh_theme_colors(_theme: str | None = None) -> None:
    """Rebuild the cached QColors for the active theme."""
    global _LEVEL_FG, _BG_NORMAL, _BG_ALT, _BG_BOOKMARK, _COLOR_GRAY
    from evtx_tool.gui.theme import qc
    _LEVEL_FG = {
        "Critical":    qc("#a01800"),
        "Error":       qc("#a01800"),
        "Warning":     qc("#7a4c00"),
        "Information": qc("#1e1a14"),
        "Verbose":     qc("#5a4e42"),
        "LogAlways":   qc("#5a4e42"),
    }
    _BG_NORMAL   = qc("#f5f0e8")
    _BG_ALT      = qc("#ede8d8")
    _BG_BOOKMARK = qc("#e8c96e")   # amber highlight for bookmarked rows
    _COLOR_GRAY  = qc("#5a4e42")   # readable on both row colours, both themes (audit UX-3)


_LEVEL_FG: dict = {}

_refresh_theme_colors()
__import__("evtx_tool.gui.theme", fromlist=["add_theme_listener"]).add_theme_listener(
    _refresh_theme_colors)

class _PreparedValues:
    """A custom column's values and sort keys, already Arrow arrays."""
    __slots__ = ("values", "sort_keys")

    def __init__(self, values, sort_keys):
        self.values, self.sort_keys = values, sort_keys


# Boolean column marking the rows of a key filter (IOC pivot, bookmarks,
# sessions); see ArrowTableModel.apply_bookmark_filter.
_KEY_SEL_COL = "_key_sel"
# The last mask computed: (key set, data signature, mask).  One entry.
_KEY_SEL_CACHE: dict = {}

# ── Visible window cache size ──────────────────────────────────────────────────
# Rows loaded from Arrow per slice — amortises Python/C++ boundary call overhead.
_CACHE_WINDOW = 600

# LRU cap for lazy-loaded event_data_json blobs.
_EVENT_DATA_CACHE_SIZE = 100

# ── Sort column map (Arrow column name → used by sort_by) ─────────────────────
_SORT_COL_MAP: dict[int, str] = {
    COL_NUM:       "row_id",
    COL_EID:       "event_id",
    COL_LEVEL:     "level_name",
    COL_TS:        "timestamp_utc",
    COL_COMPUTER:  "computer",
    COL_CHANNEL:   "channel",
    COL_USER:      "user_id",
    COL_SOURCE:    "source_file",
    COL_RECORD_ID: "record_id",
    COL_EVENT_RECORD_ID: "event_record_id",
    COL_PROVIDER:  "provider",
    # Extended columns.  A column absent from this map is silently unsortable
    # (sort() returns early), so every extended column that HAS an Arrow
    # column is listed.  Each maps to the same column its data() branch
    # displays, so the order matches what is on screen.  processor_id,
    # session_id, kernel_time, user_time and processor_time have no Arrow
    # column -- they exist only in the normal-mode event dict -- so they stay
    # unsortable here rather than being mapped to something approximate.
    COL_KEYWORDS:  "keywords",
    COL_OPCODE:    "opcode",
    COL_LOG:       "channel",      # data() renders channel for the Log column
    COL_PID:       "process_id",
    COL_TID:       "thread_id",
    COL_CORR_ID:   "correlation_id",
}

# ── Text-search expression — single canonical definition lives in filter_sql ───
# Imported so apply_text_filter() and filter_sql._term_clause() always use the
# exact same blob. No risk of the two drifting out of sync.
from evtx_tool.core.heavyweight.filter_sql import SEARCH_TEXT_EXPR as _ARROW_SEARCH_EXPR  # noqa: E402
from evtx_tool.core.heavyweight.sql_paths import sql_path_list as _sql_path_list  # Gemini 13-01
from evtx_tool.core.filters import ci_lower  # noqa: E402


# ── Single filter background thread ───────────────────────────────────────────

class _FilterThread(QThread):
    """
    Owns one in-memory DuckDB connection registered against the full Arrow table.
    Receives filter specs from a SimpleQueue. Drains the queue before executing
    so that rapid filter changes only process the latest request (never stale).
    Emits ``done(filtered_table, generation)`` on the main thread via Qt signal.

    Two-phase filtering when conditions are present:
      Phase 1 — metadata WHERE clause against Arrow table (no I/O)
      Phase 2 — condition clauses against event_data_json in Parquet shards via JOIN

    Sorting happens HERE, not on the GUI thread.  It used to run in
    ``_on_filter_done`` (a Slot, i.e. the main thread) and again in ``sort()``,
    so every filter change and every column-header click blocked the UI for the
    length of a full-table sort — the busy indicator could not even repaint,
    because the thread it lives on was the one stalled.  On the common
    metadata-only path the sort is now fused into the DuckDB query as ORDER BY,
    so DuckDB sorts row_ids in parallel and ``take()`` yields an already-ordered
    table with no separate Arrow sort pass at all.
    """

    done = Signal(object, int)   # (pa.Table, generation)
    # The rows every filter EXCEPT the quick filters leaves, when the text
    # search or field conditions are on (they need the Parquet shards, so a
    # column popup cannot add them as SQL): the popups count over these.
    # None when the in-memory SQL is the whole filter (Gemini 5-03, PR19-5).
    popup_base = Signal(object, int)   # (pa.Table | None, generation)
    # A filter that could not be run: the view falls back to showing more
    # (never fewer) events, and the user must be told (Codex audit-5 E5-05).
    failed = Signal(str)

    def __init__(self, full_table: "pa.Table", parquet_dir: str = "", parent=None):
        super().__init__(parent)
        self._full_table   = full_table
        self._parquet_dir  = parquet_dir
        self._q: _queue_module.SimpleQueue = _queue_module.SimpleQueue()
        self._shard_paths: list | None = None  # loaded lazily on first condition query
        # Last emitted result + the keys that produced it.  A column-header
        # click changes only the sort, so the (expensive) filter is reused and
        # just re-ordered instead of being run again.
        self._last_fkey:   tuple | None = None
        self._last_sort:   tuple | None = None
        self._last_result: object       = None
        # The sorted, UNFILTERED table for the current sort: going back to "no
        # filter" (Clear All, removing the last layer) re-ran an ORDER BY over
        # every row and re-gathered every row each time -- about 0.9 s on 1.7M
        # rows (dynamic filter timing, 2026-11-01).  Arrow tables are immutable,
        # so the cached one can be handed out again; one sort key is kept.
        self._unfiltered: dict = {}

    # ── Shard manifest loader (cached) ────────────────────────────────────────
    def _get_shard_paths(self) -> list:
        if self._shard_paths is not None:
            return self._shard_paths
        import json as _json_lib
        manifest = os.path.join(self._parquet_dir, "parquet_manifest.json")
        try:
            with open(manifest) as fh:
                self._shard_paths = _json_lib.load(fh)
        except Exception as exc:
            logger.warning("_FilterThread: cannot load shard manifest: %s", exc)
            self._shard_paths = []
        return self._shard_paths

    # ── Sort helpers ──────────────────────────────────────────────────────────
    # Whitelist: _SORT_COL_MAP is the only producer of sort columns, but the
    # value is interpolated into SQL, so it is validated rather than trusted.
    _SORTABLE = frozenset(_SORT_COL_MAP.values())

    @classmethod
    def _sort_keys(cls, sort_col: str, sort_asc: bool) -> list:
        """Arrow sort keys, with the forensic tiebreaker preserved."""
        if sort_col not in cls._SORTABLE and not sort_col.startswith("cc_"):
            sort_col = "timestamp_utc"
        direction = "ascending" if sort_asc else "descending"
        if sort_col == "timestamp_utc":
            # record_id tiebreaker on timestamp sorts: same-second events (the
            # overwhelming majority in Security logs) get deterministic,
            # log-write order instead of arbitrary shard-interleave order.
            return [(sort_col, direction), ("record_id", direction)]
        return [(sort_col, direction)]

    @classmethod
    def _order_by_sql(cls, sort_col: str, sort_asc: bool) -> str:
        """The same ordering as _sort_keys(), expressed for DuckDB."""
        if sort_col not in cls._SORTABLE and not sort_col.startswith("cc_"):
            sort_col = "timestamp_utc"
        direction = "ASC" if sort_asc else "DESC"
        if sort_col == "timestamp_utc":
            return f"timestamp_utc {direction}, record_id {direction}"
        # Channel and Source File sort on what their cells show: the channel
        # without "Microsoft-Windows-", the file name without its folder --
        # as Normal mode does (Gemini audit 5-07).
        if sort_col == "channel":
            return (f"regexp_replace(channel, '^Microsoft-Windows-', '') {direction} NULLS LAST, "
                    f"channel {direction}")
        if sort_col == "source_file":
            return (f"regexp_replace(source_file, '^.*[\\\\/]', '') {direction} NULLS LAST, "
                    f"source_file {direction}")
        return f"{sort_col} {direction}"

    def _order_result(self, con, result, sort_col: str, sort_asc: bool):
        """Order an already-filtered result via DuckDB.

        Arrow's ``sort_by`` raises on dictionary-encoded columns -- which is how
        every string column in this table is stored (computer, channel,
        provider, source_file, user_id, level_name).  The old code caught that
        and fell through to "returning unsorted result", so sorting the grid by
        any of those columns silently displayed UNSORTED rows.  DuckDB sorts
        them correctly, and in parallel.

        Every result here is derived from _full_table, so it always carries the
        row_id column; ordering the ids and re-taking is equivalent to ordering
        the rows, and take() preserves dictionary encoding.
        """
        if len(result) == 0:
            return result
        import pyarrow as pa
        try:
            con.register("_ord_keep", pa.table({"row_id": result["row_id"]}))
            try:
                ids = con.execute(
                    f"SELECT e.row_id FROM events e "
                    f"JOIN _ord_keep k ON e.row_id = k.row_id "
                    f"ORDER BY {self._order_by_sql(sort_col, sort_asc)}"
                ).fetch_arrow_table()["row_id"]
            finally:
                try:
                    con.unregister("_ord_keep")
                except Exception:
                    pass
            return self._full_table.take(ids)
        except Exception as exc:
            logger.warning("DuckDB ordering failed (%s) — falling back to Arrow", exc)
            return self._sort_table(result, sort_col, sort_asc)

    def _sort_table(self, table, sort_col: str, sort_asc: bool):
        """Sort an Arrow table, falling back to the un-tiebroken order."""
        try:
            return table.sort_by(self._sort_keys(sort_col, sort_asc))
        except Exception as exc:
            logger.warning("Sort failed (%s) — retrying without tiebreaker", exc)
            try:
                direction = "ascending" if sort_asc else "descending"
                return table.sort_by([(sort_col, direction)])
            except Exception:
                logger.warning("Sort failed entirely — returning unsorted result")
                return table

    def _metadata_filter(self, con, where_sql: str, params: list,
                         sort_col: str, sort_asc: bool):
        """Metadata-only filter with the sort fused in as ORDER BY.

        Fetches only row_ids and take()s from full_table: take() preserves
        dictionary encoding and shares the underlying string buffers, avoiding
        a ~1.7 GB unencoded copy that SELECT * would materialise.

        Uses fetch_arrow_table() (Arrow C-interface) rather than fetchnumpy():
        modern pyarrow (14+) makes numpy OPTIONAL, so a box can have
        pyarrow+duckdb (Juggernaut active) but no numpy.  fetchnumpy() then
        raised "No module named 'numpy'", which the caller's except turned into
        result=full_table -- silently showing EVERY event for any filtered view.
        """
        row_ids = con.execute(
            f"SELECT row_id FROM events WHERE {where_sql} "
            f"ORDER BY {self._order_by_sql(sort_col, sort_asc)}",
            params,
        ).fetch_arrow_table()["row_id"]
        return self._full_table.take(row_ids)

    # ── Two-phase condition post-filter ───────────────────────────────────────
    def _apply_with_conditions(self, con, where_sql: str, params: list, conditions_cfg: dict):
        """
        Phase 1: metadata filter via Arrow/DuckDB → (row_id, record_id) pairs.
        Phase 2: condition clauses via parquet_scan JOIN → passing record_ids.
        Phase 3: take() from full_table using row_ids that survived both phases.
        """
        import duckdb
        import pyarrow as pa
        from evtx_tool.core.heavyweight.filter_sql import filter_config_to_sql

        # Phase 1 — metadata filter
        # Select source_file alongside record_id so the Phase 2 JOIN uses a
        # composite (record_id, source_file) key — bare record_id is not unique
        # across multi-file loads and would mix rows from different files.
        # Arrow, not Python lists — see the note in _apply_with_full_text_search:
        # per-row Python work here holds the GIL and freezes the window.
        p1 = con.execute(
            f"SELECT row_id AS _p1_row, record_id AS _p1_rid, "
            f"       source_file AS _p1_src "
            f"FROM events WHERE {where_sql}",
            params,
        ).fetch_arrow_table()
        if p1.num_rows == 0:
            return self._full_table.slice(0, 0)   # empty, preserve schema
        row_ids = p1["_p1_row"]

        # Phase 2 — condition filter via Parquet
        shards = self._get_shard_paths()
        if not shards:
            # Raise: the caller reports it, so the view is never taken for
            # filtered when the conditions were not applied (Gemini 3-07).
            raise RuntimeError("no Parquet shard list: the field conditions cannot be applied")

        cond_sql, cond_params = filter_config_to_sql(conditions_cfg)
        if cond_sql == "1=1":
            return self._full_table.take(row_ids)

        quoted = _sql_path_list(shards)[1:-1]   # Gemini 3-07
        try:
            con2 = duckdb.connect()
            # Composite (record_id, source_file) key prevents cross-file matches
            # Column names deliberately DO NOT match the Parquet columns.
            # SEARCH_TEXT_EXPR_FULL and the condition SQL reference bare column
            # names (source_file, event_id, ...); with a probe table that also
            # had "source_file", DuckDB raised "Ambiguous reference to column
            # name" and the except below swallowed it -- silently showing the
            # UNFILTERED metadata result as if the search had been applied.
            con2.register("_p1_ids", p1)
            # SEMI JOIN for the same reason as the full-text path: one row per
            # candidate, never one per matching Parquet row.
            phase2_sql = (
                f"SELECT f._p1_row AS row_id FROM _p1_ids f "
                f"SEMI JOIN parquet_scan([{quoted}]) p "
                f"  ON (p.record_id = f._p1_rid AND p.source_file = f._p1_src "
                f"      AND ({cond_sql}))"
            )
            keep_ids = con2.execute(phase2_sql, cond_params).fetch_arrow_table()["row_id"]
            con2.close()
        except Exception as exc:
            # Same fail-open hazard as the main filter loop: the user's field
            # conditions are silently DROPPED and the metadata-only (over-
            # inclusive) result is shown.  Make it loud — results are unreliable.
            logger.error(
                "Condition post-filter FAILED (%s) — conditions NOT applied; "
                "showing metadata-only (over-inclusive) result, UNRELIABLE", exc,
            )
            self.failed.emit(f"The field conditions could not be applied: {exc}")
            return self._full_table.take(row_ids)

        # Phase 3 — the JOIN already returned the surviving row ids.
        if len(keep_ids) == 0:
            return self._full_table.slice(0, 0)
        return self._full_table.take(keep_ids)

    # ── Full-text search via Parquet ──────────────────────────────────────────
    def _apply_with_full_text_search(
        self,
        con,
        where_sql_no_text: str,
        params_no_text: list,
        conditions_cfg: dict,
        text_search_cfg: dict,
    ):
        """
        Two-phase full-text search that includes event_data_json.

        Phase 1: run all non-text, non-condition metadata filters against the
                 Arrow table (fast, zero I/O) → candidate (row_id, record_id) pairs.
        Phase 2: run CONTAINS(SEARCH_TEXT_EXPR_FULL, term) AND optional condition
                 clauses against the Parquet shards for those candidates.
                 SEARCH_TEXT_EXPR_FULL concatenates all metadata columns PLUS
                 event_data_json, so paths, package names, process names etc. are
                 all matched even though event_data_json is not in the Arrow table.
        Phase 3: take() the surviving row_ids from full_table.

        Falls back to the metadata-only result if the Parquet scan fails.
        """
        import duckdb
        import pyarrow as pa
        from evtx_tool.core.heavyweight.filter_sql import (
            text_config_to_parquet_sql,
            filter_config_to_sql,
        )

        # Phase 1 — non-text metadata filter via Arrow
        # Select source_file so Phase 2 can use composite (record_id, source_file)
        # key — bare record_id is not unique across multi-file loads.
        # Kept in ARROW, never materialised into Python lists.  fetchall()
        # here returned one tuple per candidate row -- 1.7M of them on an
        # unfiltered search -- and the list/set comprehensions that followed
        # walked them several more times.  All of that holds the GIL, which
        # starved the GUI thread: measured 1291 ms of frozen window during a
        # text search, even though the work was on a worker.
        p1 = con.execute(
            f"SELECT row_id AS _p1_row, record_id AS _p1_rid, "
            f"       source_file AS _p1_src "
            f"FROM events WHERE {where_sql_no_text}",
            params_no_text,
        ).fetch_arrow_table()
        if p1.num_rows == 0:
            return self._full_table.slice(0, 0)
        row_ids = p1["_p1_row"]

        # Phase 2 — CONTAINS + optional conditions via Parquet
        shards = self._get_shard_paths()
        if not shards:
            raise RuntimeError("no Parquet shard list: the event data cannot be searched")

        # text_search_cfg may be a single config or several (the Advanced
        # Filter's term and the quick toolbar term are independent legs and
        # must AND together -- one must never silently replace the other, and
        # each keeps its own regex/exclude/case flags).
        _cfgs = (text_search_cfg if isinstance(text_search_cfg, (list, tuple))
                 else [text_search_cfg])
        _sqls, text_params = [], []
        for _c in _cfgs:
            if not (_c or {}).get("text_search"):
                continue
            _sql, _prm = text_config_to_parquet_sql(_c)
            if _sql != "1=1":
                _sqls.append(f"({_sql})")
                text_params.extend(_prm)
        text_sql = " AND ".join(_sqls) if _sqls else "1=1"
        if text_sql == "1=1":
            return self._full_table.take(row_ids)

        # Combine with conditions if any
        has_cond = bool(conditions_cfg.get("conditions"))
        if has_cond:
            cond_sql, cond_params = filter_config_to_sql(conditions_cfg)
            if cond_sql != "1=1":
                phase2_where  = f"({text_sql}) AND ({cond_sql})"
                phase2_params = text_params + cond_params
            else:
                phase2_where  = text_sql
                phase2_params = text_params
        else:
            phase2_where  = text_sql
            phase2_params = text_params

        quoted = _sql_path_list(shards)[1:-1]   # Gemini 3-07
        try:
            con2 = duckdb.connect()
            # Composite (record_id, source_file) key — prevents cross-file row matches
            # Column names deliberately DO NOT match the Parquet columns.
            # SEARCH_TEXT_EXPR_FULL and the condition SQL reference bare column
            # names (source_file, event_id, ...); with a probe table that also
            # had "source_file", DuckDB raised "Ambiguous reference to column
            # name" and the except below swallowed it -- silently showing the
            # UNFILTERED metadata result as if the search had been applied.
            con2.register("_p1_ids", p1)
            # SEMI JOIN, not a plain join: a join emits one row per matching
            # PARQUET row, so a (record_id, source_file) key present twice — the
            # same file ingested twice, which does happen — returned the event
            # twice.  The code this replaced collapsed that through a Python
            # set(); SEMI JOIN keeps exactly one row per candidate without it.
            # Measured on 1.7M rows: SEMI JOIN 2.21s, plain JOIN 2.21s,
            # EXISTS 5.24s — the correct operator is also the fast one, so
            # there is nothing to trade off here.
            phase2_sql = (
                f"SELECT f._p1_row AS row_id FROM _p1_ids f "
                f"SEMI JOIN parquet_scan([{quoted}]) p "
                f"  ON (p.record_id = f._p1_rid AND p.source_file = f._p1_src "
                f"      AND ({phase2_where}))"
            )
            keep_ids = con2.execute(phase2_sql, phase2_params).fetch_arrow_table()["row_id"]
            con2.close()
        except Exception as exc:
            # Fail-open: the full-text term is silently DROPPED and the
            # metadata-only (over-inclusive) result is shown.  Make it loud.
            logger.error(
                "Full-text Phase 2 Parquet scan FAILED (%s) — text search NOT "
                "applied; showing metadata-only (over-inclusive) result, UNRELIABLE",
                exc,
            )
            self.failed.emit(f"The text search could not be applied: {exc}")
            return self._full_table.take(row_ids)

        # Phase 3 — the JOIN already returned the surviving row ids.
        if len(keep_ids) == 0:
            return self._full_table.slice(0, 0)
        return self._full_table.take(keep_ids)

    # ── Main loop ─────────────────────────────────────────────────────────────
    def run(self) -> None:
        import duckdb
        con = duckdb.connect()
        # Was min(4, cpu): the parser gets cpu-1 workers, so on a 12-core box
        # parsing ran 11-wide while the interactive filter — the one the analyst
        # actually waits on — ran 4-wide.  This runs on a background thread, so
        # the only core that must stay free is the GUI's.
        con.execute(f"SET threads={max(2, min((os.cpu_count() or 4) - 1, 16))}")
        con.register("events", self._full_table)
        registered = self._full_table

        while True:
            item = self._q.get()          # blocks until request arrives
            if item is None:
                break                     # shutdown sentinel
            (gen, where_sql, params, conditions_cfg,
             text_search_cfg, sort_col, sort_asc, noquick) = item

            # Drain queue — only the latest request matters.
            while not self._q.empty():
                item = self._q.get_nowait()
                if item is None:
                    con.close()
                    return
                (gen, where_sql, params, conditions_cfg,
                 text_search_cfg, sort_col, sort_asc, noquick) = item

            # A custom column swaps in a new table (ArrowTableModel._set_table);
            # queries must see it, not the one registered at start.
            if registered is not self._full_table:
                con.unregister("events")
                con.register("events", self._full_table)
                registered = self._full_table

            has_conditions = bool(conditions_cfg.get("conditions"))
            _tc = (text_search_cfg if isinstance(text_search_cfg, (list, tuple))
                   else [text_search_cfg])
            has_full_text  = any((c or {}).get("text_search") for c in _tc)

            # A column-header click changes only (sort_col, sort_asc).  Re-running
            # the filter for that would be pure waste, so the previous result is
            # reused and merely re-ordered; an identical repeat is emitted as-is.
            # The table is part of the key: a result computed over the table
            # before a custom column was added must never be handed out again.
            fkey = (id(registered), where_sql, tuple(params),
                    repr(conditions_cfg), repr(text_search_cfg))
            skey = (sort_col, sort_asc)
            if fkey == self._last_fkey and self._last_result is not None:
                if skey == self._last_sort:
                    try:
                        self.done.emit(self._last_result, gen)
                    except RuntimeError:
                        pass
                    continue
                result = self._order_result(con, self._last_result, sort_col, sort_asc)
                self._last_sort, self._last_result = skey, result
                try:
                    self.done.emit(result, gen)
                except RuntimeError:
                    pass
                continue

            sorted_in_sql = False
            try:
                if where_sql == "1=1" and not params and not has_conditions and not has_full_text:
                    result = self._unfiltered.get((id(registered), skey))
                    if result is None:
                        result = self._metadata_filter(con, where_sql, params, sort_col, sort_asc)
                        self._unfiltered = {(id(registered), skey): result}
                    sorted_in_sql = True
                elif not has_conditions and not has_full_text:
                    # Metadata-only (including the unfiltered "1=1" case).  This
                    # used to short-circuit to `result = self._full_table` when
                    # unfiltered, which then needed an Arrow sort that could not
                    # order dictionary columns; ordering in SQL is both correct
                    # and parallel, and take() still preserves dict encoding.
                    result = self._metadata_filter(con, where_sql, params,
                                                   sort_col, sort_asc)
                    sorted_in_sql = True
                elif has_full_text:
                    # Full-text search: Phase 2 Parquet scan includes event_data_json.
                    # Handles conditions too if both are set.
                    result = self._apply_with_full_text_search(
                        con, where_sql, params, conditions_cfg, text_search_cfg
                    )
                else:
                    # Two-phase: metadata via Arrow + conditions via Parquet.
                    result = self._apply_with_conditions(con, where_sql, params, conditions_cfg)
                    sorted_in_sql = False
                # The column popups' rows (see popup_base).  Computed before
                # the result is announced, so a popup opened when the filter
                # settles already has them.
                base = None
                if has_conditions or has_full_text:
                    nq_sql, nq_params = noquick or (where_sql, params)
                    if (nq_sql, list(nq_params)) == (where_sql, list(params)):
                        base = result
                    elif has_full_text:
                        base = self._apply_with_full_text_search(
                            con, nq_sql, list(nq_params), conditions_cfg, text_search_cfg)
                    else:
                        base = self._apply_with_conditions(con, nq_sql, list(nq_params), conditions_cfg)
                try:
                    self.popup_base.emit(base, gen)
                except RuntimeError:
                    pass
            except Exception as exc:
                # NOTE: this fallback shows the FULL table (fail-open).  That is
                # a forensic-integrity hazard — a filtered view silently showing
                # every event — so make the failure loud rather than a debug
                # aside.  The fallback semantics are intentionally left unchanged
                # here (over-inclusion is noticeable; fail-closed would hide
                # evidence); changing them is a separate, deliberate decision.
                logger.error(
                    "Filter thread FAILED (%s) — showing ALL rows unfiltered; "
                    "results are UNRELIABLE for where=%r", exc, where_sql,
                )
                self.failed.emit(f"The filter could not be applied: {exc}")
                result = self._full_table   # on error, show all rows (see note)
                sorted_in_sql = False
                try:
                    self.popup_base.emit(None, gen)   # popups: the in-memory filter only
                except RuntimeError:
                    pass

            if not sorted_in_sql:
                result = self._order_result(con, result, sort_col, sort_asc)

            self._last_fkey, self._last_sort, self._last_result = fkey, skey, result

            try:
                self.done.emit(result, gen)
            except RuntimeError:
                pass  # model already destroyed

        con.close()

    def request(self, gen: int, where_sql: str, params: list,
                conditions_cfg: dict = None, text_search_cfg: dict = None,
                sort_col: str = "timestamp_utc", sort_asc: bool = True,
                noquick: "tuple | None" = None) -> None:
        """*noquick*: (where_sql, params) of every layer except the quick
        filters, for the column popups' rows (see popup_base)."""
        self._q.put((gen, where_sql, params, conditions_cfg or {},
                     text_search_cfg or {}, sort_col, sort_asc, noquick))

    def stop(self) -> None:
        self._q.put(None)
        self.wait(3000)


# ── Compatibility shim kept for any code that imports _register_regexp ─────────
def _register_regexp(con) -> None:
    """No-op — regexp_matches() is built into DuckDB. Kept for import compat."""
    pass


# ── Main model ────────────────────────────────────────────────────────────────

class ArrowTableModel(QAbstractTableModel):
    """
    In-memory Arrow QAbstractTableModel.

    data() reads from a visible-window dict-cache of the current _display_table.
    Filters are executed by _FilterThread (single background DuckDB worker).
    No async I/O during scrolling — scroll is always instant.
    """

    busy_started = Signal()
    busy_finished = Signal()
    filter_failed = Signal(str)   # see _FilterThread.failed

    # Keep old class name accessible so any isinstance() checks still work.

    def __init__(
        self,
        full_table: "pa.Table",
        parquet_dir: str = "",
        db_path: str = "",
        fixed_where: str = "1=1",
        fixed_params: "list | None" = None,
        parent=None,
    ):
        super().__init__(parent)
        self._full_table   = full_table
        # When a fixed pre-filter is set (per-file tab), start empty so the view
        # doesn't briefly show the entire shared full_table before the first filter
        # completes. _on_filter_done will populate to the correct per-file count.
        if fixed_where != "1=1":
            self._display_table = full_table.slice(0, 0)
            self._total_rows    = 0
        else:
            self._display_table = full_table        # current filtered+sorted view
            self._total_rows    = len(full_table)
        self._parquet_dir  = parquet_dir or db_path
        self._db_path      = self._parquet_dir      # compat alias

        # ── Visible window cache ───────────────────────────────────────────
        self._cache_dict: dict[str, list] = {}
        self._cache_start = 0
        self._cache_end   = 0

        # ── Lazy event_data_json LRU cache ─────────────────────────────────
        self._event_data_cache: OrderedDict[int, str] = OrderedDict()

        # ── Fixed (immutable) pre-filter — used by per-file tabs so they
        #    share the full arrow_table without materialising a filtered copy.
        #    Never cleared by reset_filter() or apply_filter().
        self._fixed_where_sql: str      = fixed_where
        self._fixed_params:    list[Any] = list(fixed_params or [])

        # ── Four filter layers (same API as HeavyweightTableModel) ─────────
        self._base_where_sql  = "1=1"
        self._base_params:  list[Any] = []
        self._has_advanced_filter = False
        self._text_where_sql  = ""
        self._text_params:  list[Any] = []
        self._quick_filters:  list[dict] = []
        self._quick_where_sql = ""
        self._quick_params: list[Any] = []
        self._record_id_where_sql = ""
        self._record_id_params: list[Any] = []
        self._bookmarked_keys: frozenset = frozenset()  # (source_file, record_id) pairs
        # Custom columns of this tab (core.custom_columns.CompiledColumn); their
        # values are the Arrow columns cc_<id> (text) and cc_<id>_s (sort key)
        # appended to this model's own copy of the table.
        self._custom: list = []
        self._sort_col = "timestamp_utc"
        self._sort_asc = True
        self._generation = 0
        # Generation whose result _display_table holds.  The whole table is
        # generation 0's result; a per-file tab starts empty, which is no
        # result at all (Codex RA-3: before the first result the view counted
        # as "not pending" and an export wrote the unfiltered table).
        self._done_generation = 0 if fixed_where == "1=1" else -1
        self._cached_where: tuple[str, list[Any]] | None = None
        self._last_where_key: tuple | None = None  # dedup guard: skip re-dispatch if WHERE unchanged

        # ── Condition post-filter config (populated by apply_filter) ────────
        # Holds {"conditions": [...], "case_sensitive": bool} when the user
        # sets custom field conditions. Passed to _FilterThread for Phase 2
        # Parquet post-filtering (event_data_json not in Arrow table).
        self._conditions_cfg: dict = {}

        # ── Full-text search config (populated by apply_filter) ──────────
        # Holds the text_search subset of the FilterConfig when the user
        # enters text in the Advanced Filter.  Passed to _FilterThread so
        # Phase 2 can run CONTAINS against event_data_json in Parquet shards
        # (event_data_json is not present in the Arrow table).
        self._text_search_cfg: dict = {}
        # Quick toolbar search — separate leg, ANDed with the above.
        self._quick_text_cfg: dict = {}

        # ── Start filter thread and dispatch initial sort ───────────────────
        self._filter_thread = _FilterThread(full_table, parquet_dir=self._parquet_dir, parent=self)
        self._filter_thread.done.connect(self._on_filter_done)
        self._filter_thread.popup_base.connect(self._on_popup_base)
        self._filter_thread.failed.connect(self.filter_failed)
        self._filter_thread.start()

        # Populate the initial display table (sorted by timestamp_utc asc).
        self._invalidate()

    # ── Qt interface ──────────────────────────────────────────────────────────

    def rowCount(self, parent=QModelIndex()) -> int:
        return self._total_rows

    def columnCount(self, parent=QModelIndex()) -> int:
        return len(COLUMNS) + len(self._custom)

    def column_title(self, section: int) -> str:
        """The header text of *section* without a filter marker."""
        if section < len(COLUMNS):
            return COLUMNS[section]
        i = section - len(COLUMNS)
        return self._custom[i].spec.title if i < len(self._custom) else ""

    def headerData(self, section: int, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal:
            if role == Qt.ItemDataRole.DisplayRole:
                overrides = getattr(self, "_header_overrides", {})
                if section in overrides:
                    return overrides[section]
                from evtx_tool.gui.models import timestamp_header
                return timestamp_header(section, self.column_title(section))     # names the zone (L7-06)
            if role == Qt.ItemDataRole.ToolTipRole and section == COL_TS:
                from evtx_tool.gui.models import timestamp_header_tip
                return timestamp_header_tip()
            if role == Qt.ItemDataRole.FontRole:
                # Scaled with View > Text Size, as Normal mode's (models.header_font).
                from evtx_tool.gui.models import header_font
                return header_font()
            if role == Qt.ItemDataRole.TextAlignmentRole:
                # Headers line up with their column's values (numbers right).
                if section in (COL_NUM, COL_EID, COL_RECORD_ID, COL_EVENT_RECORD_ID):
                    return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
                return Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None

        row = index.row()
        col = index.column()

        if row >= self._total_rows:
            return None

        # Refresh visible cache if this row falls outside the current window.
        if row < self._cache_start or row >= self._cache_end:
            start = max(0, row - _CACHE_WINDOW // 4)
            end   = min(self._total_rows, start + _CACHE_WINDOW)
            try:
                chunk = self._display_table.slice(start, end - start)
                self._cache_dict  = chunk.to_pydict()
                self._cache_start = start
                self._cache_end   = end
            except Exception:
                return None

        local = row - self._cache_start
        if local < 0 or local >= (self._cache_end - self._cache_start):
            return None

        if role == Qt.ItemDataRole.DisplayRole:
            return self._cell_text(local, row, col)
        if role == Qt.ItemDataRole.DecorationRole:
            if col == COL_LEVEL:
                from .icons import level_dot
                return level_dot(self._cell_text(local, row, col))
            return None
        if role == Qt.ItemDataRole.ForegroundRole:
            return self._cell_fg(local, col)
        if role == Qt.ItemDataRole.BackgroundRole:
            if self._bookmarked_keys:
                sf  = self._v(local, "source_file")
                rid = self._v(local, "record_id")
                try:
                    if (sf, int(rid)) in self._bookmarked_keys:
                        return _BG_BOOKMARK
                except (ValueError, TypeError):
                    pass
            return _BG_ALT if row % 2 else _BG_NORMAL
        if role == Qt.ItemDataRole.TextAlignmentRole:
            if col in (COL_NUM, COL_EID, COL_RECORD_ID, COL_EVENT_RECORD_ID):
                return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
            return Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        if role == Qt.ItemDataRole.UserRole:
            # Wrapped, NOT the bare dict — see EventRef in gui/models.py.
            # get_event() returns None for an out-of-range row, and this must
            # keep returning a FALSY None in that case: EventRef(None) is
            # truthy, so `if index.data(UserRole):` would flip from "no event"
            # to "an event that is None" and blow up one dereference later.
            from evtx_tool.gui.models import EventRef
            _ev = self.get_event(row)
            return EventRef(_ev) if _ev is not None else None

        return None

    # ── Cell rendering ────────────────────────────────────────────────────────

    def _v(self, local: int, col_name: str) -> str:
        """Safe string getter from the visible cache dict."""
        lst = self._cache_dict.get(col_name)
        if lst is None or local >= len(lst):
            return ""
        v = lst[local]
        return "" if v is None else str(v)

    def _cell_text(self, local: int, abs_row: int, col: int) -> str:
        if col >= len(COLUMNS):
            i = col - len(COLUMNS)
            return self._v(local, f"cc_{self._custom[i].spec.col_id}") if i < len(self._custom) else ""
        if col == COL_NUM:
            if self._bookmarked_keys:
                sf  = self._v(local, "source_file")
                rid = self._v(local, "record_id")
                try:
                    if (sf, int(rid)) in self._bookmarked_keys:
                        return f"★{abs_row + 1}"
                except (ValueError, TypeError):
                    pass
            return str(abs_row + 1)
        if col == COL_EID:
            return self._v(local, "event_id")
        if col == COL_LEVEL:
            return self._v(local, "level_name")
        if col == COL_TS:
            ts_raw = self._v(local, "timestamp_utc")
            if not ts_raw:
                return ""
            return apply_tz(ts_raw.replace(" ", "T") + "Z")
        if col == COL_COMPUTER:
            return self._v(local, "computer")
        if col == COL_CHANNEL:
            ch = self._v(local, "channel")
            return ch.removeprefix("Microsoft-Windows-")
        if col == COL_USER:
            return self._v(local, "user_id")
        if col == COL_ATTACK:
            return ""   # not stored in Juggernaut mode
        if col == COL_SOURCE:
            return os.path.basename(self._v(local, "source_file"))
        if col == COL_KEYWORDS:
            return self._v(local, "keywords")
        if col == COL_OPCODE:
            return self._v(local, "opcode")
        if col == COL_LOG:
            return self._v(local, "channel")
        if col == COL_PID:
            return self._v(local, "process_id")
        if col == COL_TID:
            return self._v(local, "thread_id")
        if col == COL_CORR_ID:
            return self._v(local, "correlation_id")
        if col == COL_RECORD_ID:
            return self._v(local, "record_id")
        if col == COL_EVENT_RECORD_ID:
            return self._v(local, "event_record_id")
        if col == COL_PROVIDER:
            return self._v(local, "provider")
        if col in (COL_PROC_ID, COL_SID, COL_KERN_TIME, COL_USER_TIME, COL_PROC_TIME):
            return ""
        return ""

    def _cell_fg(self, local: int, col: int):
        lvl = self._v(local, "level_name")
        if col == COL_LEVEL:
            return _LEVEL_FG.get(lvl, _COLOR_GRAY)
        if col in (COL_NUM, COL_SOURCE):
            return _COLOR_GRAY
        if lvl in ("Verbose", "LogAlways"):
            return _COLOR_GRAY
        return None

    # ── Filter core ───────────────────────────────────────────────────────────

    def filter_pending(self) -> bool:
        """True while a filter request has not yet produced its result, i.e.
        _display_table may not be what the current filter will show."""
        return self._generation != self._done_generation

    def _combined_where(self) -> tuple[str, list[Any]]:
        """Merge all four filter layers with AND. Cached until _invalidate()."""
        if self._cached_where is not None:
            return self._cached_where

        all_parts = [
            (self._fixed_where_sql,     self._fixed_params),
            (self._base_where_sql,      self._base_params),
            (self._text_where_sql,      self._text_params),
            (self._quick_where_sql,     self._quick_params),
            (self._record_id_where_sql, self._record_id_params),
        ]
        all_parts = self._pivot_precedence(all_parts)
        active = [(sql, p) for sql, p in all_parts if sql and sql != "1=1"]
        if not active:
            result: tuple[str, list[Any]] = ("1=1", [])
        elif len(active) == 1:
            sql, p = active[0]
            result = (sql, list(p))
        else:
            combined = " AND ".join(f"({sql})" for sql, _ in active)
            params: list[Any] = []
            for _, p in active:
                params.extend(p)
            result = (combined, params)

        self._cached_where = result
        return result

    def _invalidate(self) -> None:
        """Invalidate visible cache and dispatch a new filter request."""
        self._cached_where = None
        where_sql, params = self._combined_where()
        # Sort is part of the key: the thread now does the ordering, so a
        # sort-only change must still dispatch (the thread reuses the cached
        # filter result and only re-orders it).
        _text_legs = [c for c in (self._text_search_cfg, self._quick_text_cfg)
                      if c.get("text_search")]
        _conds = self._conditions_cfg
        if self._record_id_where_sql and self._record_id_where_sql != "1=1":
            # A pivot shows exactly its events: no text term or field
            # condition narrows it (GEM4-74; see _pivot_precedence).
            _text_legs, _conds = [], {}
        where_key = (where_sql, tuple(params), str(_conds),
                     str(_text_legs), self._sort_col, self._sort_asc)
        if where_key == self._last_where_key:
            return  # nothing changed — skip redundant dispatch
        self._last_where_key = where_key
        self.busy_started.emit()
        self._generation += 1
        self._cache_dict  = {}
        self._cache_start = self._cache_end = 0
        # Until this request's popup rows arrive the old ones are wrong.
        self._popup_base = None
        self._popup_base_gen = -1
        self._filter_thread.request(
            self._generation, where_sql, list(params),
            _conds,
            _text_legs,
            self._sort_col, self._sort_asc,
            noquick=self._combined_where_noquick(),
        )

    @Slot(object, int)
    def _on_popup_base(self, table, generation: int) -> None:
        if generation != self._generation:
            return
        self._popup_base = table
        self._popup_base_gen = generation

    def popup_rows_pending(self) -> bool:
        """True while the column popups' rows for the current filter are not
        known yet (the filter is still running)."""
        return getattr(self, "_popup_base_gen", -1) != self._generation

    def popup_table(self) -> "pa.Table":
        """The rows the column popups count over: every filter except the
        quick filters when the text search or field conditions are on, else
        the whole table (the cascade SQL then does the filtering)."""
        base = getattr(self, "_popup_base", None)
        return base if base is not None else self._full_table

    def popup_uses_base(self) -> bool:
        return getattr(self, "_popup_base", None) is not None

    def _pivot_precedence(self, parts: list) -> list:
        """A pivot (bookmarks, IOC, logon session: the record-ID layer) shows
        exactly its events, inside the tab's own scope only, as Normal mode's
        proxy does.  ANDed with a quick search or filter, "Filter to
        Bookmarks" showed 1 of 2 bookmarks and a bookmark double-click an
        empty grid (Gemini audit 4, GEM4-74).  The other layers are kept and
        return when the pivot is cleared."""
        rid = self._record_id_where_sql
        if not rid or rid == "1=1":
            return parts
        return [parts[0], parts[-1]]           # the fixed scope first, the pivot last

    def _combined_where_noquick(self) -> "tuple[str, list]":
        parts = [(self._fixed_where_sql, self._fixed_params), (self._base_where_sql, self._base_params),
                 (self._text_where_sql, self._text_params), (self._record_id_where_sql, self._record_id_params)]
        parts = self._pivot_precedence(parts)
        active = [(sql, p) for sql, p in parts if sql and sql != "1=1"]
        if not active:
            return "1=1", []
        sql = " AND ".join(f"({s})" for s, _ in active)
        params: list = []
        for _, p in active:
            params.extend(p)
        return sql, params

    @Slot(object, int)
    def _on_filter_done(self, filtered_table: "pa.Table", generation: int) -> None:
        if generation != self._generation:
            return   # stale — a newer request is already in flight

        # Already ordered by _FilterThread (see its docstring).  Sorting here
        # ran on the GUI thread and stalled the UI after every single filter
        # change, not just on header clicks.
        self._display_table = filtered_table
        self._total_rows    = len(filtered_table)
        self._done_generation = generation
        self._cache_dict    = {}
        self._cache_start   = self._cache_end = 0
        self.beginResetModel()
        self.endResetModel()
        self.busy_finished.emit()

    # ── Public filter API (same signatures as HeavyweightTableModel) ───────────

    def apply_filter(self, filter_config: dict) -> None:
        from evtx_tool.core.heavyweight.filter_sql import filter_config_to_sql

        fc = filter_config or {}
        conditions = fc.get("conditions") or []
        cs = fc.get("case_sensitive", False)

        # Store conditions for Phase 2 Parquet post-filter in _FilterThread.
        # event_data_json is not in the Arrow table, so conditions cannot be
        # evaluated in the DuckDB Arrow query. Instead they are applied after
        # the metadata filter via a JOIN against the Parquet shards.
        self._conditions_cfg = {"conditions": conditions, "case_sensitive": cs} if conditions else {}

        # Extract text_search config for Phase 2 full-text Parquet search.
        # SEARCH_TEXT_EXPR (Arrow path) only covers extracted metadata columns;
        # it misses event_data_json.  Phase 2 uses SEARCH_TEXT_EXPR_FULL which
        # includes event_data_json via a Parquet scan JOIN.
        _TEXT_KEYS = frozenset({"text_search", "text_regex", "text_exclude",
                                 "search_mode", "case_sensitive"})
        has_text = bool(fc.get("text_search"))
        if has_text:
            self._text_search_cfg = {k: fc[k] for k in _TEXT_KEYS if k in fc}
        else:
            self._text_search_cfg = {}

        # Build metadata-only WHERE clause for the Arrow/DuckDB Phase 1.
        # Strip: conditions (need Parquet) and text_search (handled in Phase 2).
        _strip = set()
        if conditions:
            _strip.add("conditions")
        if has_text:
            _strip.update({"text_search", "text_regex", "text_exclude"})
        fc_meta = {k: v for k, v in fc.items() if k not in _strip} if _strip else fc
        self._base_where_sql, self._base_params = filter_config_to_sql(fc_meta)
        self._has_advanced_filter = bool(fc) and (
            self._base_where_sql != "1=1"
            or bool(self._conditions_cfg)
            or bool(self._text_search_cfg)
        )
        self._invalidate()

    def clear_filter(self) -> None:
        self._base_where_sql  = "1=1"
        self._base_params     = []
        self._has_advanced_filter = False
        self._conditions_cfg  = {}
        self._text_search_cfg = {}
        # _quick_text_cfg deliberately untouched: clearing the ADVANCED filter
        # must not silently empty the toolbar search box's effect.
        self._invalidate()

    def has_filter(self) -> bool:
        return self._has_advanced_filter

    def apply_text_filter(self, text: str) -> None:
        """Standalone text search — SAME coverage as the Advanced Filter.

        NOTE: nothing in the GUI calls this today; the only user-facing event
        text search is the Advanced Filter dialog, which goes through
        apply_filter(). Kept and corrected rather than deleted so that a future
        toolbar/quick-search box cannot reintroduce the narrower scope
        described below.


        This used to search _ARROW_SEARCH_EXPR only: the metadata columns plus
        ed_values.  event_data_json is deliberately not held in the Arrow table
        (~500 B/row), so EventData FIELD NAMES and the outer container keys were
        invisible here while the Advanced Filter found them -- the same term
        gave two different answers depending on which box it was typed into.

        It now routes through the Phase 2 Parquet scan, exactly like the
        Advanced Filter, so both boxes and both modes agree.  That costs a
        Parquet read (~3.9 s on 1.7M rows vs ~2.2 s), paid on the filter thread,
        which is the right trade for a search that does not lie about coverage.
        """
        term = text.strip()
        self._text_where_sql = ""
        self._text_params    = []
        # Its OWN leg: the Advanced Filter's text term lives in
        # _text_search_cfg and the two AND together, exactly as they did when
        # this was an Arrow WHERE clause.  Sharing one slot would have made the
        # quick box silently drop an advanced text term.
        self._quick_text_cfg = (
            {"text_search": term, "case_sensitive": False} if term else {}
        )
        self._invalidate()

    def apply_record_id_filter(self, ids: frozenset) -> None:
        # M3 fix: do NOT zero _text_where_sql/_text_params here.
        # Text search is independent state; clearing it on every record-id
        # filter application makes active text searches silently disappear
        # (and clearing the record-id filter can never restore them).
        if ids:
            # Inlined integers: binding tens of thousands of parameters is
            # slow (see apply_bookmark_filter).
            self._record_id_where_sql = (
                f"record_id IN ({','.join(str(int(i)) for i in sorted(ids))})")
            self._record_id_params    = []
        else:
            self._record_id_where_sql = ""
            self._record_id_params    = []
        self._invalidate()

    def clear_record_id_filter(self) -> None:
        if getattr(self, "_record_id_where_sql", ""):
            self._record_id_where_sql = ""
            self._record_id_params    = []
            self._invalidate()

    @property
    def total_unfiltered_rows(self) -> int:
        """Total rows in the dataset before any filter is applied."""
        return len(self._full_table) if self._full_table is not None else 0

    def get_cascade_base_where(self) -> "tuple[str, list]":
        """Return the advanced-filter and session-filter WHERE clauses (excluding
        quick filters and text search) as DuckDB-compatible SQL.

        Used by ColValueWorker so cascade popup counts reflect ALL active view
        filters, not just quick filters.

        Known limitation — text search is intentionally omitted:
        ``_text_where_sql`` uses ``CONTAINS(_ARROW_SEARCH_EXPR, ?)`` which is
        evaluated against the pre-filtered Arrow ``_display_table``, not the
        full ``_full_table`` that ColValueWorker queries.  Re-applying it in the
        GROUP BY DuckDB query would double-filter against a different base table
        and produce inconsistent counts.  Consequence: when text search is active
        the popup values may include entries that text search would hide.  This
        is a known, documented trade-off — fixing it requires passing the
        already-filtered ``_display_table`` to ColValueWorker instead of
        ``_full_table``, which is a separate architectural change.
        """
        if self.popup_uses_base():
            # popup_table() already holds exactly these rows (and the text
            # search and field conditions, which SQL here cannot add).
            return "", []
        parts:  list[str] = []
        params: list      = []
        layers = [
            (self._base_where_sql,      self._base_params),
            (self._text_where_sql,      self._text_params),
            (self._record_id_where_sql, self._record_id_params),
        ]
        if self._record_id_where_sql and self._record_id_where_sql != "1=1":
            layers = layers[-1:]          # the pivot alone, as the view (GEM4-74)
        for sql, p in layers:
            if sql and sql != "1=1":
                parts.append(f"({sql})")
                params.extend(p)
        if not parts:
            return "", []
        return " AND ".join(parts), params

    def apply_bookmark_filter(self, keys: "frozenset[tuple[str, int]]",
                              empty_shows_nothing: bool = False) -> None:
        """Filter to only bookmarked events using (source_file, record_id) composite key.

        Builds an OR chain so events with the same record_id from different files
        are correctly distinguished in merge / Juggernaut mode.

        M3 fix: does NOT touch _text_where_sql/_text_params.  Text search is
        independent state owned by apply_text_filter(); clobbering it here
        causes active text searches to vanish when any bookmark/RA/logon-session
        filter is applied, and they cannot be restored by clearing that filter.
        """
        if not keys:
            if empty_shows_nothing:
                # A selection that matched no event (e.g. a logon session whose
                # query found nothing) shows nothing -- never the whole dataset.
                self._record_id_where_sql = "FALSE"
                self._record_id_params    = []
                self._invalidate()
                return
            self.clear_record_id_filter()
            return
        # The chosen rows are marked once, in a boolean column of this tab's
        # own table, and the WHERE tests that column.  Every consumer of the
        # WHERE (the view, the column popups, the export) runs it over this
        # table, so they all see the same rows.  History: an OR chain of
        # "(source_file = ? AND record_id = ?)" overflowed DuckDB's stack past
        # a few thousand keys and crashed EventHawk; bound parameters took 14 s
        # for 50k; inlined literals took 2.4 s per query for 300k keys and
        # 47-56 s for the largest IOC pivot (1.7 M keys, Codex E5-12), because
        # DuckDB parsed the 100+ MB key list again for every query.
        self._set_table(self._with_key_selection(self._full_table, keys))
        self._record_id_where_sql = _KEY_SEL_COL
        self._record_id_params    = []
        self._invalidate()

    @staticmethod
    def _with_key_selection(table, keys):
        """*table* with the boolean column _KEY_SEL_COL: True exactly on the
        rows whose (source_file, record_id) is in *keys*.  Pure Arrow, row
        order kept; a row without a record_id is never selected."""
        import pyarrow as pa
        import pyarrow.compute as pc

        def _buffers(col):
            out = []
            for ch in col.chunks:
                out += [b.address if b is not None else 0 for b in ch.buffers()]
                if pa.types.is_dictionary(ch.type):
                    out += [b.address if b is not None else 0 for b in ch.dictionary.buffers()]
            return tuple(out)

        # The main tab and every per-file tab share the same columns and get
        # the same key set in one go (a session or logon filter): the mask is
        # computed once and reused.  Reuse needs the SAME key-set object and
        # the same data buffers; anything else is computed afresh.
        sig = (len(table), _buffers(table.column("source_file")), _buffers(table.column("record_id")))
        hit = _KEY_SEL_CACHE.get("entry")
        if hit is not None and hit[0] is keys and hit[1] == sig:
            sel = hit[2]
        else:
            sel = ArrowTableModel._key_mask_int(table, keys)
            if sel is None:
                sep = "\x1f"             # cannot occur in a path
                wanted = pa.array([f"{sf}{sep}{int(rid)}" for sf, rid in keys], pa.string())
                sf = table.column("source_file")
                if pa.types.is_dictionary(sf.type):
                    sf = sf.cast(pa.string())
                rid = pc.cast(table.column("record_id"), pa.string())
                row_key = pc.binary_join_element_wise(sf, rid, sep)
                sel = pc.fill_null(pc.is_in(row_key, value_set=wanted), False)
            # Holding keys keeps its id from being reused by another set.
            _KEY_SEL_CACHE["entry"] = (keys, sig, sel)
        if _KEY_SEL_COL in table.column_names:
            return table.set_column(table.schema.get_field_index(_KEY_SEL_COL), _KEY_SEL_COL, sel)
        return table.append_column(_KEY_SEL_COL, sel)

    @staticmethod
    def _key_mask_int(table, keys):
        """The same mask as the text keys, built from integers: file number
        * 2**40 + record number.  About a third faster on the largest IOC
        pivot (1.7 M keys), which ran on the GUI thread.  Exact only while
        every record number is in [0, 2**40): otherwise None, and the caller
        uses the text keys."""
        import pyarrow as pa
        import pyarrow.compute as pc
        shift = 1 << 40
        rid_col = table.column("record_id")
        if rid_col.null_count == len(table):
            return None
        mm = pc.min_max(rid_col).as_py()
        if mm["min"] is None or mm["min"] < 0 or mm["max"] >= shift:
            return None
        sf = table.column("source_file")
        if pa.types.is_dictionary(sf.type):
            sf = sf.cast(pa.string())
        files = pc.unique(sf)
        index = {f: i for i, f in enumerate(files.to_pylist())}
        wanted = []
        for f, r in keys:
            i = index.get(f)
            if i is None:
                continue                         # a file not in this table matches nothing
            r = int(r)
            if r < 0 or r >= shift:
                return None
            wanted.append(i * shift + r)
        row_key = pc.add(pc.multiply(pc.cast(pc.index_in(sf, value_set=files), pa.int64()), shift),
                         pc.cast(rid_col, pa.int64()))
        return pc.fill_null(pc.is_in(row_key, value_set=pa.array(wanted, pa.int64())), False)

    def _get_shard_paths(self) -> list:
        """Delegate to the filter thread's shard manifest loader."""
        return self._filter_thread._get_shard_paths()

    def set_bookmark_highlights(self, keys: "frozenset[tuple[str, int]]") -> None:
        """Update which rows receive the amber bookmark highlight (visual only, no filtering)."""
        self._bookmarked_keys = keys
        n = self._total_rows
        if n > 0:
            self.dataChanged.emit(
                self.index(0, 0),
                self.index(n - 1, self.columnCount() - 1),   # custom columns too (Gemini 5-11)
            )

    # ── Quick filters (right-click column filter) ─────────────────────────────

    # timestamp_date intentionally omitted — its SQL expression depends on
    # the live display-TZ state.  Resolved at filter-build time via
    # ``_quick_col_info()`` so popup values and filters BOTH use the same
    # display-TZ date the user sees in the event table.
    _QUICK_KEY_TO_COL: dict[str, tuple[str, str]] = {
        # ── Core columns ──────────────────────────────────────────────────────
        "event_id":       ("event_id",                       "int"),
        "level_name":     ("level_name",                     "str"),
        "computer":       ("computer",                       "str"),
        "channel":        ("channel",                        "str"),
        "user_id":        ("user_id",                        "str"),
        "source_file":    ("source_file",                    "str"),
        # ── Extended columns ──────────────────────────────────────────────────
        # These map to real columns in the SQLite events table.
        "provider":       ("provider",                       "str"),
        "keywords":       ("keywords",                       "str"),
        # opcode is stored as int32; cast to TEXT so lower() + string compare works.
        "opcode":         ("CAST(opcode AS TEXT)",           "str"),
        # JM schema has no separate "log" column — channel is the display fallback.
        "log":            ("channel",                        "str"),
        # process_id / thread_id are int32; cast to TEXT for string compare.
        "process_id":     ("CAST(process_id AS TEXT)",       "str"),
        "thread_id":      ("CAST(thread_id AS TEXT)",        "str"),
        "correlation_id": ("correlation_id",                 "str"),
        # session_id and processor_id have no JM counterpart — omitted intentionally.
        # record_id is int64 in the schema.
        "record_id":      ("record_id",                      "int"),
        # The XML EventRecordID (col 22); was missing, so a right-click filter
        # on it lit the badge and filtered nothing (Gemini audit 3-03 / 5-02).
        "event_record_id": ("event_record_id",               "int"),
    }

    def _quick_col_info(self, key: str) -> "tuple[str, str] | None":
        """Resolve a quick-filter key to (sql_expr, type).

        Wraps ``_QUICK_KEY_TO_COL`` so ``timestamp_date`` can return a
        display-TZ-aware DuckDB expression rebuilt fresh each call — the
        underlying ``_tz_state`` global is mutable so a static dict would
        bake-in whatever TZ was active when the class was first imported.
        """
        if key == "timestamp_date":
            from evtx_tool.gui.jm_col_worker import _timestamp_date_expr
            return (_timestamp_date_expr(), "str")
        if key == "timestamp_hour":
            from evtx_tool.gui.jm_col_worker import _timestamp_hour_expr
            return (_timestamp_hour_expr(), "str")
        if key.startswith("custom:"):
            return (f"cc_{key[7:]}", "str")
        return self._QUICK_KEY_TO_COL.get(key)

    def add_quick_filter(self, key: str, value: str, include: bool) -> None:
        from evtx_tool.gui.jm_col_worker import merge_quick_filter    # GEM4-96
        self._quick_filters = merge_quick_filter(self._quick_filters, key, value, include)
        self._rebuild_quick_where()
        self._invalidate()

    def clear_quick_filters(self) -> None:
        self._quick_filters.clear()
        self._quick_where_sql = ""
        self._quick_params    = []
        self._invalidate()

    def clear_all_filters(self) -> None:
        """Reset every filter layer in one atomic batch — single _invalidate() call.

        Clears: advanced filter, conditions, text search (both cfg and sql),
        quick filters, and record-id/bookmark pivot.  Use this instead of
        calling clear_filter() + clear_quick_filters() separately to avoid
        dispatching two redundant _invalidate() round-trips per model.
        """
        # Advanced filter + conditions + text search cfg
        self._base_where_sql      = "1=1"
        self._base_params         = []
        self._has_advanced_filter = False
        self._conditions_cfg      = {}
        self._text_search_cfg     = {}
        # Standalone text filter (apply_text_filter path)
        self._text_where_sql      = ""
        self._text_params         = []
        # Record-id / bookmark pivot
        self._record_id_where_sql = ""
        self._record_id_params    = []
        # Quick column filters
        self._quick_filters.clear()
        self._quick_where_sql     = ""
        self._quick_params        = []
        # Single dispatch — all state already reset above
        self._invalidate()

    def set_quick_filters(self, filters: list[dict]) -> None:
        self._quick_filters = list(filters)
        self._rebuild_quick_where()
        self._invalidate()

    def has_quick_filters(self) -> bool:
        return bool(self._quick_filters)

    def has_any_filter_active(self) -> bool:
        """True if any filter layer hides rows.  The fixed pre-filter of a
        per-file or pivot tab is what the tab IS, so it does not count."""
        return bool(
            (self._base_where_sql and self._base_where_sql != "1=1")
            or self._text_where_sql
            or self._quick_where_sql
            or self._record_id_where_sql
            or self._conditions_cfg
            or self._text_search_cfg
            or self._quick_text_cfg.get("text_search")
        )

    def find_row(self, source_file: str, record_id: int) -> int | None:
        """Display row of the event (source_file, record_id), or None."""
        import pyarrow.compute as pc
        t = self._display_table
        if t is None or not len(t):
            return None
        try:
            hits = pc.indices_nonzero(pc.equal(t["record_id"], int(record_id))).to_pylist()
        except (TypeError, ValueError):
            return None
        col = t["source_file"]
        for i in hits:
            if (col[i].as_py() or "") == (source_file or ""):
                return i
        return None

    def nearest_row(self, ts_utc: str) -> int | None:
        """Display row whose timestamp is closest to *ts_utc* (JM form), or None."""
        import pyarrow.compute as pc
        from evtx_tool.core.time_window import parse_event_ts
        t = self._display_table
        if t is None or not len(t):
            return None
        col = t["timestamp_utc"]
        target = parse_event_ts(ts_utc)
        if target is None:
            return None
        cands = []
        below = pc.max(pc.filter(col, pc.less_equal(col, ts_utc))).as_py()
        above = pc.min(pc.filter(col, pc.greater_equal(col, ts_utc))).as_py()
        for c in (below, above):
            dt = parse_event_ts(c)
            if dt is not None:
                cands.append((abs(dt - target), c))
        if not cands:
            return None
        best = min(cands)[1]
        i = pc.index(col, best).as_py()
        return i if i >= 0 else None

    def get_quick_filters(self) -> list[dict]:
        return list(self._quick_filters)

    def _rebuild_quick_where(self) -> None:
        groups: dict[tuple[str, str, bool], list] = {}
        for qf in self._quick_filters:
            # _quick_col_info handles timestamp_date dynamically so popup
            # values (display-TZ dates) and this filter clause stay in sync.
            col_info = self._quick_col_info(qf["key"])
            if col_info is None:
                # Not silent: the filter is in the list but cannot apply here.
                logger.warning("Quick filter on %r has no Juggernaut column; NOT applied", qf["key"])
                continue
            col, col_type = col_info
            key = (col, col_type, bool(qf["include"]))
            groups.setdefault(key, []).append(qf["value"])

        parts:  list[str]  = []
        params: list[Any]  = []

        for (col, col_type, incl), values in groups.items():
            if col_type == "int":
                int_vals: list[int] = []
                for v in values:
                    try:
                        int_vals.append(int(v))
                    except (ValueError, TypeError):
                        # Not a number: no row of an integer column holds it.
                        # It used to become 0 and match the events whose
                        # value is 0 (Codex audit-5 E5-09).
                        pass
                if not int_vals:
                    if incl:
                        parts.append("FALSE")       # include only impossible values: no row
                    continue                        # exclude of impossible values: no clause
                # EXCLUDE must keep rows where the column is NULL — SQL `col != x`
                # is NULL (row dropped) for a NULL col, which would silently hide
                # every event with no value in that column (e.g. NULL user_id).
                # Normal mode keeps them (it compares against ""), so add
                # `OR col IS NULL` to the exclude clause to match.
                if len(int_vals) == 1:
                    op = "=" if incl else "!="
                    parts.append(f"{col} {op} ?" if incl else f"({col} {op} ? OR {col} IS NULL)")
                    params.append(int_vals[0])
                else:
                    op = "IN" if incl else "NOT IN"
                    ph = ", ".join("?" * len(int_vals))
                    parts.append(f"{col} {op} ({ph})" if incl else f"({col} {op} ({ph}) OR {col} IS NULL)")
                    params.extend(int_vals)
            else:
                lower_vals = [ci_lower(v) for v in values]   # as DuckDB lowers (VAL4-09)
                if len(lower_vals) == 1:
                    op = "=" if incl else "!="
                    parts.append(f"lower({col}) {op} ?" if incl else f"(lower({col}) {op} ? OR {col} IS NULL)")
                    params.append(lower_vals[0])
                else:
                    op = "IN" if incl else "NOT IN"
                    ph = ", ".join("?" * len(lower_vals))
                    parts.append(f"lower({col}) {op} ({ph})" if incl else f"(lower({col}) {op} ({ph}) OR {col} IS NULL)")
                    params.extend(lower_vals)

        if parts:
            self._quick_where_sql = " AND ".join(parts)
            self._quick_params    = params
        else:
            self._quick_where_sql = ""
            self._quick_params    = []

    # ── Sort ──────────────────────────────────────────────────────────────────

    def sort(self, column: int, order=Qt.SortOrder.AscendingOrder) -> None:
        arrow_col = _SORT_COL_MAP.get(column)
        if arrow_col is None and len(COLUMNS) <= column < len(COLUMNS) + len(self._custom):
            arrow_col = f"cc_{self._custom[column - len(COLUMNS)].spec.col_id}_s"
        if arrow_col is None:
            return
        if arrow_col == self._sort_col and (order == Qt.SortOrder.AscendingOrder) == self._sort_asc:
            return                      # same order already applied
        self._sort_col = arrow_col
        self._sort_asc = (order == Qt.SortOrder.AscendingOrder)
        # Dispatch to _FilterThread rather than sorting inline.  It reuses the
        # cached filter result and only re-orders, so this costs a sort, not a
        # re-filter — and it no longer freezes the window on large tables.
        self._invalidate()

    # ── Custom columns ────────────────────────────────────────────────────────

    def custom_columns(self) -> list:
        return list(self._custom)

    def custom_col_index(self, col_id: int) -> "int | None":
        for i, cc in enumerate(self._custom):
            if cc.spec.col_id == col_id:
                return len(COLUMNS) + i
        return None

    def col_id_at(self, column: int) -> "int | None":
        i = column - len(COLUMNS)
        return self._custom[i].spec.col_id if 0 <= i < len(self._custom) else None

    def _set_table(self, table) -> None:
        """Swap in this model's table (with its custom columns) and re-run the
        view: the filter thread's cached results lack the new columns."""
        self._full_table = table
        ft = self._filter_thread
        ft._full_table = table
        ft._last_fkey = ft._last_sort = ft._last_result = None
        ft._unfiltered = {}
        self._last_where_key = None
        self._cache_dict, self._cache_start, self._cache_end = {}, 0, 0
        self._invalidate()

    @staticmethod
    def prepare_custom_values(compiled, values: list) -> "_PreparedValues":
        """The column's values and sort keys as Arrow arrays.  Run it in the
        worker that computed *values*: building them on the GUI thread froze
        the window for 0.9 s on 1.84 M rows (Codex E5-12)."""
        import pyarrow as pa
        from evtx_tool.core.custom_columns import sort_key_text
        kind = compiled.spec.kind
        return _PreparedValues(pa.array(values, pa.string()),
                               pa.array([sort_key_text(v, kind) for v in values], pa.string()))

    def _with_values(self, table, compiled, values):
        cid = compiled.spec.col_id
        if not isinstance(values, _PreparedValues):
            values = self.prepare_custom_values(compiled, values)
        table = table.append_column(f"cc_{cid}", values.values)
        return table.append_column(f"cc_{cid}_s", values.sort_keys)

    @staticmethod
    def _without(table, col_id: int):
        drop = [c for c in (f"cc_{col_id}", f"cc_{col_id}_s") if c in table.column_names]
        return table.drop_columns(drop) if drop else table

    def add_custom_column(self, compiled, values: list) -> int:
        """Append a custom column; *values* from arrow_column_values() over
        this model's table, one per row.  Other models sharing the original
        table are not affected (Arrow tables are immutable)."""
        idx = len(COLUMNS) + len(self._custom)
        self.beginInsertColumns(QModelIndex(), idx, idx)
        self._custom.append(compiled)
        table = self._with_values(self._full_table, compiled, values)
        self.endInsertColumns()
        self._set_table(table)
        return idx

    def update_custom_column(self, col_id: int, compiled, values: list) -> None:
        idx = self.custom_col_index(col_id)
        if idx is None:
            return
        self._custom[idx - len(COLUMNS)] = compiled
        if self._sort_col == f"cc_{col_id}_s":
            self._sort_col, self._sort_asc = "timestamp_utc", True
        self._set_table(self._with_values(self._without(self._full_table, col_id), compiled, values))
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, idx, idx)

    def remove_custom_column(self, col_id: int) -> None:
        idx = self.custom_col_index(col_id)
        if idx is None:
            return
        self.beginRemoveColumns(QModelIndex(), idx, idx)
        del self._custom[idx - len(COLUMNS)]
        self.endRemoveColumns()
        if self._sort_col == f"cc_{col_id}_s":
            self._sort_col, self._sort_asc = "timestamp_utc", True
        self._set_table(self._without(self._full_table, col_id))

    # ── Event count ───────────────────────────────────────────────────────────

    def total_event_count(self) -> int:
        """Return unfiltered total (matches old API used in main_window.py)."""
        return len(self._full_table)

    def tab_event_count(self) -> int:
        """The rows this tab is made of, before any filter of its own: the
        fixed pre-filter of a per-file or pivot tab, else the whole table.
        A filtered per-file tab gave only its shown count, so a narrowed tab
        looked like the whole file (Gemini audit 5-12).  Cached: the fixed
        filter never changes."""
        if self._fixed_where_sql in ("", "1=1"):
            return len(self._full_table)
        n = getattr(self, "_tab_count_cache", None)
        if n is None:
            import duckdb
            con = duckdb.connect()
            try:
                con.register("events", self._full_table)
                n = con.execute(f"SELECT count(*) FROM events WHERE {self._fixed_where_sql}",
                                self._fixed_params).fetchone()[0]
            finally:
                con.close()
            self._tab_count_cache = n
        return n

    # ── Detail panel ──────────────────────────────────────────────────────────

    def get_event(self, row: int) -> dict | None:
        """Build event dict for the detail panel. event_data_json is lazy-loaded."""
        if row < 0 or row >= self._total_rows:
            return None

        # Read metadata directly from the display table (O(1) Arrow column access).
        t = self._display_table
        def _col(name: str):
            try:
                return t[name][row].as_py()
            except Exception:
                return None

        record_id   = _col("record_id")
        source_file = _col("source_file") or ""
        ts_raw      = _col("timestamp_utc") or ""
        event_data_json, extra = self._load_event_data_and_extra(record_id, source_file)

        ev = {
            "record_id":      record_id,
            "event_record_id": _col("event_record_id"),
            "event_id":       _col("event_id"),
            "level":          _col("level"),
            "level_name":     _col("level_name") or "",
            "timestamp":      (ts_raw.replace(" ", "T") + "Z") if ts_raw else "",
            "computer":       _col("computer") or "",
            "channel":        _col("channel") or "",
            "user_id":        _col("user_id") or "",
            "source_file":    source_file,
            "provider":       _col("provider") or "",
            "keywords":       _col("keywords") or "",
            "task":           _col("task") or 0,
            "opcode":         _col("opcode") or 0,
            "process_id":     _col("process_id"),
            "thread_id":      _col("thread_id"),
            "correlation_id": _col("correlation_id") or "",
            "event_data":     json.loads(event_data_json) if event_data_json else {},
            "_heavyweight":   True,
            # Stored in the shards; Normal mode's detail shows them too (Gemini 2-04).
            "event_source_name": (_col("event_source_name") if "event_source_name" in t.column_names
                                  else extra.get("event_source_name")) or "",
            "provider_guid":  extra.get("provider_guid") or "",
            "qualifiers":     extra.get("qualifiers"),
            "version":        extra.get("version") if extra.get("version") is not None else 0,
        }
        # The same *_desc decodings Normal mode adds at parse time.
        try:
            from evtx_tool.analysis.normalizer import SemanticNormalizer
            SemanticNormalizer.get().enrich(ev)
        except Exception:
            logger.warning("Semantic normalization failed for the detail view", exc_info=True)
        return ev

    def _load_event_data(self, record_id: int | None, source_file: str = "") -> str:
        """event_data_json for one (source_file, record_id) (see below)."""
        return self._load_event_data_and_extra(record_id, source_file)[0]

    def _load_event_data_and_extra(self, record_id: int | None, source_file: str = "") -> tuple:
        """Lazy-load event_data_json (and provider_guid, qualifiers, version,
        event_source_name) for one (source_file, record_id) from Parquet.

        source_file is required to avoid returning data from a different file that
        happens to share the same record_id (record_id is only unique per file).
        The cache key is (source_file, record_id) for the same reason.
        """
        if record_id is None:
            return "{}", {}

        cache_key = (source_file, record_id)

        # LRU cache hit.
        if cache_key in self._event_data_cache:
            self._event_data_cache.move_to_end(cache_key)
            return self._event_data_cache[cache_key]

        val = ("{}", {})
        _extra_cols = ("provider_guid", "qualifiers", "version", "event_source_name")
        try:
            from evtx_tool.core.heavyweight.engine import _MANIFEST_FILENAME
            import json as _json
            import duckdb

            manifest = os.path.join(self._parquet_dir, _MANIFEST_FILENAME)
            with open(manifest, "r", encoding="utf-8") as fh:
                shards = _json.load(fh)
            quoted = _sql_path_list(shards)[1:-1]
            con = duckdb.connect()
            try:
                if source_file:
                    row = con.execute(
                        f"SELECT event_data_json, {', '.join(_extra_cols)} FROM parquet_scan([{quoted}]) "
                        f"WHERE record_id = ? AND source_file = ?",
                        [record_id, source_file],
                    ).fetchone()
                else:
                    row = con.execute(
                        f"SELECT event_data_json, {', '.join(_extra_cols)} FROM parquet_scan([{quoted}]) "
                        f"WHERE record_id = ?",
                        [record_id],
                    ).fetchone()
            finally:
                con.close()
            if row:
                val = (row[0] or "{}", dict(zip(_extra_cols, row[1:])))
        except Exception as exc:
            # The detail pane then shows no event data: say why in the log.
            logger.warning("event_data lazy-load failed for record_id=%s source_file=%s: %s",
                         record_id, source_file, exc)

        # LRU eviction.
        if len(self._event_data_cache) >= _EVENT_DATA_CACHE_SIZE:
            self._event_data_cache.popitem(last=False)
        self._event_data_cache[cache_key] = val
        return val

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def set_events(self, _events: list) -> None:
        """Compatibility shim — normal-mode EventTableModel has set_events().
        Called by _close_file_tab; delegates to close() for resource release."""
        self.close()

    def close(self) -> None:
        """Shut down filter thread and release Arrow table references."""
        self._generation += 1
        if self._filter_thread.isRunning():
            self._filter_thread.stop()
        self._display_table = None  # type: ignore[assignment]
        self._full_table    = None  # type: ignore[assignment]
        self._cache_dict    = {}
        _KEY_SEL_CACHE.clear()      # it held the closed table's key arrays (12-10)

    # ── Legacy alias ──────────────────────────────────────────────────────────
    # Keep HeavyweightTableModel as an alias so any remaining isinstance() checks
    # or direct class references in main_window.py continue to work.

HeavyweightTableModel = ArrowTableModel
