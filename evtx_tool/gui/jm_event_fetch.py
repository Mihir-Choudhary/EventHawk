"""Juggernaut: load exactly the events a 2.0 view reads, by one WHERE clause.

Follows MainWindow._jm_confirm_load's contract (constructor (parquet_dir,
parent=None, count_only=False); counted(n), finished(events, False),
fetch_error(kind, message)), like SystemActivityJMFetchWorker.  Events come out
in Normal mode's shape (ISO "...Z" timestamps), so the same builder reads them.
"""
from __future__ import annotations

import logging

from PySide6.QtCore import QThread, Signal

logger = logging.getLogger(__name__)


class JMEventFetchWorker(QThread):
    WHERE = "FALSE"                       # subclasses set the predicate
    TOOL = "2.0 view"

    finished = Signal(object, bool)       # Signal(object): see the WiFi worker
    fetch_error = Signal(str, str)
    counted = Signal(object)

    def __init__(self, parquet_dir: str, parent=None, count_only: bool = False):
        super().__init__(parent)
        self._dir = parquet_dir
        self._count_only = count_only
        self._stop = False
        self._con = None

    def request_stop(self) -> None:
        self._stop = True
        con = self._con
        if con is not None:
            try:
                con.interrupt()
            except Exception:                                      # noqa: BLE001
                pass

    def run(self) -> None:
        import duckdb
        from evtx_tool.analysis.process_index import _JM_COLS, _jm_query, _row_event, configure
        try:
            self._con = duckdb.connect()
            configure(self._con)
            try:
                if self._count_only:
                    n = _jm_query(self._dir, f"SELECT count(*) FROM {{src}} WHERE {self.WHERE}", con=self._con)
                    self.counted.emit(int(n[0][0]) if n else 0)
                    return
                rows = _jm_query(self._dir, f"SELECT {_JM_COLS} FROM {{src}} WHERE {self.WHERE} "
                                            f"ORDER BY timestamp_utc, record_id", con=self._con)
            finally:
                con, self._con = self._con, None
                con.close()
        except FileNotFoundError as exc:
            self.fetch_error.emit("manifest_missing", f"Parquet manifest not found: {exc}")
            return
        except Exception as exc:                                   # noqa: BLE001
            if self._stop:
                return
            logger.error("%s JM query failed: %s", self.TOOL, exc)
            self.fetch_error.emit("duckdb_query_error", str(exc))
            return
        if self._stop:
            return
        events = []
        for row in rows:
            e = _row_event(row)
            ts = str(e.get("timestamp") or "")
            if ts and "T" not in ts:
                e["timestamp"] = ts.replace(" ", "T", 1) + "Z"
            events.append(e)
        self.finished.emit(events, False)


class PersistenceJMFetchWorker(JMEventFetchWorker):
    from evtx_tool.analysis.persistence import RELEVANT_SQL as WHERE      # noqa: N811
    TOOL = "Persistence"


class NetProvenanceJMFetchWorker(JMEventFetchWorker):
    from evtx_tool.analysis.net_provenance import RELEVANT_SQL as WHERE    # noqa: N811
    TOOL = "Network Provenance"
