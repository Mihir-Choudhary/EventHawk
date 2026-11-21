"""Juggernaut: build the process index in the background.

Follows the contract of MainWindow._jm_confirm_load: constructor
``(parquet_dir, parent=None, count_only=False)``; ``counted(n)`` in count mode,
``finished(index, False)`` and ``fetch_error(kind, message)`` otherwise.
``request_stop()`` interrupts the running DuckDB query; a stopped build emits
nothing.
"""
from __future__ import annotations

import logging

from PySide6.QtCore import QThread, Signal

logger = logging.getLogger(__name__)


class ProcessIndexWorker(QThread):
    finished = Signal(object, bool)      # (ProcessIndex, truncated=False): Signal(object), see WiFi worker
    fetch_error = Signal(str, str)
    counted = Signal(object)             # a count can exceed 32 bits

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
        from evtx_tool.analysis import process_index as P
        if self._stop:
            return
        try:
            self._con = duckdb.connect()
            P.configure(self._con)
            try:
                if self._count_only:
                    self.counted.emit(P.jm_core_count(self._dir, con=self._con))
                    return
                idx = P.build_jm(self._dir, should_stop=lambda: self._stop, con=self._con)
            finally:
                con, self._con = self._con, None
                con.close()
        except FileNotFoundError as exc:
            self.fetch_error.emit("manifest_missing", f"Parquet manifest not found: {exc}")
            return
        except Exception as exc:                                   # noqa: BLE001
            if self._stop:
                return
            logger.error("Process index JM build failed: %s", exc)
            self.fetch_error.emit("duckdb_query_error", str(exc))
            return
        if idx is not None and not self._stop:
            self.finished.emit(idx, False)
