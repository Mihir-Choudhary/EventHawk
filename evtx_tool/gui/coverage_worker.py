"""Background coverage computation for the 2.0 views, both modes.

Normal mode scans the loaded event dicts; Juggernaut runs one aggregate query
(coverage.COVERAGE_SQL), never loading events.  The result carries the dataset
generation it was started for, so the window can drop a stale one.
"""
from __future__ import annotations

import logging

from PySide6.QtCore import QThread, Signal

logger = logging.getLogger(__name__)


class CoverageWorker(QThread):
    # Signal(object, object): a generation is a Python int of any size, and a
    # Coverage is a Python object (see the int64 QVariant note in the repo).
    done = Signal(object, object)       # (Coverage, generation)
    failed = Signal(str)

    def __init__(self, generation: int, events=None, parquet_dir: str | None = None,
                 inventory=None, hosts=None, parent=None):
        super().__init__(parent)
        self._gen = generation
        self._events = events
        self._dir = parquet_dir
        self._inventory = inventory
        self._hosts = hosts

    def run(self) -> None:
        from evtx_tool.analysis import coverage as C
        try:
            if self._dir is not None:
                rows, cmd = C.jm_rows(self._dir)
                cov = C.Coverage.from_rows(rows, cmd, self._inventory, self._hosts)
            else:
                cov = C.Coverage.from_events(self._events or [], self._inventory, self._hosts)
        except Exception as exc:                                   # noqa: BLE001
            logger.error("Coverage computation failed: %s", exc)
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.done.emit(cov, self._gen)
