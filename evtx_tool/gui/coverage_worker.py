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
                 inventory=None, hosts=None, parent=None, table=None):
        super().__init__(parent)
        self._gen = generation
        self._events = events
        self._dir = parquet_dir
        self._inventory = inventory
        self._hosts = hosts
        self._table = table     # Juggernaut: the loaded table, for the host names

    def run(self) -> None:
        from evtx_tool.analysis import coverage as C
        try:
            if self._dir is not None:
                rows, cmd = C.jm_rows(self._dir)
                hosts = self._hosts
                if hosts is None and self._table is not None:
                    # The same identity Computer Normalisation builds, renames
                    # (EID 6011) included: without it a renamed machine's old
                    # and new names were two hosts in Juggernaut coverage only,
                    # until a window that builds the identity had been opened.
                    from evtx_tool.core.heavyweight.host_inputs import inputs_from_jm
                    from evtx_tool.core.host_identity import HostIdentity
                    hosts = HostIdentity.build(*inputs_from_jm(self._table, self._dir))
                cov = C.Coverage.from_rows(rows, cmd, self._inventory, hosts)
            else:
                cov = C.Coverage.from_events(self._events or [], self._inventory, self._hosts)
        except Exception as exc:                                   # noqa: BLE001
            logger.error("Coverage computation failed: %s", exc)
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.done.emit(cov, self._gen)
