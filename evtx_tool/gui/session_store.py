"""This session's on-disk store for what the tools build (user 2026-11-23).

"As soon as the logon session browser or any of the tools ... is closed, that
data should be removed from the memory ... keep it on disk ... when EventHawk
is closed, that database should be deleted."

* One folder per EventHawk session in the temp folder (or
  EVENTHAWK_SESSION_DIR), named eventhawk_session_<pid>_...; deleted when
  EventHawk closes.  A folder whose process is gone (a crash) is deleted at
  the next start.
* save(name, gen, obj, events) writes one pickle per tool.  In Normal mode the
  loaded events are already in memory: an event the result points at is
  written as its position in that list and read back as the same object, so
  neither the file nor the memory holds a second copy.
* load(name, gen, events) returns the object, or None when the file is for an
  older dataset (another *gen*), missing or unreadable (the caller rebuilds,
  as before; a failure is logged, never shown as data).
* Case items are not here: the case is saved by its own store.
"""
from __future__ import annotations

import logging
import os
import pickle
import re
import shutil
import tempfile

logger = logging.getLogger(__name__)

PREFIX = "eventhawk_session_"
_PID = re.compile(re.escape(PREFIX) + r"(\d+)_")


def _alive(pid: int) -> bool:
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:                                              # noqa: BLE001
        return True                                                # unsure: keep the folder


class _Pickler(pickle.Pickler):
    def __init__(self, f, ids):
        super().__init__(f, protocol=pickle.HIGHEST_PROTOCOL)
        self._ids = ids

    def persistent_id(self, obj):
        if self._ids and type(obj) is dict:
            i = self._ids.get(id(obj))
            if i is not None:
                return ("ev", i)
        return None


class _Unpickler(pickle.Unpickler):
    def __init__(self, f, events):
        super().__init__(f)
        self._events = events

    def persistent_load(self, pid):
        kind, i = pid
        if kind != "ev" or self._events is None or not 0 <= i < len(self._events):
            raise pickle.UnpicklingError("an event the stored result names is not loaded")
        return self._events[i]


class SessionStore:
    def __init__(self, root: str | None = None):
        root = root or os.environ.get("EVENTHAWK_SESSION_DIR") or tempfile.gettempdir()
        os.makedirs(root, exist_ok=True)
        self.clean_stale(root)
        self.dir = tempfile.mkdtemp(prefix=f"{PREFIX}{os.getpid()}_", dir=root)
        self._gen: dict = {}

    @staticmethod
    def clean_stale(root: str) -> list:
        """Delete the folders of sessions whose process has ended; returns them."""
        gone = []
        try:
            names = os.listdir(root)
        except OSError:
            return gone
        for n in names:
            m = _PID.match(n)
            if not m or int(m.group(1)) == os.getpid():
                continue
            if not _alive(int(m.group(1))):
                p = os.path.join(root, n)
                shutil.rmtree(p, ignore_errors=True)
                if not os.path.exists(p):
                    gone.append(p)
        return gone

    def _path(self, name: str) -> str:
        return os.path.join(self.dir, re.sub(r"[^\w.-]", "_", name) + ".pickle")

    def has(self, name: str) -> bool:
        return os.path.exists(self._path(name))

    def save(self, name: str, gen, obj, events=None) -> bool:
        if not os.path.isdir(self.dir):
            return False
        ids = {id(e): i for i, e in enumerate(events)} if events else None
        path = self._path(name)
        tmp = f"{path}.tmp"
        try:
            with open(tmp, "wb") as f:
                pickle.dump(gen, f, protocol=pickle.HIGHEST_PROTOCOL)
                pickle.dump(len(events) if events else 0, f, protocol=pickle.HIGHEST_PROTOCOL)
                _Pickler(f, ids).dump(obj)
            os.replace(tmp, path)
            return True
        except Exception:                                          # noqa: BLE001
            logger.exception("session store: could not save %s (the tool rebuilds it on the next open)", name)
            for p in (tmp, path):
                try:
                    os.remove(p)
                except OSError:
                    pass
            return False

    def load(self, name: str, gen, events=None):
        path = self._path(name)
        if not os.path.exists(path):
            return None
        try:
            with open(path, "rb") as f:
                if pickle.load(f) != gen:
                    return None
                if pickle.load(f) != (len(events) if events else 0):
                    return None
                return _Unpickler(f, events).load()
        except Exception:                                          # noqa: BLE001
            logger.exception("session store: could not read %s (the tool rebuilds it)", name)
            try:
                os.remove(path)
            except OSError:
                pass
            return None

    def drop(self, name: str) -> None:
        try:
            os.remove(self._path(name))
        except OSError:
            pass

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)
