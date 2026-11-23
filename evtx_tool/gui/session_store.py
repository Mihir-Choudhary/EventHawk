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
* save_async() writes in a background thread (a Normal-mode process index of
  ~450k events takes seconds to write: it froze the window right after the
  build, audit 2.0h H-3); has() / load() / drop() / close() wait for a
  pending write of that name first.
* close() returns False when the folder could not be deleted (a file held
  open by another program): the caller says so (Codex H-08); a folder left
  behind is deleted at the next start.
* Case items are not here: the case is saved by its own store.
"""
from __future__ import annotations

import logging
import os
import pickle
import re
import shutil
import tempfile
import threading
import time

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
        self._pending: dict = {}         # name -> writing thread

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

    def _wait(self, name=None) -> None:
        names = [name] if name is not None else list(self._pending)
        for n in names:
            t = self._pending.pop(n, None)
            if t is not None and t is not threading.current_thread():
                t.join()

    def has(self, name: str) -> bool:
        self._wait(name)
        return os.path.exists(self._path(name))

    def save_async(self, name: str, gen, obj, events=None) -> None:
        """save() in a background thread; a later has/load/drop/close of
        *name* waits for it."""
        self._wait(name)
        t = threading.Thread(target=self.save, args=(name, gen, obj, list(events) if events else None),
                             name=f"session-store-{name}", daemon=True)
        self._pending[name] = t
        t.start()

    def pending(self) -> bool:
        """Whether a background write is still running."""
        return any(t.is_alive() for t in self._pending.values())

    def save(self, name: str, gen, obj, events=None) -> bool:
        # The window may still use the object while it is written (a lazily
        # filled cache): "changed size during iteration" -> try again (I-2).
        for attempt in range(3):
            ok = self._save(name, gen, obj, events, last=attempt == 2)
            if ok is not None:
                return ok
            time.sleep(0.05)
        return False

    def _save(self, name: str, gen, obj, events, last: bool):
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
        except RuntimeError:
            if not last:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                return None
            logger.exception("session store: could not save %s (the tool rebuilds it on the next open)", name)
            for p in (tmp, path):
                try:
                    os.remove(p)
                except OSError:
                    pass
            return False
        except Exception:                                          # noqa: BLE001
            logger.exception("session store: could not save %s (the tool rebuilds it on the next open)", name)
            for p in (tmp, path):
                try:
                    os.remove(p)
                except OSError:
                    pass
            return False

    def load(self, name: str, gen, events=None):
        self._wait(name)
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
        self._wait(name)
        try:
            os.remove(self._path(name))
        except OSError:
            pass

    def close(self) -> bool:
        """Delete the folder; False when it could not be (a file held open
        elsewhere): tried three times, then left for the next start."""
        self._wait()
        for attempt in range(3):
            shutil.rmtree(self.dir, ignore_errors=True)
            if not os.path.exists(self.dir):
                return True
            time.sleep(0.2)
        logger.warning("session store: could not delete %s (a file in it is in use); it is deleted at the "
                       "next start", self.dir)
        return False
