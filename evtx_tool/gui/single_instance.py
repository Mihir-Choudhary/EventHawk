"""One EventHawk window for files opened from Windows Explorer.

Right-clicking several .evtx files and choosing "Open with EventHawk" starts
one process per file (user, 2026-12-06).  The first becomes the window and
listens on a per-user named pipe; every later one hands its paths to it and
exits.  Standard library only: the release build trims Qt's network module.

The pipe carries JSON (a list of path strings), never pickle, and the
connection is authenticated with a random per-user key kept in the user's own
application-data folder, so another account cannot feed paths to the window.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time

logger = logging.getLogger(__name__)

_MAX_MSG = 1 << 20


def _pipe_name() -> str:
    if os.environ.get("EVENTHAWK_OPEN_PIPE"):            # tests: a pipe of their own
        return "\\\\.\\pipe\\" + os.environ["EVENTHAWK_OPEN_PIPE"]
    user = "".join(c for c in (os.environ.get("USERNAME") or "user") if c.isalnum() or c in "-_") or "user"
    return r"\\.\pipe\EventHawk-open-" + user


def _key() -> bytes:
    # With EVENTHAWK_SETTINGS_DIR (tests, probes) the key lives there too.
    base = os.environ.get("EVENTHAWK_SETTINGS_DIR")
    path = (os.path.join(base, "open.key") if base else
            os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "EventHawk", "open.key"))
    try:
        with open(path, "rb") as fh:
            k = fh.read()
        if len(k) >= 16:
            return k
    except OSError:
        pass
    k = os.urandom(32)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(k)
    except OSError:
        logger.debug("open key not saved", exc_info=True)
    return k


def try_serve():
    """The Listener when this process is the first EventHawk window, else None.
    A second listener on the same pipe is refused by Windows (first-instance
    flag), which is what makes this the lock."""
    if sys.platform != "win32":
        return None
    from multiprocessing.connection import Listener
    try:
        return Listener(_pipe_name(), family="AF_PIPE", authkey=_key())
    except OSError:
        return None


def send_paths(paths: list, timeout: float = 30.0) -> bool:
    """Hand *paths* to the running window; False if none answered in time."""
    if sys.platform != "win32":
        return False
    from multiprocessing import AuthenticationError
    from multiprocessing.connection import Client
    try:
        import ctypes
        ctypes.windll.user32.AllowSetForegroundWindow(-1)     # let it come to the front
    except Exception:                                          # noqa: BLE001
        pass
    data = json.dumps([str(p) for p in paths]).encode("utf-8")
    key = _key()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = Client(_pipe_name(), family="AF_PIPE", authkey=key)
        except AuthenticationError:
            return False                    # another account's window: not ours to feed
        except OSError:
            time.sleep(0.25)
            continue
        try:
            conn.send_bytes(data)
            return True
        except OSError:
            time.sleep(0.25)
        finally:
            conn.close()
    return False


def start_receiver(listener, on_paths) -> threading.Thread:
    """Accept connections on a daemon thread; call *on_paths(list)* for each
    message (the caller makes that thread-safe, e.g. a Qt signal)."""
    from multiprocessing import AuthenticationError

    def loop():
        while True:
            try:
                conn = listener.accept()
            except AuthenticationError:
                continue
            except OSError:
                return                      # the listener was closed
            try:
                raw = conn.recv_bytes(_MAX_MSG)
                paths = json.loads(raw.decode("utf-8"))
                if isinstance(paths, list) and all(isinstance(p, str) for p in paths):
                    on_paths(paths)
            except Exception:                                  # noqa: BLE001
                logger.warning("a file handed over from Explorer could not be read", exc_info=True)
            finally:
                conn.close()
    th = threading.Thread(target=loop, name="EventHawkOpenReceiver", daemon=True)
    th.start()
    return th
