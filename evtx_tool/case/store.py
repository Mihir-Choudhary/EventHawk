"""Saving and loading a case file: atomic, versioned, never over evidence.

The file is JSON (schema "eventhawk-case").  A save writes a temporary file in
the destination folder and replaces the old one in one step, so a failed save
leaves the previous file whole; the temporary file is removed.  A destination
that is an event log, by its .evtx name or by its content, is refused.  A
damaged file, one written by a newer EventHawk, or one that is not a case
gives CaseFileError with a readable message; nothing else is raised.

CaseSaver serialises saves and drops one whose revision is older than the
last written, so an older save can never land after a newer one.  It also
remembers the file's content as last read or written: a save over a file that
changed since (another EventHawk window on the same case) is refused with a
readable message, the edits stay in memory and Save As still works -- two
windows silently overwrote each other's notes (Codex B-02).  The check and
the replace hold a lock on a file beside the case (".<name>.lock"), so two
EventHawk processes saving at one moment cannot both pass the check (D-01).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from contextlib import contextmanager

from evtx_tool.case.model import SCHEMA, SCHEMA_VERSION, Case


class CaseFileError(Exception):
    pass


def save(case: Case, path: str, revision: int = 0) -> None:
    from evtx_tool.output.exporters import _refuse_evtx_destination
    try:
        _refuse_evtx_destination(path)
    except ValueError:
        # Its own words: the export message with "export" swapped read
        # "Refusing to case file to ..." and advised .csv / .json / .pdf
        # (Claude audit 4, L6-08).  Nothing is written.
        raise CaseFileError(
            f"Not saved: '{path}' is an event log (or names one), and a case is never written over "
            "evidence. Save the case under another name, ending in .ehcase.") from None
    folder = os.path.dirname(os.path.abspath(path)) or "."
    tmp = os.path.join(folder, f".{os.path.basename(path)}.{os.getpid()}.{int(revision)}.tmp")
    try:
        os.makedirs(folder, exist_ok=True)
        data = json.dumps(case.to_dict(), ensure_ascii=False, indent=1)
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except (OSError, ValueError, TypeError) as exc:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise CaseFileError(f"The case could not be saved to '{path}': {exc}") from None


def signature(path: str):
    """SHA-1 of the file's bytes, or None when there is no file."""
    try:
        with open(path, "rb") as fh:
            return hashlib.sha1(fh.read()).hexdigest()
    except FileNotFoundError:
        return None
    except OSError:
        return "unreadable"


def load(path: str) -> Case:
    return load_with_signature(path)[0]


def load_with_signature(path: str):
    """(Case, the signature of the bytes it was read from)."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        sig = hashlib.sha1(raw).hexdigest()
        data = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        raise CaseFileError(f"The case file '{path}' does not exist.") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise CaseFileError(f"The case file '{path}' could not be read: {exc}") from None
    except ValueError as exc:
        raise CaseFileError(f"The case file '{path}' is damaged (not valid JSON): {exc}") from None
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise CaseFileError(f"'{path}' is not an EventHawk case file.")
    ver = data.get("schema_version")
    if not isinstance(ver, int) or ver < 1:
        raise CaseFileError(f"The case file '{path}' has no valid schema version.")
    if ver > SCHEMA_VERSION:
        raise CaseFileError(f"The case file '{path}' was written by a newer EventHawk (case schema {ver}; this "
                            f"version reads up to {SCHEMA_VERSION}). Open it with a newer EventHawk.")
    try:
        return Case.from_dict(data), sig
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        # A field of the wrong type (inputs: 1, aliases as a list) is a damaged
        # file too, not an exception for the GUI slot (FH-17).
        raise CaseFileError(f"The case file '{path}' is damaged: {type(exc).__name__}: {exc}") from None


LOCK_WAIT_S = 10.0


@contextmanager
def file_lock(path: str, wait_s: float = LOCK_WAIT_S):
    """An exclusive lock between processes on *path*'s lock file, held for the
    block; CaseFileError when another holder keeps it longer than *wait_s*."""
    folder = os.path.dirname(os.path.abspath(path)) or "."
    lock = os.path.join(folder, f".{os.path.basename(path)}.lock")
    try:
        os.makedirs(folder, exist_ok=True)
        fh = open(lock, "a+b")
    except OSError as exc:
        raise CaseFileError(f"The case could not be saved to '{path}': its lock file could not be opened: "
                            f"{exc}") from None
    try:
        deadline = time.monotonic() + wait_s
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise CaseFileError(f"'{path}' is being saved by another EventHawk window; it was not "
                                        "overwritten. Your edits are kept: save again in a moment, or use "
                                        "Save As.") from None
                time.sleep(0.05)
        try:
            yield
        finally:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        fh.close()


class CaseSaver:
    """One save at a time; an older revision than the last written is dropped."""

    def __init__(self, on_saved=None, on_failed=None, lock_wait_s: float = LOCK_WAIT_S):
        self._lock = threading.Lock()
        self._written = {}            # path -> last revision written
        self._sig = {}                # path -> signature of the file as last read or written
        self._on_saved = on_saved or (lambda rev: None)
        self._on_failed = on_failed or (lambda msg: None)
        self._lock_wait_s = lock_wait_s

    def adopt(self, path: str, sig) -> None:
        """The file at *path* as this window read it (Open)."""
        self._sig[os.path.normcase(os.path.abspath(path))] = sig

    def save_now(self, case: Case, path: str, revision: int) -> bool:
        with self._lock:
            key = os.path.normcase(os.path.abspath(path))
            if revision <= self._written.get(key, -1):
                return False
            # Observe a first-save destination BEFORE waiting for its lock.
            # Otherwise two new writers both skip the conflict check and the
            # second silently replaces the first's case after acquiring it.
            expected = self._sig[key] if key in self._sig else signature(path)
            try:
                with file_lock(path, wait_s=self._lock_wait_s):
                    if signature(path) != expected:
                        self._on_failed(f"'{path}' was changed by another EventHawk window or program since this "
                                        "window read or saved it; it was not overwritten. Your edits are kept: use "
                                        "Save As to keep them in another file.")
                        return False
                    save(case, path, revision)
                    sig = signature(path)          # still under the lock: this window's own bytes
            except CaseFileError as exc:
                self._on_failed(str(exc))
                return False
            self._written[key] = revision
            self._sig[key] = sig
        self._on_saved(revision)
        return True
