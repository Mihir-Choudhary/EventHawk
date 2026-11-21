"""Saving and loading a case file: atomic, versioned, never over evidence.

The file is JSON (schema "eventhawk-case").  A save writes a temporary file in
the destination folder and replaces the old one in one step, so a failed save
leaves the previous file whole; the temporary file is removed.  A destination
that is an event log, by its .evtx name or by its content, is refused.  A
damaged file, one written by a newer EventHawk, or one that is not a case
gives CaseFileError with a readable message; nothing else is raised.

CaseSaver serialises saves and drops one whose revision is older than the
last written, so an older save can never land after a newer one.
"""
from __future__ import annotations

import json
import os
import threading

from evtx_tool.case.model import SCHEMA, SCHEMA_VERSION, Case


class CaseFileError(Exception):
    pass


def save(case: Case, path: str, revision: int = 0) -> None:
    from evtx_tool.output.exporters import _refuse_evtx_destination
    try:
        _refuse_evtx_destination(path)
    except ValueError as exc:
        raise CaseFileError(str(exc).replace("export", "case file")) from None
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


def load(path: str) -> Case:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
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
        return Case.from_dict(data)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        # A field of the wrong type (inputs: 1, aliases as a list) is a damaged
        # file too, not an exception for the GUI slot (FH-17).
        raise CaseFileError(f"The case file '{path}' is damaged: {type(exc).__name__}: {exc}") from None


class CaseSaver:
    """One save at a time; an older revision than the last written is dropped."""

    def __init__(self, on_saved=None, on_failed=None):
        self._lock = threading.Lock()
        self._written = {}            # path -> last revision written
        self._on_saved = on_saved or (lambda rev: None)
        self._on_failed = on_failed or (lambda msg: None)

    def save_now(self, case: Case, path: str, revision: int) -> bool:
        with self._lock:
            key = os.path.normcase(os.path.abspath(path))
            if revision <= self._written.get(key, -1):
                return False
            try:
                save(case, path, revision)
            except CaseFileError as exc:
                self._on_failed(str(exc))
                return False
            self._written[key] = revision
        self._on_saved(revision)
        return True
