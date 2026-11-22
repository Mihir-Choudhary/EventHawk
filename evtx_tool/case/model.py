"""The case: an analyst's notes on evidence, and the facts of the investigation.

A note points at evidence through an EvidenceRef (events, processes, IOCs,
chains, sessions, persistence items, network rows) and keeps a small snapshot
so it stays readable when the logs are not loaded.  Notes are the analyst's
words, never EventHawk findings.  Times are UTC ISO strings.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from evtx_tool.core.evidence_ref import EvidenceRef

SCHEMA = "eventhawk-case"
SCHEMA_VERSION = 1
DEFAULT_TAGS = ("suspicious", "benign", "confirmed", "follow-up")


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class Note:
    id: str
    ref: EvidenceRef
    snapshot: dict = field(default_factory=dict)
    text: str = ""
    tags: list = field(default_factory=list)
    created: str = ""
    edited: str = ""

    def to_dict(self) -> dict:
        return {"id": self.id, "ref": self.ref.to_json(), "snapshot": dict(self.snapshot), "text": self.text,
                "tags": list(self.tags), "created": self.created, "edited": self.edited}

    @classmethod
    def from_dict(cls, d: dict) -> "Note":
        if not isinstance(d, dict) or "ref" not in d or not d.get("id"):
            raise ValueError("a note has no reference or id")
        snap = d.get("snapshot") or {}
        tags = d.get("tags") or []
        if not isinstance(snap, dict) or not isinstance(tags, list):
            raise ValueError("a note's snapshot or tags are malformed")
        return cls(str(d["id"]), EvidenceRef.from_json(d["ref"]), snap, str(d.get("text") or ""),
                   [str(t) for t in tags], str(d.get("created") or ""), str(d.get("edited") or ""))


@dataclass
class Case:
    name: str = "Untitled case"
    analyst: str = ""
    created: str = ""
    updated: str = ""
    eventhawk_version: str = ""
    inputs: list = field(default_factory=list)          # {name, size, modified, sha256?}
    timezone: str = "UTC"
    analyses: list = field(default_factory=list)        # names of analyses run
    coverage: str = ""                                  # coverage statement at save time
    summary: str = ""
    conclusions: str = ""
    notes: list = field(default_factory=list)
    aliases: dict = field(default_factory=dict)         # ref key -> ref JSON it now resolves through

    @classmethod
    def new(cls, name: str = "Untitled case", analyst: str = "") -> "Case":
        from evtx_tool import __version__
        t = now_utc()
        return cls(name=name, analyst=analyst, created=t, updated=t, eventhawk_version=__version__)

    def add_note(self, ref: EvidenceRef, snapshot: dict | None = None, text: str = "", tags=None) -> Note:
        t = now_utc()
        n = Note(uuid.uuid4().hex, ref, dict(snapshot or {}), text, list(tags or []), t, t)
        self.notes.append(n)
        self.updated = t
        return n

    def note_for(self, ref: EvidenceRef):
        return next((n for n in self.notes if n.ref == ref), None)

    def to_dict(self) -> dict:
        return {"schema": SCHEMA, "schema_version": SCHEMA_VERSION, "name": self.name, "analyst": self.analyst,
                "created": self.created, "updated": self.updated, "eventhawk_version": self.eventhawk_version,
                "inputs": list(self.inputs), "timezone": self.timezone, "analyses": list(self.analyses),
                "coverage": self.coverage, "summary": self.summary, "conclusions": self.conclusions,
                "notes": [n.to_dict() for n in self.notes], "aliases": dict(self.aliases)}

    @classmethod
    def from_dict(cls, d: dict) -> "Case":
        if not isinstance(d, dict) or d.get("schema") != SCHEMA:
            raise ValueError("this is not an EventHawk case file")
        notes = d.get("notes") or []
        if not isinstance(notes, list):
            raise ValueError("the notes are malformed")
        inputs = d.get("inputs") or []
        # Each input is an object: [1] loaded and then broke the case pack (Codex B-12).
        if not isinstance(inputs, list) or not all(isinstance(i, dict) for i in inputs):
            raise ValueError("the input list is malformed")
        return cls(name=str(d.get("name") or "Untitled case"), analyst=str(d.get("analyst") or ""),
                   created=str(d.get("created") or ""), updated=str(d.get("updated") or ""),
                   eventhawk_version=str(d.get("eventhawk_version") or ""), inputs=list(d.get("inputs") or []),
                   timezone=str(d.get("timezone") or "UTC"), analyses=list(d.get("analyses") or []),
                   coverage=str(d.get("coverage") or ""), summary=str(d.get("summary") or ""),
                   conclusions=str(d.get("conclusions") or ""), notes=[Note.from_dict(n) for n in notes],
                   aliases=dict(d.get("aliases") or {}))
