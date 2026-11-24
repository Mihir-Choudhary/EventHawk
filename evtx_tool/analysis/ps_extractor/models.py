"""
PowerShell forensic extraction — data models.

All dataclasses used across the ps_extractor pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


# ── Fragment / Script Block ───────────────────────────────────────────────────

@dataclass
class ScriptFragment:
    """One EID 4104 record — a single fragment of a script block."""
    message_number: int        # 1-based fragment index
    message_total: int         # expected total fragment count for this ScriptBlockId
    text: str                  # fragment content (ScriptBlockText field)
    timestamp: str             # ISO-8601 UTC from System.TimeCreated
    record_id: int             # event_record_id for provenance
    level: int                 # 3=Warning (safety-net auto-logged), 5=Verbose
    pid: str
    activity_id: str           # System.Correlation.ActivityID
    channel: str = ""          # source channel — used to detect PS Core blocks


@dataclass
class ScriptBlockAccumulator:
    """Collects all fragments for one ScriptBlockId GUID."""
    script_block_id: str
    path: str                                          # file path if loaded from disk, else ""
    computer: str
    fragments: dict[int, ScriptFragment] = field(default_factory=dict)
    # key = MessageNumber (1-based)
    # Fragments with a number already held but a different text (FUL-03):
    # kept, stated in the assembly, and the block is then not complete.
    conflicts: list = field(default_factory=list)

    @property
    def expected_total(self) -> Optional[int]:
        """The fragment count: the largest MessageTotal logged, or the largest
        MessageNumber seen if that is larger (a fragment "2 of 1" is kept, and
        fragment 1 is then missing -- Gemini audit 9-04)."""
        if not self.fragments:
            return None
        # Use max across all fragments — guards against MessageTotal inconsistency
        # (rare logging bug in older PS versions where different fragments disagree)
        declared = max(f.message_total for f in self.fragments.values())
        return max(declared, max((k for k in self.fragments if k >= 1), default=0))

    @property
    def invalid_numbers(self) -> list[int]:
        """MessageNumbers below 1: kept (their text is evidence), marked."""
        return sorted(k for k in self.fragments if k < 1)

    @property
    def is_complete(self) -> bool:
        t = self.expected_total
        if not t or self.invalid_numbers or self.conflicts:
            return False
        return all(i in self.fragments for i in range(1, t + 1))

    @property
    def is_single_fragment(self) -> bool:
        return self.expected_total == 1

    @property
    def first_timestamp(self) -> str:
        from evtx_tool.core.time_window import ts_sort_key
        return min((f.timestamp for f in self.fragments.values()), key=ts_sort_key, default="")

    @property
    def last_timestamp(self) -> str:
        from evtx_tool.core.time_window import ts_sort_key
        return max((f.timestamp for f in self.fragments.values()), key=ts_sort_key, default="")

    @property
    def was_safety_net_triggered(self) -> bool:
        return any(f.level == 3 for f in self.fragments.values())

    def assemble(self) -> str:
        """
        Concatenate fragments in MessageNumber order.
        Missing fragments produce a [MISSING FRAGMENT N of M] placeholder.
        NUL bytes are stripped (seen on some Windows Server 2019 patch levels).
        """
        # A run of missing fragments is ONE line ("[MISSING FRAGMENTS 2-1000000
        # of 1000000]"): one event claiming a huge MessageTotal wrote a line
        # per number, ~9,200x its size (Gemini audit 9-08).  A fragment
        # numbered below 1 is kept after the others, marked (9-04/9-08: its
        # text was lost or replaced by a MISSING line).
        total = self.expected_total or 0
        parts: list[str] = []
        nxt = 1
        for i in sorted(k for k in self.fragments if 1 <= k <= total):
            if i > nxt:
                parts.append(_missing_line(nxt, i - 1, total))
            parts.append(self.fragments[i].text.rstrip("\x00"))
            nxt = i + 1
        if total >= nxt:
            parts.append(_missing_line(nxt, total, total))
        for k in self.invalid_numbers:
            f = self.fragments[k]
            parts.append(f"\n[FRAGMENT WITH INVALID MessageNumber {k} (MessageTotal {f.message_total}), "
                         f"RecordID {f.record_id}]\n")
            parts.append(f.text.rstrip("\x00"))
        for f in sorted(self.conflicts, key=lambda c: (c.message_number, c.record_id)):
            parts.append(f"\n[CONFLICTING FRAGMENT {f.message_number} of {f.message_total}, RecordID "
                         f"{f.record_id}: another record logged a different text under this block ID "
                         f"and fragment number]\n")
            parts.append(f.text.rstrip("\x00"))
        return "".join(parts)

    def missing_count(self) -> int:
        t = self.expected_total or 0
        return t - sum(1 for k in self.fragments if 1 <= k <= t)


def _missing_line(a: int, b: int, total: int) -> str:
    if a == b:
        return f"\n[MISSING FRAGMENT {a} of {total}]\n"
    return f"\n[MISSING FRAGMENTS {a}-{b} of {total}]\n"


# ── Session ───────────────────────────────────────────────────────────────────

@dataclass
class PSSession:
    """One PowerShell engine lifetime (EID 400 → EID 403)."""
    host_id: str               # HostId GUID — primary session key
    pid: str
    computer: str
    start_ts: str              # timestamp of EID 400
    stop_ts: str               # timestamp of EID 403, or "" if not found
    host_name: str             # ConsoleHost / ServerRemoteHost / etc.
    host_version: str          # PS engine version string (e.g. "5.1.19041.1")
    host_application: str      # full command line from EID 400
    encoded_command: str       # decoded -EncodedCommand value, or ""
    runspace_id: str           # RunspaceId from EID 400
    user_sid: str = ""                                          # Security.UserID from System section
    user_name: str = ""                                         # User field from EID 4103 ContextInfo
    providers: list[str] = field(default_factory=list)       # from EID 600 events
    session_events: list[dict] = field(default_factory=list) # ordered timeline events

    def duration_str(self) -> str:
        """Return HH:MM:SS duration string, or '' if stop_ts missing."""
        if not self.start_ts or not self.stop_ts:
            return ""
        try:
            from datetime import datetime

            def _parse(ts: str):
                # Any offset ("+00:00" failed; Gemini audit 9-13), as UTC.
                from evtx_tool.core.time_window import parse_event_ts
                d = parse_event_ts(ts)
                if d is not None:
                    return d.replace(tzinfo=None)
                # Strip trailing Z
                ts = ts.rstrip("Z")
                # Truncate fractional seconds to 6 digits (%f max).
                # pyevtx-rs emits 7-9 digit fractions (e.g. ".1234567890")
                # which Python's strptime rejects — truncate to 6.
                if "." in ts:
                    base, _, frac = ts.partition(".")
                    ts = f"{base}.{frac[:6]}"
                for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
                    try:
                        return datetime.strptime(ts, fmt)
                    except ValueError:
                        continue
                return None

            t0 = _parse(self.start_ts)
            t1 = _parse(self.stop_ts)
            if t0 and t1:
                delta = t1 - t0
                total_secs = int(delta.total_seconds())
                if total_secs < 0:
                    # The log does not give a length: never 0:00:00 (9-13).
                    return "Unavailable (stop logged before start)"
                h, rem = divmod(total_secs, 3600)
                m, s = divmod(rem, 60)
                return f"{h}:{m:02d}:{s:02d}"
        except Exception:
            pass
        return ""


# ── Content Analysis ──────────────────────────────────────────────────────────

@dataclass
class ContentAnalysisResult:
    """Analysis results for one assembled script block."""
    has_encoded_commands: bool
    has_download_cradle: bool
    has_amsi_bypass: bool
    has_reflection: bool
    has_process_injection: bool
    has_credential_access: bool
    has_com_objects: bool
    has_wmi_abuse: bool
    has_persistence_mechanism: bool
    has_lateral_movement: bool
    has_obfuscation: bool
    has_high_entropy_strings: bool
    detected_patterns: list[str]
    att_ck_techniques: list[str]

    def indicator_flags(self) -> list[str]:
        """Return human-readable flag names for all True boolean fields."""
        mapping = [
            ("has_encoded_commands",      "ENCODED_COMMAND"),
            ("has_download_cradle",       "DOWNLOAD_CRADLE"),
            ("has_amsi_bypass",           "AMSI_BYPASS"),
            ("has_reflection",            "REFLECTION_LOAD"),
            ("has_process_injection",     "PROCESS_INJECTION"),
            ("has_credential_access",     "CREDENTIAL_ACCESS"),
            ("has_com_objects",           "COM_OBJECT"),
            ("has_wmi_abuse",             "WMI_ABUSE"),
            ("has_persistence_mechanism", "PERSISTENCE"),
            ("has_lateral_movement",      "LATERAL_MOVEMENT"),
            ("has_obfuscation",           "OBFUSCATION"),
            ("has_high_entropy_strings",  "HIGH_ENTROPY_STRING"),
        ]
        return [label for attr, label in mapping if getattr(self, attr, False)]
