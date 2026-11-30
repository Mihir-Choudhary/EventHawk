"""
FilterConfig → DuckDB SQL WHERE clause translator.

Converts the Python filter config dict (used by ``compile_filter`` in normal
mode) into a parameterized SQL WHERE clause for DuckDB.  Every user value uses
``?`` placeholders — **never** f-string interpolation.

DuckDB dialect differences from SQLite:
  • json_extract_string(col, '$.key')   vs  json_extract(col, '$.key')
  • TRY_CAST(x AS DOUBLE)               vs  CAST(x AS REAL)
  • regexp_matches(col, pat)            vs  REGEXP(pat, col) UDF
  • CONTAINS(col, term)                 vs  INSTR(col, term) > 0
  • Timestamps stored as TEXT (ISO-8601) — text comparison still works identically

Architecture 1 (Arrow table) note
──────────────────────────────────
The DuckDB connection in _FilterThread operates on an in-memory Arrow table that
contains only metadata columns.  Two columns present in the old SQLite schema are
NOT available:

  • search_text      — was a SQLite STORED GENERATED COLUMN; replaced here by
                       SEARCH_TEXT_EXPR, a DuckDB expression that produces the
                       same concatenated lower-case blob at query time.
  • event_data_json  — kept on disk in Parquet; lazy-loaded only for the
                       selected row.  ``conditions`` clauses that reference it
                       are stripped in ArrowTableModel.apply_filter() before
                       this function is called.
"""

from __future__ import annotations

import logging
import re as _re
from typing import Any

from evtx_tool.core.filters import SYSTEM_XML_NAMES, ci_lower

logger = logging.getLogger(__name__)

# ── Search-text expression ─────────────────────────────────────────────────────
# Replaces the old SQLite STORED GENERATED COLUMN `search_text`.
# Produces a single lower-cased blob from all indexed metadata columns.
# Used by _term_clause() for both plain-text and regex text searches.
# Also imported by heavyweight_model._ARROW_SEARCH_EXPR so there is one
# canonical definition.
# Raw (NON-lowered) concat.  ed_values holds every EventData VALUE (values-only),
# loaded into the Arrow table so the quick/Phase-1 search covers all data values.
# ed_subject_user etc. are subsumed by ed_values but kept for clarity/back-compat.
_SEARCH_TEXT_RAW: str = (
    "CAST(event_id AS VARCHAR) || ' ' || "
    # Timestamps are stored as "YYYY-MM-DD HH:MM:SS.ffffff".  An analyst
    # pasting the ISO form the raw EVTX (and most other tooling) uses --
    # "YYYY-MM-DDTHH:MM:SS.ffffffZ" -- matched NOTHING.  Both renderings are
    # in the blob so either one finds the event.
    "replace(COALESCE(timestamp_utc, ''), ' ', 'T') || 'Z' || ' ' || "
    "CAST(record_id AS VARCHAR) || ' ' || "
    "COALESCE(CAST(event_record_id AS VARCHAR), '') || ' ' || "
    "COALESCE(level_name,      '') || ' ' || "
    "COALESCE(channel,         '') || ' ' || "
    "COALESCE(provider,        '') || ' ' || "
    "COALESCE(event_source_name, '') || ' ' || "
    "COALESCE(computer,        '') || ' ' || "
    "COALESCE(user_id,         '') || ' ' || "
    "COALESCE(source_file,     '') || ' ' || "
    "COALESCE(timestamp_utc,   '') || ' ' || "
    "COALESCE(keywords,        '') || ' ' || "
    "COALESCE(correlation_id,  '') || ' ' || "
    "CAST(COALESCE(task, 0) AS VARCHAR) || ' ' || "
    "CAST(COALESCE(opcode, 0) AS VARCHAR) || ' ' || "
    "CAST(COALESCE(process_id, 0) AS VARCHAR) || ' ' || "
    "CAST(COALESCE(thread_id, 0) AS VARCHAR) || ' ' || "
    "COALESCE(ed_subject_user, '') || ' ' || "
    "COALESCE(ed_target_user,  '') || ' ' || "
    "COALESCE(ed_ip_address,   '') || ' ' || "
    "COALESCE(ed_new_process,  '') || ' ' || "
    "COALESCE(ed_values,       '')"
)
# Default (case-insensitive) form wraps the raw concat in lower().  The RAW form
# is used for case-SENSITIVE search — otherwise the blob would be pre-lowered and
# a case-sensitive term could never match (it silently returned zero rows).
SEARCH_TEXT_EXPR: str = f"lower({_SEARCH_TEXT_RAW})"

# ── Full-text expression for Phase 2 Parquet search ────────────────────────────
# Like SEARCH_TEXT_EXPR but values-only via ed_values (NOT event_data_json) so a
# search for "logon" hits events whose DATA contains logon, not every event that
# merely has a LogonType field.  Runs only in text_config_to_parquet_sql().
_SEARCH_TEXT_RAW_FULL: str = (
    "CAST(event_id AS VARCHAR) || ' ' || "
    # Timestamps are stored as "YYYY-MM-DD HH:MM:SS.ffffff".  An analyst
    # pasting the ISO form the raw EVTX (and most other tooling) uses --
    # "YYYY-MM-DDTHH:MM:SS.ffffffZ" -- matched NOTHING.  Both renderings are
    # in the blob so either one finds the event.
    "replace(COALESCE(timestamp_utc, ''), ' ', 'T') || 'Z' || ' ' || "
    "CAST(record_id AS VARCHAR) || ' ' || "
    "COALESCE(CAST(event_record_id AS VARCHAR), '') || ' ' || "
    "COALESCE(level_name,      '') || ' ' || "
    "CAST(COALESCE(level, 0) AS VARCHAR) || ' ' || "
    "COALESCE(channel,         '') || ' ' || "
    "COALESCE(provider,        '') || ' ' || "
    "COALESCE(event_source_name, '') || ' ' || "
    "COALESCE(computer,        '') || ' ' || "
    "COALESCE(user_id,         '') || ' ' || "
    "COALESCE(source_file,     '') || ' ' || "
    "COALESCE(timestamp_utc,   '') || ' ' || "
    "COALESCE(keywords,        '') || ' ' || "
    "COALESCE(correlation_id,  '') || ' ' || "
    "CAST(COALESCE(task, 0) AS VARCHAR) || ' ' || "
    "CAST(COALESCE(opcode, 0) AS VARCHAR) || ' ' || "
    "CAST(COALESCE(process_id, 0) AS VARCHAR) || ' ' || "
    "CAST(COALESCE(thread_id, 0) AS VARCHAR) || ' ' || "
    "CAST(COALESCE(qualifiers, 0) AS VARCHAR) || ' ' || "
    # Normal mode's search scope includes these two (models.py); JM had no
    # columns for them, so searching a provider GUID found nothing here.
    "COALESCE(provider_guid,   '') || ' ' || "
    "CAST(COALESCE(version, 0) AS VARCHAR) || ' ' || "
    # ed_values = every EventData VALUE, with XML line-split backslashes
    # collapsed.  event_data_json = the COMPLETE nested structure: container
    # keys, leaf names, values and attributes.
    #
    # Not ed_flat_json: it flattens the outer container away, so an event whose
    # data sits under e.g. "data_0x8000003F" kept only the leaf names and that
    # container name was unsearchable.  event_data_json is the only field that
    # skips nothing, and "nothing is skipped" is the contract here.
    "COALESCE(ed_values,       '') || ' ' || "
    "COALESCE(event_data_json, '') || ' ' || "
    # The description shown in the event details plus the decoded labels, and
    # the System XML element names -- the same scope as Normal mode
    # (core.filters.adv_search_haystack).
    "COALESCE(description,     '') || ' ' || "
    f"'{SYSTEM_XML_NAMES}'"
)
SEARCH_TEXT_EXPR_FULL: str = f"lower({_SEARCH_TEXT_RAW_FULL})"

# Only alphanumeric, underscore, dot, and hyphen are allowed in a json_extract
# path key ($.key).  Single quotes, braces, or spaces would break the SQL
# literal and potentially cause a syntax error crash.
_SAFE_JSON_KEY_RE = _re.compile(r"^[\w.\-]+$")

# Top-level Arrow/Parquet columns that exist as real SQL columns in the
# DuckDB table — NOT inside event_data_json.  Conditions on these names
# must reference the column directly instead of going through
# json_extract_string(event_data_json, '$.name'), which would always
# return NULL for them.
_TOP_LEVEL_COLS: frozenset[str] = frozenset({
    "event_id", "level", "level_name", "channel", "provider",
    "event_source_name",
    "computer", "user_id", "timestamp_utc", "source_file",
    "record_id", "event_record_id", "task",
    # System/Execution PID/TID — decimal integers stored as top-level columns.
    # Distinct from the event_data ProcessId/ThreadId fields (often hex strings).
    "process_id", "thread_id",
    "ed_subject_user", "ed_target_user", "ed_ip_address", "ed_new_process",
    # System-header columns that live as real Parquet columns — NOT inside
    # event_data.  Without these a condition on e.g. "correlation_id" / "opcode"
    # / "keywords" went through json_extract(ed_flat_json, …) → always NULL → the
    # condition matched ZERO rows in JM while normal mode matched correctly.
    "keywords", "correlation_id", "opcode", "qualifiers",
    # Same for the provider GUID and event version, which normal mode keeps on
    # every event: a condition on either matched nothing in JM.
    "provider_guid", "version",
})

# Fields where Windows stores numeric values as hex strings ("0x790") in
# event_data while users naturally type the decimal form ("1936") — or
# vice versa.  Equality / contains comparisons on these fields are expanded
# into an IN-clause covering both representations so the user does not
# have to know whether the underlying data is hex or decimal.
#
# WHY THIS IS A CURATED LIST (not universal):
#
#   Adversarial tests (see git log for the audit) confirmed that "universal"
#   hex/decimal expansion DOES produce false positives on plain string
#   fields.  A user typing computer="1234" had a 1234-named host AND a
#   "0x4d2"-named host both match — because 0x4d2 = decimal 1234 and the
#   universal expansion added it to the IN-clause.  Similarly contains "100"
#   would match "PC0x64".  Hostnames and usernames are pathological
#   string-typed fields where a numeric-looking value the user types must
#   be treated literally.
#
#   The safe rule: expand only when we KNOW the field stores numerics in
#   one of the two forms.  When a new field needs the same treatment, add
#   it here — it's a one-line change.  Custom / undocumented fields stay
#   literal until someone teaches us about them; that's better than silent
#   false positives.
# A few event_data field names have a TOP-LEVEL column equivalent that holds
# the same logical value at a different storage layer:
#
#   ProcessId   — event_data field (per-event-type; sometimes absent),
#                 AND the top-level `process_id` column extracted from
#                 <Execution ProcessID=…/> by the parser.
#   ThreadId    — same pattern with `thread_id`.
#
# Many events store the PID only in <Execution> (no event_data ProcessId
# field exists for them — e.g. LessPrivilegedAppContainer error 1).  Users
# filtering ``ProcessId = 18932`` don't know which layer holds the value
# for any given event type — they want "events whose PID is 18932".  The
# condition is therefore expanded into an OR across BOTH sources so the
# user gets matches regardless of which layer the value lives in.
_FIELD_DUAL_SOURCE: dict[str, str] = {
    "ProcessId": "process_id",
    "ThreadId":  "thread_id",
}

_HEX_DEC_FIELDS: frozenset[str] = frozenset({
    # ── Top-level columns (decimal int) ────────────────────────────────
    "process_id", "thread_id", "record_id", "event_record_id",
    # ── event_data — hex strings in the EVTX XML ─────────────────────────
    # Process / thread IDs
    "ProcessId", "NewProcessId", "ParentProcessId", "SubjectProcessId",
    "CallerProcessId", "ClientProcessId",
    "ThreadId", "NewThreadId",
    # Logon IDs
    "TargetLogonId", "SubjectLogonId",
    "LinkedLogonId", "TargetLinkedLogonId",
    # Handle / Object
    "HandleId", "ObjectHandle",
    # Mask / type — these CAN be searched by exact value (less common but valid)
    "AccessMask", "TokenElevationType",
    # Process token info
    "MandatoryLabel",
})


def _norm(s: str) -> str:
    """Trim + lower a string defensively (None → '')."""
    return ci_lower((s or "").strip())


# ── Logon Type number ↔ symbolic name ──────────────────────────────────────────
# Windows EVTX stores LogonType as a number string ("3"); users typically read
# Event Viewer's resolved name ("Network", "RemoteInteractive") and type that.
# Aliases include common shorthand ("RDP" → 10) so the obvious forensic search
# "show me all RDP logons" works as expected.
_LOGON_TYPE_PAIRS = (
    ("2",  ("interactive",)),
    ("3",  ("network",)),
    ("4",  ("batch",)),
    ("5",  ("service",)),
    ("7",  ("unlock",)),
    ("8",  ("networkcleartext",)),
    ("9",  ("newcredentials",)),
    ("10", ("remoteinteractive", "rdp")),
    ("11", ("cachedinteractive",)),
    ("12", ("cachedremoteinteractive",)),
    ("13", ("cachedunlock",)),
)
# Lookup tables built lazily on import.  Both directions point into the same
# group set so any synonym fans out to every other form (number AND every name).
_LOGON_TYPE_GROUPS: dict[str, frozenset[str]] = {}
for _n, _names in _LOGON_TYPE_PAIRS:
    _group = frozenset({_n, *_names})
    _LOGON_TYPE_GROUPS[_n] = _group
    for _alias in _names:
        _LOGON_TYPE_GROUPS[_alias] = _group


# ── Windows message reference codes ────────────────────────────────────────────
# Windows stores certain boolean / enum event_data fields as a %%NNNN reference
# pointing into the provider's message catalog.  Event Viewer resolves them to
# text ("Yes" / "No" / "TokenElevationTypeFull"), so users typing those resolved
# values silently fail to match raw %%-codes in the JSON blob.
_YESNO_GROUPS = {
    "%%1842": frozenset({"%%1842", "yes", "true", "1"}),
    "%%1843": frozenset({"%%1843", "no",  "false", "0"}),
}
for _alias in ("yes", "true", "1"):
    _YESNO_GROUPS[_alias] = _YESNO_GROUPS["%%1842"]
for _alias in ("no", "false", "0"):
    _YESNO_GROUPS[_alias] = _YESNO_GROUPS["%%1843"]

_TOKEN_ELEV_GROUPS = {
    "%%1936": frozenset({"%%1936", "default", "tokenelevationtypedefault"}),
    "%%1937": frozenset({"%%1937", "full",    "tokenelevationtypefull"}),
    "%%1938": frozenset({"%%1938", "limited", "tokenelevationtypelimited"}),
}
for _grp in list(_TOKEN_ELEV_GROUPS.values()):
    for _alias in _grp:
        _TOKEN_ELEV_GROUPS[_alias] = _grp


# Per-field symbolic-alias maps.  Each entry: field name → {value → group set}.
# Looking up the user's typed value in the inner dict returns all equivalent
# representations to OR into the SQL clause.
_SYMBOLIC_ALIAS_MAP: dict[str, dict[str, frozenset[str]]] = {
    "LogonType":          _LOGON_TYPE_GROUPS,
    "ElevatedToken":      _YESNO_GROUPS,
    "VirtualAccount":     _YESNO_GROUPS,
    "TokenElevationType": _TOKEN_ELEV_GROUPS,
}


def _expand_symbolic_value(field: str, val: str) -> list[str]:
    """Return symbolic aliases for *val* under *field*.

    Returns ``[val]`` (single-element) when no aliases apply, so the caller
    can decide between the IN-clause branch (len > 1) and the simple equals
    branch.  Lookup is case-insensitive.
    """
    table = _SYMBOLIC_ALIAS_MAP.get(field)
    if table is None:
        return [val]
    key = _norm(val)
    group = table.get(key)
    if group is None:
        return [val]
    # Always include the user's original form too in case it differs from
    # the canonical lowercase one (it usually doesn't after lowering).
    return sorted({val, *group})


def expand_condition_value(field: str, val: str) -> list[str]:
    """Return every representation of *val* the user might mean for *field*.

    Two layers, applied in priority order:

      1. **Field-specific symbolic aliases** (LogonType ↔ "Network" / "RDP";
         ElevatedToken ↔ "Yes" / "%%1842"; TokenElevationType ↔ "Full" /
         "%%1937"; …) — explicit lookup tables for fields whose stored value
         is a completely different STRING from what the user types.

      2. **Hex/decimal expansion** — applied ONLY to ``_HEX_DEC_FIELDS``
         (curated list of fields known to store numerics in hex form).  An
         earlier version applied this UNIVERSALLY and adversarial testing
         exposed real false positives:

         * ``computer = "1234"`` also matched a host named ``"0x4d2"``
           (=decimal 1234) because both were added to the IN-clause.
         * ``contains "100"`` also matched ``"PC0x64"`` because the
           expansion added ``"0x64"`` (=decimal 100) to the OR chain.

         Hostnames, usernames, channels, and other string-typed fields
         can legitimately contain numeric-looking values that must be
         treated literally.  The curated list is the safe rule: expand
         only when we KNOW the field stores numerics.

      3. **Everything else** — return ``[val]`` unchanged.  Literal match.

    Result: typing ``1936`` on ``ProcessId`` correctly matches ``0x790``;
    typing ``1234`` on ``computer`` correctly does NOT match ``0x4d2``.
    """
    # Layer 1 — symbolic alias table
    if field in _SYMBOLIC_ALIAS_MAP:
        return _expand_symbolic_value(field, val)

    # Layer 2 — hex/decimal expansion for known hex-storage fields only.
    # Adding a new field is a one-line edit to _HEX_DEC_FIELDS.
    if field in _HEX_DEC_FIELDS:
        return _expand_hex_dec_value(val)

    # Layer 3 — no expansion. Literal match.
    return [val]


# Hex widths commonly used by Windows when padding PIDs / LogonIds / handles:
#   * unpadded canonical form (e.g. "0x790")
#   * 4-digit  — uncommon but seen on some custom providers
#   * 8-digit  — int32 padding (e.g. AccessMask "0x000F0007")
#   * 16-digit — int64 padding (e.g. Keywords "0x8020000000000000")
# All four are added to the variant set so a user typing "1936" still matches
# a stored "0x00000790" — adversarial testing exposed this gap.
_HEX_PAD_WIDTHS: tuple[int, ...] = (4, 8, 16)


def _expand_hex_dec_value(val: str) -> list[str]:
    """Return the value plus its alternate hex/decimal representation(s).

    Windows EVTX stores PIDs, ThreadIds and LogonIds as hex strings such as
    ``"0x790"`` inside ``event_data_json``, while users typing into the
    Conditions dialog naturally enter ``"1936"`` (and vice-versa).  This
    helper produces every variant so the SQL IN-clause will hit a match
    regardless of which representation was typed.

    **Padding variants are included.**  Some Windows components emit
    zero-padded hex (``"0x000F0007"`` for an AccessMask, ``"0x00000790"`` for
    a 32-bit PID).  The variant set therefore also includes ``"0x0790"``,
    ``"0x00000790"`` and ``"0x0000000000000790"`` for the value 1936 so the
    IN-clause matches regardless of how the source field padded the value.

    Conservative rule for plain numerics without a ``0x`` prefix: only the
    decimal interpretation is expanded.  ``"790"`` becomes ``["790",
    "0x790", ...]`` (i.e. user's literal 790 AND its hex-spelled equivalents
    at multiple widths), while ``"0x790"`` becomes ``["0x790", "1936", ...]``.
    Never tries to interpret a plain unprefixed string as hex first, since
    that would make every decimal silently match a different number.

    Returns deduplicated strings in deterministic (sorted) order so the SQL
    parameter list is stable across calls.
    """
    val = (val or "").strip()
    if not val:
        return [val]

    variants: set[str] = {val}

    def _add_hex_forms(n: int) -> None:
        """Add every reasonable hex spelling of *n* to the variant set."""
        hex_lo = f"{n:x}"
        hex_up = f"{n:X}"
        # Unpadded canonical form
        variants.add(f"0x{hex_lo}")
        variants.add(f"0x{hex_up}")
        # Zero-padded variants — only when the natural width is short
        # enough that padding produces a different string.
        for width in _HEX_PAD_WIDTHS:
            if len(hex_lo) < width:
                variants.add("0x" + hex_lo.zfill(width))
                variants.add("0x" + hex_up.zfill(width))

    # Decimal interpretation: succeeds for "1936" / "-5" / "+12".
    # Negative or signed values are skipped — PIDs are unsigned.
    try:
        n = int(val)
        if n >= 0:
            variants.add(str(n))
            _add_hex_forms(n)
    except ValueError:
        pass

    # Hex interpretation: only when prefixed.  Without this guard "790"
    # would also be parsed as 0x790 = 1936 and silently match unrelated rows.
    low = val.lower()
    if low.startswith("0x"):
        try:
            n = int(val, 16)
            if n >= 0:
                variants.add(str(n))
                _add_hex_forms(n)
        except ValueError:
            pass

    return sorted(variants)

# Windows Event Log level name → integer ID
_LEVEL_NAME_TO_ID: dict[str, int] = {
    "LogAlways":   0,
    "Critical":    1,
    "Error":       2,
    "Warning":     3,
    "Information": 4,
    "Verbose":     5,
}


def _escape_like(s: str) -> str:
    """Escape LIKE/ILIKE special characters in a user-supplied value.

    DuckDB LIKE treats ``%`` (any sequence), ``_`` (any single char), and the
    configured ESCAPE char as special.  User input must be sanitised so that
    e.g. ``SERVER%01`` matches literally instead of acting as a wildcard.
    """
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _level_to_int(x) -> "int | None":
    """Convert a level name or numeric value to int. Returns None for unrecognised values."""
    if isinstance(x, int):
        return x
    if isinstance(x, str):
        if x in _LEVEL_NAME_TO_ID:
            return _LEVEL_NAME_TO_ID[x]
        try:
            return int(x)
        except ValueError:
            return None  # e.g. "Audit Success", "Audit Failure" — not a level int
    return None


_OFFSET_SEGMENTS_CACHE: dict = {}


def _display_offset_segments() -> list:
    """[(utc_start or None, offset_minutes), ...] of the display zone, 1970-2100.

    The offset the table's display uses for an instant (models.utc_to_display_naive:
    a DST zone has a different offset on each side of its changes).  Found by a
    daily scan with each change pinned to the minute; cached per zone setting.
    Instants outside 1970-2100 take the nearest segment's offset."""
    from datetime import datetime as _d, timedelta as _t, timezone as _z
    from evtx_tool.gui.models import _tz_state, utc_to_display_naive
    key = (_tz_state.get("mode"), _tz_state.get("specific"), _tz_state.get("custom_offset_min"))
    if key in _OFFSET_SEGMENTS_CACHE:
        return _OFFSET_SEGMENTS_CACHE[key]

    def off(t):
        return int(round((utc_to_display_naive(t) - t.replace(tzinfo=None)).total_seconds() / 60))

    if key[0] != "local" and key[0] != "specific":
        segs = [(None, off(_d(2000, 1, 1, tzinfo=_z.utc)))]       # utc / fixed offset
        _OFFSET_SEGMENTS_CACHE[key] = segs
        return segs
    t = _d(1970, 1, 2, tzinfo=_z.utc)
    end = _d(2100, 1, 1, tzinfo=_z.utc)
    cur = off(t)
    segs = [(None, cur)]
    try:
        # Ask the platform itself: utc_to_display_naive no longer raises here
        # (it falls back to unconverted, Gemini 4-02), so off() cannot tell.
        if _tz_state.get("mode") == "local":
            _d(1969, 12, 31, 23, 59, tzinfo=_z.utc).astimezone()
    except (OSError, OverflowError, ValueError):
        # Windows cannot convert a pre-1970 instant to local time; the table
        # shows such a timestamp unconverted (apply_tz's fallback).
        segs = [(None, 0), (_d(1970, 1, 1), cur)]
    day = _t(days=1)
    while t < end:
        n = t + day
        o = off(n)
        if o != cur:
            lo, hi = 0, 1440            # minutes after t: off == cur at lo, != at hi
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if off(t + _t(minutes=mid)) == cur:
                    lo = mid
                else:
                    hi = mid
            segs.append((t + _t(minutes=hi), o))
            cur = o
        t = n
    _OFFSET_SEGMENTS_CACHE[key] = segs
    return segs


def _display_local_ts_sql() -> str:
    """SQL text 'YYYY-MM-DD HH:MM:SS' of timestamp_utc in the display zone."""
    base = "TRY_CAST(SUBSTRING(timestamp_utc, 1, 19) AS TIMESTAMP)"
    segs = _display_offset_segments()

    # A balanced tree of text compares (about log2(segments) per row): a flat
    # CASE over the ~260 DST changes of 1970-2100 was 250x slower than UTC.
    def tree(lo: int, hi: int) -> str:
        if lo == hi:
            return str(segs[lo][1])
        mid = (lo + hi + 1) // 2
        return (f"CASE WHEN SUBSTRING(timestamp_utc, 1, 19) < '{segs[mid][0]:%Y-%m-%d %H:%M:%S}' "
                f"THEN {tree(lo, mid - 1)} ELSE {tree(mid, hi)} END")

    off_sql = tree(0, len(segs) - 1)
    return f"strftime({base} + INTERVAL ({off_sql}) MINUTE, '%Y-%m-%d %H:%M:%S')"


def _sql_num(expr: str) -> str:
    """*expr* as a number, "0x"-hex included (DuckDB casts hex to BIGINT, not
    to DOUBLE); NaN / infinity are not numbers -- as core.filters.condition_number
    (Gemini audit 3-16).  Hex as Normal mode reads it: surrounding spaces and
    a sign before it ("-0x10" = -16); the cast took neither, so a filter kept
    a row in Normal mode and dropped it here (Gemini audit 4, GEM4-33).  Hex up
    to 64 bits (UBIGINT)."""
    s = f"trim(CAST({expr} AS VARCHAR))"
    return (f"(CASE WHEN isfinite(TRY_CAST({expr} AS DOUBLE)) THEN TRY_CAST({expr} AS DOUBLE) "
            f"WHEN regexp_matches({s}, '^[+-]*0[xX]') THEN "
            f"(CASE WHEN starts_with({s}, '-') THEN -1.0 ELSE 1.0 END) "
            f"* TRY_CAST(TRY_CAST(ltrim({s}, '+-') AS UBIGINT) AS DOUBLE) END)")


def _num_param(val) -> "float | None":
    """The threshold as a number (None: the comparison matches nothing)."""
    from evtx_tool.core.filters import condition_number
    return condition_number(val)


# Python's re (Normal mode) matches \w \d \s \b on Unicode; DuckDB's RE2 on
# ASCII only, so "^\w+$" dropped a Greek word in Juggernaut and kept it in
# Normal, silently (Codex audit A3-02).  These are Python's classes in RE2
# terms: \w = letters, numbers, "_" (str.isalnum); \d = decimal digits;
# \s = str.isspace() (RE2's \s lacks \v, \x1c-\x1f, \x85 and the \p{Z} spaces).
_W_IN = r"\p{L}\p{N}_"
_D_IN = r"\p{Nd}"
_S_IN = r"\s\x{0b}\x{1c}-\x{1f}\x{85}\p{Z}"
_OUT = {"w": f"[{_W_IN}]", "W": f"[^{_W_IN}]", "d": _D_IN, "D": r"\P{Nd}", "s": f"[{_S_IN}]",
        "S": f"[^{_S_IN}]"}
_IN = {"w": _W_IN, "d": _D_IN, "s": _S_IN}


def _is_word_char(c: str) -> bool:
    return c == "_" or c.isalnum()


def _word_token_at(pat: str, j: int) -> bool:
    """The token starting at *j* always matches one word character: a literal
    letter / digit / "_" or \\w (then a leading \\b means "start or non-word
    before it", which RE2 can say)."""
    if j < len(pat) and _is_word_char(pat[j]):
        return True
    # \d too: every digit is a word character, so "\b\d+\b" is exact
    # (Gemini audit 4, GEM4-30: it was refused).
    return pat[j:j + 2] in ("\\w", "\\d")


def _escaped(pat: str, k: int) -> bool:
    """Whether the character at *k* is escaped (an odd run of backslashes before it)."""
    back = 0
    while k - 1 - back >= 0 and pat[k - 1 - back] == "\\":
        back += 1
    return back % 2 == 1


def _word_token_before(pat: str, i: int) -> bool:
    """The token ending just before *i* always matches one word character
    (a literal one, not escaped, or \\w / \\d), possibly repeated with "+"
    (one or more: the last one is still that token; "*" and "?" may match
    nothing and are not taken)."""
    if i >= 1 and pat[i - 1] == "+" and not _escaped(pat, i - 1):
        return _word_token_before(pat, i - 1)
    if i >= 2 and pat[i - 2:i] in ("\\w", "\\d") and not _escaped(pat, i - 2):
        return True
    if i >= 1 and _is_word_char(pat[i - 1]):
        k, back = i - 2, 0
        while k >= 0 and pat[k] == "\\":
            back += 1
            k -= 1
        return back % 2 == 0          # not an escape like \d or \b
    return False


_I_EXTRA = "İı"      # what Python's IGNORECASE adds for i / I; RE2 does not (C3-03)


def _class_covers_i(body: str) -> bool:
    """Whether a [...] body (without the brackets and a leading ^) names i or
    I, as a letter or inside a range."""
    toks, j = [], 0
    while j < len(body):
        if body[j] == "\\" and j + 1 < len(body):
            toks.append(None)                     # an escape: not a plain letter
            j += 2
            continue
        toks.append(body[j])
        j += 1
    k = 0
    while k < len(toks):
        a = toks[k]
        if a is not None and k + 2 < len(toks) and toks[k + 1] == "-" and toks[k + 2] is not None:
            lo, hi = ord(a), ord(toks[k + 2])
            if lo <= ord("i") <= hi or lo <= ord("I") <= hi:
                return True
            k += 3
            continue
        if a in ("i", "I"):
            return True
        k += 1
    return False


def re2_unicode(pat: str, ci: bool = False) -> str:
    """*pat* (a Python regex) with its Unicode classes written for DuckDB/RE2.

    A \\b at the very start or end becomes "start, or a non-word character"
    (resp. end): the filter asks only whether a match exists, so this is
    exact.  A \\b or \\B anywhere else, and \\W \\D \\S inside [...], have no
    RE2 equivalent: ValueError, which the filter reports, rather than a
    different set of matches."""
    # Normal mode compiles the pattern with Python's re: what it refuses
    # ("(?-i)" alone, say) is refused here too, with its reason, rather than
    # reaching DuckDB as something else (Gemini audit 4 validation, VAL4-04).
    import re as _re_mod
    try:
        _re_mod.compile(pat, _re_mod.IGNORECASE if ci else 0)
    except _re_mod.error as exc:
        raise ValueError(f"The regular expression {pat!r} is not valid: {exc}.") from None
    out, i, n, in_class = [], 0, len(pat), False
    cls_start = 0
    # Ignore-case per group: "(?-i:...)" turns it off inside, "(?i:...)" on,
    # "(?i)" for the rest.  The whole pattern was widened, the flag letters
    # included: "(?-i:x)" became "(?-[iI...]:x)" (VAL4-04).
    cur, stack = ci, []
    while i < n:
        c = pat[i]
        # Group names, inline flags and \p{...} names are copied as they are:
        # an "i" there is not a letter to match.
        if not in_class and c == "(" and pat.startswith("(?", i):
            j = i + 2
            if pat.startswith("#", j):
                # A comment: RE2 has none (GEM4-30); it matches nothing, so it is left out.
                end = pat.find(")", j)
                i = n if end < 0 else end + 1
                continue
            if pat.startswith("P=", j):
                # A backreference (RE2 refuses it, and says so), not a group.
                end = pat.find(")", j)
                end = n - 1 if end < 0 else end
                out.append(pat[i:end + 1])
                i = end + 1
                continue
            if pat.startswith("P<", j) or (j < n and pat[j] == "<" and not pat.startswith(("<=", "<!"), j)):
                end = pat.find(">", j)
                end = n - 1 if end < 0 else end
                stack.append(cur)
                out.append(pat[i:end + 1])
                i = end + 1
                continue
            k = j
            while k < n and (pat[k].isalpha() or pat[k] == "-"):
                k += 1
            flags = pat[j:k]
            on, _, off = flags.partition("-")
            new = True if "i" in on else (False if "i" in off else cur)
            if k < n and pat[k] == ")" and flags:          # "(?i)": for the rest of the pattern
                cur = new
                out.append(pat[i:k + 1])
                i = k + 1
                continue
            stack.append(cur)                              # a group: "(?:", "(?i:", "(?=", ...
            if k < n and pat[k] == ":":
                cur = new
                out.append(pat[i:k + 1])
                i = k + 1
            else:
                out.append(pat[i:k])
                i = k
            continue
        if not in_class and c == "(":
            stack.append(cur)
        elif not in_class and c == ")":
            cur = stack.pop() if stack else ci
        if c == "\\" and i + 2 < n and pat[i + 1] in "pPN" and pat[i + 2] == "{":
            end = pat.find("}", i)
            end = n - 1 if end < 0 else end
            out.append(pat[i:end + 1])
            i = end + 1
            continue
        if c == "\\" and i + 1 < n:
            e = pat[i + 1]
            if e in "bB":
                if in_class:
                    # [\b] is a backspace in Python; RE2 refuses \b in a class (GEM4-30)
                    out.append("\\x08" if e == "b" else pat[i:i + 2])
                # Exact only next to a word character in the pattern: "\b$"
                # became "a non-word character or the end", the reverse of a
                # boundary, and hid every matching row (Codex audit 4, C3-01).
                elif e == "b" and i == 0 and _word_token_at(pat, 2):
                    out.append(f"(?:^|[^{_W_IN}])")
                elif e == "b" and i + 2 == n and _word_token_before(pat, i):
                    out.append(f"(?:[^{_W_IN}]|$)")
                else:
                    raise ValueError(
                        f"The regular expression {pat!r} uses \\{e} inside the pattern. Juggernaut's regex "
                        f"engine (RE2) has no Unicode word boundary there, so it would match differently "
                        f"from Normal mode. Use \\b only at the start or end of the pattern, or Normal mode.")
            elif in_class and e in _IN:
                out.append(_IN[e])
            elif in_class and e in "WDS":
                raise ValueError(
                    f"The regular expression {pat!r} uses \\{e} inside [...]. Juggernaut's regex engine (RE2) "
                    f"cannot express that Unicode class there. Write it outside the brackets, or use Normal mode.")
            elif not in_class and e in _OUT:
                out.append(_OUT[e])
            elif not in_class and e == "Z":
                out.append("\\z")       # Python's \Z (end of text) is RE2's \z (GEM4-30)
            else:
                out.append(pat[i:i + 2])
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
                # Python's IGNORECASE: a class naming i / I also takes U+0130
                # and U+0131; RE2's 'i' flag does not (Codex audit 4, C3-03).
                if cur:
                    body = "".join(out[cls_start:])
                    if _class_covers_i(body[1:] if body.startswith("^") else body):
                        out.append(_I_EXTRA)
        elif c == "[":
            in_class = True
            out.append(c)
            cls_start = len(out)
            i += 1
            # A "]" or "^]" right after "[" is literal.
            if i < n and pat[i] == "^":
                out.append("^")
                i += 1
            if i < n and pat[i] == "]":
                out.append("]")
                i += 1
            continue
        if cur and not in_class and c in "iI":
            out.append(f"[iI{_I_EXTRA}]")         # Python's IGNORECASE letters (C3-03)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def filter_config_to_sql(fc: dict) -> tuple[str, list[Any]]:
    """
    Convert a FilterConfig dict to ``(where_clause, params)``.

    Returns ``("1=1", [])`` when no filters are active.
    """
    if not fc:
        return "1=1", []

    clauses: list[str] = []
    params: list[Any] = []

    cs = fc.get("case_sensitive", False)

    def _like_op() -> str:
        """Return LIKE (case-sensitive) or ILIKE (case-insensitive).

        Using DuckDB's native ILIKE instead of lower(col) LIKE lower(val) avoids
        the per-row lower() call and lets DuckDB use vectorised collation paths.
        Zone maps and bloom filters still apply on the raw column value.
        """
        return "LIKE" if cs else "ILIKE"

    # Keep _lw / _lv for CONTAINS() and json_extract paths that still need lowercasing.
    def _lw(col: str) -> str:
        return col if cs else f"lower({col})"

    def _lv(val: str) -> str:
        return val if cs else ci_lower(val)

    # ── applied profiles: one must match as a whole (core.filters) ───────
    from evtx_tool.core.filters import profile_sets
    for _set in profile_sets(fc):        # one group of every set (core.filters)
        alts: list[str] = []
        for _g in _set:
            ids, srcs, chans = _g[0], _g[1], _g[2]
            _extra = _g[3] if len(_g) > 3 else None
            parts: list[str] = []
            if ids:
                parts.append(f"event_id IN ({', '.join('?' * len(ids))})")
                params.extend(sorted(ids))
            if srcs:
                parts.append("(" + " OR ".join(
                    "provider ILIKE ? ESCAPE '\\' OR channel ILIKE ? ESCAPE '\\'" for _ in srcs) + ")")
                for s in srcs:
                    params.extend([f"%{_escape_like(s)}%"] * 2)
            if chans:
                parts.append("(" + " OR ".join("channel ILIKE ? ESCAPE '\\'" for _ in chans) + ")")
                params.extend(f"%{_escape_like(c)}%" for c in chans)
            if _extra:
                # The profile's own levels / computers / users / conditions,
                # inside its group (Gemini audit 4, GEM4-04).
                _xw, _xp = filter_config_to_sql(_extra)
                if _xw and _xw != "1=1":
                    parts.append(f"({_xw})")
                    params.extend(_xp)
            alts.append("(" + " AND ".join(parts) + ")" if parts else "(1=1)")
        clauses.append("(" + " OR ".join(alts) + ")")

    # ── event_ids ─────────────────────────────────────────────────────────
    if fc.get("event_ids"):
        ph = ", ".join("?" * len(fc["event_ids"]))
        clauses.append(f"event_id IN ({ph})")
        params.extend(int(x) for x in fc["event_ids"])

    if fc.get("exclude_event_ids"):
        ph = ", ".join("?" * len(fc["exclude_event_ids"]))
        clauses.append(f"event_id NOT IN ({ph})")
        params.extend(int(x) for x in fc["exclude_event_ids"])

    # ── event_id_expr (ELE-style) ─────────────────────────────────────────
    expr = fc.get("event_id_expr", "")
    if expr:
        try:
            from evtx_tool.core.filters import parse_event_id_expression
            inc_ids, exc_ids = parse_event_id_expression(expr)
            is_exclude_mode = fc.get("event_id_exclude", False)

            # What the expression selects; Exclude inverts ALL of it, the "!"
            # part included (Gemini audit 3-13).
            sel: list[str] = []
            if inc_ids:
                sel.append(f"event_id IN ({', '.join('?' * len(inc_ids))})")
                params.extend(sorted(inc_ids))
            if exc_ids:
                sel.append(f"event_id NOT IN ({', '.join('?' * len(exc_ids))})")
                params.extend(sorted(exc_ids))
            if sel:
                _sel_sql = " AND ".join(sel)
                clauses.append(f"NOT ({_sel_sql})" if is_exclude_mode else f"({_sel_sql})")
        except Exception as exc:
            logger.warning("filter_sql: failed to parse event_id_expr %r: %s", expr, exc)

    # ── levels ────────────────────────────────────────────────────────────
    if fc.get("levels"):
        # "Information" is level 0 and level 4 together (core.filters.level_numbers).
        from evtx_tool.core.filters import level_numbers as _level_numbers
        level_ints = sorted({n for x in fc["levels"] for n in _level_numbers(x)})
        # Collect level names that have no integer mapping (e.g. "Audit Success",
        # "Audit Failure" — Windows keyword-based levels, not ETW integer levels).
        level_names_only = [
            x for x in fc["levels"]
            if isinstance(x, str) and not _level_numbers(x)
        ]
        # Skip the clause when ALL standard + keyword levels are present — that
        # is equivalent to "no level filter".  The dialog has 8 checkboxes
        # (6 standard + Audit Success + Audit Failure) and returns [] when all
        # are checked; but if a profile passes all 8, skip the filter.
        _ALL_STANDARD = frozenset([0, 1, 2, 3, 4, 5])
        all_ints_present = (set(level_ints) == _ALL_STANDARD)
        all_names_present = (
            set(level_names_only) >= {"Audit Success", "Audit Failure"}
        )
        # Only skip if BOTH integer levels and keyword levels cover everything
        if not (all_ints_present and (all_names_present or not level_names_only)):
            sub_parts: list[str] = []
            sub_params: list[Any] = []
            if level_ints and set(level_ints) != _ALL_STANDARD:
                ph = ", ".join("?" * len(level_ints))
                sub_parts.append(f"level IN ({ph})")
                sub_params.extend(level_ints)
            # Audit Success / Audit Failure are NOT stored in level_name —
            # they're encoded in the Keywords bitfield (bits 53 and 52 of the
            # 64-bit hex value).  A plain ``level_name IN ('Audit Success',
            # 'Audit Failure')`` clause silently matches zero rows because no
            # row ever has those literal level_name values.  Detect bit 53
            # (Audit Success) and bit 52 (Audit Failure) via a SUBSTRING on
            # the hex string — char 5 (1-indexed) of "0xHHHHHHHHHHHHHHHH" is
            # the audit-flag nibble.
            #   bit 1 of that nibble = Audit Success  → digits 2,3,6,7,A-F-with-bit1
            #   bit 0 of that nibble = Audit Failure  → digits 1,3,5,7,9,B,D,F
            _other_names: list[str] = []
            _audit_clauses: list[str] = []
            for n in level_names_only:
                _n_low = (n or "").strip().lower()
                if _n_low == "audit success":
                    _audit_clauses.append(
                        "LOWER(SUBSTRING(COALESCE(keywords, ''), 5, 1)) "
                        "IN ('2','3','6','7','a','b','e','f')"
                    )
                elif _n_low == "audit failure":
                    _audit_clauses.append(
                        "LOWER(SUBSTRING(COALESCE(keywords, ''), 5, 1)) "
                        "IN ('1','3','5','7','9','b','d','f')"
                    )
                else:
                    _other_names.append(n)
            if _audit_clauses:
                sub_parts.append("(" + " OR ".join(_audit_clauses) + ")")
            if _other_names:
                # Any remaining custom level-name (e.g. a profile-defined
                # vendor-specific level) still uses the literal column compare.
                ph = ", ".join("?" * len(_other_names))
                sub_parts.append(f"level_name IN ({ph})")
                sub_params.extend(_other_names)
            if sub_parts:
                clauses.append(f"({' OR '.join(sub_parts)})")
                params.extend(sub_params)

    # ── date_from / date_to ───────────────────────────────────────────────
    # timestamp_utc is stored as text 'YYYY-MM-DD HH:MM:SS'; SUBSTRING works.
    # Mode is determined by the same checkbox flags used by the normal-mode filter:
    #   date_only  → compare SUBSTRING(timestamp_utc, 1, 10)  (YYYY-MM-DD)
    #   time_only  → compare SUBSTRING(timestamp_utc, 12, 8)  (HH:MM:SS)
    #   separate   → both date portion AND time portion independently
    #   range      → full timestamp_utc text comparison (existing behaviour)
    date_exclude = fc.get("date_exclude", False)
    _date_en     = bool(fc.get("date_enabled"))
    _time_en     = bool(fc.get("time_enabled"))
    _sep_en      = bool(fc.get("separately_enabled"))
    _spec_en     = bool(fc.get("specific_day_enabled"))
    date_from_raw = fc.get("date_from") or ""
    date_to_raw   = fc.get("date_to")   or ""

    if date_from_raw or date_to_raw:
        # Normalise to 'YYYY-MM-DD HH:MM:SS' (strip Z / T separator)
        def _norm(s: str) -> str:
            return s.replace("Z", "").replace("T", " ")[:19]

        df = _norm(date_from_raw) if date_from_raw else ""
        dt = _norm(date_to_raw)   if date_to_raw   else ""

        # Determine mode from checkbox flags
        if _spec_en or (_date_en and _time_en and not _sep_en):
            _dt_mode = "range"
        elif _date_en and _time_en and _sep_en:
            _dt_mode = "separate"
        elif _date_en and not _time_en:
            _dt_mode = "date_only"
        elif _time_en and not _date_en:
            _dt_mode = "time_only"
        else:
            _dt_mode = "range"  # fallback

        _ts_col = "timestamp_utc"   # the display-zone text in partial modes
        # ── Timezone correction ──────────────────────────────────────────
        # The filter dialog emits date_from/date_to in the user's display
        # timezone (e.g. "2025-09-26 00:00:00" means midnight IST when the
        # user views timestamps in IST).  timestamp_utc is stored in UTC.
        # Convert the user's boundary values from the display TZ to UTC so
        # the SQL comparison matches what the user sees in the table.
        try:
            from evtx_tool.gui.models import _tz_state
            from datetime import datetime as _dt_cls, timezone as _tz, timedelta as _td

            _mode = _tz_state.get("mode", "utc")
            _disp_tz = None       # None = UTC, no conversion needed
            _use_system_local = False
            if _mode == "local":
                # Do NOT freeze today's UTC offset into a fixed-offset tzinfo.
                # The boundary belongs to the LOG's date, not to today, and in
                # a DST zone those differ: filtering January logs while sitting
                # in July (EDT) converted midnight to 04:00Z while the table
                # displayed it as 05:00Z — a silent one-hour disagreement
                # between what is filtered and what is shown, i.e. events
                # landing on the wrong day of the timeline.
                # A naive datetime passed to astimezone() is interpreted as
                # system local time and resolved with the rules in force ON
                # THAT DATE, which is what the display already does.
                _use_system_local = True
            elif _mode == "specific":
                try:
                    from zoneinfo import ZoneInfo
                    _disp_tz = ZoneInfo(_tz_state.get("specific", "UTC"))
                except Exception:
                    pass
            elif _mode == "custom":
                _disp_tz = _tz(offset=_td(minutes=_tz_state.get("custom_offset_min", 0)))

            if _disp_tz is not None or _use_system_local:
                from evtx_tool.gui.models import display_naive_to_utc

                def _to_utc(s: str, upper: bool = False) -> str:
                    """Re-interpret a 'YYYY-MM-DD HH:MM:SS' string from display TZ as UTC.
                    The same conversion as Normal mode: DST of the bound's own
                    date, a repeated hour's second pass for an upper bound
                    (Gemini audit 4-09)."""
                    if not s or len(s) < 19:
                        return s
                    try:
                        naive = _dt_cls.strptime(s[:19], "%Y-%m-%d %H:%M:%S")
                        utc_dt = display_naive_to_utc(naive, upper=upper)
                        return utc_dt.strftime("%Y-%m-%d %H:%M:%S")
                    except Exception:
                        return s
                if _dt_mode in ("date_only", "time_only", "separate"):
                    # Compare the DISPLAYED date / clock time: bounds stay
                    # display wall time, the column is converted to the
                    # display zone (forcing a datetime range lost the rest of
                    # the last day and the daily clock window -- Codex DF-1).
                    _ts_col = _display_local_ts_sql()
                else:
                    df = _to_utc(df) if df else ""
                    dt = _to_utc(dt, upper=True) if dt else ""
        except Exception as _exc:
            logger.warning("filter_sql: timezone correction failed: %s", _exc)

        date_parts: list[str] = []

        if _dt_mode == "date_only":
            if df and len(df) >= 10:
                date_parts.append(f"SUBSTRING({_ts_col}, 1, 10) >= ?")
                params.append(df[:10])
            if dt and len(dt) >= 10:
                date_parts.append(f"SUBSTRING({_ts_col}, 1, 10) <= ?")
                params.append(dt[:10])

        elif _dt_mode == "time_only":
            _tf = df[11:19] if len(df) >= 19 else ("00:00:00" if df else "")
            _tt = dt[11:19] if len(dt) >= 19 else ("23:59:59" if dt else "")
            if _tf:
                date_parts.append(f"SUBSTRING({_ts_col}, 12, 8) >= ?")
                params.append(_tf)
            if _tt:
                date_parts.append(f"SUBSTRING({_ts_col}, 12, 8) <= ?")
                params.append(_tt)

        elif _dt_mode == "separate":
            # Date range AND time-of-day range applied independently
            if df and len(df) >= 10:
                date_parts.append(f"SUBSTRING({_ts_col}, 1, 10) >= ?")
                params.append(df[:10])
            if dt and len(dt) >= 10:
                date_parts.append(f"SUBSTRING({_ts_col}, 1, 10) <= ?")
                params.append(dt[:10])
            _tf = df[11:19] if len(df) >= 19 else ""
            _tt = dt[11:19] if len(dt) >= 19 else ""
            if _tf:
                date_parts.append(f"SUBSTRING({_ts_col}, 12, 8) >= ?")
                params.append(_tf)
            if _tt:
                date_parts.append(f"SUBSTRING({_ts_col}, 12, 8) <= ?")
                params.append(_tt)

        else:  # "range" — full timestamp comparison
            # Compare on the second-truncated SUBSTRING: timestamp_utc now
            # carries microseconds ('...SS.ffffff'), and a raw string compare
            # against a seconds-granularity boundary would EXCLUDE events
            # inside the boundary second on the upper bound.  SUBSTRING keeps
            # the filter's second-granularity semantics unchanged.
            if df and len(df) >= 10:
                date_parts.append("SUBSTRING(timestamp_utc, 1, 19) >= ?")
                params.append(df)
            elif date_from_raw:
                logger.warning("filter_sql: ignoring malformed date_from %r", date_from_raw)
            if dt and len(dt) >= 10:
                date_parts.append("SUBSTRING(timestamp_utc, 1, 19) <= ?")
                params.append(dt)
            elif date_to_raw:
                logger.warning("filter_sql: ignoring malformed date_to %r", date_to_raw)

        if date_parts:
            combined = " AND ".join(date_parts)
            clauses.append(f"NOT ({combined})" if date_exclude else f"({combined})")

    # ── relative_days / relative_hours ────────────────────────────────────
    try:
        rel_days = int(fc.get("relative_days", 0) or 0)
    except (TypeError, ValueError):
        logger.warning("filter_sql: ignoring non-numeric relative_days %r", fc.get("relative_days"))
        rel_days = 0
    try:
        rel_hours = int(fc.get("relative_hours", 0) or 0)
    except (TypeError, ValueError):
        logger.warning("filter_sql: ignoring non-numeric relative_hours %r", fc.get("relative_hours"))
        rel_hours = 0
    if rel_days > 0 or rel_hours > 0:
        total_hours = rel_days * 24 + rel_hours
        rel_exclude = fc.get("relative_exclude", False)
        # The cutoff in UTC, the zone timestamp_utc is stored in, computed as
        # Normal mode does.  DuckDB's CURRENT_TIMESTAMP is in the session's
        # local zone, and as text it read as local wall time against UTC text:
        # "last 3 hours" lost every event on a +05:30 machine (the window
        # moved 5.5 h into the future; day-sized windows hid it).
        from datetime import datetime as _dtm, timedelta as _tdm, timezone as _tzm
        cutoff = (_dtm.now(_tzm.utc) - _tdm(hours=total_hours)).strftime("%Y-%m-%d %H:%M:%S.%f")
        clauses.append(f"timestamp_utc {'<' if rel_exclude else '>='} ?")
        params.append(cutoff)

    # ── computers ─────────────────────────────────────────────────────────
    if fc.get("computers"):
        comp_exclude = fc.get("computer_exclude", False)
        op = _like_op()
        sub = " OR ".join(f"computer {op} ? ESCAPE '\\'" for _ in fc["computers"])
        params.extend(f"%{_escape_like(c)}%" for c in fc["computers"])
        clause = f"({sub})"
        clauses.append(f"NOT {clause}" if comp_exclude else clause)

    # ── sources ───────────────────────────────────────────────────────────
    if fc.get("sources"):
        src_exclude = fc.get("source_exclude", False)
        op = _like_op()
        sub_parts = []
        for s in fc["sources"]:
            sub_parts.append(f"provider {op} ? ESCAPE '\\'")
            sub_parts.append(f"channel {op} ? ESCAPE '\\'")
            _es = _escape_like(s)
            params.extend([f"%{_es}%", f"%{_es}%"])
        clause = f"({' OR '.join(sub_parts)})"
        clauses.append(f"NOT {clause}" if src_exclude else clause)

    # ── categories (channel names) ────────────────────────────────────────
    if fc.get("categories"):
        cat_exclude = fc.get("category_exclude", False)
        op = _like_op()
        sub = " OR ".join(f"channel {op} ? ESCAPE '\\'" for _ in fc["categories"])
        params.extend(f"%{_escape_like(c)}%" for c in fc["categories"])
        clause = f"({sub})"
        clauses.append(f"NOT {clause}" if cat_exclude else clause)

    # ── users ──────────────────────────────────────────────────────────────
    # Checks user_id (System/Security header SID), ed_subject_user
    # (SubjectUserName), ed_target_user (TargetUserName), and the two SID
    # columns ed_subject_sid / ed_target_sid — all pre-extracted Arrow columns.
    # Matches the normal-mode filter (filters.py), which searches the same six
    # identity fields, so a SID user-filter no longer under-matches in JM.
    if fc.get("users"):
        usr_exclude = fc.get("user_exclude", False)
        op = _like_op()
        sub_parts = []
        for u in fc["users"]:
            _eu = _escape_like(u)
            for col in ("ed_subject_user", "ed_target_user", "user_id",
                        "ed_subject_sid", "ed_target_sid"):
                sub_parts.append(f"{col} {op} ? ESCAPE '\\'")
                params.append(f"%{_eu}%")
        clause = f"({' OR '.join(sub_parts)})"
        clauses.append(f"NOT {clause}" if usr_exclude else clause)

    # ── task_categories ───────────────────────────────────────────────────
    if fc.get("task_categories"):
        task_ints = []
        for x in fc["task_categories"]:
            try:
                task_ints.append(int(x))
            except (ValueError, TypeError):
                logger.warning("filter_sql: skipping non-numeric task_category %r", x)
        if task_ints:
            ph = ", ".join("?" * len(task_ints))
            clauses.append(f"task IN ({ph})")
            params.extend(task_ints)

    # ── text_search ───────────────────────────────────────────────────────
    text_terms = fc.get("text_search")
    if isinstance(text_terms, str):
        text_terms = [text_terms]
    # Blank terms are no terms (as in the Normal view): "" is in every text,
    # so with Exclude it rejected every row (Gemini audit 3-10).
    text_terms = [t for t in (text_terms or []) if str(t).strip()]
    if text_terms:

        mode = fc.get("search_mode", "AND").upper()
        text_regex = fc.get("text_regex", False)
        text_exclude = fc.get("text_exclude", False)

        # Case-SENSITIVE search runs against the RAW (non-lowered) blob; the
        # lower()-wrapped expression would pre-lower the data so an upper-case
        # term could never match.
        _texpr = _SEARCH_TEXT_RAW if cs else SEARCH_TEXT_EXPR

        def _term_clause(term: str) -> str:
            if text_regex:
                # DuckDB native: regexp_matches(expr, pattern [, flags])
                # 'i' flag = case-insensitive; omit for case-sensitive.
                if cs:
                    params.append(re2_unicode(term))
                    return f"regexp_matches({_texpr}, ?)"
                else:
                    # As typed, with the 'i' flag: lowercasing the pattern
                    # changed \S, \D, \W and (?P<x>) (Gemini audit 3-01).
                    params.append(re2_unicode(term, ci=True))
                    return f"regexp_matches({_texpr}, ?, 'i')"
            else:
                params.append(_lv(term))
                return f"CONTAINS({_texpr}, ?)"

        term_clauses = [_term_clause(t) for t in text_terms]
        if mode == "AND":
            combined = f"({' AND '.join(term_clauses)})"
        elif mode == "OR":
            combined = f"({' OR '.join(term_clauses)})"
        elif mode == "NOT":
            combined = f"NOT ({' OR '.join(term_clauses)})"
        else:
            combined = f"({' AND '.join(term_clauses)})"

        if text_exclude and mode != "NOT":
            combined = f"NOT {combined}"
        clauses.append(combined)

    # ── conditions (custom field operators) ────────────────────────────────
    # Where each condition's clause and params start, so same-field "equals"
    # rows can be OR-ed afterwards (core.filters.condition_groups).
    _cond_marks: list[tuple[dict, int, int]] = []
    for cond in fc.get("conditions", []):
        _cond_marks.append((cond, len(clauses), len(params)))
        name = cond.get("name", "")
        if not name:
            continue

        # Build the list of SQL expressions to check.  Normally one entry.
        # For dual-source fields (ProcessId/ThreadId) we add a SECOND entry
        # referencing the top-level column, so the user finds matches
        # regardless of which storage layer holds the PID (event_data vs
        # <Execution>).  See _FIELD_DUAL_SOURCE.
        base_exprs: list[str] = []
        _arr_path = None    # JSON path of an EventData field that may hold a list
        if name in _TOP_LEVEL_COLS:
            # Direct column reference — safe (name comes from a known allowlist).
            # CAST to VARCHAR so all string operators work uniformly even on
            # integer columns like event_id.
            base_exprs.append(f"CAST({name} AS VARCHAR)")
        elif _SAFE_JSON_KEY_RE.match(name) and "." not in name:
            # Simple identifier — use dot notation: $.FieldName.
            # ed_flat_json (flattened field map), NOT event_data_json (which is
            # the nested original), so a condition on a field nested inside a
            # container element resolves — matching normal mode.
            _dual = _FIELD_DUAL_SOURCE.get(name)
            _arr_path = f"$.{name}"
            if _dual is not None:
                # EventData's ProcessId / ThreadId when present, else the
                # System <Execution> one (Gemini 3-17: both were matched, so
                # the logging service's PID matched as if it were the event's).
                base_exprs.append(f"COALESCE(json_extract_string(ed_flat_json, '$.{name}'), "
                                  f"CAST({_dual} AS VARCHAR))")
            else:
                base_exprs.append(f"json_extract_string(ed_flat_json, '$.{name}')")
        elif "\x00" not in name:
            # Any other name (spaces, dots, quotes, backslashes, slashes...):
            # a JSON Pointer, '/<name>', which takes every character literally
            # except '~' and '/', written '~0' and '~1'.  The JSONPath form
            # '$."name"' cannot hold a double quote or a backslash, so those
            # conditions were skipped and the view showed every event; and
            # '$.a.b' reads a dotted name as a path into nested data, so it
            # never matched the flat field "a.b" (audit SA-7).
            # Single quotes are doubled so the name cannot end the SQL string
            # literal (an error there makes the filter thread show ALL rows).
            _ptr = "/" + name.replace("~", "~0").replace("/", "~1")
            _ptr = _ptr.replace("'", "''")
            base_exprs.append(f"json_extract_string(ed_flat_json, '{_ptr}')")
            _arr_path = _ptr
        else:
            logger.warning("filter_sql: skipping condition with unsafe field name %r", name)
            continue

        op = cond.get("operator", "contains")
        val = cond.get("value", "")
        # Use the FIRST expression for backwards-compatible variable names —
        # operator branches below loop over all base_exprs and OR them.
        base_expr = base_exprs[0]
        field_expr = base_expr
        if not cs:
            field_expr = f"lower({field_expr})"
            val = ci_lower(val)

        # Many event_data fields are stored in a form different from what the
        # user sees in Event Viewer.  expand_condition_value() handles both:
        #
        #   * Numeric values are expanded to hex AND decimal forms universally
        #     (any field — no curated list).  Typing "1936" matches "0x790"
        #     and vice-versa for ProcessId, NewProcessId, TargetLogonId,
        #     HandleId, custom Sysmon fields, third-party providers, etc.
        #   * Field-specific symbolic aliases apply where the stored form is a
        #     completely different STRING (LogonType "3" ↔ "Network" / "RDP",
        #     ElevatedToken "%%1842" ↔ "Yes" / "true", TokenElevationType
        #     "%%19xx" ↔ symbolic names).
        #
        # Returns ≥1 element; len > 1 means at least one variant was added.
        _variants: list[str] = []
        if op in ("equals", "not equals", "contains", "not contains"):
            _variants = expand_condition_value(name, val)
            if len(_variants) > 1 and not cs:
                _variants = sorted({ci_lower(v) for v in _variants})
            elif len(_variants) <= 1:
                # No expansion applied — clear so the simple-value path runs
                _variants = []

        # Build a list of (lowered) field_exprs, one per base_expr, so each
        # operator branch below can OR across all of them.  For most fields
        # this is a single-element list; only ProcessId/ThreadId produce two.
        field_exprs: list[str] = []
        for _b in base_exprs:
            field_exprs.append(f"lower({_b})" if not cs else _b)

        def _multi_or(per_expr_sql_fmt: str, *, params_per_expr: list) -> str:
            """Build OR across every field_expr with the SAME params each time.

            ``per_expr_sql_fmt`` has one ``{f}`` placeholder where field_expr
            goes.  ``params_per_expr`` is the list of params to append PER
            field_expr (caller repeats them in the params list).
            """
            sub = " OR ".join(per_expr_sql_fmt.format(f=fe) for fe in field_exprs)
            return f"({sub})" if len(field_exprs) > 1 else sub

        n_fe = len(field_exprs)

        if op == "contains":
            if len(_variants) > 1:
                # OR every variant × every field_expr.
                sub_per_expr = " OR ".join(
                    "CONTAINS(COALESCE({f}, ''), ?)" for _ in _variants
                )
                _full = _multi_or("(" + sub_per_expr + ")", params_per_expr=_variants)
                clauses.append(_full)
                # Repeat the variant list once per field_expr
                for _ in range(n_fe):
                    params.extend(_variants)
            else:
                clauses.append(_multi_or("CONTAINS(COALESCE({f}, ''), ?)", params_per_expr=[val]))
                for _ in range(n_fe):
                    params.append(val)
        elif op == "equals":
            if len(_variants) > 1:
                ph = ", ".join("?" * len(_variants))
                clauses.append(_multi_or(f"COALESCE({{f}}, '') IN ({ph})", params_per_expr=_variants))
                for _ in range(n_fe):
                    params.extend(_variants)
            else:
                clauses.append(_multi_or("COALESCE({f}, '') = ?", params_per_expr=[val]))
                for _ in range(n_fe):
                    params.append(val)
        elif op == "starts with":
            clauses.append(_multi_or("COALESCE({f}, '') LIKE ? ESCAPE '\\'", params_per_expr=[]))
            for _ in range(n_fe):
                params.append(f"{_escape_like(val)}%")
        elif op == "ends with":
            clauses.append(_multi_or("COALESCE({f}, '') LIKE ? ESCAPE '\\'", params_per_expr=[]))
            for _ in range(n_fe):
                params.append(f"%{_escape_like(val)}")
        elif op == "not contains":
            # "not contains" must hold for ALL sources (AND), not "matches none of them" (OR)
            if len(_variants) > 1:
                sub_per_expr = " OR ".join(
                    "CONTAINS(COALESCE({f}, ''), ?)" for _ in _variants
                )
                # For each field_expr, build a NOT(...) wrapper, then AND them.
                neg_parts = [f"NOT ({sub_per_expr.format(f=fe)})" for fe in field_exprs]
                clauses.append("(" + " AND ".join(neg_parts) + ")")
                for _ in range(n_fe):
                    params.extend(_variants)
            else:
                neg_parts = [f"NOT CONTAINS(COALESCE({fe}, ''), ?)" for fe in field_exprs]
                clauses.append("(" + " AND ".join(neg_parts) + ")")
                for _ in range(n_fe):
                    params.append(val)
        elif op == "not equals":
            # Same as not-contains — must hold for every source
            if len(_variants) > 1:
                ph = ", ".join("?" * len(_variants))
                neg_parts = [f"COALESCE({fe}, '') NOT IN ({ph})" for fe in field_exprs]
                clauses.append("(" + " AND ".join(neg_parts) + ")")
                for _ in range(n_fe):
                    params.extend(_variants)
            else:
                neg_parts = [f"COALESCE({fe}, '') != ?" for fe in field_exprs]
                clauses.append("(" + " AND ".join(neg_parts) + ")")
                for _ in range(n_fe):
                    params.append(val)
        elif op == "regex":
            # DuckDB native regex — case flag applied based on cs setting.
            # Use base_exprs (without lower wrap) so the regex sees the
            # original case when cs=True; the 'i' flag handles c-i matching.
            raw_val = re2_unicode(str(cond.get("value", "")), ci=not cs)
            raw_fields = [f"COALESCE({be}, '')" for be in base_exprs]
            if cs:
                sub = " OR ".join(f"regexp_matches({rf}, ?)" for rf in raw_fields)
            else:
                sub = " OR ".join(f"regexp_matches({rf}, ?, 'i')" for rf in raw_fields)
            clauses.append(f"({sub})" if len(raw_fields) > 1 else sub)
            for _ in raw_fields:
                params.append(raw_val)
        elif op == "greater than":
            # DuckDB TRY_CAST — safe equivalent of SQLite's CAST (won't crash on non-numeric)
            sub = " OR ".join(
                f"{_sql_num(fe)} > ?" for fe in field_exprs
            )
            clauses.append(f"({sub})" if n_fe > 1 else sub)
            for _ in range(n_fe):
                params.append(_num_param(val))
        elif op == "less than":
            sub = " OR ".join(
                f"{_sql_num(fe)} < ?" for fe in field_exprs
            )
            clauses.append(f"({sub})" if n_fe > 1 else sub)
            for _ in range(n_fe):
                params.append(_num_param(val))
        else:
            # Unknown operator — fail CLOSED (match no rows) to mirror normal
            # mode's _conditions_pass, which returns False.  Without this a
            # typo'd/hand-edited operator would silently pass every event in JM
            # while dropping every event in normal mode — a silent divergence.
            logger.warning("filter_sql: unknown condition operator %r — matching no rows", op)
            clauses.append("1=0")

        # A repeated <Data Name> is stored as a JSON list: test each element,
        # as Normal mode does (core.filters.condition_candidates).  The list
        # was compared as its JSON text '["a","b"]', so equals / starts with /
        # ends with never matched it (Gemini audit 3-06).  Positive operators
        # need one element to match, "not" operators every element; an empty
        # list is one empty value.  Rows holding a plain value take the
        # unchanged clause.
        _c0, _p0 = _cond_marks[-1][1], _cond_marks[-1][2]
        if (_arr_path is not None and len(clauses) == _c0 + 1
                and clauses[-1] != "1=0" and base_expr in clauses[-1]):
            _scalar = clauses[-1]
            _elem = _scalar.replace(base_expr, "__ehx")
            _cp = params[_p0:]
            _agg = "list_bool_and" if op in ("not contains", "not equals") else "list_bool_or"
            # NULL elements have the same empty-text semantics as Normal's
            # condition_candidates; they must not vanish from the aggregate.
            _lst = (f"list_transform(CAST(json_extract(ed_flat_json, '{_arr_path}') AS VARCHAR[]), "
                    "__ehv -> COALESCE(__ehv, ''))")
            _lst = f"(CASE WHEN len({_lst}) = 0 THEN ['']::VARCHAR[] ELSE {_lst} END)"
            # Only a row whose JSON holds a '[' can hold a list: the second
            # JSON read (json_type) is skipped for every other row.
            clauses[-1] = (f"(CASE WHEN CONTAINS(ed_flat_json, '[') "
                           f"AND json_type(ed_flat_json, '{_arr_path}') = 'ARRAY' "
                           f"THEN COALESCE({_agg}(list_transform({_lst}, __ehx -> {_elem})), false) "
                           f"ELSE {_scalar} END)")
            del params[_p0:]
            params.extend(_cp + _cp)

    if _cond_marks:
        from evtx_tool.core.filters import condition_groups
        conds = [m[0] for m in _cond_marks]
        groups = condition_groups(conds)
        if len(groups) < len(conds):
            # Slice out each condition's clause and params, then rebuild the
            # conditions part with every same-field equals group as one OR.
            ends = [(m[1], m[2]) for m in _cond_marks[1:]] + [(len(clauses), len(params))]
            piece = {id(c): (clauses[c0:c1], params[p0:p1])
                     for (c, c0, p0), (c1, p1) in zip(_cond_marks, ends)}
            c_start, p_start = _cond_marks[0][1], _cond_marks[0][2]
            del clauses[c_start:], params[p_start:]
            for g in groups:
                parts = [piece[id(c)] for c in g if piece[id(c)][0]]
                if not parts:
                    continue                    # every member was skipped
                if len(parts) == 1:
                    clauses.extend(parts[0][0])
                else:
                    clauses.append("(" + " OR ".join(f"({' AND '.join(pc)})" for pc, _pp in parts) + ")")
                for _pc, pp in parts:
                    params.extend(pp)

    if not clauses:
        return "1=1", []
    return " AND ".join(clauses), params


def text_config_to_parquet_sql(fc: dict) -> "tuple[str, list[Any]]":
    """
    Build a CONTAINS / regexp_matches clause for Phase 2 Parquet-based text search.

    Uses SEARCH_TEXT_EXPR_FULL (which includes event_data_json) so that event-data
    values — file paths, process names, package names, etc. — are matched even
    though they are not present in the in-memory Arrow table.

    Called by _FilterThread._apply_with_full_text_search(); never called by
    filter_config_to_sql() (Arrow table path).
    """
    text_terms = fc.get("text_search")
    if isinstance(text_terms, str):
        text_terms = [text_terms]
    text_terms = [t for t in (text_terms or []) if str(t).strip()]   # Gemini 3-10
    if not text_terms:
        return "1=1", []

    cs         = fc.get("case_sensitive", False)
    text_regex = fc.get("text_regex", False)
    text_excl  = fc.get("text_exclude", False)
    mode       = fc.get("search_mode", "AND").upper()
    params: list[Any] = []

    def _lv(val: str) -> str:
        return val if cs else ci_lower(val)

    # Case-SENSITIVE search must run against the RAW (non-lowered) blob — using
    # the lower()-wrapped expression pre-lowers the data so an upper-case term
    # could never match (previously returned zero rows for e.g. "HOST" + cs).
    _expr = _SEARCH_TEXT_RAW_FULL if cs else SEARCH_TEXT_EXPR_FULL

    def _term_clause(term: str) -> str:
        if text_regex:
            # DuckDB native: regexp_matches(expr, pattern [, 'i' flag])
            if cs:
                params.append(re2_unicode(term))
                return f"regexp_matches({_expr}, ?)"
            else:
                params.append(re2_unicode(term, ci=True))      # as typed + 'i' (Gemini audit 3-01)
                return f"regexp_matches({_expr}, ?, 'i')"
        else:
            params.append(_lv(term))
            return f"CONTAINS({_expr}, ?)"

    term_clauses = [_term_clause(t) for t in text_terms]
    if mode == "AND":
        combined = f"({' AND '.join(term_clauses)})"
    elif mode == "OR":
        combined = f"({' OR '.join(term_clauses)})"
    elif mode == "NOT":
        combined = f"NOT ({' OR '.join(term_clauses)})"
    else:
        combined = f"({' AND '.join(term_clauses)})"

    if text_excl and mode != "NOT":
        combined = f"NOT {combined}"

    return combined, params
