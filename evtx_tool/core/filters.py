"""
Filter engine for EVTX events.

FilterConfig is a plain dict (fully picklable) so it can be sent to
ProcessPoolExecutor worker processes without serialization issues.

Filter fields:
  event_ids          list[int]  | None  — exact IDs to include
  exclude_event_ids  list[int]  | None  — exact IDs to exclude
  sources            list[str]  | None  — provider name or channel substring match
  levels             list[int]  | None  — 0=Information 1=Critical 2=Error 3=Warn 4=Information 5=Verbose
                                          (a NUMBER is that level exactly; the NAME "Information" is
                                          0 and 4 together; the old name "LogAlways" is 0)
  date_from          str        | None  — ISO timestamp, inclusive
  date_to            str        | None  — ISO timestamp, inclusive
  users              list[str]  | None  — substring match across user fields
  computers          list[str]  | None  — substring match on Computer
  task_categories    list[int]  | None  — exact Task ID match
  text_search        list[str]  | None  — terms to search across all event text
  search_mode        str        — 'AND' | 'OR' | 'NOT'  (default: 'AND')
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable

from evtx_tool.core._json_compat import fast_loads, fast_dumps

logger = logging.getLogger(__name__)


# ── Values-only searchable-text extraction ────────────────────────────────────
# Text search is VALUES-ONLY (like Event Viewer / Timeline Explorer / Sigma):
# it matches the actual data values an examiner types (a user, IP, SID, path,
# command) — NOT field names.  A single shared extractor is used by BOTH the
# normal-mode search and the Juggernaut ``ed_values`` column so the same query
# returns the same events in either mode, and so search reaches EVERY value in
# the EventData/UserData (including nested and named <Data Name=…> elements),
# not just the handful of pre-extracted metadata columns.

# Elements whose Name attribute is a field label, not a value.
_LABEL_PARENTS = frozenset({"Data", "ComplexData"})


def _walk_searchable_values(obj, out: list, parent: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "#attributes":
                # An element's attributes can hold data (a certificate's
                # Thumbprint, AccountName, ProcessName; an EKU's OID): those
                # were unsearchable.  Left out: namespace declarations, and the
                # Name of a <Data> / <ComplexData> element, which is a field
                # label -- search stays values-only.
                if isinstance(v, dict):
                    for ak, av in v.items():
                        ak = str(ak)
                        if ak.startswith("xmlns"):
                            continue
                        if ak == "Name" and parent in _LABEL_PARENTS:
                            continue
                        _walk_searchable_values(av, out, ak)
                continue
            # '#text' IS the element's value: it keeps the element's name as
            # parent; a list keeps the key it hangs under (Data: [...]).
            _walk_searchable_values(v, out, parent if k == "#text" else str(k))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _walk_searchable_values(v, out, parent)
    elif obj is not None:
        out.append(str(obj))


def flatten_searchable_values(event_data) -> list[str]:
    """Return every scalar VALUE in *event_data* (recursively; field names
    excluded).  Shared by normal-mode search and the JM ed_values column."""
    out: list[str] = []
    _walk_searchable_values(event_data, out)
    return out


# ── Flattened field map for field-CONDITIONS (nested-aware) ───────────────────
# Field conditions (Advanced filter / profile "conditions") look a field up by
# NAME.  EventData can nest fields inside a container element (e.g.
# {"RmSessionEvent": {"RmSessionId": 0}}) or use named <Data Name="X"> elements.
# This flattens all of that into one {name: value} map so a condition on a
# nested field name still resolves.  The SAME function feeds normal-mode
# _conditions_pass and the JM ed_flat_json column, so conditions behave
# identically in both modes and never miss a nested field.

def _flatten_fields_into(obj, flat: dict) -> None:
    if not isinstance(obj, dict):
        return
    for k, v in obj.items():
        if isinstance(k, str) and (k.startswith("#") or k.startswith("@")):
            continue  # XML metadata (#text/#attributes/@…), not a field
        if k == "Data" and isinstance(v, list):
            # Named-Data list: [{"#attributes":{"Name":X}, "#text":val}, …]
            named: set = set()      # names set by this list
            seen: set = set()       # names already turned into a list
            for item in v:
                if isinstance(item, dict):
                    nm = (item.get("#attributes") or {}).get("Name")
                    if nm:
                        # A repeated Name keeps every value, as a list -- the
                        # shape record_json gives repeated JSON keys; the last
                        # value used to overwrite the others (Gemini 3-06).
                        nm, val = str(nm), item.get("#text", "")
                        if nm in seen:
                            flat[nm].append(val)
                        elif nm in flat and nm in named:
                            flat[nm] = [flat[nm], val]
                            seen.add(nm)
                        else:
                            flat[nm] = val
                            named.add(nm)
                    else:
                        _flatten_fields_into(item, flat)
        elif isinstance(v, dict):
            # Container element: hoist its #text (if any) under the container
            # name, then recurse so the child fields become top-level entries.
            txt = v.get("#text")
            if txt is not None:
                flat[k] = txt
            _flatten_fields_into(v, flat)
        else:
            flat[k] = v


def flatten_fields(event_data) -> dict:
    """Flatten nested/named EventData into a flat {field_name: value} map for
    field-condition lookups (parity across normal mode and Juggernaut mode)."""
    flat: dict = {}
    _flatten_fields_into(event_data, flat)
    return flat


# ── Event ID expression parser (ELE-style) ────────────────────────────────────

def parse_event_id_expression(expr: str) -> tuple[set[int], set[int]]:
    """
    Parse Event Log Explorer-style event ID expressions.

    Syntax examples:
        ``1-19,100,250-450``   → include IDs 1-19, 100, 250-450
        ``!10,255``            → exclude IDs 10, 255
        ``1-19,100,250-450!10,255``  → include the ranges, but exclude 10 and 255

    Parameters
    ----------
    expr : str
        Raw expression string.

    Returns
    -------
    (include_ids, exclude_ids) : tuple[set[int], set[int]]
        Both sets may be empty.  When *include_ids* is empty it means
        "no include restriction" (all IDs pass unless excluded).
    """
    if not expr or not expr.strip():
        return set(), set()

    # Split on '!' — left part is includes, right parts are excludes
    parts = expr.split("!")
    include_part = parts[0].strip()
    exclude_part = ",".join(parts[1:]).strip() if len(parts) > 1 else ""

    def _parse_ids(s: str) -> set[int]:
        ids: set[int] = set()
        for token in s.split(","):
            token = token.strip()
            if not token:
                continue
            if "-" in token:
                try:
                    lo, hi = token.split("-", 1)
                    lo_i, hi_i = int(lo.strip()), int(hi.strip())
                    if hi_i < lo_i:
                        # "4630-4624" names the range 4624..4630.  Left empty it
                        # meant "no Event ID restriction": every event matched
                        # (Gemini audit 3-04).  The dialog rejects it; a saved
                        # filter or profile is read as the range it names.
                        logger.warning("Event ID range %r is written high-to-low; "
                                       "reading it as %d-%d", token, hi_i, lo_i)
                        lo_i, hi_i = hi_i, lo_i
                    ids.update(range(lo_i, hi_i + 1))
                except (ValueError, TypeError):
                    pass
            else:
                try:
                    ids.add(int(token))
                except ValueError:
                    pass
        return ids

    return _parse_ids(include_part), _parse_ids(exclude_part)


@lru_cache(maxsize=256)
def _parse_eid_expr_cached(expr: str) -> "tuple[frozenset, frozenset]":
    """Memoised parse for the per-event filter path.  passes_filter() runs once
    per event, so re-parsing an expression like "1-65535" (a 65k-element set)
    for every event was O(events x range).  Returns frozensets (immutable) so a
    caller can never corrupt the shared cache entry."""
    inc, exc = parse_event_id_expression(expr)
    return frozenset(inc), frozenset(exc)


def ci_lower(s: str) -> str:
    """str.lower() for case-insensitive matching, with "\u0130" (dotted
    capital I) read as "i", as DuckDB's lower() reads it.  Python gives
    "i" + U+0307, so "\u0130STANBUL" matched in Normal mode and not in
    Juggernaut, and "istanbul" the reverse (Gemini audit 4 validation,
    VAL4-05).  Both modes lower with this, Juggernaut its values."""
    return s.lower().replace("i\u0307", "i")


def condition_number(v) -> "float | None":
    """A condition value or field value as a number, or None.

    Accepts "0x"-hex integers, which is how Windows logs PIDs, handles and
    status codes ("0x1bc"): float() refused them, so "greater than" never
    matched (Gemini audit 3-16).  NaN and infinity are not numbers here.
    """
    import math
    s = str(v).strip() if v is not None else ""
    if not s:
        return None
    try:
        f = float(s)
        return f if math.isfinite(f) else None
    except ValueError:
        pass
    t = s.lower()
    neg = t.startswith("-")
    t = t.lstrip("+-")
    if t.startswith("0x"):
        try:
            n = int(t[2:], 16)
            return float(-n if neg else n)
        except ValueError:
            return None
    return None


def _eid_selected(eid, inc_ids, exc_ids) -> bool:
    """Whether an Event ID expression selects *eid*: in the include set (or
    no include set) and not in the "!" set."""
    return (eid in inc_ids if inc_ids else True) and eid not in exc_ids


def event_id_list_from_expression(expr: str) -> "tuple[list[int], list[str]]":
    """An Event ID expression ("4624-4630!4627") as the plain ID list a
    profile stores, plus the problems that stop it being saved.

    The Profile Editor and "profiles create" dropped anything that was not a
    bare integer, and an empty list means EVERY Event ID (Gemini audit 11-03).
    """
    if not expr or not expr.strip():
        return [], []
    errors = [f"invalid Event ID token {t!r}" for t in validate_event_id_expression(expr)]
    inc, exc = parse_event_id_expression(expr)
    ids = sorted(inc - exc)
    if not errors and not ids:
        errors.append("the Event IDs exclude only ('!...'); a profile needs IDs to include")
    return ids, errors


def validate_event_id_expression(expr: str) -> list[str]:
    """Return the list of unparseable tokens in ``expr`` (empty when valid).

    Mirrors the token rules of ``parse_event_id_expression`` so the FilterDialog
    can surface a clear error message before silently dropping bad tokens.  A
    token is *invalid* when:

      - it is a range (contains ``-``) whose endpoints are not both integers
      - it is a single value that is not an integer

    Empty / whitespace-only expressions are treated as "no filter" and return
    an empty list (valid).

    Examples
    --------
    >>> validate_event_id_expression("1-19,100,250-450")
    []
    >>> validate_event_id_expression("1=1")
    ['1=1']
    >>> validate_event_id_expression("1-19,abc,100-xyz")
    ['abc', '100-xyz']
    """
    if not expr or not expr.strip():
        return []

    invalid: list[str] = []
    # parse_event_id_expression splits on '!' (left = include, right = exclude).
    # The validator does not care which side a token came from — every token
    # must parse to an integer or an integer range either way.
    for segment in expr.split("!"):
        segment = segment.strip()
        if not segment:
            continue
        for token in segment.split(","):
            token = token.strip()
            if not token:
                continue
            if "-" in token:
                lo, _, hi = token.partition("-")
                try:
                    if int(hi.strip()) < int(lo.strip()):
                        invalid.append(token)     # high-to-low (Gemini 3-04)
                except (ValueError, TypeError):
                    invalid.append(token)
            else:
                try:
                    int(token)
                except ValueError:
                    invalid.append(token)
    return invalid


# ── Default (pass-all) filter ─────────────────────────────────────────────────


def empty_filter() -> dict:
    """Return a filter config that passes all events."""
    return {
        "event_ids": None,
        "exclude_event_ids": None,
        "sources": None,
        "levels": None,
        "date_from": None,
        "date_to": None,
        "users": None,
        "computers": None,
        "task_categories": None,
        "text_search": None,
        "search_mode": "AND",
    }


def merge_filters(base: dict, override: dict) -> dict:
    """Merge two filter configs. Override values replace base values when set."""
    result = base.copy()
    for key, val in override.items():
        if val is not None:
            if key in (
                "event_ids", "exclude_event_ids", "sources", "levels",
                "users", "computers", "task_categories", "text_search"
            ) and isinstance(result.get(key), list) and isinstance(val, list):
                # Union list fields (text_search preserves duplicates via set)
                combined = list(set(result[key] + val))
                result[key] = combined
            else:
                result[key] = val
    return result


# ── Timestamp parsing (fast, no external deps) ────────────────────────────────

def _keywords_int(event: dict) -> int:
    """Parse the event Keywords hex string to int (0 on failure)."""
    try:
        return int(str(event.get("keywords", "") or "0"), 16)
    except (ValueError, TypeError):
        return 0


# Keywords bits for audit outcome (top nibble at hex position 5 of the 64-bit
# value): bit 53 = Audit Success, bit 52 = Audit Failure.  Matches JM
# (filter_sql.py) and the normal-mode view (models.py) exactly.
_AUDIT_SUCCESS_BIT = 0x0020000000000000
_AUDIT_FAILURE_BIT = 0x0010000000000000


def level_numbers(level) -> "tuple[int, ...]":
    """The level numbers one entry of a filter's ``levels`` list selects.

    A number (or numeric text) is that level exactly.  The name "Information"
    is level 0 and level 4 together, as in Windows Event Viewer: level 0 used
    to be named "LogAlways" here, and a filter saved with that name still
    means level 0 only.  () for anything else ("Audit Success", a custom
    name), which is matched in its own way.
    """
    if isinstance(level, bool):
        return ()
    if isinstance(level, int):
        return (level,)
    s = str(level or "").strip()
    if s.lstrip("-").isdigit():
        return (int(s),)
    return {"information": (0, 4), "logalways": (0,), "critical": (1,), "error": (2,),
            "warning": (3,), "verbose": (5,)}.get(s.lower(), ())


def _level_passes(event: dict, levels) -> bool:
    """True if the event matches ANY selected level.  Accepts level ints,
    numeric strings, level NAME strings (the filter dialog emits names), and the
    keyword-based "Audit Success" / "Audit Failure" outcomes — so parse-time /
    CLI level filtering matches JM and the GUI view (was int-only, which
    silently returned nothing for name-string and audit-outcome levels)."""
    ev_name = event.get("level_name", "")
    ev_int  = event.get("level", 4)
    audit_names: set[str] = set()
    for lv in levels:
        if lv == ev_int or ev_int in level_numbers(lv):
            return True
        # A name with no number of its own (a custom level name).
        if lv == ev_name and not level_numbers(lv):
            return True
        if isinstance(lv, str):
            ls = lv.strip()
            if ls.isdigit() and int(ls) == ev_int:
                return True
            audit_names.add(ls.lower())
    if "audit success" in audit_names and (_keywords_int(event) & _AUDIT_SUCCESS_BIT):
        return True
    if "audit failure" in audit_names and (_keywords_int(event) & _AUDIT_FAILURE_BIT):
        return True
    return False


import re as _re_ts
_TS_RE = _re_ts.compile(
    r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?)?\s*(Z|z|[+-]\d{2}:?\d{2})?$")


def _parse_ts(ts_str: str | None) -> datetime | None:
    if not ts_str:
        return None
    # "YYYY-MM-DD[(T| )HH:MM:SS[.fff]][Z|±HH:MM|±HHMM]", to whole seconds UTC.
    # An offset is CONVERTED: it used to be cut off and the local wall time
    # read as UTC (hours wrong), and a bare date parsed to None, so the bound
    # was ignored and everything passed (Gemini audit 4-03).
    m = _TS_RE.match(str(ts_str).strip())
    if not m:
        return None
    day, clock, tz = m.group(1), m.group(2) or "00:00:00", m.group(3)
    try:
        dt = datetime.strptime(f"{day}T{clock}", "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    if tz and tz not in ("Z", "z"):
        from datetime import timedelta as _tdo
        sign = -1 if tz[0] == "-" else 1
        hh, mm = int(tz[1:3]), int(tz[-2:])
        dt -= sign * _tdo(hours=hh, minutes=mm)
    return dt


def _date_mode(fc: dict) -> str:
    """Match filter_sql.py: derive the date-comparison mode from the dialog's
    date/time/separate/specific-day flags.  Defaults to full-range 'range' when
    no flags are set (the common date_from/date_to case), preserving prior
    behaviour."""
    date_en = bool(fc.get("date_enabled"))
    time_en = bool(fc.get("time_enabled"))
    sep_en  = bool(fc.get("separately_enabled"))
    spec_en = bool(fc.get("specific_day_enabled"))
    if spec_en or (date_en and time_en and not sep_en):
        return "range"
    if date_en and time_en and sep_en:
        return "separate"
    if date_en and not time_en:
        return "date_only"
    if time_en and not date_en:
        return "time_only"
    return "range"


def _date_in_range(event: dict, fc: dict) -> bool:
    """True if the event's timestamp is inside the date/time bounds, honouring
    the sub-mode (range / date_only / time_only / separate).  Undatable events
    return False.  Mirrors filter_sql.py's SUBSTRING comparisons using datetime
    parts, so parse-time / CLI date filtering matches JM and the GUI view
    (which previously only did full-range comparison)."""
    df = fc.get("date_from") or ""
    dt = fc.get("date_to") or ""
    ets = _parse_ts(event.get("timestamp"))
    if ets is None:
        return False
    mode = _date_mode(fc)
    if mode == "date_only":
        ed = ets.date()
        if len(df) >= 10:
            fd = _parse_ts(df[:10] + "T00:00:00")
            if fd and ed < fd.date():
                return False
        if len(dt) >= 10:
            td = _parse_ts(dt[:10] + "T00:00:00")
            if td and ed > td.date():
                return False
        return True
    if mode == "time_only":
        et = ets.time()
        tf = df[11:19] if len(df) >= 19 else "00:00:00"
        tt = dt[11:19] if len(dt) >= 19 else "23:59:59"
        ff = _parse_ts("2000-01-01T" + tf)
        ftt = _parse_ts("2000-01-01T" + tt)
        if ff and et < ff.time():
            return False
        if ftt and et > ftt.time():
            return False
        return True
    if mode == "separate":
        ed, et = ets.date(), ets.time()
        if len(df) >= 10:
            fd = _parse_ts(df[:10] + "T00:00:00")
            if fd and ed < fd.date():
                return False
        if len(dt) >= 10:
            td = _parse_ts(dt[:10] + "T00:00:00")
            if td and ed > td.date():
                return False
        if len(df) >= 19:
            ff = _parse_ts("2000-01-01T" + df[11:19])
            if ff and et < ff.time():
                return False
        if len(dt) >= 19:
            ftt = _parse_ts("2000-01-01T" + dt[11:19])
            if ftt and et > ftt.time():
                return False
        return True
    # "range" — full second-granularity comparison
    if df:
        fts = _parse_ts(df)
        if fts and ets < fts:
            return False
    if dt:
        tts = _parse_ts(dt)
        if tts and ets > tts:
            return False
    return True


def _relative_passes(event: dict, fc: dict) -> bool:
    """Handle relative_days / relative_hours ("last N days/hours from now").
    Was ignored at parse time / CLI while JM honoured it.  Returns True when no
    relative filter is set."""
    try:
        rel_days = int(fc.get("relative_days", 0) or 0)
    except (TypeError, ValueError):
        rel_days = 0
    try:
        rel_hours = int(fc.get("relative_hours", 0) or 0)
    except (TypeError, ValueError):
        rel_hours = 0
    if rel_days <= 0 and rel_hours <= 0:
        return True
    from datetime import timedelta
    cutoff = datetime.now(timezone.utc) - timedelta(hours=rel_days * 24 + rel_hours)
    ets = _parse_ts(event.get("timestamp"))
    recent = ets is not None and ets >= cutoff
    return (not recent) if fc.get("relative_exclude") else recent


# ── Core filter predicate ─────────────────────────────────────────────────────

# ── Custom condition evaluation ────────────────────────────────────────────────
# Profile editor + advanced filter dialog both write conditions of the shape:
#   {"name": <field>, "operator": <op>, "value": <user-typed value>}
#
# These conditions used to be silently dropped at PARSE TIME because
# compile_filter() and passes_filter() didn't know about them.  Result: a
# profile that said "DriverName != msmouse.inf" got applied to the live
# filter post-parse but not to the parse-time pre-filter, so msmouse.inf
# events still ended up in the dataset.  The two checks below close that gap
# and re-use the JM/SQL mode's symbolic + hex/decimal expansion table so
# parse-time conditions behave EXACTLY the same as their live-filter
# counterpart (no surprises about which form of the value matches).
#
# A small subset of fields is "dual-source" — the same logical value lives
# in both event_data AND a top-level System field (ProcessId ↔ process_id,
# ThreadId ↔ thread_id).  Mirror that here so a profile-defined condition on
# ProcessId matches regardless of which layer holds the PID.
_PARSE_TIME_DUAL_SOURCE: dict[str, str] = {
    "ProcessId": "process_id",
    "ThreadId":  "thread_id",
}


# Several "equals" conditions on the same field are alternatives: "LogonType equals 4"
# plus "LogonType equals 10" means either, as in Event Viewer (ANDing them asked for
# a field holding two values at once and matched nothing).  Every other operator
# keeps AND, where it means something: two "contains" narrow, "greater than" plus
# "less than" is a range, two "not equals" exclude both.  Shared by the parse-time
# filter, the Normal view (models.py) and Juggernaut's SQL (filter_sql.py).
def condition_groups(conditions) -> "list[list[dict]]":
    """Split *conditions* into AND-ed groups whose members are OR-ed.

    "equals" conditions on the same field share one group; every other
    condition is a group of its own.  Order follows first appearance.
    """
    groups: "list[list[dict]]" = []
    equals_group: "dict[str, list[dict]]" = {}
    for c in conditions or ():
        if c.get("operator", "contains") == "equals" and c.get("name", ""):
            g = equals_group.get(c["name"])
            if g is None:
                g = equals_group[c["name"]] = []
                groups.append(g)
            g.append(c)
        else:
            groups.append([c])
    return groups


def condition_candidates(primary) -> "list[str]":
    """The text values a field condition tests for one field value.

    A repeated <Data Name> holds a list (record_json._keep_repeats): each
    element is a value of its own, so "Files equals alpha.dll" matches an
    event whose Files are alpha.dll and beta.dll.  The list used to be tested
    as its Python text "['alpha.dll', 'beta.dll']", so equals / starts with /
    ends with never matched it, in either mode (Gemini audit 3-06).  Positive
    operators need one element to match, negative ones every element."""
    def text(value):
        # The EVTX reader emits typed Booleans. Match their JSON/XML spelling,
        # also used by DuckDB, without changing a literal string "True".
        if isinstance(value, bool):
            return "true" if value else "false"
        return "" if value is None else str(value)

    if isinstance(primary, list):
        return [text(x) for x in primary] or [""]
    return [text(primary)]


def _conditions_pass(event: dict, conditions: "list[dict]", cs: bool) -> bool:
    """Return True iff *event* satisfies the conditions: AND-combined, except
    that "equals" rows on the same field are OR-ed (see condition_groups).

    Mirrors models.py ``_passes_advanced`` conditions logic but works on a
    plain event dict at parse time (no Qt proxy state required).  Supports:

      * Field lookup: top-level event field first, then event_data sub-field
      * Dual-source PID/TID lookup
      * Hex/decimal expansion + symbolic aliases (via filter_sql)
      * Operators: contains, equals, starts with, ends with, not contains,
        not equals, regex, greater than, less than
      * Negative operators (``not equals`` / ``not contains``) hold for ALL
        sources — i.e. the value must NOT match in ANY source.

    Perf note: this runs once per event during parse-time pre-filtering, so
    the body avoids defining helper closures inside the loop and inlines the
    any/all-of-candidates checks directly.
    """
    if not conditions:
        return True
    groups = condition_groups(conditions)
    if len(groups) < len(conditions):
        # Same-field equals present: each group passes if any member does.
        return all(any(_conditions_pass(event, [c], cs) for c in g) for g in groups)

    # Lazy module-level import — kept here (not at file top) to avoid any
    # risk of a circular import with core.heavyweight.filter_sql, which
    # itself lazy-imports parse_event_id_expression from this module.  After
    # first call Python's sys.modules cache makes this a single dict lookup.
    try:
        from evtx_tool.core.heavyweight.filter_sql import expand_condition_value
    except Exception:
        def expand_condition_value(_n: str, v: str) -> list[str]:
            return [v]

    import re as _re

    ed = event.get("event_data")
    if not isinstance(ed, dict):
        ed = {}
    # Nested-aware field map so a condition on a field nested inside a container
    # (e.g. RmSessionId under RmSessionEvent) still resolves — identical to the
    # JM ed_flat_json column, so field conditions match in both modes.
    ed_flat = flatten_fields(ed)

    _low = (lambda s: s) if cs else ci_lower

    for cond in conditions:
        name = cond.get("name", "")
        if not name:
            continue
        op = cond.get("operator", "contains")
        raw_val = cond.get("value", "")
        cv = _low(str(raw_val or ""))

        # Build candidate values for this field — primary + dual-source.
        # Use an explicit None check (not ``primary or ""``): a real field value
        # of 0 / False / "" is falsy but must still be matchable (e.g. a
        # condition "RmSessionId equals 0"), and JM (json_extract_string)
        # preserves it — so normal mode must too.
        primary = event.get(name)
        if primary is None:
            primary = ed_flat.get(name)
        dual = _PARSE_TIME_DUAL_SOURCE.get(name)
        if primary is None and dual is not None:
            # No EventData value: the System <Execution> one.  When EventData
            # HAS one, it is the process the event is about; System's is the
            # logging service (Sysmon, lsass): matching it too made "ProcessId
            # equals 888" match every event Sysmon logged (Gemini 3-17).
            primary = event.get(dual)          # an integer 0 stays "0"
        _raw_cands = list(condition_candidates(primary))
        candidates: list[str] = [_low(c) for c in _raw_cands]

        # Pre-compute value variants for known fields (hex/decimal + symbolic)
        variants: "frozenset[str] | None" = None
        if op in ("equals", "not equals", "contains", "not contains"):
            _v = expand_condition_value(name, raw_val)
            if len(_v) > 1:
                if not cs:
                    _v = [ci_lower(x) for x in _v]
                variants = frozenset(_v)

        # ── Operator dispatch (inlined any/all to avoid closures in loop) ──
        if op == "contains":
            if variants is not None:
                # Any candidate contains any variant
                hit = False
                for fv in candidates:
                    for v in variants:
                        if v in fv:
                            hit = True
                            break
                    if hit:
                        break
                if not hit:
                    return False
            else:
                hit = False
                for fv in candidates:
                    if cv in fv:
                        hit = True
                        break
                if not hit:
                    return False
        elif op == "equals":
            if variants is not None:
                hit = False
                for fv in candidates:
                    if fv in variants:
                        hit = True
                        break
                if not hit:
                    return False
            else:
                hit = False
                for fv in candidates:
                    if fv == cv:
                        hit = True
                        break
                if not hit:
                    return False
        elif op == "starts with":
            hit = False
            for fv in candidates:
                if fv.startswith(cv):
                    hit = True
                    break
            if not hit:
                return False
        elif op == "ends with":
            hit = False
            for fv in candidates:
                if fv.endswith(cv):
                    hit = True
                    break
            if not hit:
                return False
        elif op == "not contains":
            # Hold for ALL sources — if the (any variant of the) value appears
            # in ANY candidate, the condition fails.
            if variants is not None:
                for fv in candidates:
                    for v in variants:
                        if v in fv:
                            return False
            else:
                for fv in candidates:
                    if cv in fv:
                        return False
        elif op == "not equals":
            if variants is not None:
                for fv in candidates:
                    if fv in variants:
                        return False
            else:
                for fv in candidates:
                    if fv == cv:
                        return False
        elif op == "regex":
            try:
                pat = _re.compile(raw_val, 0 if cs else _re.IGNORECASE)
            except _re.error:
                # Invalid regex: drop the event (matches the proxy's
                # behaviour of treating an unparseable regex as no match).
                return False
            # The value as logged: the pattern is already case-insensitive,
            # and lowercasing first changed "İ" into two characters, so
            # "^\w+$" lost a word of letters (Codex audit 4, C3-02).
            if not any(pat.search(fv) is not None for fv in _raw_cands):
                return False
        elif op in ("greater than", "less than"):
            target = condition_number(raw_val)
            if target is None:
                return False  # non-numeric threshold → no row matches
            nums = [condition_number(fv) for fv in candidates]
            if op == "greater than":
                hit = any(n is not None and n > target for n in nums)
            else:
                hit = any(n is not None and n < target for n in nums)
            if not hit:
                return False
        else:
            # Unknown operator — be conservative and drop the event so a
            # typo'd operator can't silently let everything through.
            return False

    return True


def norm_profile_groups(groups) -> "list[tuple[frozenset, tuple, tuple]]":
    """Applied profiles as (event IDs, sources, channels), lower-cased.

    build_combined_filter() stores one group per applied profile.  An event
    passes when it matches ONE group as a whole - each non-empty part ANDed,
    sources against provider or channel, channels against channel, both as
    case-insensitive substrings like the "sources" / "categories" filters.
    Pooling every profile's IDs and sources let one profile's ID pair with
    another's source (2,866,916 Sysmon registry events under Boot + Process
    Creation on the corpus) and could hide a profile's events altogether.
    """
    out = []
    for g in groups or ():
        ids = frozenset(int(e) for e in (g.get("event_ids") or ()))
        # ci_lower, as DuckDB's ILIKE reads "İ" (GEM5-18).
        srcs = tuple(ci_lower(str(s)) for s in (g.get("sources") or ()))
        chans = tuple(ci_lower(str(c)) for c in (g.get("channels") or ()))
        out.append((ids, srcs, chans, group_extra(g)))
    return out


_GROUP_EXTRA_KEYS = ("levels", "computers", "users", "conditions")


def group_extra(g: dict) -> "dict | None":
    """A profile's own levels / computers / users / conditions, as a filter
    config that applies inside its group only.  They were merged into the
    whole filter, so one profile's condition removed every other profile's
    events: "4624" with "4688 + CommandLine contains powershell" showed no
    4624 (Gemini audit 4, GEM4-04).  None when the profile has none."""
    ex = {k: list(g.get(k)) for k in _GROUP_EXTRA_KEYS if g.get(k)}
    if not ex:
        return None
    ex["case_sensitive"] = bool(g.get("case_sensitive"))
    return ex


def profile_sets(fc: dict) -> "list[list[tuple]]":
    """Every set of profile groups the event must match, normalised.

    ``profile_groups`` holds the profiles applied last; ``profile_groups_also``
    the sets a loaded filter already held (a saved filter built from profiles,
    then more profiles applied: both restrict, Codex CK7E-1).  The event must
    match one group of EVERY set.
    """
    out = []
    for groups in [fc.get("profile_groups")] + list(fc.get("profile_groups_also") or []):
        if groups:
            out.append(norm_profile_groups(groups))
    return out


def profile_groups_match(event_id, provider: str, channel: str, groups, event: "dict | None" = None) -> bool:
    """True if the event matches one normalised group (see norm_profile_groups).
    A group's own levels / computers / users / conditions (group_extra) are
    checked on *event*; without the event such a group cannot be confirmed."""
    prov = ci_lower(provider or "")
    chan = ci_lower(channel or "")
    for g in groups:
        ids, srcs, chans = g[0], g[1], g[2]
        extra = g[3] if len(g) > 3 else None
        if ids and event_id not in ids:
            continue
        if srcs and not any(s in prov or s in chan for s in srcs):
            continue
        if chans and not any(c in chan for c in chans):
            continue
        if extra is not None and (event is None or not passes_filter(event, extra)):
            continue
        return True
    return False


def passes_filter(event: dict, fc: dict) -> bool:
    """Return True if event passes all criteria in filter config fc."""

    # Applied profiles: one of them must match as a whole.
    for _groups in profile_sets(fc):
        if not profile_groups_match(event.get("event_id"), event.get("provider", ""),
                                    event.get("channel", ""), _groups, event):
            return False

    # Event ID include list
    if fc.get("event_ids"):
        if event["event_id"] not in fc["event_ids"]:
            return False

    # Event ID exclude list
    if fc.get("exclude_event_ids"):
        if event["event_id"] in fc["exclude_event_ids"]:
            return False

    # Event ID expression (ELE-style ranges/exclusions, e.g. "1-19,100!10,255").
    # The advanced-filter dialog stores its event-ID input here; JM honours it —
    # normal mode must too, or the filter is silently ignored (all events pass).
    expr = fc.get("event_id_expr")
    if isinstance(expr, str) and expr:  # str guard: a malformed non-str config is skipped, not crashed
        inc_ids, exc_ids = _parse_eid_expr_cached(expr)  # memoised — see helper
        if inc_ids or exc_ids:
            # Exclude inverts what the WHOLE expression selects, its "!" part
            # included (Gemini audit 3-13: only the include part was inverted).
            if _eid_selected(event["event_id"], inc_ids, exc_ids) == bool(fc.get("event_id_exclude", False)):
                return False

    # Level filter (use truthiness so empty list [] means "no filter").
    # Handles level ints, name strings, and Audit Success/Failure keywords.
    if fc.get("levels"):
        if not _level_passes(event, fc["levels"]):
            return False

    # Source/Provider/Channel filter (honors source_exclude — parity with
    # filter_sql.py / models.py view; previously exclude was silently ignored)
    # Case-sensitive honoured for the name lists, as in the Normal view and
    # Juggernaut (both use it; this lowercased regardless: Gemini 3-10).
    _cf = (lambda x: x) if fc.get("case_sensitive") else ci_lower
    if fc.get("sources"):
        provider = _cf(event.get("provider", "") or "")
        channel = _cf(event.get("channel", "") or "")
        hit = any(_cf(s) in provider or _cf(s) in channel for s in fc["sources"])
        if fc.get("source_exclude"):
            if hit:
                return False
        elif not hit:
            return False

    # Category (channel-name) filter (honors category_exclude). Distinct from
    # task_categories (numeric Task). Set by the advanced dialog and by
    # build_combined_filter() from profile channels — was entirely unhandled
    # here, so profile/CLI channel restrictions leaked through.
    if fc.get("categories"):
        # Honours case_sensitive and reads "İ" as DuckDB does (GEM5-19).
        channel = _cf(event.get("channel", "") or "")
        hit = any(_cf(str(c)) in channel for c in fc["categories"])
        if fc.get("category_exclude"):
            if hit:
                return False
        elif not hit:
            return False

    # Date/time filter (honors date_exclude and the date/time/separate sub-modes)
    if fc.get("date_from") or fc.get("date_to"):
        in_range = _date_in_range(event, fc)
        if fc.get("date_exclude"):
            if in_range:
                return False  # exclude events inside the range; undatable pass
        elif not in_range:
            return False       # include mode: undatable events excluded

    # Relative time filter ("last N days/hours")
    if not _relative_passes(event, fc):
        return False

    # User/SID filter (honors user_exclude)
    if fc.get("users"):
        ed = event.get("event_data", {}) or {}
        user_str = " ".join(filter(None, [
            str(ed.get("SubjectUserName", "") or ""),
            str(ed.get("TargetUserName", "") or ""),
            str(ed.get("SubjectUserSid", "") or ""),
            str(ed.get("TargetUserSid", "") or ""),
            str(event.get("user_id", "") or ""),
        ]))
        # The same five identity fields as the Normal view and Juggernaut
        # (UserName was CLI-only: Gemini audit 3-10).
        user_str = _cf(user_str)
        hit = any(_cf(u) in user_str for u in fc["users"])
        if fc.get("user_exclude"):
            if hit:
                return False
        elif not hit:
            return False

    # Computer filter (honors computer_exclude)
    if fc.get("computers"):
        computer = _cf(event.get("computer", "") or "")
        hit = any(_cf(c) in computer for c in fc["computers"])
        if fc.get("computer_exclude"):
            if hit:
                return False
        elif not hit:
            return False

    # Task category filter (numeric Task; JM has no exclude for this field)
    if fc.get("task_categories"):
        if event.get("task", 0) not in fc["task_categories"]:
            return False

    # Text search filter (honors text_exclude, text_regex, case_sensitive)
    terms: list[str] = _text_terms(fc.get("text_search") or [])
    if terms:
        mode: str = fc.get("search_mode", "AND").upper()
        matched = _text_search_matches(
            event, terms, mode,
            regex=bool(fc.get("text_regex", False)),
            case_sensitive=bool(fc.get("case_sensitive", False)),
        )
        # text_exclude is ignored when mode == "NOT" (NOT already IS the
        # exclusion) — matches filter_sql.py's `text_exclude and mode != "NOT"`.
        if fc.get("text_exclude") and mode != "NOT":
            if matched:
                return False
        elif not matched:
            return False

    # Custom conditions (profile-defined or advanced-dialog).  Without this
    # check, profile conditions silently leak through parse-time filtering —
    # see _conditions_pass docstring.
    conds = fc.get("conditions")
    if conds:
        if not _conditions_pass(event, conds, bool(fc.get("case_sensitive", False))):
            return False

    return True


_ADV_SEARCH_FIELDS = (
    "event_id", "record_id", "event_record_id", "level", "level_name", "channel",
    "provider", "event_source_name", "provider_guid",
    "computer", "user_id", "source_file", "timestamp",
    "keywords", "correlation_id", "task", "opcode",
    "process_id", "thread_id", "qualifiers", "version",
)


# The System element and attribute names of the event XML.  EventHawk keeps the
# values, not the XML text, so these make "the XML" searchable by name too.
SYSTEM_XML_NAMES = (
    "Event System Provider Name Guid EventSourceName EventID Qualifiers Version "
    "Level Task Opcode Keywords TimeCreated SystemTime EventRecordID Correlation "
    "ActivityID Execution ProcessID ThreadID Channel Computer Security UserID "
    "EventData UserData Data"
)


_DESC_TOOLS: list = []          # [get_event_description, normalizer, ENRICH_FIELDS, ids], loaded once
_KW_LABELS: dict = {}           # raw Keywords value -> its label (few distinct values)


def _desc_tools() -> list:
    if not _DESC_TOOLS:
        from evtx_tool.analysis.event_descriptions import get_event_description, DESCRIBED_EVENT_IDS
        from evtx_tool.analysis.normalizer import SemanticNormalizer, ENRICH_FIELDS
        _DESC_TOOLS.extend((get_event_description, SemanticNormalizer.get(), ENRICH_FIELDS,
                            DESCRIBED_EVENT_IDS))
    return _DESC_TOOLS


def event_description_text(ev: dict, owned: bool = False) -> str:
    """The description shown in the details pane plus the semantic labels.

    The details pane's description sentence (analysis.event_descriptions) and
    the *_desc labels the SemanticNormalizer adds (e.g. LogonType 3 ->
    "Network (SMB / RPC)").  Normal mode's events already carry the labels;
    for an event that does not (parse-time filtering, Juggernaut's parse) they
    are worked out here from the same code, so every mode searches the same
    words.  Only event_id, provider, channel, keywords and event_data are read.
    *owned*: the caller's dict is a throwaway the labels may be written into.

    Runs once per event in Juggernaut's parse, so the common case is cheap: an
    event ID with no description is not looked up (DESCRIBED_EVENT_IDS), and an
    event with none of the fields the normalizer decodes can only get the
    Keywords label, which is memoised by its raw value.
    """
    try:
        get_desc, norm, fields, described = _desc_tools()
    except Exception:
        return ""
    parts: list[str] = []
    eid = ev.get("event_id")
    if not isinstance(eid, int) or eid in described:
        try:
            d = get_desc(ev)
            if d:
                parts.append(str(d))
        except Exception:
            pass
    labels = ([] if owned else
              [v for k, v in ev.items() if isinstance(k, str) and k.endswith("_desc") and v])
    if not labels and not ev.get("_normalized"):
        ed = ev.get("event_data")
        try:
            if isinstance(ed, dict) and not fields.isdisjoint(ed):
                tgt = ev if owned else dict(ev)
                norm.enrich(tgt)
                labels = [v for k, v in tgt.items()
                          if isinstance(k, str) and k.endswith("_desc") and v]
            else:
                kw = ev.get("keywords")
                if kw is not None and str(kw).strip() != "":
                    key = str(kw)
                    lab = _KW_LABELS.get(key)
                    if lab is None:
                        tmp = {"keywords": kw, "event_data": {}}
                        norm.enrich(tmp)
                        lab = tmp.get("keywords_desc") or ""
                        if len(_KW_LABELS) < 4096:
                            _KW_LABELS[key] = lab
                    if lab:
                        labels = [lab]
        except Exception:
            labels = []
    parts.extend(str(v) for v in labels)
    return " ".join(parts)


def adv_search_haystack(ev: dict, xml_names: bool = True) -> str:
    """The text an Advanced Filter / parse-time text search looks through.

    ONE definition for the GUI view (EventTableModel.build_adv_search_str)
    and for passes_filter / compile_filter (parse time, ``parse -F``), and the
    same scope as Juggernaut's SEARCH_TEXT_EXPR_FULL, so a query returns the
    same events everywhere.  The parse-time copy used to cover only seven
    metadata fields: a provider GUID, record id, timestamp, keyword mask ...
    that the GUI found returned nothing from the CLI.

    EVERY System-level field; both timestamp renderings (Normal stores
    "...T...Z", Juggernaut "YYYY-MM-DD HH:MM:SS.ffffff"); every EventData value
    (flatten_searchable_values, line-split backslashes collapsed as in JM's
    ed_values) PLUS the EventData JSON serialised exactly as Juggernaut's
    event_data_json (orjson: compact separators, raw UTF-8), which is what
    makes field names searchable.  Plus the description and semantic labels
    (event_description_text) and the System XML names (SYSTEM_XML_NAMES), so
    the search covers the whole event (user request, 2026-11-01).
    """
    import json as _json
    import re as _re

    parts: list[str] = []
    for _fld in _ADV_SEARCH_FIELDS:
        _v = ev.get(_fld)
        if _v is not None and _v != "":
            parts.append(str(_v))
    _ts = str(ev.get("timestamp") or "")
    if _ts:
        parts.append(_ts.replace("T", " ").rstrip("Z"))
    ed = ev.get("event_data", {}) or {}
    if ed:
        for _val in flatten_searchable_values(ed):
            parts.append(_re.sub(r'\\\s+', r'\\', _val))
        try:
            parts.append(_json.dumps(
                ed, separators=(",", ":"), ensure_ascii=False, default=str))
        except Exception:
            parts.append(str(ed))
    _desc = event_description_text(ev)
    if _desc:
        parts.append(_desc)
    if xml_names:
        # The Normal view's per-event cache passes xml_names=False and checks
        # SYSTEM_XML_NAMES once per term instead: the same words in every
        # event would cost ~250 bytes per cached event for no information.
        parts.append(SYSTEM_XML_NAMES)
    return " ".join(parts)


def _text_terms(value) -> list[str]:
    """text_search as a list of terms.

    The Advanced Filter dialog -- and so any filter file saved in its format,
    loaded by ``parse -F`` -- stores text_search as one STRING.  Iterating that
    string treated every character as a separate term: a search for a GUID
    fragment matched 15,642 events where 527 contain it.  Juggernaut
    (filter_sql) and the GUI view already take a string as a single term.
    """
    if isinstance(value, str):
        return [value] if value.strip() else []
    return [str(t) for t in value if str(t).strip()]


def _text_search_matches(event: dict, terms: list[str], mode: str,
                         regex: bool = False, case_sensitive: bool = False) -> bool:
    """Text-search match over adv_search_haystack, honouring *regex* and
    *case_sensitive*.

    Scope is Juggernaut mode's SEARCH_TEXT_EXPR_FULL and the GUI view's (every
    System field, both timestamp forms, EventData values and its JSON).
    Previously this ignored
    both the regex and case-sensitive flags (always a case-insensitive substring
    match), so a regex search matched nothing and a case-sensitive search
    matched case-insensitively — diverging from JM and the GUI view.
    """
    import re as _re

    # The same joined haystack the GUI view and Juggernaut search (see
    # adv_search_haystack); joined, so a term spanning two fields matches as
    # it does there.
    fragments: list[str] = [adv_search_haystack(event)]

    if not case_sensitive and not regex:
        # Lowercased for the plain-text test only: a regex is compiled with
        # IGNORECASE and must see the text as logged (Codex audit 4, C3-02).
        fragments = [ci_lower(f) for f in fragments]

    if regex:
        flags = 0 if case_sensitive else _re.IGNORECASE
        # Compile each term; an invalid pattern matches nothing (fail-closed,
        # consistent with the dialog's regex validation rejecting bad patterns).
        matchers = []
        for t in terms:
            try:
                # The pattern as typed, with IGNORECASE: lowercasing it turned
                # \S into \s and (?P<x>) into a syntax error (Gemini 3-01).
                matchers.append(_re.compile(t, flags))
            except _re.error:
                matchers.append(None)

        def _term_hit(i: int) -> bool:
            pat = matchers[i]
            return pat is not None and any(pat.search(f) for f in fragments)
    else:
        _terms = terms if case_sensitive else [ci_lower(t) for t in terms]

        def _term_hit(i: int) -> bool:
            t = _terms[i]
            return any(t in f for f in fragments)

    idxs = range(len(terms))
    if mode == "OR":
        return any(_term_hit(i) for i in idxs)
    if mode == "NOT":
        return not any(_term_hit(i) for i in idxs)
    # AND (default): every term must hit some fragment
    return all(_term_hit(i) for i in idxs)


def _event_to_text(event: dict) -> str:
    """Flatten all event fields into a single searchable string."""
    parts = [
        str(event.get("event_id", "")),
        event.get("channel", ""),
        event.get("provider", ""),
        event.get("computer", ""),
        event.get("level_name", ""),
        event.get("user_id", ""),
        event.get("timestamp", ""),
    ]
    ed = event.get("event_data", {}) or {}
    if isinstance(ed, dict):
        parts.extend(str(v) for v in ed.values() if v is not None)
    return ci_lower(" ".join(parts))


# ── Compiled filter (perf fix #10) ────────────────────────────────────────────
# Build a single callable from the filter config so per-event overhead is
# minimized. The engine calls compile_filter() once per run, then uses the
# returned callable for every event instead of calling passes_filter().

def compile_filter(fc: dict) -> Callable[[dict], bool]:
    """
    Pre-compile a filter config into a fast callable.

    Reads the filter config once, builds a list of check functions for only the
    active conditions, and returns a combined callable. This eliminates repeated
    fc.get() dict lookups on every event.

    Falls back to passes_filter() if fc is effectively empty (no conditions).

    A None config is treated as "no filter" rather than raising.  It used to
    surface as AttributeError: 'NoneType' object has no attribute 'get' inside
    the worker, which the caller reported as "Parsing failed — no events were
    produced" — reading as *the data is empty* when the truth was *the config
    was wrong*.  For a forensic tool those two must never look alike.
    """
    if fc is None:
        fc = {}
    checks: list[Callable[[dict], bool]] = []

    # Applied profiles: one of them must match as a whole.
    for _groups in profile_sets(fc):
        checks.append(lambda ev, _g=_groups: profile_groups_match(
            ev.get("event_id"), ev.get("provider", ""), ev.get("channel", ""), _g, ev))

    # Event ID include
    if fc.get("event_ids"):
        _include_ids = set(fc["event_ids"])
        checks.append(lambda ev, _ids=_include_ids: ev["event_id"] in _ids)

    # Event ID exclude
    if fc.get("exclude_event_ids"):
        _exclude_ids = set(fc["exclude_event_ids"])
        checks.append(lambda ev, _ids=_exclude_ids: ev["event_id"] not in _ids)

    # Event ID expression (ELE-style ranges/exclusions) — was silently ignored
    # at parse time / CLI while JM honoured it.
    _eid_expr = fc.get("event_id_expr")
    if isinstance(_eid_expr, str) and _eid_expr:  # str guard (see passes_filter)
        _inc_ids, _exc_ids = _parse_eid_expr_cached(_eid_expr)
        _eid_excl = bool(fc.get("event_id_exclude", False))
        def _check_eid_expr(ev, _inc=_inc_ids, _exc=_exc_ids, _ex=_eid_excl):
            if not (_inc or _exc):
                return True
            return _eid_selected(ev["event_id"], _inc, _exc) != _ex   # Gemini 3-13
        checks.append(_check_eid_expr)

    # Level (ints, name strings, and Audit Success/Failure keyword outcomes)
    if fc.get("levels"):
        _levels = list(fc["levels"])
        checks.append(lambda ev, _lvls=_levels: _level_passes(ev, _lvls))

    # Source/Provider/Channel (honors source_exclude)
    # Name lists honour case_sensitive, as the Normal view and Juggernaut do
    # (Gemini audit 3-10).
    _cfc = (lambda x: x) if fc.get("case_sensitive") else ci_lower
    if fc.get("sources"):
        _sources_lower = [_cfc(s) for s in fc["sources"]]
        _src_excl = bool(fc.get("source_exclude"))
        def _check_source(ev, _srcs=_sources_lower, _ex=_src_excl):
            prov = _cfc(ev.get("provider", "") or "")
            chan = _cfc(ev.get("channel", "") or "")
            hit = any(s in prov or s in chan for s in _srcs)
            return (not hit) if _ex else hit
        checks.append(_check_source)

    # Category (channel-name) (honors category_exclude). Distinct from
    # task_categories; set by the dialog and by profile channels.
    if fc.get("categories"):
        _cats_lower = [_cfc(str(c)) for c in fc["categories"]]
        _cat_excl = bool(fc.get("category_exclude"))
        def _check_category(ev, _cats=_cats_lower, _ex=_cat_excl):
            chan = _cfc(ev.get("channel", "") or "")
            hit = any(c in chan for c in _cats)
            return (not hit) if _ex else hit
        checks.append(_check_category)

    # Date/time (honors date_exclude and the date/time/separate sub-modes)
    if fc.get("date_from") or fc.get("date_to"):
        _date_excl = bool(fc.get("date_exclude"))
        def _check_date(ev, _fc=fc, _ex=_date_excl):
            in_range = _date_in_range(ev, _fc)
            return (not in_range) if _ex else in_range
        checks.append(_check_date)

    # Relative time filter ("last N days/hours")
    if (fc.get("relative_days") or fc.get("relative_hours")):
        checks.append(lambda ev, _fc=fc: _relative_passes(ev, _fc))

    # User/SID (honors user_exclude)
    if fc.get("users"):
        _users_lower = [_cfc(u) for u in fc["users"]]
        _usr_excl = bool(fc.get("user_exclude"))
        def _check_user(ev, _usrs=_users_lower, _ex=_usr_excl):
            ed = ev.get("event_data", {}) or {}
            user_str = _cfc(" ".join(filter(None, [
                str(ed.get("SubjectUserName", "") or ""),
                str(ed.get("TargetUserName", "") or ""),
                str(ed.get("SubjectUserSid", "") or ""),
                str(ed.get("TargetUserSid", "") or ""),
                str(ev.get("user_id", "") or ""),
            ])))
            hit = any(u in user_str for u in _usrs)
            return (not hit) if _ex else hit
        checks.append(_check_user)

    # Computer (honors computer_exclude)
    if fc.get("computers"):
        _comps_lower = [_cfc(c) for c in fc["computers"]]
        _comp_excl = bool(fc.get("computer_exclude"))
        def _check_computer(ev, _cs=_comps_lower, _ex=_comp_excl):
            comp = _cfc(ev.get("computer", "") or "")
            hit = any(c in comp for c in _cs)
            return (not hit) if _ex else hit
        checks.append(_check_computer)

    # Task category (numeric Task; JM has no exclude for this field)
    if fc.get("task_categories"):
        _tasks = set(fc["task_categories"])
        checks.append(lambda ev, _t=_tasks: ev.get("task", 0) in _t)

    # Text search (honors text_exclude, text_regex, case_sensitive)
    _terms = _text_terms(fc.get("text_search") or [])
    if _terms:
        _mode = fc.get("search_mode", "AND").upper()
        _txt_excl = bool(fc.get("text_exclude"))
        _txt_rx = bool(fc.get("text_regex", False))
        _txt_cs = bool(fc.get("case_sensitive", False))
        def _check_text(ev, _t=_terms, _m=_mode, _ex=_txt_excl, _rx=_txt_rx, _cs=_txt_cs):
            matched = _text_search_matches(ev, _t, _m, regex=_rx, case_sensitive=_cs)
            # NOT mode already excludes — ignore text_exclude then (parity w/ JM).
            return (not matched) if (_ex and _m != "NOT") else matched
        checks.append(_check_text)

    # Custom conditions (profile-defined or advanced-dialog).  Closes the
    # parse-time leak where conditions like "DriverName != msmouse.inf" were
    # silently dropped — see _conditions_pass docstring.
    if fc.get("conditions"):
        _conds = fc["conditions"]
        _cs    = bool(fc.get("case_sensitive", False))
        checks.append(lambda ev, _c=_conds, _s=_cs: _conditions_pass(ev, _c, _s))

    # No active conditions → pass everything
    if not checks:
        return lambda ev: True

    # Single condition → return it directly (avoid all() overhead)
    if len(checks) == 1:
        return checks[0]

    # Multiple conditions → short-circuit AND
    def _combined(ev, _checks=checks):
        for check in _checks:
            if not check(ev):
                return False
        return True
    return _combined


# ── Filter config serialization ───────────────────────────────────────────────

def filter_to_dict(fc: dict) -> dict:
    """Ensure filter config is JSON-serializable."""
    return {k: v for k, v in fc.items()}


def filter_from_dict(d: dict) -> dict:
    """Load filter from dict, filling missing keys with defaults."""
    base = empty_filter()
    base.update(d)
    return base


def save_filter(fc: dict, filepath: str) -> None:
    """Save filter config to JSON file."""
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(fast_dumps(fc, indent=2))


def load_filter(filepath: str) -> dict:
    """Load filter config from JSON file."""
    with open(filepath, "r", encoding="utf-8") as f:
        fc = filter_from_dict(fast_loads(f.read()))
    # A preset saved by the GUI holds its From/To as display-zone wall time
    # plus the UTC instants they mean; the CLI compares in UTC, so it uses
    # the UTC ones (Gemini audit 4-05).
    for _k in ("date_from", "date_to"):
        if fc.get(_k + "_utc"):
            fc[_k] = fc[_k + "_utc"]
    return fc


# ── Profile → filter conversion ────────────────────────────────────────────────

def profile_to_filter(profile: dict) -> dict:
    """Convert a DFIR profile dict to a FilterConfig dict."""
    fc = empty_filter()
    if profile.get("event_ids"):
        fc["event_ids"] = [int(e) for e in profile["event_ids"]]
    if profile.get("sources"):
        fc["sources"] = profile["sources"]
    if profile.get("keywords"):
        fc["text_search"] = profile["keywords"]
        fc["search_mode"] = "OR"
    return fc


def build_combined_filter(base_filter: dict, profiles: list[dict]) -> dict:
    """
    Combine a base filter with several profiles.

    Each profile's event IDs, sources and channels stay together as one group
    in ``profile_groups``: an event passes when it matches one profile as a
    whole (see norm_profile_groups).  The base filter's own restrictions apply
    on top (AND).  A profile's computers, users, levels and conditions apply
    inside its own group (group_extra): merged into the whole filter, one
    profile's condition hid the other profiles' events (GEM4-04).
    """
    if not profiles:
        return base_filter

    groups: list[dict] = []
    all_computers: list[str] = []
    all_users: list[str] = []
    all_levels: list[str] = []
    all_conditions: list[dict] = []
    case_sensitive = False

    for p in profiles:
        g = {
            "event_ids": [int(e) for e in (p.get("event_ids") or [])],
            "sources":   list(p.get("sources") or []),
            "channels":  list(p.get("channels") or []),
        }
        for _k in _GROUP_EXTRA_KEYS:
            if p.get(_k):
                g[_k] = list(p.get(_k))
        if p.get("case_sensitive") and any(g.get(_k) for _k in _GROUP_EXTRA_KEYS):
            g["case_sensitive"] = True
        groups.append(g)

    combined = base_filter.copy()
    # Profiles the base filter already held (a loaded saved filter) keep
    # restricting: they move to profile_groups_also (Codex CK7E-1).
    also = list(base_filter.get("profile_groups_also") or [])
    if base_filter.get("profile_groups"):
        also.append(base_filter["profile_groups"])
    if also:
        combined["profile_groups_also"] = also
    combined["profile_groups"] = groups

    # Extended fields — only set if not already constrained by base filter.
    # "Not constrained" is None (empty_filter) or [] (the Filter dialog), not
    # only a missing key: setdefault() kept those, so every profile's
    # computers / users / levels were silently dropped (Gemini audit 11-01).
    for _key, _vals in (("computers", all_computers), ("users", all_users), ("levels", all_levels)):
        if _vals and not combined.get(_key):
            combined[_key] = list(dict.fromkeys(_vals))
    if all_conditions:
        existing = list(combined.get("conditions") or [])
        combined["conditions"] = existing + all_conditions
    if case_sensitive:
        combined["case_sensitive"] = True

    return combined
