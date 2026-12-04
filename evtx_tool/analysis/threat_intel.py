"""
Threat Intelligence Checker for IOC entries.

Supports two modes:
  1. Offline — user imports a local file (CSV / TXT / STIX 2.1 JSON)
  2. VirusTotal API v3 — checks hashes, IPs, and domains with rate limiting

Public API
----------
ThreatIntelChecker
    .load_offline(filepath) -> int
    .check_offline(ioc_type, value) -> dict | None
    .check_virustotal(ioc_type, value) -> dict
    .enrich_iocs(iocs, mode, ioc_types, progress_fn) -> stats dict

VirusTotal free tier limits (enforced by _RateLimiter):
    4 requests per minute
    500 requests per day (tracked in-session, warns but does not hard-block)
"""

from __future__ import annotations

import csv
import json
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Callable

# ── Rate limiter ──────────────────────────────────────────────────────────────

class _Cancelled(Exception):
    """The analyst cancelled while a lookup waited for its rate-limit slot."""


class _RateLimiter:
    """
    Enforces at most `max_per_minute` calls in any 60-second window.
    Thread-safe for single-threaded use (dialog runs in GUI thread).
    """

    def __init__(self, max_per_minute: int = 4) -> None:
        self._max   = max_per_minute
        self._times: deque[float] = deque()

    def acquire(self, cancel=None) -> None:
        """Block until a request slot is available; raise _Cancelled as soon
        as *cancel()* is true (a cancel waited out the whole 61 s, GEM5-27)."""
        now = time.monotonic()
        # Drop timestamps older than 60 seconds
        while self._times and now - self._times[0] > 60.0:
            self._times.popleft()
        if len(self._times) >= self._max:
            # Wait until the oldest slot is 60+ seconds old
            until = time.monotonic() + 61.0 - (now - self._times[0])
            while time.monotonic() < until:
                if cancel is not None and cancel():
                    raise _Cancelled()
                time.sleep(min(0.2, max(0.0, until - time.monotonic())))
            # Re-drop after sleeping
            now = time.monotonic()
            while self._times and now - self._times[0] > 60.0:
                self._times.popleft()
        self._times.append(time.monotonic())


# ── VT API endpoint builders ──────────────────────────────────────────────────

_VT_BASE = "https://www.virustotal.com/api/v3"

def _vt_url_for(ioc_type: str, value: str) -> str | None:
    # The value comes from the logs.  It is escaped so that it stays ONE part
    # of the path: unescaped, "a.example/../../users/x" asked VirusTotal for a
    # different resource than the indicator (audit SA-9).
    from urllib.parse import quote
    if ioc_type in ("md5", "sha1", "sha256"):
        return f"{_VT_BASE}/files/{quote(value, safe='')}"
    if ioc_type in ("ipv4", "ipv6"):
        return f"{_VT_BASE}/ip_addresses/{quote(value, safe=':')}"
    if ioc_type == "domains":
        return f"{_VT_BASE}/domains/{quote(value, safe='')}"
    if ioc_type == "urls":
        import base64
        encoded = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        return f"{_VT_BASE}/urls/{encoded}"
    return None


def _vt_parse_response(data: dict) -> dict:
    """Extract a normalized result from a VT API v3 response body."""
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total      = sum(stats.values()) if stats else 0

    positives = malicious + suspicious
    if malicious >= 3:
        verdict = "malicious"
    elif suspicious >= 3:
        verdict = "suspicious"
    elif positives > 0:
        verdict = "potentially_malicious"
    else:
        verdict = "clean"

    ioc_id    = data.get("data", {}).get("id", "")
    # The page for this kind of indicator.  It was always ".../gui/file/",
    # which opened the wrong page for an IP address, a domain or a URL.  A
    # kind VirusTotal did not name gets no link rather than a wrong one.
    page      = {"file": "file", "ip_address": "ip-address", "domain": "domain",
                 "url": "url"}.get(data.get("data", {}).get("type", ""))
    # The id comes from the response: one encoded path segment, so "/", "?",
    # "#" or ".." cannot move the link to another page (Gemini audit 13-02).
    from urllib.parse import quote as _q
    link      = (f"https://www.virustotal.com/gui/{page}/{_q(str(ioc_id), safe='')}"
                 if ioc_id and page else "")

    return {
        "positives": positives,
        "total":     total,
        "verdict":   verdict,
        "permalink": link,
        "source":    "virustotal",
    }


# ── Offline data loaders ──────────────────────────────────────────────────────

_HEX = set("0123456789abcdefABCDEF")


def _guess_type(val: str) -> str:
    """The IOC type of a bare value (Gemini audit 7-08: IPv4 was tested after
    "contains a dot", so every IP became a domain, and so did a path)."""
    import re
    v = val.strip()
    if len(v) in (32, 40, 64) and set(v) <= _HEX:
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(v)]
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", v):
        return "ipv4"
    if ":" in v and re.fullmatch(r"[0-9A-Fa-f:.]+", v) and v.count(":") >= 2:
        return "ipv6"
    if v.lower().startswith(("http://", "https://")):
        return "urls"
    if "\\" in v or re.match(r"^[A-Za-z]:[\\/]", v):
        return "processes" if v.lower().endswith(".exe") else "filepaths"
    if "." in v and " " not in v:
        return "domains"
    return "unknown"


_HEADER_WORDS = {"type", "value", "ioc", "indicator", "verdict", "count", "score", "first_seen",
                 "last_seen", "note", "hash", "ip", "domain", "url"}

# The IOC tab's CSV export writes its tab labels in the type column: five of
# them did not name a category, so EventHawk's own export loaded back under
# "sha-256", "paths"... and matched nothing (Gemini audit 4, GEM4-42).
_TYPE_ALIASES = {"sha-256": "sha256", "sha-1": "sha1", "cmdlines": "commandlines",
                 "command lines": "commandlines", "paths": "filepaths", "file paths": "filepaths",
                 "named pipes": "named_pipes", "pipes": "named_pipes"}


def _norm_type(t: str) -> str:
    t = (t or "").strip().lower()
    return _TYPE_ALIASES.get(t, t)


def _unguard(val: str) -> str:
    """The value without the apostrophe the CSV formula guard put in front
    (exporters.csv_cell): exactly when the guard would add it (GEM4-42)."""
    if val.startswith("'") and len(val) > 1:
        from evtx_tool.output.exporters import csv_cell
        if csv_cell(val[1:]) == val:
            return val[1:]
    return val


def _load_csv(filepath: str) -> dict[str, dict[str, str]]:
    """
    Load a CSV file.  Accepted formats:
      - a header naming its columns (type / value / verdict, any order and any
        extra columns -- EventHawk's own "type,value,count,..." IOC export too)
      - type,value,verdict[,note]     (3+ columns, no header)
      - value,verdict                 (2 columns -- type guessed from value)
      - value                         (1 column -- treated as malicious)
    A first row is a header only when its cells are column names: csv.Sniffer
    took the first IOC of a headerless file for one and dropped it (7-08).
    Returns dict: {ioc_type: {value: verdict_str}}
    """
    result: dict[str, dict[str, str]] = {}

    def _add(ioc_type: str, val: str, verdict: str) -> None:
        val = _unguard(val)
        if val:
            result.setdefault(_norm_type(ioc_type), {})[val.lower()] = verdict or "malicious"

    with open(filepath, newline="", encoding="utf-8-sig") as fh:
        rows = [[c.strip() for c in r] for r in csv.reader(fh)]
    rows = [r for r in rows if any(r)]
    if not rows:
        return result
    head = [c.lower() for c in rows[0]]
    _value_cols = ("value", "ioc", "indicator", "hash", "ip", "domain", "url")
    # A header names a value column; its other cells are column names -- the
    # known ones, or any plain word that is no IOC ("source", "confidence",
    # "tags", "description").  Only the known words were allowed, so a
    # value,type,verdict,source feed was read with no header: types and
    # values swapped, nothing matched (Gemini audit 5, GEM5-17).
    import re as _re
    _is_name = lambda c: (not c or c in _HEADER_WORDS                     # noqa: E731
                          or (_re.fullmatch(r"[a-z][a-z _-]*", c) is not None and _guess_type(c) == "unknown"))
    if head and all(_is_name(c) for c in head) and any(c in _value_cols for c in head):
        col = {name: k for k, name in enumerate(head)}
        vi = next((col[n] for n in ("value", "ioc", "indicator", "hash", "ip", "domain", "url") if n in col), 0)
        ti = col.get("type")
        di = col.get("verdict")
        for r in rows[1:]:
            val = r[vi] if vi < len(r) else ""
            typ = (r[ti].lower() if ti is not None and ti < len(r) and r[ti] else _guess_type(val))
            ver = r[di] if di is not None and di < len(r) else "malicious"
            _add(typ, val, ver)
        return result
    for row in rows:
        if len(row) >= 3:
            _add(row[0].lower(), row[1], row[2])
        elif len(row) == 2:
            _add(_guess_type(row[0]), row[0], row[1])
        elif len(row) == 1 and row[0]:
            _add(_guess_type(row[0]), row[0], "malicious")
    return result


def _load_txt(filepath: str) -> dict[str, dict[str, str]]:
    """
    Load a TXT file — one IOC value per line (treated as malicious).
    Lines starting with # are comments.
    """
    result: dict[str, dict[str, str]] = {}
    with open(filepath, encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            result.setdefault(_guess_type(line), {})[line.lower()] = "malicious"
    return result


_SPECIFIC = frozenset({"md5", "sha1", "sha256", "ipv4", "ipv6", "domains", "urls"})


def _stix_types(key: str, val: str, pattern_map: dict) -> tuple:
    """The IOC categories one STIX comparison (object path *key*) loads into."""
    k = key.strip()
    if k.lower().startswith("file:hashes."):
        algo = k.split(".", 1)[1].strip("'\"").replace("-", "").lower()
        return ({"md5": "md5", "sha1": "sha1", "sha256": "sha256"}.get(algo),) if algo in (
            "md5", "sha1", "sha256") else ()
    t = pattern_map.get(k) or {"ipv4-addr:value": "ipv4", "ipv6-addr:value": "ipv6",
                               "domain-name:value": "domains", "url:value": "urls"}.get(k)
    if t == "file:name":
        # export_stix writes processes, file names and DLLs as file:name
        return ("processes", "filepaths") + (("dlls",) if val.lower().endswith(".dll") else ())
    return (t,) if t else ()


def _load_stix(filepath: str) -> dict[str, dict[str, str]]:
    """
    Load a STIX 2.1 bundle JSON.  Extracts indicator objects and maps
    pattern types to IOC types.
    """
    result: dict[str, dict[str, str]] = {}

    _PATTERN_MAP = {
        "ipv4-addr":    "ipv4",
        "ipv6-addr":    "ipv6",
        "domain-name":  "domains",
        "url":          "urls",
        "file:hashes.'MD5'":    "md5",
        "file:hashes.'SHA-1'":  "sha1",
        "file:hashes.'SHA-256'": "sha256",
        # What export_stix writes for the other categories: a bundle
        # EventHawk exported loaded none of them back (Gemini audit 7-08).
        "process:command_line":        "commandlines",
        "process:image_ref.name":      "processes",     # what export_stix writes (GEM4-42)
        "windows-registry-key:key":    "registry",
        "user-account:account_login":  "users",
        "user-account:user_id":        "users",
        "process:name":                "processes",
        "file:name":                   "file:name",     # processes AND paths, see below
    }
    import re as _re
    # A STIX string literal: backslash escapes (\\ \' \n \r \t) included.  The
    # old [^']+ stopped at an escaped quote and kept the doubled backslashes,
    # so no command line or path matched (Gemini audit 4, GEM4-42).
    _lit_re = _re.compile(r"([\w\-:.']+(?:\.[\w\-']+)*)\s*=\s*'((?:\\.|[^'\\])*)'")
    _unesc = {"n": "\n", "r": "\r", "t": "\t"}

    def _unescape(s: str) -> str:
        return _re.sub(r"\\(.)", lambda m: _unesc.get(m.group(1), m.group(1)), s)

    # A UTF-8 BOM (Windows editors write one) raised JSONDecodeError (GEM5-24).
    with open(filepath, encoding="utf-8-sig") as fh:
        data = json.load(fh)

    objects = data.get("objects", [])
    for obj in objects:
        if obj.get("type") != "indicator":
            continue
        pattern = obj.get("pattern", "")
        # STIX 2.1 says it in indicator_types ("malicious-activity"); STIX 2.0
        # in labels.  Reading labels only turned EventHawk's own malicious
        # indicators into "suspicious" (GEM4-42).
        kinds = [str(x) for x in (obj.get("indicator_types") or []) + (obj.get("labels") or [])]
        verdict = "malicious" if any("malicious" in k for k in kinds) else "suspicious"
        # Every comparison by its own object path.  The whole pattern was
        # matched against the first prefix it contained and given one value:
        # [file:name = 'a.exe' AND ipv4-addr:value = '198.51.100.42'] loaded
        # "a.exe" as an IPv4 and never the address; an OR kept one value; a
        # second hash was dropped (Gemini audit 5, GEM5-24).
        pairs = [(k, _unescape(v).strip()) for k, v in _lit_re.findall(pattern)]
        if not pairs:
            continue

        def _put(t: str, v: str) -> None:
            if v:
                result.setdefault(t, {})[v.lower()] = verdict
        # A file path is written as its name plus its parent directory.
        names = [v for k, v in pairs if k == "file:name"]
        dirs = [v for k, v in pairs if k == "file:parent_directory_ref.path"]
        if len(names) == 1 and len(dirs) == 1:
            path = f"{dirs[0].rstrip(chr(92) + '/')}\\{names[0]}".strip()
            _put("filepaths", path)
            if path.lower().endswith(".dll"):
                _put("dlls", path)                   # export_stix's dlls (GEM5-10)
            pairs = [(k, v) for k, v in pairs if k not in ("file:name", "file:parent_directory_ref.path")]
        typed = [(t, v) for k, v in pairs for t in _stix_types(k, v, _PATTERN_MAP)]
        # In an AND, a name (file / process) only qualifies the specific
        # observable beside it (a hash, an address, a domain, a URL): loading
        # it alone would flag every process of that name.
        if _re.search(r"\bAND\b", _lit_re.sub("", pattern), _re.I) and any(t in _SPECIFIC for t, _ in typed):
            typed = [(t, v) for t, v in typed if t in _SPECIFIC]
        for t, v in typed:
            _put(t, v)

    return result


# ── Main class ────────────────────────────────────────────────────────────────

class ThreatIntelChecker:
    """
    Threat intelligence enrichment for extracted IOC entries.

    Usage
    -----
    checker = ThreatIntelChecker()
    checker.load_offline("known_bad.csv")          # offline mode
    checker.enrich_iocs(iocs, mode="offline", ...)

    checker2 = ThreatIntelChecker(api_key="YOUR_VT_KEY")
    checker2.enrich_iocs(iocs, mode="virustotal", ioc_types=["sha256", "ipv4"])
    """

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key  = api_key or ""
        self._offline: dict[str, dict[str, str]] = {}  # {ioc_type: {value: verdict}}
        self._limiter  = _RateLimiter(max_per_minute=4)
        self.daily_count = 0         # Track in-session daily usage (VT free: 500/day)
        self.daily_limit = 500

    # ── Offline methods ───────────────────────────────────────────────────────

    def load_offline(self, filepath: str) -> int:
        """
        Load a known-bad IOC file.  Supports CSV, TXT, and STIX 2.1 JSON.

        Returns the count of loaded IOC entries.
        """
        ext = filepath.rsplit(".", 1)[-1].lower()
        if ext == "csv":
            loaded = _load_csv(filepath)
        elif ext == "json":
            loaded = _load_stix(filepath)
        else:
            loaded = _load_txt(filepath)

        total = 0
        for ioc_type, entries in loaded.items():
            self._offline.setdefault(ioc_type, {}).update(entries)
            total += len(entries)
        return total

    def check_offline(self, ioc_type: str, value: str) -> dict | None:
        """
        Check a single IOC value against loaded offline data.

        Returns {"verdict": str, "source": "offline"} or None if not found.
        """
        bucket = self._offline.get(ioc_type, {})
        verdict = bucket.get(value.lower())
        if verdict:
            return {"verdict": verdict, "source": "offline", "positives": None, "total": None, "permalink": ""}
        return None

    def offline_count(self) -> int:
        """Total number of loaded offline indicators."""
        return sum(len(v) for v in self._offline.values())

    # ── VirusTotal methods ────────────────────────────────────────────────────

    def check_virustotal(self, ioc_type: str, value: str) -> dict:
        """
        Check a single IOC value against VirusTotal API v3.

        Rate-limits to 4 req/min.  Raises ValueError if no API key set.
        Raises urllib.error.HTTPError on API errors.

        Returns: {positives, total, verdict, permalink, source}
        """
        if not self._api_key:
            raise ValueError("No VirusTotal API key set")

        url = _vt_url_for(ioc_type, value)
        if url is None:
            return {"verdict": "unsupported", "positives": 0, "total": 0,
                    "permalink": "", "source": "virustotal"}

        self._limiter.acquire(getattr(self, "_cancel_fn", None))

        req = urllib.request.Request(
            url,
            headers={"x-apikey": self._api_key, "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"verdict": "not_found", "positives": 0, "total": 0,
                        "permalink": "", "source": "virustotal"}
            raise

        self.daily_count += 1
        return _vt_parse_response(data)

    # ── Bulk enrichment ───────────────────────────────────────────────────────

    def enrich_iocs(
        self,
        iocs: dict,
        mode: str,
        ioc_types: list[str],
        progress_fn: Callable[[int, int, str], None] | None = None,
        cancel_fn:   Callable[[], bool]                 | None = None,
    ) -> None:
        """
        Enrich all IOC entries in-place by setting the 'threat_intel' field.

        Parameters
        ----------
        iocs       : dict   The full IOC dict from extract_iocs.
        mode       : str    "offline" or "virustotal"
        ioc_types  : list[str]  Which IOC types to check.
        progress_fn: callable(checked, total, current_value) — progress callback.
        cancel_fn  : callable() -> bool — return True to abort.

        Returns what actually happened, so the caller never reports a run in
        which every lookup failed as "0 malicious found":
            {"total", "checked", "malicious", "errors", "first_error",
             "not_checked"}   (not_checked = daily limit or cancelled)
        A rejected VirusTotal key (HTTP 401/403) stops the run at once and is
        raised: every remaining request would fail the same way, each one
        waiting its turn in the 4/min rate limiter.
        """
        _SKIP = {"summary", "correlation"}

        # Collect all (ioc_type, entry) tuples to check
        work: list[tuple[str, dict]] = []
        for ioc_type in ioc_types:
            if ioc_type in _SKIP:
                continue
            entries = iocs.get(ioc_type) or []
            for entry in entries:
                if isinstance(entry, dict) and entry.get("value"):
                    work.append((ioc_type, entry))

        total = len(work)
        stats = {"total": total, "checked": 0, "malicious": 0, "errors": 0,
                 "first_error": "", "not_checked": 0}
        self._cancel_fn = cancel_fn
        stopped = False
        for idx, (ioc_type, entry) in enumerate(work):
            if cancel_fn and cancel_fn():
                stats["not_checked"] += total - idx
                stopped = True
                break

            value = entry["value"]

            if progress_fn:
                progress_fn(idx, total, value)

            try:
                if mode == "offline":
                    result = self.check_offline(ioc_type, value)
                elif mode == "virustotal":
                    if self.daily_count >= self.daily_limit:
                        # Soft limit — annotate remaining as skipped
                        entry["threat_intel"] = {
                            "verdict": "daily_limit_reached",
                            "source": "virustotal",
                            "positives": None, "total": None, "permalink": "",
                        }
                        stats["not_checked"] += 1
                        continue
                    result = self.check_virustotal(ioc_type, value)
                else:
                    result = None

                if result and result.get("verdict") == "unsupported":
                    # Not a type VirusTotal can look up: not checked (7-08).
                    stats["not_checked"] += 1
                    entry["threat_intel"] = result
                    continue
                stats["checked"] += 1
                if result:
                    entry["threat_intel"] = result
                    # If known-bad offline, also boost score to 95
                    if result.get("verdict") in ("malicious", "suspicious"):
                        stats["malicious"] += 1
                        entry["score"] = 95
                        entry["score_reasons"] = [
                            f"Threat intel match — {result.get('verdict', 'malicious')} "
                            f"({result.get('source', 'offline')})"
                        ]

            except _Cancelled:
                stats["not_checked"] += total - idx
                stopped = True
                break
            except Exception as exc:
                if (isinstance(exc, urllib.error.HTTPError)
                        and exc.code in (401, 403)):
                    raise RuntimeError(
                        f"VirusTotal rejected the API key (HTTP {exc.code}). "
                        f"Nothing after the first {idx:,} of {total:,} "
                        f"IOC(s) was checked.") from exc
                entry["threat_intel"] = {
                    "verdict": "error",
                    "source":  mode,
                    "error":   str(exc),
                    "positives": None, "total": None, "permalink": "",
                }
                stats["errors"] += 1
                if not stats["first_error"]:
                    stats["first_error"] = f"{value}: {exc}"

        self._cancel_fn = None
        if progress_fn and not stopped:
            # Not on a cancel: the bar jumped to 100% for a run that
            # stopped early (GEM5-27).
            progress_fn(total, total, "")
        return stats
