"""
IOC Extractor — extract Indicators of Compromise from parsed Windows events.

Extracts: IPv4/IPv6, MD5/SHA1/SHA256, domains, users, computers, processes,
command lines, file paths, registry keys, URLs, named pipes, services,
scheduled tasks, network shares, loaded DLLs.

Each IOC is returned as an IOCEntry dict with context:
    value, count, first_seen, last_seen, event_ids, users,
    computers, sources, score, score_reasons, threat_intel

Scoring (0-100) is NOT performed here — call ioc_scorer.score_ioc() after
extraction (done by analysis_worker_proc after extract_iocs returns).
"""

from __future__ import annotations

import os
import re

# ── Compiled regex patterns ──────────────────────────────────────────────────

_RE_IPv4 = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
_RE_IPv6 = re.compile(
    r'\b(?:'
    r'(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,7}:'
    r'|:(?::[0-9a-fA-F]{1,4}){1,7}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}'
    r'|::(?:ffff(?::0{1,4})?:)?(?:25[0-5]|2[0-4]\d|[01]?\d\d?)'
      r'(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}'
    r')\b'
)
_RE_IPV6_CAND = re.compile(r"[0-9A-Fa-f:.%]{2,}")


def _ipv6_values(text: str) -> list:
    """Every IPv6 address in *text*, checked by the standard library.

    The regex alone cut "fe80::1" to "fe80::" and missed "::1" and
    "::ffff:192.0.2.10" (Gemini audit 7-07)."""
    import ipaddress
    out = []
    for tok in _RE_IPV6_CAND.findall(text or ""):
        if tok.count(":") < 2:
            continue
        tok = tok.strip(".").split("%", 1)[0]       # zone index ("%eth0") is not part of it
        try:
            _v6 = ipaddress.IPv6Address(tok)    # validate only: keep it as the log wrote it
        except ValueError:
            continue
        if _v6.ipv4_mapped is not None and _clean_ip(str(_v6.ipv4_mapped)) is None:
            # "::ffff:a.b.c.d" stays as the log wrote it (Gemini 7-07), but not
            # when its IPv4 address is noise the IPv4 list drops (loopback,
            # 0.x): ::ffff:127.0.0.1 was an IPv6 IOC (Gemini audit 4, GEM4-103).
            continue
        out.append(tok.lower())
    return out


_RE_SHA256 = re.compile(r'\b[0-9a-fA-F]{64}\b')
_RE_SHA1   = re.compile(r'\b[0-9a-fA-F]{40}\b')
_RE_MD5    = re.compile(r'\b[0-9a-fA-F]{32}\b')
_RE_HEX32_QUICK = re.compile(r'[0-9a-fA-F]{32}')

# Expanded TLD list (50+)
_TLD_LIST = (
    "com|net|org|io|gov|edu|co|uk|de|fr|ru|cn|top|xyz|info|biz|us|ca|au|jp"
    "|tk|ml|ga|cf|gq|pw|cc|su|ro|bg|ua|kz|in|vn|id|ph|bd|pk|ng|ke|gh|ci"
    "|me|mobi|link|click|download|stream|work|gdn|racing|review|date|trade"
    "|accountant|science|party|faith|win|loan|bid|men|webcam|online|site"
    "|website|space|host|life|world|network|live|zone|press|uno|store|club"
    "|pro|fit|guru|black|adult|icu|cyou|monster|buzz|sbs|bar|lol|cfd"
    # TLDs the scorer calls suspicious were not extracted at all (GEM4-104).
    # Not "zip" / "mov": every "archive.zip" would become a domain.
    "|xxx|porn|hair|beauty|quest|bond|boats"
)
_RE_DOMAIN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+(?:' + _TLD_LIST + r')\b',
    re.IGNORECASE,
)

_RE_URL = re.compile(
    r'https?://[^\s"\'<>{}\[\]\\]{6,}',
    re.IGNORECASE,
)

# ── Noise filters ─────────────────────────────────────────────────────────────

_NOISE_IPS = frozenset({
    "0.0.0.0", "127.0.0.1", "255.255.255.255", "169.254.169.254",
    "::1", "-", "",
})
_NOISE_USERS = frozenset({
    "-", "", "n/a", "anonymous logon", "local service", "network service",
    "system", "window manager", "font driver host", "dwm-1", "dwm-2",
    "umfd-0", "umfd-1",
})
_NOISE_COMPUTERS = frozenset({"-", "", "n/a"})

# Noise filters for new IOC types
_NOISE_PIPES = frozenset({
    "\\srvsvc", "\\wkssvc", "\\lsass", "\\svcctl", "\\winreg",
    "\\epmapper", "\\spoolss", "\\netdfs", "\\atsvc", "\\tapsrv",
    "\\samr", "\\browser", "\\eventlog",
})
_NOISE_SHARES = frozenset({
    "ipc$", "admin$", "sysvol", "netlogon", "print$", "c$", "d$",
})

# Standard system paths (used for DLL and LOLBAS filtering)
_SYSTEM_PATHS = ("\\system32\\", "\\syswow64\\", "\\sysnative\\")

# ── Event ID sets ─────────────────────────────────────────────────────────────

_PROCESS_EIDS  = frozenset({1, 4688})
_FILE_EIDS     = frozenset({11, 15, 4663, 4656, 4660})
# Sysmon 12 (key created / deleted) and 14 (renamed) too: Registry read 13
# only (Claude audit 4, L5-19).
_REG_EIDS      = frozenset({12, 13, 14, 4656, 4657, 4660, 4663})
_NET_EIDS      = frozenset({3, 4624, 4625, 4648, 4776, 5140, 5145})
_URL_EIDS      = frozenset({4688, 1, 4104})          # cmdline + PS scriptblock
_SCRIPT_EIDS   = frozenset({4104})                   # PS script text: addresses too (L5-07)
_PIPE_EIDS     = frozenset({17, 18})                  # Sysmon named pipes
# 7045 (System) and 4697 (Security, "A service was installed"): 4697 alone
# gave nothing (Gemini audit GEM3-04).
_SERVICE_EIDS  = frozenset({7045, 4697})
_DNS_EID       = 22                                   # Sysmon DNS query (GEM3-03)
# Windows' own .com programs: "chcp.com" in a command line is a program, not
# an internet domain (Gemini audit GEM3-05).
_WINDOWS_COM_PROGRAMS = frozenset({
    "chcp.com", "command.com", "debug.com", "diskcomp.com", "diskcopy.com", "edit.com", "edlin.com",
    "exe2bin.com", "format.com", "graftabl.com", "kb16.com", "loadfix.com", "mode.com", "more.com",
    "tree.com", "win.com",
})
_TASK_EIDS     = frozenset({4698, 4699, 4700, 4702})
_SHARE_EIDS    = frozenset({5140, 5145})
_DLL_EIDS      = frozenset({7})                       # Sysmon ImageLoaded
_DEFENDER_EIDS = frozenset({1116, 1117, 1118, 1119})   # Defender detections (GEM4-41)


# ── Accumulator ───────────────────────────────────────────────────────────────

class _Accum:
    """Per-IOC-value context accumulator."""
    __slots__ = ("count", "first", "last", "eids", "record_ids", "record_keys",
                 "users", "computers", "sources")

    def __init__(self, ts: str, eid: int, record_id: int, user: str, computer: str, source,
                 keys: tuple = ()) -> None:
        self.count     = 1
        # (source_file, record_id) of every record behind this IOC.  Record
        # ids alone are NOT unique across logs -- each EVTX numbers its own --
        # so a pivot on bare ids pulled in unrelated events from every other
        # log loaded (measured: 290 of 308 events for one hash).
        self.record_keys: set[tuple] = set(keys)
        self.first     = ts
        self.last      = ts
        # "is not None": event ID 0 is a real ID (Codex audit-5b: 42 raw
        # EventID-0 records were missing from their IOCs' context).
        self.eids: set[int]       = {eid}       if eid is not None else set()
        self.record_ids: set[int] = {record_id} if record_id else set()
        # The record numbers of every copy too (a copy collapsed by its XML
        # EventRecordID can carry a different header number), as record_keys.
        self.record_ids.update(k[1] for k in keys if k[1])
        self.users: set[str]      = {user}      if user      else set()
        self.computers: set[str]  = {computer}  if computer  else set()
        self.sources: set[str]    = set()
        self._add_sources(source)

    def _add_sources(self, source) -> None:
        # *source* is one file name, or a tuple: the file plus every copy of
        # the log the same record was also found in (see extract_iocs).
        if isinstance(source, tuple):
            self.sources.update(s for s in source if s)
        elif source:
            self.sources.add(source)

    def update(self, ts: str, eid: int, record_id: int, user: str, computer: str, source,
               keys: tuple = ()) -> None:
        self.count += 1
        self.record_keys.update(keys)
        if ts:
            if not self.first or ts < self.first:
                self.first = ts
            if not self.last or ts > self.last:
                self.last = ts
        if eid is not None:
            self.eids.add(eid)
        if record_id:
            self.record_ids.add(record_id)
        self.record_ids.update(k[1] for k in keys if k[1])
        if user:
            self.users.add(user)
        if computer:
            self.computers.add(computer)
        self._add_sources(source)


def _accum(store: dict, key: str,
           ts: str, eid: int, record_id: int, user: str, computer: str, source,
           keys: tuple = ()) -> None:
    """Add or update an IOC value in the accumulator store."""
    key = key.strip()
    if not key:
        return
    if key in store:
        store[key].update(ts, eid, record_id, user, computer, source, keys)
    else:
        store[key] = _Accum(ts, eid, record_id, user, computer, source, keys)


def _iso6(ts):
    if not ts:
        return None
    from evtx_tool.core.host_identity import iso_z
    return iso_z(ts) or ts


def _to_entry(val: str, accum: _Accum) -> dict:
    """Convert an _Accum to a fully-structured IOCEntry dict."""
    return {
        "value":         val,
        "count":         accum.count,
        # One form in both modes, six fraction digits (Normal kept the log's 7
        # to 9, Juggernaut 6: Claude audit 4, L5-18).
        "first_seen":    _iso6(accum.first),
        "last_seen":     _iso6(accum.last),
        "event_ids":     sorted(accum.eids)[:20],
        # Every producer, no cap: the pivot is built from record_keys, and a
        # cap (50,000) silently cut a busy IOC's pivot short -- 88,945
        # producer events missing on the corpus (Codex audit-5 E5-14).
        "record_ids":    sorted(accum.record_ids),
        "record_keys":   [list(k) for k in sorted(accum.record_keys)],
        "users":         sorted(accum.users)[:10],
        "computers":     sorted(accum.computers)[:10],
        "sources":       sorted(accum.sources)[:5],
        "score":         0,
        "score_reasons": [],
        "threat_intel":  None,
    }


# ── Noise helpers ─────────────────────────────────────────────────────────────

def _in_longer_dotted(text: str, start: int, end: int, digits: bool) -> bool:
    """Whether text[start:end] is one piece of a longer dotted run: a "." and
    a digit (an address in "1.3.6.1.4.1") or a "." and a name character (a
    domain in "System.Net.WebClient") right before or after it (L5-09)."""
    ok = str.isdigit if digits else (lambda c: c.isalnum() or c == "_")
    after = end + 1 < len(text) and text[end] == "." and ok(text[end + 1])
    before = start >= 2 and text[start - 1] == "." and ok(text[start - 2])
    return after or (digits and before)


def _clean_ip(ip: str) -> str | None:
    ip = ip.strip()
    if ip in _NOISE_IPS or ip.startswith("0."):
        return None
    return ip


def _clean_user(user: str) -> str | None:
    u = user.strip()
    if not u or u.lower() in _NOISE_USERS or u.endswith("$"):
        return None
    return u


def _sysmon_user(ed: dict) -> str | None:
    """Sysmon's "DOMAIN/user" (backslash) as the bare name the Security fields give: it
    was never read, so Sysmon IOCs had no user (Gemini audit 4, GEM4-13)."""
    v = str(ed.get("User") or "").strip()
    return _clean_user(v.rsplit("\\", 1)[-1]) if v else None


def _get_user(ed: dict) -> str:
    """Return the first non-noise username found in event data."""
    for field in ("SubjectUserName", "TargetUserName", "UserName",
                  "AccountName", "SamAccountName"):
        val = ed.get(field, "")
        if val:
            u = _clean_user(str(val))
            if u:
                return u
    return _sysmon_user(ed) or ""


# ── Main extraction function ──────────────────────────────────────────────────

from evtx_tool.analysis.attack_mapping import provider_defines  # noqa: E402


def _ed_views(ed: dict, cap: int = 64) -> list:
    """*ed* as one dict per value of its repeated fields (lists): view i has
    item i of each list.  An event with no lists is one view, itself."""
    lists = {k: v for k, v in ed.items() if isinstance(v, list)}
    if not lists:
        return [ed]
    n = min(max(len(v) for v in lists.values()), cap)
    return [{k: (v[i] if i < len(v) else None) if k in lists else v for k, v in ed.items()}
            for i in range(n)]


def extract_iocs(events: list[dict], progress_fn: object = None) -> dict:
    """
    Scan all events and extract IOCs with full context.

    Parameters
    ----------
    events : list[dict]
        Parsed event dicts (from the EVTX parser).
    progress_fn : callable(int) or None
        Called with percentage 0-100 periodically.

    Returns
    -------
    dict with IOCEntry lists per type key, plus "summary" and "correlation" (empty).
    Each IOCEntry has: value, count, first_seen, last_seen, event_ids,
    users, computers, sources, score (0), score_reasons ([]), threat_intel (None).
    """
    # Accumulator dicts: {value: _Accum}
    st_ipv4:        dict[str, _Accum] = {}
    st_ipv6:        dict[str, _Accum] = {}
    st_md5:         dict[str, _Accum] = {}
    st_sha1:        dict[str, _Accum] = {}
    st_sha256:      dict[str, _Accum] = {}
    st_domains:     dict[str, _Accum] = {}
    st_users:       dict[str, _Accum] = {}
    st_computers:   dict[str, _Accum] = {}
    # User and computer names are case-insensitive in Windows: "ALICE" and
    # "alice" were two rows, splitting the count (Gemini audit 4, GEM4-102).
    # Keyed case-folded, shown in the first spelling seen.  Command lines are
    # NOT folded: their arguments (encoded payloads) are case-sensitive.
    from evtx_tool.core.filters import ci_lower as _ci_lower
    _canon: dict = {}
    st_processes:   dict[str, _Accum] = {}
    st_commandlines: dict[str, _Accum] = {}
    st_filepaths:   dict[str, _Accum] = {}
    st_registry:    dict[str, _Accum] = {}
    st_urls:        dict[str, _Accum] = {}
    st_named_pipes: dict[str, _Accum] = {}
    st_services:    dict[str, _Accum] = {}
    st_tasks:       dict[str, _Accum] = {}
    st_shares:      dict[str, _Accum] = {}
    st_dlls:        dict[str, _Accum] = {}

    # Count each physical record once.  With the same log loaded as several
    # copies, every occurrence count was multiplied (an IOC seen 165 times
    # reported as 660) and the count-sorted lists reordered.  The copies' file
    # names still go into `sources`, so provenance names every file.
    from evtx_tool.core.record_identity import collapse_copies
    events, _copies = collapse_copies(events)

    total           = len(events)
    report_interval = max(1, total // 20)
    last_pct        = -1

    for idx, ev in enumerate(events):
        if progress_fn and idx % report_interval == 0:
            pct = int(idx / total * 100) if total else 0
            if pct != last_pct:
                progress_fn(pct)
                last_pct = pct

        eid       = ev.get("event_id")      # None when absent; 0 is a real ID
        record_id = int(ev.get("record_id", 0) or 0)
        ev_ed     = ev.get("event_data", {}) or {}
        if not isinstance(ev_ed, dict):
            ev_ed = {"Data": ev_ed}
        if any(isinstance(v, dict) for v in ev_ed.values()):
            # Fields nested in <UserData> (1102 / 104 keep SubjectUserName in
            # <LogFileCleared>) read as the filters read them; the top-level
            # ones win a name clash (Gemini audit 4, GEM4-44).
            from evtx_tool.core.filters import _flatten_fields_into
            _flat: dict = {}
            _flatten_fields_into(ev_ed, _flat)
            ev_ed = {**_flat, **{k: v for k, v in ev_ed.items() if not isinstance(v, dict)}}
        ed        = _ed_views(ev_ed)[0]
        ts        = ev.get("timestamp", "") or ev.get("TimeCreated", "") or ""
        comp      = ev.get("computer", "") or ""
        src       = os.path.basename(
            ev.get("source_file", "") or ev.get("_source", "") or ""
        )
        _same = [ev, *_copies.get(id(ev), ())]
        if len(_same) > 1:
            src = (src,) + tuple(
                os.path.basename(c.get("source_file", "") or c.get("_source", "") or "")
                for c in _same[1:])
        # Exact (file, record) of this record and of each copy of it, as the
        # event table stores them, for the pivot.
        rkeys = tuple((str(c.get("source_file", "") or ""), int(c.get("record_id", 0) or 0))
                      for c in _same if c.get("record_id") not in (None, ""))
        user = _get_user(ed)

        # Short aliases for the hot path
        _seen_here: set = set()

        def _a(store: dict, key: str) -> None:
            # Once per event: a value found by two scans of the same record
            # (a structured field, then the full-text pass) counted twice
            # (Gemini audit 7-07).
            if store is st_users or store is st_computers:
                key = _canon.setdefault((id(store), _ci_lower(key)), key)
            k = (id(store), key)
            if k in _seen_here:
                return
            _seen_here.add(k)
            _accum(store, key, ts, eid, record_id, user, comp, src, rkeys)

        # A repeated <Data Name=...> is kept as a list (record_json): each
        # value is scanned on its own.  str(list) made IOCs such as
        # "['SYSTEM', 'attacker']" (Gemini audit 4 validation, VAL4-03).
        # _seen_here is per event, so a value is still counted once.
        # The Event-ID branches only from the provider that defines the ID:
        # an application's EID 1 / 7 / 17 / 4698 gave processes, DLLs, pipes
        # and tasks (Gemini audit 4 validation, VAL4-15).  Users, addresses
        # and hashes are read from any log.
        _defines = provider_defines(eid, ev.get("provider", "") or "")
        for ed in _ed_views(ev_ed):
            # ── Computer name ─────────────────────────────────────────────────
            # "N/A" passed as a computer: the noise list is lower case (GEM4-104).
            if comp and comp.strip().lower() not in _NOISE_COMPUTERS:
                _a(st_computers, comp)

            # ── User fields ───────────────────────────────────────────────────
            for ufield in ("SubjectUserName", "TargetUserName", "UserName",
                           "AccountName", "SamAccountName"):
                val = ed.get(ufield, "")
                if val:
                    u = _clean_user(str(val))
                    if u:
                        _a(st_users, u)
            _su = _sysmon_user(ed)                 # Sysmon "User" (GEM4-13)
            if _su:
                _a(st_users, _su)

            # ── IP address fields ─────────────────────────────────────────────
            # Firewall (5156 / 5158 SourceAddress, DestAddress), RdpCoreTS 131
            # ClientIP ("ip:port") and RemoteConnectionManager 1149 Param3 were
            # not read (Claude audit 4, L5-07).
            _ipfields = ("IpAddress", "SourceNetworkAddress", "CallerIPAddress",
                         "RemoteAddress", "WorkstationName", "DestinationIp",
                         "SourceIp", "ClientAddress", "SourceAddress", "DestAddress", "ClientIP")
            if eid == 1149 and "remoteconnectionmanager" in str(ev.get("provider") or "").lower():
                _ipfields = _ipfields + ("Param3",)
            for ipfield in _ipfields:
                val = str(ed.get(ipfield, "") or "")
                if val:
                    for ip in _RE_IPv4.findall(val):
                        c = _clean_ip(ip)
                        if c:
                            _a(st_ipv4, c)
                    for ip in _ipv6_values(val):
                        _a(st_ipv6, ip)

            # ── Process / command-line ────────────────────────────────────────
            if _defines and eid in _PROCESS_EIDS:
                for cmdfield in ("CommandLine", "ProcessCommandLine"):
                    cmd = ed.get(cmdfield, "")
                    if cmd:
                        # Whole: cut to 500 characters, the part after the cut
                        # was never scored (an -EncodedCommand there scored 0)
                        # (Gemini audit 7-07).
                        _a(st_commandlines, str(cmd))
                for imgfield in ("Image", "NewProcessName", "ApplicationPath"):
                    img = ed.get(imgfield, "")
                    if img:
                        _a(st_processes, str(img))

            # ── File paths ────────────────────────────────────────────────────
            if _defines and eid in _FILE_EIDS:
                for ffield in ("TargetFilename", "ObjectName", "FileName"):
                    val = ed.get(ffield, "")
                    # A 4656 / 4663 on a registry key names the key, not a
                    # path: it was listed under Paths too (L5-19).
                    if ffield == "ObjectName" and (str(ed.get("ObjectType") or "").strip().lower() == "key"
                                                   or str(val).upper().startswith("\\REGISTRY\\")):
                        continue
                    if val and ("\\" in str(val) or "/" in str(val)):
                        _a(st_filepaths, str(val))

            # ── Registry ──────────────────────────────────────────────────────
            if _defines and eid in _REG_EIDS:
                for rfield in ("ObjectName", "KeyPath", "TargetObject", "NewName"):
                    val = ed.get(rfield, "")
                    if val:
                        vs = str(val)
                        # Any \REGISTRY\ key (\REGISTRY\MACHINE\SAM was not
                        # Registry), or a key object of a 4656 / 4663 (L5-19).
                        if "HKEY" in vs.upper() or "\\SOFTWARE\\" in vs.upper() \
                                or "\\SYSTEM\\" in vs.upper() or vs.upper().startswith("\\REGISTRY\\") \
                                or (rfield == "ObjectName"
                                    and str(ed.get("ObjectType") or "").strip().lower() == "key"):
                            _a(st_registry, vs)

            # ── Windows Defender detections (1116-1119) ─────────────────────
            # The detected file(s), the process and the user were not read:
            # 266 real detections gave no IOC (Gemini audit 4, GEM4-41).
            # Path is "file:_C:\..." (or "process:_", "containerfile:_"),
            # several separated by ";".  Defender's provider only.
            if eid in _DEFENDER_EIDS and "defender" in str(ev.get("provider") or "").lower():
                for part in str(ed.get("Path") or "").split(";"):
                    fp = part.strip()
                    if "_" in fp[:20] and fp.split("_", 1)[0].rstrip(":").isalpha():
                        fp = fp.split("_", 1)[1]
                    if fp and ("\\" in fp or "/" in fp):
                        _a(st_filepaths, fp)
                pn = str(ed.get("Process Name") or "").strip()
                if pn and pn.lower() != "unknown":
                    _a(st_processes, pn)
                du = str(ed.get("Detection User") or "").strip()
                if du:
                    u = _clean_user(du.rsplit("\\", 1)[-1])
                    if u:
                        _a(st_users, u)

            # ── Hash fields ───────────────────────────────────────────────────
            for hfield in ("Hashes", "Hash", "FileHash", "ImageHash", "MD5", "SHA256"):
                val = str(ed.get(hfield, "") or "")
                if not val or not _RE_HEX32_QUICK.search(val):
                    continue
                for part in val.replace(",", " ").split():
                    if "=" in part:
                        algo, part = part.split("=", 1)
                        # IMPHASH is a digest of the PE import table, not of the
                        # file: as an "MD5" it became a false file-hash IOC
                        # (Gemini audit 7-09).  Only file digests are kept.
                        if algo.strip().lower() not in ("md5", "sha1", "sha256"):
                            continue
                    found256 = _RE_SHA256.findall(part)
                    for h in found256:
                        _a(st_sha256, h.lower())
                    part_s1 = _RE_SHA256.sub("", part)
                    found1 = _RE_SHA1.findall(part_s1)
                    for h in found1:
                        _a(st_sha1, h.lower())
                    part_s2 = _RE_SHA1.sub("", part_s1)
                    sha256_pfx = {m[:32] for m in found256}
                    sha1_pfx   = {m[:32] for m in found1}
                    for m in _RE_MD5.findall(part_s2):
                        if m not in sha256_pfx and m not in sha1_pfx:
                            _a(st_md5, m.lower())

            # ── Full-text scan for IPs/domains in free-form fields ────────────
            # Addresses in the text are kept from any provider (an IP in a BITS
            # job is still an address); domains only from the defining one
            # (VAL4-15: a servicing log's EID 1 gave a domain).
            if eid in _NET_EIDS or eid in _PROCESS_EIDS or eid in _SCRIPT_EIDS:
                # Version fields hold four-part numbers, not addresses; a dotted
                # number inside a longer one is an OID / version fragment, and a
                # name that goes on as a longer dotted name is a .NET namespace
                # ("System.Net.WebClient"), not a domain (Claude audit 4, L5-09:
                # 12 of the 24 amber IPv4 rows were such fragments).
                # 2,000 characters a field / 4,000 in all hid an address after
                # 2,100 characters of a command line (L5-07): 64k a field now.
                text = " ".join(str(v)[:65536] for k, v in ed.items()
                                if v and "version" not in str(k).lower())[:262144]
                for m in _RE_IPv4.finditer(text):
                    if _in_longer_dotted(text, m.start(), m.end(), digits=True):
                        continue
                    c = _clean_ip(m.group(0))
                    if c:
                        _a(st_ipv4, c)
                # Script text gives addresses only: its dotted names are mostly
                # code ("event.id", "rect.top"), measured on the attack samples.
                for m in (() if eid in _SCRIPT_EIDS or not _defines else _RE_DOMAIN.finditer(text)):
                    dom = m.group(0)
                    # A file name in a path (after a backslash) or a Windows .com
                    # program is not a domain.
                    if (len(dom) > 4 and "." in dom and dom.lower() not in _WINDOWS_COM_PROGRAMS
                            and not (m.start() > 0 and text[m.start() - 1] == "\\")
                            and not _in_longer_dotted(text, m.start(), m.end(), digits=False)):
                        _a(st_domains, dom.lower())

            # ── DNS queries (Sysmon 22): the name asked, the addresses answered ─
            if eid == _DNS_EID and "sysmon" in (str(ev.get("provider") or "") + str(ev.get("channel") or "")).lower():
                q = str(ed.get("QueryName", "") or "").strip().rstrip(".")
                if "." in q and " " not in q:
                    _a(st_domains, q.lower())
                for part in str(ed.get("QueryResults", "") or "").split(";"):
                    part = part.strip()
                    if not part or part.lower().startswith("type:"):
                        continue
                    for ip in _RE_IPv4.findall(part):
                        c = _clean_ip(ip)
                        if c:
                            _a(st_ipv4, c)
                    if not part.lower().startswith("::ffff:"):
                        for ip in _ipv6_values(part):
                            _a(st_ipv6, ip)

            # ── BITS transfers (Bits-Client 59 / 60 / 61 "url") ──────────────
            # The guide lists BITS as a URL and domain source, but URLs came only
            # from command lines (Claude audit 4, L5-08: 77 distinct BITS URLs,
            # 2 extracted, from other events).
            if eid in (59, 60, 61) and "bits-client" in str(ev.get("provider") or "").lower():
                burl = str(ed.get("url", "") or "").strip()
                if re.match(r"(?i)^(https?|ftp)://", burl):
                    _a(st_urls, burl)
                    host = re.sub(r"(?i)^[a-z]+://", "", burl).split("/", 1)[0].split("@")[-1]
                    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
                    host = host.strip("[]").rstrip(".")
                    c = _clean_ip(host) if _RE_IPv4.fullmatch(host) else None
                    if c:
                        _a(st_ipv4, c)
                    elif "." in host and _RE_DOMAIN.fullmatch(host):
                        _a(st_domains, host.lower())

            # ── URLs ──────────────────────────────────────────────────────────
            if _defines and eid in _URL_EIDS:
                for ufield in ("CommandLine", "ProcessCommandLine", "ScriptBlockText",
                               "CommandName", "Parameters"):
                    val = ed.get(ufield, "")
                    if not val:
                        continue
                    for url in _RE_URL.findall(str(val)):
                        # Strip trailing punctuation that's unlikely part of URL
                        url = url.rstrip(".,;:)'\"")
                        if len(url) >= 10:
                            _a(st_urls, url)

            # ── Named pipes (Sysmon EID 17/18) ───────────────────────────────
            if _defines and eid in _PIPE_EIDS:
                pipe = ed.get("PipeName", "") or ed.get("pipeName", "")
                if pipe:
                    # By its last part: Sysmon writes "\Device\NamedPipe\lsass"
                    # and the noise list holds "\lsass" (Gemini audit 4, GEM4-45).
                    p = "\\" + str(pipe).lower().rstrip("\\").rsplit("\\", 1)[-1]
                    if p not in _NOISE_PIPES:
                        _a(st_named_pipes, str(pipe))

            # ── Services (EID 7045 — new service installed) ───────────────────
            if _defines and eid in _SERVICE_EIDS:
                svc_name = ed.get("ServiceName", "") or ed.get("serviceName", "")
                if svc_name:
                    _a(st_services, str(svc_name))
                # Also log the service binary path as a process (7045 ImagePath,
                # 4697 ServiceFileName)
                img = (ed.get("ImagePath", "") or ed.get("imagePath", "")
                       or ed.get("ServiceFileName", "") or ed.get("serviceFileName", ""))
                if img:
                    _a(st_processes, str(img))

            # ── Scheduled tasks (EID 4698/4699/4700/4702) ────────────────────
            if _defines and eid in _TASK_EIDS:
                task = ed.get("TaskName", "") or ed.get("taskName", "")
                if task:
                    _a(st_tasks, str(task))

            # ── Network shares (EID 5140/5145) ────────────────────────────────
            if _defines and eid in _SHARE_EIDS:
                share = ed.get("ShareName", "") or ed.get("shareName", "")
                # By its last part: 5140 / 5145 write "\\*\IPC$" (GEM4-45).
                if share and str(share).lower().rstrip("\\").rsplit("\\", 1)[-1] not in _NOISE_SHARES:
                    _a(st_shares, str(share))

            # ── DLLs (Sysmon EID 7 — ImageLoaded, non-system only) ───────────
            if _defines and eid in _DLL_EIDS:
                img = ed.get("ImageLoaded", "") or ed.get("imageLoaded", "")
                if img:
                    vs = str(img)
                    vl = vs.lower()
                    # Only include if .dll extension AND not a standard system DLL
                    if vl.endswith(".dll") and not any(sp in vl for sp in _SYSTEM_PATHS):
                        _a(st_dlls, vs)

    # ── Conversion: _Accum → IOCEntry, sort by value ─────────────────────────
    def _finalize(store: dict) -> list[dict]:
        return [_to_entry(v, a) for v, a in store.items()]

    result = {
        "ipv4":         _finalize(st_ipv4),
        "ipv6":         _finalize(st_ipv6),
        "md5":          _finalize(st_md5),
        "sha1":         _finalize(st_sha1),
        "sha256":       _finalize(st_sha256),
        "domains":      _finalize(st_domains),
        "users":        _finalize(st_users),
        "computers":    _finalize(st_computers),
        "processes":    _finalize(st_processes),
        "commandlines": _finalize(st_commandlines),
        "filepaths":    _finalize(st_filepaths),
        "registry":     _finalize(st_registry),
        "urls":         _finalize(st_urls),
        "named_pipes":  _finalize(st_named_pipes),
        "services":     _finalize(st_services),
        "tasks":        _finalize(st_tasks),
        "shares":       _finalize(st_shares),
        "dlls":         _finalize(st_dlls),
        "correlation":  {},   # populated by ioc_correlation.correlate_iocs() later
    }

    # Summary: count of entries per type
    result["summary"] = {
        k: len(v) for k, v in result.items()
        if k not in ("summary", "correlation")
    }

    if progress_fn:
        progress_fn(100)

    return result
