"""Persistence: what was installed or changed to run again after a reboot or logon.

One browsable list built from events EventHawk already parses (spec section 5,
fields verified on public sample logs, spec 2.4).  Each item has a mechanism,
a key, what runs, the account, first created / last changed / deleted times,
a status as of the end of the loaded logs, its evidence events, and review
hints with their reasons -- review priorities, not verdicts.

Statuses come from the ordered evidence (time, then record order): created;
created and deleted; deleted; modified (creation not in the logs); a
deletion followed by a creation starts a new item linked to the old one; a
driver load (Sysmon 6) is "loaded (observed)", never an installation.  The
logs show changes inside the period they cover: an item created before they
begin does not appear, and "deleted" means a deletion was logged.

Security 4700 (task enabled) and Sysmon 14 (registry rename) have no public
sample: handled from Microsoft's schema, tested on synthetic events only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from evtx_tool.core.evidence_ref import EvidenceRef, ref_for_persistence, ref_for_process
from evtx_tool.core.host_identity import iso_z

SYSMON = "microsoft-windows-sysmon"
SECURITY = "microsoft-windows-security-auditing"
SCM = "service control manager"
TASKSCHED = "microsoft-windows-taskscheduler"
WMI = "microsoft-windows-wmi-activity"
BITS = "microsoft-windows-bits-client"

MECHANISMS = ("services", "tasks", "accounts", "groups", "autostart", "wmi", "driver_services", "driver_loads",
              "startup", "bits")
LABELS = {"services": "Service", "tasks": "Scheduled task", "accounts": "Account", "groups": "Group membership",
          "autostart": "Autostart registry", "wmi": "WMI subscription", "driver_services": "Driver service",
          "driver_loads": "Driver load", "startup": "Startup folder", "bits": "BITS job"}

# Autostart registry locations (case-insensitive substrings of the key path).
AUTOSTART_KEYS = (
    "\\software\\microsoft\\windows\\currentversion\\run",            # Run, RunOnce, RunOnceEx, RunServices
    "\\software\\wow6432node\\microsoft\\windows\\currentversion\\run",
    "\\microsoft\\windows\\currentversion\\policies\\explorer\\run",
    "\\software\\microsoft\\windows nt\\currentversion\\winlogon\\",
    "\\software\\microsoft\\windows nt\\currentversion\\image file execution options\\",
    "\\software\\microsoft\\windows nt\\currentversion\\windows\\appinit_dlls",
    "\\software\\microsoft\\command processor\\autorun",
    "\\environment\\userinitmprlogonscript",
)
# CurrentControlSet, or the ControlSet00N it points to (kernel names, Security
# 4657 and some Sysmon records: 3 of 227 service values in the public samples).
SERVICE_VALUE = re.compile(
    r"\\(?:currentcontrolset|controlset\d{3})\\services\\([^\\]+)\\(imagepath|parameters\\servicedll)$", re.I)
# The service's own key (Sysmon 12 DeleteKey): deleting it removes the service
# (Gemini audit 4, GEM4-70).  Its subkeys (Enum, Security) are not the service.
SERVICE_KEY = re.compile(r"\\(?:currentcontrolset|controlset\d{3})\\services\\([^\\]+)$", re.I)
STARTUP_DIR = "\\start menu\\programs\\startup\\"

_IDS = {
    SCM: {7045, 7040},
    SECURITY: {4697, 4698, 4699, 4700, 4701, 4702, 4720, 4722, 4724, 4725, 4726, 4738, 4728, 4729, 4732, 4733, 4756, 4757,
               4657},
    TASKSCHED: {106, 140, 141},
    WMI: {5861},
    SYSMON: {6, 11, 12, 13, 14, 19, 20, 21, 23, 26},
    BITS: {3, 4, 5, 59, 60, 61, 16403},
}
# System 7045 writes the type as text in the system's display language
# (audit 2.0j J-2: French "pilote en mode noyau" was read as a service).
_DRIVER_TYPES = ("driver", "kernel", "file system", "adapter", "recognizer", "pilote", "treiber", "controlador",
                 "stuurprogramma", "sterownik", "ovladač", "drivrutin", "sürücü", "illesztőprogram", "ohjain",
                 "драйвер", "ドライバー", "驱动程序", "驅動程式", "드라이버")
_SERVICE_TYPES = ("service", "process", "dienst", "servicio", "serviço", "servizio", "usługa", "služba",
                  "tjänst", "tjeneste", "hizmet", "szolgáltatás", "palvelu", "служба", "サービス", "服务",
                  "服務", "서비스")


def _is_driver(typ: str) -> bool:
    """A kernel / file-system driver (SERVICE_KERNEL_DRIVER 0x1, FILE_SYSTEM
    0x2, ADAPTER 0x4, RECOGNIZER 0x8), not a Win32 service (0x10, 0x20, 0x50,
    0x60 ...).  Numbers by value: a substring test read 0x10 / 0x20 as 0x1 /
    0x2 (audit 2.0i I-02)."""
    t = (typ or "").strip().lower()
    if not t:
        return False
    try:
        v = int(t, 16) if t.startswith("0x") else int(t)
    except ValueError:
        return any(x in t for x in _DRIVER_TYPES)
    return bool(v & 0x0F) and not v & 0xF0


def logged_types(item) -> list:
    """The ServiceType values the item's install events (7045 / 4697) logged,
    as logged; "" = an install event that logged none (Codex 2.0j J-01)."""
    return sorted({_s(x.ev.get("event_data"), "ServiceType").strip() for x in item.evidence
                   if _eid(x.ev) in (7045, 4697)})


def _type_unrecognised(typ: str) -> bool:
    """A type text that names neither a driver nor a service in the
    languages known here: listed as a service, and the item says so."""
    t = (typ or "").strip().lower()
    if not t:
        return False
    try:
        int(t, 16) if t.startswith("0x") else int(t)
        return False
    except ValueError:
        return not any(x in t for x in _DRIVER_TYPES + _SERVICE_TYPES)


def _prov(ev):
    return str(ev.get("provider") or "").strip().lower()


def _eid(ev):
    try:
        return int(ev.get("event_id"))
    except (TypeError, ValueError):
        return None


def _get(ed, name):
    if not isinstance(ed, dict):
        return None
    if name in ed:
        return ed[name]
    low = name.lower()
    for k, v in ed.items():
        if str(k).lower() == low:
            return v
    return None


def _s(ed, name) -> str:
    v = _get(ed, name)
    return "" if v is None else str(v)


def _autostart(path: str) -> bool:
    p = path.lower()
    return any(k in p for k in AUTOSTART_KEYS) or bool(SERVICE_VALUE.search(p))


def relevant(ev) -> bool:
    p, e = _prov(ev), _eid(ev)
    if e not in _IDS.get(p, ()):
        return False
    if p == SYSMON and e in (11, 23, 26):
        return STARTUP_DIR in _s(ev.get("event_data"), "TargetFilename").lower()
    if p == SYSMON and e in (12, 13, 14):
        ed = ev.get("event_data")
        return _autostart(_s(ed, "TargetObject")) or (
            e == 12 and "delete" in _s(ed, "EventType").lower() and bool(SERVICE_KEY.search(_s(ed, "TargetObject"))))
    if p == SECURITY and e == 4657:
        # The value path, not the key alone: AppInit_DLLs, AutoRun,
        # UserInitMprLogonScript and a service's ImagePath are values.
        ed = ev.get("event_data")
        return _autostart(_s(ed, "ObjectName") + "\\" + _s(ed, "ObjectValueName")) or \
            _autostart(_s(ed, "ObjectName") + "\\")
    return True


def _sql_ids(prov, ids):
    return f"(lower(provider) = '{prov}' AND event_id IN ({', '.join(str(i) for i in sorted(ids))}))"


def _like(field_name, pats):
    return _like_expr(f"lower(json_extract_string(event_data_json, '$.{field_name}'))", pats)


def _like_expr(expr, pats):
    return "(" + " OR ".join(f"{expr} LIKE '%{p}%'" for p in pats) + ")"


# ControlSet001 .. ControlSet999 as SERVICE_VALUE reads them: "controlset00%"
# missed ControlSet010 and higher in Juggernaut only (C-1).  A pre-filter:
# relevant() re-checks every row.
_REG_PATS = [k.replace("\\", "\\") for k in AUTOSTART_KEYS] + ["\\currentcontrolset\\services\\",
                                                                "\\controlset%\\services\\"]
# Security 4657: the key path, a backslash, the value name -- as relevant()
# reads it (Juggernaut missed the Winlogon key: the pattern's trailing
# backslash needs the value after it).
_OBJ_PATH = ("lower(coalesce(json_extract_string(event_data_json, '$.ObjectName'), '') || '\\' || "
             "coalesce(json_extract_string(event_data_json, '$.ObjectValueName'), ''))")
RELEVANT_SQL = " OR ".join([
    _sql_ids(SCM, _IDS[SCM]), _sql_ids(SECURITY, _IDS[SECURITY] - {4657}), _sql_ids(TASKSCHED, _IDS[TASKSCHED]),
    _sql_ids(WMI, _IDS[WMI]), _sql_ids(BITS, _IDS[BITS]), _sql_ids(SYSMON, {6, 19, 20, 21}),
    f"({_sql_ids(SYSMON, {11, 23, 26})} AND {_like('TargetFilename', [STARTUP_DIR])})",
    f"({_sql_ids(SYSMON, {12, 13, 14})} AND {_like('TargetObject', _REG_PATS)})",
    f"({_sql_ids(SECURITY, {4657})} AND {_like_expr(_OBJ_PATH, _REG_PATS)})",
])


@dataclass
class Evidence:
    ev: dict
    ts: str
    action: str           # created | modified | deleted | loaded


@dataclass
class Item:
    ref: EvidenceRef
    host: str
    mechanism: str
    name: str
    runs: str = ""
    account: str = ""
    first_created: str | None = None
    last_changed: str | None = None
    deleted: str | None = None
    status: str = ""
    hints: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    actor: EvidenceRef | None = None
    recreated_from: EvidenceRef | None = None
    # The Computer value as recorded (first evidence event), for display and
    # export: the folded key above was shown, so its quoting differed from the
    # grid and every other export (Claude audit 4, L4-06).
    host_shown: str = ""
    # First and last observed load (driver loads): such an item has no
    # creation or change time, read "Unavailable" with no time and sorted
    # first (Claude audit 4, L4-07).
    loaded_first: str | None = None
    loaded_last: str | None = None
    runs_history: list = field(default_factory=list)  # [(time, command)] each time the logged command changed


@dataclass
class PersistenceResult:
    items: list
    coverage: dict = field(default_factory=dict)       # mechanism -> coverage.Need (when coverage given)
    unread: int = 0                                    # relevant events that could not be read


def _task_runs(xml: str) -> str:
    cmd = re.findall(r"<Command>(.*?)</Command>", xml or "", re.S | re.I)
    args = re.findall(r"<Arguments>(.*?)</Arguments>", xml or "", re.S | re.I)
    return " ".join(x.strip() for x in (cmd[:1] + args[:1]))


def _host(ev, index=None) -> str:
    from evtx_tool.analysis.process_index import host_of
    return host_of(ev, index)


def _classify(ev):
    """(mechanism, key tuple, display name, action, runs, account, actor guid) or None."""
    p, e, ed = _prov(ev), _eid(ev), ev.get("event_data")
    if not isinstance(ed, dict):
        return None
    if p == SCM and e == 7045 or p == SECURITY and e == 4697:
        name = _s(ed, "ServiceName")
        typ = _s(ed, "ServiceType").lower()
        mech = "driver_services" if _is_driver(typ) else "services"
        runs = _s(ed, "ImagePath") or _s(ed, "ServiceFileName")
        acct = _s(ed, "AccountName") or _s(ed, "ServiceAccount") or _s(ed, "SubjectUserName")
        return mech, (name.lower(),), name, "created", runs, acct, None
    if p == SCM and e == 7040:
        name = _s(ed, "param1") or _s(ed, "param4")
        return "services", (name.lower(),), name, "modified", "", "", None
    if p == SECURITY and 4698 <= e <= 4702:
        name = _s(ed, "TaskName")
        act = {4698: "created", 4699: "deleted"}.get(e, "modified")
        return ("tasks", (name.lower(),), name, act, _task_runs(_s(ed, "TaskContent") or _s(ed, "TaskContentNew")),
                _s(ed, "SubjectUserName"), None)
    if p == TASKSCHED:
        name = _s(ed, "TaskName")
        act = {106: "created", 141: "deleted"}.get(e, "modified")
        return "tasks", (name.lower(),), name, act, "", _s(ed, "UserContext") or _s(ed, "UserName"), None
    # 4725 (disabled) is a change, as 4722 / 4738: unread, a created-then-disabled
    # account read "created" and one only disabled was not listed (GEM4-71).
    if p == SECURITY and e in (4720, 4722, 4724, 4725, 4726, 4738):
        name = f"{_s(ed, 'TargetDomainName')}\\{_s(ed, 'TargetUserName')}".strip("\\")
        # "-" (or "S-1-0-0") is no SID: two accounts logged with it were one
        # item named for the first (Claude audit 4, L4-04).
        _sid = _s(ed, "TargetSid").upper()
        key = (_sid if _sid not in ("", "-", "S-1-0-0") else name.lower(),)
        # 4726: the account was deleted (Claude audit 4, L4-02: not read, so a
        # created-then-deleted account read "created").
        act = {4720: "created", 4726: "deleted"}.get(e, "modified")
        return "accounts", key, name, act, "", _s(ed, "SubjectUserName"), None
    if p == SECURITY and e in (4728, 4729, 4732, 4733, 4756, 4757):
        member = _s(ed, "MemberName") if _s(ed, "MemberName") not in ("", "-") else _s(ed, "MemberSid")
        name = f"{member} → {_s(ed, 'TargetUserName')}"
        key = (_s(ed, "TargetSid").upper(), _s(ed, "MemberSid").upper())
        return ("groups", key, name, "created" if e in (4728, 4732, 4756) else "deleted", "",
                _s(ed, "SubjectUserName"), None)
    if p == SECURITY and e == 4657:
        path = f"{_s(ed, 'ObjectName')}\\{_s(ed, 'ObjectValueName')}"
        op = _s(ed, "OperationType")
        act = {"%%1904": "created", "%%1906": "deleted"}.get(op, "modified")
        m = SERVICE_VALUE.search(path.lower())
        if m:
            return "services", (m.group(1),), m.group(1), act, _s(ed, "NewValue"), _s(ed, "SubjectUserName"), None
        return "autostart", (path.lower(),), path, act, _s(ed, "NewValue"), _s(ed, "SubjectUserName"), None
    if p == SYSMON and e in (12, 13, 14):
        path = _s(ed, "TargetObject")
        et = _s(ed, "EventType").lower()
        act = "deleted" if "delete" in et else ("created" if "create" in et else "modified")
        m = SERVICE_VALUE.search(path.lower())
        if m:
            # A deleted ImagePath / ServiceDll is a deletion, as 4657 records it
            # (GEM4-70: it read "modified"); a value set is a modification.
            return ("services", (m.group(1),), m.group(1), "deleted" if act == "deleted" else "modified",
                    _s(ed, "Details"), _s(ed, "User"), _s(ed, "ProcessGuid"))
        k = SERVICE_KEY.search(path.lower())
        if k and act == "deleted":
            return "services", (k.group(1),), k.group(1), "deleted", "", _s(ed, "User"), _s(ed, "ProcessGuid")
        return "autostart", (path.lower(),), path, act, _s(ed, "Details"), _s(ed, "User"), _s(ed, "ProcessGuid")
    if p == SYSMON and e in (11, 23, 26):
        path = _s(ed, "TargetFilename")
        return ("startup", (path.lower(),), path, "created" if e == 11 else "deleted", path, _s(ed, "User"),
                _s(ed, "ProcessGuid"))
    if p == SYSMON and e == 6:
        path = _s(ed, "ImageLoaded")
        return "driver_loads", (path.lower(), _s(ed, "Hashes")), path, "loaded", path, "", None
    if p == SYSMON and e in (19, 20, 21):
        ns = _s(ed, "EventNamespace")
        act = "deleted" if _s(ed, "Operation").lower().startswith("delet") else "created"
        if e == 19:
            return ("wmi", (ns.lower(), "filter", _s(ed, "Name").lower()), f"filter {_s(ed, 'Name')} ({ns})", act,
                    _s(ed, "Query"), _s(ed, "User"), None)
        if e == 20:
            return ("wmi", (ns.lower(), "consumer", _s(ed, "Name").lower()), f"consumer {_s(ed, 'Name')} ({ns})",
                    act, _s(ed, "Destination"), _s(ed, "User"), None)
        return ("wmi", ("binding", _s(ed, "Consumer").lower(), _s(ed, "Filter").lower()),
                f"binding {_s(ed, 'Consumer')} → {_s(ed, 'Filter')}", act, "", _s(ed, "User"), None)
    if p == WMI and e == 5861:
        op = ed.get("Operation_ESStoConsumerBinding") if isinstance(ed.get("Operation_ESStoConsumerBinding"),
                                                                       dict) else ed
        ns, cons = _s(op, "Namespace"), _s(op, "CONSUMER")
        return ("wmi", ("binding-5861", ns.lower(), cons.lower()), f"binding (5861) {cons} ({ns})", "created",
                _s(op, "PossibleCause"), "", None)
    if p == BITS:
        # Older BITS 3 records (27 in the public samples) carry the job title,
        # id and owner as unnamed string / string2 / string3.
        jid = _s(ed, "jobId") or _s(ed, "Id") or (_s(ed, "string2") if e == 3 else "")
        title = _s(ed, "jobTitle") or _s(ed, "name") or (_s(ed, "string") if e == 3 else "")
        act = {3: "created", 5: "deleted"}.get(e, "modified")
        runs = _s(ed, "processPath") or _s(ed, "url") or _s(ed, "RemoteName")
        owner = _s(ed, "jobOwner") or _s(ed, "User") or (_s(ed, "string3") if e == 3 else "")
        return "bits", (jid.lower(),), f"{title} {jid}".strip(), act, runs, owner, None
    return None


_WRITABLE = ("\\users\\", "\\appdata\\", "\\temp\\", "\\programdata\\", "\\users\\public\\", "\\windows\\temp\\")
_LOLBINS = ("rundll32", "regsvr32", "mshta", "wscript", "cscript", "certutil", "bitsadmin", "msiexec /q")


def _hints(item: Item, sessions) -> list:
    out = []
    runs = (item.runs or "").lower()
    w = next((p for p in _WRITABLE if p in runs), None)
    if w:
        out.append(f"runs from a user-writable folder ({w.strip(chr(92))})")
    lol = next((b for b in _LOLBINS if b in runs), None)
    if lol:
        out.append(f"what runs uses a script host or system binary often misused ({lol})")
    # cmd.exe (or %COMSPEC%) itself, then a /c or /k switch: "cmd" and "/c"
    # anywhere matched "\Cmdtool\x.exe /config" (Claude audit 4, L4-05).
    if re.search(r'(?:^|[\\/\s"])(?:cmd(?:\.exe)?|%comspec%)"?\s+(?:/[a-z]\S*\s+)*/[ck]\b', runs):
        out.append("what runs is a cmd /c or /k command")
    if "powershell" in runs or "pwsh" in runs:
        try:
            from evtx_tool.analysis.ps_extractor.event_parsers import decode_encoded_command
            dec = decode_encoded_command(item.runs)
        except Exception:                                   # noqa: BLE001
            dec = None
        if dec:
            out.append(f"PowerShell with an encoded command; decoded: {dec[:300]}")
    if sessions and item.first_created:
        from evtx_tool.analysis.logon_sessions import session_for
        for e in item.evidence:
            lid = _s(e.ev.get("event_data"), "SubjectLogonId")
            if not lid or e.action != "created":
                continue
            s = session_for(sessions, e.ev.get("computer") or "", lid, e.ts)
            if s and str(s.get("logon_type")) in ("3", "10"):
                kind = "network" if str(s.get("logon_type")) == "3" else "remote interactive"
                out.append(f"created in a {kind} logon session (logon type {s.get('logon_type')}) by "
                           f"{s.get('user') or 'an account'}")
                break
    return out


def build(events, index=None, sessions=None, coverage=None, identity=None) -> PersistenceResult:
    """Persistence items from *events* (any events; the relevant ones are used).

    Hosts are host identity's machines (*index*'s host map, else one built from
    the events with *identity* -- the window's, which knows renames): keyed on
    the raw Computer, "WS1" and "WS1.corp.example" were two hosts, and a service
    created under one name and changed under the other read "creation not in
    the logs" (Claude audit 4, L4-01)."""
    from evtx_tool.core.record_identity import collapse_copies
    evs = [e for e in events if relevant(e)]
    evs, _c = collapse_copies(evs)
    if index is None or getattr(index, "hostmap", None) is None:
        from types import SimpleNamespace
        from evtx_tool.analysis.process_index import HostMap
        index = SimpleNamespace(hostmap=HostMap(((e.get("computer"), e.get("source_file")) for e in evs),
                                                identity=identity))
    evs.sort(key=lambda e: (iso_z(e.get("timestamp")), int(e.get("record_id") or 0)))
    groups: dict = {}
    unread = 0
    for e in evs:
        try:
            c = _classify(e)
        except Exception:                                   # noqa: BLE001
            c = None
        if c is None or not any(c[1]):
            unread += 1
            continue
        mech, key, name, act, runs, acct, guid = c
        h = _host(e, index)
        groups.setdefault((h, mech, key), []).append((e, iso_z(e.get("timestamp")), name, act, runs, acct, guid))
    items = []
    for (h, mech, key), lst in groups.items():
        segs, cur = [], []
        for x in lst:
            # After a logged deletion, a creation -- or a value set again (Sysmon
            # 13 SetValue reads "modified") -- is the item back: a new item, so
            # the old one's "deleted" does not stand for something in place (A-1).
            if x[3] in ("created", "modified") and any(y[3] == "deleted" for y in cur):
                segs.append(cur)
                cur = []
            cur.append(x)
        segs.append(cur)
        prev_ref = None
        for i, seg in enumerate(segs):
            k = key if i == 0 else key + (f"recreated {seg[0][1]}",)
            it = Item(ref_for_persistence(h, mech, k), h, mech, seg[0][2], recreated_from=prev_ref)
            it.host_shown = str(seg[0][0].get("computer") or "").strip() or h
            for e, ts, name, act, runs, acct, guid in seg:
                it.evidence.append(Evidence(e, ts, act))
                # What runs is the latest command a record states; every change is
                # kept, so a benign creation then a changed command shows the
                # change (FH-05).  A record without a command changes nothing.
                if runs:
                    if not it.runs_history or it.runs_history[-1][1] != runs:
                        it.runs_history.append((ts, runs))
                    it.runs = runs
                if acct and not it.account:
                    it.account = acct
                if guid and it.actor is None:
                    it.actor = ref_for_process(h, guid=guid)
                if act == "created" and it.first_created is None:
                    it.first_created = ts
                if act in ("created", "modified"):
                    it.last_changed = ts
                if act == "deleted":
                    it.deleted = ts
                if act == "loaded":
                    it.loaded_first = it.loaded_first or ts
                    it.loaded_last = ts
            acts = [ev_.action for ev_ in it.evidence]
            if "loaded" in acts:
                it.status = "loaded (observed)"
            elif "created" in acts and "deleted" in acts:
                it.status = "created and deleted"
            elif "created" in acts:
                it.status = "created"
            elif "deleted" in acts:
                it.status = "deleted"
            elif i > 0:
                it.status = "set again after the logged deletion"
            else:
                it.status = "modified (creation not in the logs)"
            it.hints = _hints(it, sessions)
            if it.mechanism == "services":
                types = logged_types(it)
                odd = [t for t in types if _type_unrecognised(t)]
                if odd:
                    it.hints.append(f"the logged service type ({', '.join(odd)}) is not one EventHawk "
                                    "recognises: listed as a service, it may be a driver")
                if "" in types:
                    it.hints.append("no service type logged: listed as a service, it may be a driver")
            latest = it.runs
            for _t, older in it.runs_history[:-1]:
                it.runs = older
                for h_ in _hints(it, sessions):
                    if h_ not in it.hints:
                        it.hints.append(f"earlier command: {h_}")
            it.runs = latest
            items.append(it)
            prev_ref = it.ref
    # One service, two names (A-7): 7045 / 7040 name the display name, 4697 and
    # Sysmon the service key, so one service can be two items.  Not merged (the
    # logs do not prove it); each says which other item states the same command.
    by_cmd: dict = {}
    for it in items:
        if it.mechanism == "services" and it.runs.strip():
            by_cmd.setdefault((it.host, it.runs.strip().lower()), []).append(it)
    for same in by_cmd.values():
        names = sorted({x.name for x in same}, key=str.lower)
        if len({n.lower() for n in names}) > 1:
            for it in same:
                others = [n for n in names if n.lower() != it.name.lower()]
                it.hints.append("the same command is logged for the service named " + ", ".join(
                    repr(n) for n in others) + " (System 7045 names the display name, Security 4697 and Sysmon the "
                    "service key): possibly the same service")
    items.sort(key=lambda i: (i.first_created or i.last_changed or i.deleted or i.loaded_first or "",
                              i.mechanism, i.name))
    cov = {}
    if coverage is not None:
        from evtx_tool.analysis.coverage import need
        cov = {m: need(coverage, "persistence", m) for m in MECHANISMS}
    return PersistenceResult(items, cov, unread)


# ── case notes: resolving and rendering persistence references ───────────────

def _resolve(ref, ctx):
    from evtx_tool.core.evidence_ref import Resolved
    res = ctx.extra.get("persistence") if ctx is not None else None
    if res is None:
        return Resolved("unresolved")
    hit = [i for i in res.items if i.ref == ref]
    if not hit:                      # saved with other logs loaded: the host named otherwise (A-2)
        from evtx_tool.analysis.process_index import hosts_compatible
        hit = [i for i in res.items if i.ref.key[1:] == ref.key[1:] and hosts_compatible(ref.key[0], i.ref.key[0])]
        if len(hit) > 1:
            return Resolved("ambiguous", None, hit)
    return Resolved("loaded", hit[0], hit) if hit else Resolved("not-loaded")


def _render(note, resolved, ctx):
    it = getattr(resolved, "obj", None) if resolved is not None and resolved.state == "loaded" else None
    if it is None:
        return [("State", "not in the loaded logs or the Persistence view was not open; snapshot shown above")]
    return [("Status", it.status), ("What runs", it.runs or "Unavailable"),
            ("Earlier commands", " | ".join(r for _t, r in it.runs_history[:-1]) or "none logged"),
            ("Account", it.account or "Unavailable"),
            ("First created (UTC)", it.first_created or "Unavailable (creation not in the logs)"),
            ("Last changed (UTC)", it.last_changed or ""), ("Deleted (UTC)", it.deleted or ""),
            ("Hints", " | ".join(it.hints) or "none"), ("Evidence events", str(len(it.evidence)))]


def _register():
    from evtx_tool.core.evidence_ref import register_resolver
    from evtx_tool.output.case_sections import register
    register_resolver("persistence", _resolve)
    register("persistence", _render)


_register()
