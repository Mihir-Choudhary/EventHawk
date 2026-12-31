"""System activity per computer: on, screen on/off, sleep, hibernate, shut down, locked.

User request (2026-11-07): a tool like Logon Sessions / WiFi / Remote sessions
that shows "the system was on from this time to this time, then in sleep from
this time to this time, shut down from this time to this time", and the
screen, lock and idle activity in between.

Evidence (research 2026-11-07; codes checked by rendering the test logs'
events with Windows' own message tables, Get-WinEvent):

  power on / off   Kernel-General 12 (StartTime) / 13 (StopTime), EventLog
                   6005/6006, Security 4608/4609/1100, Kernel-Power 109 (action),
                   User32 1074 (who/what started a shutdown or restart);
                   unexpected: Kernel-Power 41, EventLog 6008 (Windows' own text
                   of when).  Restarts are paired by host_power.HostPower, the
                   same analysis the WiFi / Remote Assistance downtime uses.
  sleep/hibernate  Power-Troubleshooter 1: exact SleepTime and WakeTime, target
                   power state (SYSTEM_POWER_STATE: 2-4 = S1-S3 sleep, 5 =
                   hibernate) and wake source.  A zero-length one with wake
                   source "S4 Doze to Hibernate" marks a sleep turning into
                   hibernation.  Kernel-Power 42 = going to sleep (reason, target).
                   Kernel-Power 107 ("resumed") is written with the clock as it
                   was BEFORE the sleep (one test-log sleep from 14:03 to 14:18
                   has its 107 at 14:03:09): its time is never used as the wake.
  screen           Kernel-Power 566 (Windows 10 2004+ / 11): "the system session
                   has transitioned", with the previous session's length in
                   microseconds.  Session type 0 = screen on, 1 = screen off,
                   3 = sleep.  Windows does not name the types; the meaning is
                   inferred from the test logs (ruling R32): every 1->3 / 0->3
                   coincides with a sleep start (46/46), every 3->x with a
                   Power-Troubleshooter wake (47/47), the first session after a
                   start is type 0 and lasts from the start (38/39), and 1->0 is
                   caused by keyboard/mouse, movement or power changes.  The type
                   numbers are shown next to the label.
  modern standby   Kernel-Power 506 (entering) / 507 (exiting).
  lock             Security 4800/4801 (locked/unlocked), 4802/4803 (screen saver),
                   4624 logon type 7 (unlock).  Needs "Audit Other Logon/Logoff
                   Events"; off by default.
                   Winlogon/Operational 811 (a subscriber is told of a session
                   event), logged without any audit policy: codes 4 (lock) and
                   5 (unlock).  Windows does not document the codes; inferred
                   2026-12-23 from a laptop's logs: only TermSrv and Sens get
                   them, the services registered for Lock / Unlock; they
                   alternate 173 of 173 times; every 5 follows a Windows Hello
                   sign-in (173/173, median 0.2 s) and, where the Security log
                   still reaches, has its type 7 logon (21/21).
  unlock method    HelloForBusiness 5002 (gesture used), 5001 (signed in, user),
                   7001 (failed).  Gesture names are Windows' own value maps
                   (cryptngc.dll: GestureType, GestureSubtype).
  moments          Kernel-Boot 27 (boot type), Diagnostics-Performance 100/200
                   (boot / shutdown start and end), Kernel-General 1 and Security
                   4616 (clock changed), Kernel-Power 105 (AC / battery),
                   Winlogon 7001/7002 (console logon / logoff).

Nothing is invented: a time the events do not prove is None and the notes say
why.  Copies of the same log count once.
"""
from __future__ import annotations

import bisect
import json
from datetime import datetime, timedelta

from evtx_tool.analysis.host_power import HostPower, _dt, fmt_secs, host_key

KG = "microsoft-windows-kernel-general"
KP = "microsoft-windows-kernel-power"
PT = "microsoft-windows-power-troubleshooter"
KB = "microsoft-windows-kernel-boot"
WL = "microsoft-windows-winlogon"
DP = "microsoft-windows-diagnostics-performance"
HB = "microsoft-windows-helloforbusiness"
WL_OP = WL + "/operational"

# (provider, event IDs) the tool reads.  Security-channel events by channel.
PROVIDER_EIDS = {
    KG: (1, 12, 13),
    KP: (41, 42, 105, 107, 109, 506, 507, 566),
    PT: (1,),
    KB: (27,),
    "eventlog": (6005, 6006, 6008, 6013),
    "user32": (1074,),
    WL: (7001, 7002),
    DP: (100, 200),
    HB: (5001, 5002, 7001),
}
WL_LOCK, WL_UNLOCK = 4, 5             # Winlogon 811 "Event" codes (see the module doc)
SECURITY_EIDS = (1100, 4608, 4609, 4616, 4800, 4801, 4802, 4803)
# The log each provider writes these IDs to (checked on the corpus: each ID
# in one channel).  Gemini audit 8-06: read from any channel or provider,
# a third-party 4800 in Security or a Kernel-Power 42 elsewhere was read.
_PROVIDER_CHANNEL = {DP: "microsoft-windows-diagnostics-performance/operational", HB: HB + "/operational"}
_SEC_PROVIDER = {1100: "microsoft-windows-eventlog"}       # else Security-Auditing


def _sql_ch(ch):
    return f"(channel IS NULL OR channel = '' OR lower(channel) = '{ch}')"


_SEC_PROV_SQL = ("(provider IS NULL OR provider = '' OR (event_id = 1100 AND lower(provider) = "
                 "'microsoft-windows-eventlog') OR (event_id <> 1100 AND lower(provider) = "
                 "'microsoft-windows-security-auditing'))")

# The Juggernaut WHERE for exactly the events relevant() accepts.
ACTIVITY_SQL = "(" + " OR ".join(
    [f"(lower(provider) = '{p}' AND event_id IN ({', '.join(map(str, ids))}) "
     f"AND {_sql_ch(_PROVIDER_CHANNEL.get(p, 'system'))})"
     for p, ids in PROVIDER_EIDS.items()]
    + [f"(event_id = 811 AND lower(provider) = '{WL}' AND {_sql_ch(WL_OP)} "
       f"AND json_extract_string(event_data_json, '$.Event') IN ('{WL_LOCK}', '{WL_UNLOCK}'))"]
    + [f"(lower(channel) = 'security' AND event_id IN ({', '.join(map(str, SECURITY_EIDS))}) "
       f"AND {_SEC_PROV_SQL})",
       f"(lower(channel) = 'security' AND event_id = 4624 AND ed_logon_type = '7' AND {_SEC_PROV_SQL})"]) + ")"

# Codes as Windows renders them (Get-WinEvent on the test logs), else "code N".
SLEEP_REASON = {0: "Button or Lid", 2: "Battery", 6: "Hibernate from Sleep - Fixed Timeout",
                7: "System Idle"}
POWER_ACTION = {4: "Shutdown", 5: "Reboot", 6: "Shutdown (power off)"}
ACTION_REASON = {0: "Button or Lid", 5: "Kernel API"}
SESSION_REASON = {1: "Unknown", 5: "AcDcBurst", 12: "SessionUnlock", 15: "PolicyChange",
                  17: "ScreenOffGracePeriod", 20: "SxTransition", 31: "InputAccelerometer",
                  32: "InputHid", 33: "InputPoUserPresent", 53: "Austerity Battery Drain Budget Exceeded"}
WAKE_SOURCE = {0: "Unknown", 1: "Power Button", 3: "S4 Doze to Hibernate", 5: "Device"}
# Kernel-General 1 "Change Reason", as Windows renders it (Get-WinEvent on the
# test logs of 2026-10: 93 x 1, 52 x 2).
CLOCK_REASON = {1: "an application or system component changed the time",
                2: "synchronized with the hardware clock"}
SESSION_TYPE = {0: "Screen on", 1: "Screen off", 3: "Sleep"}
# Community references, not Microsoft documentation; the code is always shown.
BOOT_TYPE = {0: "cold boot (full shutdown or restart)", 1: "fast startup (hybrid boot)",
             2: "resume from hibernation"}

_TRANSITION = timedelta(seconds=30)


def _prov(ev) -> str:
    return str(ev.get("provider") or "").strip().lower()


def _int(v, default=None):
    try:
        return int(str(v).strip(), 0) if isinstance(v, str) and str(v).strip().lower().startswith("0x") \
            else int(v)
    except (TypeError, ValueError):
        return default


def relevant(ev) -> bool:
    """The Normal-mode twin of ACTIVITY_SQL."""
    eid = _int(ev.get("event_id"), -1)
    p = _prov(ev)
    ch = str(ev.get("channel") or "").strip().lower()
    if eid in PROVIDER_EIDS.get(p, ()):
        return not ch or ch == _PROVIDER_CHANNEL.get(p, "system")
    if eid == 811 and p == WL:
        return (not ch or ch == WL_OP) and _wl_code(ev) in (WL_LOCK, WL_UNLOCK)
    if ch == "security":
        if p and p != _SEC_PROVIDER.get(eid, "microsoft-windows-security-auditing"):
            return False
        if eid in SECURITY_EIDS:
            return True
        if eid == 4624:
            ed = ev.get("event_data") or {}
            return str(ed.get("LogonType", "")).strip() == "7" if isinstance(ed, dict) else False
    return False


def _data(ev) -> dict:
    d = ev.get("event_data")
    return d if isinstance(d, dict) else {}


def _wl_code(ev) -> "int | None":
    """The session event of a Winlogon 811 (its "Event" field)."""
    return _int(_data(ev).get("Event"))


def _params(ev) -> list:
    """The unnamed <Data> values of a classic event (User32 1074, EventLog 6008)."""
    d = _data(ev).get("Data")
    if d is None and _data(ev).get("param1") is not None:
        # Newer Windows names them param1..paramN: every 1074 read "by process
        # , user , ..." on the main test machine (Claude audit 4, L2-02).
        dd, out, i = _data(ev), [], 1
        while f"param{i}" in dd:
            out.append(dd[f"param{i}"])
            i += 1
        d = out
    if isinstance(d, dict):
        d = d.get("#text")
    if isinstance(d, list):
        return ["" if x is None else str(x).replace("‎", "").replace("‏", "") for x in d]
    return [] if d is None else [str(d)]


def _label(ev) -> str:
    p = _prov(ev)
    short = {KG: "Kernel-General", KP: "Kernel-Power", PT: "Power-Troubleshooter", KB: "Kernel-Boot",
             WL: "Winlogon", DP: "Diagnostics-Performance", HB: "HelloForBusiness", "eventlog": "EventLog",
             "user32": "User32"}.get(p)
    if short is None:
        short = "Security" if str(ev.get("channel") or "").lower() == "security" else (ev.get("provider") or "?")
    return f"{short} {_int(ev.get('event_id'), '?')}"


def _code(mapping, v) -> str:
    n = _int(v)
    if n is None:
        return f"code {v}" if v not in (None, "") else "not given"
    return f"{mapping[n]} ({n})" if n in mapping else f"code {n}"


def _key(ev) -> tuple:
    """Content identity (with build()'s per-file occurrence number, so copies
    of a log count once but two identical records of one log count twice)."""
    return (str(ev.get("computer") or "").strip().lower(), _prov(ev), _int(ev.get("event_id")),
            str(_dt(ev.get("timestamp"))), json.dumps(_data(ev), sort_keys=True, default=str))


class _Host:
    def __init__(self, name):
        self.name = name
        self.events: list[tuple[datetime, dict]] = []


def build(events, identity=None) -> dict:
    """{"hosts": [names], "rows": [...], "points": [...], "unlocks": {host: {method: count}}} - see module doc.

    row:   host, layer (Power | Screen | Lock | Screen saver), state, start, end (naive UTC
           datetimes or None), duration (timedelta or None), started_by,
           ended_by (evidence labels), start_ev, end_ev (event dicts for the
           Around pivot), notes
    point: host, time, what, details, evidence, ev
    """
    hosts: dict[str, _Host] = {}
    seen = set()
    # One machine, one host: host identity joins "WS1" and "WS1.corp.example"
    # (and, with the window's *identity*, a renamed machine's names).  Keyed on
    # the raw Computer they were two "computers" with contradicting timelines
    # (Claude audit 4, L2-04).
    events = list(events)
    if identity is None:
        from evtx_tool.core.host_identity import HostIdentity, inputs_from_events
        identity = HostIdentity.build(*inputs_from_events(events))

    def _machine(raw: str) -> str:
        try:
            return identity.group_of(raw).display_name if raw and identity.knows(raw) else raw
        except Exception:                                          # noqa: BLE001
            return raw
    nth: dict = {}                       # (source file, content) -> occurrences so far
    for ev in events:
        if not relevant(ev):
            continue
        t = _dt(ev.get("timestamp"))
        if t is None:
            continue
        c = _key(ev)
        f = str(ev.get("source_file") or "")
        n = nth.get((f, c), 0)
        nth[(f, c)] = n + 1
        # Codex SA-2: the n-th identical record of a file is the n-th of every
        # copy of it; identical records within one file are distinct evidence.
        k = (c, n)
        if k in seen:
            continue
        seen.add(k)
        h = _machine(str(ev.get("computer") or "").strip())
        hosts.setdefault(h.lower(), _Host(h)).events.append((t, ev))
    rows, points, unlocked = [], [], {}
    # Restarts of every host, looked up by host key: a restart logged under
    # the host's FQDN also bounds a lock logged under its short name (8-03).
    _hp_all = HostPower([e for h in hosts.values() for _, e in h.events])
    for hk, host in sorted(hosts.items()):
        host.events.sort(key=lambda x: (x[0], _int(x[1].get("record_id"), 0) or 0))
        evs = [e for _, e in host.events]
        power = _power_rows(host, evs)
        screen = _screen_rows(host, power)
        _flag_conflicts(sorted(screen, key=_order))
        hello = _hello_sign_ins(host)
        wl_locks, unlocks = _winlogon_events(host, WL_LOCK), _winlogon_events(host, WL_UNLOCK)
        _bars = _hp_all.restarts.get(host_key(host.name), [])
        locks = _lock_rows(host, _bars)
        times, how = _unlock_evidence(host, hello, locks, wl_locks, unlocks)
        locks += _winlogon_locks(host, _bars, locks, wl_locks, unlocks)
        if hello:
            _name_unlock_methods(locks, hello, times, how)
        mine = power + screen + locks
        _clock_checks(host, mine)
        rows.extend(mine)
        points.extend(_points(host))
        mp, counts = _hello_points(host, hello, wl_locks, unlocks, times, how)
        points.extend(mp)
        if counts:
            unlocked[host.name] = counts
    rows.sort(key=lambda r: (r["host"].lower(), r["layer"] != "Power", _order(r)))
    points.sort(key=lambda p: (p["host"].lower(), p["time"]))
    return {"hosts": sorted({h.name for h in hosts.values()}, key=str.lower), "rows": rows, "points": points,
            "unlocks": unlocked}


def _order(r):
    """Chronological; a period with an unknown start (it ends at T) before one starting at T."""
    return (r["start"] or r["end"] or datetime.max, r["start"] is not None)


def _row(host, layer, state, start, end, started_by, ended_by, start_ev=None, end_ev=None, notes=()):
    return {"host": host.name, "layer": layer, "state": state, "start": start, "end": end,
            "duration": (end - start) if start is not None and end is not None else None,
            "started_by": started_by, "ended_by": ended_by, "start_ev": start_ev, "end_ev": end_ev,
            "notes": "; ".join(n for n in notes if n)}


def _find(host, label, lo, hi, slack=timedelta(seconds=2)):
    """The event carrying *label* (e.g. "Kernel-General 12") logged in [lo, hi]."""
    first = label.split(" + ")[0]
    for t, ev in host.events:
        if lo - slack <= t <= hi + slack and _label(ev) == first:
            return ev
    return None


def _window_note(what, lo, hi):
    return "" if lo == hi else f"{what} logged between {_fmt(lo)} and {_fmt(hi)}"


def _fmt(d):
    return d.strftime("%Y-%m-%d %H:%M:%S") + (f".{d.microsecond:06d}".rstrip("0") if d.microsecond else "") \
        + " UTC" if d else "?"


# ── power: on / off / sleep / hibernate / modern standby ─────────────────────

def _low_power(host):
    """Sleep / hibernate rows from Power-Troubleshooter 1, Kernel-Power 566 and 42."""
    out = []
    pts = [(t, e) for t, e in host.events if _prov(e) == PT]
    dozes = []
    for t, e in pts:
        d = _data(e)
        a, b = _dt(d.get("SleepTime")), _dt(d.get("WakeTime"))
        if a is None or b is None:
            continue
        if b <= a:
            if _int(d.get("WakeSourceType")) == 3 or "doze" in str(d.get("WakeSourceText") or "").lower():
                dozes.append((a, e))
            continue
        tgt = _int(d.get("TargetState"))
        state = "Hibernate" if tgt == 5 else "Sleep" if tgt in (1, 2, 3, 4) else f"Low power (target state {tgt})"
        src = str(d.get("WakeSourceText") or "").strip()
        wake = _code(WAKE_SOURCE, d.get("WakeSourceType")) + (f": {src}" if src else "")
        out.append(_row(host, "Power", state, a, b, "Power-Troubleshooter 1 (SleepTime)",
                        "Power-Troubleshooter 1 (WakeTime)", e, e, [f"Woken by {wake}"]))
    entries = [(t, e) for t, e in host.events
               if (_prov(e) == KP and _int(e.get("event_id")) == 566
                   and _int(_data(e).get("NextSessionType")) == 3)
               or (_prov(e) == KP and _int(e.get("event_id")) == 42)]
    # A sleep that turned into hibernation: the sleep part, before the doze.
    for doze_t, doze_ev in dozes:
        hib = next((r for r in out if r["state"] == "Hibernate" and abs(r["start"] - doze_t) <= timedelta(seconds=2)),
                   None)
        prev_end = max((r["end"] for r in out if r["end"] <= doze_t - timedelta(seconds=2)), default=None)
        cands = [(t, e) for t, e in entries if t < doze_t and (prev_end is None or t > prev_end)]
        st, sev = cands[0] if cands else (None, None)
        notes = ["the sleep turned into hibernation"]
        if st is None:
            notes.append("the moment it went to sleep is not logged")
        out.append(_row(host, "Power", "Sleep", st, doze_t, _label(sev) if sev else "Unavailable",
                        "Power-Troubleshooter 1 (S4 Doze to Hibernate)", sev, doze_ev, notes))
        if hib is not None:
            hib["notes"] = "; ".join(x for x in ("after sleep", hib["notes"]) if x)

    def covered(t):
        return any(r["start"] is not None and r["start"] - _TRANSITION <= t <= r["end"] + _TRANSITION
                   for r in out if r["end"] is not None)
    # Kernel-Power 566 low-power sessions no Power-Troubleshooter event covers.
    for t, e in host.events:
        if _prov(e) == KP and _int(e.get("event_id")) == 566 and _int(_data(e).get("PreviousSessionType")) == 3:
            dur = timedelta(microseconds=_int(_data(e).get("PreviousSessionDurationInUs"), 0) or 0)
            a = t - dur
            if covered(a) or covered(t):
                continue
            k42 = next((x for x in host.events if _prov(x[1]) == KP and _int(x[1].get("event_id")) == 42
                        and abs(x[0] - a) <= _TRANSITION), None)
            tgt = _int(_data(k42[1]).get("TargetState")) if k42 else None
            state = "Hibernate" if tgt == 5 else "Sleep" if tgt in (1, 2, 3, 4) else "Sleep or hibernate"
            out.append(_row(host, "Power", state, a, t, "Kernel-Power 566 (session length)", "Kernel-Power 566",
                            k42[1] if k42 else e, e, ["no Power-Troubleshooter 1 for this sleep"]))
    # A sleep that became hibernation with no doze record (its zero-length
    # record carries no doze wake source): it ends where the hibernation
    # starts, when one Kernel-Power 566 low-power session starts at this 42
    # and ends at the hibernation's wake -- the rule the Wi-Fi and Remote
    # Assistance downtime use (host_power).  System Activity said "wake time
    # not logged" for those sleeps (Claude audit 4, L2-12).
    k566 = []
    for t5, e5 in host.events:
        if _prov(e5) == KP and _int(e5.get("event_id")) == 566 and _int(_data(e5).get("PreviousSessionType")) == 3:
            k566.append((t5 - timedelta(microseconds=_int(_data(e5).get("PreviousSessionDurationInUs"), 0) or 0), t5))
    k42s = sorted(t for t, e in host.events if _prov(e) == KP and _int(e.get("event_id")) == 42)
    hib_win = timedelta(seconds=60)                    # host_power._TRANSITION_SECS
    for t, e in host.events:
        if not (_prov(e) == KP and _int(e.get("event_id")) == 42) or covered(t):
            continue
        nxt = next((x for x in k42s if x > t), None)
        hib = next((r for r in sorted((r for r in out if r["start"] is not None and r["end"] is not None),
                                      key=lambda r: r["start"])
                    if r["state"] == "Hibernate" and r["started_by"].startswith("Power-Troubleshooter 1")
                    and r["start"] - t > hib_win / 2 and (nxt is None or r["start"] < nxt)
                    and any(abs(a5 - t) <= hib_win and abs((b5 - r["end"]).total_seconds()) <= 5
                            for a5, b5 in k566)), None)
        if hib is None:
            continue
        out.append(_row(host, "Power", "Sleep", t, hib["start"], "Kernel-Power 42",
                        "Power-Troubleshooter 1 (hibernation start; Kernel-Power 566 agrees)", e, hib["start_ev"],
                        ["the sleep turned into hibernation"]))
        hib["notes"] = "; ".join(x for x in ("after sleep", hib["notes"]) if x)
    # Going to sleep with no logged wake time.
    for t, e in host.events:
        if _prov(e) == KP and _int(e.get("event_id")) == 42 and not covered(t):
            d = _data(e)
            tgt = _int(d.get("TargetState"))
            state = "Hibernate" if tgt == 5 else "Sleep"
            k107 = next((x for x in host.events if x[0] >= t and _prov(x[1]) == KP
                         and _int(x[1].get("event_id")) == 107), None)
            notes = ["wake time not logged (no Power-Troubleshooter 1 or Kernel-Power 566)"]
            if k107:
                notes.append(f"Kernel-Power 107 (resumed) was written at {_fmt(k107[0])}, but it carries the "
                             "clock from before the sleep, so it is not used as the wake time")
            out.append(_row(host, "Power", state, t, None, "Kernel-Power 42", "Unavailable", e, None, notes))
    return out


def _modern_standby(host):
    out, open_ = [], None
    for t, e in host.events:
        if _prov(e) != KP:
            continue
        eid = _int(e.get("event_id"))
        if eid == 506:
            if open_ is not None:
                out.append(_row(host, "Power", "Modern Standby", open_[0], None, "Kernel-Power 506",
                                "Unavailable", open_[1], None, ["no exit (507) logged before the next entry"]))
            open_ = (t, e)
        elif eid == 507 and open_ is not None:
            out.append(_row(host, "Power", "Modern Standby", open_[0], t, "Kernel-Power 506", "Kernel-Power 507",
                            open_[1], e))
            open_ = None
    if open_ is not None:
        out.append(_row(host, "Power", "Modern Standby", open_[0], None, "Kernel-Power 506", "Unavailable",
                        open_[1], None, ["no exit (507) logged"]))
    return out


def _power_rows(host, evs):
    hp = HostPower(evs)
    restarts = hp.restarts.get(host_key(host.name), [])
    low = _low_power(host) + _modern_standby(host)
    off, on = [], []
    shutdowns_after = []
    if restarts:
        last_hi = restarts[-1]["boot"][1]
        from evtx_tool.analysis.host_power import classify
        shutdowns_after = sorted((c for c in (classify(e) for e in evs) if c and c[0] == "shutdown"
                                  and c[1] > last_hi), key=lambda c: c[2])
    for i, r in enumerate(restarts):
        b_lo, b_hi, b_lbl = r["boot"]
        b_ev = _find(host, b_lbl, b_lo, b_hi)
        sd, ux = r["shutdown"], r["unexpected"]
        notes = [_window_note("start", b_lo, b_hi)]
        bt = _boot_type(host, b_lo, b_hi)
        if bt:
            notes.append(f"boot type {bt}")
        if sd:
            s_lo, s_hi, s_lbl = sd
            # A logged shutdown AND an unexpected-shutdown report at the next
            # start (41 / 6008): both are evidence, and they disagree.  The 41
            # was dropped and the period read as a clean shutdown, while Host
            # Power called the restart unexpected (Gemini audit 4, GEM4-116).
            _sd_state, _sd_notes = "Shut down", []
            if ux:
                _sd_state = "Shut down (reported unexpected at the next start)"
                _sd_notes = [f"Windows reported the shutdown before this start as unexpected ({ux}), "
                             f"although a shutdown ({s_lbl}) is logged: the records disagree"]
            off.append(_row(host, "Power", _sd_state, s_hi, b_lo, s_lbl, b_lbl,
                            _find(host, s_lbl, s_lo, s_hi), b_ev,
                            [_window_note("shutdown", s_lo, s_hi)] + _sd_notes + notes))
        elif ux:
            txt = _crash_text(host, b_lo)
            off.append(_row(host, "Power", "Off (unexpected shutdown)", None, b_lo, "Unavailable", b_lbl,
                            None, b_ev,
                            [f"Windows reported an unexpected shutdown at the next start ({ux})"
                             + (f"; it gives the time as \"{txt}\" (that machine's local time)" if txt else "")
                             + "; the moment it stopped is not in these events"] + notes))
        elif i > 0:
            off.append(_row(host, "Power", "Off", None, b_lo, "Unavailable", b_lbl, None, b_ev,
                            ["no shutdown is logged before this start (logs missing, logging stopped, "
                             "or a power loss Windows did not report)"] + notes))
        # On: from this start to the next shutdown.  With no shutdown logged
        # before the next start, it stopped at an unknown moment before that
        # start (never later: it once swallowed every later period).
        nxt_boot = restarts[i + 1]["boot"][0] if i + 1 < len(restarts) else None
        if i + 1 < len(restarts):
            nsd = restarts[i + 1]["shutdown"]
            end, end_lbl, end_ev = ((nsd[0], nsd[2], _find(host, nsd[2], nsd[0], nsd[1])) if nsd
                                    else (None, "Unavailable", None))
        elif shutdowns_after:
            c = shutdowns_after[0]
            end, end_lbl, end_ev = c[1], c[3], _find(host, c[3], c[1], c[2])
        else:
            end, end_lbl, end_ev = None, "Unavailable", None
        if end is not None:
            note = ""
        elif nxt_boot is not None:
            note = f"it stopped without a logged shutdown, before the next start at {_fmt(nxt_boot)}"
        else:
            note = "no later shutdown is logged"
        on.append((b_lo, b_lbl, b_ev, end, end_lbl, end_ev, note, end if end is not None else nxt_boot))
    if shutdowns_after:
        c = shutdowns_after[-1]
        off.append(_row(host, "Power", "Shut down", c[2], None, c[3], "Unavailable",
                        _find(host, c[3], c[1], c[2]), None, ["no later start is logged"]))
    no_boot_downs = []
    if not restarts:
        # No start logged: the shutdowns were never collected, and the
        # Timeline was empty while Moments listed them (Gemini audit 4,
        # GEM4-72).  The records of one shutdown (13, 6006, 1100 written
        # together) are one, as HostPower groups a startup; each is a period.
        from evtx_tool.analysis.host_power import classify, _MERGE_SECS, _SHUTDOWN_RANK
        groups = []
        for d in sorted((c for c in (classify(e) for e in evs) if c and c[0] == "shutdown"),
                        key=lambda c: (c[1], c[2])):
            if groups and (d[1] - groups[-1][-1][2]).total_seconds() <= _MERGE_SECS:
                groups[-1].append(d)
            else:
                groups.append([d])
        no_boot_downs = [max(g, key=lambda d: (d[2], _SHUTDOWN_RANK.get(d[3], 0), d[3])) for g in groups]
        for c in no_boot_downs:
            off.append(_row(host, "Power", "Shut down", c[2], None, c[3], "Unavailable",
                            _find(host, c[3], c[1], c[2]), None, ["no start is logged after it"]))
    # Before the first logged start (or with none at all) the machine is
    # still proven running from each logged wake.
    if restarts:
        b0 = restarts[0]["boot"][0]
        sd0 = restarts[0]["shutdown"]
        on.insert(0, (None, None, None, sd0[0] if sd0 else None, sd0[2] if sd0 else "Unavailable",
                      _find(host, sd0[2], sd0[0], sd0[1]) if sd0 else None,
                      "" if sd0 else f"it stopped without a logged shutdown, before the start at {_fmt(b0)}",
                      sd0[0] if sd0 else b0))
    elif no_boot_downs:
        # Running up to the first shutdown; after it, its start is not logged,
        # so nothing is claimed between shutdowns.
        c = no_boot_downs[0]
        on.append((None, None, None, c[1], c[3], _find(host, c[3], c[1], c[2]), "", c[1]))
    else:
        on.append((None, None, None, None, "Unavailable", None, "no start or shutdown is logged", None))
    # Split each on-period around the low-power periods inside it.
    out = []
    for start, s_lbl, s_ev, end, e_lbl, e_ev, note, bound in on:
        cur, cur_lbl, cur_ev = start, s_lbl, s_ev
        inside = sorted((r for r in low if r["start"] is not None and (start is None or r["start"] >= start)
                         and (bound is None or r["start"] < bound)), key=lambda r: r["start"])
        for r in inside:
            # After a sleep with no logged wake, the machine is next proven
            # running at a later logged wake (it once stopped here for good).
            if cur is not None and r["start"] > cur:
                out.append(_row(host, "Power", "On", cur, r["start"], cur_lbl, r["started_by"], cur_ev,
                                r["start_ev"]))
            if r["end"] is None:
                cur = None
                continue
            if cur is None or r["end"] > cur:
                cur, cur_lbl, cur_ev = r["end"], r["ended_by"], r["end_ev"]
        # Never past this period's own end or the next start (a wake logged
        # after the next start belongs to that start, not to this one).
        if cur is not None and (end is None or end > cur) and (bound is None or cur < bound):
            out.append(_row(host, "Power", "On", cur, end, cur_lbl, e_lbl, cur_ev, e_ev, [note]))
    rows = sorted(out + off + low, key=_order)
    _flag_conflicts(rows)
    for r in rows:                       # a period the events place across a logged start
        if r["start"] is None or r["end"] is None:
            continue
        for x in restarts:
            b = x["boot"][0]
            if r["start"] + timedelta(seconds=1) < b < r["end"] - timedelta(seconds=1):
                r["notes"] = "; ".join(n for n in (r["notes"], f"a start is logged at {_fmt(b)} inside this "
                                                   "period: the logged events disagree") if n)
    return rows


def _flag_conflicts(rows):
    """Periods the events place on top of each other: both stay, both say so."""
    known = [r for r in rows if r["start"] is not None and r["end"] is not None]
    for i, a in enumerate(known):
        for b in known[i + 1:]:
            if b["start"] >= a["end"] - timedelta(seconds=1):
                break
            if b["end"] <= a["start"] + timedelta(seconds=1):
                continue
            for x, y in ((a, b), (b, a)):
                x["notes"] = "; ".join(n for n in (x["notes"], f"overlaps {y['state']} from {_fmt(y['start'])} "
                                                   f"to {_fmt(y['end'])}: the logged events disagree") if n)


_CLOCK_SLACK = timedelta(minutes=2)       # the correction Windows makes just after a wake
_CLOCK_MIN = timedelta(seconds=60)        # smaller changes are routine time synchronisation


def _clock_changes(host):
    """(time, change, label, new time, Kernel-General 1 Reason or None, event)."""
    out = []
    for t, e in host.events:
        d = _data(e)
        if _prov(e) == KG and _int(e.get("event_id")) == 1:
            a, b = _dt(d.get("OldTime")), _dt(d.get("NewTime"))
            reason = _int(d.get("Reason"))
        elif str(e.get("channel") or "").lower() == "security" and _int(e.get("event_id")) == 4616:
            a, b = _dt(d.get("PreviousTime")), _dt(d.get("NewTime"))
            reason = None
        else:
            continue
        if a is not None and b is not None and abs(b - a) >= _CLOCK_MIN:
            out.append((t, b - a, _label(e), b, reason, e))
    return out


def _rec_order(a, b):
    """-1 / 0 / 1: event *a* written before / ? / after event *b*, by record
    number in one log; 0 when they are in different logs or unnumbered."""
    if not a or not b:
        return 0
    if str(a.get("source_file") or "") != str(b.get("source_file") or ""):
        return 0
    try:
        ra, rb = int(a.get("record_id")), int(b.get("record_id"))
    except (TypeError, ValueError):
        return 0
    return (ra > rb) - (ra < rb)


def wake_correction(t, change, new_time, reason, sleeps) -> bool:
    """Is this clock change Windows catching up on waking from one of *sleeps*
    ((start, end) of each sleep, hibernation or low-power period)?

    Only when all three hold (Codex PR19-2: every change inside such a period
    was excused, an application's change in the middle of it too):
    - it is not an application's change (Kernel-General 1 Reason 1);
    - the new time lands on the wake (within the slack): the clock is set to
      the moment the computer woke;
    - the jump is forward and no longer than the period (plus the slack).
    On the real test logs all 65 changes Windows made on waking fit this and
    the one application change inside a hibernation did not."""
    if reason == 1 or t is None or new_time is None:
        return False
    for s, en in sleeps:
        if s is None or en is None:
            continue
        if (s <= t <= en + _CLOCK_SLACK and abs(new_time - en) <= _CLOCK_SLACK
                and timedelta(0) <= change <= (en - s) + _CLOCK_SLACK):
            return True
    return False


def _uptime(e):
    """EventLog 6013: Windows' uptime in seconds (its 5th parameter), else None."""
    p = _params(e)
    return _int(p[4]) if len(p) > 4 else None


def _clock_checks(host, rows):
    """A length measured with a clock that was moved inside the period is not a length."""
    # The correction Windows makes on waking is written with the clock that
    # stood still during the sleep, so its time falls inside the sleep: it is
    # the resume itself, not a change of the clock while running (every
    # Hibernate row on the test logs was wrongly made Unavailable by it).
    # The same holds for a low-power sleep (Power-Troubleshooter 1 target
    # state 6, Modern Standby laptops): on test logs of 2026-10 every such
    # wake was followed by a "synchronized with the hardware clock" change of
    # about the period's own length, which made
    # 35 of them Unavailable.
    asleep = [(r["start"], r["end"]) for r in rows
              if r["layer"] == "Power"
              and (r["state"] in ("Sleep", "Hibernate", "Sleep or hibernate") or r["state"].startswith("Low power"))
              and r["start"] is not None and r["end"] is not None]
    changes = [c for c in _clock_changes(host) if not wake_correction(c[0], c[1], c[3], c[4], asleep)]
    ups =[(t, _uptime(e), e) for t, e in host.events if _prov(e) == "eventlog" and _int(e.get("event_id")) == 6013]
    for r in rows:
        if r["duration"] is None:
            continue
        lo, hi = r["start"] + _CLOCK_SLACK, r["end"]
        moved = [c for c in changes if lo < c[0] < hi]
        # By record order as well as by time (Claude audit 4, L2-13): a change
        # written after the period's last record but stamped inside it is a
        # later change that set the clock back INTO this period -- named so,
        # not as a change while it ran; and a change written between the
        # period's records belongs to it whatever its stamp (the -720 h part
        # of a month's clock trip was stamped a month early and not named).
        def _says(c):
            what = f"{'+' if c[1] >= timedelta(0) else '-'}{fmt_secs(abs(c[1]))}"
            if _rec_order(c[5], r.get("end_ev")) > 0:
                return (f"a later clock change of {what} ({c[2]}, written after this period's records but "
                        f"stamped {_fmt(c[0])}) set the clock back into it: times inside it also belong to "
                        "events from after that change")
            return f"the system clock was changed by {what} at {_fmt(c[0])} ({c[2]})"
        moved += [c for c in changes if c not in moved and _rec_order(c[5], r.get("start_ev")) > 0
                  and _rec_order(c[5], r.get("end_ev")) < 0]
        why = [_says(c) for c in moved]
        if r["state"] == "On" and r["started_by"].startswith(("Kernel-General 12", "EventLog 6005", "Security 4608")):
            for t, up, _e in ups:
                if up is not None and r["start"] < t <= r["end"]:
                    clock = (t - r["start"]).total_seconds()
                    if abs(clock - up) > 600:
                        why.append(f"Windows' uptime counter (EventLog 6013 at {_fmt(t)}) says "
                                   f"{fmt_secs(up)} since the start, the clock says {fmt_secs(clock)}")
                        break
        if why:
            r["notes"] = "; ".join(n for n in (r["notes"], f"length Unavailable as measured by the clock "
                                               f"({r['end'] - r['start']} by the clock): " + "; ".join(why)) if n)
            r["duration"] = None


def _boot_type(host, lo, hi):
    for t, e in host.events:
        if _prov(e) == KB and _int(e.get("event_id")) == 27 and lo - timedelta(minutes=5) <= t <= hi + timedelta(minutes=5):
            return _code(BOOT_TYPE, _data(e).get("BootType"))
    return ""


def _crash_text(host, boot_t):
    for t, e in host.events:
        if _prov(e) == "eventlog" and _int(e.get("event_id")) == 6008 and abs(t - boot_t) <= timedelta(minutes=10):
            p = _params(e)
            return " ".join(x for x in p[:2] if x).strip()
    return ""


# ── screen (Kernel-Power 566) ────────────────────────────────────────────────

def _screen_rows(host, power):
    """Screen on / off periods.  Consecutive 566 records are the transition
    moments, so each one ends a period the previous one started; the session
    length Windows gives is used where there is no previous transition (the
    first after a start or a wake) and otherwise only checked against."""
    s566 = [(t, e) for t, e in host.events if _prov(e) == KP and _int(e.get("event_id")) == 566]

    def length(e):
        return timedelta(microseconds=_int(_data(e).get("PreviousSessionDurationInUs"), 0) or 0)

    def chained(i):
        """True when 566 number i continues the session the one before it started."""
        if i == 0:
            return False
        (tp, ep), (t, e) = s566[i - 1], s566[i]
        return (_int(_data(ep).get("NextSessionType")) == _int(_data(e).get("PreviousSessionType"))
                and abs((t - tp) - length(e)) <= timedelta(seconds=60))

    raw = []
    for i, (t, e) in enumerate(s566):
        d = _data(e)
        pv, nx = _int(d.get("PreviousSessionType")), _int(d.get("NextSessionType"))
        reason = _code(SESSION_REASON, d.get("Reason"))
        if pv != 3:                      # sleep is in the Power layer
            notes = [f"ended: {reason}"]
            if chained(i):
                a, by, sev = s566[i - 1][0], "Kernel-Power 566", s566[i - 1][1]
                gap = abs((t - a) - length(e))
                if gap > timedelta(seconds=5):
                    notes.append(f"Windows gives the session length as {fmt_secs(length(e))}, "
                                 f"{fmt_secs(gap)} different from the time between the transitions")
            else:
                a, by, sev = t - length(e), "Kernel-Power 566 (session length)", e
            raw.append({"a": a, "b": t, "type": pv, "sev": sev, "eev": e, "by": by,
                        "end_by": "Kernel-Power 566", "notes": notes})
        # The session that follows, when no later 566 continues it (a shutdown
        # or a sleep came first).
        if nx in (0, 1) and not (i + 1 < len(s566) and chained(i + 1)):
            nxt_t = s566[i + 1][0] if i + 1 < len(s566) else None
            # The first power change after it: a period starting later, or one
            # whose start is unknown but which ends later (a crash before a start).
            cands = [(r["start"] if r["start"] is not None else r["end"], r) for r in power
                     if r["state"] != "On" and ((r["start"] is not None and r["start"] > t)
                                                or (r["start"] is None and r["end"] is not None and r["end"] > t))]
            cands = [c for c in cands if nxt_t is None or c[0] <= nxt_t]
            stop = min(cands, key=lambda c: c[0])[1] if cands else None
            if stop is not None and stop["start"] is not None:
                b, eev, end_by, extra = stop["start"], stop["start_ev"], stop["started_by"], []
            elif stop is not None:
                b, eev, end_by = None, None, "Unavailable"
                extra = [f"it ended at an unknown time before the start at {_fmt(stop['end'])} "
                         f"({stop['state']})"]
            else:
                b, eev, end_by, extra = None, None, "Unavailable", ["no later screen or power change is logged"]
            raw.append({"a": t, "b": b, "type": nx, "sev": e, "eev": eev, "by": "Kernel-Power 566",
                        "end_by": end_by, "notes": [f"started: {reason}"] + extra})
    # Back-to-back sessions of the same type (battery-saver changes) are one period.
    merged = []
    for r in sorted(raw, key=lambda r: r["a"]):
        m = merged[-1] if merged else None
        if m and m["type"] == r["type"] and m["b"] is not None and abs(r["a"] - m["b"]) <= timedelta(seconds=2):
            m["b"], m["eev"], m["end_by"] = r["b"], r["eev"], r["end_by"]
            m["notes"] = m["notes"] + r["notes"]
            continue
        merged.append(dict(r))
    out = []
    for r in merged:
        typ = r["type"]
        state = (f"{SESSION_TYPE[typ]} (session type {typ})" if typ in SESSION_TYPE
                 else f"Session type {typ} (meaning not known)")
        out.append(_row(host, "Screen", state, r["a"], r["b"], r["by"], r["end_by"], r["sev"], r["eev"],
                        r["notes"]))
    return out


# ── lock / screen saver (Security) ───────────────────────────────────────────

def _lock_rows(host, restarts=()):
    """Locked (4800 -> 4801) and Screen saver (4802 -> 4803) periods, per logon.

    Gemini audit 8-04: a lock is never paired across a restart of its host
    (a 4800 before a shutdown and a 4801 after the restart read 15 hours
    "Locked" while the host was off); an unlock logon (4624 LogonType 7) of
    the locking user ends a lock when no 4801 is logged (4801 preferred when
    both are); the user is the locking event's, not the closing one's.
    """
    bars = [((r.get("shutdown") or r["boot"])[0], r["boot"][1], r) for r in restarts]

    def _restart(a, b):
        """The first restart reaching into (a, b); b None: any after a."""
        for lo, hi, r in bars:
            if hi > a and (b is None or lo < b):
                return r
        return None

    def _user(ev):
        return str(_data(ev).get("TargetUserName") or "")

    def _rnote(r, finish):
        lbl = r["boot"][2]
        if r.get("shutdown"):
            lbl = f"{r['shutdown'][2]}, then {lbl}"
        return f"the host restarted ({lbl}) before a {finish} was logged"

    out = []
    for begin, finish, state in ((4800, 4801, "Locked"), (4802, 4803, "Screen saver")):
        layer = "Lock" if begin == 4800 else "Screen saver"      # a box each in the window
        open_: dict = {}          # lid -> [start t, start ev, (t, ev) of an unlock logon]

        def _unended(pt, pe, why):
            u = _user(pe)
            r = _restart(pt, None)
            out.append(_row(host, layer, state, pt, None, f"Security {begin}", "Unavailable", pe, None,
                            [f"user {u}" if u else "", why, _rnote(r, finish) if r else ""]))

        def _end(pt, pe, t, e, ended_by, notes=()):
            u = _user(pe)
            out.append(_row(host, layer, state, pt, t, f"Security {begin}", ended_by, pe, e,
                            [f"user {u}" if u else "", *notes]))

        def _settle(pt, pe, cand, why):
            if cand is not None:
                _end(pt, pe, cand[0], cand[1], "Security 4624 (unlock logon, type 7)",
                     [f"no {finish} logged; ended by the user's unlock logon"])
            else:
                _unended(pt, pe, why)

        for t, e in host.events:
            if str(e.get("channel") or "").lower() != "security":
                continue
            eid = _int(e.get("event_id"))
            d = _data(e)
            lid = str(d.get("TargetLogonId") or d.get("SessionId") or "")
            if eid == begin:
                if lid in open_:
                    pt, pe, cand = open_.pop(lid)
                    _settle(pt, pe, cand, f"no {finish} logged before the next {begin}")
                open_[lid] = [t, e, None]
            elif eid == finish and lid in open_:
                pt, pe, cand = open_.pop(lid)
                r = _restart(pt, t)
                if r is not None:
                    # Not this lock's end: the host went down in between.
                    _settle(pt, pe, cand, "")
                else:
                    _end(pt, pe, t, e, f"Security {finish}")
            elif (begin == 4800 and eid == 4624 and str(d.get("LogonType", "")).strip() == "7"
                  and _user(e)):
                who = _user(e).casefold()
                dom = str(d.get("TargetDomainName") or "").casefold()
                mine = [k for k, (pt, pe, cand) in open_.items()
                        if cand is None and pt <= t and _user(pe).casefold() == who
                        and (not dom or not str(_data(pe).get("TargetDomainName") or "")
                             or str(_data(pe).get("TargetDomainName")).casefold() == dom)
                        and _restart(pt, t) is None]
                if mine:
                    k = max(mine, key=lambda k: open_[k][0])     # the latest lock
                    open_[k][2] = (t, e)
        for pt, pe, cand in open_.values():
            _settle(pt, pe, cand, f"no {finish} logged")
    return out


# ── lock without auditing (Winlogon), and Windows Hello ─────────────────────

_HELLO_TYPE = {1: "PIN", 4: "preboot", 8: "companion device", 16: "recovery", 32: "authentication ticket"}
_HELLO_BIO = {1: "face", 2: "fingerprint", 3: "iris"}
_WL_NOTE = ("from Winlogon's session notifications, logged without auditing; their codes (4 lock, 5 unlock) are "
            "inferred, not documented by Microsoft, and it does not say whose session it was (RDP, fast user switching)")


def hello_method(gesture, subtype) -> str:
    """The name of a HelloForBusiness 5002 gesture; the codes when Windows' map has no name for them."""
    g, s = _int(gesture), _int(subtype)
    if g == 2:
        return f"Windows Hello {_HELLO_BIO[s]}" if s in _HELLO_BIO else "Windows Hello biometrics"
    if g in _HELLO_TYPE:
        return f"Windows Hello {_HELLO_TYPE[g]}"
    return f"Windows Hello (type {gesture if g is None else g}, subtype {subtype if s is None else s})"


def _winlogon_events(host, code) -> list:
    """[(time, event)]: one per lock or unlock.  Each subscriber is told, so
    one unlock writes several 811, milliseconds apart."""
    out: list = []
    for t, e in host.events:
        if _prov(e) == WL and _int(e.get("event_id")) == 811 and _wl_code(e) == code:
            if out and t - out[-1][0] < timedelta(seconds=2):
                continue
            out.append((t, e))
    return out


def _winlogon_locks(host, restarts, security, locks, unlocks) -> list:
    """Locked periods from Winlogon 811, for the locks Security did not log.

    811 does not name the session.  With one session locks and unlocks take
    turns; an unlock too many means two sessions were in use, and the end of
    the locks before it is not stated (whose it was is not known).
    """
    near = timedelta(seconds=5)
    mine = [r for r in security if r["state"] == "Locked"]
    known = sorted(r["start"] for r in mine if r["start"] is not None)
    known_end = sorted(r["end"] for r in mine if r["end"] is not None)
    marks = sorted([(t, 0, None) for r in restarts for t in ((r.get("shutdown") or r["boot"])[0],)]
                   + [(t, 1, e) for t, e in locks] + [(t, 2, e) for t, e in unlocks], key=lambda m: m[:2])
    found: list = []                       # [start, lock event, end, unlock event, why there is no end]
    group: list = []                       # the locks since the last one that ended cleanly
    prev = None
    for t, kind, e in marks:
        if kind == 0:
            if prev == 1:
                found[-1][4] = "the host restarted before an unlock was logged"
            group, prev = [], None
            continue
        if kind == 1:
            if prev == 1:
                found[-1][4] = "no unlock logged before the next lock"
            else:
                group = []
            found.append([t, e, None, None, "no unlock logged"])
            group.append(found[-1])
        elif prev == 1:
            found[-1][2:5] = [t, e, ""]
        elif group:
            for f in group:
                f[2:5] = [None, None, "locks and unlocks of more than one session overlap here, so its end is not stated"]
        prev = kind
    out = []
    for t, e, ut, ue, why in found:
        if _any_near(known, t, near) or (ut is not None and _any_near(known_end, ut, near)):
            continue                              # Security has it
        out.append(_row(host, "Lock", "Locked", t, ut, "Winlogon 811 (lock)",
                        "Winlogon 811 (unlock)" if ue is not None else "Unavailable", e, ue, [why, _WL_NOTE]))
    return out


def _any_near(times, t, near) -> bool:
    i = bisect.bisect_left(times, t - near)
    return i < len(times) and times[i] <= t + near


def _hello_sign_ins(host) -> list:
    """[{t, ev, method, user, failed, done}] of HelloForBusiness: each gesture
    (5002, "is signing in") with its result: 5001 signed in, 7001 failed."""
    out: list = []
    for t, e in host.events:
        if _prov(e) != HB:
            continue
        eid, d = _int(e.get("event_id")), _data(e)
        if eid == 5002:
            out.append({"t": t, "ev": e, "method": hello_method(d.get("GestureType"), d.get("GestureSubtype")),
                        "user": "", "failed": None, "done": None})
            continue
        last = out[-1] if out and out[-1]["done"] is None and t - out[-1]["t"] <= timedelta(seconds=30) else None
        if last is None:
            last = {"t": t, "ev": e, "method": "Windows Hello", "user": "", "failed": None, "done": None}
            out.append(last)
        last["done"], last["user"] = t, str(d.get("UserName") or "")
        if eid == 7001:
            last["failed"] = e
    return out


def _match_unlocks(hello, unlock_times, lock_times) -> dict:
    """{unlock time: its Hello sign-in}: the last one completed in the 10 s
    before it, after the last lock.  A sign-in makes one unlock."""
    good = [h for h in hello if h["failed"] is None and h["done"] is not None]
    at = [h["done"] for h in good]
    locks_ = sorted(lock_times)
    out, last = {}, -1
    for t in sorted(unlock_times):
        i = bisect.bisect_right(at, t + timedelta(seconds=1)) - 1
        j = bisect.bisect_left(locks_, t) - 1
        if i > last and at[i] >= t - timedelta(seconds=10) and (j < 0 or at[i] >= locks_[j]):
            out[t], last = good[i], i
    return out


def _unlock_evidence(host, hello, security, locks, unlocks) -> tuple:
    """(unlock times, {unlock time: its Hello sign-in}).  Winlogon's unlocks and, where it has none, Security's."""
    wl = [t for t, _e in unlocks]
    mine = [r for r in security if r["state"] == "Locked"]
    times = wl + [r["end"] for r in mine if r["end"] is not None and not _any_near(wl, r["end"], timedelta(seconds=5))]
    starts = [t for t, _e in locks] + [r["start"] for r in mine if r["start"] is not None]
    return sorted(times), _match_unlocks(hello, times, starts) if hello else {}


def _name_unlock_methods(rows, hello, times, how) -> None:
    """Say with what each lock ended; only where the Hello log covers it."""
    first, last = hello[0]["t"], hello[-1]["t"]
    near = timedelta(seconds=5)
    for r in rows:
        if r["state"] != "Locked" or r["end"] is None:
            continue
        i = bisect.bisect_left(times, r["end"] - near)
        h = min(((abs(t - r["end"]), how[t]["t"], how[t]) for t in times[i:i + 4] if abs(t - r["end"]) <= near and t in how),
                key=lambda x: x[:2], default=(None, None, None))[2]
        if h is not None:
            r["ended_by"] = f"{h['method']}, {r['ended_by']}"
            more = f"unlocked by {h['user']} (HelloForBusiness)" if h["user"] else ""
        elif first <= r["end"] <= last:
            more = "no completed Windows Hello sign-in is logged with this unlock"
        else:
            more = ""
        r["notes"] = "; ".join(x for x in (more, r["notes"]) if x)


def _hello_points(host, hello, locks, unlocks, times, how) -> tuple:
    """(moments, {method: unlocks}): locks and unlocks from Winlogon, and Hello sign-ins."""
    out, counts, used = [], {}, set()

    def add(t, what, det, e):
        out.append({"host": host.name, "time": t, "what": what, "details": det, "evidence": _label(e), "ev": e})
    for t, e in locks:
        add(t, "Locked", "Winlogon told its subscribers of a lock (code 4)", e)
    for t, e in unlocks:
        h = how.get(t)
        if h is None:
            add(t, "Unlocked", "Winlogon told its subscribers of an unlock (code 5)"
                + ("; no completed Windows Hello sign-in is logged with it" if hello else ""), e)
            continue
        used.add(id(h))
        add(t, f"Unlocked with {h['method']}", (f"user {h['user']}, " if h["user"] else "")
            + f"signed in at {_fmt(h['t'])} ({_label(h['ev'])})", e)
    if hello or unlocks:
        for t in times:
            m = how[t]["method"] if t in how else "not recorded"
            counts[m] = counts.get(m, 0) + 1
    for h in hello:
        if id(h) in used:
            continue
        user = f"user {h['user']}" if h["user"] else "user not given"
        if h["failed"] is not None:
            d = _data(h["failed"])
            add(h["t"], f"{h['method']} sign-in failed", f"{user}, status {d.get('AuthenticationErrorStatus', '?')}, "
                f"substatus {d.get('AuthenticationErrorSubStatus', '?')}, lockout counter "
                f"{d.get('SoftwareLockoutCounter', '?')}", h["failed"])
        elif h["done"] is None:
            add(h["t"], f"{h['method']} sign-in, result not logged", "a gesture was used (5002); neither 5001 (signed in) "
                "nor 7001 (failed) follows", h["ev"])
        else:
            add(h["t"], f"Signed in with {h['method']}", user, h["ev"])
    return out, counts


# ── moments ──────────────────────────────────────────────────────────────────

def _points(host):
    out = []
    for t, e in host.events:
        p, eid, d = _prov(e), _int(e.get("event_id")), _data(e)
        what, det = None, ""
        if p == KG and eid == 12:
            what, det = "Windows started", f"StartTime {d.get('StartTime', 'not given')}"
        elif p == KG and eid == 13:
            what, det = "Windows shutting down", f"StopTime {d.get('StopTime', 'not given')}"
        elif p == KG and eid == 1:
            a, b = _dt(d.get("OldTime")), _dt(d.get("NewTime"))
            what = "System time changed"
            det = (f"from {_fmt(a)} to {_fmt(b)} ({'+' if b >= a else '-'}{fmt_secs(abs(b - a))})"
                   if a and b else f"OldTime {d.get('OldTime')}, NewTime {d.get('NewTime')}")
            if d.get("Reason") not in (None, ""):
                det += f"; {_code(CLOCK_REASON, d.get('Reason'))}"
        elif p == KP and eid == 41:
            what, det = "Unexpected shutdown reported (Kernel-Power 41)", \
                "the previous run ended without a clean shutdown"
        elif p == KP and eid == 42:
            what = "Going to sleep"
            det = f"reason {_code(SLEEP_REASON, d.get('Reason'))}, target state {d.get('TargetState', '?')}"
        elif p == KP and eid == 107:
            what, det = "Resumed (Kernel-Power 107)", \
                "written with the clock from before the sleep; see the Power-Troubleshooter wake time"
        elif p == KP and eid == 105:
            what = "Power source changed"
            ac = str(d.get("AcOnline", "")).lower()
            det = "on AC power" if ac == "true" else "on battery" if ac == "false" else f"AcOnline {d.get('AcOnline')}"
        elif p == KP and eid == 109:
            what = "Shutdown transition started"
            det = (f"action {_code(POWER_ACTION, d.get('ShutdownActionType'))}, "
                   f"reason {_code(ACTION_REASON, d.get('ShutdownReason'))}")
        elif p == KP and eid in (506, 507):
            what = "Entering Modern Standby" if eid == 506 else "Exiting Modern Standby"
            det = f"reason code {d.get('Reason', '?')}"
        elif p == KP and eid == 566:
            what = "Screen / session change"
            pv, nx = _int(d.get("PreviousSessionType")), _int(d.get("NextSessionType"))
            det = (f"{SESSION_TYPE.get(pv, f'type {pv}')} -> {SESSION_TYPE.get(nx, f'type {nx}')}, "
                   f"reason {_code(SESSION_REASON, d.get('Reason'))}")
        elif p == PT and eid == 1:
            src = str(d.get("WakeSourceText") or "").strip()
            what = "Woke up"
            det = (f"slept {d.get('SleepTime')} to {d.get('WakeTime')}, wake source "
                   f"{_code(WAKE_SOURCE, d.get('WakeSourceType'))}" + (f": {src}" if src else ""))
        elif p == KB and eid == 27:
            what, det = "Boot type", _code(BOOT_TYPE, d.get("BootType"))
        elif p == "eventlog" and eid == 6005:
            what, det = "Event log service started", "at start-up"
        elif p == "eventlog" and eid == 6006:
            what, det = "Event log service stopped", "clean shutdown"
        elif p == "eventlog" and eid == 6013:
            up = _uptime(e)
            what, det = "System uptime reported", (f"{fmt_secs(up)} since the start (Windows' uptime counter)"
                                                   if up is not None else "uptime not given")
        elif p == "eventlog" and eid == 6008:
            what, det = "Previous shutdown was unexpected", \
                "Windows gives: " + " ".join(x for x in _params(e)[:2] if x)
        elif p == "user32" and eid == 1074:
            x = _params(e) + [""] * 7
            what = "Shutdown or restart requested"
            det = f"by process {x[0]}, user {x[6]}, type {x[4]}, reason {x[2]} ({x[3]})" + \
                (f", comment {x[5]}" if x[5] else "")
        elif p == WL and eid in (7001, 7002):
            what = "User logon notification" if eid == 7001 else "User logoff notification"
            det = f"user SID {d.get('UserSid', '?')}, session {d.get('TSId', '?')}"
        elif p == DP and eid == 100:
            what = "Boot performance"
            det = (f"boot from {d.get('BootStartTime')} to {d.get('BootEndTime')} "
                   f"({_int(d.get('BootTime'), 0):,} ms)")
        elif p == DP and eid == 200:
            what = "Shutdown performance"
            det = (f"shutdown from {d.get('ShutdownStartTime')} to {d.get('ShutdownEndTime')} "
                   f"({_int(d.get('ShutdownTime'), 0):,} ms)")
        elif str(e.get("channel") or "").lower() == "security":
            names = {1100: "Event logging service shut down", 4608: "Windows starting up",
                     4609: "Windows shutting down", 4616: "System time changed", 4800: "Workstation locked",
                     4801: "Workstation unlocked", 4802: "Screen saver started", 4803: "Screen saver dismissed",
                     4624: "Unlocked (logon type 7)"}
            what = names.get(eid)
            if eid == 4616:
                det = f"from {d.get('PreviousTime')} to {d.get('NewTime')}, by {d.get('ProcessName', '?')}"
            elif eid in (4800, 4801, 4802, 4803, 4624):
                det = f"user {d.get('TargetDomainName', '')}\\{d.get('TargetUserName', '')}".replace("\\\\", "\\")
        if what:
            out.append({"host": host.name, "time": t, "what": what, "details": det, "evidence": _label(e),
                        "ev": e})
    return out
