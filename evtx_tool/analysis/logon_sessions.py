"""Logon sessions from Security events (4624 / 4634 / 4647 / 4672 / 4688 ...).

Moved out of main_window (2.0 plan, Task 8) so the Process Dossier and
Persistence can use the same sessions as the Logon Sessions dialog; the
dialog calls this module.  Behaviour unchanged.
"""
from __future__ import annotations

from datetime import datetime

SKIP_IDS = frozenset({"0x0", "0", "", "0x00000000"})

# Windows writes a logon's 4672 up to ~3.3 s before its 4624 (17 of 99 real
# privilege chains); a Logon ID is not reused within seconds in one boot
# (Gemini audit 4 validation, VAL4-10).  The correlator uses the same window.
PRIV_BEFORE_LOGON_SECS = 5.0


def lid_key(raw) -> str:
    """A Logon ID compared as a number: "0x4F120", "0x4f120" and "0x0004f120"
    are one (VAL4-10: three sessions).  Text that is not a number stays text."""
    t = str(raw or "").strip().lower()
    try:
        if t.startswith("0x"):
            return hex(int(t, 16))
        if t.isdigit():
            return hex(int(t))
    except ValueError:
        pass
    return t


def lid_key_sql(expr: str) -> str:
    """DuckDB SQL giving lid_key of the text *expr* (GEM5-05: the
    Juggernaut session filter compared the raw text)."""
    t = f"lower(trim(coalesce({expr}, '')))"
    return (f"(CASE WHEN {t} LIKE '0x%' AND regexp_full_match(substr({t}, 3), '[0-9a-f]+') "
            f"THEN '0x' || coalesce(nullif(ltrim(substr({t}, 3), '0'), ''), '0') "
            f"WHEN regexp_full_match({t}, '[0-9]+') AND TRY_CAST({t} AS UBIGINT) IS NOT NULL "
            f"THEN printf('0x%x', TRY_CAST({t} AS UBIGINT)) ELSE {t} END)")


def _before_within(a: dict, b: dict, secs: float) -> bool:
    """Event *a* is at most *secs* seconds before (or at) event *b*."""
    from evtx_tool.core.time_window import parse_event_ts
    ta, tb = parse_event_ts(a.get("timestamp") or ""), parse_event_ts(b.get("timestamp") or "")
    if ta is None or tb is None:
        return False
    d = (tb - ta).total_seconds()
    return 0.0 <= d <= secs

TYPE_NAMES: dict[str, str] = {
    "2":  "Interactive (2)",
    "3":  "Network (3)",
    "4":  "Batch (4)",
    "5":  "Service (5)",
    "7":  "Unlock (7)",
    "8":  "NetworkCleartext (8)",
    "9":  "NewCredentials (9)",
    "10": "RemoteInteractive / RDP (10)",
    "11": "CachedInteractive (11)",
    "12": "CachedRemoteInteractive (12)",
    "13": "CachedUnlock (13)",
}

# Human-readable explanation of how the session was initiated
TYPE_INITIATION: dict[str, str] = {
    "2":  "Local console logon (physical/VM keyboard)",
    "3":  "Network authentication (SMB, named pipe, etc.)",
    "4":  "Scheduled task / batch job",
    "5":  "Windows service started under this account",
    "7":  "Workstation unlock (screen saver dismissed)",
    "8":  "Network logon with plaintext credentials (IIS Basic Auth, etc.)",
    "9":  "RunAs /netonly — local identity kept, network uses new creds",
    "10": "Remote Desktop (RDP) / Remote Assistance session",
    "11": "Cached credentials used (DC unreachable, local, or Microsoft account)",
    "12": "Cached RDP credentials used (DC unreachable or Microsoft account)",
    "13": "Workstation unlock using cached credentials",
}

DANGEROUS_PRIVS = frozenset({
    "SeTcbPrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege", "SeLoadDriverPrivilege",
    "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
})


def build_sessions(events: list[dict]) -> list[dict]:
    """Scan events and build concrete session instances per (computer, LogonId).

    A single (computer, LogonId) bucket is still not enough because the
    same host can legitimately reuse a LogonId later.  We therefore start a
    new session instance on every 4624 and attach subsequent 4672 / 4688 /
    4634 events to the most recent instance for that (computer, LogonId)
    pair.
    """
    raw: dict[tuple[str, str], list[dict]] = {}

    def _norm_ts(raw_ts: object) -> str:
        ts = str(raw_ts or "").strip()
        if not ts:
            return ""
        ts = ts.rstrip("Z").replace("T", " ").split(".")[0]
        return ts[:19]

    # Sessions pair on the host key: a 4624 from "HOST-A" and its 4634 from
    # "host-a" were two orphans (Gemini audit 4, GEM4-18).
    from evtx_tool.analysis.host_power import host_key as _host_key_only

    def _hkey(computer: str, source_file: object = None) -> str:
        """The host key; a blank Computer is its own host per file, as the
        process index keys it (Gemini audit 4, GEM4-63)."""
        if str(computer or "").strip():
            return _host_key_only(computer)
        import os as _os
        return "\x00blank " + _os.path.normcase(str(source_file or ""))

    def _ev_key(ev: dict) -> str:
        return _hkey(ev.get("computer"), ev.get("source_file") or ev.get("_source_file"))

    def _latest_session(computer: str, lid: str, boot_epoch: int) -> dict | None:
        sessions = raw.get((computer, lid_key(lid)), [])
        for session in reversed(sessions):
            if session.get("boot_epoch") == boot_epoch:
                return session
        return None

    def _new_session(computer: str, lid: str, boot_epoch: int) -> dict:
        # *computer* is the host key; the session keeps the name as logged.
        # The Logon ID pairs as a number ("0x4F120" = "0x0004f120", VAL4-10)
        # and is shown as first logged.
        sessions = raw.setdefault((computer, lid_key(lid)), [])
        n = len(sessions)
        if not _computer_raw[0].strip():
            # blank Computer: one host per file, but one name (""): number its
            # sessions across the files so each key stays unique (GEM4-63)
            n = _blank_n[lid] = _blank_n.get(lid, -1) + 1
        sess = {
            "session_key":    (_computer_raw[0], lid, n),
            "lid_text":       lid,
            "logon":          None,
            "privs":          [],
            "procs":          [],
            "logoff":         None,
            "first_seen_ts":  "",
            "last_seen_ts":   "",
            "last_seen_ts_raw": "",   # full-precision raw of the last-seen event (display only)
            "related_keys":   set(),
            "source_files":   set(),
            "linked_lid_raw": "",   # TargetLinkedLogonId from 4624, resolved later
            "linked_lid":     "",   # resolved sibling LogonId after post-pass
            "linked_session_key": None,  # exact sibling session identity
            "boot_epoch":     boot_epoch,
        }
        sessions.append(sess)
        return sess

    def _touch_session(sess: dict, ev: dict) -> None:
        ev_ts = _norm_ts(ev.get("timestamp", ""))
        if ev_ts:
            if not sess["first_seen_ts"] or ev_ts < sess["first_seen_ts"]:
                sess["first_seen_ts"] = ev_ts
            if not sess["last_seen_ts"] or ev_ts > sess["last_seen_ts"]:
                sess["last_seen_ts"] = ev_ts
                sess["last_seen_ts_raw"] = str(ev.get("timestamp", "") or "")
            elif ev_ts == sess["last_seen_ts"]:
                # Same wall-clock second as the current last-seen: last_seen_ts
                # (second-granular) doesn't move, but the raw parallel must keep
                # the LATEST microsecond so a last-seen-branch End renders the
                # true final activity, not whichever same-second event arrived
                # first.  Fixed-width ISO strings compare chronologically.
                _raw = str(ev.get("timestamp", "") or "")
                if _raw > sess["last_seen_ts_raw"]:
                    sess["last_seen_ts_raw"] = _raw
        # The log of each event; a copy of it is not another log to look in.
        sess["source_files"].add(str(ev.get("source_file") or ev.get("_source_file") or ""))
        for src in (ev, *_copies.get(id(ev), ())):
            rid = src.get("_record_id")
            if rid is not None:
                sess["related_keys"].add((str(src.get("_source_file", "") or ""), rid))

    # Collapse repeats of the same physical record -- the same log loaded
    # twice, or a collection folder holding "Security.evtx" and
    # "Security - Copy.evtx".  Without this each copy of a 4624 opened its
    # own session and every copy of the following 4672s attached to the
    # LAST one: measured on the real log plus three copies, 155 sessions
    # became 890, and a session with one privileged event showed as four
    # rows, one claiming 4 privileged events and three claiming none.
    # Identity is host + event id + exact timestamp + record id (unique
    # within a log; these event IDs are Security-only); the copies' own
    # (file, record) keys are kept for the session filter.  An event with
    # no record id is never collapsed.  Same rule as Remote Assistance.
    # A copy also has the same content (core/record_identity): logs of
    # cloned hosts share ids and times but not their logons, and both are
    # evidence (Gemini audit 8-09: one of two sessions vanished).
    from evtx_tool.core.record_identity import same_content as _same
    _copies: dict[int, list[dict]] = {}
    _kept: dict[tuple, list[dict]] = {}
    _unique: list[dict] = []
    for ev in events:
        # Windows' EventRecordID first, as core.record_identity: an excerpt
        # renumbers the header record number from 1 (Claude audit 4, L1-01).
        rid = ev.get("event_record_id")
        if rid is None or str(rid).strip() == "":
            rid = ev.get("_record_id", ev.get("record_id"))
        if rid is None or str(rid).strip() == "":
            _unique.append(ev)
            continue
        ident = (_ev_key(ev),
                 str(ev.get("channel") or "").strip().lower(),
                 str(ev.get("event_id") or ""),
                 str(ev.get("timestamp") or "").strip(),
                 str(rid).strip())
        variants = _kept.setdefault(ident, [])
        first = next((k for k in variants if _same(k, ev)), None)
        if first is None:
            variants.append(ev)
            _unique.append(ev)
        else:
            _copies.setdefault(id(first), []).append(ev)
    events = _unique

    # A LUID is unique only within a boot.  A loaded Security 4608 or
    # Kernel-General 12 is therefore a hard pairing/linking boundary.
    def _boot_ts(ev: dict):
        try:
            return datetime.fromisoformat(
                str(ev.get("timestamp", "") or "").strip().replace("Z", "+00:00")
            ).timestamp()
        except (TypeError, ValueError):
            return float("inf")

    def _is_boot(ev: dict) -> bool:
        try:
            eid = int(ev.get("event_id") or 0)
        except (TypeError, ValueError):
            return False
        channel = str(ev.get("channel") or "").casefold()
        # EventLog 6005 (the event log service started) marks a boot too: a
        # restart shown only by the System log's 6005 left one session across
        # it (Gemini audit 4, GEM4-112).
        return ((channel == "security" and eid == 4608)
                or (eid == 12 and ev.get("provider") == "Microsoft-Windows-Kernel-General")
                or (eid == 6005 and channel == "system"
                    and str(ev.get("provider") or "").casefold() in ("eventlog", "microsoft-windows-eventlog")))

    # One boot writes 12, 4608 and 6005 within seconds; a service logon can
    # fall between them.  Markers this close to the previous one on the host
    # are the same boot (no restart is that fast), so it is one boundary.
    _SAME_BOOT_SECS = 120.0

    _boot_epoch: dict[int, int] = {}
    _epoch_by_computer: dict[str, int] = {}
    _boots_by_computer: dict[str, list[str]] = {}   # start times, in epoch order
    _last_marker: dict[str, float] = {}             # last boot marker per host (GEM4-112)
    # Per host key, so a boot logged as "host" or "HOST.corp" splits a
    # LogonId of "HOST" too (Gemini audit 8-03); a blank one per file (GEM4-63).
    for _pos, _ev in sorted(enumerate(events), key=lambda item: (
        _ev_key(item[1]), _boot_ts(item[1]), item[0]
    )):
        _computer = _ev_key(_ev)
        _epoch = _epoch_by_computer.get(_computer, 0)
        if _is_boot(_ev):
            _t = _boot_ts(_ev)
            _prev = _last_marker.get(_computer)
            _last_marker[_computer] = _t
            if _prev is None or not (0 <= _t - _prev <= _SAME_BOOT_SECS):
                _epoch += 1
                _epoch_by_computer[_computer] = _epoch
                _boots_by_computer.setdefault(_computer, []).append(_norm_ts(_ev.get("timestamp", "")))
        _boot_epoch[id(_ev)] = _epoch

    def _closed_before(sess: "dict | None", ev: dict) -> bool:
        """*ev* comes after *sess*'s 4634: the LogonId was destroyed, so the
        event is not this session's (Gemini audit 8-07).  A 4647 is only the
        user's request: logoff work still runs under the session."""
        off = (sess or {}).get("logoff")
        if off is None or off.get("event_id") != 4634:
            return False
        t = _norm_ts(ev.get("timestamp", ""))
        return bool(t) and t > _norm_ts(off.get("timestamp", ""))

    from evtx_tool.analysis.event_scope import in_scope as _in_scope, SECURITY_AUDITING as _SECA
    # In time order, whatever order the logs were loaded in: an archive loaded
    # after the active log put a later logon first, and the later session's
    # scope ended before it began (Gemini audit 4, GEM4-68).  Ties and events
    # without a time keep their loaded order.
    _computer_raw = [""]
    _blank_n: dict = {}
    for _pos, ev in sorted(enumerate(events), key=lambda item: (_boot_ts(item[1]), item[0])):
        eid      = ev.get("event_id", 0)
        ed       = ev.get("event_data", {}) or {}
        _computer_raw[0] = str(ev.get("computer", "") or "")
        computer = _ev_key(ev)                 # the host key (GEM4-18, GEM4-63)
        boot_epoch = _boot_epoch.get(id(ev), 0)
        # Security-Auditing's IDs only from it, in the Security log: an
        # application writing 4624 elsewhere opened sessions (8-06).
        if eid in (4624, 4634, 4647, 4672, 4688) and not _in_scope(ev, "security", (_SECA,)):
            continue

        if eid == 4624:
            lid = str(ed.get("TargetLogonId", "")).strip()
            if lid in SKIP_IDS:
                continue
            # A 4672 written just before its 4624 already opened a partial
            # session: that is this logon (8-07).  Windows writes it up to
            # ~3.3 s before; "the same second" split a .999 / .001 pair, and
            # every longer gap, into a privilege-only row and a logon with no
            # privilege (Gemini audit 4 validation, VAL4-10): 5 s.
            prev = _latest_session(computer, lid, boot_epoch)
            if (prev is not None and prev["logon"] is None and prev["logoff"] is None
                    and not prev["procs"] and prev["privs"]
                    and all(_before_within(p, ev, PRIV_BEFORE_LOGON_SECS) for p in prev["privs"])):
                sess = prev
            else:
                sess = _new_session(computer, lid, boot_epoch)
            sess["logon"] = ev
            _touch_session(sess, ev)
            linked_raw = str(ed.get("TargetLinkedLogonId", "")).strip()
            if linked_raw and linked_raw not in SKIP_IDS:
                sess["linked_lid_raw"] = linked_raw
            continue

        if eid == 4672:
            lid = str(ed.get("SubjectLogonId", "")).strip()
            if lid in SKIP_IDS:
                continue
            sess = _latest_session(computer, lid, boot_epoch)
            if sess is None or _closed_before(sess, ev):
                sess = _new_session(computer, lid, boot_epoch)
            sess["privs"].append(ev)
            _touch_session(sess, ev)
            continue

        if eid == 4688:
            lid = str(ed.get("SubjectLogonId", "")).strip()
            if lid in SKIP_IDS:
                continue
            sess = _latest_session(computer, lid, boot_epoch)
            if sess is None or _closed_before(sess, ev):
                sess = _new_session(computer, lid, boot_epoch)
            sess["procs"].append(ev)
            _touch_session(sess, ev)
            continue

        if eid in (4634, 4647):
            # 4647: the user logged off (Gemini audit 8-07: ignored, so a
            # session ended by it read "no logoff").  Windows then writes
            # 4634 when the session is destroyed; that 4634 replaces the
            # 4647 as the end.  A 4647 after a 4634 in the same second
            # adds nothing to the end.
            lid = str(ed.get("TargetLogonId", "")).strip()
            if lid in SKIP_IDS:
                continue
            sess = _latest_session(computer, lid, boot_epoch)
            off = (sess or {}).get("logoff")
            if eid == 4647:
                if (sess is None or _closed_before(sess, ev)
                        or (off is not None and off.get("event_id") == 4647)):
                    sess = _new_session(computer, lid, boot_epoch)
                    off = None
                if off is None:
                    sess["logoff"] = ev
            else:
                if sess is None or (off is not None and off.get("event_id") != 4647):
                    sess = _new_session(computer, lid, boot_epoch)
                sess["logoff"] = ev
            _touch_session(sess, ev)

    # ── Post-pass: resolve TargetLinkedLogonId sibling pairs ──────────
    # Windows creates two sessions for elevated logons (split-token/UAC):
    # a filtered-token session and an elevated-token session, each with a
    # TargetLinkedLogonId pointing to the other.  Cross-link them so the
    # browser can annotate and filter both together.
    for (comp, lid), sess_list in raw.items():
        for sess in sess_list:
            linked_raw = sess.get("linked_lid_raw", "")
            if not linked_raw or sess.get("linked_lid"):
                continue
            sibling_list = [s for s in raw.get((comp, lid_key(linked_raw)), [])
                            if s.get("boot_epoch") == sess.get("boot_epoch")]
            if not sibling_list:
                continue
            # Match the sibling whose start time is closest to this session.
            own_ts = sess.get("first_seen_ts", "")
            def _ts_dist(ts_a: str, ts_b: str) -> float:
                try:
                    from datetime import datetime as _dt
                    _fmt = "%Y-%m-%d %H:%M:%S"
                    return abs((_dt.strptime(ts_a[:19].replace("T", " "), _fmt)
                                - _dt.strptime(ts_b[:19].replace("T", " "), _fmt)
                                ).total_seconds())
                except Exception:
                    return float("inf")
            best = min(
                sibling_list,
                key=lambda s: _ts_dist(s.get("first_seen_ts", "") or "", own_ts)
                              if own_ts else 0.0,
                default=sibling_list[0],
            )
            sess["linked_lid"] = linked_raw
            sess["linked_session_key"] = best.get("session_key")
            if not best.get("linked_lid"):
                best["linked_lid"] = sess.get("lid_text") or lid
            if not best.get("linked_session_key"):
                best["linked_session_key"] = sess.get("session_key")

    result: list[dict] = []
    for (_hostkey, _lid_k), sessions in raw.items():
        for idx, sess in enumerate(sessions):
            # The Logon ID as logged: the logon's own text when it is logged.
            lid = str(((sess.get("logon") or {}).get("event_data") or {}).get("TargetLogonId")
                      or sess.get("lid_text") or _lid_k).strip()
            # The host as its first event logged it (the dict key is the
            # folded host key, GEM4-18).
            computer = sess["session_key"][0]
            logon_ev  = sess.get("logon")
            logoff_ev = sess.get("logoff")

            if logon_ev:
                ed         = logon_ev.get("event_data", {}) or {}
                user       = ed.get("TargetUserName") or ed.get("SubjectUserName") or ""
                logon_type = str(ed.get("LogonType", "")).strip()
                start_ts   = str(logon_ev.get("timestamp", "") or "")
            else:
                user = logon_type = start_ts = ""

            scope_start_ts = _norm_ts(start_ts) or sess["first_seen_ts"]

            next_start_ts = ""
            next_start_ts_raw = ""       # full-precision raw parallel (display only)
            for next_sess in sessions[idx + 1:]:
                next_logon = next_sess.get("logon")
                if next_logon:
                    next_start_ts = _norm_ts(next_logon.get("timestamp", ""))
                    if next_start_ts:
                        next_start_ts_raw = str(next_logon.get("timestamp", "") or "")
                        break

            explicit_end_ts = str(logoff_ev.get("timestamp", "") or "") if logoff_ev else ""
            explicit_end_norm = _norm_ts(explicit_end_ts)
            candidate_end = explicit_end_norm
            candidate_end_full = explicit_end_ts            # raw matching explicit_end_norm
            if sess["last_seen_ts"] and sess["last_seen_ts"] > candidate_end:
                candidate_end = sess["last_seen_ts"]
                candidate_end_full = sess["last_seen_ts_raw"]

            # Parallel full-precision end: tracks the raw source of whichever
            # branch wins, so the display can honour µs/ms precision without
            # the pairing logic (which stays on second-precision values).
            if next_start_ts and (not candidate_end or candidate_end >= next_start_ts):
                scope_end_ts = next_start_ts
                scope_end_ts_full = next_start_ts_raw
                scope_end_inclusive = False
            else:
                scope_end_ts = candidate_end
                scope_end_ts_full = candidate_end_full
                scope_end_inclusive = bool(scope_end_ts)
            # The End column keeps the last event seen; the filter scope of a
            # session with no logoff does not: the session may have gone on,
            # and its later events (a 4698 under the same LogonId) were
            # hidden (8-07).  It ends at the next logon of this LogonId or
            # the host's next start, whichever comes first, else stays open.
            filt_end, filt_incl = scope_end_ts, scope_end_inclusive
            if not explicit_end_norm:
                _bounds = [t for t in (next_start_ts,) if t]
                _boots = _boots_by_computer.get(_hostkey, [])
                _ep = sess.get("boot_epoch", 0)
                if _ep < len(_boots) and _boots[_ep]:
                    _bounds.append(_boots[_ep])
                filt_end = min(_bounds) if _bounds else ""
                filt_incl = False

            # Duration only when the log proves BOTH ends: the logon and its
            # logoff.  The scope end above (last event seen, or the next
            # logon's start) bounds the session filter; it is not a logoff,
            # and a duration from it was a number the log never recorded
            # (393 of 406 sessions on a public baseline, Codex audit-2 A2).
            if logon_ev and explicit_end_norm and _norm_ts(start_ts):
                # Pairing uses the normalised values above, but elapsed time
                # must use the raw EVTX timestamps so fractional seconds are
                # not silently discarded.
                dur_str = calc_duration(start_ts, explicit_end_ts)
                # RDP/RemoteInteractive sessions can have disconnect gaps where
                # the session persists but is idle.  Without 4778/4779 events
                # we can only report wall-clock time, so flag it clearly.
                # 12 (CachedRemoteInteractive) is a remote desktop logon too
                # (Claude audit 4, L1-12).
                if logon_type in ("10", "12"):
                    dur_str += " (wall clock)"
                duration = dur_str
            elif logon_ev:
                duration = "Unavailable (no logoff in log)"
            else:
                duration = "Unavailable (no logon in log)"

            has_dangerous = any(
                any(dp in str((p.get("event_data") or {}).get("PrivilegeList", ""))
                    for dp in DANGEROUS_PRIVS)
                for p in sess.get("privs", [])
            )

            result.append({
                "session_key":         sess["session_key"],
                "lid":                 lid,
                "user":                user,
                "computer":            computer,
                "logon_type":          logon_type,
                "logon_type_label":    TYPE_NAMES.get(logon_type, f"Type {logon_type}") if logon_type else "",
                "initiation":          TYPE_INITIATION.get(logon_type, "") if logon_type else "",
                "start_ts":            start_ts,
                "end_ts":              scope_end_ts,
                "end_ts_full":         scope_end_ts_full,   # raw, display precision only
                "scope_start_ts":      scope_start_ts,
                "scope_end_ts":        filt_end,
                "scope_end_inclusive": filt_incl,
                "duration":            duration,
                "logoff_ts":           explicit_end_ts,     # raw; "" when no logoff is logged
                "last_seen_ts_full":   sess["last_seen_ts_raw"] or explicit_end_ts,
                "proc_count":          len(sess.get("procs", [])),
                "priv_count":          len(sess.get("privs", [])),
                "has_dangerous":       has_dangerous,
                "logon_ev":            logon_ev,
                # the file of its logon (or logoff): a blank Computer is keyed per file (GEM4-20)
                "source_file":         str((logon_ev or logoff_ev or {}).get("source_file")
                                           or (logon_ev or logoff_ev or {}).get("_source_file") or ""),
                "source_files":        sorted(f for f in sess["source_files"] if f),
                "related_keys":        frozenset(sess["related_keys"]),
                "linked_related_keys": frozenset(sess["related_keys"]),
                "linked_lid":          sess.get("linked_lid", ""),
                "linked_session_key":  sess.get("linked_session_key"),
            })

    # Post-pass: compute union time window for linked sibling pairs so the
    # session filter can span both sessions without cutting off events from
    # whichever sibling has the wider scope. Also carry the union of related
    # record keys so the JM fallback path can include both siblings when the
    # DuckDB query path is unavailable.
    _by_key: dict[tuple[str, str, int], dict] = {
        s["session_key"]: s for s in result
    }
    for _sd in result:
        _lnk_key = _sd.get("linked_session_key")
        if not _lnk_key:
            continue
        _sib = _by_key.get(_lnk_key)
        if not _sib:
            continue
        _starts = [t for t in (_sd["scope_start_ts"], _sib["scope_start_ts"]) if t]
        _ends   = [t for t in (_sd["scope_end_ts"],   _sib["scope_end_ts"])   if t]
        _union_start = min(_starts) if _starts else ""
        # One sibling still open: the union is open too.
        _union_end   = max(_ends) if len(_ends) == 2 else ""
        _sd_end = _sd.get("scope_end_ts") or ""
        _sib_end = _sib.get("scope_end_ts") or ""
        if _sd_end and _sib_end:
            if _sib_end > _sd_end:
                _union_end_inclusive = bool(_sib.get("scope_end_inclusive"))
            elif _sib_end < _sd_end:
                _union_end_inclusive = bool(_sd.get("scope_end_inclusive"))
            else:
                _union_end_inclusive = (
                    bool(_sd.get("scope_end_inclusive"))
                    or bool(_sib.get("scope_end_inclusive"))
                )
        else:
            _union_end_inclusive = False
        _sd["linked_scope_start_ts"] = _union_start
        _sib["linked_scope_start_ts"] = _union_start
        _sd["linked_scope_end_ts"]   = _union_end
        _sib["linked_scope_end_ts"]   = _union_end
        _sd["linked_scope_end_inclusive"] = _union_end_inclusive
        _sib["linked_scope_end_inclusive"] = _union_end_inclusive
        _union_keys = frozenset(set(_sd["related_keys"]) | set(_sib["related_keys"]))
        _sd["linked_related_keys"] = _union_keys
        _sib["linked_related_keys"] = _union_keys
        # The filter covers both, so their logs are both sessions' logs.
        _sd["source_files"] = _sib["source_files"] = sorted({*_sd["source_files"], *_sib["source_files"]})

    result.sort(key=lambda s: (s["scope_start_ts"], s["computer"], s["lid"]))
    return result


def calc_duration(start: str, end: str) -> str:
    try:
        def _parse(s: str) -> datetime:
            return datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
        td      = _parse(end) - _parse(start)
        secs    = td.total_seconds()
        # A negative span (logoff before logon) means clock skew or a reused
        # LogonId — surface it instead of hiding the sign with abs() and
        # showing a plausible-looking positive duration (mirrors the WiFi
        # session builder's out-of-order handling).
        if secs < 0:
            return "⚠ Out-of-order"
        total   = int(secs)
        h, rem  = divmod(total, 3600)
        m, sec  = divmod(rem, 60)
        frac = secs - total
        sec_label = (str(sec) if frac == 0 else
                     f"{sec + frac:.6f}".rstrip("0").rstrip("."))
        if h > 0:
            return f"{h}h {m:02d}m {sec_label.zfill(2)}s"
        elif m > 0:
            return f"{m}m {sec_label}s"
        else:
            return f"{sec_label}s"
    except Exception:
        return "?"


def session_for(sessions, host, logon_id, at, hostmap=None):
    """The session of *host* and *logon_id* that covers time *at* (ISO), or None.

    A short name and its FQDN are one machine (process_index.hosts_compatible):
    the process index keys "WS1.corp.example" while the 4624 recorded "WS1",
    and the exact comparison found no session for any process (Claude audit 4,
    L3-02)."""
    from evtx_tool.core.host_identity import iso_z, name_key
    from evtx_tool.analysis.process_index import UNKNOWN, hosts_compatible
    lid = lid_key(logon_id)                      # as a number (VAL4-10)
    host = str(host or "")
    if not host.startswith(UNKNOWN):            # a blank-host key names its file: keep it whole
        host = name_key(host)[0]
    best = None
    for s in sessions:
        if (lid_key(s.get("lid")) != lid
                or not hosts_compatible(session_host_key(s), host, hostmap)
                or not session_covers(s, at)):
            continue
        if best is None or iso_z(s.get("start_ts")) > iso_z(best.get("start_ts")):
            best = s
    return best


def session_host_key(sess) -> str:
    """The process-index host key of *sess*: its Computer normalised, or -- a
    blank Computer -- the unknown host of the file its logon came from, as
    process_index keys a blank Computer per file (Gemini audit 4, GEM4-20)."""
    from evtx_tool.core.host_identity import name_key
    from evtx_tool.analysis.process_index import UNKNOWN, _unknown_key
    key = name_key(str(sess.get("computer") or ""))[0]
    if key == UNKNOWN:
        return _unknown_key(sess.get("source_file"))
    return key


def session_covers(sess, at) -> bool:
    """True when time *at* falls in *sess*'s scope.  The scope is kept in whole
    seconds (as the session filter in both modes), so *at* is compared at the
    second: a process at .500 before a logoff at .900 of the same second is in
    the session (Gemini audit 4, GEM4-20)."""
    from evtx_tool.core.host_identity import iso_z
    t = iso_z(at)[:19]
    st = iso_z(sess.get("scope_start_ts") or sess.get("start_ts"))[:19]
    en = iso_z(sess.get("scope_end_ts") or "")[:19]
    if not t or not st or t < st:
        return False
    if not en:
        return True
    return t <= en if sess.get("scope_end_inclusive", True) else t < en
