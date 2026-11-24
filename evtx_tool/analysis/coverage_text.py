"""Every data-coverage sentence the 2.0 views, their exports and the case pack show.

One place, keyed by feature, section, state and what is missing, so the
banner, the HTML / PDF / JSON exports and the case pack say the same thing.
Plain text (shown with Qt.PlainText, escaped in exports).  Rules: say what is
missing, what that changes and what to do; "observed in the loaded logs",
never "complete"; an absent event type is never explained as a Sysmon
configuration choice; no event is not no activity.
"""
from __future__ import annotations

from evtx_tool.analysis.coverage import REQUIREMENTS, S, Need, State

FULL_LINE = "Data coverage: the event types this view uses were observed in the loaded logs."

ALWAYS_PERSISTENCE = ("The logs show changes inside the period they cover. Items created before the logs begin "
                      "do not appear, and 'deleted' means a deletion was logged.")

P1 = ("No Sysmon events were found in the loaded logs. This view normally uses Sysmon for file, registry, network, "
      "DLL and injection activity. Process starts are shown from Security 4688 instead, so this picture is "
      "incomplete: no hashes, no activity sections, and parent links are less reliable. If Sysmon logs exist for "
      "these machines, add them and parse again.")
P1_NO_STARTS = ("Sysmon events were found, but no Sysmon process starts (Event ID 1) in the loaded logs. Process "
                "starts are shown from Security 4688 instead, so this picture is incomplete: no hashes, and parent "
                "links are less reliable.")
# Only what the log shows: the value is missing.  The audit setting is the
# usual reason, but the events do not prove its state (Codex H-07).
P2 = ("Security 4688 events here have no command line. Windows writes it only when the audit setting \"Include "
      "command line in process creation events\" is on, and it is off by default, so that is the usual reason. "
      "Those command lines show as \"Unavailable\": they are not recorded in these events, which does not mean "
      "the process ran without one.")
P2_SOME = ("Some Security 4688 events here have no command line. Windows writes it only when the audit setting "
           "\"Include command line in process creation events\" is on, and it is off by default, so that is the "
           "usual reason. Those command lines show as \"Unavailable\": they are not recorded in these events, "
           "which does not mean the process ran without one.")
P4 = ("Sysmon events were found for some hosts only (listed under Details). Processes on the other hosts are shown "
      "from Security 4688 and marked limited.")
P5 = ("No process start events (Sysmon 1 or Security 4688) were found in the loaded logs, so this view cannot be "
      "used. Process creation auditing is off by default on Windows; if you have Sysmon or Security logs with it, "
      "add them and parse again.")

N1 = ("Network Provenance needs Sysmon Event ID 3 (network connection) and 22 (DNS query). No Sysmon events were "
      "found in the loaded logs, so this view cannot be used. Sysmon is not enabled on Windows by default. If you "
      "have Sysmon logs for these machines, add them and parse again.")
N1_SYSMON = ("Sysmon events were found, but none of type 3 or 22 in the loaded logs, so this view cannot be used.")
N2 = ("No DNS query events (Sysmon 22) in the loaded logs: domain columns and both DNS-based filters are "
      "Unavailable. This is not evidence that no lookups happened.")
N3 = ("No network connection events (Sysmon 3) in the loaded logs: connection columns and 'Resolved, no observed "
      "connection' are Unavailable.")
N4 = ("Sysmon network connection (3) and DNS query (22) events were found for some hosts only (listed under "
      "Details). Rows from the other hosts are limited.")
N_OVERLAP = ("Sysmon network connection (3) and DNS query (22) events do not overlap in time on {hosts}: the two "
             "'no observed' filters are Unavailable there.")
N_SPLIT = ("Sysmon network connection (3) and DNS query (22) events are not both in the loaded logs for {hosts}: "
           "lookups and connections cannot be linked there, and the 'no observed' filters are Unavailable.")
N_NO_OBSERVED = ("The 'no observed' filters need Sysmon Event ID 3 and 22 observed over the same time on a host; "
                 "that is not the case in the loaded logs.")

TASKS_NO_SECURITY = ("Security 4698 not in the loaded logs; scheduled-task creation may be hidden unless the "
                     "TaskScheduler log is loaded.")
TASKS_SCHEDULER_ONLY = ("Scheduled tasks: Security Event ID 4698-4702 not in the loaded logs; tasks are shown from "
                        "the TaskScheduler log only, so this list may be incomplete.")


def _hosts(hs) -> str:
    return ", ".join(hs)


def _labels(keys) -> str:
    return " or ".join(S[k].label for k in keys)


def _limited(n: Need) -> str:
    return f" Limited hosts: {_hosts(n.limited_hosts)}." if n.limited_hosts else ""


def _process_overall(n: Need) -> str:
    if n.state is State.FULL:
        return FULL_LINE
    if n.state is State.UNAVAILABLE:
        return P5
    if not n.sysmon_seen:
        text = P1
    elif "sysmon_start" not in n.present:
        text = P1_NO_STARTS
    else:
        text = P4 + _limited(n)
    if n.cmdline_missing == "all":
        text += "\n" + P2
    elif n.cmdline_missing == "some":
        text += "\n" + P2_SOME
    return text


def _network_overall(n: Need) -> str:
    if n.state is State.FULL:
        return FULL_LINE
    if n.state is State.UNAVAILABLE:
        return N1 if not n.sysmon_seen else N1_SYSMON
    lines = []
    if "dns" in n.missing:
        lines.append(N2)
    if "network" in n.missing:
        lines.append(N3)
    if n.no_overlap_hosts:
        lines.append(N_OVERLAP.format(hosts=_hosts(n.no_overlap_hosts)))
    if n.limited_hosts and not ("dns" in n.missing or "network" in n.missing):
        lines.append(N4 + _limited(n))
    elif n.one_type_hosts and not ("dns" in n.missing or "network" in n.missing):
        # Both types exist, but never on one host (FH-14): no host can link them.
        lines.append(N_SPLIT.format(hosts=_hosts(n.one_type_hosts)))
    return "\n".join(lines) or FULL_LINE


def _section(feature: str, section: str, n: Need) -> str:
    req = REQUIREMENTS[(feature, section)]
    if n.state is State.FULL:
        return FULL_LINE
    if n.state is State.UNAVAILABLE:
        return f"Needs {_labels(req.full + req.partial)}, not in the loaded logs."
    absent = [h for h, s in n.per_host.items() if s is not State.FULL]
    return f"Needs {_labels(req.full + req.partial)}, not in the loaded logs for {_hosts(absent)}."


def _persistence(section: str, n: Need) -> str:
    req = REQUIREMENTS[("persistence", section)]
    if n.state is State.FULL:
        return FULL_LINE
    if section == "tasks":
        if n.state is State.UNAVAILABLE:
            return TASKS_NO_SECURITY
        if "sec_tasks" in n.missing:
            return TASKS_SCHEDULER_ONLY
    if n.state is State.UNAVAILABLE:
        return f"{req.label}: needs {_labels(req.full)}, not in the loaded logs, so this list may miss them."
    if any(k in n.missing for k in req.full):
        return (f"{req.label}: {_labels(req.full)} not in the loaded logs, so this list may be incomplete."
                + _limited(n))
    return f"{req.label}: observed for some hosts only, so this list may be incomplete." + _limited(n)


def inventory_lines(cov) -> list:
    """What the loaded inputs lost, one sentence each: files that could not be
    read, files read only in part, rows lost in storage.  Every view's banner
    Details and every export / case pack states them (FH-06): a view can be
    "Full" by event type while an input it needed was never read."""
    out = []
    for f in cov.failed_files():
        if f.path.startswith("["):
            out.append(f"{f.path}: {f.error}.")
        else:
            out.append(f"{f.path} could not be read ({f.error}); its events are not in this view.")
    for f in cov.cut_files():
        if f.error:
            continue
        parts = []
        if f.skipped:
            parts.append(f"{f.skipped:,} record(s) could not be read")
        if f.truncated:
            parts.append("reading stopped before the end of the file")
        out.append(f"{f.path}: {'; '.join(parts)} ({f.events:,} event(s) read); this view may miss events.")
    empty = cov.empty_files()
    if empty:
        out.append(f"{len(empty):,} input file(s) held no events.")
    return out


def details_lines(cov, feature: str) -> list:
    """The banner's Details: each host and what the view can show there, then
    the inputs that were lost (FH-06)."""
    from evtx_tool.analysis.coverage import SECTIONS, need
    out = ["Per host:"]
    if feature == "persistence":
        per = {}
        for m in SECTIONS["persistence"]:
            req = REQUIREMENTS[("persistence", m)]
            for h, st in need(cov, "persistence", m).per_host.items():
                per.setdefault(h, []).append(f"{req.label or m} {st.value}")
        out += [f"  {h}: " + "; ".join(v) for h, v in sorted(per.items())] or ["  no hosts in the loaded logs"]
    else:
        n = need(cov, feature, "overall")
        out += [f"  {h}: {st.value}" for h, st in sorted(n.per_host.items())] or ["  no hosts in the loaded logs"]
    inv = inventory_lines(cov)
    out.append("Inputs:")
    if not cov.inventory.files:
        # No outcome is known: never claim a complete read from an absence (FUL-01).
        out += [f"  {x}" for x in inv] or ["  how the input files were read is not known; "
                                           "check the parse warnings."]
        return out
    out += [f"  {x}" for x in inv] or ["  every input file was read in full."]
    return out


def note(feature: str, section: str, n: Need) -> str:
    """The coverage sentence(s) for *feature* / *section* given ``coverage.need``'s answer."""
    if feature == "process" and section == "overall":
        return _process_overall(n)
    if feature == "network" and section == "overall":
        return _network_overall(n)
    if feature == "network" and section == "no_observed":
        if n.state is State.FULL:
            return FULL_LINE
        if n.state is State.UNAVAILABLE:
            return N_NO_OBSERVED
        ok = [h for h, s in n.per_host.items() if s is State.FULL]
        return f"The 'no observed' filters are available only for: {_hosts(ok)}."
    if feature == "persistence":
        return _persistence(section, n)
    return _section(feature, section, n)


PERIOD_LINE = ("Like every list here, it shows only changes inside the period the logs cover: items set up before "
               "the logs begin do not appear.")


def _few(hs, most: int = 6) -> str:
    hs = list(hs)
    if len(hs) <= most:
        return _hosts(hs)
    return f"{len(hs)} hosts: {_hosts(hs[:5])} and {len(hs) - 5} more (all under Details)"


def persistence_mechanism_note(section: str, n: Need, found: int = 0) -> str:
    """The Persistence banner when one mechanism is chosen (user 2026-11-23):
    covered / partly covered / not covered, the logs it needs, which hosts
    have them; then the period every list here is limited to."""
    req = REQUIREMENTS[("persistence", section)]
    label = req.label or section
    need = _labels(req.full) + (f" (or, for part of it, {_labels(req.partial)})" if req.partial else "")
    ok = sorted(h for h, s in n.per_host.items() if s is State.FULL)
    part = sorted(h for h, s in n.per_host.items() if s is State.PARTIAL)
    no = sorted(h for h, s in n.per_host.items() if s is State.UNAVAILABLE)
    why = _persistence(section, n).replace(_limited(n), "")
    if why.startswith(label + ": "):
        why = why[len(label) + 2:]
        why = why[:1].upper() + why[1:]
    if n.state is State.FULL:
        where = f" for every host ({_few(ok)})" if ok else ""
        head = (f"{label}: covered. It needs {need}, and the loaded logs hold it{where}. The list shows what those "
                "logs recorded; it does not prove nothing else was set up.")
    elif n.state is State.UNAVAILABLE and found:
        # Never deny evidence that is on screen (audit 2.0i I-03).
        head = (f"{label}: not fully covered. The loaded logs hold {found} item{'s' if found != 1 else ''} for it "
                f"(listed below), but not {need}, the events that would show it in full, so other items may be "
                "missing.")
    elif n.state is State.UNAVAILABLE:
        head = f"{label}: not covered. {why} Nothing can be said either way about this mechanism."
    else:
        bits = []
        if ok:
            bits.append(f"Hosts with the logs it needs: {_few(ok)}.")
        if part:
            bits.append(f"Hosts with part of them: {_few(part)}.")
        if no:
            bits.append(f"Hosts without them: {_few(no)}.")
        head = f"{label}: partly covered. It needs {need}. {why}" + (" " + " ".join(bits) if bits else "")
    return f"{head} {PERIOD_LINE}"
