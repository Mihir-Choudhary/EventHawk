"""Sentinel: a spoofed dead parent stays out of ancestry; damaged files are salvaged.

Gemini audit 4 validation, VAL4-11 (reproduced by Claude):
  - cmd.exe claimed an explorer.exe that had already exited (PPID_MISMATCH
    flagged on cmd.exe), then started powershell.exe: powershell.exe's chain
    still went up to the spoofed explorer.exe, so it matched the baseline
    completely (depth score 0.0 instead of 0.333).
  - a Sysmon process with no parent GUID was never checked by PID: a dead
    parent was not flagged.
  - the baseline builder recorded the spoofed parent's name as a real
    lineage (the scorer already named it "<spoofed parent: ...>").
  - Sentinel's parser had no chunk salvage: a damaged first chunk lost every
    target event EventHawk recovers.
Synthetic events; the salvage check uses a damaged copy of a corpus log in a
temp folder (EVTX_TEST_LOGS / EVTX_TEST_LOGS_ONLINE; skipped without one).

Run: python tests/test_sentinel_spoof_salvage.py
"""
import glob
import os
import shutil
import struct
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, s, name, pid=0, ppid=0, guid="", pguid="", parent=""):
    from sentinel.models import RawEvent
    return RawEvent(timestamp=T0 + timedelta(seconds=s), host="H", event_id=eid, process_guid=guid, pid=pid,
                    ppid=ppid, parent_guid=pguid, process_name=name, process_path="C:\\x\\" + name,
                    parent_name=parent, parent_path="", cmdline=name, user="u", integrity_level="", image_hash="")


def main() -> int:
    from sentinel.analysis.lineage import LineageTracker
    from sentinel.analysis.normalizer import normalize_procname as n
    from sentinel.analysis.engine import scored_parent
    t = LineageTracker()
    t.process_event(ev(4688, 0, "explorer.exe", pid=100, ppid=4, parent="userinit.exe"))
    t.process_event(ev(4689, 10, "explorer.exe", pid=100))                       # exits
    cmd = ev(4688, 20, "cmd.exe", pid=200, ppid=100, parent="explorer.exe")      # claims the dead one
    rp = t.process_event(cmd)
    check("the spoofed claim is flagged on cmd.exe", "PPID_MISMATCH" in cmd.flags)
    ps = ev(4688, 30, "powershell.exe", pid=300, ppid=200, parent="cmd.exe")
    rp2 = t.process_event(ps)
    chain = t.get_ancestry_chain(ps, n("powershell.exe"), scored_parent(rp2, ps))
    check("powershell.exe's ancestry stops above cmd.exe at the spoofed (unknown) level",
          chain == [n("powershell.exe"), n("cmd.exe"), "<spoofed parent: " + n("explorer.exe") + ">"], chain)
    # Gemini audit 5, GEM5-03: stopping with no level left the chain [ps, cmd],
    # a full match of a baseline [ps, cmd, explorer]: depth score 0.0.
    from sentinel.baseline.trie import AncestryTrie
    trie = AncestryTrie()
    trie.insert([n("powershell.exe"), n("cmd.exe"), n("explorer.exe")])
    d, ln = trie.query_scored(chain)
    score = round(1.0 - d / ln, 3) if ln else 0.0
    check("its depth score against a baseline [ps, cmd, explorer] is 0.333", score == 0.333, (d, ln, score))

    t = LineageTracker()
    t.process_event(ev(1, 0, "explorer.exe", pid=110, guid="{G1}", parent="userinit.exe"))
    t.process_event(ev(5, 10, "explorer.exe", pid=110, guid="{G1}"))
    child = ev(1, 20, "cmd.exe", pid=210, ppid=110, guid="{G2}", pguid="", parent="explorer.exe")
    t.process_event(child)
    check("Sysmon, no parent GUID: a dead parent found by PID is flagged", "PPID_MISMATCH" in child.flags,
          sorted(child.flags))

    from sentinel.baseline.builder import _normalize_all
    evs = [ev(4688, 0, "explorer.exe", pid=100, ppid=4, parent="userinit.exe"), ev(4689, 10, "explorer.exe", pid=100),
           ev(4688, 20, "cmd.exe", pid=200, ppid=100, parent="explorer.exe")]
    norm = [x for x in _normalize_all(evs) if x.proc_norm == n("cmd.exe")]
    check("the baseline does not record the spoofed parent as a lineage",
          norm and norm[0].parent_norm != n("explorer.exe"), [x.parent_norm for x in norm])

    # chunk salvage on a damaged first chunk
    roots = [os.environ.get(v, "") for v in ("EVTX_TEST_LOGS", "EVTX_TEST_LOGS_ONLINE")]
    src = next((f for r in roots if r for f in glob.glob(os.path.join(r, "**", "*ysmon*.evtx"), recursive=True)
                if os.path.getsize(f) >= 4096 + 3 * 65536), None)
    if src is None:
        print("  (salvage check skipped: no multi-chunk Sysmon log under EVTX_TEST_LOGS)")
    else:
        from sentinel.analysis.parser import parse_evtx_files
        d = tempfile.mkdtemp(prefix="eh_sentsalv_")
        try:
            p = os.path.join(d, "damaged.evtx")
            with open(src, "rb") as fh:
                data = bytearray(fh.read())
            whole = parse_evtx_files([Path(src)])
            data[4096:4096 + 8] = b"\x00" * 8                                    # chunk 0's magic gone
            with open(p, "wb") as fh:
                fh.write(data)
            got = parse_evtx_files([Path(p)])
            check("a damaged first chunk: Sentinel still reads the other chunks' target events",
                  len(got) > 0 and len(got) <= len(whole), (len(got), len(whole)))
        finally:
            shutil.rmtree(d, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
