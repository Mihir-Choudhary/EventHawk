"""CLI diff compares an Event ID per provider, and counts copies of a log once.

Gemini audit 4 validation, VAL4-01 (reproduced by Claude): diff counted bare
Event IDs.  Application's EID 1 in the baseline hid every Sysmon EID 1
(process creation) of the incident: 0 of 96 were exported, and Sysmon 12/13
read as "volume drops" against Application 12/13.  And an incident folder
holding two copies of one log doubled every count: every Event ID "spiked".
Each Event ID is now keyed with its provider (shown in the tables), and
copies of the same record are collapsed on each side.

Synthetic events; the two parses are replaced by a stand-in that returns them
(the comparison, printing and export selection are the real code).
Run: python tests/test_cli_diff_provider_copies.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SYS = "Microsoft-Windows-Sysmon"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(prov, chan, eid, n, src="a.evtx"):
    return {"event_id": eid, "provider": prov, "channel": chan, "computer": "H", "source_file": src,
            "timestamp": f"2026-01-01T00:{n // 60 % 60:02d}:{n % 60:02d}.000000Z", "record_id": n,
            "event_data": {"N": str(n)}}


def run(base, inc, extra=()):
    from click.testing import CliRunner
    import evtx_tool.cli as C
    runs = iter([base, inc])
    exported = []

    class Engine:
        def __init__(self, *a, **k):
            from types import SimpleNamespace
            self.state = SimpleNamespace(errors=[], warnings=[], benign_warnings=[], failed_files=0)

        def run(self, files, fc):
            return next(runs)

    real = (C.ProcessingEngine, C._collect_evtx_files, C.export)
    C.ProcessingEngine = Engine
    C._collect_evtx_files = lambda paths: ["x.evtx"]
    C.export = lambda evs, out, fmt, **k: (exported.extend(evs), len(evs))[1]
    try:
        r = CliRunner().invoke(C.cli, ["diff", "base", "inc", "-o", "out.csv", *extra], terminal_width=200)
    finally:
        C.ProcessingEngine, C._collect_evtx_files, C.export = real
    return r, exported


def main() -> int:
    base = [ev("Application Error", "Application", 1, i) for i in range(171)] + \
           [ev("App", "Application", 13, 200 + i) for i in range(39)]
    inc = [ev(SYS, "Microsoft-Windows-Sysmon/Operational", 1, 1000 + i) for i in range(96)] + \
          [ev(SYS, "Microsoft-Windows-Sysmon/Operational", 13, 2000 + i) for i in range(4)]
    r, exported = run(base, inc)
    check("diff ran", r.exit_code == 0, str(r.exception)[:200])
    sys1 = [e for e in exported if e["provider"] == SYS and e["event_id"] == 1]
    check("all 96 Sysmon EID 1 are exported as new", len(sys1) == 96, len(sys1))
    check("the provider is printed beside the Event ID", SYS in r.output)
    drops_section = r.output.split("VOLUME DROPS")[1] if "VOLUME DROPS" in r.output else ""
    check("Sysmon 13 is not a 'drop' of Application 13 (39 -> 4)", "39" not in drops_section, drops_section[:200])

    one = [ev(SYS, "Microsoft-Windows-Sysmon/Operational", 1, i) for i in range(50)]
    copies = one + [dict(e, source_file="a - Copy.evtx") for e in one]
    r, exported = run(one, copies, ["--spike-factor", "2.0"])
    check("two copies of the baseline's log are no spike", "VOLUME SPIKES" not in r.output and not exported,
          (len(exported), "VOLUME SPIKES" in r.output))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
