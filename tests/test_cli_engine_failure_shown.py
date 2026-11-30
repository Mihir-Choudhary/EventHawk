"""CLI: an engine failure is reported as itself, and 0 threads is refused.

Gemini audit 4, GEM4-90 (reproduced by Claude): parse (with its live
display) and interactive ran the engine in try / finally; when the engine
raised, the finally block printed a summary of all_events, which was never
set, so the user saw UnboundLocalError instead of the real error.  And
interactive accepted 0 (or fewer) for "Max threads".

The engine and the live display are stand-ins; the commands are the real code.
Run: python tests/test_cli_engine_failure_shown.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


class Boom(RuntimeError):
    pass


def main() -> int:
    from types import SimpleNamespace
    from click.testing import CliRunner
    import evtx_tool.cli as C
    seen_threads = []

    class Engine:
        def __init__(self, *a, max_workers=None, **k):
            seen_threads.append(max_workers)
            self.state = SimpleNamespace(errors=[], warnings=[], benign_warnings=[], failed_files=0,
                                         snapshot=lambda: {})
            self._on_progress = None

        def run(self, files, fc):
            raise Boom("synthetic engine failure")

    class TUI:
        def __init__(self, *a, **k): pass
        def set_context(self, **k): pass
        def update_state(self, *a, **k): pass
        def start(self): pass
        def stop(self): pass
        def print_summary(self, *a, **k): pass

    d = tempfile.mkdtemp(prefix="eh_engfail_")
    f = os.path.join(d, "a.evtx")
    open(f, "wb").close()
    real = (C.ProcessingEngine, C.EVTXParserTUI, C._collect_evtx_files, C.time.sleep)
    C.ProcessingEngine, C.EVTXParserTUI = Engine, TUI
    C._collect_evtx_files = lambda paths, *a, **k: [f]
    C.time.sleep = lambda s: None
    try:
        r = CliRunner().invoke(C.cli, ["parse", f])
        check("parse (live display): the engine's own error is raised, not UnboundLocalError",
              isinstance(r.exception, Boom), repr(r.exception))
        # profiles: none; ATT&CK n; IOC n; correlate n; output: console; threads 0, then 2
        r = CliRunner().invoke(C.cli, ["interactive", d], input="\nn\nn\nn\n\n0\n2\n")
        check("interactive: the engine's own error is raised", isinstance(r.exception, Boom), repr(r.exception))
        check("interactive: 0 threads is refused and asked again", seen_threads and seen_threads[-1] == 2
              and 0 not in seen_threads, seen_threads)
    finally:
        C.ProcessingEngine, C.EVTXParserTUI, C._collect_evtx_files, C.time.sleep = real
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
