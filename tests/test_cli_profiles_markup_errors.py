"""CLI: names are printed as text, and profile / export errors are messages.

Gemini audit 4 validation, VAL4-06, and GEM4-87 (reproduced by Claude):
  - a profile name such as "[/red]bad" was read as Rich markup: profiles
    show, parse --profile and diff --profile crashed with MarkupError;
  - profiles export / import of a missing profile or file, and create or
    import of a name that exists, dumped a Python traceback;
  - profiles delete of a missing or built-in profile printed a failure and
    exited 0;
  - parse -o onto an .evtx file (refused, to protect evidence) dumped a
    traceback.
Each is now a one-line message and a non-zero exit.

Profiles are kept in a temp folder.
Run: python tests/test_cli_profiles_markup_errors.py
"""
import json
import os
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="eh_cliprof_")
os.environ["EVENTHAWK_SETTINGS_DIR"] = os.path.join(TMP, "settings")
os.environ["EVENTHAWK_PROFILE_DIR"] = os.path.join(TMP, "profiles")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def invoke(*args, input=None):
    from click.testing import CliRunner
    import evtx_tool.cli as C
    r = CliRunner().invoke(C.cli, list(args), input=input, terminal_width=200)
    tb = r.exception is not None and not isinstance(r.exception, SystemExit)
    return r, tb


def main() -> int:
    import evtx_tool.cli as C
    from evtx_tool.profiles.manager import ProfileManager
    real_pm = C.ProfileManager
    C.ProfileManager = lambda *a, **k: ProfileManager(user_dir=os.path.join(TMP, "profiles")) \
        if "user_dir" in ProfileManager.__init__.__code__.co_varnames else ProfileManager()
    bad = "[/red]bad"
    try:
        r, tb = invoke("profiles", "show", bad)
        check("profiles show '[/red]bad': a message, exit 1", not tb and r.exit_code == 1 and bad in r.output,
              (r.exit_code, repr(r.exception)[:80]))
        r, tb = invoke("profiles", "export", "NO-SUCH-PROFILE", os.path.join(TMP, "o.json"))
        check("profiles export of a missing profile: a message, exit 1", not tb and r.exit_code == 1,
              (r.exit_code, repr(r.exception)[:80]))
        r, tb = invoke("profiles", "import", os.path.join(TMP, "missing.json"))
        check("profiles import of a missing file: a message, exit 1", not tb and r.exit_code == 1,
              (r.exit_code, repr(r.exception)[:80]))
        r, tb = invoke("profiles", "delete", "NO-SUCH-PROFILE", "--yes")
        check("profiles delete of a missing profile exits non-zero", not tb and r.exit_code != 0, r.exit_code)
        r, tb = invoke("profiles", "create", "--name", "dup1", "--description", "", "--event-ids", "4624",
                       "--sources", "")
        r, tb = invoke("profiles", "create", "--name", "dup1", "--description", "", "--event-ids", "4624",
                       "--sources", "")
        check("profiles create of an existing name: a message, exit 1", not tb and r.exit_code == 1,
              (r.exit_code, repr(r.exception)[:80]))
        p = os.path.join(TMP, "dup.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump({"name": "dup1", "event_ids": [4624]}, fh)
        r, tb = invoke("profiles", "import", p)
        check("profiles import of an existing name: a message, exit 1", not tb and r.exit_code == 1,
              (r.exit_code, repr(r.exception)[:80]))
        r, tb = invoke("profiles", "create", "--name", bad, "--description", "", "--event-ids", "4625",
                       "--sources", "")
        check("profiles create '[/red]bad': no markup crash", not tb, repr(r.exception)[:80])
    finally:
        C.ProfileManager = real_pm
    # --profile with markup, through the shared builder used by parse and diff
    real = (C._collect_evtx_files, C.ProcessingEngine)
    C._collect_evtx_files = lambda paths: ["x.evtx"]
    try:
        r, tb = invoke("diff", "base", "inc", "--profile", bad)
        check("diff --profile '[/red]bad': a message, no MarkupError", not tb and r.exit_code != 0,
              (r.exit_code, repr(r.exception)[:80]))

        class Engine:                       # a clean run with one new event
            def __init__(self, *a, **k):
                from types import SimpleNamespace
                self.state = SimpleNamespace(errors=[], warnings=[], benign_warnings=[], failed_files=0)
                self._n = 0

            def run(self, files, fc):
                Engine.calls = getattr(Engine, "calls", 0) + 1
                return [] if Engine.calls % 2 else [{"event_id": 7, "provider": "P", "timestamp": "2026-01-01T00:00:00Z"}]
        C.ProcessingEngine = Engine
        target = os.path.join(TMP, "target.evtx")
        with open(target, "wb") as fh:
            fh.write(b"ElfFile\x00" + b"\x00" * 120)
        r, tb = invoke("diff", "base", "inc", "-o", target)
        with open(target, "rb") as fh:
            kept = fh.read(8) == b"ElfFile\x00"
        check("-o onto an .evtx file: refused with a message and exit 1, the file kept",
              not tb and r.exit_code == 1 and kept, (r.exit_code, repr(r.exception)[:80], kept))
    finally:
        C._collect_evtx_files, C.ProcessingEngine = real
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
