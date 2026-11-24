"""PowerShell History salvages a log whose file header is damaged.

Gemini audit GEM3-02, confirmed: the PowerShell History worker ran the chunk
salvage only after it had read at least one record ("if read").  A damaged
file header fails when the file is opened, before any record, so every intact
chunk -- every script block and command record in it -- was thrown away with
"could not be read".  The parse engines were fixed for the same case in
183cbcc; this worker was not.  Now an open (or first-chunk) failure on a file
with valid chunks runs the salvage, and the damage is still stated.

Real corpus PowerShell log (EVTX_TEST_LOGS), copied to a temporary folder and
damaged there; skipped without the corpus.  The intact copy's extraction is
the expected count.
Run: QT_QPA_PLATFORM=offscreen python tests/test_ps_history_damaged_header.py
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
CHECKS = []
NAME = "Microsoft-Windows-PowerShell%4Operational.evtx"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def finish() -> int:
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


def run(path):
    from evtx_tool.gui.ps_worker import PSWorker
    out = tempfile.mkdtemp(prefix="ps_dmg_out_")
    got = {}
    w = PSWorker([path], out)
    w.extraction_done.connect(lambda s: got.update(summary=s))
    w.extraction_error.connect(lambda tb: got.update(error=tb))
    w.run()
    try:
        with open(os.path.join(out, "ps_extraction_summary.txt"), encoding="utf-8") as fh:
            txt = fh.read()
    except OSError:
        txt = ""
    shutil.rmtree(out, ignore_errors=True)
    return got.get("summary", {}), txt, got.get("error")


def main() -> int:
    from PySide6.QtCore import QCoreApplication
    app = QCoreApplication.instance() or QCoreApplication([])  # noqa: F841
    src = os.path.join(os.environ.get("EVTX_TEST_LOGS", ""), NAME)
    if not os.path.isfile(src):
        print(f"SKIP: {NAME} not in EVTX_TEST_LOGS")
        return finish()
    tmp = tempfile.mkdtemp(prefix="ps_dmg_")
    try:
        good = os.path.join(tmp, "Intact.evtx")
        shutil.copyfile(src, good)
        bad = os.path.join(tmp, "HeaderDamaged.evtx")
        with open(good, "rb") as fh:
            data = bytearray(fh.read())
        data[0:8] = b"\x00" * 8
        with open(bad, "wb") as fh:
            fh.write(data)
        s_good, _t, err = run(good)
        want = int(s_good.get("total_ps_events", 0) or 0)
        print(f"  intact copy: {want} PowerShell events, {s_good.get('script_blocks')} script blocks")
        check("the intact copy has PowerShell events (not vacuous)", want > 0 and not err, str(err)[:120])
        s_bad, txt, err = run(bad)
        got = int(s_bad.get("total_ps_events", 0) or 0)
        check("the damaged copy gives the same PowerShell events", got == want, f"{got} of {want}")
        check("…and the same script blocks", s_bad.get("script_blocks") == s_good.get("script_blocks"),
              f"{s_bad.get('script_blocks')} vs {s_good.get('script_blocks')}")
        check("the damage is stated (the header is named)", "header" in txt.lower(),
              [l for l in txt.splitlines() if "HeaderDamaged" in l][:2])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
