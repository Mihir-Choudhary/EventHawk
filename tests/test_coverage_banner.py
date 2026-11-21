"""Coverage banner and the coverage worker in both modes (2.0 plan, Task 2).

The banner shows coverage_text's sentence as plain text with an icon and an
accessible name, collapses to one line and offers no way to remove it.  The
worker computes Coverage from Normal mode's events and from a Juggernaut
Parquet set; both give the same answer, and a result for an older dataset is
dropped by the window.  Synthetic data only.

Run: QT_QPA_PLATFORM=offscreen python tests/test_coverage_banner.py
"""
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402  (QApplication, pump, Mode)
import test_system_activity_gui as G   # noqa: E402  (write_jm)
import test_coverage as TC             # noqa: E402  (synthetic events)

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QAbstractButton, QLabel
    from evtx_tool.analysis import coverage as C
    from evtx_tool.analysis.coverage_text import note
    from evtx_tool.gui.coverage_banner import CoverageBanner
    from evtx_tool.gui.coverage_worker import CoverageWorker

    print("banner")
    full = C.Coverage.from_events(TC.full_set())
    sec = C.Coverage.from_events([TC.ev(TC.SEC, 4688, CommandLine="x")])
    none = C.Coverage.from_events([TC.ev("Microsoft-Windows-Other", 1)])
    b = CoverageBanner()
    for cov, st in ((full, C.State.FULL), (sec, C.State.PARTIAL), (none, C.State.UNAVAILABLE)):
        n = C.need(cov, "process", "overall")
        b.set_need("process", "overall", n)
        check(f"{st.value}: text is the coverage sentence", b.text() == note("process", "overall", n), b.text())
        check(f"{st.value}: accessible name says the state", st.value in b.accessibleName().lower(),
              b.accessibleName())
    labels = b.findChildren(QLabel)
    check("every label is plain text", labels and all(l.textFormat() == Qt.TextFormat.PlainText for l in labels))
    hostile = C.Need(C.State.PARTIAL, limited_hosts=["<b>HOST</b>"], sysmon_seen=True,
                     present=["sysmon_start"], per_host={"a": C.State.FULL, "<b>HOST</b>": C.State.PARTIAL})
    b.set_need("process", "overall", hostile)
    check("markup in a host name shows literally", "<b>HOST</b>" in b.text())
    check("icon has a text alternative", bool(b.icon_label().accessibleName()))
    b.show()
    b.set_collapsed(True)
    check("collapsed: one line, still shown", b.collapsed and not b.isHidden()
          and "\n" not in b.visible_text() and b.visible_text().endswith("…"), b.visible_text())
    b.set_collapsed(False)
    check("expanded again: full text", b.visible_text() == b.text())
    btn_texts = [x.text().lower() for x in b.findChildren(QAbstractButton)]
    check("no control removes the banner", not any(w in t for t in btn_texts for w in ("close", "dismiss", "×", "hide")),
          btn_texts)

    print("Details and lost inputs (FH-06)")
    inv = C.Inventory([C.FileOutcome("C:\\case\\bad.evtx", 10, 0, 0, False, "not an EVTX file")])
    lossy = C.Coverage.from_events(TC.full_set(), inv)
    from evtx_tool.analysis.coverage_text import details_lines
    dl = details_lines(lossy, "process")
    check("details list the per-host state and the file that could not be read",
          any("bad.evtx" in x for x in dl) and any(x.startswith("HOST-") or ":" in x for x in dl), dl)
    b.set_details(dl)
    b._details.click()
    check("the Details button opens the details (it had no receiver)", b.details_shown() and
          "bad.evtx" in b.details_text(), b.details_text()[:200])
    b.close_details()
    import evtx_tool.gui.main_window as mw
    lines, _sy = mw.MainWindow._coverage_lines(lossy)
    check("the case pack's coverage lines state the lost input", any("bad.evtx" in x for x in lines), lines[-3:])

    print("worker, both modes")
    evs = TC.full_set() + [TC.ev(TC.SEC, 4688, "HOST-B.example", TC.t(3), CommandLine="")]
    got = {}

    def run(**kw):
        w = CoverageWorker(generation=7, **kw)
        out = []
        w.done.connect(lambda cov, gen: out.append((cov, gen)))
        w.failed.connect(lambda msg: out.append(("failed", msg)))
        w.run()            # synchronously: the thread body
        return out

    o = run(events=evs, inventory=C.Inventory([]))
    check("Normal: done with the generation", len(o) == 1 and o[0][1] == 7, o)
    got["n"] = o[0][0]
    tmp = tempfile.mkdtemp(prefix="covjm_")
    try:
        G.write_jm(evs, tmp)
        o = run(parquet_dir=tmp, inventory=C.Inventory([]))
        check("Juggernaut: done", len(o) == 1 and o[0][0] != "failed", o)
        got["j"] = o[0][0]
        n, j = got["n"], got["j"]
        check("same hosts", n.hosts() == j.hosts(), (n.hosts(), j.hosts()))
        check("same keys, counts and spans", all(
            n.has(p, i, h) == j.has(p, i, h) and n.unique_count(p, i, h) == j.unique_count(p, i, h)
            and n.span(p, i, h) == j.span(p, i, h) for h in n.hosts() for p, i in n.keys()))
        check("same 4688 command-line gap", n.cmdline() == j.cmdline(), (n.cmdline(), j.cmdline()))
        o = run(parquet_dir=os.path.join(tmp, "missing"), inventory=C.Inventory([]))
        check("unreadable dataset: failed, not a crash", o and o[0][0] == "failed", o)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("window: stale results are dropped")
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    try:
        T.Mode(mw, False).load(w, evs)
        seen = []
        w.current_coverage(seen.append)
        check("result arrives", T.wait_for(lambda: bool(seen), 30))
        check("it is this dataset's coverage", seen and seen[0].hosts() == got["n"].hosts())
        late = []
        w._clear_results()            # a new dataset: nothing cached for it yet
        T.Mode(mw, False).load(w, evs)
        w.current_coverage(late.append)
        w._clear_results()            # dataset changes again before the worker reports
        T.pump(1500)
        check("a result for an older dataset is not delivered", not late, late)
        again = []
        w.current_coverage(again.append)
        check("cached per generation: delivered again for the current one", T.wait_for(lambda: bool(again), 30))
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
