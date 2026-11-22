"""Re-audit at dc75118: Claude half C (C-1..C-3) and Codex half D (D-01..D-05).

* C-1: Juggernaut's persistence pre-filter keeps service values under
  ControlSet010 and higher, as Normal mode does.
* C-2: coverage's Juggernaut query spills to a private temp folder, never
  ".tmp" in the working folder.
* C-3: an IP literal never becomes a host group's key.
* D-01: two writers of one case file at the same moment: one note is never
  silently lost (the check and the replace are one step across processes).
* D-02: an older case re-attach that finishes last does not overwrite the newer one.
* D-03: a "Show all in grid" read failure is shown, not raised out of the slot.
* D-04: the column-filter popup's buttons fit their text at 200 %.
* D-05: the stale-inputs notice counts every removed file still loaded.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit_20cd.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def c1():
    print("C-1: ControlSet010+ service values in Juggernaut's pre-filter")
    import duckdb
    from evtx_tool.analysis import persistence as P
    for cs in ("ControlSet001", "ControlSet010", "ControlSet123"):
        s = rf"HKLM\System\{cs}\Services\svc\ImagePath"
        sql = duckdb.sql("SELECT " + P._like_expr("lower('" + s + "')", P._REG_PATS)).fetchone()[0]
        check(f"{cs}: Normal and Juggernaut agree", P._autostart(s) == sql == True, (P._autostart(s), sql))  # noqa: E712


def c2(tmp):
    print("C-2: coverage spills to a private folder")
    import pyarrow as pa
    import pyarrow.parquet as pq
    d = os.path.join(tmp, "pq")
    os.makedirs(d)
    n = 3_000
    t = pa.table({"provider": ["p"] * n, "event_id": list(range(n)), "computer": [f"h{i % 7}" for i in range(n)],
                  "source_file": ["f"] * n, "channel": ["c"] * n,
                  "timestamp_utc": [f"2026-01-01T00:00:{i % 60:02d}.{i:06d}Z" for i in range(n)],
                  "event_record_id": list(range(n)), "record_id": list(range(n)),
                  "event_data_json": ["{}"] * n})
    pq.write_table(t, os.path.join(d, "s.parquet"))
    with open(os.path.join(d, "parquet_manifest.json"), "w") as fh:
        json.dump([os.path.join(d, "s.parquet")], fh)
    from evtx_tool.analysis import coverage as C
    import duckdb
    seen = []
    real = duckdb.connect

    class Probe:                    # the connection jm_rows opens: its spill folder, read before it closes
        def __init__(self, c):
            self.c = c

        def execute(self, *a, **k):
            return self.c.execute(*a, **k)

        def close(self):
            seen.append(self.c.execute("SELECT current_setting('temp_directory')").fetchone()[0])
            self.c.close()
    duckdb.connect = lambda *a, **k: Probe(real(*a, **k))
    try:
        rows, _ = C.jm_rows(d)
    finally:
        duckdb.connect = real
    td = seen[0] if seen else ""
    check("coverage reads the dataset", len(rows) == n, len(rows))
    check("its spill folder is a private absolute folder, not '.tmp' of the working folder",
          bool(td) and os.path.isabs(td) and os.path.basename(td.rstrip("\/")) != ".tmp", td)


def c3():
    print("C-3: an IP literal is never the host key")
    from evtx_tool.analysis.process_index import HostMap
    check("FQDN, not IP", HostMap._pick(["ws1.corp.example", "10.0.0.5"]) == "ws1.corp.example",
          HostMap._pick(["ws1.corp.example", "10.0.0.5"]))
    check("an all-IP group keeps an IP", HostMap._pick(["10.0.0.5"]) == "10.0.0.5")


def d01(tmp):
    print("D-01: two writers at the same moment")
    from evtx_tool.case import store as S
    from evtx_tool.case.model import Case
    path = os.path.join(tmp, "race.ehcase")
    base = Case.new("Analyst")
    S.save(base, path)
    base_case, sig = S.load_with_signature(path)
    real_sig = S.signature
    gate = threading.Barrier(2, timeout=10)
    gated = set()

    def slow_sig(p):                         # both writers read the hash, then both go on
        v = real_sig(p)
        me = threading.current_thread().name
        if me.startswith("writer") and me not in gated:
            gated.add(me)
            try:
                gate.wait(timeout=2)
            except threading.BrokenBarrierError:
                pass
            if me == "writer2":
                time.sleep(0.5)      # the writes themselves one after the other
        return v
    S.signature = slow_sig
    results = {}
    try:
        def writer(i):
            c = S.load(path)
            c.summary = f"writer {i}"
            sv = S.CaseSaver()
            sv.adopt(path, sig)
            results[i] = sv.save_now(c, path, 1)
        ts = [threading.Thread(target=writer, args=(i,), name=f"writer{i}") for i in (1, 2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(20)
    finally:
        S.signature = real_sig
    with open(path, encoding="utf-8") as fh:
        title = json.load(fh).get("summary")
    check("exactly one of two simultaneous saves succeeds", sorted(results.values()) == [False, True], results)
    winner = [i for i, ok in results.items() if ok]
    check("... and the file holds that writer's case", winner and title == f"writer {winner[0]}", (results, title))


def d02(mw, T):
    print("D-02: an older re-attach that finishes last")
    import test_case_gui as CG
    from evtx_tool.case import attach as A
    evs = CG.events()
    w = mw.MainWindow()
    w._case_dock.ask_analyst = lambda: "Analyst A"
    w._case_dock.show_message = lambda *a: None
    real = A.attach
    try:
        T.Mode(mw, False).load(w, evs)
        T.pump(100)
        w._add_event_to_case(evs[0])
        T.wait_for(lambda: w._case_dock.states_ready, 10)
        nid = w._case_dock.case.notes[0].id
        release = threading.Event()
        calls = []

        class R:
            def __init__(self, s):
                self.state = s

        def fake(case, ctx):
            calls.append(1)
            if len(calls) == 1:
                release.wait(10)
                return {nid: R("unresolved")}
            return {nid: R("loaded")}
        A.attach = fake
        w._case_reattach()                 # older
        T.wait_for(lambda: len(calls) == 1, 5)
        w._case_reattach()                 # newer
        T.wait_for(lambda: w._case_dock.states().get(nid) == "loaded" and w._case_dock.states_ready, 10)
        release.set()
        t0 = time.time()
        while time.time() - t0 < 1.5:
            T.pump(50)
        check("the newer re-attach's state stands", w._case_dock.states().get(nid) == "loaded",
              w._case_dock.states().get(nid))
    finally:
        A.attach = real
        w.close()
        T.pump(50)


def d03(T):
    print("D-03: Show all in grid, read failure")
    import test_process_index as TP
    import test_v2_views_honest_gui as VH
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    evs = VH.events()
    idx = P.build(evs)
    ref = P.ref_for_process(P.host_of(evs[0], idx), guid=TP.G(10))
    win = ProcessDossierWindow(idx, None, fmt_ts=lambda t: t or "")
    warned, shown = [], []
    win.warn = lambda text: warned.append(text)
    win.show_events = lambda evs_, title: shown.append(len(evs_))
    win.open_ref(ref)
    tab = win.current()
    tab._ensure("files")
    real = idx.section_page

    def failing(*a, **k):
        raise OSError("full read failed (test)")
    idx.section_page = failing
    old_hook = sys.excepthook
    raised = []
    sys.excepthook = lambda *a: raised.append(a[0].__name__)
    try:
        try:
            tab.show_section_in_grid("files")
        except Exception as exc:                          # noqa: BLE001
            raised.append(type(exc).__name__)
        T.pump(20)
    finally:
        sys.excepthook = old_hook
        idx.section_page = real
    check("nothing is raised out of the button", not raised, raised)
    check("the analyst is told the events could not be read",
          any("could not be read" in t.lower() and "full read failed" in t for t in warned), warned)
    check("... no grid with partial events opens", not shown, shown)
    check("... and the export carries the failure", "files" in tab.page_errors(), tab.page_errors())
    win.close()


def d04(T):
    print("D-04: column-filter buttons at 200 %")
    from PySide6.QtWidgets import QApplication, QPushButton
    from evtx_tool.gui import text_size as TS
    from evtx_tool.gui.main_window import ColumnFilterPopup
    app = QApplication.instance()
    TS.apply(app, 200)
    try:
        p = ColumnFilterPopup(3, {"a": 1, "b": 2})
        p.show()
        T.pump(50)
        bad = [(b.text(), b.width(), b.height(), b.sizeHint().width(), b.sizeHint().height())
               for b in p.findChildren(QPushButton)
               if b.isVisible() and (b.width() < b.sizeHint().width() or b.height() < b.sizeHint().height())]
        check("every popup button is at least its text's size", not bad, bad)
        p.close()
    finally:
        TS.apply(app, 100)


def d05(mw, T):
    print("D-05: the notice counts every removed file still loaded")
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QMessageBox
    tmp = tempfile.mkdtemp(prefix="d05_")
    paths = []
    for name in ("a.evtx", "b.evtx", "c.evtx"):
        p = os.path.join(tmp, name)
        open(p, "wb").close()
        paths.append(p)
    real_q = QMessageBox.question
    QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.No)
    w = mw.MainWindow()
    try:
        for p in paths:
            w._add_path(p)
        evs = [{"provider": "p", "event_id": 1, "timestamp": f"2026-01-05T10:00:0{i}.000000Z", "computer": "h",
                "channel": "c", "source_file": paths[i], "record_id": i, "event_record_id": i, "event_data": {}}
               for i in range(3)]
        T.Mode(mw, False).load(w, evs)
        T.pump(50)
        for target in (paths[0], paths[1]):
            w._file_list.clearSelection()
            for i in range(w._file_list.count()):
                it = w._file_list.item(i)
                it.setSelected(it.data(Qt.ItemDataRole.UserRole) == target)
            w._remove_selected_inputs()
        txt = w._lbl_inputs_stale.text()
        check("after two removals the notice says 2 files", " 2 removed" in txt, txt)
    finally:
        QMessageBox.question = real_q
        w.close()
        T.pump(50)
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="aud20cd_")
    os.environ.setdefault("EVENTHAWK_CASE_DIR", os.path.join(tmp, "cases"))
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    try:
        for f in (c1, c3):
            f()
        c2(tmp)
        d01(tmp)
        d02(mw, T)
        d03(T)
        d04(T)
        d05(mw, T)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
