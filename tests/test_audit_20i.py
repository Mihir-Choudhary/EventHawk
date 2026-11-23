"""2.0i audit fixes (Codex I-01..I-04, Claude I-2..I-4).

1. I-01: a Network Provenance window left open across a new parse / load cannot store its rebuild as the new
   dataset's result; reopening builds from the loaded data.
2. I-02: a service's type is read by value: 0x10 / 0x20 (Win32 services) are Services, 0x1 / 0x2 drivers.
3. I-03: the coverage of driver services, group membership and the Startup folder counts every event the analysis
   reads (4697, group removals, Sysmon 23 / 26); a mechanism note never denies items that are listed.
4. I-04: the Persistence caption and the empty-list reason follow the column filters.
5. I-2: the process index's lookup cache is not written to the session folder; a write that meets an object being
   changed tries again.
6. I-3: closing while a write is pending says why it waits.
7. I-4: the Persistence mechanism buttons sit above a divider that drags.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit_20i.py
"""
import os
import pickle
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_20i_"))
os.environ.setdefault("EVENTHAWK_SESSION_DIR", tempfile.mkdtemp(prefix="eh_20i_s_"))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def guard(name, fn):
    try:
        fn()
    except Exception as exc:                                       # noqa: BLE001
        check(f"{name}: ran", False, f"{type(exc).__name__}: {exc}")


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox, QSplitter
    app = QApplication.instance() or QApplication([])
    for n in ("information", "warning", "critical"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
    import test_around_pivot as T
    import test_persistence as TPe
    from evtx_tool.analysis import persistence as PE
    from evtx_tool.analysis.coverage import Coverage, State, need

    def pump(n=3):
        for _ in range(n):
            app.processEvents()

    def s1():
        print("1 (I-01): a stale Network window's rebuild")
        import test_net_provenance_gui as NG
        import evtx_tool.gui.main_window as mw
        from evtx_tool.analysis.net_provenance import build
        from evtx_tool.analysis import process_index as P
        import shiboken6
        w = mw.MainWindow()
        w._warn_blocking = lambda *a, **k: None
        m = T.Mode(mw, False)
        m.load(w, NG.dataset())
        T.pump(200)
        w._on_show_net_provenance()
        T.wait_for(lambda: getattr(w, "_net_win", None) is not None and w._net_win.isVisible(), 60)
        nw = w._net_win
        ds2 = NG.dataset()[:5]
        w._clear_results()
        m.load(w, ds2)
        T.pump(200)
        check("the old window is marked out of date", shiboken6.isValid(nw) and nw.out_of_date)
        nw.set_window_s(900)
        T.pump(100)
        st = w._session_store
        got = st.load("net", w._dataset_gen, w._store_events())
        check("its rebuild is not stored as the new dataset's result", got is None,
              None if got is None else f"{len(got.rows)} rows")
        nw.close()
        T.pump(100)
        w._on_show_net_provenance()
        T.wait_for(lambda: getattr(w, "_net_win", None) is not None and w._net_win.isVisible(), 60)
        fresh = build(P.build(ds2), ds2, w._net_win.result.window_s)
        check("reopening shows the loaded dataset", len(w._net_win.result.rows) == len(fresh.rows),
              f"{len(w._net_win.result.rows)} vs {len(fresh.rows)}")
        w._net_win.close()
        T.pump(50)

        print("6 (I-3): closing while a write is pending")
        said = []
        real = w._set_status
        w._set_status = lambda text, *a, **k: (said.append(text), real(text, *a, **k))
        w._session_store.pending = lambda: True
        w.close()
        T.pump(100)
        check("the status line says closing waits for the tool data", any("temporary tool data" in s for s in said),
              str(said[-2:]))
    guard("1", s1)

    def s2():
        print("2 (I-02): service types")
        cases = {"0x10": "services", "0x20": "services", "16": "services", "user mode service": "services",
                 "0x1": "driver_services", "0x2": "driver_services", "1": "driver_services",
                 "kernel mode driver": "driver_services", "file system driver": "driver_services"}
        for typ, want in cases.items():
            r = PE.build([TPe.ev(TPe.SCM, 7045, TPe.T(1), ServiceName="S" + typ, ImagePath=r"C:\x\a.exe",
                                 ServiceType=typ, StartType="auto start", AccountName="LocalSystem")])
            got = [i.mechanism for i in r.items]
            check(f"ServiceType {typ!r}: {want}", got == [want], str(got))
    guard("2", s2)

    def s3():
        print("3 (I-03): coverage of what the analysis reads; notes never deny listed items")
        from evtx_tool.analysis.coverage_text import persistence_mechanism_note
        lone = {"driver_services": TPe.ev(TPe.SEC, 4697, TPe.T(1), ServiceName="KD", ServiceFileName=r"C:\d\k.sys",
                                          ServiceType="0x1", SubjectUserName="admin"),
                "groups": TPe.ev(TPe.SEC, 4733, TPe.T(2), TargetUserName="Administrators", MemberSid="S-1-5-21-1",
                                 MemberName="CN=u", SubjectUserName="admin"),
                "startup": TPe.ev(TPe.SYS, 23, TPe.T(3), TargetFilename=r"C:\Users\u\AppData\Roaming\Microsoft\Windows"
                                  r"\Start Menu\Programs\Startup\x.lnk", User="u")}
        for mech, e in lone.items():
            cov = Coverage.from_events([e])
            res = PE.build([e], coverage=cov)
            n = res.coverage[mech]
            found = sum(1 for i in res.items if i.mechanism == mech)
            txt = persistence_mechanism_note(mech, n, found) if "found" in \
                persistence_mechanism_note.__code__.co_varnames else persistence_mechanism_note(mech, n)
            check(f"{mech}: one event -> {found} item, coverage not 'unavailable'", found == 1
                  and n.state is not State.UNAVAILABLE, n.state.value)
            check(f"{mech}: the note does not say nothing can be said", "Nothing can be said" not in txt, txt)
        # Any mechanism still unavailable while it lists items: the note states the items
        n = need(Coverage.from_events([]), "persistence", "bits")
        txt = persistence_mechanism_note("bits", n, 2) if "found" in \
            persistence_mechanism_note.__code__.co_varnames else persistence_mechanism_note("bits", n)
        check("unavailable with 2 listed items: the note names them, no denial",
              "2 items" in txt and "Nothing can be said" not in txt, txt)
    guard("3", s3)

    def s4():
        print("4 (I-04) and 7 (I-4): Persistence caption and divider")
        from evtx_tool.gui.persistence_window import PersistenceWindow
        evs = [TPe.ev(TPe.SCM, 7045, TPe.T(1), ServiceName="A1", ImagePath=r"C:\x\a.exe",
                      ServiceType="0x10", StartType="auto start", AccountName="LocalSystem"),
               TPe.ev(TPe.SCM, 7045, TPe.T(2), ServiceName="B2", ImagePath=r"C:\x\b.exe",
                      ServiceType="0x10", StartType="auto start", AccountName="LocalSystem")]
        pw = PersistenceWindow(PE.build(evs, coverage=Coverage.from_events(evs)), [], fmt_ts=lambda x: x or "")
        pw.resize(1200, 760)
        pw.show()
        pump()
        pw._items._col_filters.set_filter(1, "none", [])
        pump(5)
        cap = pw._items_cap.text()
        check("the caption says 0 shown of 2", "0 shown of 2" in cap, cap)
        check("the empty-list line says the column filters hide them", pw._empty.isVisible()
              and "column filters" in pw._empty.text(), pw._empty.text())
        pw._items._col_filters.clear()
        pump(5)
        check("cleared: 2 shown of 2", "2 shown of 2" in pw._items_cap.text(), pw._items_cap.text())
        outer = getattr(pw, "_outer", None)
        ok = isinstance(outer, QSplitter) and outer.count() == 2 and \
            outer.widget(0).isAncestorOf(pw._chips[""])
        check("the mechanism buttons sit above a vertical divider", ok)
        if ok:
            a, b = outer.sizes()
            outer.setSizes([max(20, a - 40), b + 40])
            pump()
            check("the divider moves", outer.sizes()[1] > b, f"{b} -> {outer.sizes()[1]}")
        pw.close()
    guard("4", s4)

    def s5():
        print("5 (I-2): what the background write holds")
        import test_process_index as TP
        from evtx_tool.analysis import process_index as P
        from evtx_tool.gui.session_store import SessionStore
        idx = P.build([TP.s1(TP.T(0), 1, 100, r"C:\x\a.exe")])
        hm = next(v for v in vars(idx).values() if type(v).__name__ == "HostMap")
        hm.key("HOST-A.example", "")
        data = pickle.loads(pickle.dumps(hm))
        check("the host-name lookup cache is not written", data._cache == {} and hm._cache, str(data._cache))
        st = SessionStore()

        class Flaky:
            n = 0

            def __reduce__(self):
                Flaky.n += 1
                if Flaky.n == 1:
                    raise RuntimeError("dictionary changed size during iteration")
                return (dict, ())
        ok = st.save("flaky", 1, Flaky())
        check("a write that met a change is tried again", ok is True and st.has("flaky"), f"{ok}, tries {Flaky.n}")
        st.close()
    guard("5", s5)

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    sys.exit(main())
