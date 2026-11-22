"""Tool data leaves memory when its window closes; it waits on disk for this session (user 2026-11-23).

* Closing a tool window frees it: the window and what it built are gone (they used to stay, hidden, and every
  reopen added another copy).
* What a tool built (process index, persistence, network provenance, logon sessions) is kept in a temporary
  folder of this session; reopening reads it back instead of rebuilding it.
* Normal mode: the stored results point at the loaded events (no second copy of them); Juggernaut: the
  event -> process map is rebuilt on load (object ids from before mean nothing).
* The folder goes when EventHawk closes; a folder left by a crashed session goes at the next start.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_tool_memory.py
"""
import gc
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_mem_set_"))
ROOT = tempfile.mkdtemp(prefix="eh_mem_root_")
os.environ["EVENTHAWK_SESSION_DIR"] = ROOT
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def settle():
    from PySide6.QtCore import QCoreApplication, QEvent
    for _ in range(3):
        T.pump(30)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    gc.collect()


def alive(cls_name) -> int:
    from PySide6.QtWidgets import QApplication
    import shiboken6
    return sum(1 for w in QApplication.allWidgets() if type(w).__name__ == cls_name and shiboken6.isValid(w))


def run(jm):
    import weakref
    import evtx_tool.gui.main_window as mw
    import test_net_provenance_gui as NG
    tag = "Juggernaut" if jm else "Normal"
    stale = os.path.join(ROOT, "eventhawk_session_999999_dead")       # a crashed session's folder
    os.makedirs(stale, exist_ok=True)
    open(os.path.join(stale, "x.pickle"), "wb").close()
    w = mw.MainWindow()
    m = T.Mode(mw, jm)
    import test_wifi_boot_barrier as WB
    evs = NG.dataset() + [WB.kernel_boot("HOST-S", 901, 0, start=0), WB.kernel_boot("HOST-S", 902, 3600, start=3600),
                          WB.wlan("HOST-S", 903, 10, 8001, "NetA"), WB.wlan("HOST-S", 904, 70, 8003, "NetA")]
    for e in evs:
        e.setdefault("level", 4)
    w._warn_blocking = lambda *a, **k: None
    m.load(w, evs)
    if jm:
        w._table.setModel(w._hw_model)
    T.pump(200)
    store = getattr(w, "_session_store", None)
    store = store() if callable(store) else store
    check(f"{tag}: a session folder for tool data exists", store is not None and os.path.isdir(store.dir),
          getattr(store, "dir", None))
    check(f"{tag}: a crashed session's folder is removed at start", not os.path.exists(stale))
    try:
        print(f"{tag}: Process Dossier")
        w._on_show_process_dossier()
        T.wait_for(lambda: getattr(w, "_dossier_win", None) is not None, 60)
        win = w._dossier_win
        idx_ref = weakref.ref(win.index)
        check(f"{tag}: the process index is on disk", store is not None and store.has("process_index"))
        n_nodes = len(win.index.nodes)
        win.close()
        del win                                  # the test's own reference would keep it alive
        settle()
        check(f"{tag}: closing the dossier frees its window", alive("ProcessDossierWindow") == 0,
              alive("ProcessDossierWindow"))
        check(f"{tag}: ... and the process index leaves memory", idx_ref() is None)
        import evtx_tool.analysis.process_index as PI
        calls = []
        real = PI.build
        PI.build = lambda *a, **k: (calls.append(1), real(*a, **k))[1]
        try:
            w._on_show_process_dossier()
            T.wait_for(lambda: getattr(w, "_dossier_win", None) is not None and w._dossier_win.isVisible(), 60)
        finally:
            PI.build = real
        win = w._dossier_win
        check(f"{tag}: reopening reads the index from disk, no rebuild", not calls and win is not None
              and len(win.index.nodes) == n_nodes, f"builds {len(calls)}, nodes {len(win.index.nodes)}/{n_nodes}")
        if not jm and win is not None:
            loaded = {id(n.start_ev) for n in win.index.nodes.values() if n.start_ev is not None}
            check("Normal: the stored index points at the loaded events, no second copy",
                  loaded and loaded <= {id(e) for e in w._events})
        if jm and win is not None:
            ids = {id(n.start_ev) for n in win.index.nodes.values() if n.start_ev is not None}
            check("Juggernaut: the event -> process map holds only this load's objects",
                  set(win.index._event_actor) <= ids | {id(c) for n in win.index.nodes.values()
                                                         for c in (n.end_ev, *n.corroboration, *n.end_corroboration)
                                                         if c is not None})
        win.close()
        settle()

        print(f"{tag}: Network Provenance and Persistence")
        for opener, attr, cls, key in ((w._on_show_net_provenance, "_net_win", "NetProvenanceWindow", "net"),
                                       (w._on_show_persistence, "_persistence_win", "PersistenceWindow",
                                        "persistence")):
            for k in range(3):
                opener()
                T.wait_for(lambda a=attr: getattr(w, a, None) is not None and getattr(w, a).isVisible(), 90)
                getattr(w, attr).close()
                settle()
            check(f"{tag}: {cls} opened and closed 3 times leaves none behind", alive(cls) == 0, alive(cls))
            check(f"{tag}: {cls} data is on disk for the next open", store is not None and store.has(key))

        print(f"{tag}: older dialogs")
        if not jm:
            for opener, cls in ((w._on_show_logon_sessions, "_LogonSessionDialog"),
                                (w._on_show_wifi_history, "_WifiHistoryDialog"),
                                (w._on_show_system_activity, "SystemActivityDialog")):
                for k in range(2):
                    opener()
                    T.pump(300)
                    for d in [x for x in __import__("PySide6.QtWidgets", fromlist=["QApplication"]).QApplication
                              .topLevelWidgets() if type(x).__name__ == cls and x.isVisible()]:
                        d.close()
                    settle()
                check(f"{tag}: {cls} opened and closed twice leaves none behind", alive(cls) == 0, alive(cls))
    finally:
        folder = store.dir if store is not None else None
        w.close()
        settle()
    check(f"{tag}: closing EventHawk deletes the session folder", folder is not None and not os.path.exists(folder),
          folder)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    from PySide6.QtWidgets import QMessageBox
    QMessageBox.information = staticmethod(lambda *a, **k: None)
    QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
    QMessageBox.warning = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)
    QMessageBox.critical = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)
    for jm in (False, True):
        run(jm)
    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    sys.exit(main())
