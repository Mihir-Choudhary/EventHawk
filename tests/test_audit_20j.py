"""2.0j audit fixes (Claude J-1..J-3, Codex J-01).

1. J-1: Startup-folder coverage is full only from Sysmon 11 (file creations); Sysmon 23 / 26 (deletions) alone
   is partial -- Sysmon logs each event type by its own rule.
2. J-2 / Codex J-01: a driver type written in another display language is a Driver service; a type text the
   tool does not recognise, or no type at all, is not silently an ordinary service (the item says so), and
   the details show the type as logged.
3. J-3: the Persistence mechanism buttons are sized for the strip they really have (all visible when they fit),
   re-fitted when the window is resized, until the analyst moves the divider.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit_20j.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_20j_"))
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
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    import test_persistence as TPe
    from evtx_tool.analysis import persistence as PE
    from evtx_tool.analysis.coverage import Coverage, State
    from evtx_tool.analysis.coverage_text import persistence_mechanism_note

    def pump(n=5):
        for _ in range(n):
            app.processEvents()

    def s1():
        print("1 (J-1): Startup-folder coverage")
        su = r"C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk"
        for eid, want in ((11, State.FULL), (23, State.PARTIAL), (26, State.PARTIAL)):
            e = TPe.ev(TPe.SYS, eid, TPe.T(1), TargetFilename=su, User="u")
            r = PE.build([e], coverage=Coverage.from_events([e]))
            n = r.coverage["startup"]
            check(f"Sysmon {eid} alone: startup {want.value}", n.state is want, n.state.value)
            if eid != 11:
                txt = persistence_mechanism_note("startup", n, 1)
                check(f"Sysmon {eid} alone: the note does not say covered", ": covered." not in txt, txt[:160])
        both = [TPe.ev(TPe.SYS, 11, TPe.T(1), TargetFilename=su, User="u"),
                TPe.ev(TPe.SYS, 23, TPe.T(2), TargetFilename=su, User="u")]
        n = PE.build(both, coverage=Coverage.from_events(both)).coverage["startup"]
        check("Sysmon 11 + 23: startup full", n.state is State.FULL, n.state.value)
    guard("1", s1)

    def s2():
        print("2 (J-2): service types in other display languages")
        drivers = ("pilote en mode noyau", "pilote de système de fichiers", "Kernelmodustreiber", "Dateisystemtreiber",
                   "controlador en modo kernel", "драйвер режима ядра", "カーネル モード ドライバー",
                   "kernel mode driver", "file system driver", "0x1")
        services = ("service en mode utilisateur", "Benutzermodusdienst", "servicio en modo usuario",
                    "user mode service", "0x10")
        for typ, want in [(t, "driver_services") for t in drivers] + [(t, "services") for t in services]:
            r = PE.build([TPe.ev(TPe.SCM, 7045, TPe.T(1), ServiceName="S", ImagePath=r"C:\x\a.exe",
                                 ServiceType=typ, StartType="auto start", AccountName="LocalSystem")])
            got = [i.mechanism for i in r.items]
            odd = [h for i in r.items for h in i.hints if "service type" in h]
            check(f"{typ!r}: {want}, no 'not recognised' hint", got == [want] and not odd, f"{got} {odd}")
        r = PE.build([TPe.ev(TPe.SCM, 7045, TPe.T(1), ServiceName="Q", ImagePath=r"C:\x\q.exe",
                             ServiceType="qqq zzz", StartType="auto start", AccountName="LocalSystem")])
        hints = [h for i in r.items for h in i.hints]
        check("an unrecognised type text: the item says the type is not recognised",
              any("service type" in h and "qqq zzz" in h for h in hints), str(hints))
        for prov, eid, path_field in ((TPe.SCM, 7045, "ImagePath"), (TPe.SEC, 4697, "ServiceFileName")):
            r = PE.build([TPe.ev(prov, eid, TPe.T(1), **{"ServiceName": "B", path_field: r"C:\x\b.exe",
                                                         "ServiceType": "", "AccountName": "LocalSystem"})])
            hints = [h for i in r.items for h in i.hints]
            check(f"{eid} with no type logged: the item says so", any("no service type" in h for h in hints),
                  str(hints))
        # Codex J-01: the details show the type as logged
        from evtx_tool.gui.persistence_window import PersistenceWindow
        evs = [TPe.ev(TPe.SCM, 7045, TPe.T(1), ServiceName="L", ImagePath=r"C:\x\l.sys",
                      ServiceType="pilote en mode noyau", StartType="auto start", AccountName="LocalSystem"),
               TPe.ev(TPe.SCM, 7045, TPe.T(2), ServiceName="N", ImagePath=r"C:\x\n.exe",
                      ServiceType="", StartType="auto start", AccountName="LocalSystem")]
        pw = PersistenceWindow(PE.build(evs), [], fmt_ts=lambda x: x or "")
        pw.show()
        pump()
        for key, name, want in (("driver_services", "L", "pilote en mode noyau"), ("services", "N", "none logged")):
            pw.set_mechanism(key)
            pw.select_item(name)
            pump()
            typ = pw.detail_values().get("Type", "")
            check(f"details of {name}: the logged type ({want})", want in typ, typ)
        pw.close()
    guard("2", s2)

    def s3():
        print("3 (J-3): the mechanism buttons' height")
        from evtx_tool.gui.persistence_window import PersistenceWindow
        evs = [TPe.ev(TPe.SCM, 7045, TPe.T(1), ServiceName="A1", ImagePath=r"C:\x\a.exe",
                      ServiceType="0x10", StartType="auto start", AccountName="LocalSystem")]
        pw = PersistenceWindow(PE.build(evs, coverage=Coverage.from_events(evs)), [], fmt_ts=lambda x: x or "")
        pw.resize(1600, 700)
        pw.show()
        pump(10)
        sc, lay, outer = pw._chips_scroll, pw._chips_box.layout(), pw._outer

        def fits():
            need = lay.heightForWidth(sc.width())
            low = outer.widget(1).minimumSizeHint().height()
            a, b = outer.sizes()
            return a >= need or b <= low, f"{a} for {need} at width {sc.width()}; list {b} (its minimum {low})"
        ok, d = fits()
        check("every button row visible at first sight (or the list at its minimum)",
              ok and (not sc.verticalScrollBar().isVisible() or outer.sizes()[1] <= outer.widget(1).minimumSizeHint().height()), d)
        rows_wide = lay.heightForWidth(sc.width())
        pw.resize(pw.minimumSizeHint().width(), 700)
        pump(10)
        ok, d = fits()
        check("narrowed (more button rows): re-fitted", ok and lay.heightForWidth(sc.width()) > rows_wide,
              d + f"; wide needed {rows_wide}")
        pw.resize(pw.width(), 400)
        pump(10)
        ok, d = fits()
        check("short window: the list keeps its minimum, the buttons scroll", ok, d)
        pw.resize(pw.width(), 700)
        pump(10)
        outer.setSizes([60, sum(outer.sizes()) - 60])    # the analyst drags the divider
        outer.splitterMoved.emit(60, 1)
        pump(5)
        before = outer.sizes()[0]
        pw.resize(1600, 760)
        pump(10)
        check("after the analyst moved the divider, a resize keeps it", outer.sizes()[0] == before,
              f"{before} -> {outer.sizes()[0]}")
        pw.close()
    guard("3", s3)

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
