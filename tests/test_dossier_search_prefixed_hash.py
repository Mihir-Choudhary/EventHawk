"""Process Dossier search finds a prefixed hash and shows the matching PIDs.

Gemini audit 4, GEM4-110 (reproduced by Claude): the bare hash matched and
"SHA256=<hex>" (as Sysmon writes it, and as an analyst copies it) matched
nothing.  A prefixed hash, or a whole Hashes value, now matches when any of
its full hashes does.  GEM4-111: the result groups opened folded, hiding
the matching PIDs; they open expanded now (up to 500 instances).

Synthetic events.  Run: python tests/test_dossier_search_prefixed_hash.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_process_index as TP
    from evtx_tool.analysis import process_index as P
    s256, md5 = "ab" * 32, "cd" * 16
    ev = TP.s1(TP.T(1), 10, 100, "C:\\x\\tool.exe", Hashes=f"MD5={md5.upper()},SHA256={s256.upper()}")
    idx = P.build([ev])
    n = lambda q: sum(len(g.instances) for g in P.search(idx, q))          # noqa: E731
    check("the bare hash matches (not vacuous)", n(s256) == 1, n(s256))
    check("SHA256=<hash> matches", n(f"SHA256={s256}") == 1, n(f"SHA256={s256}"))
    check("the whole Hashes value matches", n(f"MD5={md5},SHA256={s256}") == 1)
    check("a short prefixed value does not match", n("SHA256=ab") == 0, n("SHA256=ab"))

    # GEM4-111: the search lists the matching instances (PIDs) open.
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    evs = [TP.s1(TP.T(1, i), 20 + i, 200 + i, r"C:\x\same.exe") for i in range(3)]
    win = ProcessDossierWindow(P.build(evs), None, fmt_ts=lambda t: t or "")
    try:
        win.open_search("same.exe", _auto_open=False)
        top = win._results.topLevelItem(0)
        check("GEM4-111: the search result group is open on its PIDs",
              top is not None and top.childCount() == 3 and top.isExpanded(),
              (top.childCount(), top.isExpanded()) if top else None)
    finally:
        win.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
