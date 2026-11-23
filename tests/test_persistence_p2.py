"""Persistence window, layout P2 with the per-mechanism coverage note (user 2026-11-23).

"I pick P2 ... when a specific mechanism is clicked, then that info, like how P1 is showing for each ... should be
replaced by that", on the top, where P2 shows "The logs show changes inside the period they cover".

1. One chip per mechanism (and All) with its count; "partly covered" / "not covered" written on the chip.
2. All chosen: the banner says what every list can show (the period) and names the mechanisms not covered.
3. A mechanism chosen: the banner says its own coverage (covered / partly / not covered), the logs it needs, the
   hosts with and without them, and keeps the period line; only its items are listed.
4. Not covered and empty says so in the list area, not a bare empty table.
5. The counts on the chips never change with the search or the filters.
6. Items and details side by side; both dividers drag; the details show the full "What runs".
7. Every control has an accessible name.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_persistence_p2.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_p2_"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_persistence as TPe          # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QPushButton, QSplitter, QTableWidget
    app = QApplication.instance() or QApplication([])
    from evtx_tool.analysis import persistence as PE
    from evtx_tool.analysis.coverage import Coverage, State
    from evtx_tool.gui.persistence_window import PersistenceWindow
    from evtx_tool.gui import main_window as MW
    from evtx_tool.gui import theme
    MW.install_calm_tables(app)
    theme.apply_theme(app, "light")

    def pump(n=3):
        for _ in range(n):
            app.processEvents()

    A, B = "HOST-A.example", "HOST-B.example"
    long_run = r"C:\Users\Public\very\long\folder\name\that\goes\on\and\on\upd.exe /install /quiet /norestart"
    evs = [TPe.ev(TPe.SCM, 7045, TPe.T(1), A, ServiceName="Updater", ImagePath=long_run,
                  ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem"),
           TPe.ev(TPe.SCM, 7045, TPe.T(2), B, ServiceName="Other", ImagePath=r"C:\Program Files\o\o.exe",
                  ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem"),
           TPe.ev(TPe.SYS, 13, TPe.T(3), A, TargetObject="HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion"
                  "\\Run\\Helper", Details=r"C:\Users\u\AppData\Roaming\h.exe", Image=r"C:\x\reg.exe")]
    cov = Coverage.from_events(evs)
    res = PE.build(evs, coverage=cov)
    pw = PersistenceWindow(res, [], fmt_ts=lambda x: x or "")
    pw.resize(1200, 760)
    pw.show()
    pump()
    rows = pw.coverage_rows()
    print("   coverage:", {m: d["state"] for m, d in rows.items()})

    print("1: chips")
    chips = getattr(pw, "_chips", None)
    check("a chip per mechanism and All", isinstance(chips, dict) and set(chips) == {""} | set(PE.MECHANISMS)
          and all(isinstance(b, QPushButton) for b in chips.values()))
    check("no coverage table above the list any more", not isinstance(getattr(pw, "_cov", None), QTableWidget))
    if not isinstance(chips, dict):
        return 1
    nc = [m for m, d in rows.items() if d["state"] == "unavailable"]
    pc = [m for m, d in rows.items() if d["state"] == "partial"]
    check("synthetic data has a covered, a partly covered and a not covered mechanism",
          rows["services"]["state"] == "full" and "autostart" in pc and "bits" in nc, str(rows["autostart"]))
    check("'not covered' is written on the chip", all("not covered" in chips[m].text() for m in nc),
          [chips[m].text() for m in nc][:2])
    check("'partly covered' is written on the chip", all("partly covered" in chips[m].text() for m in pc),
          [chips[m].text() for m in pc])
    check("a not covered chip never reads as 0", all(" 0" not in chips[m].text() for m in nc))

    print("2: All")
    t_all = pw.banner.text()
    check("All is chosen at first", chips[""].isChecked() and pw.mechanism() == "")
    check("the banner says the logs cover only their period", "period they cover" in t_all, t_all)
    check("the banner names the mechanisms not covered", "BITS" in t_all, t_all)
    check("every item is listed", len(pw.item_names()) == len(res.items))

    print("3: one mechanism")
    chips["autostart"].click()
    pump()
    t = pw.banner.text()
    check("autostart: the banner says partly covered", "partly covered" in t, t)
    check("autostart: the banner names the logs it needs", "Sysmon" in t, t)
    check("autostart: the host with the logs and the host without them",
          f"with the logs it needs: {A}" in t and f"without them: {B}" in t, t)
    check("autostart: the period line stays", "period the logs cover" in t, t)
    check("autostart: the banner shows a partial state", pw.banner._state is State.PARTIAL)
    check("autostart: only its items", pw.item_names() and all(
        it.mechanism == "autostart" for it in pw._rows), pw.item_names())
    chips["services"].click()
    pump()
    t = pw.banner.text()
    check("services: covered, for every host", "covered" in t and "partly" not in t and "every host" in t
          and A in t and B in t, t)
    chips["bits"].click()
    pump()
    t = pw.banner.text()
    check("BITS: not covered, nothing can be said either way", "not covered" in t and "either way" in t, t)
    check("BITS: the banner shows the unavailable state", pw.banner._state is State.UNAVAILABLE)

    print("4: empty and not covered")
    check("the list area says 'not covered'", pw._empty.isVisible() and "not covered" in pw._empty.text(),
          pw._empty.text())
    chips["startup"].click()
    pump()
    if rows["startup"]["state"] == "full":
        check("covered and empty says no items found", pw._empty.isVisible()
              and "no items found" in pw._empty.text().lower(), pw._empty.text())

    print("5: counts ignore the search")
    chips[""].click()
    pump()
    before = {k: b.text() for k, b in chips.items()}
    pw._search.setText("zzz-nothing")
    pump()
    check("the chips are unchanged by a search", before == {k: b.text() for k, b in chips.items()})
    check("the list says no item matches", pw._empty.isVisible() and "match" in pw._empty.text(), pw._empty.text())
    pw._search.setText("")
    pump()
    check("All again: the general note is back", pw.banner.text() == t_all)

    print("6: layout")
    hs, vs = getattr(pw, "_hsplit", None), getattr(pw, "_vsplit", None)
    check("items | details is a horizontal splitter", isinstance(hs, QSplitter) and hs.count() == 2)
    check("details / evidence is a vertical splitter", isinstance(vs, QSplitter) and vs.count() == 2)
    if isinstance(hs, QSplitter):
        a, b = hs.sizes()
        hs.setSizes([a - 120, b + 120])
        pump()
        check("the items / details divider moves", hs.sizes()[1] > b, f"{b} -> {hs.sizes()[1]}")
        check("the item list gets most of the width", a > b, f"{a} vs {b}")
    if isinstance(vs, QSplitter):
        a, b = vs.sizes()
        vs.setSizes([a + 60, b - 60])
        pump()
        check("the details / evidence divider moves", vs.sizes()[0] > a, f"{a} -> {vs.sizes()[0]}")
    pw.select_item("Updater")
    pump()
    d = pw.detail_values()
    check("the details show the full What runs", d.get("What runs") == long_run, d.get("What runs"))
    check("the evidence of the item is listed", pw._ev.rowCount() == 1)
    gx_items = pw._items.mapTo(pw, pw._items.rect().topLeft()).x()
    gx_det = pw._detail.mapTo(pw, pw._detail.rect().topLeft()).x()
    check("the details are to the right of the list", gx_det > gx_items, f"{gx_items} / {gx_det}")

    print("7: names")
    unnamed = [type(x).__name__ + ":" + x.text() for x in pw.findChildren(QPushButton) if not x.accessibleName()]
    check("every button has an accessible name", not unnamed, unnamed)
    pw.close()

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
