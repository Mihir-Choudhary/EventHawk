"""Every tool says what it does: in the Tools menu, in its own window and in one Help window.

The Tools menu already had a tooltip on every entry, but QMenu shows none
unless setToolTipsVisible(True) is set, so no explanation was ever seen.

Run: python tests/test_tool_help.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402

from PySide6.QtCore import QPoint                                   # noqa: E402
from PySide6.QtWidgets import QMenu, QPushButton                    # noqa: E402

NOT_TOOLS = {"Clear Results"}                    # an action on the results, not a tool


def tools_menu(w) -> QMenu:
    return next(a.menu() for a in w.menuBar().actions() if a.text().replace("&", "") == "Tools")


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui import tool_help as H

    w = mw.MainWindow()
    tm = tools_menu(w)
    check("the Tools menu shows its tooltips", tm.toolTipsVisible())
    tools = [a for a in tm.actions() if not a.isSeparator() and a.text() not in NOT_TOOLS]
    for a in tools:
        check(f"menu: {a.text()!r} has an explanation", a.toolTip().strip() not in ("", a.text().rstrip("….")))

    # Every tool of the menu has a help card with every part of the template filled.
    titles = {c.title for c in H.CARDS.values()}
    for a in tools:
        name = a.text().rstrip("….").replace("View ", "")
        check(f"help card for {name!r}", name in titles, str(sorted(titles)))
    for key, c in H.CARDS.items():
        check(f"card {key}: every part is filled", all((c.title, c.what, c.reads, c.steps, c.caution)))

    # The event IDs a card names are the ones the tool reads.
    from evtx_tool.analysis import system_activity as SA
    ids = {n for t in (*SA.PROVIDER_EIDS.values(), SA.SECURITY_EIDS) for n in t}
    for n in (42, 566, 4800, 4803, 1074):
        check(f"System Activity card names {n}, which the tool reads", str(n) in H.CARDS["system"].reads and n in ids)
    for n in sorted(mw._WifiHistoryDialog._RELEVANT_EIDS):
        check(f"WiFi card names {n}", str(n) in H.CARDS["wifi"].reads)

    from evtx_tool.analysis.system_activity import HB
    for n in (811, *SA.PROVIDER_EIDS[HB]):
        check(f"System Activity card names {n}, where locks and unlock methods come from", str(n) in H.CARDS["system"].reads)
    check("System Activity card names the logs to load for locks",
          all(s in H.CARDS["system"].reads for s in ("Winlogon/Operational", "HelloForBusiness/Operational")))
    # Every window has one Export button with four formats; a card names no button that is gone.
    from evtx_tool.gui.tool_export import FORMATS
    for key, c in H.CARDS.items():
        said = [s for s in c.steps if "Export" in s]
        check(f"card {key}: exports are named as the button names them",
              all("Export…" in s and all(t.split("…")[0].split(" ")[0] in s for _f, t, _tip in FORMATS) for s in said), str(said))
    check("the WiFi and System Activity cards say how to export",
          all(any("Export…" in s for s in H.CARDS[k].steps) for k in ("wifi", "system")))

    # The window: opens on the tool asked for, lists all, shows the card's text.
    d = H.show_help(w, "wifi")
    T.pump(50)
    check("help window opens on the tool asked for", d.current_key() == "wifi" and "8001" in d.text.toPlainText())
    check("help window lists every tool", d.list.count() == len(H.CARDS))
    d.show_card("persistence")
    check("choosing another tool shows its card", H.CARDS["persistence"].what[:40] in d.text.toPlainText())
    check("the text shows all four parts", all(h in d.text.toPlainText() for h in H.HEADINGS))
    check("not modal: the tool stays usable", not d.isModal())
    d2 = H.show_help(w, "logon")
    check("asking again reuses the open window", d2 is d and d.current_key() == "logon")
    d.close()
    T.pump(50)

    # Help menu entry.
    hm = next(a.menu() for a in w.menuBar().actions() if a.text().replace("&", "") == "Help")
    act = next((a for a in hm.actions() if a.text().startswith("What Each Tool Does")), None)
    check("Help menu: What Each Tool Does", act is not None)

    # Each tool window has the button, and it opens its own card.
    w.close()
    import _tool_windows as TW
    w = TW.load(mw)
    for key in TW.TOOLS:
        win = TW.open_tool(w, key)
        check(f"{key}: opens", win is not None)
        if win is None:
            continue
        b = win.findChild(QPushButton, "toolHelpButton")
        check(f"{key}: has the help button, visible", b is not None and b.isVisible())
        if b is None:
            continue
        inside = win.rect().contains(b.mapTo(win, QPoint(0, 0))) and win.rect().contains(
            b.mapTo(win, QPoint(b.width() - 1, b.height() - 1)))
        check(f"{key}: the button is whole on screen", inside and b.width() >= b.sizeHint().width())
        check(f"{key}: it is not the Enter key's button", not b.autoDefault() and not b.isDefault())
        check(f"{key}: opening the window does not put the focus on it", win.focusWidget() is not b)
        b.click()
        T.pump(50)
        h = H.open_help()
        check(f"{key}: opens its own card", h is not None and h.current_key() == key,
              h.current_key() if h else "none")
        if h:
            h.close()
        win.close()
        T.pump(50)
    w.close()

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
