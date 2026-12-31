"""System Activity: a Screen saver box beside Power, Screen and Lock.

Screen saver periods (Security 4802 -> 4803) sat under "Lock": they could not
be shown alone, nor hidden without hiding the locks.

Expected: a box of their own that filters the timeline and the CSV; Lock and
Screen saver do not touch each other; the Layer column and the summary name
it.  The HTML report keeps both in its Lock lane.  Made-up events.

Run: python tests/test_screen_saver_box.py
"""
import csv
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402
from test_hello_unlock import SEC, boot, ev                         # noqa: E402
from evtx_tool.analysis import system_activity as SA                # noqa: E402


def sec(hms, eid):
    return ev(hms, SEC, eid, "Security", TargetUserSid="S-1-5-21-1", TargetUserName="alex",
              TargetDomainName="LAPTOP-01", TargetLogonId="0x99", SessionId="1")


def scenario():
    return [boot("08:00:00"),
            sec("09:00:00", 4802), sec("09:05:00", 4803),                                # screen saver, no lock
            sec("10:00:00", 4802), sec("10:01:00", 4800), sec("10:20:00", 4803), sec("10:20:05", 4801),   # and a lock in it
            sec("11:00:00", 4800), sec("11:30:00", 4801),                                # a lock alone
            sec("12:00:00", 4802)]                                                       # its end was not logged


def main() -> int:
    from PySide6.QtWidgets import QCheckBox, QFileDialog, QMessageBox
    from evtx_tool.gui.system_activity_dialog import SystemActivityDialog
    from evtx_tool.output import system_activity_report as R

    res = SA.build(scenario())
    n = {}
    for r in res["rows"]:
        n[(r["layer"], r["state"])] = n.get((r["layer"], r["state"]), 0) + 1
    check("screen saver periods are a layer of their own", n.get(("Screen saver", "Screen saver")) == 3
          and n.get(("Lock", "Locked")) == 2 and ("Lock", "Screen saver") not in n, n)

    d = SystemActivityDialog(res, events=scenario())
    d.show()
    T.pump(50)
    boxes = [c.text().split(" (")[0] for c in sorted(d.findChildren(QCheckBox), key=lambda c: c.x()) if c.isVisible()]
    check("the box stands after Lock", boxes[:5] == ["Power", "Screen", "Lock", "Screen saver", "Hide periods under 1 s"], boxes)
    box = d._chk.get("Screen saver")
    if box is None:
        check("there is a Screen saver box", False)
        return 1
    check("it is ticked, and its tooltip says where the periods come from",
          box.isChecked() and "4802" in box.toolTip() and "audit" in box.toolTip().lower(), box.toolTip())
    check("the Lock box no longer claims the screen saver", "saver" not in d._chk["Lock"].toolTip().lower(), d._chk["Lock"].toolTip())

    def shown():
        T.pump(20)
        return sorted({d._tbl.item(i, 1).text() for i in range(d._tbl.rowCount())}), d._tbl.rowCount()

    total = d._tbl.rowCount()
    box.setChecked(False)
    got = shown()
    check("unticked: only the screen saver periods go", got == (["Lock", "Power"], total - 3), got)
    for k, c in d._chk.items():
        c.setChecked(k == "Screen saver")
    got = shown()
    check("alone: only the screen saver periods stay", got == (["Screen saver"], 3), got)
    path = os.path.join(tempfile.mkdtemp(prefix="eh_saver_"), "t.csv")
    QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (path, ""))
    QMessageBox.information = staticmethod(lambda *a, **k: None)
    d._export(timeline=True)
    rows = list(csv.reader(open(path, encoding="utf-8-sig", newline="")))[1:]
    check("the timeline CSV has the rows shown", len(rows) == 3 and {r[1] for r in rows} == {"Screen saver"}, rows[:1])
    for c in d._chk.values():
        c.setChecked(True)
    d._chk["Lock"].setChecked(False)
    got = shown()
    check("Lock unticked: the screen saver periods stay", got == (["Power", "Screen saver"], total - 2), got)
    s = d._lbl_summary.text()
    check("the summary has a line for each", "<b>Screen saver</b>&nbsp; <b>25 m 00 s</b>" in s
          and "<b>Lock</b>&nbsp; Locked <b>49 m 05 s</b>" in s, s[:500])
    d.close()

    lanes = {(x[1], x[2]) for x in R.build_payload(res, scenario())["periods"] if x[1] not in ("Power", "Screen")}
    check("the HTML report keeps both in its Lock lane", lanes == {("Lock", "Locked"), ("Lock", "Screen saver")}, lanes)

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
