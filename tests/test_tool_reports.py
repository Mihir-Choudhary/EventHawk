"""Every tool window exports the same four formats: an HTML report, Excel, CSV and JSON.

System Activity had a searchable report; Process Dossier, Network Provenance and
Persistence wrote a bare table, and Logon Sessions, WiFi History, Remote
Assistance and Computer Normalisation wrote CSV only.  Expected: one "Export…"
button per window with the four formats; the files hold the rows the window
shows; the page is offline and no value from a log can act in it.  Made-up
events only.
"""
import csv
import json
import os
import re
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.dirname(os.path.dirname(os.path.abspath(__file__)))]
sys.stdout.reconfigure(errors="backslashreplace")
CHECKS = []
TMP = tempfile.mkdtemp(prefix="eh_reports_")


def check(name, cond, detail=""):
    CHECKS.append(bool(cond))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail and not cond else ""), flush=True)


def read(p, enc="utf-8"):
    with open(p, encoding=enc, newline="") as fh:
        return fh.read()


def data_of(page):
    return json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', page, re.S).group(1))


def raises(fn, *a):
    try:
        fn(*a)
    except Exception as exc:                                       # noqa: BLE001
        return str(exc) or type(exc).__name__
    return ""


EVIL = "</script><img src=x onerror=alert(1)>"


def writer():
    print("\n=== the report writer ===")
    from openpyxl import load_workbook
    from evtx_tool.output import tool_report as R
    rows = [["alice", "3", "1h 02m 03s", "", "No"], [EVIL, "12", "5s", "", "Yes"],
            ["=1+1", "7", "Unavailable", "", "No"], ["nul\x00 \ud800", "", "", "", "No"], ["__DATA__ __TITLE__", "1", "1s", "", ""]]
    rep = R.Report("Demo " + EVIL, notes=["First note " + EVIL, "Second"], facts=[("Rows", "5")], zone="UTC",
                   pairs=[("Image", EVIL)],
                   tables=[R.Table("People", ["Name", "Count", "Duration", "Always empty", "Risky"], rows, flag="Risky",
                                   filters=("Risky",)),
                           R.Table("Nothing", ["A"], [], empty="No child process.")])
    p = {f: os.path.join(TMP, "w." + f) for f in ("html", "xlsx", "csv", "json")}
    for f, q in p.items():
        R.write(rep, q, f)
    page = read(p["html"])
    d = data_of(page)
    t = d["tables"][0]
    check("the page holds every row", [r[0] for r in t["rows"]][:3] == ["alice", EVIL, "=1+1"] and len(t["rows"]) == 5, t["rows"])
    check("a value cannot act as markup", "<img src=x" not in page and page.count("</script>") == 2, page.count("</script>"))
    check("a value cannot fill a placeholder", t["rows"][4][0] == "__DATA__ __TITLE__")
    check("a control character is visible", t["rows"][3][0].startswith("nul\\x00"), t["rows"][3][0])
    check("the page makes no requests", "default-src 'none'" in page and not re.search(r'(src|href)="https?:', page))
    check("printing uses the light colours, also from the dark theme",
          re.search(r"@media print\s*\{\s*:root,:root\[data-theme=dark\][^{]*\{[^}]*--text:#1e1a14", page))
    check("headings and notes are in the page itself, not only drawn by its script",
          "Nothing" in page.split('id="data"')[0] and "No child process." in page.split('id="data"')[0]
          and "First note" in page.split('id="data"')[0])
    check("a column empty in every row is named, not shown", t["hidden"] == [3], t.get("hidden"))
    check("numbers, lengths and text sort as such", t["kinds"][:3] == ["text", "num", "dur"], t["kinds"])

    k = lambda *v: R._table_data(R.Table("T", ["A"], [[x] for x in v]))["kinds"][0]   # noqa: E731
    check("a sentence that starts with a time is text, a time with words between is time",
          k("2026-01-02 03:04:05 C:\\x.exe") == "text" and k("2026-01-02 03:04:05.123", "Not logged") == "time")

    wb = load_workbook(p["xlsx"])
    ws = wb["People"]
    check("Excel: one sheet per table after a sheet about the report", wb.sheetnames == ["About", "People", "Nothing"], wb.sheetnames)
    check("Excel: '=' text stays text", ws["A4"].value == "=1+1" and ws["A4"].data_type == "s", ws["A4"].data_type)
    check("Excel: a count is a number", ws["B2"].value == 3)
    check("Excel: the notes are there", any("Second" in str(c.value) for r in wb["About"] for c in r))
    big = R.Report("Big", tables=[R.Table("T", ["A"], [["x" * 40000]])])
    R.write(big, p["xlsx"], "xlsx")
    v = load_workbook(p["xlsx"])["T"]["A2"].value
    check("Excel: a cell over Excel's limit says it was cut", len(v) <= 32767 and "40,000" in v[-120:], v[-120:])
    R.write(R.Report("N", tables=[R.Table("a/b:c" * 9, ["A"], [["1"]]), R.Table("a/b:c" * 9, ["A"], [["1"]])]), p["xlsx"], "xlsx")
    check("Excel: sheet names are legal and different", len({n.lower() for n in load_workbook(p["xlsx"]).sheetnames}) == 3)

    # A column whose values all look like numbers was written as numbers: a Wi-Fi network "1.10" became 1.1.
    def cells(*v):
        R.write(R.Report("N", tables=[R.Table("T", ["A"], [[x] for x in v])]), p["xlsx"], "xlsx")
        return [c.value for c in load_workbook(p["xlsx"])["T"]["A"][1:]]
    for name, v in (("decimals that end in 0", ["1.10", "3.00", "2.5"]), ("more digits than Excel shows", ["123456789012", "7"]),
                    ("a long fraction", ["0.12345678901234567890", "1"]), ("minus zero", ["-0", "4"]),
                    ("one such value after 2,000 plain ones", ["5"] * 2100 + ["1.10"])):
        got = cells(*v)
        check(f"Excel: {name}: the whole column keeps its text", got == v, got[-3:])
    check("Excel: whole and decimal numbers that read the same are still numbers",
          cells("3", "", "-12", "2.5", "12345678901") == [3, None, -12, 2.5, 12345678901], cells("3", "", "-12", "2.5", "12345678901"))

    text = read(p["csv"], "utf-8-sig")
    got = list(csv.reader(text.splitlines()))
    check("CSV: heading row, rows, formula-safe", ["Name", "Count", "Duration", "Always empty", "Risky"] in got
          and any(r and r[0] == "'=1+1" for r in got))
    j = json.loads(read(p["json"]))
    check("JSON: notes, zone, tables with named values", j["notes"][1] == "Second" and j["time_zone"] == "UTC"
          and j["tables"][0]["rows"][0]["Name"] == "alice", list(j))

    part = R.Report("Part", tables=[R.Table("DNS queries", ["A"], [["1"]], total=1204, note="First 1 of 1,204."),
                                    R.Table("Files", ["A"], [], total=9, note="Could not be read: disk error."),
                                    R.Table("Pipes", ["A"], [])])
    for f in p:
        R.write(part, p[f], f)
    page, text = read(p["html"]), read(p["csv"], "utf-8-sig")
    check("a heading counts every row there is, not only the rows listed", "DNS queries (1,204)" in page and "Files (9)" in page)
    check("'None' is said only of a table with no rows at all, in every format",
          all(s.count("None in the loaded logs.") == 1 for s in (page.split('id="data"')[0], text)) and "Pipes: None" in text
          and sum("None in the loaded" in str(c.value) for r in load_workbook(p["xlsx"])["About"] for c in r) == 1)
    check("JSON says how many there are", [t.get("total") for t in json.loads(read(p["json"]))["tables"]] == [1204, 9, None])
    R.write(rep, p["json"], "json")

    log = os.path.join(TMP, "log.txt")
    with open(log, "wb") as fh:
        fh.write(b"ElfFile\x00rest")
    for f in p:
        check(f"{f}: an event log is never written over", "event log" in raises(R.write, rep, log, f)
              and open(log, "rb").read() == b"ElfFile\x00rest")
    before = read(p["json"])
    bad = R.Report("Bad", tables=[R.Table("T", ["A"], [[object()]])])
    bad.tables[0].rows = None
    check("a failed export leaves the old file", raises(R.write, bad, p["json"], "json") and read(p["json"]) == before)
    check("an unknown format is refused", "format" in raises(R.write, rep, p["json"], "docx"))


def windows():
    print("\n=== every tool window ===")
    import _tool_windows as W
    from openpyxl import load_workbook
    from PySide6.QtWidgets import QFileDialog, QMessageBox, QProgressDialog, QPushButton
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui import tool_export as X
    T = W.T
    w = W.load(mw)
    asked, done = [], []
    real = QFileDialog.getSaveFileName, X.saved_box, QMessageBox.information, QMessageBox.critical
    X.saved_box = lambda win, path, text: done.append((path, text))
    QMessageBox.information = staticmethod(lambda p, t, text, *a: done.append((text.splitlines()[-1], text)))
    QMessageBox.critical = staticmethod(lambda p, t, text, *a: print('   error box:', text, flush=True))
    try:
        for key in W.TOOLS:
            win = W.open_tool(w, key)
            T.pump(60)
            if key == "dossier":
                win.open_search("get.exe")
                T.pump(60)
            btns = [b for b in win.findChildren(QPushButton) if b.text().replace("&", "").startswith("Export")]
            menu = btns[0].menu() if len(btns) == 1 else None
            acts = {a.data(): a for a in menu.actions() if a.data()} if menu else {}
            check(f"{key}: one Export button with HTML, Excel, CSV and JSON",
                  menu is not None and {"html", "xlsx", "csv", "json"} <= {str(k).split(":")[0] for k in acts},
                  [b.text() for b in btns])
            files = {}
            for a_id, act in acts.items():
                ext = str(a_id).split(":")[0]
                path = os.path.join(TMP, f"{key}_{str(a_id).replace(':', '_')}.{ext}")
                QFileDialog.getSaveFileName = staticmethod(lambda *a, _p=path, **k: (asked.append(a) or _p, ""))
                act.trigger()
                T.pump(30)
                files[a_id] = path
            check(f"{key}: every format writes its file and says so",
                  files and all(os.path.getsize(p) > 50 if os.path.exists(p) else False for p in files.values())
                  and len([d for d in done if os.path.basename(d[0]).startswith(key + "_")]) == len(files),
                  {k: os.path.exists(p) for k, p in files.items()})
            if key == "system" or not files:
                continue
            tables = data_of(read(files["html"]))["tables"]
            j = json.loads(read(files["json"]))
            wb = load_workbook(files["xlsx"])
            n = [len(t["rows"]) for t in tables]
            check(f"{key}: the report has rows", sum(n) > 0, n)
            if key != "dossier":
                jr = j.get("rows", j.get("items", []))
                sheet = wb[wb.sheetnames[1]]
                text = read(files["csv"], "utf-8-sig")
                rows = list(csv.reader(text.splitlines(True)))
                head = tables[0]["columns"]
                check(f"{key}: HTML, Excel, CSV and JSON hold the same rows and columns",
                      n[0] == len(jr) == sheet.max_row - 1 and head in rows and len(rows) - rows.index(head) - 1 == n[0]
                      and list(jr[0]) == head and [c.value for c in sheet[1]] == head, (n, len(jr), sheet.max_row))
                csv_rows = rows[rows.index(head) + 1:]
                check(f"{key}: ... with the same text", csv_rows == tables[0]["rows"], (csv_rows[:1], tables[0]["rows"][:1]))
            win.close()
        for key in ("net", "persistence", "dossier"):
            head = read(os.path.join(TMP, f"{key}_csv.csv"), "utf-8-sig")
            check(f"{key}: the file names the time zone, never just 'local time'", "local time)" not in head)
        old, X.WAIT_ROWS, seen = X.WAIT_ROWS, 1, []
        win = W.open_tool(w, "logon")
        T.pump(60)
        real_write = __import__("evtx_tool.output.tool_report", fromlist=["write"]).write
        import evtx_tool.output.tool_report as R
        R.write = lambda *a: seen.append([d.windowTitle() for d in win.findChildren(QProgressDialog) if d.isVisible()]) or real_write(*a)
        QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (os.path.join(TMP, "wait.xlsx"), ""))
        win.export_as("xlsx")
        R.write, X.WAIT_ROWS = real_write, old
        T.pump(30)
        check("a long export shows Please Wait, gone when it is done", seen and seen[0] and "Please Wait" in seen[0][0]
              and not [d for d in win.findChildren(QProgressDialog) if d.isVisible()], seen)
        print("\n=== chains and bookmarks ===")
        chain = {"severity": "high", "rule_name": "Demo rule", "tactic": "Execution", "computers": ["PC1"], "users": ["alex"],
                 "events": [{"source_file": "a.evtx", "record_id": 5, "event_record_id": 7}], "description": "<b>x</b>"}
        for ext in ("html", "xlsx"):
            w.write_chains(os.path.join(TMP, "c." + ext), [chain])
        t = data_of(read(os.path.join(TMP, "c.html")))["tables"][0]
        check("chains: report and workbook", t["rows"][0][:3] == ["high", "Demo rule", "Execution"]
              and load_workbook(os.path.join(TMP, "c.xlsx"))["Chains"]["J2"].value.startswith("a.evtx record 5"), t["rows"])
        w._bookmarks = [{"record_id": 5, "event_record_id": 7, "event_id": 4624, "timestamp": "2026-01-02T03:04:05Z",
                         "computer": "PC1", "source_file": "a.evtx"}]
        for ext, flt in (("html", "HTML report (*.html)"), ("xlsx", "Excel (*.xlsx)")):
            QFileDialog.getSaveFileName = staticmethod(lambda *a, _f=flt, _e=ext, **k: (os.path.join(TMP, "bm_" + _e), _f))
            w._export_bookmarks()
        t = data_of(read(os.path.join(TMP, "bm_html.html")))["tables"][0]
        check("bookmarks: report and workbook", t["rows"][0][:4] == ["5", "7", "4624", "2026-01-02T03:04:05Z"]
              and load_workbook(os.path.join(TMP, "bm_xlsx.xlsx"))["Bookmarks"]["C2"].value == 4624, t["rows"])
        w._scoped_iocs = lambda: {"ipv4": [{"value": "192.0.2.7", "count": 3, "first_seen": "2026-01-02T03:04:05Z", "score": 50}],
                                  "domains": ["example.test"]}
        for ext, flt in (("html", "HTML report (*.html)"), ("xlsx", "Excel (*.xlsx)")):
            QFileDialog.getSaveFileName = staticmethod(lambda *a, _f=flt, _e=ext, **k: (os.path.join(TMP, "ioc_" + _e), _f))
            w._on_export_iocs_clicked()
        t = data_of(read(os.path.join(TMP, "ioc_html.html")))["tables"][0]
        check("IOCs: report and workbook", [r[1] for r in t["rows"]] == ["192.0.2.7", "example.test"]
              and load_workbook(os.path.join(TMP, "ioc_xlsx.xlsx"))["Indicators"]["C2"].value == 3, t["rows"])
        print("\n=== rows shown ===")
        win = W.open_tool(w, "logon")
        T.pump(60)
        win._chk_hide_service.setChecked(False)
        win._search_edit.setText("no such user")
        T.pump(30)
        rep = win.report()
        check("only the rows the window shows", rep.tables[0].rows == [], rep.tables[0].rows)
        check("the report says how many are left out", any("0 of " in n for n in rep.notes), rep.notes)
        win._search_edit.setText("")
        T.pump(30)
        QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (os.path.join(TMP, "typed.json"), ""))
        win.export_as("html")
        check("a typed .json name writes JSON", read(os.path.join(TMP, "typed.json")).lstrip().startswith("{"))
        QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (os.path.join(TMP, "plain"), ""))
        win.export_as("html")
        check("a name without an extension gets one", os.path.exists(os.path.join(TMP, "plain.html")))
    finally:
        QFileDialog.getSaveFileName, X.saved_box = staticmethod(real[0]), real[1]
        QMessageBox.information, QMessageBox.critical = staticmethod(real[2]), staticmethod(real[3])


def main():
    writer()
    windows()
    import shutil
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n{sum(CHECKS)}/{len(CHECKS)} checks passed")
    sys.stdout.flush()
    os._exit(0 if all(CHECKS) else 1)


if __name__ == "__main__":
    main()
