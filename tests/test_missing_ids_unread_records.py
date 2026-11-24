"""Missing Record IDs does not call records EventHawk could not read "missing".

Found driving the GUI on a public sample (140 records by the raw record
headers and by Windows' own reader, no gap; EventHawk parses 126): Missing
Record IDs reported "14 missing Record Number(s) ... Gaps may indicate log
tampering or clearing", in both modes.  The 14 are in the file; EventHawk
could not parse them, and the parse warning said so.  A file whose records
could not all be read now says so in its section, and the summary does not
put those gaps down to tampering.

Synthetic events through the real MainWindow; the real sample too when
present (EH_SAMPLES2, default the local samples folder), both modes.
Run: QT_QPA_PLATFORM=offscreen python tests/test_missing_ids_unread_records.py
"""
import multiprocessing as mp
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
CHECKS = []
SAMPLE = os.path.join(os.environ.get("EH_SAMPLES2",
                                     r"D:\Testing\After_mem_fix\sqlite_v1.2\sqlite_v1\EventHawk-samples-2.0"),
                      "S04", "S04-0037.evtx")


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(f, rid):
    return {"event_id": 1, "channel": "Application", "computer": "H1", "record_id": rid, "source_file": f,
            "timestamp": f"2024-01-01T10:00:{rid:02d}.000000Z", "event_data": {}}


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox, QDialog, QLabel, QTextBrowser
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    shown = []

    def _exec(self):
        shown.append(("\n".join(l.text() for l in self.findChildren(QLabel)),
                      "\n".join(b.toPlainText() for b in self.findChildren(QTextBrowser))))
        return 1
    QDialog.exec = _exec
    from evtx_tool.gui.main_window import MainWindow
    from evtx_tool.analysis.coverage import Inventory, FileOutcome
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec, until=None):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)
            if until and until():
                return

    print("=== 1. synthetic: one file with unread records, one without ===")
    a, b = r"C:\logs\Damaged.evtx", r"C:\logs\Clean.evtx"
    w = MainWindow()
    w._on_parse_finished([ev(a, 1), ev(a, 2), ev(a, 5), ev(b, 1), ev(b, 3)], None, False, False, None)
    pump(1)
    w._parse_inventory = Inventory([FileOutcome(a, 1000, 3, skipped=2), FileOutcome(b, 1000, 2)])
    shown.clear()
    w._on_identify_missing_record_ids()
    summary, body = shown[0] if shown else ("", "")
    # Sections are listed by path: Clean.evtx, then Damaged.evtx.
    sec_b, _, sec_a = body.partition("Damaged.evtx")
    check("the damaged file's section says records could not be read",
          "could not be read" in sec_a and "2" in sec_a, sec_a.replace("\n", " ")[:200])
    check("the clean file's section does not", "could not be read" not in sec_b, sec_b.replace("\n", " ")[:160])
    check("the summary says some gaps may be unread records, not deletions",
          "could not read" in summary or "could not be read" in summary, summary.replace("\n", " ")[:240])
    w.close(); pump(1)

    print("=== 2. synthetic: no unread records: wording unchanged ===")
    w = MainWindow()
    w._on_parse_finished([ev(b, 1), ev(b, 3)], None, False, False, None)
    pump(1)
    w._parse_inventory = Inventory([FileOutcome(b, 1000, 2)])
    shown.clear()
    w._on_identify_missing_record_ids()
    summary, body = shown[0] if shown else ("", "")
    check("no read problem: no 'could not be read' note", "could not" not in (summary + body), summary[:160])
    check("…and the gap is still reported", "1 missing" in summary, summary[:160])
    w.close(); pump(1)

    if not os.path.isfile(SAMPLE):
        print(f"  (real sample not found: {SAMPLE}; part 3 skipped)")
    else:
        for mode in ("Normal", "Juggernaut"):
            print(f"=== 3. real sample, {mode} (140 raw / 126 parsed) ===")
            w = MainWindow()
            w._add_path(SAMPLE)
            if mode == "Normal":
                w._on_parse_clicked()
                pump(300, lambda: w._btn_parse.isEnabled() and w._worker is None and w._active_proxy is not None)
            else:
                w._launch_juggernaut_mode(w._collect_files())
                pump(300, lambda: w._hw_model is not None and w._hw_worker is None)
            pump(2)
            shown.clear()
            w._on_identify_missing_record_ids()
            summary, body = shown[0] if shown else ("", "")
            check(f"{mode}: the 14 unread records are named as unread in the file's section",
                  "could not be read" in body and "14" in body, body.replace("\n", " ")[:220])
            check(f"{mode}: the summary does not put them down to tampering alone",
                  "could not read" in summary or "could not be read" in summary, summary.replace("\n", " ")[:220])
            w.close(); pump(1)

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
