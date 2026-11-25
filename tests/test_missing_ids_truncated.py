"""Missing Record IDs never calls a file that was cut short "complete".

Claude audit 4, L6-01 (Medium): a log cut inside its last chunk lost its
last records; they cannot appear as gaps (they come after the highest record
number read).  Normal mode marked a file "cut" only after a stream error, so
the dialog said "No gaps - sequence is complete" with no note at all, and the
headline said every sequence was complete (Juggernaut showed the note but
still "complete").  Now a file whose last chunk is partial, or whose header
declares more chunks than it holds, is marked cut in Normal mode too, and a
cut file reads "no gaps in the records read", never "complete".

Real corpus log (EVTX_TEST_LOGS) copied and cut in a temporary folder, through
the real engine and MainWindow; skipped without the corpus.
Run: QT_QPA_PLATFORM=offscreen python tests/test_missing_ids_truncated.py
"""
import glob
import multiprocessing as mp
import os
import shutil
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_mid_trunc_")
CHECKS = []
HDR, CHUNK = 4096, 65536


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def finish() -> int:
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


def main() -> int:
    logs = os.environ.get("EVTX_TEST_LOGS", "")
    cands = sorted((f for f in glob.glob(os.path.join(logs, "*.evtx")) if 2 * CHUNK + HDR <= os.path.getsize(f)
                    < 3_000_000), key=os.path.getsize) if logs else []
    if not cands:
        print("SKIP: no EVTX_TEST_LOGS log")
        return finish()
    tmp = tempfile.mkdtemp(prefix="mid_trunc_")
    try:
        with open(cands[0], "rb") as fh:
            data = fh.read()
        n = (len(data) - HDR) // CHUNK
        for ci in range(n - 1, -1, -1):
            off = HDR + ci * CHUNK
            if data[off:off + 8] == b"ElfChnk\x00":
                free = struct.unpack_from("<I", data, off + 0x30)[0]
                if free > 512:
                    break
        cut = os.path.join(tmp, "CutShort.evtx")
        with open(cut, "wb") as fh:
            fh.write(data[:off + (free - 512) // 2 + 512])      # cut in the middle of the last chunk's records

        from evtx_tool.core.engine import ProcessingEngine
        eng = ProcessingEngine(max_workers=1)
        eng._monitor.has_memory_pressure = lambda: False
        eng._monitor.is_throttling = lambda: False
        eng.run([cut], None)
        outs = [o for o in eng.state.file_outcomes if os.path.basename(o["path"]) == "CutShort.evtx"]
        check("Normal engine: the cut file is marked cut", bool(outs) and outs[0]["cut"], str(outs[:1]))

        from PySide6.QtWidgets import QApplication, QMessageBox, QDialog, QLabel, QTextBrowser
        app = QApplication.instance() or QApplication([])
        for k in ("warning", "critical", "information", "question"):
            setattr(QMessageBox, k, staticmethod(lambda *a, **kw: QMessageBox.StandardButton.Ok))
        shown = []
        QDialog.exec = lambda self: (shown.append(("\n".join(l.text() for l in self.findChildren(QLabel)),
                                                   "\n".join(b.toPlainText() for b in self.findChildren(QTextBrowser)))),
                                     1)[1]
        from evtx_tool.gui.main_window import MainWindow
        MainWindow._warn_blocking = lambda self, *a, **k: None
        w = MainWindow()
        w._add_path(cut)
        w._on_parse_clicked()
        end = time.time() + 300
        while time.time() < end and not (w._btn_parse.isEnabled() and w._worker is None and w._active_proxy is not None):
            app.processEvents(); time.sleep(0.02)
        for _ in range(50):
            app.processEvents(); time.sleep(0.02)
        w._on_identify_missing_record_ids()
        summary, body = shown[-1] if shown else ("", "")
        check("Normal GUI: the section says the file could not be read to its end", "to its end" in body,
              body.replace("\n", " ")[:200])
        check("…and does not call its sequence complete", "sequence is complete" not in body,
              body.replace("\n", " ")[:200])
        check("…nor does the headline", "are complete" not in summary and "is complete" not in summary,
              summary.replace("\n", " ")[:200])
        # A cut file with NO gap (its lost records came after the last one read).
        from evtx_tool.analysis.coverage import Inventory, FileOutcome
        evs = [{"event_id": 1, "channel": "Application", "computer": "H", "record_id": i,
                "source_file": r"C:\logs\App.evtx", "timestamp": f"2024-01-01T10:00:{i:02d}Z", "event_data": {}}
               for i in range(1, 6)]
        w2 = MainWindow()
        w2._on_parse_finished(evs, None, False, False, None)
        w2._parse_inventory = Inventory([FileOutcome(r"C:\logs\App.evtx", 1000, 5, truncated=True)])
        shown.clear()
        w2._on_identify_missing_record_ids()
        summary, body = shown[-1] if shown else ("", "")
        check("cut file, no gap: the section does not say the sequence is complete",
              "sequence is complete" not in body and "to its end" in body, " ".join(body.split())[:200])
        check("…nor the headline", "complete" not in summary, " ".join(summary.split())[:200])
        w2.close()
        w.close()
        for _ in range(20):
            app.processEvents(); time.sleep(0.02)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return finish()


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
