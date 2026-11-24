"""First saves cannot overwrite a concurrent writer; GUI lock conflicts return promptly.

Synthetic cases, real cross-process file locks. Only scheduling at the lock
entrance is controlled; the signatures, writes and replaces are unchanged.
"""
import contextlib
import multiprocessing as mp
import os
import sys
import tempfile
import threading
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path[:0] = [os.path.dirname(os.path.dirname(__file__)), os.path.dirname(__file__)]


def writer(path, number, ready, release, queue, case_data=None):
    from evtx_tool.case import store as S
    from evtx_tool.case.model import Case
    real_lock = S.file_lock

    @contextlib.contextmanager
    def scheduled_lock(*args, **kwargs):
        ready.set()
        if not release.wait(15):
            raise RuntimeError("writer gate timed out")
        with real_lock(*args, **kwargs):
            yield

    S.file_lock = scheduled_lock
    case = Case.from_dict(case_data) if case_data else Case.new("Synthetic case")
    case.summary = f"note {number}"
    errors = []
    ok = S.CaseSaver(on_failed=errors.append).save_now(case, path, 1)
    queue.put((ok, bool(errors), case.summary))


def holder(path, ready, release):
    from evtx_tool.case import store as S
    with S.file_lock(path):
        ready.set()
        if not release.wait(15):
            raise RuntimeError("holder gate timed out")


def main():
    import test_around_pivot as T
    from evtx_tool.case import store as S
    from evtx_tool.gui.case_dock import CaseDock
    checks = []

    def check(name, ok):
        checks.append(bool(ok))
        print(f"{'PASS' if ok else 'FAIL'} {name}", flush=True)

    with tempfile.TemporaryDirectory(prefix="case-pending-") as tmp:
        path = os.path.join(tmp, "new.ehcase")
        release = mp.Event(); queue = mp.Queue()
        ready = [mp.Event(), mp.Event()]
        children = [mp.Process(target=writer, args=(path, i, ready[i], release, queue)) for i in range(2)]
        try:
            for p in children: p.start()
            assert all(e.wait(15) for e in ready)
            release.set()
            results = [queue.get(timeout=15) for _ in children]
            for p in children: p.join(15)
            check("both writer subprocesses exit 0", all(p.exitcode == 0 for p in children))
            check("one first save succeeds and one reports a conflict", sorted(r[0] for r in results) == [False, True]
                  and all(ok or error for ok, error, text in results))
            winner = [text for ok, error, text in results if ok]
            check("only the accepted writer's note is on disk", len(winner) == 1 and S.load(path).summary == winner[0])
        finally:
            release.set()
            for p in children:
                p.join(2)
                if p.is_alive(): p.terminate(); p.join()
            queue.close()

        dock = CaseDock()
        second = CaseDock()
        second.case.summary = "later first save"
        second._mark_dirty()
        check("a later unconfirmed first Save As cannot replace an existing case", not second.save_as(path)
              and second.dirty and S.load(path).summary != "later first save")
        second.ask_discard = lambda: True
        second.close()
        path = os.path.join(tmp, "gui.ehcase")
        dock.case.summary = "original"
        dock._mark_dirty()
        check("GUI case initial save succeeds", dock.save_as(path))
        dock.case.summary = "kept edit"
        dock._mark_dirty()
        ready, release = mp.Event(), mp.Event()
        child = mp.Process(target=holder, args=(path, ready, release))
        try:
            child.start(); assert ready.wait(15)
            # Bound the pre-fix freeze; the genuine holder releases after 1 s.
            timer = threading.Timer(1.0, release.set); timer.start()
            start = time.monotonic(); ok = dock.flush(); elapsed = time.monotonic() - start
            timer.join(); child.join(15)
            print(f"lock wait seconds: {elapsed:.3f}", flush=True)
            check("GUI save returns in less than 0.3 s on a held lock", elapsed < 0.3)
            check("GUI reports conflict and preserves the unsaved edit", not ok and bool(dock._error)
                  and dock.dirty and dock.case.summary == "kept edit" and S.load(path).summary == "original")
            check("lock holder subprocess exits 0", child.exitcode == 0)
            check("retry after release saves the kept edit", dock.flush() and not dock.dirty
                  and S.load(path).summary == "kept edit")
        finally:
            release.set(); child.join(2)
            if child.is_alive(): child.terminate(); child.join()
            dock.close(); T.pump(50)

        from PySide6.QtWidgets import QFileDialog, QMessageBox
        original_dialog, original_question = QFileDialog.getSaveFileName, QMessageBox.question
        replace = CaseDock(); replace.case.summary = "confirmed replacement"; replace._mark_dirty()
        replace.show_message = lambda *a: None
        try:
            QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (path, ""))
            QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.No)
            replace._on_save_as()
            check("declining replacement preserves the old case and the edit", S.load(path).summary == "kept edit"
                  and replace.dirty)
            QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
            replace._on_save_as()
            check("confirmed replacement succeeds", S.load(path).summary == "confirmed replacement" and not replace.dirty)
            replace.case.summary = "must stay unsaved"; replace._mark_dirty()

            def concurrent_change(*a, **k):
                other = S.load(path); other.summary = "another writer"; S.save(other, path)
                return QMessageBox.StandardButton.Yes

            QMessageBox.question = staticmethod(concurrent_change)
            replace._on_save_as()
            check("overwrite approval cannot authorize a later writer's bytes", replace.dirty
                  and S.load(path).summary == "another writer" and bool(replace._error))
        finally:
            QFileDialog.getSaveFileName, QMessageBox.question = original_dialog, original_question
            replace.ask_discard = lambda: True
            replace.close(); T.pump(50)
    print(f"{sum(checks)}/{len(checks)} checks passed")
    return int(not all(checks))


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
