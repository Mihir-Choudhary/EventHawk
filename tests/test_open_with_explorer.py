"""Explorer's "Open with EventHawk": one window, files handed over, an empty window loads them.

User, 2026-12-06: after installing, right-clicking an .evtx file should offer
"Open with EventHawk", as a database browser does for its files.  The
installer registers the menu (files and folders) and the "Open with" entry;
the app keeps one window: a later "Open with" hands its paths to the window
already open over a per-user named pipe (JSON, authenticated) and exits.
An empty window loads the files at once; one holding other logs adds them
and waits for Parse.

Synthetic paths; a pipe of the test's own.  Windows only (skipped elsewhere).
Run: QT_QPA_PLATFORM=offscreen python tests/test_open_with_explorer.py
"""
import os
import subprocess
import sys
import tempfile
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_openwith_")
os.environ["EVENTHAWK_OPEN_PIPE"] = f"EventHawk-test-{os.getpid()}"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
CHECKS = []
BS = chr(92)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def child(code, env=None):
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120,
                          env=dict(os.environ, **(env or {})))


def main() -> int:
    if sys.platform != "win32":
        print("  (skipped: Windows only)\n\n0/0 checks passed")
        return 0
    with open(os.path.join(ROOT, "EventHawk.iss"), encoding="utf-8") as fh:
        iss = fh.read()
    check("the installer adds 'Open with EventHawk' to .evtx files",
          "SystemFileAssociations\\.evtx\\shell\\EventHawk" in iss and "Open with EventHawk" in iss)
    check("...and to folders, and to the 'Open with' list, without taking over the default",
          "Directory\\shell\\EventHawk" in iss and ".evtx\\OpenWithProgids" in iss
          and "Software\\Classes\\.evtx\"; ValueType: string; ValueName: \"\"" not in iss)
    check("the command passes --open and the file", 'gui --open ""%1""' in iss)
    try:
        from evtx_tool.gui import single_instance as si
    except ImportError as e:
        check("the single-window module exists", False, repr(e))
        print(f"\n{sum(1 for _, c in CHECKS if c)}/{len(CHECKS)} checks passed")
        return 1
    lst = si.try_serve()
    check("the first window takes the pipe", lst is not None)
    check("a second one cannot (it hands over instead)", si.try_serve() is None)
    got = []
    si.start_receiver(lst, got.append)
    a = "C:" + BS + "cases" + BS + "a.evtx"
    r = child("import sys; sys.path.insert(0, '.'); from evtx_tool.gui import single_instance as s; "
              f"print(s.send_paths([{a!r}], timeout=20))")
    deadline = time.monotonic() + 10
    while not got and time.monotonic() < deadline:
        time.sleep(0.05)
    check("another process's path reaches the window", got == [[a]], (got, r.stdout.strip(), r.stderr[-200:]))
    r = child("import sys; sys.path.insert(0, '.'); from evtx_tool.gui import single_instance as s; "
              "print(s.send_paths(['x.evtx'], timeout=5))",
              env={"EVENTHAWK_SETTINGS_DIR": tempfile.mkdtemp(prefix="eh_otherkey_")})
    time.sleep(0.5)
    check("a process without the key is refused", r.stdout.strip() == "False" and len(got) == 1, (r.stdout, got))
    b = "C:" + BS + "cases" + BS + "b.evtx"
    t0 = time.monotonic()
    r = child("import sys; sys.path.insert(0, '.'); from evtx_tool.gui.app import launch; "
              f"launch(['--open', {b!r}]); print('returned')")
    deadline = time.monotonic() + 10
    while len(got) < 2 and time.monotonic() < deadline:
        time.sleep(0.05)
    check("a second 'Open with' launch hands its file over and exits, opening no window",
          got[-1:] == [[b]] and "returned" in r.stdout and r.returncode == 0,
          (got, r.stdout[-100:], r.returncode, round(time.monotonic() - t0, 1)))
    lst.close()

    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    parses = []
    w._on_parse_clicked = lambda: parses.append([w._file_list.item(i).data(256) for i in range(w._file_list.count())])
    d = tempfile.mkdtemp(prefix="eh_openwith_f_")
    files = []
    for n in ("one.evtx", "two.evtx"):
        p = os.path.join(d, n)
        with open(p, "wb") as fh:
            fh.write(b"ElfFile\0")
        files.append(p)
    try:
        w.open_from_shell([files[0]])
        app.processEvents()
        w.open_from_shell([files[1]])                 # a second file clicked with it
        end = time.monotonic() + 4
        while not parses and time.monotonic() < end:
            app.processEvents()
            time.sleep(0.05)
        check("an empty window loads the files opened together, as one set",
              len(parses) == 1 and sorted(parses[0]) == sorted(files), parses)
        w._has_loaded_events = lambda: True             # now it holds logs
        w.open_from_shell([os.path.join(d, "three.evtx")])
        end = time.monotonic() + 2.5
        while time.monotonic() < end:
            app.processEvents()
            time.sleep(0.05)
        check("a window holding logs adds the file and waits for Parse",
              len(parses) == 1 and "press Parse" in w._lbl_status.text(), (len(parses), w._lbl_status.text()))
    finally:
        w.close()
        app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
