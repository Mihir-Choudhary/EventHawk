"""A case pack that cannot be replaced in full keeps the previous pack whole.

Codex audit A3-03, confirmed: export_case_pack wrote the final HTML, then PDF,
then JSON straight over an existing pack.  With the JSON held open by another
program, the export failed after HTML and PDF had been replaced: the same pack
name held a new HTML/PDF and an old JSON (two different case summaries), and
the analyst was told only that the export failed.  The pack is now written in
full under temporary names first and swapped in together; on any failure the
previous files stay exactly as they were.

Synthetic case; a real Windows exclusive file handle (no permission change).
Run: python tests/test_case_pack_all_or_nothing.py
"""
import ctypes
import hashlib
import os
import shutil
import sys
import tempfile
from ctypes import wintypes

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def digests(paths):
    out = {}
    for p in paths:
        with open(p, "rb") as fh:
            out[os.path.basename(p)] = hashlib.sha256(fh.read()).hexdigest()
    return out


def lock_exclusive(path):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    h = k32.CreateFileW(path, 0x80000000, 0, None, 3, 0x80, None)   # GENERIC_READ, no sharing, OPEN_EXISTING
    if h in (None, wintypes.HANDLE(-1).value):
        raise OSError(ctypes.get_last_error(), "CreateFileW failed")
    return k32, h


def main() -> int:
    if os.name != "nt":
        print("SKIP: Windows file locking")
        return 0
    from evtx_tool.case.model import Case
    from evtx_tool.core.evidence_ref import ResolveContext
    from evtx_tool.output.case_sections import export_case_pack
    tmp = tempfile.mkdtemp(prefix="pack_aon_")
    try:
        case = Case.new("Pack test", analyst="tester")
        case.summary = "First summary"
        paths = export_case_pack(case, ResolveContext(), tmp)
        check("the first pack has three files", len(paths) == 3 and all(os.path.isfile(p) for p in paths),
              [os.path.basename(p) for p in paths])
        before = digests(paths)
        case.summary = "Second summary"
        js = next(p for p in paths if p.endswith(".json"))
        k32, h = lock_exclusive(js)
        try:
            err = None
            try:
                export_case_pack(case, ResolveContext(), tmp)
            except Exception as exc:                               # noqa: BLE001
                err = exc
        finally:
            k32.CloseHandle(h)
        check("the export with a locked JSON fails visibly", err is not None, repr(err)[:120])
        after = digests(paths)
        changed = [n for n in before if before[n] != after.get(n)]
        check("no file of the previous pack was replaced", not changed, changed)
        left = [f for f in os.listdir(tmp) if f not in before]
        check("no temporary or backup file is left behind", not left, left)
        paths2 = export_case_pack(case, ResolveContext(), tmp)
        after2 = digests(paths2)
        check("once the lock is released the new pack replaces all three",
              all(after2[n] != before[n] for n in before), [n for n in before if after2[n] == before[n]])
        with open(js, encoding="utf-8") as fh:
            check("…and the JSON holds the new summary", "Second summary" in fh.read())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
