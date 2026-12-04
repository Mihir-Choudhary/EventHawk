"""Remove bundled plugins and extension modules whose DLL imports were trimmed.

build_standalone.ps1 trims Qt6Network, Qt6Pdf, arrow_flight and the like
from the release, but kept the Qt plugins and PyArrow modules that import
them: 15 Qt plugins and 2 PyArrow .pyd files could never load (Gemini audit 4,
GEM4-124).  This reads each candidate's PE import table (normal and
delay-load), and removes a file that imports a DLL that is neither in the
bundle nor in Windows' System32, repeating until nothing changes.  A file
the app needs (the Windows / offscreen platform plugins, PyArrow's core) is
never removed: the build fails instead.

Standard library only (it runs under the bundled embeddable Python).
Usage: python build_prune_imports.py <runtime folder>
"""
from __future__ import annotations

import os
import struct
import sys

# Never pruned: the build fails if one of these has a missing import.
ESSENTIAL = ("qwindows.dll", "qoffscreen.dll", "qminimal.dll", "lib.cp312-win_amd64.pyd", "arrow.dll")


def pe_imports(path: str) -> list[str]:
    """DLL names imported by the PE file *path* (normal and delay-load), or []."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:2] != b"MZ":
        return []
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        return []
    nsec, opt_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dd = opt + (112 if magic == 0x20B else 96)
    secs = [struct.unpack_from("<8sIIII", data, opt + opt_size + 40 * i) for i in range(nsec)]

    def off(rva):
        for _n, vsize, va, rsize, raw in secs:
            if va <= rva < va + max(vsize, rsize):
                return rva - va + raw
        return None

    def cstr(rva):
        o = off(rva)
        if o is None:
            return ""
        return data[o:data.index(b"\0", o)].decode("ascii", "replace")
    names = []
    for idx, size, name_at in ((1, 20, 12), (13, 32, 4)):          # import, delay-load import
        rva = struct.unpack_from("<I", data, dd + 8 * idx)[0]
        o = off(rva) if rva else None
        while o is not None and o + size <= len(data):
            desc = data[o:o + size]
            if desc == b"\0" * size:
                break
            n = struct.unpack_from("<I", desc, name_at)[0]
            if n:
                names.append(cstr(n))
            o += size
    return [n for n in names if n]


def _system_dlls() -> set:
    sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    try:
        return {n.lower() for n in os.listdir(sysdir)}
    except OSError:
        return set()


def _is_candidate(rel_dir: str) -> bool:
    """A Qt plugin folder or PyArrow, at any depth (the runtime keeps them
    under Lib/site-packages)."""
    parts = [x.lower() for x in rel_dir.replace("\\", "/").split("/")]
    return "pyarrow" in parts or any(a == "pyside6" and b == "plugins" for a, b in zip(parts, parts[1:]))


def prune(root: str, extra_available: "set | None" = None) -> list[str]:
    """Remove candidates under *root* with an import found nowhere; return them (relative)."""
    system = _system_dlls() | {n.lower() for n in (extra_available or ())}
    removed: list[str] = []
    while True:
        bundle = {f.lower() for _d, _s, fs in os.walk(root) for f in fs if f.lower().endswith((".dll", ".pyd"))}
        changed = False
        for d, _s, fs in os.walk(root):
            if _is_candidate(os.path.relpath(d, root)):
                for f in fs:
                    if not f.lower().endswith((".dll", ".pyd")):
                        continue
                    p = os.path.join(d, f)
                    missing = [m for m in pe_imports(p) if m.lower() not in bundle and m.lower() not in system
                               and not m.lower().startswith(("api-ms-", "ext-ms-"))]
                    if not missing:
                        continue
                    if f.lower() in ESSENTIAL:
                        raise SystemExit(f"essential {os.path.relpath(p, root)} imports missing {missing}")
                    os.remove(p)
                    removed.append(f"{os.path.relpath(p, root)} (needs {', '.join(missing)})")
                    changed = True
        if not changed:
            return removed


if __name__ == "__main__":
    gone = prune(sys.argv[1])
    for g in gone:
        print("    removed", g)
    print(f"    {len(gone)} file(s) removed whose imports were trimmed")
