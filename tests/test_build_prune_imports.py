"""The release build removes plugins whose DLL imports it trimmed, and ships EventHawk.exe.

Gemini audit 4, GEM4-124 (reproduced by Claude): build_standalone.ps1 deleted
Qt6Pdf / Qt6Network / arrow_flight and kept the Qt plugins and PyArrow
modules importing them (15 + 2 files that could never load), and a default
run (-Launcher "") left out the EventHawk.exe the script documents.

Reads the installed PySide6's plugins (read only); copies two into a temp
folder.  Run: python tests/test_build_prune_imports.py
"""
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    try:
        import build_prune_imports as B
    except ImportError as e:
        check("the build has a step that prunes files with trimmed imports", False, repr(e))
        B = None
    with open(os.path.join(ROOT, "build_standalone.ps1"), encoding="utf-8") as fh:
        ps = fh.read()
    check("build_standalone.ps1 runs it after the trim", "build_prune_imports.py" in ps)
    check("a default run takes dist\\EventHawk.exe (or warns)", "dist\\EventHawk.exe" in ps and "Write-Warning" in ps)
    if B is None:
        print(f"\n{sum(1 for _, c in CHECKS if c)}/{len(CHECKS)} checks passed")
        return 1
    import PySide6
    ps6 = os.path.dirname(PySide6.__file__)
    img = os.path.join(ps6, "plugins", "imageformats")
    check("the reader sees qpdf's import of Qt6Pdf.dll",
          "qt6pdf.dll" in [m.lower() for m in B.pe_imports(os.path.join(img, "qpdf.dll"))],
          B.pe_imports(os.path.join(img, "qpdf.dll")))
    tmp = tempfile.mkdtemp(prefix="eh_prune_")
    try:
        # laid out as the runtime is: under Lib\site-packages (a first version
        # looked at the root only and pruned nothing in a real build)
        dst = os.path.join(tmp, "Lib", "site-packages", "PySide6", "plugins", "imageformats")
        os.makedirs(dst)
        for f in ("qpdf.dll", "qsvg.dll"):
            shutil.copy2(os.path.join(img, f), dst)
        kept_dlls = {f for f in os.listdir(ps6) if f.lower().endswith(".dll")
                     and f.lower() not in ("qt6pdf.dll", "qt6network.dll")}
        gone = B.prune(tmp, extra_available=kept_dlls)
        check("qpdf.dll (needs the trimmed Qt6Pdf) is removed", not os.path.exists(os.path.join(dst, "qpdf.dll")), gone)
        check("qsvg.dll (all its imports kept) stays", os.path.exists(os.path.join(dst, "qsvg.dll")), gone)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
