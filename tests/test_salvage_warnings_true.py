"""Truncation and salvage warnings say what was recovered, not that recovered records are lost.

Codex audit 4, C1-L01 (Low): a cut-off last chunk's warning said its
declared records "are NOT read", although their complete ones are now
recovered and shown (18 of 18).  C2-02 (Low): a file whose header could not
be opened, with 1,564 of 1,564 records recovered from its chunks, got the
note "a parse ABORT means all records after the failure point are missing".

Synthetic files only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_salvage_warnings_true.py
"""
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_salvw_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.core.parser import check_evtx_truncation
    p = os.path.join(tempfile.mkdtemp(prefix="eh_salvw_f_"), "cut.evtx")
    hdr = bytearray(4096)
    hdr[:8] = b"ElfFile\x00"
    struct.pack_into("<H", hdr, 0x2A, 0)                  # header chunk count 0 (the stale-count case)
    ch = bytearray(7896)
    ch[:8] = b"ElfChnk\x00"
    struct.pack_into("<QQ", ch, 24, 1, 18)               # declares records 1-18
    with open(p, "wb") as fh:
        fh.write(bytes(hdr) + bytes(ch))
    w = check_evtx_truncation(p) or ""
    check("a cut-off last chunk is still warned about", "TRUNCATED" in w, w)
    check("…without saying its records are not read", "NOT read" not in w, w)
    check("…and says the complete ones are recovered", "recovered" in w, w)
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.main_window import _parse_aborted
    hdr_only = {"a.evtx": {"stream_error": "the file header could not be read (bad magic); records were "
                                           "recovered from the intact chunks", "salvaged": 1564}}
    check("a header that would not open is not called an abort", not _parse_aborted(hdr_only))
    mid = {"b.evtx": {"stream_error": "EvtxError: chunk 7 is corrupt", "salvaged": 10}}
    check("a read that stopped mid-file is", _parse_aborted(mid))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
