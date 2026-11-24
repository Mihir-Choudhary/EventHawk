"""PowerShell script blocks never merge across hosts or drop a conflicting fragment (Codex FUL-03).

1. Two hosts logged fragments 1/2 and 2/2 under the same ScriptBlockId: the
   index keyed on the ID alone, so they became ONE complete block, both
   hosts' text under the first host.  Expected: two partial blocks, one per
   host, each with its missing fragment marked.
2. Two different records on one host carry the same ID and fragment number
   but different text: the longer (or first) was kept and the other dropped
   from the assembly, the JSON and the script file.  Expected: both texts
   kept, the conflict stated, and the block not called complete.
3. Unchanged: one host's two fragments make one complete block, a copied
   record (same text) is no conflict, and a single-host block keeps the
   file name scriptblock_<ID>.txt.

Synthetic records.  Run: python tests/test_ps_block_host_conflict.py
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_ps_reassembly_edges import rec, index                       # noqa: E402

CHECKS = []
SB = "{6e6e6e6e-1111-2222-3333-444444444444}"
SB2 = "{7e7e7e7e-1111-2222-3333-444444444444}"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def run(records):
    from evtx_tool.analysis.ps_extractor.extractor import PSExtractor
    out = tempfile.mkdtemp(prefix="ps_conf_")
    PSExtractor(list(records), out).run()
    with open(os.path.join(out, "ps_extraction.json"), encoding="utf-8") as fh:
        js = json.load(fh)
    files = {f: open(os.path.join(out, f), encoding="utf-8").read()
             for f in os.listdir(out) if f.startswith("scriptblock_")}
    shutil.rmtree(out, ignore_errors=True)
    return js, files


def main() -> int:
    print("=== 1. two hosts, one ScriptBlockId ===")
    a = index([rec(1, "Write-Output 'part one'", SB, 1, 2, host="HOST-A"),
               rec(2, "Write-Output 'part two'", SB, 2, 2, host="HOST-B")])
    blocks = list(a.values())
    check("two blocks, one per host", len(blocks) == 2 and {b.computer for b in blocks} == {"HOST-A", "HOST-B"},
          [(b.computer, sorted(b.fragments)) for b in blocks])
    check("neither is complete", all(not b.is_complete for b in blocks), [b.is_complete for b in blocks])
    check("each marks its missing fragment", all("MISSING FRAGMENT" in b.assemble() for b in blocks))

    print("\n=== 2. one host, same number, different text ===")
    a = index([rec(3, "Get-Process | Select-Object Name", SB2, 1, 1),
               rec(4, "Get-Service | Select-Object Name", SB2, 1, 1)])
    blocks = list(a.values())
    text = blocks[0].assemble() if len(blocks) == 1 else ""
    check("one block", len(blocks) == 1, len(blocks))
    check("both texts kept in the assembly", "Get-Process" in text and "Get-Service" in text, text)
    check("the conflict is stated", "CONFLICT" in text.upper(), text)
    check("the block is not called complete", len(blocks) == 1 and not blocks[0].is_complete)
    js, files = run([rec(3, "Get-Process | Select-Object Name", SB2, 1, 1),
                     rec(4, "Get-Service | Select-Object Name", SB2, 1, 1)])
    assembled = " ".join(v.get("assembled", "") for v in (js.get("script_blocks") or {}).values()) \
        if isinstance(js.get("script_blocks"), dict) else json.dumps(js)
    check("JSON keeps both texts", "Get-Process" in assembled and "Get-Service" in assembled)
    ftext = " ".join(files.values())
    check("the script file keeps both texts", "Get-Process" in ftext and "Get-Service" in ftext, sorted(files))

    print("\n=== 3. unchanged ===")
    a = index([rec(5, "$a = 1;", SB, 1, 2, host="HOST-A"), rec(6, "$b = 2", SB, 2, 2, host="HOST-A")])
    b = list(a.values())
    check("one host's two fragments: one complete block", len(b) == 1 and b[0].is_complete
          and b[0].assemble() == "$a = 1;$b = 2", [x.assemble() for x in b])
    a = index([rec(7, "Get-Date", SB2, 1, 1), rec(7, "Get-Date", SB2, 1, 1)])
    b = list(a.values())
    check("the same record twice (a copy): no conflict, complete", len(b) == 1 and b[0].is_complete
          and b[0].assemble() == "Get-Date", [x.assemble() for x in b])
    js, files = run([rec(8, "Get-Date", SB2, 1, 1)])
    check("a single-host block keeps scriptblock_<ID>.txt", sorted(files) == [f"scriptblock_{SB2.strip('{}')}.txt"]
          or sorted(files) == [f"scriptblock_{SB2}.txt"] or any(SB2.strip("{}") in f for f in files), sorted(files))

    n = sum(ok for _, ok, _ in CHECKS)
    print(f"\n{n}/{len(CHECKS)} checks passed")
    return 0 if n == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
