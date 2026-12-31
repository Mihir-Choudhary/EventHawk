"""Dossier export holds the parent chain and the descendants; coverage lines say "Data coverage:" once.

Claude audit 4, L3-09 (reproduced): the HTML and JSON dossier exports had the
identity and activity but not the parent chain or the child processes the
window shows (only "Parent image"); Network Provenance exports (and the
dossier HTML) began "Data coverage: Data coverage: ...".

Synthetic events.  Run: python tests/test_dossier_export_tree.py
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_process_index as TP
    from evtx_tool.analysis import process_index as P
    from evtx_tool.analysis.coverage_text import FULL_LINE
    from evtx_tool.output.dossier_export import export_dossier
    bs = chr(92)
    img = lambda n: "C:" + bs + "x" + bs + n                     # noqa: E731
    evs = [TP.s1(TP.T(1), 1, 100, img("grand.exe")),
           TP.s1(TP.T(2), 2, 200, img("parent.exe"), pguid=1, ppid=100, pimage=img("grand.exe")),
           TP.s1(TP.T(3), 3, 300, img("me.exe"), pguid=2, ppid=200, pimage=img("parent.exe")),
           TP.s1(TP.T(4), 4, 400, img("child.exe"), pguid=3, ppid=300, pimage=img("me.exe")),
           TP.s1(TP.T(5), 5, 500, img("grandchild.exe"), pguid=4, ppid=400, pimage=img("child.exe"))]
    idx = P.build(evs)
    me = next(n for n in idx.nodes.values() if (n.image or "").endswith("me.exe"))
    tmp = tempfile.mkdtemp(prefix="eh_dexp_")
    j = export_dossier(me, idx, [FULL_LINE], os.path.join(tmp, "d.json"), "json")
    data = json.load(open(j, encoding="utf-8"))
    chain = [r["image"].rsplit(bs, 1)[-1] for r in data.get("parent_chain", [])]
    desc = [r["image"].rsplit(bs, 1)[-1] for r in data.get("descendants", [])]
    check("JSON: the parent chain, nearest first", chain == ["parent.exe", "grand.exe"], chain)
    check("JSON: the descendants, every level", desc == ["child.exe", "grandchild.exe"], desc)
    h = export_dossier(me, idx, [FULL_LINE], os.path.join(tmp, "d.html"), "html")
    html = open(h, encoding="utf-8").read()
    check("HTML: parent chain and descendants sections", "Parent chain (2)" in html and "Descendants (2)" in html)
    check("HTML: 'Data coverage:' once", "Data coverage: Data coverage:" not in html)
    real = idx.section_page
    idx.section_page = lambda ref, s, *a: (_ for _ in ()).throw(OSError("disk")) if s == "dns" else real(ref, s, *a)
    for f in ("html", "csv"):
        body = open(export_dossier(me, idx, [FULL_LINE], os.path.join(tmp, "e." + f), f), encoding="utf-8-sig").read()
        at = body[body.index("DNS queries"):][:500]
        check(f"{f}: a section that could not be read says so, never 'None'", "Could not be read" in at and "Not read." in at
              and "None in the loaded logs" not in at.split("Not read.")[0], at)
    idx.section_page = real
    from evtx_tool.output import net_provenance_export as NX
    import test_net_provenance_gui as NG
    from evtx_tool.analysis import net_provenance as NP
    nevs = NG.dataset()
    res = NP.build(P.build(nevs), nevs, NP.DEFAULT_WINDOW_S)
    c = os.path.join(tmp, "n.csv")
    NX.export(res, [FULL_LINE], c, "csv")
    first = open(c, encoding="utf-8-sig").readline()
    check("Network Provenance CSV: 'Data coverage:' once", "Data coverage: Data coverage:" not in first, first[:80])
    # Shown in UTC, both time columns were "Time (UTC)": the JSON row kept only the shown one, cut to its precision.
    import csv
    from collections import Counter
    for zone in ("UTC", "Asia/Kolkata"):
        j, c = os.path.join(tmp, "z.json"), os.path.join(tmp, "z.csv")
        NX.export(res, [FULL_LINE], j, "json", lambda t: "shown", zone=zone)
        data = json.load(open(j, encoding="utf-8"))
        cols, row = data["columns"], data["rows"][0]
        check(f"Network Provenance JSON, times in {zone}: every column in every row, the recorded time whole",
              list(row) == cols and row["Time (UTC)"] == res.rows[0].ts and list(row.values())[1] == "shown", cols[:3])
        export_dossier(me, idx, [FULL_LINE], c, "csv", zone=zone)
        heads = [r for r in csv.reader(open(c, encoding="utf-8-sig")) if "Time (UTC)" in r]
        check(f"Process Dossier, times in {zone}: no two columns with one name",
              heads and all(max(Counter(r).values()) == 1 for r in heads), heads[:1])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
