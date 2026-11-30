"""Threat Intel (Offline) loads EventHawk's own CSV and STIX 2.1 IOC exports back.

Gemini audit 4, GEM4-42 (reproduced by Claude): re-importing EventHawk's own
exports matched nothing for 5 of the CSV categories (the type column holds
the labels "SHA-256", "SHA-1", "CmdLines", "Paths", "Named Pipes"), nothing
for a command line the CSV formula guard had prefixed with an apostrophe,
nothing for STIX processes, command lines and file paths (escaped literals,
"process:image_ref.name", a path split into name and parent directory), and
it read a "malicious-activity" indicator as "suspicious".

Synthetic values.  Run: python tests/test_ti_self_import_roundtrip.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []

LABELS = [("IPv4", "ipv4"), ("Domains", "domains"), ("SHA-256", "sha256"), ("SHA-1", "sha1"), ("MD5", "md5"),
          ("Processes", "processes"), ("CmdLines", "commandlines"), ("Registry", "registry"),
          ("Paths", "filepaths"), ("Named Pipes", "named_pipes")]
VALUES = {
    "ipv4": "203.0.113.7", "domains": "bad.example", "sha256": "a" * 64, "sha1": "b" * 40, "md5": "c" * 32,
    "processes": r"C:\Users\Public\tool.exe", "commandlines": r"-ExecutionPolicy Bypass -File C:\x\it's.ps1",
    "registry": r"HKLM\Software\Run\x", "filepaths": r"C:\Users\Public\drop.dat", "named_pipes": r"\pipe\synthx",
}


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.threat_intel import _load_csv, _load_stix
    from evtx_tool.output.exporters import safe_csv_writer
    from evtx_tool.output.ioc_formats import export_stix
    tmp = tempfile.mkdtemp(prefix="ti_rt_")
    iocs = {k: [{"value": v, "count": 1, "score": 80}] for k, v in VALUES.items()}
    iocs["sha256"][0]["threat_intel"] = {"verdict": "malicious", "source": "offline"}   # -> malicious-activity

    p = os.path.join(tmp, "iocs.csv")
    with open(p, "w", encoding="utf-8-sig", newline="") as fh:          # as the IOC tab's CSV export
        w = safe_csv_writer(fh)
        w.writerow(["type", "value", "count", "first_seen", "last_seen", "score"])
        for label, key in LABELS:
            w.writerow([label, VALUES[key], 1, "", "", 80])
    got = _load_csv(p)
    for label, key in LABELS:
        check(f"CSV {label}: loaded under {key}", VALUES[key].lower() in (got.get(key) or {}),
              sorted(got)[:12])

    s = os.path.join(tmp, "iocs.stix.json")
    export_stix(iocs, s)
    got = _load_stix(s)
    for key in ("processes", "commandlines", "filepaths", "sha256", "ipv4"):
        check(f"STIX {key}: loaded", VALUES[key].lower() in (got.get(key) or {}),
              {k: list(v)[:1] for k, v in got.items()})
    check("STIX malicious-activity is read as malicious",
          (got.get("sha256") or {}).get(VALUES["sha256"]) == "malicious", got.get("sha256"))
    check("STIX anomalous-activity stays suspicious",
          (got.get("ipv4") or {}).get(VALUES["ipv4"]) == "suspicious", got.get("ipv4"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
