"""Threat Intel (Offline): CSV feeds with extra columns, compound STIX patterns, a BOM, DLLs.

Gemini audit 5, reproduced by Claude:
- GEM5-17: a CSV header with a column outside a fixed word list ("source",
  "confidence") was not taken for a header: value,type,verdict,source read
  types as values (nothing matched) and type,value,... loaded its header row
  as an indicator.
- GEM5-24: a STIX pattern was given the first prefix it contained and one
  value: [file:name = 'a.exe' AND ipv4-addr:value = '198.51.100.42'] loaded
  "a.exe" as an IPv4 and never the address; an OR kept one value; a second
  hash was dropped; a UTF-8 BOM raised JSONDecodeError.
- GEM5-10: EventHawk's own STIX export of DLLs loaded back as file paths only;
  STIX_UNSUPPORTED did not list "computers", which export_stix skips.

Synthetic values.  Run: python tests/test_audit5_ti_loaders.py
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def stix(path, patterns, bom=False):
    objs = [{"type": "indicator", "id": f"indicator--{i}", "pattern": p, "indicator_types": ["malicious-activity"]}
            for i, p in enumerate(patterns)]
    with open(path, "w", encoding="utf-8-sig" if bom else "utf-8") as fh:
        json.dump({"type": "bundle", "objects": objs}, fh)


def main() -> int:
    from evtx_tool.analysis.threat_intel import _load_csv, _load_stix
    from evtx_tool.output.ioc_formats import export_stix, STIX_UNSUPPORTED
    tmp = tempfile.mkdtemp(prefix="ti_a5_")
    try:
        p = os.path.join(tmp, "feed.csv")
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write("value,type,verdict,source\n198.51.100.3,ipv4,malicious,feedA\n")
        got = _load_csv(p)
        check("CSV value,type,verdict,source: the address loads as ipv4 malicious",
              (got.get("ipv4") or {}).get("198.51.100.3") == "malicious", got)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write("type,value,verdict,source,confidence\ndomains,bad.example.com,suspicious,feedB,80\n")
        got = _load_csv(p)
        check("CSV type,value,verdict,source,confidence: the domain loads, the header row does not",
              (got.get("domains") or {}).get("bad.example.com") == "suspicious"
              and "value" not in str(got) and "type" not in got, got)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write("ipv4,198.51.100.9,malicious\n")
        got = _load_csv(p)
        check("CSV with no header still loads its first row (control)",
              "198.51.100.9" in (got.get("ipv4") or {}), got)

        s = os.path.join(tmp, "b.json")
        stix(s, ["[file:name = 'dropper.exe' AND ipv4-addr:value = '198.51.100.42']",
                 "[process:name = 'cmd.exe' AND domain-name:value = 'bad.example.com']",
                 "[ipv4-addr:value = '198.51.100.5' OR ipv4-addr:value = '198.51.100.6']",
                 "[file:hashes.MD5 = '" + "a" * 32 + "' OR file:hashes.'SHA-256' = '" + "b" * 64 + "']"])
        got = _load_stix(s)
        check("STIX AND: the address loads as ipv4", "198.51.100.42" in (got.get("ipv4") or {}), got)
        check("STIX AND: the file name is not an IPv4, and alone it is no process indicator",
              "dropper.exe" not in (got.get("ipv4") or {}) and "dropper.exe" not in (got.get("processes") or {}),
              got)
        check("STIX AND: the domain loads", "bad.example.com" in (got.get("domains") or {}), got)
        check("STIX OR: both addresses load", {"198.51.100.5", "198.51.100.6"} <= set(got.get("ipv4") or {}), got)
        check("STIX OR: both hashes load", "a" * 32 in (got.get("md5") or {}) and "b" * 64 in (got.get("sha256") or {}),
              got)
        stix(s, ["[ipv4-addr:value = '198.51.100.8']"], bom=True)
        try:
            got, err = _load_stix(s), ""
        except Exception as e:                                          # noqa: BLE001
            got, err = {}, repr(e)
        check("STIX with a UTF-8 BOM loads", "198.51.100.8" in (got.get("ipv4") or {}), err or got)

        dll = "C:" + chr(92) + "Users" + chr(92) + "Public" + chr(92) + "evil.dll"
        skipped = {}
        export_stix({"dlls": [{"value": dll}], "computers": [{"value": "HOST-X"}]}, s, skipped)
        got = _load_stix(s)
        check("STIX export of a DLL loads back as a DLL", dll.lower() in (got.get("dlls") or {}), got)
        check("STIX_UNSUPPORTED names computers, which export_stix skips",
              "computers" in STIX_UNSUPPORTED and skipped.get("computers") == 1, (STIX_UNSUPPORTED, skipped))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
