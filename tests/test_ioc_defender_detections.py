"""Defender detections (1116 / 1117 / 1118 / 1119) give their file, process and user as IOCs.

Gemini audit 4, GEM4-41 (reproduced by Claude): the IOC extractor had no
branch for Windows Defender's detection events, so the detected file, the
process that touched it and the user were not IOCs (266 such events in the
real corpora gave none).  Path ("file:_C:\\...", several separated by ";"),
Process Name and Detection User are read now, from Defender's provider only.

Synthetic events.  Run: python tests/test_ioc_defender_detections.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)
DEF = "Microsoft-Windows-Windows Defender"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def det(eid, rid, prov=DEF):
    f1 = "C:" + BS + "Users" + BS + "u" + BS + "Downloads" + BS + "synthetic-dropper.exe"
    f2 = "C:" + BS + "Temp" + BS + "second.dll"
    return {"event_id": eid, "channel": DEF + "/Operational", "provider": prov, "computer": "H",
            "timestamp": "2024-01-01T10:00:00Z", "record_id": rid, "source_file": "def.evtx",
            "event_data": {"Threat Name": "Synthetic:Test/Name.A", "Path": "file:_" + f1 + "; file:_" + f2,
                           "Process Name": "C:" + BS + "Windows" + BS + "explorer.exe",
                           "Detection User": "CORP" + BS + "victim1"}}


def main() -> int:
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    r = extract_iocs([det(1116, 1), det(1117, 2)])
    fps = [e["value"] for e in r["filepaths"]]
    check("the detected files are file-path IOCs (without the file:_ prefix)",
          any(p.endswith("synthetic-dropper.exe") and not p.startswith("file:") for p in fps)
          and any(p.endswith("second.dll") for p in fps), fps)
    check("the process is a process IOC", any(e["value"].lower().endswith("explorer.exe") for e in r["processes"]),
          [e["value"] for e in r["processes"]])
    check("the detection user is a user IOC", "victim1" in [e["value"] for e in r["users"]],
          [e["value"] for e in r["users"]])
    r = extract_iocs([det(1116, 3, prov="SomeApp")])
    check("another provider's 1116 gives no file or process", not r["filepaths"] and not r["processes"],
          ([e["value"] for e in r["filepaths"]], [e["value"] for e in r["processes"]]))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
