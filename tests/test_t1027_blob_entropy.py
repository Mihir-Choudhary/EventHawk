"""T1027 (obfuscation) is tagged on an encoded blob, not on any long command line.

Gemini audit 4, GEM4-50 (reproduced by Claude): the entropy rule measured the
whole command line.  Paths, switches and GUIDs pass 5.0 bits by themselves:
725 T1027 tags on a clean domain controller (.NET ngen workers, dllhost
/Processid:{GUID}), 2,611 on the attack samples.  It now measures the longest
run of Base64 characters (GUIDs left out): 167 tags on the attack samples,
every one on an encoded blob.

Synthetic command lines.  Run: python tests/test_t1027_blob_entropy.py
"""
import base64
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def tagged(cmd):
    from evtx_tool.analysis.attack_mapping import enrich_and_summarize
    ev = {"event_id": 4688, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
          "computer": "H", "timestamp": "2024-01-01T10:00:00Z", "record_id": 1, "source_file": "s.evtx",
          "event_data": {"NewProcessName": "C:" + BS + "x" + BS + "p.exe", "ParentProcessName": "C:" + BS + "x"
                         + BS + "q.exe", "CommandLine": cmd}}
    enrich_and_summarize([ev])
    return any(t.get("tid") == "T1027" for t in ev.get("attack_tags") or [])


def main() -> int:
    rnd = random.Random(7)
    blob = base64.b64encode(bytes(rnd.randrange(256) for _ in range(300))).decode()
    ngen = ("C:" + BS + "Windows" + BS + "Microsoft.NET" + BS + "Framework64" + BS + "v4.0.30319" + BS
            + "mscorsvw.exe -StartupEvent 2a4 -InterruptEvent 0 -NGENProcess 2b0 -Pipe 2c0 -Comment \"NGen Worker\"")
    guid = "C:" + BS + "Windows" + BS + "system32" + BS + "DllHost.exe /Processid:{3EB3C877-1F16-487C-9050-104DBCD66683}"
    check("an ngen worker's command line: no T1027", not tagged(ngen))
    check("dllhost /Processid:{GUID}: no T1027", not tagged(guid))
    check("a random Base64 blob: T1027", tagged("cmd /c echo " + blob + " > out.txt"))
    check("a blob inside a path-like argument: still T1027",
          tagged("rundll32 C:" + BS + "t" + BS + blob[:600] + ",Run"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
