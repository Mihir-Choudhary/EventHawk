"""IOCs are read from fields nested in <UserData> (1102 / 104 log cleared).

Gemini audit 4, GEM4-44 (reproduced by Claude): Security 1102 and System 104
keep SubjectUserName inside <UserData><LogFileCleared>; the IOC extractor
read only top-level fields, so the user who cleared the log was not an IOC
(1 of 9 users missing on the real oracle).  Nested fields are now read, as
the filters read them (core.filters._flatten_fields_into).

Synthetic events.  Run: python tests/test_ioc_userdata_users.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    evs = [{"event_id": 1102, "channel": "Security", "provider": "Microsoft-Windows-Eventlog", "computer": "H",
            "timestamp": "2024-01-01T10:00:00Z", "record_id": 1, "source_file": "s.evtx",
            "event_data": {"LogFileCleared": {"SubjectUserName": "clearer1", "SubjectDomainName": "D"}}},
           {"event_id": 104, "channel": "System", "provider": "Microsoft-Windows-Eventlog", "computer": "H",
            "timestamp": "2024-01-01T10:01:00Z", "record_id": 2, "source_file": "y.evtx",
            "event_data": {"LogFileCleared": {"SubjectUserName": "clearer2", "Channel": "Application"}}}]
    users = [e["value"] for e in extract_iocs(evs)["users"]]
    check("the user who cleared the Security log is an IOC", "clearer1" in users, users)
    check("the user who cleared a System-logged log is an IOC", "clearer2" in users, users)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
