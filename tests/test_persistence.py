"""Persistence: items installed or changed to survive a reboot or logon (2.0 plan, Task 9).

Per mechanism, synthetic evidence sequences with hand-worked statuses: created,
modified, deleted, created and deleted, deleted and created again (a new item
linked to the old one), observed (a change with no creation in the logs).
Ties keep record order; a kernel-driver 7045 is a driver service; a Sysmon 6
alone is a driver load, never an installation; WMI and group-membership keys;
BITS 5 and 16403; hints with their reasons (user-writable folder, an encoded
PowerShell command decoded, a network logon session); coverage per mechanism;
hostile names kept literally.  Synthetic data only.

Run: python tests/test_persistence.py
"""
import base64
import os
import sys

# Its arrows print on any console (Claude audit 4, L4-12: UnicodeEncodeError on cp1252).
sys.stdout.reconfigure(errors="backslashreplace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHECKS = []
SYS, SEC = "Microsoft-Windows-Sysmon", "Microsoft-Windows-Security-Auditing"
SCM, TS = "Service Control Manager", "Microsoft-Windows-TaskScheduler"
WMIA, BITS = "Microsoft-Windows-WMI-Activity", "Microsoft-Windows-Bits-Client"
N = [0]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def T(m, s=0):
    return f"2026-01-05T10:{m:02d}:{s:02d}.000000Z"


def ev(prov, eid, ts, host="HOST-A.example", **ed):
    N[0] += 1
    ch = {SYS: "Microsoft-Windows-Sysmon/Operational", SEC: "Security", SCM: "System",
          TS: "Microsoft-Windows-TaskScheduler/Operational", WMIA: "Microsoft-Windows-WMI-Activity/Operational",
          BITS: "Microsoft-Windows-Bits-Client/Operational"}.get(prov, "Security")
    return {"provider": prov, "event_id": eid, "timestamp": ts, "computer": host, "channel": ch,
            "source_file": f"C:\\case\\{ch.split('/')[0]}.evtx", "record_id": N[0], "event_record_id": N[0],
            "event_data": ed}


def by(items, mech, name_part=""):
    return [i for i in items if i.mechanism == mech and name_part.lower() in i.name.lower()]


def main() -> int:
    from evtx_tool.analysis import persistence as P

    print("services and drivers")
    evs = [ev(SCM, 7045, T(1), ServiceName="Updater", ImagePath="C:\\Users\\Public\\upd.exe",
              ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem"),
           ev(SCM, 7040, T(2), param1="Updater", param2="auto start", param3="demand start", param4="Updater"),
           ev(SCM, 7045, T(3), ServiceName="KDrv", ImagePath="\\SystemRoot\\System32\\drivers\\kd.sys",
              ServiceType="kernel mode driver", StartType="system start", AccountName=""),
           ev(SYS, 6, T(4), ImageLoaded="C:\\Windows\\System32\\drivers\\other.sys", Hashes="SHA256=AA", Signed="true")]
    r = P.build(evs)
    s = by(r.items, "services", "updater")
    check("7045 + 7040: one service item, created, two evidence events",
          len(s) == 1 and s[0].status == "created" and len(s[0].evidence) == 2, [(i.name, i.status) for i in s])
    check("first created and last changed times", s and s[0].first_created.startswith("2026-01-05T10:01")
          and s[0].last_changed.startswith("2026-01-05T10:02"), s and (s[0].first_created, s[0].last_changed))
    check("user-writable folder hint with its reason", s and any("user-writable" in h for h in s[0].hints),
          s and s[0].hints)
    d = by(r.items, "driver_services")
    check("a kernel-driver 7045 is a driver service, not a service", len(d) == 1 and not by(r.items, "services", "kdrv"))
    dl = by(r.items, "driver_loads")
    check("Sysmon 6 alone: 'loaded (observed)', never installed", len(dl) == 1 and dl[0].status == "loaded (observed)"
          and dl[0].first_created is None, dl and dl[0].status)

    print("scheduled tasks: lifecycle and recreation")
    xml = "<Task><Actions><Exec><Command>powershell.exe</Command><Arguments>-enc %s</Arguments></Exec></Actions></Task>"
    enc = base64.b64encode("Write-Output hello".encode("utf-16-le")).decode()
    evs = [ev(SEC, 4698, T(10), TaskName="\\Updater Task", TaskContent=xml % enc, SubjectUserName="admin1",
              SubjectLogonId="0x9001"),
           ev(TS, 106, T(10), TaskName="\\Updater Task", UserContext="HOST-A\\admin1"),
           ev(SEC, 4702, T(11), TaskName="\\Updater Task", TaskContentNew=xml % enc, SubjectUserName="admin1"),
           ev(SEC, 4699, T(12), TaskName="\\Updater Task", SubjectUserName="admin1"),
           ev(TS, 106, T(13), TaskName="\\Updater Task", UserContext="HOST-A\\admin1"),
           ev(TS, 140, T(20), TaskName="\\Only Changed", UserName="HOST-A\\u2"),
           ev(TS, 141, T(21), TaskName="\\Only Deleted", UserName="HOST-A\\u2")]
    sessions = [{"computer": "HOST-A.example", "lid": "0x9001", "user": "admin1", "logon_type": "3",
                 "start_ts": T(9), "scope_end_ts": "", "logon_ev": None}]
    r = P.build(evs, sessions=sessions)
    t = sorted(by(r.items, "tasks", "updater"), key=lambda i: i.first_created or "")
    check("4698 + 106 for one task: one item, two evidence events at creation",
          len(t) == 2 and sum(1 for e in t[0].evidence if e.ts.startswith("2026-01-05T10:10")) == 2,
          [(i.name, i.status, len(i.evidence)) for i in t])
    check("created, modified, deleted: 'created and deleted'", t and t[0].status == "created and deleted", t and t[0].status)
    check("recreated after deletion: a new item linked to the old one",
          len(t) == 2 and t[1].status == "created" and t[1].recreated_from == t[0].ref and t[1].ref != t[0].ref)
    check("what runs comes from the task XML", t and "powershell.exe" in t[0].runs, t and t[0].runs)
    check("encoded PowerShell decoded in the hint", t and any("Write-Output hello" in h for h in t[0].hints),
          t and t[0].hints)
    check("created in a network logon session: hint", t and any("network logon" in h for h in t[0].hints),
          t and t[0].hints)
    oc = by(r.items, "tasks", "only changed")
    check("a change with no creation: observed, creation Unavailable",
          oc and oc[0].status == "modified (creation not in the logs)" and oc[0].first_created is None,
          oc and oc[0].status)
    od = by(r.items, "tasks", "only deleted")
    check("a deletion only: deleted", od and od[0].status == "deleted")
    tie = P.build([ev(SEC, 4699, T(30), TaskName="\\Tie"), ev(SEC, 4698, T(30), TaskName="\\Tie")])
    ti = by(tie.items, "tasks", "tie")
    check("same timestamp: record order decides (delete then create = recreated)",
          sorted(i.status for i in ti) == ["created", "deleted"], [i.status for i in ti])

    print("accounts, groups, registry, startup, WMI, BITS")
    evs = [ev(SEC, 4720, T(40), TargetUserName="svc_x", TargetDomainName="HOST-A", TargetSid="S-1-5-21-1-1001",
              SubjectUserName="admin1"),
           ev(SEC, 4724, T(41), TargetUserName="svc_x", TargetDomainName="HOST-A", TargetSid="S-1-5-21-1-1001"),
           ev(SEC, 4732, T(42), MemberSid="S-1-5-21-1-1001", MemberName="-", TargetUserName="Administrators",
              TargetSid="S-1-5-32-544"),
           ev(SEC, 4732, T(43), MemberSid="S-1-5-21-1-1001", MemberName="-", TargetUserName="Remote Desktop Users",
              TargetSid="S-1-5-32-555"),
           ev(SYS, 13, T(44), TargetObject="HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Upd",
              Details="C:\\Users\\u\\AppData\\Roaming\\upd.exe", EventType="SetValue", Image="C:\\x\\a.exe",
              ProcessGuid="{11111111-0000-0000-0000-000000000001}", User="HOST-A\\u"),
           ev(SYS, 13, T(44), TargetObject="HKLM\\Software\\Vendor\\NotAutostart\\Value", Details="x",
              EventType="SetValue"),
           ev(SYS, 11, T(45), TargetFilename="C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"
                                            "\\Startup\\run.lnk", Image="C:\\x\\a.exe",
              ProcessGuid="{11111111-0000-0000-0000-000000000001}"),
           ev(SYS, 11, T(45), TargetFilename="C:\\Temp\\not_startup.txt"),
           ev(SYS, 19, T(46), EventNamespace="root\\subscription", Name="F1", Query="SELECT * FROM x", Operation="Created"),
           ev(SYS, 20, T(46), Name="C1", Type="Command Line", Destination="cmd.exe /c x", Operation="Created"),
           ev(SYS, 20, T(46), Name="C1", Type="Command Line", Destination="cmd.exe /c y", Operation="Created",
              EventNamespace="root\\other"),
           ev(SYS, 21, T(47), Consumer="CommandLineEventConsumer.Name=\"C1\"", Filter="__EventFilter.Name=\"F1\"",
              Operation="Created"),
           ev(BITS, 3, T(48), jobId="{AAAA}", jobTitle="job1", jobOwner="HOST-A\\u", processPath="C:\\x\\b.exe"),
           ev(BITS, 16403, T(49), jobId="{AAAA}", jobTitle="job1", RemoteName="http://example.invalid/a",
              LocalName="C:\\Users\\u\\a.exe"),
           ev(BITS, 5, T(50), jobId="{AAAA}", jobTitle="job1")]
    r = P.build(evs)
    a = by(r.items, "accounts")
    check("account created then password reset: one item, created", len(a) == 1 and a[0].status == "created"
          and len(a[0].evidence) == 2)
    g = by(r.items, "groups")
    check("one account added to two groups: two membership items", len(g) == 2, [i.name for i in g])
    ra = by(r.items, "autostart")
    check("only autostart keys are items", len(ra) == 1 and "\\Run\\" in ra[0].name, [i.name for i in ra])
    check("registry item: what runs, and the actor process", ra and "upd.exe" in ra[0].runs
          and ra[0].actor is not None and ra[0].actor.kind == "process")
    st = by(r.items, "startup")
    check("only Startup-folder files are startup items", len(st) == 1 and st[0].name.endswith("run.lnk"))
    w = by(r.items, "wmi")
    names = sorted(i.name for i in w)
    check("WMI: filter, two consumers in two namespaces, one binding", len(w) == 4, names)
    b = by(r.items, "bits")
    check("BITS 3 / 16403 / 5: one job, created and deleted", len(b) == 1 and b[0].status == "created and deleted"
          and len(b[0].evidence) == 3, b and (b[0].status, len(b[0].evidence)))

    old = P.build([ev(BITS, 3, T(51), string="old job", string2="{BBBB}", string3="HOST-A\\u")])
    ob = by(old.items, "bits")
    check("an older BITS 3 (string / string2 / string3) is read, not dropped",
          len(ob) == 1 and "{bbbb}" in ob[0].ref.key[2][0] and ob[0].account == "HOST-A\\u" and old.unread == 0,
          ob and (ob[0].name, ob[0].account, old.unread))

    ch = P.build([ev(SEC, 4698, T(52), TaskName="\\Changed", TaskContent="<Command>C:\\Windows\\old.exe</Command>"),
                  ev(SEC, 4702, T(53), TaskName="\\Changed", TaskContentNew="<Command>C:\\Users\\u\\AppData\\new.exe"
                                                                               "</Command>")])
    ci = by(ch.items, "tasks", "changed")
    check("a changed task shows what runs now, and the hint covers the new command (FH-05)",
          ci and ci[0].runs == "C:\\Users\\u\\AppData\\new.exe" and any("user-writable" in h for h in ci[0].hints)
          and [r for _t, r in ci[0].runs_history] == ["C:\\Windows\\old.exe", "C:\\Users\\u\\AppData\\new.exe"],
          ci and (ci[0].runs, ci[0].hints))

    print("coverage, hostile names, robustness")
    from evtx_tool.analysis import coverage as C
    cov = C.Coverage.from_events([ev(TS, 106, T(1), TaskName="\\x")])
    r = P.build([ev(TS, 106, T(1), TaskName="\\x")], coverage=cov)
    check("TaskScheduler only: tasks Partial", r.coverage["tasks"].state is C.State.PARTIAL)
    check("no Sysmon: autostart Unavailable", r.coverage["autostart"].state is C.State.UNAVAILABLE)
    hostile = '=HYPERLINK("http://x","y")<b>'
    r = P.build([ev(SEC, 4698, T(1), TaskName=hostile, TaskContent="<Task/>")])
    check("a hostile task name is kept literally", by(r.items, "tasks") and by(r.items, "tasks")[0].name == hostile)
    try:
        P.build([{"provider": SEC, "event_id": 4698, "timestamp": T(1), "computer": "h", "channel": "Security",
                  "source_file": "s", "record_id": 1}, ev(SCM, 7045, T(2))])
        check("events without data never raise", True)
    except Exception as exc:                                  # noqa: BLE001
        check("events without data never raise", False, repr(exc))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
