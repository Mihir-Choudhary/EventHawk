"""System Activity: when the computer was unlocked, and with what (PIN, fingerprint, face).

Locks came only from Security 4800 / 4801, which Windows does not write
unless "Audit Other Logon/Logoff Events" is on (off by default).

  * Winlogon/Operational 811 tells its subscribers of every lock and unlock,
    audited or not.  Codes 4 and 5: on the test logs they alternate 173 of 173
    times, go only to the two services registered for lock events, and every
    unlock has a Windows Hello sign-in within a second and, where the
    Security log still reaches, a type 7 logon.
  * HelloForBusiness 5002 names the gesture.  The codes are Windows' own
    value maps (cryptngc.dll, GestureType / GestureSubtype / ModalityMap).

Run: python tests/test_hello_unlock.py
"""
import os
import shutil
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402
from evtx_tool.analysis import system_activity as SA                # noqa: E402

WL, HB = "Microsoft-Windows-Winlogon", "Microsoft-Windows-HelloForBusiness"
SEC = "Microsoft-Windows-Security-Auditing"
N = [0]


def ev(hms, prov, eid, chan, **data):
    N[0] += 1
    ts = f"2026-03-02T{hms}Z"
    f = "Security" if chan == "Security" else "Winlogon" if prov == WL else "Hello" if prov == HB else "System"
    return {"event_id": eid, "computer": "LAPTOP-01", "source_file": rf"C:\case\{f}.evtx", "record_id": N[0],
            "event_record_id": N[0], "timestamp": ts, "provider": prov, "channel": chan, "level": 4,
            "level_name": "Information", "event_data": data}


def note(hms, code, subs=("TermSrv", "Sens")):
    return [ev(hms, WL, 811, WL + "/Operational", Event=code, SubscriberName=s) for s in subs]


def hello(hms, gesture, sub, user="AzureAD\\alex", ok=True):
    h, rest = hms.rsplit(":", 1)
    after = f"{h}:{float(rest) + 0.3:06.3f}"
    out = [ev(hms, HB, 5002, HB + "/Operational", GestureType=gesture, GestureSubtype=sub)]
    out.append(ev(after, HB, 5001, HB + "/Operational", UserName=user, UserSid="S-1-5-21-1", CredentialType=1)
               if ok else ev(after, HB, 7001, HB + "/Operational", UserName=user, UserSid="S-1-5-21-1", CredentialType=1,
                             SoftwareLockoutCounter=2, AuthenticationErrorStatus="0xc000006d",
                             AuthenticationErrorSubStatus="0xc0000380"))
    return out


def boot(hms):
    return ev(hms, "Microsoft-Windows-Kernel-General", 12, "System", StartTime=f"2026-03-02T{hms}Z")


def scenario():
    return [
        boot("08:00:00"), *hello("08:01:00.000", "0x1", "0"),                   # sign-in after the start: PIN
        *note("09:00:00.000", 4), *hello("09:30:00.000", "0x2", "2"), *note("09:30:00.400", 5),      # fingerprint
        *note("10:00:00.000", 4), *hello("10:05:00.000", 2, 1), *note("10:05:00.500", "5"),          # face; other forms
        *note("11:00:00.000", 4), *hello("11:09:50.000", "0x1", "0", ok=False),                      # wrong PIN, then right
        *hello("11:10:00.000", "0x1", "0"), *note("11:10:00.400", 5),
        *note("12:00:00.000", 4), *note("12:20:00.000", 5),                                          # no Hello: a password
        *note("13:00:00.000", 4), *hello("13:10:00.000", "0x40", "9"), *note("13:10:00.300", 5),     # a code we do not know
        *note("14:00:00.000", 4), boot("15:00:00"), *note("15:05:00.000", 5),                        # restarted while locked
        *note("16:00:00.000", 2), *note("16:00:01.000", 3), *note("16:00:02.000", 12),               # other notifications
    ]


def locks(res):
    return [r for r in res["rows"] if r["layer"] == "Lock"]


def t(d):
    return d.strftime("%H:%M:%S") if d else None


def main() -> int:
    res = SA.build(scenario())
    lk = locks(res)
    check("every lock is a period, one row for both subscribers",
          [(t(r["start"]), t(r["end"])) for r in lk] == [
              ("09:00:00", "09:30:00"), ("10:00:00", "10:05:00"), ("11:00:00", "11:10:00"), ("12:00:00", "12:20:00"),
              ("13:00:00", "13:10:00"), ("14:00:00", None)], str([(t(r["start"]), t(r["end"])) for r in lk]))
    if len(lk) != 6:
        print("cannot go on"); return 1
    check("named Locked, from the Winlogon notifications", all(r["state"] == "Locked" and "Winlogon 811" in r["started_by"] for r in lk))
    for i, how in enumerate(("fingerprint", "face", "PIN")):
        # First: the column is narrow, and the method is what is asked for.
        check(f"unlocked with {how}", lk[i]["ended_by"].startswith(f"Windows Hello {how}"), lk[i]["ended_by"])
        check(f"...by the user Windows names ({how})", "AzureAD\\alex" in lk[i]["notes"], lk[i]["notes"])
    check("no Hello record: says so, does not guess a password",
          "Hello" not in lk[3]["ended_by"] and "no completed Windows Hello sign-in" in lk[3]["notes"], lk[3]["notes"])
    check("an unknown code is shown, not named", "type 64" in lk[4]["ended_by"], lk[4]["ended_by"])
    check("a lock is never paired across a restart", lk[5]["end"] is None and "restarted" in lk[5]["notes"], lk[5]["notes"])
    check("the notes say where the lock comes from", all("Winlogon" in r["notes"] and "code" in r["notes"] for r in lk), lk[0]["notes"])
    check("both ends pivot to their events", all(r["start_ev"] for r in lk) and all(r["end_ev"] for r in lk[:5]))

    pts = [(t(p["time"]), p["what"], p["details"]) for p in res["points"]]
    whats = [w for _t, w, _d in pts]
    check("moments: unlocked with a fingerprint", ("09:30:00", "Unlocked with Windows Hello fingerprint") in [x[:2] for x in pts], str(whats))
    check("moments: one per unlock, not one per subscriber", sum(w.startswith("Unlocked") for w in whats) == 6, str(whats))
    check("moments: locked", whats.count("Locked") == 6, str(whats.count("Locked")))
    check("moments: a Hello sign-in that is not an unlock", "Signed in with Windows Hello PIN" in whats, str(whats))
    bad = [x for x in pts if x[1] == "Windows Hello PIN sign-in failed"]
    check("moments: a failed Hello sign-in, with its user", len(bad) == 1 and "alex" in bad[0][2] and "0xc0000380" in bad[0][2], str(bad))
    check("moments: other notifications are not shown", not any(x[0] in ("16:00:00", "16:00:01", "16:00:02") for x in pts))
    check("summary: how it was unlocked, counted", res["unlocks"] == {"LAPTOP-01": {
        "Windows Hello fingerprint": 1, "Windows Hello face": 1, "Windows Hello PIN": 1, "Windows Hello (type 64, subtype 9)": 1,
        "not recorded": 2}}, str(res.get("unlocks")))

    # Audited too: one lock, from Security, with the method.
    aud = [ev("09:00:00.100", SEC, 4800, "Security", TargetUserName="alex", TargetDomainName="LAPTOP-01", TargetLogonId="0x9"),
           ev("09:30:00.500", SEC, 4801, "Security", TargetUserName="alex", TargetDomainName="LAPTOP-01", TargetLogonId="0x9")]
    both = locks(SA.build([boot("08:00:00"), *note("09:00:00.000", 4), *hello("09:30:00.000", "0x2", "2"), *note("09:30:00.400", 5), *aud]))
    check("audited as well: one row, Security's", len(both) == 1 and both[0]["started_by"] == "Security 4800", str([r["started_by"] for r in both]))
    check("...and it names the method", both and "Windows Hello fingerprint" in both[0]["ended_by"], both[0]["ended_by"])
    only = locks(SA.build([boot("08:00:00"), *aud]))
    check("Security alone reads as before", only[0]["ended_by"] == "Security 4801" and "Hello" not in only[0]["notes"], only[0]["notes"])
    one = locks(SA.build([*note("09:00:00.000", 4, ("Sens",)), *note("09:30:00.000", 5, ("Sens",))]))
    check("one subscriber is enough; no Hello log: nothing said about Hello", len(one) == 1 and "Hello" not in one[0]["notes"], str(one))

    # Several sessions (RDP, fast user switching): 811 does not say whose lock it is.
    a = locks(SA.build([*note("10:00:00.000", 4), *hello("10:05:00.000", "0x1", "0", "B"), *note("10:05:00.300", 5),
                        *note("12:00:00.000", 5), *note("13:00:00.000", 4), *note("13:05:00.000", 5)]))
    check("an unlock too many: the end is not stated for the lock before it", (t(a[0]["start"]), a[0]["end"]) == ("10:00:00", None)
          and "more than one session" in a[0]["notes"] and "Hello" not in a[0]["ended_by"], f"{a[0]['ended_by']} | {a[0]['notes']}")
    check("...the next pair is as before", (t(a[1]["start"]), t(a[1]["end"])) == ("13:00:00", "13:05:00"))
    a = locks(SA.build([*note("10:00:00.000", 4), *note("10:10:00.000", 4), *note("11:00:00.000", 5), *note("12:00:00.000", 5)]))
    check("two locks, then two unlocks: neither end is stated", [r["end"] for r in a] == [None, None]
          and all("more than one session" in r["notes"] for r in a), str([(t(r["start"]), t(r["end"])) for r in a]))
    a = locks(SA.build([*note("10:00:00.000", 4), *note("10:10:00.000", 4), *note("11:00:00.000", 5)]))
    check("a lock with no unlock before the next one", [t(r["end"]) for r in a] == [None, "11:00:00"] and "no unlock logged" in a[0]["notes"])
    check("every such lock warns that sessions are not told apart", all("whose session" in r["notes"] for r in a), a[1]["notes"])

    # One Hello sign-in makes one unlock, and only a completed one counts.
    r = SA.build([*note("09:00:00.000", 4), *hello("09:10:00.000", "0x1", "0"), *note("09:10:00.400", 5),
                  *note("09:10:04.000", 4), *note("09:10:08.000", 5)])
    check("a sign-in is not used for a second unlock", r["unlocks"]["LAPTOP-01"] == {"Windows Hello PIN": 1, "not recorded": 1}
          and "Hello PIN" not in locks(r)[1]["ended_by"], str(r["unlocks"]))
    late = hello("09:10:00.000", "0x2", "2", ok=False)
    late[1]["timestamp"] = "2026-03-02T09:10:06.000Z"                 # the failure is logged 6 s after the gesture
    r = SA.build([*note("09:00:00.000", 4), *late, *note("09:10:08.000", 5)])
    check("a failed gesture never names an unlock", r["unlocks"]["LAPTOP-01"] == {"not recorded": 1}
          and "Windows Hello fingerprint sign-in failed" in [p["what"] for p in r["points"]], str(r["unlocks"]))
    r = SA.build([*note("09:00:00.000", 4), hello("09:10:00.000", "0x2", "2")[0], *note("09:10:00.500", 5)])
    check("a gesture with no result logged does not either", r["unlocks"]["LAPTOP-01"] == {"not recorded": 1}
          and "Windows Hello fingerprint sign-in, result not logged" in [p["what"] for p in r["points"]], str([p["what"] for p in r["points"]]))
    r = SA.build([*aud, *hello("09:30:00.000", "0x2", "2")])
    check("Security's unlocks are counted without a Winlogon log", r["unlocks"].get("LAPTOP-01") == {"Windows Hello fingerprint": 1}, str(r["unlocks"]))
    r = SA.build([*aud, *note("09:00:00.000", 4), *hello("09:30:00.000", "0x2", "2"), *note("09:30:00.400", 5)])
    check("...and once when both logs have them", r["unlocks"].get("LAPTOP-01") == {"Windows Hello fingerprint": 1}, str(r["unlocks"]))

    # Years of locks: the time must grow with their number, not its square.
    import time
    from datetime import datetime, timedelta

    def many(n):
        out, at = [], datetime(2024, 1, 1)
        for _ in range(n):
            at += timedelta(minutes=30)
            for dt, p, eid, ch, data in ((0, WL, 811, WL, {"Event": 4, "SubscriberName": "TermSrv"}),
                                         (600, HB, 5002, HB, {"GestureType": "0x1", "GestureSubtype": 0}), (600.2, HB, 5001, HB, {"UserName": "u"}),
                                         (600.4, WL, 811, WL, {"Event": 5, "SubscriberName": "TermSrv"})):
                e = ev("00:00:00", p, eid, ch + "/Operational", **data)
                e["timestamp"] = (at + timedelta(seconds=dt)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                out.append(e)
        return out
    took = []
    for n in (1000, 4000):
        evs = many(n)
        t0 = time.perf_counter()
        r = SA.build(evs)
        took.append(time.perf_counter() - t0)
    check("4,000 unlocks: all named", r["unlocks"]["LAPTOP-01"] == {"Windows Hello PIN": 4000}, str(r["unlocks"]))
    check("four times the locks take about four times as long (it was sixteen)", took[1] < took[0] * 8, f"{took[0]:.2f} s, {took[1]:.2f} s")

    # Exactly these events are read, the same in Juggernaut.
    evs = scenario() + aud + [ev("17:00:00", WL, 7001, "System", UserSid="S-1-5-21-1", TSId="1"),
                              ev("17:00:01", WL, 4, WL + "/Operational"), ev("17:00:02", HB, 8025, HB + "/Operational", ServiceName="x"),
                              ev("17:00:03", "Other", 811, "Application", Event=4), ev("17:00:04", WL, 811, "System", Event=4, SubscriberName="x")]
    import duckdb
    import json
    import tempfile
    tmp = tempfile.mkdtemp(prefix="eh_hello_")
    T.write_jm(evs, tmp)
    from evtx_tool.core.heavyweight.sql_paths import sql_path_list
    shards = json.load(open(os.path.join(tmp, "parquet_manifest.json"), encoding="utf-8"))
    got = {r[0] for r in duckdb.connect().execute(
        f"SELECT record_id FROM parquet_scan({sql_path_list(shards)}) WHERE {SA.ACTIVITY_SQL}").fetchall()}
    want = {e["record_id"] for e in evs if SA.relevant(e)}
    check("Juggernaut reads the same events", got == want and len(want) > 40, f"{sorted(got ^ want)}")
    check("other codes and other logs are not read", not any(e["event_id"] in (811, 8025, 4) and e["timestamp"][11:13] in ("16", "17")
                                                             for e in evs if e["record_id"] in want))
    shutil.rmtree(tmp, ignore_errors=True)

    # The window.
    from evtx_tool.gui.system_activity_dialog import SystemActivityDialog
    d = SystemActivityDialog(res, events=scenario())
    d.show()
    T.pump(50)
    check("window: the summary says how it was unlocked", "fingerprint <b>1</b>" in d._lbl_summary.text() and "PIN <b>1</b>" in d._lbl_summary.text(),
          d._lbl_summary.text()[-400:])
    d._search.setText("fingerprint")
    T.pump(20)
    check("window: searching fingerprint finds the lock and the unlock", d._tbl.rowCount() == 1 and d._tbl_pts.rowCount() == 1,
          f"{d._tbl.rowCount()} {d._tbl_pts.rowCount()}")
    out = os.path.join(tempfile.mkdtemp(prefix="eh_hello_"), "r.html")
    d._search.setText("")
    d.write_html(out)
    check("HTML report has it", "Windows Hello fingerprint" in open(out, encoding="utf-8").read())
    d.close()

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
