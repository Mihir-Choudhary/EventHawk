"""Security correlation rules: right provider, SourceNetworkAddress, real actors, cross-realm.

Gemini audit 4, GEM4-59 (reproduced by Claude):
  1. "Network logon -> service install" read only IpAddress: a 4624 giving
     its source in SourceNetworkAddress made no chain;
  2. "Group recon -> account created" with a blank actor ("-") matched any
     4720, and SYSTEM -> SYSTEM counted;
  3. password spray and Kerberoasting counted a blank user ("-") as a user,
     and Kerberoasting flagged cross-realm "krbtgt/SUB.CORP" tickets;
  4. another provider's 4624 / 4799 / 4720 (an application writing those IDs)
     fired the Security rules.  Events above ID 25 now count only from the
     provider that defines the ID (attack_mapping.provider_defines; a blank
     provider is kept), forwarded Security events (ForwardedEvents) included.

Synthetic events.  Run: python tests/test_corr_security_rules_scope.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"
N = [0]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, s, prov=SA, chan="Security", **ed):
    N[0] += 1
    return {"event_id": eid, "channel": chan, "provider": prov, "computer": "H", "record_id": N[0],
            "timestamp": f"2024-01-01T10:{s // 60:02d}:{s % 60:02d}.000000Z", "source_file": "s.evtx",
            "event_data": ed}


def names(evs):
    from evtx_tool.analysis.correlator import correlate
    return [c["rule_name"] for c in correlate(evs)]


def main() -> int:
    svc = ev(7045, 30, prov="Service Control Manager", chan="System", ServiceName="synthsvc",
             ImagePath="C:\\Users\\Public\\x.exe")
    n = names([ev(4624, 0, LogonType="3", TargetUserName="u1", SourceNetworkAddress="198.51.100.9"), svc])
    check("1. a 4624 with SourceNetworkAddress + a service install: a chain", any("Service" in x for x in n), n)
    n = names([ev(4799, 0, SubjectUserName="-", TargetUserName="Administrators"),
               ev(4720, 60, SubjectUserName="admin2", TargetUserName="newuser")])
    check("2. recon with a blank actor does not match another actor's 4720", not any("Recon" in x for x in n), n)
    n = names([ev(4799, 0, SubjectUserName="SYSTEM"), ev(4720, 60, SubjectUserName="SYSTEM", TargetUserName="x")])
    check("2. SYSTEM -> SYSTEM is not recon -> account", not any("Recon" in x for x in n), n)
    spray = [ev(4625, i, LogonType="3", TargetUserName="-", IpAddress="198.51.100.10") for i in range(25)]
    spray += [ev(4625, 26 + i, LogonType="3", TargetUserName=f"user{i}", IpAddress="198.51.100.10") for i in range(4)]
    n = names(spray)
    check("3. blank users do not make a spray of 4 real users", not any("Spray" in x for x in n), n)
    kerb = [ev(4769, i, TargetUserName="alice", ServiceName=f"krbtgt/SUB{i}.CORP.EXAMPLE",
               TicketEncryptionType="0x17", Status="0x0") for i in range(5)]
    n = names(kerb)
    check("3. cross-realm krbtgt/ tickets are not Kerberoasting", not any("erberoast" in x for x in n), n)
    n = names([ev(4624, 0, prov="SomeApp", chan="Application", LogonType="3", TargetUserName="u1",
                  IpAddress="198.51.100.9"), svc])
    check("4. an application's 4624 fires no Security rule", not any("Service" in x for x in n), n)
    n = names([ev(4624, 0, chan="ForwardedEvents", LogonType="3", TargetUserName="u1", IpAddress="198.51.100.9"),
               svc])
    check("4. a forwarded Security 4624 still counts", any("Service" in x for x in n), n)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
