"""PowerShell 7 and the other extracted IDs reach the Dossier; the timeline sorts by instant.

Gemini audit 4 (reproduced by Claude):
  GEM4-84: the Process Dossier's PowerShell page (ps_adapter, and its
           Juggernaut query) took Microsoft-Windows-PowerShell 4103 / 4104 and
           classic 400-800 only: PowerShell 7 ("PowerShellCore") events and
           IDs 4100 / 4102 / 53504 / 300, which the extractor reads, were
           dropped (1 of 3 for a synthetic PID).  Both use the extractor's IDs.
  GEM4-85: ps_timeline.xlsx sorted rows by their time text: 10:00:00+00:00
           came before 15:00:00+09:00 (06:00 UTC).  Sorted by instant now.

Run: python tests/test_ps_core_ids_and_timeline.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis import ps_adapter
    is_ps = ps_adapter.is_ps
    ps_sql_clause = getattr(ps_adapter, "ps_sql_clause", lambda: "1=0")      # absent before the fix
    cases = [("PowerShellCore", 4104), ("PowerShellCore", 4103), ("Microsoft-Windows-PowerShell", 4100),
             ("Microsoft-Windows-PowerShell", 53504), ("PowerShell", 300), ("Microsoft-Windows-PowerShell", 4104)]
    for prov, eid in cases:
        check(f"{prov} {eid} is a PowerShell event for the Dossier", is_ps({"provider": prov, "event_id": eid}))
    check("another provider's 4104 is not", not is_ps({"provider": "SomeApp", "event_id": 4104}))
    import duckdb
    con = duckdb.connect()
    con.execute("CREATE TABLE t (provider VARCHAR, event_id INTEGER)")
    con.executemany("INSERT INTO t VALUES (?, ?)", [(p, e) for p, e in cases] + [("SomeApp", 4104)])
    n = con.execute(f"SELECT count(*) FROM t WHERE {ps_sql_clause()}").fetchone()[0]
    check("the Juggernaut query takes the same events", n == len(cases), n)

    import tempfile
    from types import SimpleNamespace
    from openpyxl import load_workbook
    from evtx_tool.analysis.ps_extractor.writer import write_csv_timeline
    evs = [{"event_id": 4104, "timestamp": "2024-01-01T10:00:00.000000+00:00", "pid": "1"},   # 10:00 UTC
           {"event_id": 4104, "timestamp": "2024-01-01T15:00:00.000000+09:00", "pid": "1"}]   # 06:00 UTC
    sess = SimpleNamespace(host_id="{aaaa}", host_name="ConsoleHost", host_application="powershell",
                           user_sid="", user_name="", session_events=evs)
    out = os.path.join(tempfile.mkdtemp(prefix="eh_pstl_"), "t.xlsx")
    write_csv_timeline([sess], out)
    ws = load_workbook(out).active
    times = [ws.cell(row=r, column=1).value for r in range(2, ws.max_row + 1)]
    check("the timeline is in time order across offsets (06:00 UTC first)",
          times and str(times[0]).startswith("2024-01-01 15:00"), times)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
