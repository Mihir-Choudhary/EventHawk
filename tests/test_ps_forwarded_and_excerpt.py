"""PowerShell extraction reads forwarded events and collapses saved excerpts.

Gemini audit 4 validation, VAL4-12 (reproduced by Claude):
  - a 4104 forwarded by Windows Event Forwarding (Channel "ForwardedEvents"),
    or one whose <Channel> carries XML attributes, was skipped: 0 of 2 script
    blocks, while Collection Health (which reads the provider) said PowerShell
    was there;
  - an Event Viewer saved excerpt renumbers each record's header number; the
    copy test used that number, so the original log plus its excerpt gave the
    script block twice.
Records are now taken by PowerShell's provider as well as its channels, the
channel is read through its attributes, and a copy is known by the record's
own <EventRecordID>.

Synthetic records.  Run: python tests/test_ps_forwarded_and_excerpt.py
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SB = "{5a5a5a5a-1111-2222-3333-444444444444}"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def rec(header_rid, xml_rid, channel, text, sbid=SB, provider="Microsoft-Windows-PowerShell"):
    data = {"Event": {"System": {"Provider": {"#attributes": {"Name": provider}}, "Channel": channel,
                                 "EventID": 4104, "Computer": "HOST", "Level": 5, "EventRecordID": xml_rid,
                                 "TimeCreated": {"#attributes": {"SystemTime": "2026-02-17T20:49:12.000000Z"}}},
                      "EventData": {"MessageNumber": 1, "MessageTotal": 1, "ScriptBlockText": text,
                                    "ScriptBlockId": sbid, "Path": ""}}}
    return {"event_record_id": header_rid, "timestamp": "2026-02-17T20:49:12.000000Z", "data": json.dumps(data)}


def blocks(records):
    from evtx_tool.analysis.ps_extractor.extractor import PSExtractor
    out = tempfile.mkdtemp(prefix="ps_fwd_")
    try:
        PSExtractor(list(records), out).run()
        with open(os.path.join(out, "ps_extraction.json"), encoding="utf-8") as fh:
            js = json.load(fh)
    finally:
        shutil.rmtree(out, ignore_errors=True)
    sb = js.get("script_blocks")
    return len(sb) if isinstance(sb, (dict, list)) else 0, js


def main() -> int:
    n, _ = blocks([rec(1, 1, "ForwardedEvents", "Write-Output 'forwarded'", "{1a000000-0000-0000-0000-000000000001}"),
                   rec(2, 2, {"#text": "Microsoft-Windows-PowerShell/Operational", "#attributes": {"x": "y"}},
                       "Write-Output 'attributed'", "{1a000000-0000-0000-0000-000000000002}")])
    check("a forwarded 4104 and one with an attributed <Channel> are both extracted", n == 2, n)
    n, _ = blocks([rec(1, 1, "Application", "Write-Output 'x'", provider="SomeApp")])
    check("another provider's 4104 in another log is not taken", n == 0, n)
    orig = rec(500, 500, "Microsoft-Windows-PowerShell/Operational", "Write-Output 'once'")
    excerpt = rec(1, 500, "Microsoft-Windows-PowerShell/Operational", "Write-Output 'once'")
    n, js = blocks([orig, excerpt])
    events = (js.get("summary") or {}).get("total_ps_events")
    check("the original and its saved excerpt are one event (the copy is collapsed)", events == 1, events)
    check("... and one script block", n == 1, n)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
