"""Open every analysis tool from its own menu action, on made-up events (helper, not a test).

    w = load(mw)                       # MainWindow with events for all eight tools
    win = open_tool(w, "wifi")         # what Tools > WiFi History opens
"""
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402

HOST = "LAPTOP-01"
SEC, SYS, WLAN, RDP, SYSMON = (rf"C:\case\{n}.evtx" for n in ("Security", "System", "WLAN", "RDP", "Sysmon"))
SM = "Microsoft-Windows-Sysmon"
G1 = "{11111111-0000-0000-0000-000000000001}"

# key -> (slot of the menu action, attribute holding the window)
TOOLS = {
    "logon": ("_on_show_logon_sessions", "_logon_sessions_dlg"),
    "wifi": ("_on_show_wifi_history", "_wifi_history_dlg"),
    "remote": ("_on_show_remote_assist", "_ra_dlg"),
    "system": ("_on_show_system_activity", "_system_activity_dlg"),
    "dossier": ("_on_show_process_dossier", "_dossier_win"),
    "net": ("_on_show_net_provenance", "_net_win"),
    "persistence": ("_on_show_persistence", "_persistence_win"),
    "computers": ("_on_show_computer_norm", "_computer_norm_dlg"),
}


def events():
    n = [0]

    def ev(sf, channel, provider, eid, secs, data):
        n[0] += 1
        when = T.T0 + timedelta(seconds=secs)
        return dict(T.ev(sf, n[0], HOST, when, eid, provider, data), channel=channel)

    sec, aud = "Security", "Microsoft-Windows-Security-Auditing"
    lsm = "Microsoft-Windows-TerminalServices-LocalSessionManager"
    wl = "Microsoft-Windows-WLAN-AutoConfig"
    net = {"InterfaceGuid": "{AAAA}", "InterfaceDescription": "Wi-Fi card", "SSID": "OfficeNet",
           "BSSType": "Infrastructure", "PHYType": "802.11ax", "AuthenticationAlgorithm": "WPA2-Personal",
           "CipherAlgorithm": "AES-CCMP", "ConnectionId": "0x1"}
    rdp = {"EventXML": {"User": r"LAPTOP-01\alex", "SessionID": "3", "Address": "192.0.2.7"}}
    kg, st = "Microsoft-Windows-Kernel-General", "System"
    return [
        ev(SYS, st, kg, 12, 0, {"StartTime": T.iso(T.T0)}),
        ev(SYS, st, "Service Control Manager", 7045, 30,
           {"ServiceName": "DemoUpdater", "ImagePath": r"C:\demo\upd.exe", "ServiceType": "user mode service",
            "StartType": "auto start", "AccountName": "LocalSystem"}),
        ev(SEC, sec, aud, 4624, 60, {"TargetUserSid": "S-1-5-21-1-2-3-1001", "TargetUserName": "alex",
                                     "TargetDomainName": HOST, "TargetLogonId": "0x99", "LogonType": "2"}),
        ev(SEC, sec, aud, 4688, 70, {"SubjectUserName": "alex", "SubjectLogonId": "0x99", "NewProcessId": "0x10",
                                     "NewProcessName": r"C:\Windows\notepad.exe", "ProcessId": "0x4"}),
        ev(SEC, sec, aud, 4634, 3660, {"TargetUserSid": "S-1-5-21-1-2-3-1001", "TargetUserName": "alex",
                                       "TargetDomainName": HOST, "TargetLogonId": "0x99", "LogonType": "2"}),
        ev(WLAN, wl + "/Operational", wl, 8001, 120, net),
        ev(WLAN, wl + "/Operational", wl, 8003, 1920, dict(net, Reason="The network is disconnected by the user.")),
        ev(RDP, lsm + "/Operational", lsm, 21, 300, rdp),
        ev(RDP, lsm + "/Operational", lsm, 24, 900, rdp),
        ev(SYSMON, SM + "/Operational", SM, 1, 400,
           {"ProcessGuid": G1, "ProcessId": "77", "Image": r"C:\demo\get.exe", "CommandLine": "get.exe example.test",
            "User": r"LAPTOP-01\alex", "ParentProcessGuid": "", "ParentProcessId": "4", "LogonId": "0x99"}),
        ev(SYSMON, SM + "/Operational", SM, 22, 401,
           {"ProcessGuid": G1, "ProcessId": "77", "QueryName": "example.test", "QueryStatus": "0",
            "QueryResults": "192.0.2.10;", "Image": r"C:\demo\get.exe"}),
        ev(SYSMON, SM + "/Operational", SM, 3, 402,
           {"ProcessGuid": G1, "ProcessId": "77", "Image": r"C:\demo\get.exe", "Initiated": "true", "Protocol": "tcp",
            "SourceIp": "192.0.2.2", "DestinationIp": "192.0.2.10", "DestinationPort": "443"}),
        ev(SYS, st, kg, 13, 7200, {"StopTime": T.iso(T.T0 + timedelta(seconds=7200))}),
    ]


def load(mw, jm=False, separate=False):
    """A MainWindow holding events(); *jm*: Juggernaut; *separate*: Separate View, no file tab open yet."""
    from evtx_tool.gui.models import EventTableModel
    w = mw.MainWindow()
    evs = events()
    if separate:
        w._view_mode = "separate"
    T.Mode(mw, jm).load(w, evs)
    if jm:
        w._table.setModel(w._hw_model)
    if separate:
        for f in sorted({e["source_file"] for e in evs}):
            if jm:
                w._jm_pending = dict(getattr(w, "_jm_pending", None) or {}, **{f: w._hw_model._full_table})
            else:
                es = [e for e in evs if e["source_file"] == f]
                w._per_file_data[f] = {"events": es, "search_cache": [EventTableModel._build_search_str(e) for e in es]}
    w.resize(1400, 850)
    w.show()
    T.pump(100)
    return w


def open_tool(w, key):
    slot, attr = TOOLS[key]
    getattr(w, slot)()
    T.wait_for(lambda: getattr(w, attr, None) is not None and getattr(w, attr).isVisible(), 40)
    T.pump(150)
    return getattr(w, attr, None)
