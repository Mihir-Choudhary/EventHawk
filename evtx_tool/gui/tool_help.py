"""What each tool does: one short card per tool, all in the same four parts.

Shown by the "What is this?" button of every tool window (it opens that tool's card), by
Help > What Each Tool Does, and in short as the Tools menu's tooltips.  The
event IDs named here are the ones the tools read (tests/test_tool_help.py).
"""
from __future__ import annotations

import html
from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPushButton,
                               QTextBrowser, QVBoxLayout)

HEADINGS = ("What it shows", "Events it reads", "How to use it", "Keep in mind")


@dataclass(frozen=True)
class Card:
    title: str
    what: str
    reads: str
    steps: tuple
    caution: str


CARDS = {
    "logon": Card(
        "Logon Sessions",
        "Who logged on to which computer, how (at the keyboard, over the network, by Remote Desktop, unlock), "
        "when, for how long, with which privileges and what they started.",
        "Security 4624 (logon), 4634 and 4647 (logoff), 4672 (special privileges), 4688 (program started), "
        "4608 (Windows starting).",
        ("Search for a user or computer.",
         "Double-click a session to see only its events in the main window.",
         "Click a column header to filter by its values."),
        "Service and Windows' own accounts are hidden at first: untick the two boxes to see them. "
        "“Not logged” means the logs have no logoff, not that the user is still there."),
    "wifi": Card(
        "WiFi History",
        "Every Wi-Fi network the computer joined, when it connected and disconnected, for how long, and how the "
        "network was protected. Failed attempts are listed too.",
        "WLAN-AutoConfig 8001 (connected), 8002 and 8004 (failed), 8003 (disconnected), 11001 and 11006 "
        "(association and security).",
        ("Search for a network name (SSID), an access point (BSSID) or an adapter.",
         "Read the Duration and Notes together: Notes say when the computer slept or restarted in between.",
         "Export… saves the rows shown as an HTML report, Excel, CSV or JSON."),
        "Load Microsoft-Windows-WLAN-AutoConfig/Operational. Load System.evtx as well, so time the computer was off "
        "or asleep is not counted as connected time."),
    "remote": Card(
        "Remote Assistance Sessions",
        "Remote access to and from the computer: Remote Desktop in and out, Remote Assistance, Remote Help and "
        "Quick Assist, one row per session with the events that prove it.",
        "TerminalServices logs (for example 21, 24, 25, 1149), RemoteAssistance and RemoteHelp logs, Security 4624, "
        "4634, 4778 and 4779, and 4688 for Quick Assist.",
        ("Choose a Type or Status, or search for a user or address.",
         "Hover the Flags to read what each one warns about.",
         "Double-click a session to see only its events in the main window."),
        "LOCAL_CONSOLE is someone at the computer itself, not remote access. A Quick Assist row shows the program "
        "started, not that anyone connected."),
    "system": Card(
        "System Activity",
        "When each computer was on, asleep, hibernating or shut down, when its screen was on, and when it was "
        "locked, with the events that start and end every period.",
        "System log: Kernel-General 12 and 13, Kernel-Power 41, 42, 506, 507 and 566, Power-Troubleshooter 1, "
        "EventLog 6005, 6006 and 6008, User32 1074. Security 4800 to 4803 for lock and screen saver. "
        "Winlogon/Operational 811 for locks that Security did not log, and HelloForBusiness/Operational 5001, 5002 and "
        "7001 for how the computer was unlocked (PIN, fingerprint, face).",
        ("Timeline lists the periods, Moments the single events.",
         "Select a row to read its evidence in full under the table.",
         "Right-click a row to open the events around its start or end.",
         "Export… saves the whole analysis as an HTML report, or the rows shown as Excel, CSV or JSON."),
        "Security's lock and screen saver events need the policy “Audit Other Logon/Logoff Events”, which is off by "
        "default. Load the Winlogon log as well, which records locks without it, and the HelloForBusiness log for the "
        "unlock method. No lock rows does not mean the computer was never locked."),
    "dossier": Card(
        "Process Dossier",
        "Everything the logs say about one program: what started it, what it started, its command line, user and "
        "hashes, and the files, registry keys, network connections and logon session tied to it.",
        "Sysmon events (1 for the start, 3 network, 11 files, 13 registry, 22 DNS and others), Security 4688 and "
        "4689, and PowerShell events of the same process.",
        ("Pick a program from the list, or find one by name, path, hash or PID.",
         "Follow the parent chain and the tree to see where it came from.",
         "“Around this event” opens what else happened at that moment."),
        "Most details need Sysmon. A link marked “inferred” was made by process number and time, not by Sysmon's "
        "unique ID, so check it."),
    "net": Card(
        "Network Provenance",
        "Which program looked up which internet name, and which address it then connected to.",
        "Sysmon 22 (DNS lookup) and Sysmon 3 (network connection), with the process events that name the program.",
        ("Group the rows by process or by domain.",
         "Search for a name, an address or a program.",
         "Send a name or address to Threat Intel, or open the program's Process Dossier."),
        "It needs Sysmon with DNS and network logging on. A match means the connection followed the lookup within "
        "the chosen time, not proof that it used that answer."),
    "persistence": Card(
        "Persistence",
        "Everything installed or changed so that it runs again after a restart or logon: services, scheduled tasks, "
        "accounts, autostart registry keys, WMI, drivers, the Startup folder and BITS jobs.",
        "System 7045 and 7040, Security 4697, 4698 to 4702 and account events such as 4720, TaskScheduler 106, 140 "
        "and 141, Sysmon, WMI-Activity and BITS logs.",
        ("Click a mechanism at the top to list only its items.",
         "Select an item to read its evidence on the right.",
         "“With review hints only” shows what deserves a look first."),
        "The logs show changes made while they were recording. Something installed earlier does not appear. "
        "Hints are reasons to look, not verdicts."),
    "computers": Card(
        "Computer Normalisation",
        "Which computer names in the logs are really one machine: renames, short and full names, and computers whose "
        "events were only forwarded.",
        "The Computer field of every event, and EventLog 6011 (computer renamed).",
        ("Read the evidence for each group of names.",
         "Right-click a machine to filter the main window to it, or to confirm or reject a suggested link.",
         "“Only hosts with multiple variants” shows the ones worth checking."),
        "Confirmed links are used by the other tools too. A suggested link is not used until you confirm it."),
    "powershell": Card(
        "PowerShell History",
        "The PowerShell commands and scripts that ran, rebuilt into a readable timeline with one file per script.",
        "Windows PowerShell 400, 403, 600 and 800, and PowerShell/Operational 4103 and 4104.",
        ("Add the logs, choose the tool, then choose a folder for the results.",
         "Open the timeline first, then the script files it points to."),
        "Full script text needs Script Block Logging (4104). Without it only part of what ran is recorded."),
    "sentinel": Card(
        "Baseline Analysis (Sentinel)",
        "Learns what programs normally run in logs you trust, then ranks the programs in the logs under "
        "investigation by how unusual they are.",
        "Process starts: Security 4688 and Sysmon 1.",
        ("Build a baseline from logs of computers you trust.",
         "Run the analysis on the logs you are investigating.",
         "Review the highest tier first."),
        "A high score is a reason to look, not proof of malware. A low score is not proof that something is safe."),
}


def card_html(card: Card) -> str:
    e = html.escape
    steps = "".join(f"<li>{e(s)}</li>" for s in card.steps)
    return (f"<h2>{e(card.title)}</h2>"
            f"<h4>{HEADINGS[0]}</h4><p>{e(card.what)}</p>"
            f"<h4>{HEADINGS[1]}</h4><p>{e(card.reads)}</p>"
            f"<h4>{HEADINGS[2]}</h4><ul>{steps}</ul>"
            f"<h4>{HEADINGS[3]}</h4><p>{e(card.caution)}</p>")


class ToolHelpDialog(QDialog):
    """The tools on the left, the chosen tool's card on the right."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("What Each Tool Does")
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.resize(760, 520)
        root = QVBoxLayout(self)
        row = QHBoxLayout()
        self.list = QListWidget(self)
        self.list.setAccessibleName("Tools")
        for key, card in CARDS.items():
            it = QListWidgetItem(card.title)
            it.setData(Qt.ItemDataRole.UserRole, key)
            self.list.addItem(it)
        self.list.setFixedWidth(self.list.sizeHintForColumn(0) + 32)
        row.addWidget(self.list)
        self.text = QTextBrowser(self)
        self.text.setAccessibleName("What the tool does")
        row.addWidget(self.text, 1)
        root.addLayout(row, 1)
        foot = QHBoxLayout()
        foot.addWidget(QLabel("Press F1 in a tool to open its page.", self), 1)
        close = QPushButton("Close", self)
        close.clicked.connect(self.close)
        foot.addWidget(close)
        root.addLayout(foot)
        self.list.currentItemChanged.connect(self._on_current)

    def _on_current(self, cur, _prev=None):
        if cur is not None:
            # The interface's font: text browsers use the detail pane's fixed-width one.
            self.text.setHtml(f"<div style=\"font-family:'{self.font().family()}'\">"
                              + card_html(CARDS[cur.data(Qt.ItemDataRole.UserRole)]) + "</div>")

    def current_key(self) -> str:
        it = self.list.currentItem()
        return it.data(Qt.ItemDataRole.UserRole) if it is not None else ""

    def show_card(self, key: str) -> None:
        for i in range(self.list.count()):
            if self.list.item(i).data(Qt.ItemDataRole.UserRole) == key:
                self.list.setCurrentRow(i)
                return


_open: "ToolHelpDialog | None" = None


def open_help() -> "ToolHelpDialog | None":
    """The help window on screen, if any."""
    from shiboken6 import isValid
    return _open if _open is not None and isValid(_open) and _open.isVisible() else None


def show_help(parent, key: str = "logon") -> ToolHelpDialog:
    """Open the help at *key*; the open window is used again when it belongs to the same window."""
    global _open
    dlg = open_help()
    if dlg is not None and dlg.parentWidget() is not parent:
        dlg.close()                         # it would stay under the window that asked
        dlg = None
    if dlg is None:
        dlg = _open = ToolHelpDialog(parent)
    dlg.show_card(key)
    dlg.show()
    dlg.raise_()
    dlg.activateWindow()
    return dlg


def help_button(win, key: str) -> QPushButton:
    """The "What is this?" button of a tool window; F1 does the same."""
    from PySide6.QtGui import QKeySequence, QShortcut
    # No parent yet: the row's layout gives it one, after the widgets before it.
    # Made with *win* it came first in the focus order and took the focus from
    # the search box when the window opened.
    b = QPushButton("What is this?")
    b.setObjectName("toolHelpButton")
    b.setToolTip(f"What {CARDS[key].title} shows, the events it reads and how to use it (F1)")
    b.setAccessibleName(f"What {CARDS[key].title} does")
    b.setAutoDefault(False)
    b.clicked.connect(lambda: show_help(win, key))
    sc = QShortcut(QKeySequence("F1"), win)
    sc.activated.connect(lambda: show_help(win, key))
    return b
