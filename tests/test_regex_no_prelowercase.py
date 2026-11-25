"""A case-insensitive regex sees the value as logged, not a lowercased copy.

Codex audit 4, C3-02 (Medium): with Case sensitive off, Normal mode
lowercased each value before a regex already compiled with IGNORECASE.
"İ" (U+0130) lowercases to "i" + a combining dot, so "^\\w+$" lost a word
made only of letters (Python's own re.IGNORECASE: 8 matches, Normal 7) and
"^i$" lost one (3 vs 2).  The field condition in the GUI view, the parse-
time filter and the text search all did it.

Synthetic values only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_regex_no_prelowercase.py
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_rxlow_")
CHECKS = []
VALUES = ["İstanbul", "plain", "İ", "i", "I", "two words", "x-y"]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def evs():
    return [{"event_id": 1, "channel": "C", "computer": "H", "record_id": i, "source_file": "a.evtx",
             "timestamp": f"2024-01-01T00:00:{i:02d}Z", "event_data": {"Probe": v}} for i, v in enumerate(VALUES)]


def oracle(pat):
    return sum(1 for v in VALUES if re.search(pat, v, re.IGNORECASE))


def main() -> int:
    from evtx_tool.core.filters import empty_filter, passes_filter
    for pat in (r"^\w+$", r"^i$"):
        want = oracle(pat)
        fc = dict(empty_filter(), conditions=[{"name": "Probe", "operator": "regex", "value": pat}],
                  case_sensitive=False)
        got = sum(1 for e in evs() if passes_filter(e, fc))
        check(f"parse-time filter {pat!r}: {want} as Python's re", got == want, (got, want))
    from evtx_tool.core.filters import _text_search_matches
    one = {"event_id": 1, "channel": "C", "computer": "H", "record_id": 1, "source_file": "a.evtx",
           "timestamp": "2024-01-01T00:00:00Z", "event_data": {"Probe": "İstanbul"}}
    want = bool(re.search("İstanbul", "İstanbul", re.IGNORECASE))
    got = _text_search_matches(one, ["İstanbul"], "AND", regex=True, case_sensitive=False)
    check("text search regex sees the text as logged", got == want, (got, want))
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui.models import EventFilterProxyModel, EventTableModel
    m = EventTableModel()
    m.set_events(evs())
    p = EventFilterProxyModel()
    p.setSourceModel(m)
    for pat in (r"^\w+$", r"^i$"):
        want = oracle(pat)
        p.set_advanced_filter({"conditions": [{"name": "Probe", "operator": "regex", "value": pat}],
                               "case_sensitive": False})
        check(f"GUI view {pat!r}: {want} as Python's re", p.rowCount() == want, (p.rowCount(), want))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
