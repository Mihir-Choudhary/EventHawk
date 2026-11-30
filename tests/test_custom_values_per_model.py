"""Custom-column values of one table are not wiped by another table.

Gemini audit 4, GEM4-36 (reproduced by Claude): custom-column values live in a
module-level dict keyed by column id only.  Column ids were numbered per main
window, so two windows (or two models given one id) shared an entry, and one
model reloading its data removed the other's values.  Ids now come from one
process-wide counter, and a model removes only the values it registered.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_custom_values_per_model.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.models import EventTableModel, custom_value, compute_custom_values
    from evtx_tool.core.custom_columns import CustomColumnSpec, compile_spec
    ev1 = {"record_id": 1, "event_id": 1, "timestamp": "2024-01-01T00:00:00Z", "event_data": {"A": "one"}}
    ev2 = {"record_id": 2, "event_id": 1, "timestamp": "2024-01-01T00:00:01Z", "event_data": {"A": "two"}}
    c = compile_spec(CustomColumnSpec(col_id=99, title="A", template="{Data[A]}", kind="text"))
    m1, m2 = EventTableModel(), EventTableModel()
    m1.set_events([ev1]); m2.set_events([ev2])
    m1.add_custom_column(c, compute_custom_values(c, [ev1]))
    m2.add_custom_column(c, compute_custom_values(c, [ev2]))
    m2.set_events([])                                    # the second table reloads
    check("table 1 keeps its value when table 2 reloads", custom_value(ev1, 99) == "one", custom_value(ev1, 99))
    from evtx_tool.gui import main_window as mw
    a, b = mw.next_custom_col_id(), mw.next_custom_col_id()
    check("column ids are unique across windows (one counter)", a != b and b == a + 1, (a, b))
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
