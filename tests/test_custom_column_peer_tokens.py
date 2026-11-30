"""Fields found on other events of the kind give tokens that compile and show them.

Gemini audit 4 validation, VAL4-16 (reproduced by Claude): the Gemini 5-15 fix
made field_catalog() give a positional {Data[n]} for a name that cannot be read
back ("Arr[0]", "2", " spaced "), but peer_fields() -- fields seen on other
events of the same kind -- still wrote {Data[<name>]}: "Arr[0]" did not
compile, "2" showed field #2, and " spaced " showed nothing.  Both use one rule.

Synthetic events.
Run: QT_QPA_PLATFORM=offscreen python tests/test_custom_column_peer_tokens.py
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
    from evtx_tool.core.custom_columns import peer_fields, CustomColumnSpec, compile_spec
    from evtx_tool.gui.models import compute_custom_values
    sample = {"record_id": 1, "event_id": 1, "timestamp": "2026-01-01T00:00:00.000000Z", "source_file": "f.evtx",
              "event_data": {"Normal": "z"}}
    peer = {"record_id": 2, "event_id": 1, "timestamp": "2026-01-01T00:00:01.000000Z", "source_file": "f.evtx",
            "event_data": {"Normal": "z", "boom": "positional-2", "Arr[0]": "bracketed", "2": "numeric_named",
                           " spaced ": "padded"}}
    found, _n = peer_fields(sample, [peer])
    for token, label, example, _count in found:
        try:
            c = compile_spec(CustomColumnSpec(col_id=1, title="t", template=token, kind="text"))
            vals = compute_custom_values(c, [peer])
            got = list(vals.values())[0] if isinstance(vals, dict) and vals else (vals[0] if vals else None)
            err = ""
        except Exception as e:                                      # noqa: BLE001
            got, err = None, repr(e)
        check(f"{label!r}: {token} compiles and shows {example!r} on that event", got == example, err or repr(got))
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if CHECKS and ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
