"""The live TUI shows event values and filter text literally, never as Rich markup.

Codex audit 4, C6-02 (Medium): the dashboard's Recent Events panel passed
channel, computer and source file name to Rich as markup: "[bold]x[/bold]"
in a Computer value lost its brackets (the evidence was shown altered: 0 of 3
synthetic fields literal), and an unmatched "[/x]" raised MarkupError while
building the layout.  The Profiles / Filters lines did the same with the
analyst's own text (a regex "[a-z]").  All are now plain text.

Synthetic values only.
Run: python tests/test_tui_values_literal.py
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def render(renderable) -> str:
    from rich.console import Console
    buf = io.StringIO()
    Console(file=buf, width=300, color_system=None, force_terminal=False).print(renderable)
    return buf.getvalue()


def main() -> int:
    from evtx_tool import tui as T
    cls = next(getattr(T, n) for n in dir(T) if isinstance(getattr(T, n), type) and hasattr(getattr(T, n),
                                                                                         "_make_events_panel"))
    d = cls.__new__(cls)
    for attr, val in (("_active_profiles", ["[bold]Prof[/bold]"]), ("_active_filters", "regex [a-z]+ and [/x]")):
        setattr(d, attr, val)
    ev = {"event_id": 4624, "level": "Information", "timestamp": "2024-01-01T10:00:00Z",
          "channel": "[bold]Chan[/bold]", "computer": "[red]HOST[/red]", "source_file": r"C:\x\[i]f.evtx",
          "event_data": {}}
    state = {"recent_events": [ev], "total_events_matched": 1}
    try:
        out = render(d._make_events_panel(state))
        ok_render = True
    except Exception as exc:                                       # noqa: BLE001
        out, ok_render = repr(exc), False
    check("the events panel renders", ok_render, out[:120])
    check("…and shows the values literally (brackets kept)",
          all(s in out for s in ("[bold]Chan[/bold]", "[red]HOST[/red]", "[i]f.evtx")), out[:300])
    bad = dict(ev, computer="HOST[/x]")
    try:
        out = render(d._make_events_panel({"recent_events": [bad], "total_events_matched": 1}))
        check("an unmatched closing tag in a value does not break the panel", "HOST[/x]" in out, out[:160])
    except Exception as exc:                                       # noqa: BLE001
        check("an unmatched closing tag in a value does not break the panel", False, repr(exc)[:160])
    try:
        out = render(d._make_context_panel())
        check("profile and filter text are shown literally",
              "[bold]Prof[/bold]" in out and "[a-z]+" in out and "[/x]" in out, out[:300])
    except Exception as exc:                                       # noqa: BLE001
        check("profile and filter text are shown literally", False, repr(exc)[:160])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
