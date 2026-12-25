"""The events HTML report looks like the System Activity report: the same colours, light and dark.

It had its own fixed dark blue page.  Expected: the shared colours, a theme
button that works offline, the logo, no colour left that only suits a dark
page.  Made-up events only.
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append(bool(cond))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail and not cond else ""), flush=True)


def luminance(c):
    v = [int(c[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    v = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in v]
    return .2126 * v[0] + .7152 * v[1] + .0722 * v[2]


def main():
    from evtx_tool.output import exporters as X
    from evtx_tool.output.system_activity_template import _DARK, _LIGHT
    ev = {"event_id": 4624, "timestamp": "2026-01-02T03:04:05Z", "level_name": "Information", "channel": "Security",
          "provider": "P", "computer": "PC1", "record_id": 1, "source_file": "a.evtx", "event_data": {"A": "1"}, "attack_tags": []}
    p = os.path.join(tempfile.mkdtemp(), "r.html")
    X.export_html([ev], p)
    with open(p, encoding="utf-8") as fh:
        page = fh.read()
    css = page[page.index("<style>"):page.index("</style>")]
    check("the shared light and dark colours", _LIGHT in css and _DARK in css)
    check("the fixed dark blue page is gone", not re.findall(r"#(?:0d1117|161b22|21262d|30363d|4fc3f7|c9d1d9|8b949e|79c0ff)\b", page))
    used = set(re.findall(r"var\((--[a-z0-9-]+)\)", page))
    have = set(re.findall(r"(--[a-z0-9-]+):", _LIGHT)) & set(re.findall(r"(--[a-z0-9-]+):", _DARK))
    check("every colour name used exists in both themes", used and used <= have, used - have)
    check("a theme button, its script in the page", "id='ehTheme'" in page and "window.ehTheme" in page)
    check("printing uses the light colours, also from the dark theme",
          re.search(r"@media print\s*\{\s*:root,:root\[data-theme=dark\][^{]*\{[^}]*--text:#1e1a14", css))
    check("the logo is in the file, nothing is fetched", "<img src='data:image/png;base64," in page
          and not re.search(r"(?:src|href)=['\"]https?:", page))
    for name, theme in (("light", _LIGHT), ("dark", _DARK)):
        c = dict(re.findall(r"(--[a-z0-9-]+):(#[0-9a-f]{6})", theme))
        low = [(t, b) for t in ("--text", "--text-2", "--text-3", "--accent", "--warn") for b in ("--bg", "--surface", "--surface-2")
               if (max(luminance(c[t]), luminance(c[b])) + .05) / (min(luminance(c[t]), luminance(c[b])) + .05) < 4.5]
        check(f"{name}: text is readable on every background (4.5 to 1)", not low, low)
    print(f"\n{sum(CHECKS)}/{len(CHECKS)} checks passed")
    return 0 if all(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
