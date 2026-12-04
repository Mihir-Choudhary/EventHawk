"""Process Dossier panel headers follow a live Light <-> Dark switch.

Gemini audit 5, GEM5-20 (reproduced by Claude): the panel header's style
sheet used palette(button), resolved once, so after a theme switch it kept
the old theme's fill under the new theme's text (about 1.1:1 contrast).

Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_dossier_panel_theme.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_a5dp_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def header_fill(panel):
    panel.header.grab()                                    # polish and paint it offscreen
    img = panel.header.grab().toImage()
    return img.pixelColor(img.width() - 2, img.height() // 2)


def lum(c):
    def ch(v):
        v /= 255.0
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    return 0.2126 * ch(c.red()) + 0.7152 * ch(c.green()) + 0.0722 * ch(c.blue())


def main() -> int:
    from PySide6.QtWidgets import QApplication, QLabel
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui import theme
    from evtx_tool.gui.process_dossier import Panel
    theme.apply_theme(app, "light")
    p = Panel("Process Summary", QLabel("body"))
    p.resize(300, 60)
    p.show()
    app.processEvents()
    light = header_fill(p)
    theme.apply_theme(app, "dark")
    app.processEvents()
    dark = header_fill(p)
    check("light: a light header", lum(light) > 0.5, light.name())
    check("after a live switch to dark: a dark header", lum(dark) < 0.1, dark.name())
    theme.apply_theme(app, "light")
    app.processEvents()
    back = header_fill(p)
    check("and back to light: light again", lum(back) > 0.5, back.name())
    p.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
