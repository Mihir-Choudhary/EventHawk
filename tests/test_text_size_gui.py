"""View > Text Size (user, 2026-11-22): larger / smaller text for the whole interface.

Checks: the menu and its shortcuts exist; one step larger scales the
application font and every stylesheet font size (the theme's, a widget's own,
and a widget created afterwards); table rows grow so text is not clipped; a
theme switch keeps the size and never scales twice; the default size restores
every stylesheet exactly; the size is remembered.  QSettings go to a temporary
INI folder, never the user's registry.

Run: QT_QPA_PLATFORM=offscreen python tests/test_text_size_gui.py
"""
import os
import re
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sizes(qss):
    return [float(x) for x in re.findall(r"font-size\s*:\s*(\d+(?:\.\d+)?)\s*pt", qss or "")]


def main() -> int:
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QLabel
    app = QApplication.instance() or QApplication([])
    tmp = tempfile.mkdtemp(prefix="tsz_")
    os.environ["EVENTHAWK_SETTINGS_DIR"] = tmp          # the app's settings go here (settings_store)
    QSettings.setDefaultFormat(QSettings.Format.IniFormat)
    QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.UserScope, tmp)
    from evtx_tool.gui.settings_store import gui_settings

    def registry_values():
        # The user's real store: it must be exactly as it was after the test.
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\EventHawk\GUI") as k:
                out, i = {}, 0
                while True:
                    try:
                        n, v, _t = winreg.EnumValue(k, i)
                    except OSError:
                        return out
                    out[n] = v
                    i += 1
        except OSError:
            return {}
    before = registry_values()
    gui_settings().clear()
    import test_around_pivot as T
    from evtx_tool.gui import theme
    theme.apply_theme(app, "light")
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    w.show()
    T.pump(100)
    try:
        larger = getattr(w, "_act_text_larger", None)
        smaller = getattr(w, "_act_text_smaller", None)
        reset = getattr(w, "_act_text_reset", None)
        check("View has Larger / Smaller / Default text actions", None not in (larger, smaller, reset))
        if None in (larger, smaller, reset):
            raise SystemExit
        keys = [s.toString() for s in larger.shortcuts()] + [smaller.shortcut().toString(), reset.shortcut().toString()]
        check("shortcuts Ctrl++ / Ctrl+= / Ctrl+- / Ctrl+0", keys == ["Ctrl++", "Ctrl+=", "Ctrl+-", "Ctrl+0"], keys)
        base_pt = app.font().pointSizeF()
        base_qss = theme.LIGHT_QSS
        own = QLabel("own")
        own.setStyleSheet("color: #333333; font-size: 8pt;")
        own.show()
        T.pump(50)
        larger.trigger()
        T.pump(50)
        check("one step larger: the application font grows 9 -> 9.9 pt", abs(app.font().pointSizeF() - 9.9) < 0.01,
              (base_pt, app.font().pointSizeF()))
        got, want = sizes(app.styleSheet()), [round(x * 1.1, 2) for x in sizes(base_qss)]
        check("the theme stylesheet's font sizes are all scaled by 110 %", got == want and got, (got[:4], want[:4]))
        check("a widget's own stylesheet is scaled (8 -> 8.8 pt)", sizes(own.styleSheet()) == [8.8], own.styleSheet())
        later = QLabel("later")
        later.setStyleSheet("font-size: 10pt;")
        later.show()
        T.pump(50)
        check("a widget created afterwards is scaled too (10 -> 11 pt)", sizes(later.styleSheet()) == [11.0],
              later.styleSheet())
        w._on_text_size(None, 200)
        T.pump(100)
        from PySide6.QtGui import QFontMetrics
        vh = w._table.verticalHeader()
        need = QFontMetrics(w._table.font()).height()
        check("at 200 % the main grid's rows grow so the text is not clipped (were 22 px)",
              vh.defaultSectionSize() >= need + 6 and vh.defaultSectionSize() > 22, (vh.defaultSectionSize(), need))
        w._on_text_size(None, 150)
        theme.apply_theme(app, "dark")
        T.pump(100)
        got, want = sizes(app.styleSheet()), [round(x * 1.5, 2) for x in sizes(theme.DARK_QSS)]
        check("switching to the dark theme keeps 150 % (scaled once, not twice)", got == want and got, (got[:4], want[:4]))
        check("a widget's own size is still 150 % after the theme switch", sizes(own.styleSheet()) == [12.0],
              own.styleSheet())
        reset.trigger()
        T.pump(50)
        check("Default Size: the application font is 9 pt again", abs(app.font().pointSizeF() - 9.0) < 0.01,
              app.font().pointSizeF())
        check("Default Size: the theme stylesheet is exactly the original", app.styleSheet() == theme.DARK_QSS)
        check("Default Size: a widget's own stylesheet font size is exactly the original",
              sizes(own.styleSheet()) == [8.0] and "eh-text" not in own.styleSheet(), own.styleSheet())
        smaller.trigger()
        T.pump(50)
        from evtx_tool.gui import text_size as TS
        st = gui_settings()
        check("the size is remembered (90 %)", int(st.value("text_size_pct", 0)) == 90, st.value("text_size_pct"))
        TS._pct = None
        check("... and read back at the next start", TS.current() == 90, TS.current())
        check("the menu shows the current size checked", w._text_size_acts[90].isChecked())
        st.sync()
        check("settings went to the temporary INI folder", any(f.endswith(".ini") for _r, _d, fs in os.walk(tmp)
                                                                for f in fs), tmp)
        TS.apply(app, 100)
        theme.apply_theme(app, "light")
    except SystemExit:
        pass
    finally:
        w.close()
        T.pump(50)
    after = registry_values()
    check("the user's real settings (registry) are untouched", after == before,
          sorted(set(after) ^ set(before)))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
