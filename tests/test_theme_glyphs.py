"""Small symbols the theme must not hide (user 2026-11-23).

The expand arrow beside a tree row (a program in the Process Dossier, a node
of the process tree) and the x that closes a tab were not drawn: the theme
set ``QTreeWidget::branch:closed:has-children { image: none }`` and gave
``QTabBar::close-button`` zero size.  On the Windows 11 style, which the app
runs with, the open arrow was missing too.  The checks compare pixels: a row
with children against one without, a closable tab bar against a plain one.

Run: QT_QPA_PLATFORM=offscreen python tests/test_theme_glyphs.py
(with no QT_QPA_PLATFORM set on Windows it runs on the real windows11 style.)
"""
import os
import sys
import tempfile

os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_glyph_set_"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QRect
    from PySide6.QtGui import QImage
    from PySide6.QtWidgets import QApplication, QLabel, QTabWidget, QTreeWidget, QTreeWidgetItem
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui import theme
    print("style:", app.style().name())

    def ink(img, rect):
        """Pixels in *rect* that differ from the rect's top-left pixel."""
        bg = img.pixel(rect.left(), rect.top())
        return sum(1 for x in range(rect.left(), rect.right()) for y in range(rect.top(), rect.bottom())
                   if img.pixel(x, y) != bg)

    for name in ("light", "dark"):
        theme.apply_theme(app, name)
        print(f"{name} theme: tree expand arrows")
        tr = QTreeWidget()
        tr.setHeaderLabels(["Program"])
        closed = QTreeWidgetItem(tr, ["closed"])
        QTreeWidgetItem(closed, ["child"])
        opened = QTreeWidgetItem(tr, ["open"])
        QTreeWidgetItem(opened, ["child"])
        opened.setExpanded(True)
        lazy = QTreeWidgetItem(tr, ["indicator only"])
        lazy.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
        leaf = QTreeWidgetItem(tr, ["leaf"])
        tr.resize(300, 200)
        tr.show()
        app.processEvents()
        img = tr.viewport().grab().toImage().convertToFormat(QImage.Format.Format_RGB32)
        ind = tr.indentation()

        def branch(item):
            r = tr.visualItemRect(item)
            return QRect(0, r.top() + 1, ind, r.height() - 2)
        base = ink(img, branch(leaf))
        for it, label in ((closed, "a closed row with children"), (opened, "an open row"),
                          (lazy, "a row whose children load on expand (Process Dossier)")):
            n = ink(img, branch(it))
            check(f"{label} shows an arrow", n > base + 6, f"{n} ink pixels vs {base} for a leaf")
        tr.close()

        print(f"{name} theme: tab close buttons")
        tw = QTabWidget()
        tw.setTabsClosable(True)
        tw.addTab(QLabel("a"), "Tab one")
        tw.show()
        app.processEvents()
        btn = tw.tabBar().tabButton(0, tw.tabBar().ButtonPosition.RightSide)
        rect = tw.tabBar().tabRect(0)
        bar = tw.tabBar().grab().toImage().convertToFormat(QImage.Format.Format_RGB32)
        right = QRect(rect.right() - 24, rect.top() + 3, 22, rect.height() - 6)
        check("a closable tab has a visible close button", btn is not None and btn.width() >= 10
              and btn.height() >= 10 and ink(bar, right) > 6,
              f"button {btn.width() if btn else 0}x{btn.height() if btn else 0}, ink {ink(bar, right)}")
        tw.close()

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
