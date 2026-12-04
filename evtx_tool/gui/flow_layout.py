"""A layout that places widgets left to right and wraps to a new line when the
row is full (Qt's "Flow Layout" example, in Python).

Used where a row of buttons must not be squeezed below its text: a narrow
pane at a large text size cut "Filter to Bookmarks" to "ter to Book"
(Gemini audit 4, GEM4-119).  Each widget keeps its size hint; what does not
fit moves to the next line.
"""
from __future__ import annotations

from PySide6.QtCore import QPoint, QRect, QSize, Qt
from PySide6.QtWidgets import QLayout, QSizePolicy


class FlowLayout(QLayout):
    def __init__(self, parent=None, spacing: int = 6, one_row: bool = False) -> None:
        super().__init__(parent)
        self._items: list = []
        self._one_row = one_row          # prefer one line (a header's buttons, GEM5-14)
        self.setSpacing(spacing)
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item) -> None:                      # noqa: N802
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int):                          # noqa: N802
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index: int):                          # noqa: N802
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    def expandingDirections(self):                         # noqa: N802
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:                   # noqa: N802
        return True

    def heightForWidth(self, width: int) -> int:           # noqa: N802
        return self._do_layout(QRect(0, 0, width, 0), apply=False)

    def setGeometry(self, rect) -> None:                   # noqa: N802
        super().setGeometry(rect)
        self._do_layout(rect, apply=True)

    def sizeHint(self) -> QSize:                           # noqa: N802
        if self._one_row:
            # Preferred: every item on one line; it wraps only when squeezed.
            hints = [it.sizeHint() for it in self._items]
            m = self.contentsMargins()
            w = sum(h.width() for h in hints) + self.spacing() * max(0, len(hints) - 1)
            return QSize(w + m.left() + m.right(), max((h.height() for h in hints), default=0) + m.top() + m.bottom())
        return self.minimumSize()

    def minimumSize(self) -> QSize:                        # noqa: N802
        size = QSize()
        for it in self._items:
            size = size.expandedTo(it.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _do_layout(self, rect, apply: bool) -> int:
        m = self.contentsMargins()
        r = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        x, y, line_h = r.x(), r.y(), 0
        sp = self.spacing()
        for it in self._items:
            w = it.widget()
            if w is not None and not w.isVisible() and w.parentWidget() is not None \
                    and w.parentWidget().isVisible():
                continue
            hint = it.sizeHint()
            nxt = x + hint.width() + sp
            if nxt - sp > r.right() + 1 and line_h > 0:
                x, y = r.x(), y + line_h + sp
                nxt = x + hint.width() + sp
                line_h = 0
            if apply:
                it.setGeometry(QRect(QPoint(x, y), hint))
            x = nxt
            line_h = max(line_h, hint.height())
        return y + line_h - rect.y() + m.bottom()


def no_squeeze(widget) -> None:
    """The widget keeps at least its size hint's width."""
    widget.setSizePolicy(QSizePolicy.Policy.Minimum, widget.sizePolicy().verticalPolicy())
