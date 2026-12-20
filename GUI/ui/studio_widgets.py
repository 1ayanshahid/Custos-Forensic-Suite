"""Shared Custos Studio layout, navigation and table primitives."""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import (
    QAbstractItemView, QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QTableWidget, QVBoxLayout,
)


def box(horizontal=False, margin=0, gap=10, kind=""):
    widget = QFrame()
    widget.setObjectName(kind)
    layout = (QHBoxLayout if horizontal else QVBoxLayout)(widget)
    layout.setContentsMargins(*([margin] * 4 if isinstance(margin, int) else margin))
    layout.setSpacing(gap)
    return widget


def put(container, *items):
    layout = container.layout()
    for item in items:
        if isinstance(item, int):
            layout.addStretch(item)
        elif isinstance(item, tuple):
            layout.addWidget(*item)
        else:
            layout.addWidget(item)
    return container


def row(*items):
    return put(box(True), *items)


def panel(*items):
    return put(box(False, 16, 10, "panel"), *items)


def label(text="", kind="", wrap=False):
    value = QLabel(str(text))
    value.setTextFormat(Qt.PlainText)
    value.setObjectName(kind)
    value.setWordWrap(wrap)
    return value


def button(text, name="", role="", callback=None):
    widget = (Selector if role == "casePick" else QPushButton)(text)
    widget.setObjectName(name)
    if role == "":
        role = "secondary"
    widget.setProperty("buttonRole", role)
    widget.setCursor(Qt.PointingHandCursor)
    widget.setAutoDefault(False)
    if callback is not None:
        widget.clicked.connect(lambda: callback())
    return widget


def search(name, placeholder):
    widget = QLineEdit()
    widget.setObjectName(name)
    widget.setAccessibleName(placeholder)
    widget.setPlaceholderText(placeholder)
    widget.setClearButtonEnabled(True)
    return widget


class Selector(QPushButton):
    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(QPen(self.palette().buttonText().color(), 1.7, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        painter.translate(self.width() - 19, self.height() / 2)
        painter.drawPolyline(QPolygonF([QPointF(-4, -2), QPointF(0, 2), QPointF(4, -2)]))
        painter.end()


def fold_icon(compact, dark, accent, glass):
    pix = QPixmap(96, 80)
    pix.fill(Qt.transparent)
    painter = QPainter(pix)
    painter.scale(4, 4)
    painter.setRenderHint(QPainter.Antialiasing)
    ink = QColor(accent if dark else "#24384f")
    painter.setPen(QPen(ink, 1.8, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    if dark:
        painter.setBrush(ink)
    painter.drawRoundedRect(QRectF(1.7, 2.1, 20.6, 15.8), 3, 3)
    if dark:
        painter.setPen(QPen(QColor("#282527" if glass else "#192438"), 1.9, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    painter.drawLine(QPointF(8, 2.6), QPointF(8, 17.4))
    painter.translate(15, 10)
    painter.scale(-1 if compact else 1, 1)
    painter.drawPolyline(QPolygonF([QPointF(1.6, -3), QPointF(-1.5, 0), QPointF(1.6, 3)]))
    painter.end()
    return QIcon(pix)


class Grid(QTableWidget):
    """Fit visible columns using the approved weights and sampled content widths."""

    def __init__(self, heads, weights, name, *, numeric=(), records=False):
        super().__init__(0, len(heads))
        self.centered = heads[0] == "Case name"
        self.weights = [1] * len(heads) if self.centered else weights
        self.numeric = numeric
        self.records = records
        self.setObjectName(name)
        self.setAccessibleName(" ".join(heads))
        self.setHorizontalHeaderLabels(heads)
        self.setWordWrap(False)
        self.setShowGrid(False)
        self.verticalHeader().hide()
        self.setFrameShape(QFrame.NoFrame)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.verticalHeader().setDefaultSectionSize(39)
        header = self.horizontalHeader()
        header.setStretchLastSection(False)
        header.setMinimumSectionSize(44)
        header.setFixedHeight(36)
        for column in range(len(heads)):
            self.horizontalHeaderItem(column).setTextAlignment(self.align(column))
        self.setMinimumHeight(156)

    def align(self, column):
        if self.centered:
            return Qt.AlignCenter
        return Qt.AlignVCenter | (Qt.AlignRight if column in self.numeric else Qt.AlignLeft)

    def setItem(self, index, column, item):
        item.setTextAlignment(self.align(column))
        if not item.toolTip():
            item.setToolTip(item.text())
        super().setItem(index, column, item)

    def setRowCount(self, count):
        super().setRowCount(count)
        if self.records:
            if self.objectName() == "tableMonitorQueue":
                self.setMinimumHeight(220)
                self.setMaximumHeight(16777215)
            else:
                self.setFixedHeight(min(300, 46 + count * 39))

    def fit(self):
        if not hasattr(self, "weights"):
            return
        fm = self.fontMetrics()
        widths = []
        for col, weight in enumerate(self.weights):
            title = self.horizontalHeaderItem(col).text()
            width = max(52, fm.horizontalAdvance(title) + 28)
            for index in range(min(60, self.rowCount())):
                item = self.item(index, col)
                if item:
                    width = max(width, min(202 if weight >= 2 else 161, fm.horizontalAdvance(item.text()) + 28))
            if title.endswith("(UTC)"):
                width = max(width, fm.horizontalAdvance("2026-12-18  00:00:00") + 28)
            if title in ("Status", "Severity"):
                widget_text_width = 111
                for index in range(min(60, self.rowCount())):
                    widget = self.cellWidget(index, col)
                    if widget is not None:
                        widget_text = getattr(widget, "text", lambda: "")()
                        if widget_text:
                            widget_text_width = max(
                                widget_text_width,
                                fm.horizontalAdvance(str(widget_text)) + 44,
                            )
                width = max(width, widget_text_width)
            widths.append(width)
        if self.objectName() in ("tableAcquisitionArtifacts", "tableCatalogue"):
            widths = [76, widths[1], 115, max(150, fm.horizontalAdvance("Checked / Pending") + 44)]
        visible = [i for i in range(len(widths)) if not self.isColumnHidden(i)]
        extra = max(0, self.viewport().width() - sum(widths[i] for i in visible) - 1)
        total = max(1, sum(self.weights[i] for i in visible))
        for i in visible:
            self.setColumnWidth(i, widths[i] + int(extra * self.weights[i] / total))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.fit()

    def showEvent(self, event):
        super().showEvent(event)
        self.fit()
