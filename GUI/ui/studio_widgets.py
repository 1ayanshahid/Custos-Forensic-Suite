"""Shared Custos Studio layout, navigation and table primitives."""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRect, QRectF, QSize, QTimer, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap, QPolygonF, QPalette
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QStyle,
    QStyleOptionViewItem,
    QStyledItemDelegate,
    QTableWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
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

    def __init__(
        self,
        heads,
        weights,
        name,
        *,
        numeric=(),
        records=False,
        fill_vertical=False,
        horizontal_scrolling=False,
        dynamic_record_height=False,
        minimum_widths=None,
        minimum_labels=None,
    ):
        super().__init__(0, len(heads))
        self.centered = heads[0] == "Case name"
        self.weights = [1] * len(heads) if self.centered else weights
        self.numeric = numeric
        self.records = records
        self.fill_vertical = fill_vertical
        self.dynamic_record_height = dynamic_record_height
        self.minimum_widths = minimum_widths or {}
        self.minimum_labels = minimum_labels or {}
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
        if horizontal_scrolling:
            self.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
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
            if self.fill_vertical:
                self.setMinimumHeight(156)
                self.setMaximumHeight(16777215)
            elif self.dynamic_record_height:
                row_height = self.verticalHeader().defaultSectionSize()
                self.setFixedHeight(min(300, 46 + count * row_height))
            elif self.objectName() == "tableMonitorQueue":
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
            width = max(width, self.minimum_widths.get(col, 0))
            minimum_labels = self.minimum_labels.get(col, ())
            if minimum_labels:
                width = max(width, *(fm.horizontalAdvance(str(text)) + 36 for text in minimum_labels))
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


EXPANDED_TEXT_ROLE = Qt.ItemDataRole.UserRole + 2


class ExpandableTextDelegate(QStyledItemDelegate):
    """Render compact See more links and wrap full text only for expanded rows."""

    def __init__(self, table, column: int) -> None:
        super().__init__(table)
        self.table = table
        self.column = column
        self.expanded_ids: set[str] = set()
        self.hovered_identity: str | None = None

    @staticmethod
    def identity(index) -> str:
        return str(index.data(Qt.ItemDataRole.UserRole) or "")

    def full_text(self, index) -> str:
        full = index.data(EXPANDED_TEXT_ROLE)
        return str(full if full is not None else (index.data() or ""))

    def is_expanded(self, index) -> bool:
        identity = self.identity(index)
        return bool(identity and identity in self.expanded_ids)

    def _content_rect(self, rect: QRect) -> QRect:
        return rect.adjusted(9, 4, -9, -4)

    def _full_height(self, index, width: int) -> int:
        text = self.full_text(index)
        metrics = self.table.fontMetrics()
        flags = Qt.TextFlag.TextWordWrap | Qt.TextFlag.TextWrapAnywhere
        bounds = metrics.boundingRect(
            QRect(0, 0, max(1, width), 100000),
            flags,
            text,
        )
        return max(metrics.lineSpacing(), bounds.height())

    def has_more(self, index, rect: QRect) -> bool:
        content = self._content_rect(rect)
        full = self.full_text(index)
        metrics = self.table.fontMetrics()
        if "\n" in full:
            return True
        return metrics.horizontalAdvance(full) > content.width()

    def link_rect(self, rect: QRect, index) -> QRect:
        if not self.has_more(index, rect):
            return QRect()
        content = self._content_rect(rect)
        metrics = self.table.fontMetrics()
        link = "See less" if self.is_expanded(index) else "See more"
        width = metrics.horizontalAdvance(link) + 8
        if self.is_expanded(index):
            return QRect(
                content.right() - width + 1,
                content.bottom() - metrics.lineSpacing() + 1,
                width,
                metrics.lineSpacing(),
            )
        return QRect(
            content.right() - width + 1,
            content.top(),
            width,
            content.height(),
        )

    def row_height(self, index) -> int:
        base = self.table.verticalHeader().defaultSectionSize()
        cell_width = self.table.columnWidth(self.column)
        if not self.is_expanded(index) or not self.has_more(
            index,
            QRect(0, 0, cell_width, base),
        ):
            return base
        content_width = max(1, cell_width - 18)
        return self._full_height(index, content_width) + self.table.fontMetrics().lineSpacing() + 14

    def _link_color(self) -> QColor:
        palette = getattr(self.table.window(), "_palette", None)
        if palette is not None:
            return QColor(palette.accent)
        return self.table.palette().highlight().color()

    def paint(self, painter, option, index) -> None:
        style_option = QStyleOptionViewItem(option)
        self.initStyleOption(style_option, index)
        style_option.text = ""
        style = style_option.widget.style() if style_option.widget else QApplication.style()
        style.drawControl(
            QStyle.ControlElement.CE_ItemViewItem,
            style_option,
            painter,
            style_option.widget,
        )

        rect = self._content_rect(option.rect)
        full = self.full_text(index)
        display = str(index.data() or "")
        expanded = self.is_expanded(index)
        has_more = self.has_more(index, option.rect)
        painter.save()
        painter.setFont(option.font)
        painter.setPen(option.palette.color(QPalette.ColorRole.Text))
        metrics = option.fontMetrics
        link = "See less" if expanded else "See more"

        if expanded and has_more:
            text_rect = QRect(rect)
            text_rect.setBottom(rect.bottom() - metrics.lineSpacing() - 3)
            painter.drawText(
                text_rect,
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop
                | Qt.TextFlag.TextWordWrap | Qt.TextFlag.TextWrapAnywhere,
                full,
            )
            link_rect = self.link_rect(option.rect, index)
            link_color = self._link_color()
            if self.identity(index) == self.hovered_identity:
                link_color = link_color.lighter(115)
            painter.setPen(link_color)
            font = QFont(option.font)
            font.setUnderline(True)
            painter.setFont(font)
            painter.drawText(
                link_rect,
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                link,
            )
        else:
            content = display if has_more else full
            text_rect = QRect(rect)
            if has_more:
                text_rect.setRight(self.link_rect(option.rect, index).left() - 4)
            painter.drawText(
                text_rect,
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                metrics.elidedText(content, Qt.TextElideMode.ElideRight, text_rect.width()),
            )
            if has_more:
                link_rect = self.link_rect(option.rect, index)
                link_color = self._link_color()
                if self.identity(index) == self.hovered_identity:
                    link_color = link_color.lighter(115)
                painter.setPen(link_color)
                font = QFont(option.font)
                font.setUnderline(True)
                painter.setFont(font)
                painter.drawText(
                    link_rect,
                    Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                    link,
                )
        painter.restore()

    def sizeHint(self, option, index):
        base = super().sizeHint(option, index)
        return QSize(base.width(), self.row_height(index))


class ExpandableTextGrid(Grid):
    """Grid with an identity-stable, single-column expandable text delegate."""

    def __init__(
        self,
        heads,
        weights,
        name,
        *,
        expandable_column: int,
        minimum_widths=None,
        minimum_labels=None,
        records: bool = True,
        fill_vertical: bool = False,
    ) -> None:
        super().__init__(
            heads,
            weights,
            name,
            records=records,
            fill_vertical=fill_vertical,
            horizontal_scrolling=True,
            dynamic_record_height=records,
            minimum_widths=minimum_widths,
            minimum_labels=minimum_labels,
        )
        self.expandable_column = expandable_column
        self.expandable_delegate = ExpandableTextDelegate(self, expandable_column)
        self.setItemDelegateForColumn(expandable_column, self.expandable_delegate)
        self.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.horizontalHeader().sectionResized.connect(self._schedule_expanded_row_layout)
        self.horizontalScrollBar().rangeChanged.connect(self._schedule_expanded_row_layout)
        self.model().layoutChanged.connect(self._schedule_expanded_row_layout)
        self.setMouseTracking(True)
        self.viewport().setMouseTracking(True)
        self._ignore_link_release = False

    def set_full_text(self, row: int, column: int, text: str) -> None:
        item = self.item(row, column)
        if item is not None:
            item.setData(EXPANDED_TEXT_ROLE, text)

    def _link_index(self, point):
        index = self.indexAt(point)
        if not index.isValid() or index.column() != self.expandable_column:
            return None
        if self.expandable_delegate.link_rect(self.visualRect(index), index).contains(point):
            return index
        return None

    def _toggle_expanded(self, index) -> None:
        identity = self.expandable_delegate.identity(index)
        if not identity or not self.expandable_delegate.has_more(
            index,
            self.visualRect(index),
        ):
            return
        if identity in self.expandable_delegate.expanded_ids:
            self.expandable_delegate.expanded_ids.remove(identity)
        else:
            self.expandable_delegate.expanded_ids.add(identity)
        self.setCurrentIndex(index)
        self.selectRow(index.row())
        self.setRowHeight(index.row(), self.expandable_delegate.row_height(index))
        self._resize_record_table()
        self.viewport().update(self.visualRect(index))

    def refresh_expanded_rows(self) -> None:
        for row in range(self.rowCount()):
            index = self.model().index(row, self.expandable_column)
            self.setRowHeight(row, self.expandable_delegate.row_height(index))
        self._resize_record_table()
        self.viewport().update()

    def _resize_record_table(self) -> None:
        if self.records and not self.fill_vertical:
            row_heights = sum(self.rowHeight(row) for row in range(self.rowCount()))
            self.setFixedHeight(min(300, max(46, 46 + row_heights)))

    def _schedule_expanded_row_layout(self, *_args) -> None:
        QTimer.singleShot(0, self.refresh_expanded_rows)

    def mouseReleaseEvent(self, event) -> None:
        if self._ignore_link_release:
            self._ignore_link_release = False
            event.accept()
            return
        if event.button() == Qt.MouseButton.LeftButton:
            index = self._link_index(event.position().toPoint())
            if index is not None:
                self._toggle_expanded(index)
                event.accept()
                return
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._link_index(
            event.position().toPoint()
        ) is not None:
            self._ignore_link_release = True
            event.accept()
            return
        super().mouseDoubleClickEvent(event)

    def mouseMoveEvent(self, event) -> None:
        index = self._link_index(event.position().toPoint())
        self.viewport().setCursor(
            Qt.CursorShape.PointingHandCursor if index is not None else Qt.CursorShape.ArrowCursor
        )
        identity = self.expandable_delegate.identity(index) if index is not None else None
        if identity != self.expandable_delegate.hovered_identity:
            self.expandable_delegate.hovered_identity = identity
            self.viewport().update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event) -> None:
        self.viewport().setCursor(Qt.CursorShape.ArrowCursor)
        self.expandable_delegate.hovered_identity = None
        super().leaveEvent(event)

    def keyPressEvent(self, event) -> None:
        if event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            index = self.currentIndex()
            if index.isValid() and index.column() == self.expandable_column:
                self._toggle_expanded(index)
                event.accept()
                return
        super().keyPressEvent(event)


class ArtifactOutputTree(QTreeWidget):
    """Compact, theme-aware hierarchy for collected artifact outputs."""

    def __init__(self):
        super().__init__()
        heads = ("Artifact ID", "Artifact Name", "Status", "Total Size", "Inspection")
        self.records = True
        self.centered = False
        self.weights = (1, 4, 2, 1, 3)
        self.setObjectName("tableOutputs")
        self.setAccessibleName("Artifact ID Artifact Name Status Total Size Inspection")
        self.setColumnCount(len(heads))
        self.setHeaderLabels(heads)
        self.setWordWrap(False)
        self.setUniformRowHeights(False)
        self.setIndentation(17)
        self.setRootIsDecorated(False)
        self.setItemsExpandable(True)
        self.setExpandsOnDoubleClick(False)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.setFrameShape(QFrame.NoFrame)
        self.setMinimumHeight(156)
        self.setSortingEnabled(True)
        header = self.header()
        header.setStretchLastSection(False)
        header.setMinimumSectionSize(44)
        line_height = self.fontMetrics().lineSpacing()
        self.parent_row_height = max(42, line_height + 16)
        self.child_row_height = max(38, line_height + 14)
        header.setFixedHeight(max(44, line_height + 12))
        header.setSectionResizeMode(QHeaderView.Interactive)
        for column in range(len(heads)):
            self.headerItem().setTextAlignment(
                column,
                Qt.AlignVCenter | (Qt.AlignRight if column == 3 else Qt.AlignLeft),
            )

    def set_item_row_height(self, item: QTreeWidgetItem, height: int) -> None:
        for column in range(self.columnCount()):
            item.setSizeHint(column, QSize(0, height))

    def fit(self):
        metrics = self.fontMetrics()
        widths = []
        for column, weight in enumerate(self.weights):
            title = self.headerItem().text(column)
            width = max(52, metrics.horizontalAdvance(title) + 28)
            inspected = 0
            stack = [
                self.topLevelItem(index)
                for index in range(self.topLevelItemCount())
            ]
            while stack and inspected < 60:
                item = stack.pop()
                width = max(
                    width,
                    min(
                        202 if weight >= 2 else 161,
                        metrics.horizontalAdvance(item.text(column)) + 28,
                    ),
                )
                stack.extend(
                    item.child(index)
                    for index in range(item.childCount())
                    if inspected + index < 60
                )
                inspected += 1
            widths.append(width)
        extra = max(0, self.viewport().width() - sum(widths) - 1)
        total = sum(self.weights)
        for column, weight in enumerate(self.weights):
            self.setColumnWidth(column, widths[column] + int(extra * weight / total))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.fit()

    def showEvent(self, event):
        super().showEvent(event)
        self.fit()


class OutputTreeItem(QTreeWidgetItem):
    def __lt__(self, other):
        column = self.treeWidget().sortColumn()
        if column == 3:
            left = self.data(3, Qt.UserRole + 1)
            right = other.data(3, Qt.UserRole + 1)
            if isinstance(left, int) and isinstance(right, int):
                return left < right
        return self.text(column).casefold() < other.text(column).casefold()
