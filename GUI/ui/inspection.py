"""Read-only presentation of the output service's bounded results."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from PySide6.QtCore import QObject, QRunnable, QThreadPool, QTimer, Qt, Signal, Slot
from PySide6.QtGui import QKeySequence, QShortcut, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView, QDialog, QLineEdit, QPlainTextEdit, QSplitter,
    QTableWidget, QTableWidgetItem, QTreeWidget, QTreeWidgetItem, QHeaderView,
)

from GUI.ui.studio_widgets import button, label, put, row


class _Result(QObject):
    complete = Signal(int, object, str)


class _ReadDirectory(QRunnable):
    def __init__(self, service, key, path, run_id, result):
        super().__init__()
        self.service, self.key, self.path = service, key, path
        self.run_id, self.result = run_id, result

    def run(self):
        try:
            files = self.service.list_files(self.path, run_id=self.run_id)
        except Exception as exc:
            self.result.complete.emit(self.key, [], str(exc) or type(exc).__name__)
        else:
            self.result.complete.emit(self.key, files, "")


class OutputReader(QObject):
    """Coalesce requests while a previous read finishes. Only publish the newest."""
    ready = Signal(object, str)

    def __init__(self, parent, service):
        super().__init__(parent)
        self.service = service
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        self.result = _Result(self)
        self.result.complete.connect(self._complete, Qt.QueuedConnection)
        self.generation = 0

    def invalidate(self):
        self.pool.clear()
        self.generation += 1

    def load(self, path: Path, run_id: str):
        self.invalidate()
        self.pool.start(_ReadDirectory(self.service, self.generation, path, run_id, self.result))

    @Slot(int, object, str)
    def _complete(self, generation, entries, error):
        if generation == self.generation:
            self.ready.emit(entries, error)


def _resize_json_columns(tree: QTreeWidget) -> None:
    for column in range(tree.columnCount()):
        tree.resizeColumnToContents(column)


def _structured(text, suffix):
    if suffix == ".json":
        data = json.loads(text)
        tree = QTreeWidget()
        tree.setHeaderLabels(["Field", "Value"])
        tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        tree.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        tree.setTextElideMode(Qt.TextElideMode.ElideNone)
        stack = [(tree.invisibleRootItem(), "Document", data, 0)]
        count = 0
        while stack and count < 1000:
            parent, key, value, depth = stack.pop()
            container = isinstance(value, (dict, list))
            description = f"{len(value)} entries" if container else json.dumps(value, ensure_ascii=False)
            node = QTreeWidgetItem(parent, [str(key), description])
            count += 1
            if container:
                if depth >= 32:
                    node.setText(1, "Depth limit reached. See original text.")
                    continue
                parts = value.items() if isinstance(value, dict) else enumerate(value)
                stack.extend((node, name, child, depth + 1) for name, child in reversed(list(parts)))
        tree.expandToDepth(1)
        header = tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(False)
        tree.setToolTip("Field names can be resized. Use the divider between Field and Value.")
        if stack:
            tree.setHeaderLabels(["First 1,000 fields", "Value"])
        resize_timer = QTimer(tree)
        resize_timer.setSingleShot(True)
        resize_timer.timeout.connect(lambda widget=tree: _resize_json_columns(widget))
        tree.itemExpanded.connect(lambda _item: resize_timer.start(0))
        tree.itemCollapsed.connect(lambda _item: resize_timer.start(0))
        _resize_json_columns(tree)
        return tree
    if suffix == ".csv":
        grid = QTableWidget()
        grid.setEditTriggers(QAbstractItemView.NoEditTriggers)
        grid.setAccessibleName("CSV text, up to 200 rows and 40 columns")
        for row_number, fields in enumerate(csv.reader(io.StringIO(text), strict=True)):
            if row_number == 200:
                break
            grid.setColumnCount(max(grid.columnCount(), min(40, len(fields))))
            grid.insertRow(row_number)
            for column, text_field in enumerate(fields[:40]):
                grid.setItem(row_number, column, QTableWidgetItem(text_field))
        return grid
    return None


def _is_integrity_report(output, text):
    if output.path.suffix.casefold() != ".json":
        return False

    compact_name = "".join(
        character
        for character in output.path.stem.casefold()
        if character.isalnum()
    )
    if (
        "integrityreport" in compact_name
        or ("hash" in compact_name and "timestampreport" in compact_name)
        or compact_name.endswith("integrity")
    ):
        return True

    try:
        document = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return False
    return (
        isinstance(document, dict)
        and str(document.get("document_type", "")).casefold()
        in {"integrity_report", "integrity"}
    )


class FileInspection(QDialog):
    """Display only text already returned by the protected output service."""
    def __init__(self, parent, output, text, truncated=False, error=False, properties=False):
        super().__init__(parent)
        self.setWindowTitle("Inspect file")
        self.resize(min(880, parent.width() - 60), min(580, parent.height() - 60))
        from PySide6.QtWidgets import QVBoxLayout
        QVBoxLayout(self).setContentsMargins(18, 16, 18, 16)
        title = label(output.path.name, "section", True)
        title.setTextInteractionFlags(Qt.TextSelectableByMouse)
        path = label(str(output.path), "mut", True)
        path.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.find = QLineEdit()
        self.find.setPlaceholderText("Find in loaded text")
        self.find.setClearButtonEnabled(True)
        self.find.setAccessibleName("Find in loaded text")
        self.original = QPlainTextEdit()
        self.original.setReadOnly(True)
        self.original.setPlainText(text)
        self.original.setStyleSheet("font-family:Consolas,monospace")
        self.original.setAccessibleName("Read-only file inspection")
        integrity_report = _is_integrity_report(output, text)
        tree = None
        notice = "Read only"
        if error:
            notice = "Content unavailable"
        elif properties:
            notice = "Recorded properties"
        elif truncated:
            notice = "First 128 KiB only. Structured view is unavailable for truncated content."
        elif integrity_report:
            notice = "JSON · formatted text preview"
        else:
            try:
                tree = _structured(text, output.path.suffix.casefold())
                if tree is not None:
                    notice = ("CSV text · up to 200 rows and 40 columns" if isinstance(tree, QTableWidget)
                              else "JSON · up to 1,000 fields and 32 levels")
            except (ValueError, csv.Error, RecursionError):
                tree = None
                notice = "Cannot parse this file. Showing the loaded text."
        if integrity_report:
            preview = self.original
        else:
            split = QSplitter(Qt.Horizontal)
            if tree is not None:
                split.addWidget(tree)
            split.addWidget(self.original)
            preview = split
        self.find.returnPressed.connect(self.find_next)
        QShortcut(QKeySequence.Find, self, activated=self.find.setFocus)
        next_button = button("Find next", callback=self.find_next)
        close = button("Close", role="primary", callback=self.accept)
        next_button.setAutoDefault(False)
        close.setAutoDefault(False)
        self.feedback = label("", "mut")
        put(self, title, path, row((self.find, 1), next_button, self.feedback),
            (preview, 1), row(label(notice, "mut", True), 1, close))

    def find_next(self):
        needle = self.find.text()
        if not needle:
            return
        self.feedback.clear()
        if not self.original.find(needle):
            self.original.moveCursor(QTextCursor.Start)
            if not self.original.find(needle):
                self.feedback.setText("No match")
