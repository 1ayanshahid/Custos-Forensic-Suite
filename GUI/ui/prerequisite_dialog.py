from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QTextBlockFormat, QTextCharFormat, QTextCursor, QTextOption
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


class PrerequisiteReviewDialog(QDialog):
    def __init__(
        self,
        parent: QWidget,
        details: str,
        blocker: str,
        *,
        can_collect: bool = False,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Collect Prerequisite Artifacts")
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setSizeGripEnabled(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 14)
        layout.setSpacing(12)

        heading = QLabel("Review prerequisites")
        heading.setObjectName("sectionTitle")
        layout.addWidget(heading)

        self.status_label = QLabel(blocker)
        self.status_label.setWordWrap(True)
        self.status_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.status_label.setObjectName("secondaryText")
        layout.addWidget(self.status_label)

        self.details_text = QPlainTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setPlainText(details)
        headings = {
            "PREREQUISITE SUMMARY",
            "SELECTED DEPENDENTS",
            "REQUIRED PREREQUISITES",
            "IMPORTANT INFORMATION",
        }
        cursor = self.details_text.textCursor()
        block = self.details_text.document().firstBlock()
        while block.isValid():
            text = block.text().strip()
            if text:
                block_format = QTextBlockFormat()
                block_format.setBottomMargin(6)
                cursor.setPosition(block.position())
                cursor.mergeBlockFormat(block_format)
                if text in headings:
                    char_format = QTextCharFormat()
                    char_format.setFontWeight(QFont.Weight.Bold)
                    cursor.select(QTextCursor.SelectionType.LineUnderCursor)
                    cursor.mergeCharFormat(char_format)
                    cursor.clearSelection()
                elif ": " in text and not text.startswith(("• ", "A08", "A09")):
                    field, value = text.split(": ", 1)
                    char_format = QTextCharFormat()
                    char_format.setFontWeight(QFont.Weight.Bold)
                    cursor.setPosition(block.position())
                    cursor.setPosition(block.position() + len(field), QTextCursor.MoveMode.KeepAnchor)
                    cursor.mergeCharFormat(char_format)
                    cursor.clearSelection()
                elif text.startswith("Required by:") or text.startswith("Output location:"):
                    char_format = QTextCharFormat()
                    char_format.setFontWeight(QFont.Weight.Bold)
                    label = "Required by:" if text.startswith("Required by:") else "Output location:"
                    cursor.setPosition(block.position())
                    cursor.setPosition(block.position() + len(label), QTextCursor.MoveMode.KeepAnchor)
                    cursor.mergeCharFormat(char_format)
                    cursor.clearSelection()
            block = block.next()
        self.details_text.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.details_text.setWordWrapMode(
            QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere
        )
        self.details_text.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.details_text.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        layout.addWidget(self.details_text, 1)

        self.button_box = QDialogButtonBox()
        self.collect_button = QPushButton("Start Prerequisite Collection")
        self.collect_button.setObjectName("btnConfirmCollectPrerequisites")
        self.collect_button.setEnabled(can_collect)
        self.collect_button.setProperty("buttonRole", "primary")
        self.collect_button.setToolTip(
            "Collect the required jobs in the background."
            if can_collect
            else blocker
        )
        self.cancel_button = QPushButton("Back")
        self.cancel_button.setObjectName("btnCancelCollectPrerequisites")
        self.cancel_button.setDefault(True)
        self.cancel_button.setProperty("buttonRole", "secondary")
        for button in (self.collect_button, self.cancel_button):
            button.style().unpolish(button)
            button.style().polish(button)
            button.update()
        self.button_box.addButton(self.collect_button, QDialogButtonBox.ButtonRole.AcceptRole)
        self.button_box.addButton(self.cancel_button, QDialogButtonBox.ButtonRole.RejectRole)
        self.collect_button.clicked.connect(self.accept)
        self.cancel_button.clicked.connect(self.reject)
        layout.addWidget(self.button_box)

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        parent = self.parentWidget()
        screen = parent.screen() if parent is not None else QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        width = min(680, available.width())
        height = min(500, available.height())
        self.setMaximumSize(available.size())
        self.setMinimumSize(min(420, width), min(300, height))
        self.resize(width, height)
        center = parent.frameGeometry().center() if parent is not None else available.center()
        frame = self.frameGeometry()
        x = min(max(center.x() - frame.width() // 2, available.left()), available.right() - frame.width() + 1)
        y = min(max(center.y() - frame.height() // 2, available.top()), available.bottom() - frame.height() + 1)
        self.move(x, y)

