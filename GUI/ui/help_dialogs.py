from __future__ import annotations

import html
import math
from typing import Any

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import (
    QFont,
    QFontMetrics,
    QPainter,
    QPalette,
    QTextCharFormat,
    QTextCursor,
    QTextDocument,
    QTextOption,
)
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QAbstractItemView,
    QHeaderView,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from PySide6.QtCore import QTimer
from GUI.ui.design_tokens import LIGHT


class SectionedInfoDialog(QDialog):
    def __init__(self, parent: QWidget, title: str, content: str) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setSizeGripEnabled(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(10)
        search_row = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("editInfoDialogSearch")
        self.search_edit.setPlaceholderText("Search this guide")
        self.find_button = QPushButton("Find next")
        self.find_button.setObjectName("btnInfoDialogFind")
        self.find_button.setProperty("buttonRole", "secondary")
        search_row.addWidget(self.search_edit, 1)
        search_row.addWidget(self.find_button)
        layout.addLayout(search_row)

        self.content_text = QPlainTextEdit()
        self.content_text.setObjectName("textInfoDialogContent")
        self.content_text.setReadOnly(True)
        self.content_text.setPlainText(content)
        self.content_text.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.content_text.setWordWrapMode(
            QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere
        )
        self.content_text.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.content_text.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        layout.addWidget(self.content_text, 1)

        footer = QHBoxLayout()
        self.search_status = QLabel("")
        self.search_status.setObjectName("secondaryText")
        self.search_status.setWordWrap(True)
        footer.addWidget(self.search_status, 1)
        self.close_button = QPushButton("Close")
        self.close_button.setObjectName("btnInfoDialogClose")
        footer.addWidget(self.close_button)
        layout.addLayout(footer)

        self.find_button.clicked.connect(self.find_next)
        self.search_edit.returnPressed.connect(self.find_next)
        self.close_button.clicked.connect(self.accept)

    def justify_paragraph_blocks(self, excluded: set[str]) -> None:
        cursor = self.content_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.Start)
        block = self.content_text.document().firstBlock()
        while block.isValid():
            text = block.text().strip()
            block_format = block.blockFormat()
            block_format.setAlignment(
                Qt.AlignmentFlag.AlignLeft
                if not text or text in excluded
                else Qt.AlignmentFlag.AlignJustify
            )
            cursor.setPosition(block.position())
            cursor.setPosition(
                block.position() + block.length() - 1,
                QTextCursor.MoveMode.KeepAnchor,
            )
            cursor.setBlockFormat(block_format)
            block = block.next()

    def find_next(self) -> None:
        query = self.search_edit.text().strip()
        if not query:
            self.search_status.setText("Enter text to search.")
            return
        if not self.content_text.find(query):
            cursor = self.content_text.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.Start)
            self.content_text.setTextCursor(cursor)
            if not self.content_text.find(query):
                self.search_status.setText(f"No match for “{query}”.")
                return
        self.search_status.setText(f"Found “{query}”.")

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        parent = self.parentWidget()
        screen = parent.screen() if parent is not None else QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        width = min(max(420, int(available.width() * 0.66)), available.width())
        height = min(max(320, int(available.height() * 0.66)), available.height())
        self.setMaximumSize(available.size())
        self.setMinimumSize(min(420, width), min(300, height))
        self.resize(width, height)
        center = parent.frameGeometry().center() if parent is not None else available.center()
        frame = self.frameGeometry()
        x = min(max(center.x() - frame.width() // 2, available.left()), available.right() - frame.width() + 1)
        y = min(max(center.y() - frame.height() // 2, available.top()), available.bottom() - frame.height() + 1)
        self.move(x, y)


class CustosUseGuideDialog(SectionedInfoDialog):
    CONTENT = """CUSTOS USER GUIDE

Introduction to Custos Forensic Suite
Custos Forensic Suite is a Windows digital forensic desktop application. It organises work by case and supports registered artifact acquisition, collection monitoring, evidence inspection and integrity reporting. Each acquisition remains associated with a case, run identifier, selected artifacts and recorded output location.

Getting started
Create or open a case before planning collection. Confirm the active case in the top bar, choose an output parent with sufficient space, and review Settings for tool and permission readiness. Start with Quick for a focused triage selection, Standard for the registered 50-artifact selection, or Custom for individual choices. Review prerequisites and the acquisition plan before starting collection.

Dashboard
The Dashboard identifies the active case and latest acquisition. It shows the acquisition profile, duration and artifact count, plus a chart for Successful, Partial, Failed, Skipped and Cancelled outcomes. CPU, memory and available storage graphs show live operational measurements for the current monitoring window. Use Open Case, Create Case, View cases, View history and Plan acquisition to navigate to the relevant workflow.

Creating and opening cases
Create Case asks for a name, reference, examiner and output parent. Custos creates the case record and case-specific folder. Open a stored case from the case selector or dashboard, then confirm Open Case to make it active. Inspect an existing case to review information without changing the active case. A missing or moved output directory is reported; Custos does not recreate or guess the old location.

Inspecting a case
Inspect Case shows case identity, reference, examiner, status and output location, together with associated acquisitions. Run details can include the run ID, profile, timestamps, selected artifacts, artifact statuses, result folders, recorded files, errors and warnings. Inspecting reviews information; activating requires Open Case or the top-bar case selector.

Output storage
The selected output parent contains case folders, acquisition folders and artifact result folders. Acquisition runs receive unique run identifiers. Available files remain associated with their recorded run and paths. Existing output protection prevents unintended overwriting where implemented. Missing, moved or unavailable locations should be checked before concluding that collection produced no evidence.

Acquisition profiles
Quick selects the registered 12-artifact triage list. Standard selects all 50 registered artifacts. Custom enables individual selection from the Artifact Catalogue. Profile selection does not guarantee readiness; missing tools, permissions, sources or prerequisites can block collection.

Artifact Catalogue
Browse or search the catalogue by ID, name, category or readiness. Each artifact has an Overview, Technical details, Dependencies and Output information tab. Overview explains the collected information and source. Technical details explains acquisition methods and requirements. Dependencies identifies required inputs. Output information identifies expected files and reports. Adding an artifact to Custom places it in the selection for the next plan review.

Reviewing an acquisition plan
Review Plan shows the active case, profile, selected count, ready and blocked artifacts, required prerequisites, warnings and proposed output locations. A ready status is a preflight result, not evidence that collection has succeeded. Keep plan closes the review without starting collection. Review prerequisites examines required jobs. Back returns to selection. Start acquisition starts only the validated, schedulable work for the reviewed plan.

Prerequisites
Some artifacts depend on exports collected by another artifact, such as A12 using validated A08 data or A28 using validated A09 event logs. Review prerequisites lists the affected artifacts and run-local output locations. Prerequisite collection must complete and the required exports must validate before dependent collection can proceed. Missing, cancelled or failed prerequisite work leaves affected artifacts blocked.

Collection Monitor
Collection Monitor shows the run ID and profile, start time, elapsed time, progress and current artifact. The execution table reports Artifact, Status, Started (UTC) and Duration. Counts distinguish Successful, Partial, Failed, Skipped, Cancelled and other recorded states. CPU, memory and free-space graphs show live system measurements, not evidence timelines. Run activity records timestamped acquisition and collector events and can be resized.

Runtime diagnostics
The Technical details section in Collection Monitor shows captured standard and error output, filterable log categories and available copy controls. Auto-scroll follows new output. Review exit information, warnings and saved manifest records with the artifact state. This is runtime diagnostic information, separate from Artifact Catalogue technical requirements.

Cancelling an acquisition
Cancel current artifact stops or cancels the active job. Cancel entire run applies cancellation to the remaining run. Waiting jobs may be recorded as Cancelled or Skipped, and blocked dependents remain blocked. Custos retains available partial output and diagnostics where they were produced, but partial evidence is not guaranteed.

Understanding acquisition results
Unchecked has not been checked, while Checked has completed a check. Pending and Ready describe planning states. Queued and Running describe execution. Successful means the collector reported success. Partial indicates incomplete or limited collection with available information or warnings. Failed means collection did not complete successfully. Skipped means collection was not run for that state, Cancelled means the work stopped, and Blocked means prerequisite or readiness conditions prevented execution.

Collected Artifacts
Choose the relevant case and acquisition to review recorded artifact results. Open an output folder or copy a path when the result is outside the supported preview. Use Inspect file for supported text and JSON files. A missing path or unavailable file is reported; it should not be assumed to contain evidence.

Inspect File
Inspect file opens a read-only text or supported JSON file. It shows the filename and complete recorded location and provides text search with Find next. The left panel is a structured JSON tree with Field and Value columns; the right panel shows the loaded text. Objects can be expanded or collapsed, the panels can be resized, and both panels support the applicable scroll direction.
Structured JSON inspection is limited to 1,000 fields and 32 levels. Truncated text and unsupported preview content are reported in the dialog.

Understanding JSON entries
A JSON Field is a key or array position. A Value can be a string, number, boolean, null, object or array. For example, “Document — 6 entries” means six direct top-level fields in that document, while “metadata — 13 entries” means thirteen direct fields in metadata. Counts describe the JSON structure and vary by document; they do not automatically indicate evidence file counts or collection totals.

JSON V2.0 reports
Reports may contain schema_version, document_type, metadata, collection, integrity and diagnostics sections plus artifact-specific data. Metadata can identify the tool, artifact, output type, case, acquisition run, collector run, profile, computer and source. UTC and local timestamps, collection status, record counts, warnings and limitations are included where recorded. Output reports, inventory reports, integrity reports and raw evidence files are separate kinds of output and do not have identical sections.

Evidence integrity
Integrity reports identify recorded evidence files, sizes, relative paths and SHA-256 hashes. They may report hash matches, mismatches or missing and unavailable files. Viewing an integrity report does not independently recalculate every evidence hash. Independent hash verification, when required, must be performed deliberately. Integrity information supports review; it does not guarantee authenticity or legal admissibility.

Acquisition History
Acquisition History lists stored run IDs, case associations, profiles, timestamps, duration and recorded outcomes. Open a run or destination where available to review historical context. Missing or moved outputs are shown as unavailable.

Audit Logs
Audit Logs record timestamped application, case, acquisition, artifact, warning, error and cancellation events. Use search and severity filters to locate entries and inspect event details. Audit logs describe application activity; they are distinct from collector diagnostics and artifact evidence.

Settings
Settings contains the Light, Dark and Ember Glass themes, resource graph interval, notifications, reduced motion and collection storage preference. Readiness checks show tool and permission information for the current environment. Use Check again to refresh them. These settings do not change the registered artifact inventory or collector rules.

Navigation
Use the sidebar and top-bar case selector to move between pages. Ctrl+F opens Find a page. Search fields filter visible records where provided. Theme and settings choices apply to the desktop interface and do not alter case or evidence records.

Common problems
Review Settings and the relevant Artifact Catalogue entry if a tool or permission is unavailable. Check the output parent and free space if storage is missing or offline. Missing prerequisites remain blocked until the required exports are collected and validated. For partial, failed or cancelled work, review the run status, result folders, runtime diagnostics and available integrity information.
"""

    SECTION_HEADINGS = {
        "Introduction to Custos Forensic Suite",
        "Getting started",
        "Dashboard",
        "Creating and opening cases",
        "Inspecting a case",
        "Output storage",
        "Acquisition profiles",
        "Artifact Catalogue",
        "Reviewing an acquisition plan",
        "Prerequisites",
        "Collection Monitor",
        "Runtime diagnostics",
        "Cancelling an acquisition",
        "Understanding acquisition results",
        "Collected Artifacts",
        "Inspect File",
        "Understanding JSON entries",
        "JSON V2.0 reports",
        "Evidence integrity",
        "Acquisition History",
        "Audit Logs",
        "Settings",
        "Navigation",
        "Common problems",
    }

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent, "Custos User Guide", self.CONTENT)
        self.close_button.setObjectName("btnCustosUserGuideClose")
        self.close_button.setProperty("buttonRole", "primary")
        cursor = self.content_text.textCursor()
        block = self.content_text.document().firstBlock()
        while block.isValid():
            text = block.text().strip()
            char_format: QTextCharFormat | None = None
            if text == "CUSTOS USER GUIDE":
                char_format = QTextCharFormat()
                char_format.setFontPointSize(16)
                char_format.setFontWeight(QFont.Weight.Bold)
            elif text in self.SECTION_HEADINGS:
                char_format = QTextCharFormat()
                char_format.setFontPointSize(11)
                char_format.setFontWeight(QFont.Weight.Bold)
            if char_format is not None:
                cursor.setPosition(block.position())
                cursor.select(QTextCursor.SelectionType.LineUnderCursor)
                cursor.mergeCharFormat(char_format)
            block = block.next()
        self.justify_paragraph_blocks({"CUSTOS USER GUIDE", *self.SECTION_HEADINGS})


class PrerequisitePolicyDialog(SectionedInfoDialog):
    CONTENT = """PREREQUISITE POLICY

Why dependencies exist
Some collectors need exports produced by another artifact. The registry declares these relationships. The acquisition planner resolves them recursively, retains the dependency links and adds prerequisite jobs where required. Shared IDs are used once; unknown IDs and dependency cycles are rejected.

Current detection and route
A12 (Shimcache and AppCompatCache) requires the A08 SYSTEM hive. A28 requires A09 Security.evtx and System.evtx exports. A10, A49, A55, A56 and A73 also declare supported A08 input routes. A32, A33, A34, A35 and A43 receive validated A08 NTUSER exports and recorded profile context; A33 can also use available UsrClass output. A13 (Amcache) has no registry prerequisite. Run-local paths are supplied explicitly; an invalid supplied path is not replaced with a cached historical export.

Collection and reuse
The review lists selected dependents and required jobs beneath the run's Prerequisite Artifact Result folder. The prerequisite action is enabled only when prerequisite jobs pass their own preflight checks. Compatible dependents share one prerequisite collection. The subsequent acquisition uses the same reserved run and proceeds only after the required exports validate.

Validation and context
A08 and A09 records retain run and case context, saved paths, sizes and SHA-256 values. The validation also checks timestamps, source-computer and relevant profile context. Before routing a hive, Custos checks the manifest record, file readability, hash and registry signature. A09 EVTX exports are checked for readability with wevtutil. Historical exports are not assigned invented provenance.

Profiles and confirmations
The confirmation identifies which selected artifacts need each job and records the current source-computer and profile context before collection. A08 collection captures eligible hives and recorded profile names, SIDs and paths. A09 collection captures the current host event logs used by A28. Interactive prompts receive no automated answer.

Tools and blocked states
A12 separately requires AppCompatCacheParser. A32, A34 and A35 require the configured RECmd executable and UserActivity batch. A33 requires SBECmd. These tools are checked independently of prerequisite export readiness. Missing tools, failed collection, invalid exports or mismatched run, case or source context leave affected dependents blocked with a recorded reason.

Failure, cancellation, and review invalidation
Custos records prerequisite process output and exit status, validates exports before routing them and retains available partial output or diagnostics after failure or cancellation. Changing the active case, selection, profile, output parent or relevant source context invalidates the reviewed plan and its prerequisite validation. Review Plan checks readiness; it does not start collection.
"""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent, "Prerequisite Policy", self.CONTENT)
        self.close_button.setObjectName("btnPrerequisitePolicyClose")
        self.close_button.setProperty("buttonRole", "primary")
        headings = {
            "PREREQUISITE POLICY",
            "Why dependencies exist",
            "Current detection and route",
            "Collection and reuse",
            "Validation and context",
            "Profiles and confirmations",
            "Tools and blocked states",
            "Failure, cancellation, and review invalidation",
        }
        cursor = self.content_text.textCursor()
        block = self.content_text.document().firstBlock()
        while block.isValid():
            if block.text().strip() in headings:
                char_format = QTextCharFormat()
                char_format.setFontWeight(QFont.Weight.Bold)
                cursor.setPosition(block.position())
                cursor.select(QTextCursor.SelectionType.LineUnderCursor)
                cursor.mergeCharFormat(char_format)
            block = block.next()


class _ReadinessDetailsDelegate(QStyledItemDelegate):
    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:
        width = max(1, option.rect.width() - 20)
        document = self._document(
            str(index.data(Qt.ItemDataRole.DisplayRole) or ""),
            option.font,
            width,
            option.palette.color(QPalette.ColorRole.Text),
        )
        return QSize(option.rect.width(), math.ceil(document.size().height()) + 12)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        item_option = QStyleOptionViewItem(option)
        self.initStyleOption(item_option, index)
        text = item_option.text
        item_option.text = ""
        style = (
            item_option.widget.style()
            if item_option.widget is not None
            else QApplication.style()
        )
        style.drawControl(
            QStyle.ControlElement.CE_ItemViewItem,
            item_option,
            painter,
            item_option.widget,
        )

        text_color = item_option.palette.color(
            QPalette.ColorRole.HighlightedText
            if item_option.state & QStyle.StateFlag.State_Selected
            else QPalette.ColorRole.Text
        )
        text_rect = option.rect.adjusted(10, 6, -10, -6)
        document = self._document(
            text,
            item_option.font,
            max(1, text_rect.width()),
            text_color,
        )
        painter.save()
        painter.setClipRect(text_rect)
        painter.translate(
            text_rect.left(),
            text_rect.top()
            + max(0, (text_rect.height() - document.size().height()) / 2),
        )
        document.drawContents(painter)
        painter.restore()

    @staticmethod
    def _document(
        text: str,
        font: QFont,
        width: int,
        color,
    ):
        document = QTextDocument()
        document.setDefaultFont(font)
        text_option = QTextOption()
        text_option.setWrapMode(
            QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere
        )
        document.setDefaultTextOption(text_option)
        document.setPlainText(text)
        document.setTextWidth(width)
        cursor = QTextCursor(document)
        cursor.select(QTextCursor.SelectionType.Document)
        char_format = QTextCharFormat()
        char_format.setForeground(color)
        cursor.mergeCharFormat(char_format)
        return document


class ReadinessCheckDialog(QDialog):
    _VISIBLE_CHECK_TITLES = (
        "Operating system",
        "Python runtime",
        "GUI dependency",
        "Collector inventory",
        "Project-local .NET runtime",
        "Evidence storage",
    )

    def __init__(
        self,
        parent: QWidget,
        findings: list[Any],
        refresh_callback,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("readinessCheckDialog")
        self.setWindowTitle("Readiness Check")
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setSizeGripEnabled(True)
        self._refresh_callback = refresh_callback
        self._refreshing = False
        self._closed = False
        self._findings = findings
        self._palette = getattr(parent, "_palette", LIGHT)
        self.setStyleSheet(self._dialog_stylesheet())

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 14)
        layout.setSpacing(9)
        self.heading = QLabel("Readiness Check")
        self.heading.setObjectName("readinessHeading")
        layout.addWidget(self.heading)
        self.subtitle = QLabel(
            "Review the current system environment, required tools and available acquisition readiness checks."
        )
        self.subtitle.setObjectName("readinessDescription")
        self.subtitle.setWordWrap(True)
        layout.addWidget(self.subtitle)

        self.summary = QLabel("")
        self.summary.setObjectName("readinessSummary")
        self.summary.setTextFormat(Qt.TextFormat.RichText)
        self.summary.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.summary.setAccessibleName("Readiness summary")
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)

        self.table = QTableWidget(0, 3)
        self.table.setObjectName("readinessCheckTable")
        self.table.setAccessibleName("Readiness checks")
        self.table.setHorizontalHeaderLabels(("Check", "Status", "Details"))
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setShowGrid(False)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Fixed
        )
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        self.table.horizontalHeaderItem(1).setTextAlignment(
            Qt.AlignmentFlag.AlignCenter
        )
        self.table.setWordWrap(True)
        self.table.setTextElideMode(Qt.TextElideMode.ElideNone)
        self.table.setItemDelegateForColumn(
            2,
            _ReadinessDetailsDelegate(self.table),
        )
        self.table.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.table.setVerticalScrollMode(
            QAbstractItemView.ScrollMode.ScrollPerPixel
        )
        self.table.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )
        layout.addWidget(self.table, 1)

        footer = QHBoxLayout()
        footer.setSpacing(10)
        footer.addStretch(1)
        self.check_again = QPushButton("Check again")
        self.check_again.setObjectName("btnReadinessCheckAgain")
        self.check_again.setProperty("buttonRole", "secondary")
        self.check_again.setAutoDefault(False)
        self.check_again.clicked.connect(self._check_again)
        footer.addWidget(self.check_again)
        self.close_button = QPushButton("Close")
        self.close_button.setObjectName("btnReadinessCheckClose")
        self.close_button.setProperty("buttonRole", "primary")
        self.close_button.setAutoDefault(False)
        self.close_button.clicked.connect(self.accept)
        footer.addWidget(self.close_button)
        layout.addLayout(footer)
        button_height = max(
            self.check_again.sizeHint().height(),
            self.close_button.sizeHint().height(),
        )
        self.check_again.setMinimumHeight(button_height)
        self.close_button.setMinimumHeight(button_height)
        self.setTabOrder(self.check_again, self.close_button)
        self.populate(findings)
        self.resize(960, 600)

    def _dialog_stylesheet(self) -> str:
        palette = self._palette
        return f"""
            QDialog#readinessCheckDialog {{
                background: {palette.surface};
                color: {palette.text};
                border: 1px solid {palette.border};
                border-radius: 14px;
            }}
            QLabel#readinessHeading {{
                color: {palette.text};
                font-size: 20px;
                font-weight: 700;
                padding-bottom: 1px;
            }}
            QLabel#readinessDescription {{
                color: {palette.muted};
                font-size: 12px;
            }}
            QLabel#readinessSummary {{
                background: {palette.raised};
                color: {palette.text};
                border: 1px solid {palette.border};
                border-radius: 11px;
                padding: 9px 12px;
            }}
            QTableWidget#readinessCheckTable {{
                background: {palette.surface};
                color: {palette.text};
                border: 1px solid {palette.border};
                gridline-color: {palette.border};
                border-radius: 10px;
                selection-background-color: {palette.navigation_selected};
                selection-color: {palette.text};
            }}
            QTableWidget#readinessCheckTable::item {{
                padding: 6px 10px;
                border: 0;
                border-bottom: 1px solid {palette.border};
            }}
            QTableWidget#readinessCheckTable QHeaderView::section {{
                background: {palette.raised};
                color: {palette.muted};
                border: 0;
                padding: 7px 10px;
                font-size: 12px;
                font-weight: 600;
            }}
            QLabel#readinessStatusBadge {{
                border-radius: 10px;
                padding: 3px 9px;
                font-weight: 600;
            }}
            QLabel#readinessStatusBadge[readinessState="info"] {{
                color: {palette.success};
                background: {palette.success_surface};
                border: 1px solid {palette.success_border};
            }}
            QLabel#readinessStatusBadge[readinessState="warning"] {{
                color: {palette.warning};
                background: {palette.warning_surface};
                border: 1px solid {palette.warning_border};
            }}
            QLabel#readinessStatusBadge[readinessState="error"] {{
                color: {palette.error};
                background: {palette.error_surface};
                border: 1px solid {palette.error_border};
            }}
            QLabel#readinessStatusBadge[readinessState="neutral"] {{
                color: {palette.muted};
                background: {palette.raised};
                border: 1px solid {palette.border};
            }}
        """

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        parent = self.parentWidget()
        if parent is None:
            return
        available = parent.screen().availableGeometry()
        frame_width = self.frameGeometry().width() - self.width()
        frame_height = self.frameGeometry().height() - self.height()
        width = min(960, max(1, available.width() - frame_width))
        height = min(600, max(1, available.height() - frame_height))
        self.resize(width, height)
        center = parent.frameGeometry().center()
        frame = self.frameGeometry()
        max_left = max(
            available.left(),
            available.right() - frame.width() + 1,
        )
        max_top = max(
            available.top(),
            available.bottom() - frame.height() + 1,
        )
        self.move(
            min(max(available.left(), center.x() - frame.width() // 2), max_left),
            min(max(available.top(), center.y() - frame.height() // 2), max_top),
        )
        QTimer.singleShot(0, self._resize_table_columns)

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        if hasattr(self, "table"):
            QTimer.singleShot(0, self._resize_table_columns)

    def _resize_table_columns(self) -> None:
        if not hasattr(self, "table"):
            return
        viewport_width = self.table.viewport().width()
        if viewport_width <= 0:
            return

        metrics = QFontMetrics(self.table.font())
        min_name_width = metrics.horizontalAdvance("Collector inventory") + 24
        min_status_width = metrics.horizontalAdvance("Unavailable") + 22
        min_details_width = metrics.horizontalAdvance("Details") + 24
        name_width = max(min_name_width, round(viewport_width * 0.25))
        status_width = max(min_status_width, round(viewport_width * 0.15))
        if name_width + status_width + min_details_width > viewport_width:
            remaining = max(0, viewport_width - min_details_width)
            name_width = max(
                min_name_width,
                round(remaining * 0.625),
            )
            status_width = max(0, remaining - name_width)
        details_width = max(0, viewport_width - name_width - status_width)
        self.table.setColumnWidth(0, name_width)
        self.table.setColumnWidth(1, status_width)
        self.table.setColumnWidth(2, details_width)
        self.table.resizeRowsToContents()
        min_row_height = max(50, metrics.height() + 18)
        for row in range(self.table.rowCount()):
            if self.table.rowHeight(row) < min_row_height:
                self.table.setRowHeight(row, min_row_height)

    def closeEvent(self, event: Any) -> None:
        self._closed = True
        super().closeEvent(event)

    def _check_again(self) -> None:
        if self._refreshing:
            return
        self._refreshing = True
        self.check_again.setEnabled(False)
        self.check_again.setText("Checking...")
        self.summary.setText("Overall readiness: Checking current environment and tools...")
        self.summary.setToolTip(
            "Refreshing the authoritative readiness decision from all checks."
        )
        QTimer.singleShot(0, self._perform_refresh)

    def _perform_refresh(self) -> None:
        if self._closed:
            return
        try:
            findings = self._refresh_callback()
            if not isinstance(findings, list):
                findings = list(findings)
            self.populate(findings)
        except Exception as exc:
            error_text = str(exc) or type(exc).__name__
            self.populate(
                [type("ReadinessFinding", (), {
                    "severity": "error",
                    "title": "Readiness refresh",
                    "detail": error_text,
                })()]
            )
        finally:
            self._refreshing = False
            self.check_again.setEnabled(True)
            self.check_again.setText("Check again")

    def populate(self, findings: list[Any]) -> None:
        if self._closed:
            return
        self._findings = findings
        visible_titles = set(self._VISIBLE_CHECK_TITLES)
        visible_by_title = {
            item.title: item
            for item in findings
            if item.title in visible_titles
        }
        visible_findings = [
            visible_by_title[title]
            for title in self._VISIBLE_CHECK_TITLES
            if title in visible_by_title
        ]
        passed = sum(item.severity == "info" for item in visible_findings)
        warnings = sum(
            item.severity == "warning" for item in visible_findings
        )
        failed = sum(item.severity == "error" for item in visible_findings)
        overall_failed = any(item.severity == "error" for item in findings)
        overall_warnings = any(
            item.severity == "warning" for item in findings
        )
        overall_unknown = any(
            item.severity not in {"info", "warning", "error"}
            for item in findings
        )
        if overall_failed:
            overall = "Needs attention"
        elif overall_warnings:
            overall = "Review required"
        elif findings and not overall_unknown:
            overall = "No issues found"
        else:
            overall = "Unchecked or unavailable"
        if failed:
            visible_readiness = "Failed"
            visible_color = self._palette.error
        elif warnings:
            visible_readiness = "Review required"
            visible_color = self._palette.warning
        elif (
            len(visible_findings) == len(self._VISIBLE_CHECK_TITLES)
            and all(item.severity == "info" for item in visible_findings)
        ):
            visible_readiness = "Verified"
            visible_color = self._palette.success
        else:
            visible_readiness = "Unchecked or unavailable"
            visible_color = self._palette.muted

        hidden_unresolved = [
            item
            for item in findings
            if item.title not in visible_titles
            and item.severity in {"warning", "error"}
        ]
        authoritative_tooltip = (
            f"Authoritative overall readiness (all checks): {overall}."
        )
        if hidden_unresolved:
            authoritative_tooltip += "\nAdditional backend findings:\n" + "\n".join(
                f"{item.title}: {item.detail}"
                for item in hidden_unresolved
            )
        self.summary.setToolTip(authoritative_tooltip)
        self.summary.setText(
            '<table width="100%" cellspacing="0" cellpadding="0">'
            '<tr><td colspan="4">'
            f'<span style="color:{self._palette.muted};font-size:11px;">'
            "Visible checks readiness</span><br/>"
            f'<span style="color:{visible_color};font-size:16px;'
            f'font-weight:700;">{html.escape(visible_readiness)}</span>'
            "</td></tr>"
            '<tr><td colspan="4" style="padding-top:6px;">'
            f'<span style="color:{self._palette.muted};font-size:11px;">'
            "Visible checks</span></td></tr>"
            "<tr>"
            f'<td width="25%" style="padding-top:3px;color:{self._palette.navigation_text};">'
            f"Total checks: <b>{len(visible_findings)}</b></td>"
            f'<td width="25%" style="padding-top:3px;color:{self._palette.success};">'
            f"Passed: <b>{passed}</b></td>"
            f'<td width="25%" style="padding-top:3px;color:{self._palette.warning};">'
            f"Warnings: <b>{warnings}</b></td>"
            f'<td width="25%" style="padding-top:3px;color:{self._palette.error};">'
            f"Failed: <b>{failed}</b></td>"
            "</tr></table>"
        )

        self.table.clearContents()
        self.table.setRowCount(len(visible_findings))
        for row, finding in enumerate(visible_findings):
            name_item = QTableWidgetItem(finding.title)
            name_item.setToolTip(finding.detail)
            name_font = QFont(self.table.font())
            name_font.setWeight(QFont.Weight.Medium)
            name_item.setFont(name_font)
            name_item.setTextAlignment(
                Qt.AlignmentFlag.AlignLeft
                | Qt.AlignmentFlag.AlignVCenter
            )
            status_text = {
                "info": "Verified",
                "warning": "Review",
                "error": "Unavailable",
            }.get(finding.severity, "Unchecked")
            status_item = QTableWidgetItem("")
            status_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            detail_item = QTableWidgetItem(finding.detail)
            detail_item.setToolTip(finding.detail)
            detail_item.setTextAlignment(
                Qt.AlignmentFlag.AlignLeft
                | Qt.AlignmentFlag.AlignVCenter
            )
            self.table.setItem(row, 0, name_item)
            self.table.setItem(row, 1, status_item)
            self.table.setItem(row, 2, detail_item)
            status_cell = QWidget(self.table)
            status_layout = QHBoxLayout(status_cell)
            status_layout.setContentsMargins(0, 0, 0, 0)
            status_layout.addStretch(1)
            badge = QLabel(status_text)
            badge.setObjectName("readinessStatusBadge")
            badge.setProperty(
                "readinessState",
                finding.severity
                if finding.severity in {"info", "warning", "error"}
                else "neutral",
            )
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge.setSizePolicy(
                QSizePolicy.Policy.Fixed,
                QSizePolicy.Policy.Fixed,
            )
            badge.setAccessibleName(status_text)
            status_layout.addWidget(badge)
            status_layout.addStretch(1)
            self.table.setCellWidget(row, 1, status_cell)
        self._resize_table_columns()
