from __future__ import annotations

import json
import html
import logging
import os
import re
import sqlite3
import stat
import unicodedata
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import psutil
from PySide6.QtCore import (
    QEvent,
    QProcess,
    QProcessEnvironment,
    QPropertyAnimation,
    QPoint,
    QRect,
    QSize,
    QTimer,
    Qt,
    QUrl,
)
from PySide6.QtGui import (
    QDesktopServices,
    QIcon,
    QFont,
    QKeySequence,
    QPainter,
    QPixmap,
    QShortcut,
    QTextCursor,
    QTextOption,
    QTransform,
)
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QApplication,
    QBoxLayout,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)
from GUI.services.acquisition import AcquisitionPlan, AcquisitionService, PlannedBlock
from GUI.services.core import (
    Artifact,
    ArtifactRegistry,
    AuditService,
    CaseRecord,
    CaseService,
    Database,
    PreferenceService,
    ServiceError,
    StorageService,
)
from GUI.services.case_details import load_case_details
from GUI.services.outputs import OutputDiscoveryService, OutputFile
from GUI.services.prerequisites import PrerequisiteService
from GUI.services.prerequisite_inputs import (
    PrerequisiteInputError,
    validate_a08_exports,
    validate_a09_exports,
    write_prerequisite_context,
)
from GUI.services.readiness import ReadinessService
from GUI.services.elevated_collector import ElevationError, is_windows_administrator
from GUI.services.json_v2 import build_output_filename
from GUI.services.gui_acquisition import (
    ArtifactDestination,
    GuiCollectorAdapter,
    GuiRunStore,
    RunLayout,
    artifact_result_folder_name,
    build_run_layout,
    finalize_new_case_layout,
    sanitize_windows_component,
)
from GUI.services.prerequisite_publication import (
    PrerequisitePublicationError,
    publish_verified_prerequisite_copy,
)
from GUI.ui.components import RecordDetailsPanel, ResourceChart, StatusBadge, StatusDelegate
from GUI.ui.studio_pages import StudioPages, OutcomeDonut
from GUI.ui.inspection import FileInspection, OutputReader
from GUI.ui.case_details_dialog import CaseDetailsDialog
from GUI.ui.design_tokens import (
    DARK,
    GRAPHITE,
    SAMPLE_HISTORY,
    Palette,
    apply_theme,
    color_for,
)
from GUI.ui.help_dialogs import (
    CustosUseGuideDialog,
    PrerequisitePolicyDialog,
    ReadinessCheckDialog,
)
from GUI.ui.icons import svg_icon
from GUI.ui.prerequisite_dialog import PrerequisiteReviewDialog
from GUI.ui.presentation import format_decimal_size, readable_run_references
from GUI.ui.studio_widgets import OutputTreeItem


_OUTPUT_ROW_KIND_ROLE = Qt.ItemDataRole.UserRole
_OUTPUT_ROW_KEY_ROLE = Qt.ItemDataRole.UserRole + 1


class CaseDialog(QDialog):
    def __init__(
        self,
        parent: QWidget,
        case: CaseRecord | None = None,
        storage_parent: Path | None = None,
        palette: Palette | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Edit Case" if case else "Create Case")
        self.setMinimumWidth(500)
        self.resize(min(620, parent.width() - 32), 460)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(14)
        heading = QLabel("Edit case" if case else "Create case")
        heading.setObjectName("title")
        layout.addWidget(heading)
        form = QFormLayout()
        form.setVerticalSpacing(12)
        self.name = QLineEdit(case.name if case else "")
        self.name.setObjectName("editDialogCaseName")
        self.reference = QLineEdit(case.reference if case else "")
        self.reference.setObjectName("editDialogCaseReference")
        self.examiner = QLineEdit(case.examiner if case else os.environ.get("USERNAME", ""))
        self.examiner.setObjectName("editDialogCaseExaminer")
        self.description = QPlainTextEdit(case.description if case else "")
        self.description.setPlaceholderText("Investigation notes (optional)")
        self.description.setMinimumHeight(78)
        self.description.setMaximumHeight(130)
        form.addRow("Case name", self.name)
        form.addRow("Case reference", self.reference)
        form.addRow("Examiner", self.examiner)
        form.addRow("Description", self.description)
        layout.addLayout(form)
        self.storage_parent_edit = QLineEdit(str(storage_parent or (case.storage_path.parent if case else "")))
        self.storage_parent_edit.setReadOnly(True)
        self.storage_parent_edit.setObjectName("editDialogStorageParent")
        self.browse_storage = QPushButton("Browse…")
        self.browse_storage.setIcon(
            svg_icon("folder", palette.secondary, 18) if palette else svg_icon("folder")
        )
        self.browse_storage.setProperty("buttonRole", "secondary")
        self.browse_storage.setEnabled(case is None)
        storage_row = QHBoxLayout()
        storage_row.addWidget(self.storage_parent_edit, 1)
        storage_row.addWidget(self.browse_storage)
        storage_container = QWidget()
        storage_container.setLayout(storage_row)
        form.addRow("Evidence destination", storage_container)
        self.storage_preview = QLabel()
        self.storage_preview.setObjectName("secondaryText")
        self.storage_preview.setTextFormat(Qt.PlainText)
        self.storage_preview.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
        self.storage_preview.setWordWrap(True)
        self.storage_preview.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.storage_preview.setMaximumHeight(70)
        form.addRow("Destination preview", self.storage_preview)
        self._update_destination_preview(case)
        self.validation_message = QLabel("")
        self.validation_message.setObjectName("secondaryText")
        self.validation_message.setWordWrap(True)
        layout.addWidget(self.validation_message)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Save).setText("Save case")
        buttons.button(QDialogButtonBox.StandardButton.Save).setProperty("buttonRole", "primary")
        buttons.accepted.connect(self._validate_and_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.browse_storage.clicked.connect(self._choose_storage_parent)
        self.storage_parent_edit.textChanged.connect(lambda: self._update_destination_preview(case))

    def _update_destination_preview(self, case: CaseRecord | None) -> None:
        if case is not None:
            self.storage_preview.setText(str(case.storage_path))
        else:
            self.storage_preview.setText(
                f"{self.storage_parent_edit.text()}\\<new case folder>"
                if self.storage_parent_edit.text()
                else "Choose a destination to preview the new case folder."
            )

        self.storage_preview.setToolTip(self.storage_preview.text())

    def _choose_storage_parent(self) -> None:
        selected = QFileDialog.getExistingDirectory(
            self,
            "Choose evidence destination",
            self.storage_parent_edit.text(),
        )
        if selected:
            self.storage_parent_edit.setText(selected)

    def _validate_and_accept(self) -> None:
        fields = (
            (self.name, "Case name", 160),
            (self.reference, "Case reference", 80),
            (self.examiner, "Examiner", 120),
        )
        for field, label, maximum in fields:
            if not field.text().strip():
                self.validation_message.setText(f"{label} is required.")
                field.setFocus()
                return
            if len(field.text().strip()) > maximum:
                self.validation_message.setText(f"{label} must be {maximum} characters or fewer.")
                field.setFocus()
                return
        if len(self.description.toPlainText()) > 4000:
            self.validation_message.setText("Description must be 4000 characters or fewer.")
            self.description.setFocus()
            return
        if not self.storage_parent_edit.text().strip():
            self.validation_message.setText("Choose an evidence destination.")
            self.browse_storage.setFocus()
            return
        self.accept()

    @property
    def storage_parent(self) -> Path:
        return Path(self.storage_parent_edit.text())


class CaseSelectionDialog(QDialog):
    def __init__(
        self,
        parent: QWidget,
        cases: list[CaseRecord],
        active_case_id: str | None,
        open_case: Callable[[str], bool],
        palette: Palette,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("caseSelectionDialog")
        self.setWindowTitle("Choose a case")
        self.setModal(True)
        self._cases = cases
        self._open_case = open_case
        self._items: list[QListWidgetItem] = []

        screen = parent.screen() or QApplication.primaryScreen()
        available = screen.availableGeometry() if screen else QRect(0, 0, 660, 520)
        width = max(1, min(660, available.width() - 40))
        height = max(1, min(520, available.height() - 40))
        self.resize(width, height)
        centered = QRect(0, 0, width, height)
        centered.moveCenter(parent.frameGeometry().center())
        centered.moveLeft(max(available.left(), min(centered.left(), available.right() - width + 1)))
        centered.moveTop(max(available.top(), min(centered.top(), available.bottom() - height + 1)))
        self.move(centered.topLeft())

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        heading = QLabel("Choose a case")
        heading.setObjectName("title")
        description = QLabel("Select an existing case to open its investigation workspace.")
        description.setObjectName("secondaryText")
        description.setWordWrap(True)
        layout.addWidget(heading)
        layout.addWidget(description)

        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("editCaseSelectionSearch")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setPlaceholderText("Search cases by name, reference or examiner...")
        self.search_edit.setAccessibleName("Search cases by name, reference or examiner")
        layout.addWidget(self.search_edit)

        self.case_list = QListWidget()
        self.case_list.setObjectName("caseSelectionList")
        self.case_list.setAccessibleName("Available cases")
        self.case_list.setSelectionMode(QListWidget.SelectionMode.SingleSelection)
        self.case_list.setUniformItemSizes(True)
        self.case_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        for case in cases:
            updated = self._updated_date(case.updated_at)
            active = "  ·  Currently active" if case.case_id == active_case_id else ""
            examiner = case.examiner or "Examiner not recorded"
            text = (
                f"{case.reference}  /  {case.name}\n"
                f"{examiner}  ·  {case.status.title()}  ·  Updated {updated}{active}"
            )
            item = QListWidgetItem(svg_icon("folder", palette.accent, 18), text)
            item.setData(Qt.ItemDataRole.UserRole, case.case_id)
            item.setToolTip(
                f"{case.reference} · {case.name}\n"
                f"Examiner: {examiner}\nStatus: {case.status.title()}\n"
                f"Last updated: {case.updated_at}\n{case.storage_path}"
            )
            item.setSizeHint(QSize(0, 62))
            self.case_list.addItem(item)
            self._items.append(item)
        layout.addWidget(self.case_list, 1)

        self.empty_result = QLabel("No cases match your search.")
        self.empty_result.setObjectName("secondaryText")
        self.empty_result.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_result.hide()
        layout.addWidget(self.empty_result)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.setObjectName("btnCaseSelectionCancel")
        cancel.setProperty("buttonRole", "secondary")
        self.open_button = QPushButton("Open case")
        self.open_button.setObjectName("btnCaseSelectionOpen")
        self.open_button.setProperty("buttonRole", "primary")
        self.open_button.setDefault(True)
        self.open_button.setEnabled(False)
        buttons.addWidget(cancel)
        buttons.addWidget(self.open_button)
        layout.addLayout(buttons)

        self.search_edit.textChanged.connect(self._filter_cases)
        self.case_list.currentRowChanged.connect(self._update_open_button)
        self.search_edit.returnPressed.connect(self._confirm_selection)
        self.open_button.clicked.connect(self._confirm_selection)
        cancel.clicked.connect(self.reject)
        self.search_edit.installEventFilter(self)
        self.case_list.installEventFilter(self)

        active_row = next(
            (index for index, case in enumerate(cases) if case.case_id == active_case_id),
            -1,
        )
        if active_row >= 0:
            self.case_list.setCurrentRow(active_row)

    @staticmethod
    def _updated_date(value: str) -> str:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%b %d, %Y")
        except (TypeError, ValueError):
            return value[:10] or "Not recorded"

    def _filter_cases(self, query: str) -> None:
        needle = query.strip().casefold()
        visible = []
        for item, case in zip(self._items, self._cases):
            matches = not needle or needle in " ".join(
                (case.name, case.reference, case.examiner)
            ).casefold()
            item.setHidden(not matches)
            if matches:
                visible.append(item)
        self.empty_result.setVisible(not visible)
        current = self.case_list.currentItem()
        if current is None or current.isHidden():
            self.case_list.setCurrentItem(visible[0] if visible else None)
        self._update_open_button()

    def _update_open_button(self, *_args: Any) -> None:
        item = self.case_list.currentItem()
        self.open_button.setEnabled(item is not None and not item.isHidden())

    def _confirm_selection(self) -> None:
        item = self.case_list.currentItem()
        if item is None or item.isHidden():
            return
        case_id = str(item.data(Qt.ItemDataRole.UserRole))
        if self._open_case(case_id):
            self.accept()

    def _move_selection(self, step: int) -> None:
        visible_rows = [
            row for row in range(self.case_list.count())
            if not self.case_list.item(row).isHidden()
        ]
        if not visible_rows:
            return
        current = self.case_list.currentRow()
        if current not in visible_rows:
            row = visible_rows[0] if step > 0 else visible_rows[-1]
        else:
            index = visible_rows.index(current)
            row = visible_rows[max(0, min(len(visible_rows) - 1, index + step))]
        self.case_list.setCurrentRow(row)
        self.case_list.setFocus()

    def eventFilter(self, watched: QWidget, event: QEvent) -> bool:
        if event.type() == QEvent.Type.KeyPress:
            if watched is self.search_edit and event.key() in (Qt.Key.Key_Up, Qt.Key.Key_Down):
                self._move_selection(-1 if event.key() == Qt.Key.Key_Up else 1)
                return True
            if event.key() == Qt.Key.Key_Escape:
                self.reject()
                return True
            if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self._confirm_selection()
                return True
        return super().eventFilter(watched, event)


class AcquisitionPlanDialog(QDialog):
    def __init__(
        self,
        parent: QWidget,
        title: str,
        summary: str,
        details: str,
        confirmation: bool,
        confirmation_action: tuple[str, str] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setSizeGripEnabled(True)
        self.requested_action = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)
        heading = QLabel("Review acquisition")
        heading.setObjectName("title")
        layout.addWidget(heading)

        self.details_text = QTextBrowser()
        self.details_text.setReadOnly(True)
        self.details_text.setOpenExternalLinks(False)
        self.details_text.setLineWrapMode(QTextBrowser.LineWrapMode.WidgetWidth)
        self.details_text.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.details_text.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.details_text.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        content = details if details.lstrip().startswith("<") else (
            f"<p>{html.escape(details).replace(chr(10), '<br>')}</p>"
        )
        summary_content = f"<p>{html.escape(summary)}</p>" if summary else ""
        self.details_text.setHtml(f"{summary_content}{content}")
        layout.addWidget(self.details_text, 1)

        buttons = (
            QDialogButtonBox(
                QDialogButtonBox.StandardButton.Yes | QDialogButtonBox.StandardButton.No
            )
            if confirmation
            else QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        )
        buttons.accepted.connect(self._accept_buttons)
        buttons.rejected.connect(self.reject)
        if confirmation:
            yes_button = buttons.button(QDialogButtonBox.StandardButton.Yes)
            no_button = buttons.button(QDialogButtonBox.StandardButton.No)
            yes_button.setAutoDefault(False)
            no_button.setAutoDefault(False)
            no_button.setDefault(True)
            no_button.setText("Back")
            yes_button.setText(
                confirmation_action[0]
                if confirmation_action is not None
                else "Confirm destination"
            )
            self._set_button_role(
                yes_button,
                "primary" if confirmation_action is not None else "secondary",
            )
            self._set_button_role(no_button, "secondary")
        else:
            keep_button = buttons.button(QDialogButtonBox.StandardButton.Ok)
            keep_button.setText("Keep plan")
            self._set_button_role(keep_button, "secondary")
            back = buttons.addButton("Back", QDialogButtonBox.RejectRole)
            back.setDefault(True)
            self._set_button_role(back, "secondary")
        self.confirmation_action = confirmation_action
        layout.addWidget(buttons)
        self.button_box = buttons

    def _accept_buttons(self) -> None:
        if self.confirmation_action is not None:
            self.requested_action = self.confirmation_action[1]
        self.accept()

    @staticmethod
    def _set_button_role(button: QPushButton, role: str) -> None:
        button.setProperty("buttonRole", role)
        button.style().unpolish(button)
        button.style().polish(button)
        button.update()

    def offer_action(self, caption, key, *, hide_keep_plan=False):
        action = self.button_box.addButton(caption, QDialogButtonBox.ActionRole)
        action.setAutoDefault(False)
        action.setDefault(False)
        self._set_button_role(action, "primary")
        if hide_keep_plan:
            keep_button = self.button_box.button(QDialogButtonBox.StandardButton.Ok)
            if keep_button is not None:
                keep_button.hide()

        def request():
            self.requested_action = key
            self.accept()

        action.clicked.connect(request)

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        parent = self.parentWidget()
        screen = parent.screen() if parent is not None else QApplication.primaryScreen()
        if screen is None:
            return

        available = screen.availableGeometry()
        self.setMaximumSize(available.size())
        self.resize(min(680, available.width()), min(480, available.height()))
        frame_width = max(0, self.frameGeometry().width() - self.width())
        frame_height = max(0, self.frameGeometry().height() - self.height())
        max_width = max(1, available.width() - frame_width)
        max_height = max(1, available.height() - frame_height)
        width = min(680, max_width)
        height = min(480, max_height)
        self.setMaximumSize(max_width, max_height)
        self.setMinimumSize(min(480, width), min(320, height))
        self.resize(width, height)

        center = parent.frameGeometry().center() if parent is not None else available.center()
        frame = self.frameGeometry()
        x = min(
            max(center.x() - frame.width() // 2, available.left()),
            available.right() - frame.width() + 1,
        )
        y = min(
            max(center.y() - frame.height() // 2, available.top()),
            available.bottom() - frame.height() + 1,
        )
        self.move(x, y)

    def moveEvent(self, event: Any) -> None:
        super().moveEvent(event)
        if not self.isVisible():
            return
        parent = self.parentWidget()
        screen = parent.screen() if parent is not None else QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        frame = self.frameGeometry()
        x = min(max(frame.left(), available.left()), available.right() - frame.width() + 1)
        y = min(max(frame.top(), available.top()), available.bottom() - frame.height() + 1)
        if (x, y) != (frame.left(), frame.top()):
            self.move(x, y)


class MainWindow(StudioPages, QMainWindow):
    THEME_CYCLE = ("light", "dark", "ember_glass")
    NAV_GROUPS = (
        ("WORKSPACE", (("navDashboard", "Dashboard", "dashboard", "dashboard"), ("navCases", "Cases", "cases", "folder"))),
        (
            "ACQUISITION",
            (
                ("navAcquisition", "Acquisition", "acquisition", "download"),
                ("navCollectionMonitor", "Collection Monitor", "monitor", "activity"),
            ),
        ),
        (
            "EVIDENCE",
            (("navCollectedArtifacts", "Collected Artifacts", "outputs", "layers"), ("navArtifactCatalogue", "Artifact Catalogue", "catalogue", "book")),
        ),
        (
            "RECORDS",
            (("navAcquisitionHistory", "Acquisition History", "history", "history"), ("navAuditLogs", "Audit Logs", "audit", "audit")),
        ),
        ("", (("navSettings", "Settings", "settings", "settings"), ("navHelp", "Help", "help", "help"), ("navAbout", "About", "about", "info"))),
    )
    FUTURE_MODULES: tuple[tuple[str, str], ...] = ()
    PAGE_TITLES = {
        "dashboard": "Dashboard",
        "cases": "Cases",
        "acquisition": "Acquisition",
        "catalogue": "Artifact Catalogue",
        "monitor": "Collection Monitor",
        "outputs": "Collected Artifacts",
        "history": "Acquisition History",
        "audit": "Audit Logs",
        "settings": "Settings",
        "help": "Help",
        "about": "About",
    }
    CATEGORIES: dict[str, set[str]] = {
        "Memory": {"A01"},
        "Network": {"A03", "A04", "A05", "A21", "A29", "A51", "A52", "A68", "A86"},
        "Registry": {
            "A08", "A10", "A12", "A15", "A19", "A32", "A33", "A34", "A35", "A36",
            "A43", "A49", "A50", "A55", "A56", "A73",
        },
        "Logs": {"A09", "A26", "A87", "A93"},
        "System": {"A02", "A06", "A07", "A20", "A22", "A23", "A25", "A30", "A39", "A40", "A41", "A42", "A54", "A84"},
        "User Activity": {"A11", "A13", "A14", "A18", "A27", "A28"},
    }

    def __init__(
        self,
        project_root: Path,
        database: Database,
        registry: ArtifactRegistry,
        case_service: CaseService,
        audit: AuditService,
        preferences: PreferenceService,
        acquisition: AcquisitionService,
        output_discovery: OutputDiscoveryService,
        readiness: ReadinessService,
    ) -> None:
        super().__init__()
        self.project_root = project_root.resolve()
        self.database = database
        self.registry = registry
        self.case_service = case_service
        self.audit = audit
        self.preferences = preferences
        self.acquisition = acquisition
        self.prerequisite_service: PrerequisiteService = acquisition.prerequisite_service
        self.prerequisite_service.set_project_root(self.project_root)
        self.output_discovery = output_discovery
        self.readiness = readiness
        self.readiness.prerequisite_service = self.prerequisite_service
        self.collector_adapter = GuiCollectorAdapter(self.project_root)
        self.run_store = GuiRunStore(database, audit, registry)
        self.active_case: CaseRecord | None = None
        self.active_run_id: str | None = None
        self.active_run_path: Path | None = None
        self._run_plan: AcquisitionPlan | None = None
        self._run_destinations: dict[str, ArtifactDestination] = {}
        self._run_prerequisite_inputs: dict[str, dict[str, Path]] = {}
        self.current_process: QProcess | None = None
        self.run_queue: list[str] = []
        self.run_logs: dict[str, str] = {}
        self.run_stdout: dict[str, str] = {}
        self.run_stderr: dict[str, str] = {}
        self._diagnostics_run_id: str | None = None
        self._reviewed_plan: AcquisitionPlan | None = None
        self._reviewed_layout: RunLayout | None = None
        self._reviewed_signature: tuple[Any, ...] | None = None
        self._reviewed_check_context: tuple[Any, ...] | None = None
        self._reviewed_storage_confirmed = False
        self._pending_prerequisite_layout: RunLayout | None = None
        self._pending_prerequisite_signature: tuple[Any, ...] | None = None
        self._prerequisite_job_active = False
        self._prerequisite_queue: list[str] = []
        self._prerequisite_links: tuple[Any, ...] = ()
        self._prerequisite_results: dict[str, dict[str, Any]] = {}
        self._prerequisite_failures: dict[str, str] = {}
        self._prerequisite_cancel_requested = False
        self._prerequisite_cancel_current = False
        self._prerequisite_process_handled = False
        self._prerequisite_process: QProcess | None = None
        self._validated_prerequisite_inputs: dict[str, dict[str, Path]] = {}
        self._prerequisite_run_id: str | None = None
        self._prerequisite_run_signature: tuple[Any, ...] | None = None
        self._prerequisite_failure_summary = ""
        self._prerequisite_completion_prompt_shown = False
        self.run_cancelled = False
        self.cancel_current = False
        self.a09_confirmed = False
        self._process_handled = False
        self._output_files: list[OutputFile] = []
        self._output_groups: dict[tuple[str, str], list[OutputFile]] = {}
        self._output_group_children: dict[tuple[str, str], list[OutputFile]] = {}
        self._integrity_report_cache: dict[
            tuple[str, str, str, str],
            tuple[tuple[str, int, int, int, int], dict[str, Any]],
        ] = {}
        self._output_lookup: dict[str, OutputFile] = {}
        self._output_run_references: dict[str, str] = {}
        self._history_run_references: dict[str, str] = {}
        self._activity_run_references: dict[str, str] = {}
        self._case_summary_cache: dict[str, tuple[tuple[Any, ...], dict[str, Any]]] = {}
        self._output_context_pinned = False
        self._monitor_run_id: str | None = None
        self._monitor_rows: list[Any] = []
        self._monitor_started_at: datetime | None = None
        self._monitor_completed_at: datetime | None = None
        self._run_started_monotonic: float | None = None
        self._diagnostic_lines: deque[str] = deque(maxlen=1000)
        self._resource_samples: dict[str, deque[tuple[datetime, float]]] = {
            "cpu": deque(maxlen=SAMPLE_HISTORY),
            "memory": deque(maxlen=SAMPLE_HISTORY),
            "disk": deque(maxlen=SAMPLE_HISTORY),
        }
        self._resource_sample_count = 0
        self._sampled_destination: str | None = None
        self._readiness_status = "Not checked"
        self._artifact_check_context: tuple[Any, ...] | None = None
        self._artifact_check_status = {
            artifact.artifact_id: "Not checked" for artifact in self.registry.artifacts
        }
        self._reviewed_artifact_ids: set[str] = set()
        self._artifact_check_details = {
            artifact.artifact_id: "No completed check for the current acquisition context."
            for artifact in self.registry.artifacts
        }
        self._artifact_table_rows = {
            artifact.artifact_id: row for row, artifact in enumerate(self.registry.artifacts)
        }
        self._monitor_run_active = False
        self._sidebar_collapsed = False
        self._compact_width = False
        self._palette: Palette
        self._build_shell()
        self._connect_actions()
        self._install_shortcuts()
        self._profile_changed(self.profile_combo.currentText())
        self._apply_theme()
        self._refresh_settings_readiness()
        self._load_preferences()
        self._refresh_case_selector()
        self._history_loaded = False
        self.navigate("dashboard")
        psutil.cpu_percent(interval=None)


    @staticmethod
    def _set_table_item(
        table: QTableWidget,
        row: int,
        column: int,
        text: str,
        identity: str | None = None,
        tooltip: str = "",
    ) -> QTableWidgetItem:
        item = QTableWidgetItem(text)
        if identity is not None:
            item.setData(Qt.ItemDataRole.UserRole, identity)
        if tooltip:
            item.setToolTip(tooltip)
        table.setItem(row, column, item)
        return item

    def _artifact_category(self, artifact_id: str) -> str:
        return next((name for name, ids in self.CATEGORIES.items() if artifact_id in ids), "Other")

    def _artifact_presentation(self, artifact_id: str) -> tuple[str, str, str]:
        return self.prerequisite_service.presentation(artifact_id)

    def _artifact_check_tooltip(self, artifact_id: str) -> str:
        details = [self._artifact_check_details[artifact_id]]
        artifact = self.registry.by_id[artifact_id]
        if artifact.prerequisites:
            route_detail = self.prerequisite_service.blocker_reason(artifact_id)
            if route_detail.startswith("Integration unavailable: "):
                route_detail = route_detail.removeprefix("Integration unavailable: ")
            details.append(route_detail)
        elif artifact.readiness_status == "blocked":
            details.extend(filter(None, (artifact.readiness_reason, *artifact.blockers)))
        return "\n\n".join(dict.fromkeys(details))

    def _artifact_check_context_signature(self, plan: AcquisitionPlan) -> tuple[Any, ...]:
        assessment = self.prerequisite_service.assess(plan.selected_ids)
        relevant_ids = tuple(dict.fromkeys((*plan.selected_ids, *assessment.required_ids)))
        prerequisite_state = tuple(
            (
                artifact_id,
                self.registry.by_id[artifact_id].readiness_status,
                self.registry.by_id[artifact_id].readiness_reason,
                self.registry.by_id[artifact_id].blockers,
                self.registry.by_id[artifact_id].prerequisites,
            )
            for artifact_id in relevant_ids
        )
        input_state = []
        for dependent_id, inputs in sorted(self._current_prerequisite_inputs().items()):
            for prerequisite_id, path in sorted(inputs.items()):
                try:
                    metadata = path.stat()
                    state = (metadata.st_size, metadata.st_mtime_ns)
                except OSError:
                    state = None
                input_state.append(
                    (dependent_id, prerequisite_id, str(path), state)
                )
        case = self.active_case
        return (
            plan.profile,
            plan.selected_ids,
            case.case_id if case is not None else None,
            case.status if case is not None else None,
            str(case.storage_path.resolve()) if case is not None else None,
            str(self._storage_parent().expanduser().resolve()),
            os.environ.get("COMPUTERNAME", ""),
            os.environ.get("CUSTOS_SOURCE_COMPUTER", ""),
            os.environ.get(
                "CUSTOS_USERPROFILE",
                os.environ.get("USERPROFILE", ""),
            ),
            os.environ.get("CUSTOS_USER_SID", ""),
            tuple(
                (link.dependent_id, link.prerequisite_id)
                for link in assessment.links
            ),
            prerequisite_state,
            self._prerequisite_run_id,
            tuple(input_state),
        )

    def _sync_artifact_check_context(self, plan: AcquisitionPlan | None = None) -> None:
        try:
            current_plan = plan or self._current_plan()
            context = self._artifact_check_context_signature(current_plan)
        except (ServiceError, OSError) as exc:
            context = ("unavailable", str(exc))
        if context == self._artifact_check_context:
            return
        self._artifact_check_context = context
        for artifact_id in self._artifact_check_status:
            self._artifact_check_status[artifact_id] = "Not checked"
            self._artifact_check_details[artifact_id] = (
                "No completed check for the current acquisition context."
            )
        self._refresh_artifact_check_display()

    def _refresh_artifact_check_display(self) -> None:
        for code in self._artifact_table_rows:
            self._display_artifact_status(code)
        self._show_catalogue_details()

    def _catalogue_review_status(self, code: str) -> tuple[str, str]:
        artifact = self.registry.by_id[code]
        if self._artifact_check_status[code] == "Checking…":
            return "Checking…", "warning"
        if artifact.readiness_status == "blocked" and not artifact.prerequisites:
            return "Unavailable", "error"
        pending = bool(artifact.prerequisites) and not self._validated_prerequisite_inputs.get(code)
        reviewed = code in self._reviewed_artifact_ids
        if pending:
            return ("Checked / Pending", "warning") if reviewed else ("Pending", "warning")
        return ("Checked", "info") if reviewed else ("Unchecked", "plain")

    def _display_artifact_status(self, code):
        artifact = self.registry.by_id[code]
        status = self._artifact_check_status[code]
        reviewed = code in self._reviewed_artifact_ids
        pending = bool(artifact.prerequisites) and not self._validated_prerequisite_inputs.get(code)
        blocked = artifact.readiness_status == "blocked" and not artifact.prerequisites
        for table in (self.artifact_table, self.catalogue_table):
            badge = table.cellWidget(self._artifact_table_rows[code], 3)
            if table is self.catalogue_table:
                caption, tone = self._catalogue_review_status(code)
            else:
                if status == "Checking…":
                    caption, tone = status, "warning"
                elif blocked:
                    caption, tone = "Unavailable", "error"
                elif pending:
                    caption, tone = ("Checked / Pending" if status == "Checked" else "Pending"), "warning"
                elif status == "Checked":
                    caption, tone = "Checked", "info"
                else:
                    caption, tone = "Eligible", "ready"
            badge.setProperty("checkStatus", status)
            badge.set_status(caption, tone)
            if table is self.catalogue_table:
                review_note = (
                    "Checked indicates the artifact information was reviewed; "
                    "it does not certify technical validation or collection eligibility."
                )
                tip = (
                    f"{'Reviewed' if reviewed else 'Not reviewed'} · {review_note}\n\n"
                    f"{self._artifact_check_tooltip(code)}"
                )
            else:
                tip = f"{status} · {self._artifact_check_tooltip(code)}"
            badge.setToolTip(tip)
            table.item(self._artifact_table_rows[code], 1).setToolTip(f"{artifact.name}\n{tip}")

    def _mark_artifact_reviewed(self, artifact_id: str) -> None:
        self._reviewed_artifact_ids.add(artifact_id)
        self._display_artifact_status(artifact_id)

    def _set_artifact_check_status(
        self,
        artifact_id: str,
        status: str,
        detail: str,
    ) -> None:
        self._artifact_check_status[artifact_id] = status
        self._artifact_check_details[artifact_id] = detail
        self._display_artifact_status(artifact_id)
        if hasattr(self, "catalogue_table"):
            item = self.catalogue_table.item(self.catalogue_table.currentRow(), 0)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == artifact_id:
                self._show_catalogue_details()

    @staticmethod
    def _local_timestamp(value: str) -> tuple[str, str]:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return value, value
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        utc_text = parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        return utc_text, value

    @staticmethod
    def _pakistan_timestamp(value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return value
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone(timedelta(hours=5))).strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _human_size(size: int) -> str:
        return format_decimal_size(size)

    @staticmethod
    def _local_file_timestamp(value: float) -> tuple[str, str]:
        if not value:
            return "Unavailable", "No file timestamp recorded"
        try:
            parsed = datetime.fromtimestamp(value, timezone.utc).astimezone()
        except (ValueError, OverflowError, OSError):
            return "Unavailable", f"Stored file timestamp: {value}"
        return parsed.strftime("%b %d, %Y · %I:%M %p %Z"), f"Unix timestamp: {value:.3f}"


    def _connect_actions(self) -> None:
        self.command_button.clicked.connect(self.open_command_palette)
        self.readiness_button.clicked.connect(self.show_readiness)
        self.collapse_button.clicked.connect(self.toggle_sidebar)
        self.theme_button.clicked.connect(self.toggle_theme)
        self.settings_theme_button.clicked.connect(self.toggle_theme)
        self.case_select_button.clicked.connect(self._open_case_selector)
        self.findChild(QPushButton, "btnCreateCase").clicked.connect(self.create_case)
        self.findChild(QPushButton, "btnCaseCreate").clicked.connect(self.create_case)

        self.dashboard_open_case_button.clicked.connect(lambda: self.navigate("cases"))
        self.dashboard_cases_empty.findChild(QPushButton, "btnDashboardCreateEmptyCase").clicked.connect(self.create_case)
        self.dashboard_run_link.clicked.connect(lambda: self.navigate("monitor"))
        self.findChild(QPushButton, "btnDashboardViewCases").clicked.connect(lambda: self.navigate("cases"))
        self.findChild(QPushButton, "btnDashboardRunHistory").clicked.connect(lambda: self.navigate("history"))
        self.findChild(QPushButton, "btnDashboardPlanAcquisition").clicked.connect(lambda: self.navigate("acquisition"))
        self.findChild(QPushButton, "btnCaseOpen").clicked.connect(self.open_selected_case)
        for button in self.findChildren(QPushButton, "btnStartAcquisition"):
            button.clicked.connect(self.start_acquisition)
        self.findChild(QPushButton, "btnRefreshDashboard").clicked.connect(self.refresh_all)
        self.case_search.textChanged.connect(self.refresh_cases)
        self.case_status_filter.currentTextChanged.connect(self.refresh_cases)
        self.findChild(QPushButton, "btnCaseEdit").clicked.connect(self.edit_selected_case)
        self.findChild(QPushButton, "btnCaseClose").clicked.connect(lambda: self.set_case_closed(True))
        self.findChild(QPushButton, "btnCaseReopen").clicked.connect(lambda: self.set_case_closed(False))
        self.findChild(QPushButton, "btnCaseHistory").clicked.connect(self.open_case_history)
        self.case_table.itemSelectionChanged.connect(self._update_case_buttons)
        self.recent_cases.itemDoubleClicked.connect(self._show_recent_case_details)
        self.profile_combo.currentTextChanged.connect(self._profile_changed)
        self.artifact_search.textChanged.connect(self._filter_artifacts)
        self.category_combo.currentTextChanged.connect(self._filter_artifacts)
        self.readiness_filter.currentTextChanged.connect(self._filter_artifacts)
        self.findChild(QPushButton, "btnSelectAll").clicked.connect(self.select_all_artifacts)
        self.findChild(QPushButton, "btnClearSelection").clicked.connect(self.clear_artifacts)
        self.findChild(QPushButton, "btnClearArtifactFilters").clicked.connect(self._clear_artifact_filters)
        self.findChild(QPushButton, "btnClearCatalogueFilters").clicked.connect(self._clear_catalogue_filters)
        self.findChild(QPushButton, "btnReviewPlan").clicked.connect(self.review_plan)
        self.findChild(QPushButton, "btnCollectPrerequisites").clicked.connect(
            self.review_prerequisite_collection
        )
        self.findChild(QPushButton, "btnCustosUseGuide").clicked.connect(self.show_use_guide)
        for search in (self.catalogue_search,):
            search.textChanged.connect(self._filter_catalogue)
        self.catalogue_category.currentTextChanged.connect(self._filter_catalogue)
        self.catalogue_readiness.currentTextChanged.connect(self._filter_catalogue)
        self.catalogue_table.itemSelectionChanged.connect(self._show_catalogue_details)
        for artifact_id, checkbox in self.artifact_checks.items():
            checkbox.toggled.connect(lambda checked, item=artifact_id: self._artifact_toggled(item, checked))
        self.findChild(QPushButton, "btnMonitorGoAcquisition").clicked.connect(lambda: self.navigate("acquisition"))
        self.findChild(QPushButton, "btnOutputsGoAcquisition").clicked.connect(lambda: self.navigate("acquisition"))
        self.findChild(QPushButton, "btnCancelCurrentJob").clicked.connect(self.cancel_current_job)
        self.findChild(QPushButton, "btnCancelEntireRun").clicked.connect(self.cancel_entire_run)
        self.diagnostics_toggle.toggled.connect(self._set_monitor_diagnostics_visible)
        self.diagnostics_search.textChanged.connect(self._filter_diagnostics)
        self.findChild(QPushButton, "btnCopyDiagnostics").clicked.connect(self.copy_diagnostics)
        self.output_case_combo.currentIndexChanged.connect(self._output_case_changed)
        self.output_case_combo.activated.connect(self._output_case_activated)
        self.output_run_combo.currentIndexChanged.connect(self.refresh_outputs)
        self.output_run_combo.activated.connect(self._output_run_activated)
        for grid, column in ((self.output_table, 2), (self.audit_table, 1), (self.history_table, 2),
                             (self.recent_cases, 3), (self.case_table, 3)):
            grid.setItemDelegateForColumn(column, StatusDelegate(grid))
        self._reader = OutputReader(self, self.output_discovery)
        self._reader.ready.connect(self._outputs_ready)
        self._listing_key = None
        self._all_files = []
        self._case_details_output_cache = {}
        self._debounce(self.output_search, self._filter_outputs)
        self.output_table.currentItemChanged.connect(self._show_output_details)
        self.output_table.itemExpanded.connect(self._populate_output_children)
        self.output_table.itemCollapsed.connect(self._output_group_collapsed)
        self.output_table.itemClicked.connect(self._output_item_clicked)
        self.output_table.itemDoubleClicked.connect(self._output_item_double_clicked)
        self.findChild(QPushButton, "btnOpenOutputFolder").clicked.connect(self.open_output_folder)
        self.findChild(QPushButton, "btnPreviewOutput").clicked.connect(self.preview_output)
        self.findChild(QPushButton, "btnCopyOutputPath").clicked.connect(self.copy_output_path)
        self.findChild(QPushButton, "btnRefreshOutputs").clicked.connect(
            lambda: self.refresh_output_cases()
        )
        self._debounce(self.history_search, self.refresh_history)
        self.findChild(QPushButton, "btnHistoryGoAcquisition").clicked.connect(lambda: self.navigate("acquisition"))
        self.findChild(QPushButton, "btnOpenHistoryRun").clicked.connect(self.open_history_run)
        self.findChild(QPushButton, "btnOpenHistoryFolder").clicked.connect(self.open_history_folder)
        self.findChild(QPushButton, "btnRerunSelection").clicked.connect(self.rerun_selection)
        self.findChild(QPushButton, "btnCopyRunId").clicked.connect(self.copy_run_id)
        self._debounce(self.audit_search, self.refresh_audit)
        self.audit_severity.currentTextChanged.connect(self.refresh_audit)
        self.findChild(QPushButton, "btnRefreshAudit").clicked.connect(self.refresh_audit)
        self.findChild(QPushButton, "btnRefreshReadiness").clicked.connect(
            lambda: self._refresh_settings_readiness(record=True)
        )
        self.findChild(QPushButton, "btnCopyAuditEvent").clicked.connect(self.copy_audit_event)
        self.theme_combo.currentTextChanged.connect(
            lambda value: self.save_preference(
                "theme",
                {"Light": "light", "Dark": "dark", "Ember Glass": "graphite"}.get(value, "light"),
                apply_theme=True,
            )
        )
        self.preserve_check.toggled.connect(lambda value: self.save_preference("preserve_prerequisites", value))
        self.notifications_check.toggled.connect(lambda value: self.save_preference("notifications", value))
        self.reduced_motion_check.toggled.connect(lambda value: self.save_preference("reduced_motion", value))
        self.resource_interval.currentIndexChanged.connect(
            lambda *_: self.set_resource_interval(self.resource_interval.currentData())
        )
        self.findChild(QPushButton, "linkCollectorGuides").clicked.connect(
            lambda: self.open_local_path(self.project_root / "Artifacts Collectors")
        )
        self.findChild(QPushButton, "linkPrerequisitePolicy").clicked.connect(
            self.show_prerequisite_policy
        )
        self.findChild(QPushButton, "btnAbout").clicked.connect(self.show_about)

    def _debounce(self, field, callback):
        timer = QTimer(self)
        timer.setSingleShot(True)
        timer.setInterval(175)
        timer.timeout.connect(callback)
        field.textChanged.connect(lambda *_: timer.start())

    def _local_find(self):
        edit = self.stack.currentWidget().findChild(QLineEdit)
        if edit and edit.isVisible():
            edit.setFocus()
            edit.selectAll()

    def _install_shortcuts(self) -> None:
        actions = (
            ("Alt+1", lambda: self.navigate("dashboard")),
            ("Alt+2", lambda: self.navigate("cases")),
            ("Alt+3", lambda: self.navigate("acquisition")),
            ("Alt+4", lambda: self.navigate("catalogue")),
            ("Alt+5", lambda: self.navigate("monitor")),
            ("Alt+6", lambda: self.navigate("outputs")),
            ("Alt+7", lambda: self.navigate("history")),
            ("Alt+8", lambda: self.navigate("audit")),
            ("Alt+9", lambda: self.navigate("settings")),
            ("Alt+0", lambda: self.navigate("help")),
            ("Ctrl+N", self.create_case),
            ("Ctrl+O", self._open_case_selector),
            ("Ctrl+F", self.open_command_palette),
            ("F1", lambda: self.navigate("help")),
            ("F5", self.refresh_active_page),
            ("Ctrl+R", self.refresh_active_page),
            ("Ctrl+Q", self.close),
            ("Ctrl+,", lambda: self.navigate("settings")),
        )
        self._shortcuts: list[QShortcut] = []
        for sequence, callback in actions:
            shortcut = QShortcut(QKeySequence(sequence), self)
            shortcut.activated.connect(callback)
            self._shortcuts.append(shortcut)

    def navigate(self, page: str) -> None:
        widget = self.pages.get(page)
        if widget is None:
            self._notify(f"Unknown page: {page}", "warning")
            return
        self.stack.setCurrentWidget(widget)
        self.page_title = self.page_title_widgets[self.PAGE_TITLES[page]]
        for key, button in self.nav_buttons.items():
            button.setChecked(key == page)
            tint = self._palette.muted
            button.setIcon(svg_icon(button.property("iconName"), tint, 18))
        if page != "acquisition":
            widget.findChild(QScrollArea).verticalScrollBar().setValue(0)
        if page == "cases":
            self.refresh_cases()
        elif page == "dashboard":
            self._update_dashboard_metrics()
            self.refresh_recent_cases()
            self.refresh_activity_timeline()
        elif page == "outputs":
            self.refresh_output_cases(refresh_files=False)
            key = self.output_case_combo.currentData(), self.output_run_combo.currentData()
            if key != self._listing_key:
                self.refresh_outputs()
        elif page == "history" and not self._history_loaded:
            self.refresh_history()
        elif page == "audit":
            self.refresh_audit()
        elif page == "catalogue":
            self._filter_catalogue()
        elif page == "monitor":
            if self.active_run_id is None:
                self._monitor_run_id = None
            self.refresh_monitor(self.active_run_id)
        self._refresh_visible_charts()

    def _error(self, error: Exception) -> None:
        message = str(error).strip() or error.__class__.__name__
        self.statusBar().showMessage(message, 10000)
        QMessageBox.critical(self, "Action failed", message)

    def _success(self, message: str) -> None:
        self._notify(message, "success")

    def _notify(self, message: str, tone: str = "info", *, title: str = "") -> None:
        if not self.preferences.get("notifications"):
            return
        palette = self._palette
        tone_color = color_for(palette, tone)
        icon_name = "check" if tone == "success" else ("info" if tone != "error" else "shield")
        if not title:
            title = ("Prerequisite collection cancelled"
                     if message.startswith("Prerequisite collection cancelled")
                     else "Custos notification")
        self.toast.show_message(message, icon_name, tone_color, title=title)

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        if hasattr(self, "theme_button"):
            compact = self.width() < 895
            if compact != self._compact_width:
                self._compact_width = compact
                self._sidebar_collapsed = compact
                self._sync_sidebar()
            else:
                self._fit_header()
        if hasattr(self, "help_action_row"):
            direction = (
                QBoxLayout.Direction.TopToBottom
                if self.width() < 1000
                else QBoxLayout.Direction.LeftToRight
            )
            self.help_action_row.layout().setDirection(direction)
        if hasattr(self, "toast") and self.toast.isVisible():
            self.toast.reposition()

    def refresh_all(self) -> None:
        try:
            self.refresh_cases()
            self.refresh_recent_cases()
            self.refresh_catalogue()
            self.refresh_history()
            self._listing_key = None
            self._refresh_case_selector()
            self._refresh_resource_display()
            self.refresh_activity_timeline()
            self._update_dashboard_metrics()
            self._update_acquisition_controls()
            self._refresh_visible_charts()
            self._success("Dashboard refreshed.")
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)

    def refresh_active_page(self) -> None:
        page = self.stack.currentWidget()
        if page is self.pages["dashboard"]:
            self.refresh_all()
        elif page is self.pages["cases"]:
            self.refresh_cases()
        elif page is self.pages["acquisition"]:
            self.refresh_catalogue()
            self._filter_artifacts()
        elif page is self.pages["outputs"]:
            self.refresh_output_cases()
        elif page is self.pages["catalogue"]:
            self.refresh_catalogue()
        elif page is self.pages["settings"]:
            self._refresh_settings_readiness(record=True)
        elif page is self.pages["history"]:
            self.refresh_history()
        elif page is self.pages["audit"]:
            self.refresh_audit()
        elif page is self.pages["monitor"]:
            self.refresh_monitor(self._monitor_run_id)
        else:
            self._success("Refreshed.")

    def refresh_cases(self, _search: str | None = None) -> None:
        cases = self.case_service.list_cases(self.case_search.text())
        status_filter = self.case_status_filter.currentText().casefold()
        if status_filter != "all statuses":
            cases = [case for case in cases if case.status == status_filter]
        selected_id = self._selected_case_id()
        self.case_table.clearSelection()
        self.case_table.setCurrentCell(-1, -1)
        self.case_table.setRowCount(len(cases))
        for row, case in enumerate(cases):
            self._set_table_item(self.case_table, row, 0, case.name, case.case_id)
            self._set_table_item(self.case_table, row, 1, case.reference, case.case_id)
            self._set_table_item(self.case_table, row, 2, case.examiner, case.case_id)
            status = self._set_table_item(self.case_table, row, 3, case.status.title(), case.case_id)
            status.setData(Qt.UserRole + 1, "ready" if case.status == "open" else "neutral")
            local_time, original_time = self._local_timestamp(case.updated_at)
            self._set_table_item(self.case_table, row, 4, local_time, case.case_id, f"Stored timestamp: {original_time}")
            if case.case_id == selected_id:
                self.case_table.selectRow(row)
        if cases and not self.case_table.selectedItems():
            self.case_table.selectRow(0)
        self.case_table.fit()
        self.case_empty.setVisible(not cases)
        self.case_table.setVisible(bool(cases))
        self.case_count_label.setText(f"{len(cases)} records")
        self._update_case_buttons()

    def refresh_recent_cases(self) -> None:
        cases = self.case_service.list_cases()[:4]
        self.recent_cases.setRowCount(len(cases))
        for row, case in enumerate(cases):
            self._set_table_item(self.recent_cases, row, 0, case.name, case.case_id)
            self._set_table_item(self.recent_cases, row, 1, case.reference, case.case_id)
            self._set_table_item(self.recent_cases, row, 2, case.examiner, case.case_id)
            status = self._set_table_item(self.recent_cases, row, 3, case.status.title(), case.case_id)
            status.setData(Qt.UserRole + 1, "ready" if case.status == "open" else "neutral")
            updated, original = self._local_timestamp(case.updated_at)
            self._set_table_item(
                self.recent_cases,
                row,
                4,
                updated,
                case.case_id,
                f"Stored timestamp: {original}",
            )
        self.dashboard_cases_empty.setVisible(not cases)
        self.recent_cases.setVisible(bool(cases))
        self.recent_cases.fit()

    def _selected_case_id(self) -> str | None:
        row = self.case_table.currentRow()
        if row < 0:
            return None
        item = self.case_table.item(row, 0)
        identity = None if item is None else item.data(Qt.ItemDataRole.UserRole)
        return None if identity is None else str(identity)

    def _selected_recent_case_id(self) -> str | None:
        row = self.recent_cases.currentRow()
        item = self.recent_cases.item(row, 0) if row >= 0 else None
        identity = None if item is None else item.data(Qt.ItemDataRole.UserRole)
        return None if identity is None else str(identity)

    def _update_case_buttons(self) -> None:
        case_id = self._selected_case_id()
        case = self.case_service.get(case_id) if case_id else None
        for name in ("btnCaseOpen", "btnCaseEdit", "btnCaseClose", "btnCaseReopen", "btnCaseHistory"):
            button = self.findChild(QPushButton, name)
            button.setEnabled(case is not None)
        self.findChild(QPushButton, "btnCaseEdit").setEnabled(case is not None and case.status == "open")
        self.findChild(QPushButton, "btnCaseClose").setEnabled(case is not None and case.status == "open")
        self.findChild(QPushButton, "btnCaseReopen").setEnabled(case is not None and case.status == "closed")
        if case is None:
            self.case_record_details.set_record([])
            return
        summary = self._case_acquisition_summary(case.case_id)
        fields = [
            ("Total Acquisitions", str(summary["total_runs"]), "history", "", 1),
        ]
        if summary["successful"]:
            fields.append(
                ("Successful Acquisitions", str(summary["successful"]), "check", "", 1)
            )
        if summary["partial"]:
            fields.append(
                ("Partial Acquisitions", str(summary["partial"]), "activity", "", 1)
            )
        if summary["failed"]:
            fields.append(
                ("Failed Acquisitions", str(summary["failed"]), "shield", "", 1)
            )
        if summary["profiles"]:
            fields.append(
                ("Acquisition Profiles Used", summary["profiles"], "layers", "", 1)
            )
        if summary["total_runs"]:
            latest_status, latest_tone = self._run_job_status(summary["latest_status"])
            if summary["latest_status"] == "completed":
                latest_status, latest_tone = "Successful", "ready"
            if summary["latest_timestamp"]:
                fields.append(
                    (
                        "Latest Acquisition",
                        f"{summary['latest_started']} UTC",
                        "clock",
                        "",
                        1,
                    )
                )
            fields.append(
                ("Latest Acquisition Outcome", latest_status, "activity", latest_tone, 1)
            )
            if summary["artifact_count"]:
                fields.append(
                    (
                        "Distinct Artifacts Collected",
                        str(summary["artifact_count"]),
                        "folder",
                        "",
                        1,
                    )
                )
            if summary["evidence_file_count"]:
                size = summary["total_size"]
                if summary["size_warning"]:
                    size = f"{size} · incomplete"
                fields.append(
                    ("Total Recorded Evidence Size", size, "database", "", 1)
                )
        self.case_record_details.set_record(fields)
        if not summary["total_runs"]:
            self.case_record_details.setToolTip("No acquisition records are associated with this case.")
        else:
            latest = self._local_timestamp(
                str(summary["latest_timestamp"])
            )[0]
            self.case_record_details.setToolTip(
                f"Latest acquisition timestamp (UTC): {latest}\n"
                f"Latest acquisition outcome: {summary['latest_status']}\n"
                f"Distinct recorded files: {summary['evidence_file_count']}\n"
                f"Total recorded size: {summary['total_size']}"
                + (
                    f"\nSize total is incomplete: {summary['size_warning']}"
                    if summary["size_warning"]
                    else ""
                )
            )

    def _case_acquisition_summary(self, case_id: str) -> dict[str, Any]:
        with self.database.connect() as connection:
            runs = list(
                connection.execute(
                    "SELECT run_id, profile, status, output_path, created_at, started_at "
                    "FROM runs WHERE case_id=? ORDER BY created_at DESC",
                    (case_id,),
                )
            )
        signature = tuple(
            tuple(
                row[key]
                for key in ("run_id", "profile", "status", "output_path", "created_at", "started_at")
            )
            for row in runs
        )
        cached = self._case_summary_cache.get(case_id)
        if cached is not None and cached[0] == signature:
            return cached[1]

        statuses = [str(run["status"]) for run in runs]
        profile_counts: dict[str, int] = {}
        for run in runs:
            profile = str(run["profile"])
            profile_counts[profile] = profile_counts.get(profile, 0) + 1
        latest = max(
            runs,
            key=lambda run: str(run["started_at"] or run["created_at"] or ""),
            default=None,
        )
        latest_timestamp = (
            str(latest["started_at"] or latest["created_at"])
            if latest is not None
            else None
        )
        latest_started = (
            self._local_timestamp(latest_timestamp)[0]
            if latest_timestamp
            else "Unavailable"
        )
        artifact_ids: set[str] = set()
        seen_paths: set[str] = set()
        total_bytes = 0
        evidence_file_count = 0
        size_incomplete = False
        warnings: list[str] = []
        for run in runs:
            try:
                outputs = self.output_discovery.list_files(
                    Path(str(run["output_path"])),
                    run_id=str(run["run_id"]),
                )
            except (ServiceError, OSError) as exc:
                size_incomplete = True
                warnings.append(f"{run['run_id']}: {exc}")
                continue
            for output in outputs:
                if output.status == "unavailable" or output.is_directory:
                    size_incomplete = True
                    continue
                if output.artifact_id:
                    artifact_ids.add(output.artifact_id)
                path_key = self._output_path_key(output.path)
                if path_key in seen_paths:
                    continue
                seen_paths.add(path_key)
                total_bytes += output.size
                evidence_file_count += 1

        latest_status = str(latest["status"]) if latest is not None else "unavailable"
        profile_order = {"quick": 0, "standard": 1, "custom": 2}
        profiles = sorted(
            profile_counts,
            key=lambda profile: (
                profile_order.get(profile.casefold(), 3),
                profile.casefold(),
            ),
        )
        profile_labels = {"quick": "Quick", "standard": "Standard", "custom": "Custom"}
        displayed_profiles = [
            profile_labels.get(profile.casefold(), profile)
            for profile in profiles
        ]
        summary = {
            "total_runs": len({str(run["run_id"]) for run in runs}),
            "successful": sum(status in {"succeeded", "completed"} for status in statuses),
            "partial": statuses.count("partial"),
            "failed": sum(
                status in {"failed", "failed_to_start", "output_validation_failed"}
                for status in statuses
            ),
            "cancelled": statuses.count("cancelled"),
            "profiles": ", ".join(displayed_profiles),
            "latest_started": latest_started,
            "latest_timestamp": latest_timestamp,
            "latest_status": latest_status,
            "artifact_count": len(artifact_ids),
            "evidence_file_count": evidence_file_count,
            "total_size": format_decimal_size(total_bytes),
            "size_warning": (
                "Some recorded outputs could not be inspected."
                if size_incomplete
                else ""
            ),
            "warnings": warnings,
        }
        self._case_summary_cache[case_id] = signature, summary
        return summary


    def create_case(self) -> None:
        dialog = CaseDialog(self, storage_parent=self._storage_parent(), palette=self._palette)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            case = self.case_service.create(
                dialog.name.text(),
                dialog.reference.text(),
                dialog.examiner.text(),
                dialog.description.toPlainText(),
                dialog.storage_parent,
            )
            case = finalize_new_case_layout(
                case,
                dialog.storage_parent,
                self.database,
                self.audit,
                self.case_service,
            )
            selected_parent = StorageService.validate_parent(dialog.storage_parent)
            self.preferences.set("storage_parent", str(selected_parent))
            self.preferences.set("storage_parent_migrated", True)
            self.audit.record(
                "settings.storage_parent_changed",
                details={"path": str(selected_parent), "source": "case_creation"},
            )
            self.active_case = case
            self._set_active_case(case)
            self.refresh_cases()
            self.refresh_recent_cases()
            self._refresh_case_selector()
            self.refresh_activity_timeline()
            self._success(f"Created case {case.name}.")
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)

    def open_selected_case(self, *_args: Any, recent: bool = False) -> None:
        case_id = None
        if recent:
            case_id = self._selected_recent_case_id()
        else:
            case_id = self._selected_case_id()
        if case_id is None and not recent:
            self.navigate("cases")
            self._success("Select a case row, then choose Open.")
            return
        if case_id is None:
            return
        self._show_case_details(str(case_id))

    def _show_recent_case_details(self, item: QTableWidgetItem) -> None:
        identity = item.data(Qt.ItemDataRole.UserRole)
        if identity is not None:
            self._show_case_details(str(identity))

    def _show_case_details(self, case_id: str) -> None:
        try:
            snapshot = load_case_details(
                self.database,
                self.case_service,
                case_id,
                output_discovery=self.output_discovery,
                output_cache=self._case_details_output_cache,
            )
            dialog = CaseDetailsDialog(self, snapshot)
            dialog.finished.connect(dialog.deleteLater)
            if (
                dialog.exec() == QDialog.DialogCode.Accepted
                and dialog.action == "open"
            ):
                self._activate_case_record(case_id)
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)

    def _activate_case_record(self, case_id: str) -> None:
        try:
            case = self.case_service.get(case_id)
            if case.storage_path.is_symlink() or not case.storage_path.is_dir():
                raise ServiceError(f"Case storage is missing or moved: {case.storage_path}")
            self._set_active_case(case)
            self.audit.record("case.opened", case_id=case.case_id, details={"name": case.name})
            self.refresh_activity_timeline()
            self._success(f"Opened case {case.name}.")
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)

    def _set_active_case(self, case: CaseRecord | None) -> None:
        self._invalidate_plan_review()
        self.active_case = case
        if (
            hasattr(self, "output_case_combo")
            and not self._output_context_pinned
            and self.output_case_combo.currentData()
            != (case.case_id if case is not None else None)
        ):
            self.refresh_output_cases()
        self._refresh_case_selector()
        self._sync_artifact_check_context()
        self._update_dashboard_metrics()
        self._update_selection_summary()
        self._refresh_visible_charts()

    def _refresh_case_selector(self) -> None:

        if self.active_case is None:
            label = "Choose a case"
            tooltip = "Choose an active case"
        else:
            full_label = f"{self.active_case.reference}   /   {self.active_case.name}"
            label = self.case_select_button.fontMetrics().elidedText(
                full_label,
                Qt.TextElideMode.ElideRight,
                max(18, self.case_select_button.width() - 68),
            )
            tooltip = f"{full_label}\n{self.active_case.status.title()} · {self.active_case.storage_path}"
        self.case_select_button.setText(label.replace("&", "&&"))
        self.case_select_button.setToolTip(tooltip)
        self.case_select_button.setEnabled(self.active_run_id is None and not self._prerequisite_job_active)

    def _open_case_selector(self) -> None:
        try:
            if self.active_run_id is not None or self._prerequisite_job_active:
                QMessageBox.information(
                    self,
                    "Acquisition in progress",
                    "The active case cannot be changed while an acquisition is running.",
                )
                return
            cases = self.case_service.list_cases()
            if not cases:
                self.navigate("cases")
                self._success("No cases are available yet. Create a case to begin.")
                return
            active_case_id = self.active_case.case_id if self.active_case else None

            def open_case(case_id: str) -> bool:
                if self.active_case is None or case_id != self.active_case.case_id:
                    self._activate_case_record(case_id)
                return self.active_case is not None and self.active_case.case_id == case_id

            dialog = CaseSelectionDialog(
                self, cases, active_case_id, open_case, self._palette
            )
            dialog.exec()
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)


    def edit_selected_case(self) -> None:
        case_id = self._selected_case_id()
        if case_id is None:
            return
        try:
            case = self.case_service.get(case_id)
            dialog = CaseDialog(self, case, palette=self._palette)
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            edited = self.case_service.edit(
                case_id, dialog.name.text(), dialog.reference.text(),
                dialog.examiner.text(), dialog.description.toPlainText(),
            )
            if self.active_case and self.active_case.case_id == case_id:
                self._set_active_case(edited)
            self.refresh_cases()
            self.refresh_recent_cases()
            self._refresh_case_selector()
            self._success("Case details updated.")
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)

    def set_case_closed(self, closed: bool) -> None:
        case_id = self._selected_case_id()
        if case_id is None:
            return
        try:
            case = self.case_service.set_closed(case_id, closed)
            if self.active_case and self.active_case.case_id == case_id:
                self._set_active_case(case)
            self.refresh_cases()
            self.refresh_recent_cases()
            self._refresh_case_selector()
            self._success("Case closed." if closed else "Case reopened.")
        except (ServiceError, sqlite3.Error, OSError) as exc:
            self._error(exc)

    def open_case_history(self) -> None:
        case_id = self._selected_case_id()
        if case_id is None:
            return
        self.navigate("history")
        self.refresh_history(case_id)

    def _profile_changed(self, profile: str) -> None:
        selected = set(self.acquisition.profiles.select(profile))
        for artifact_id, checkbox in self.artifact_checks.items():
            checkbox.blockSignals(True)
            checkbox.setChecked(artifact_id in selected)
            checkbox.setEnabled(profile == "Custom" and self.active_run_id is None)
            checkbox.blockSignals(False)
        custom = profile == "Custom"
        self.select_all_button.setEnabled(custom and self.active_run_id is None)
        self.clear_selection_button.setEnabled(custom and self.active_run_id is None)
        for name, button in self.profile_buttons.items():
            button.setEnabled(self.active_run_id is None)
            button.setChecked(name == profile)
            button.setProperty("checked", name == profile)
            button.style().unpolish(button)
            button.style().polish(button)
        self.select_all_button.setVisible(custom)
        self.clear_selection_button.setVisible(custom)
        self._invalidate_plan_review()
        self._filter_artifacts()
        self._update_selection_summary()

    def _artifact_toggled(self, artifact_id: str, checked: bool) -> None:
        if self.profile_combo.currentText() != "Custom":
            return
        try:
            self.acquisition.profiles.set_custom(artifact_id, checked)
            self._invalidate_plan_review()
            self._filter_artifacts()
            self._update_selection_summary()
        except ServiceError as exc:
            self._error(exc)

    def _filter_artifacts(self, *_args: Any) -> None:
        self._sync_artifact_check_context()
        needle = self.artifact_search.text().strip().casefold()
        category = self.category_combo.currentText()
        check_status = self.readiness_filter.currentText()
        shown = 0
        for row, artifact in enumerate(self.registry.artifacts):
            visible = (
                not needle
                or needle in artifact.artifact_id.casefold()
                or needle in artifact.name.casefold()
            )
            if category != "All categories":
                expected_category = category if category != "Other" else "Other"
                visible = visible and self._artifact_category(artifact.artifact_id) == expected_category
            if check_status != "All check statuses":
                visible = visible and self._artifact_check_status[artifact.artifact_id] == check_status
            self.artifact_table.setRowHidden(row, not visible)
            shown += int(visible)
        self.artifact_count_label.setText(f"{shown} records")
        self.artifact_table.setColumnHidden(2, not any(
            a.prerequisites and not self.artifact_table.isRowHidden(i)
            for i, a in enumerate(self.registry.artifacts)
        ))
        self.artifact_table.fit()
        self.artifact_empty.setVisible(shown == 0)
        self.artifact_table.setVisible(shown > 0)

    def _clear_artifact_filters(self) -> None:
        self.artifact_search.clear()
        self.category_combo.setCurrentIndex(0)
        self.readiness_filter.setCurrentIndex(0)
        self._filter_artifacts()

    def _clear_catalogue_filters(self) -> None:
        self.catalogue_search.clear()
        self.catalogue_category.setCurrentIndex(0)
        self.catalogue_readiness.setCurrentIndex(0)
        self._filter_catalogue()

    def _compact_acquisition_summary(
        self,
        plan: AcquisitionPlan,
        layout: RunLayout | None = None,
        *,
        action_override: str | None = None,
        output_override: str | None = None,
    ) -> str:
        if not plan.selected_ids:
            return "Select artifacts and click Review Plan."

        assessment = self.prerequisite_service.assess(plan.selected_ids)
        prerequisite_ids = tuple(
            dict.fromkeys(
                link.prerequisite_id
                for link in assessment.links
                if link.dependent_id in plan.selected_ids
            )
        )
        prerequisite_text = (
            "; ".join(
                f"{artifact_id} — {self.registry.by_id[artifact_id].name}"
                for artifact_id in prerequisite_ids
            )
            or "None"
        )

        reviewed_current = (
            self._reviewed_plan is plan
            and self._reviewed_signature == self._selection_signature()
            and self._reviewed_check_context == self._artifact_check_context_signature(plan)
            and all(
                self._artifact_check_status[artifact_id] == "Checked"
                for artifact_id in plan.selected_ids
            )
        )
        ready_count = (
            len(set(plan.scheduled_ids).union(plan.fulfilled_ids))
            if reviewed_current
            else 0
        )
        if (
            self.active_case is None
            or self.active_case.status != "open"
            or self.active_run_id is not None
        ):
            ready_count = 0

        if output_override is not None:
            output_text = output_override
        elif layout is not None:
            output_text = str(layout.run_path)
        elif self.active_case is None:
            output_text = "Select or create a case."
        else:
            try:
                layout = self._layout_for_plan(plan)
                output_text = str(layout.run_path)
            except (ServiceError, OSError) as exc:
                output_text = "Unavailable."
                self.statusBar().showMessage(str(exc), 10000)
                if action_override is None:
                    action_override = "Action required: Check the output destination."

        action = action_override
        if action is None:
            if self.active_run_id is not None:
                action = "Action required: An acquisition is already running."
            elif self.active_case is None:
                action = "Action required: Open or create a case."
            elif self.active_case.status != "open":
                action = "Action required: Reopen the active case."
            else:
                unsupported_routes = tuple(
                    dict.fromkeys(
                        item.artifact_id
                        for item in plan.blocked
                        if self.registry.by_id[item.artifact_id].prerequisites
                        and not self.prerequisite_service.is_route_supported(item.artifact_id)
                    )
                )
                if unsupported_routes:
                    action = (
                        f"Action required: {unsupported_routes[0]} input routing is not supported."
                    )
                elif any(
                    "administrator access is required" in item.reason.casefold()
                    for item in plan.blocked
                ):
                    action = "Action required: Administrator access is required."
                elif any(
                    "output location" in item.reason.casefold()
                    or "output destination" in item.reason.casefold()
                    for item in plan.blocked
                ):
                    action = "Action required: Check the output destination."
                elif plan.blocked and any(
                    item.artifact_id in assessment.dependent_ids
                    for item in plan.blocked
                ):
                    action = "Action required: Review prerequisite blockers in the plan."
                elif plan.blocked:
                    blocked_ids = ", ".join(item.artifact_id for item in plan.blocked)
                    action = f"Action required: Review blockers for {blocked_ids}."
                elif plan.warnings:
                    action = "Action required: Review the plan warnings."
                elif not reviewed_current:
                    action = "Action required: Click Review Plan to validate."

        lines = [
            f"Profile: {plan.profile}",
            f"Selected artifacts: {len(plan.selected_ids)}",
            f"Ready to run: {ready_count}",
            f"Prerequisite: {prerequisite_text}",
        ]
        if action:
            lines.append(action)
        lines.append(f"Output: {output_text}")
        return "\n\n".join(lines)

    def _update_selection_summary(
        self,
        plan: AcquisitionPlan | None = None,
        layout: RunLayout | None = None,
    ) -> None:
        plan = plan or self._current_plan()
        self._sync_artifact_check_context(plan)
        if (
            self._reviewed_plan is not None
            and self._reviewed_signature == self._selection_signature()
            and self._reviewed_check_context == self._artifact_check_context_signature(plan)
        ):
            plan = self._reviewed_plan
            layout = layout or self._reviewed_layout
        self.selected_count.setText(f"{len(plan.selected_ids)} selected")
        counts = {}
        for code in plan.selected_ids:
            category = self._artifact_category(code)
            counts[category] = counts.get(category, 0) + 1
        self.selected_count.setToolTip("\n".join(f"{key} · {n}" for key, n in sorted(counts.items())))
        self.plan_summary.setPlainText(
            self._compact_acquisition_summary(plan, layout)
        )
        self.acquisition_plan_panel.setVisible(
            self._reviewed_plan is not None or self.active_run_id is not None
        )
        self._update_acquisition_controls(plan)

    def select_all_artifacts(self) -> None:
        if self.active_run_id is not None:
            return
        self.profile_combo.setCurrentText("Custom")
        self.acquisition.profiles.select_all()
        self._profile_changed("Custom")
        self._success("All 50 catalogue artifacts selected for Custom review.")

    def clear_artifacts(self) -> None:
        if self.active_run_id is not None:
            return
        self.profile_combo.setCurrentText("Custom")
        self.acquisition.profiles.clear_custom()
        self._profile_changed("Custom")
        self._success("Custom selection cleared.")

    def _update_acquisition_controls(self, plan: AcquisitionPlan | None = None) -> None:
        if not hasattr(self, "start_acquisition_button"):
            return
        active = self.active_run_id is not None
        if hasattr(self, "case_select_button"):
            self.case_select_button.setEnabled(not active and not self._prerequisite_job_active)
        self.profile_combo.setEnabled(not active)
        for checkbox in self.artifact_checks.values():
            checkbox.setEnabled(not active and self.profile_combo.currentText() == "Custom")
        for button in self.profile_buttons.values():
            button.setEnabled(not active)
        self.select_all_button.setEnabled(not active and self.profile_combo.currentText() == "Custom")
        self.clear_selection_button.setEnabled(not active and self.profile_combo.currentText() == "Custom")
        reason = ""
        if active:
            reason = "An acquisition is already running."
        elif self.active_case is None:
            reason = "Open or create a case to start an acquisition."
        elif self.active_case.status != "open":
            reason = "Reopen the active case before starting an acquisition."
        else:
            try:
                plan = plan or self._current_plan()
                self._sync_artifact_check_context(plan)
                if not plan.selected_ids:
                    reason = "Select at least one artifact."
                elif plan.blocked:
                    reason = "Resolve every selected-artifact blocker before starting."
                elif not plan.scheduled_ids and not plan.fulfilled_ids:
                    reason = (
                        plan.blocked[0].reason
                        if plan.blocked
                        else "No selected artifacts can be scheduled."
                    )
                elif self._reviewed_signature != self._selection_signature():
                    reason = "Review the current selection and destination before starting."
                elif self._reviewed_plan is None or self._reviewed_layout is None:
                    reason = "Review the current selection and destination before starting."
                elif self._reviewed_check_context != self._artifact_check_context_signature(plan):
                    reason = "The current checks are stale. Review the plan again before starting."
                elif any(
                    self._artifact_check_status[artifact_id] != "Checked"
                    for artifact_id in plan.selected_ids
                ):
                    reason = "Complete Review Plan checks before starting acquisition."
            except ServiceError as exc:
                reason = str(exc)
        enabled = not reason
        self.start_acquisition_button.setToolTip(reason or "Start this reviewed acquisition")
        self.start_acquisition_button.setEnabled(enabled)
        for button in self.findChildren(QPushButton, "btnStartAcquisition"):
            button.setEnabled(enabled)
        self.acquisition_start_reason.setText(reason or "Ready to review and start this acquisition.")
        if plan is None:
            try:
                plan = self._current_plan()
            except ServiceError:
                plan = None
        self._update_prerequisite_controls(plan)

    def _selection_signature(self) -> tuple[Any, ...]:
        profile = self.profile_combo.currentText()
        selected_ids = self.acquisition.profiles.select(profile)
        case_id = self.active_case.case_id if self.active_case is not None else None
        case_status = self.active_case.status if self.active_case is not None else None
        case_path = str(self.active_case.storage_path.resolve()) if self.active_case is not None else None
        return (
            profile,
            selected_ids,
            case_id,
            case_status,
            case_path,
            str(self._storage_parent().expanduser().resolve()),
            os.environ.get("COMPUTERNAME", ""),
            os.environ.get("CUSTOS_SOURCE_COMPUTER", ""),
            os.environ.get("CUSTOS_USERPROFILE", os.environ.get("USERPROFILE", "")),
            os.environ.get("CUSTOS_USER_SID", ""),
        )

    def _invalidate_plan_review(self) -> None:
        self._reviewed_plan = None
        self._reviewed_layout = None
        self._reviewed_signature = None
        self._reviewed_check_context = None
        self._reviewed_storage_confirmed = False
        self._pending_prerequisite_layout = None
        self._pending_prerequisite_signature = None
        self._validated_prerequisite_inputs.clear()
        self._prerequisite_run_id = None
        self._prerequisite_run_signature = None
        self._prerequisite_failures.clear()
        self._prerequisite_failure_summary = ""
        if hasattr(self, "prerequisite_pulse"):
            self.prerequisite_pulse.stop()
            self.prerequisite_pulse_effect.setOpacity(1.0)
        if hasattr(self, "plan_summary"):
            self.plan_summary.setPlainText("Select artifacts and click Review Plan.")
        if hasattr(self, "acquisition_plan_panel") and self.active_run_id is None:
            self.acquisition_plan_panel.hide()

    def _layout_for_plan(self, plan: AcquisitionPlan) -> RunLayout:
        if self.active_case is None:
            raise ServiceError("Open or create a case before reserving an acquisition destination.")
        signature = self._selection_signature()
        assessment = self.prerequisite_service.assess(plan.selected_ids)
        prerequisite_ids = tuple(dict.fromkeys(
            link.prerequisite_id for link in assessment.links
        ))
        reuse = None
        if (
            self._pending_prerequisite_layout is not None
            and self._pending_prerequisite_signature == signature
        ):
            reuse = self._pending_prerequisite_layout
        elif (
            self._reviewed_layout is not None
            and self._reviewed_signature == signature
        ):
            reuse = self._reviewed_layout
        layout = build_run_layout(
            self._storage_parent(),
            self.active_case,
            plan,
            self.registry,
            prerequisite_ids,
            reuse=reuse,
        )
        self._pending_prerequisite_layout = layout
        self._pending_prerequisite_signature = signature
        return layout

    def _prerequisite_job_blocker(
        self,
        prerequisite_ids: tuple[str, ...],
        layout: RunLayout,
    ) -> str:
        try:
            StorageService.validate_parent(self._storage_parent())
            if layout.run_path.exists() or layout.run_path.is_symlink():
                raise ServiceError(
                    f"The reserved prerequisite destination already exists: {layout.run_path}"
                )
            for prerequisite_id in prerequisite_ids:
                artifact = self.registry.by_id[prerequisite_id]
                self.collector_adapter.preflight(artifact)
                issues = self.prerequisite_service.tool_issues(prerequisite_id)
                if issues:
                    raise ServiceError("; ".join(issues))
                if artifact.requires_elevation and os.name == "nt":
                    if not is_windows_administrator():
                        raise ServiceError(
                            f"Administrator access is required to collect {prerequisite_id}."
                        )
                destination = layout.prerequisite_destinations.get(prerequisite_id)
                if destination is None:
                    raise ServiceError(
                        f"No run-local destination is reserved for prerequisite {prerequisite_id}."
                    )
                if destination.directory.exists() or destination.directory.is_symlink():
                    raise ServiceError(
                        f"Prerequisite output already exists and will not be overwritten: "
                        f"{destination.directory}"
                    )
        except (OSError, ServiceError, ElevationError) as exc:
            return str(exc)
        return ""

    def _update_prerequisite_controls(self, plan: AcquisitionPlan | None = None) -> None:
        if not hasattr(self, "collect_prerequisite_button"):
            return
        try:
            plan = plan or self._current_plan()
            assessment = self.prerequisite_service.assess(plan.selected_ids)
            dependent_ids = tuple(
                artifact_id
                for artifact_id in plan.selected_ids
                if self.registry.by_id[artifact_id].prerequisites
            )
            prerequisite_ids = tuple(
                dict.fromkeys(
                    link.prerequisite_id
                    for link in assessment.links
                    if link.dependent_id in plan.selected_ids
                )
            )
        except ServiceError as exc:
            self.collect_prerequisite_button.setEnabled(False)
            self.collect_prerequisite_button.setToolTip(str(exc))
            self.prerequisite_status.setText(str(exc))
            self.prerequisite_pulse.stop()
            self.prerequisite_pulse_effect.setOpacity(1.0)
            return

        if not dependent_ids:
            message = "No selected artifacts require prerequisites."
            enabled = False
            tooltip = message
        elif self._prerequisite_job_active:
            message = "Collecting prerequisites."
            enabled = False
            tooltip = message
        elif self.active_run_id is not None:
            message = "Prerequisite review is unavailable during an active acquisition."
            enabled = False
            tooltip = message
        elif self.active_case is None:
            message = (
                f"Prerequisite collection required for {', '.join(dependent_ids)}. "
                "Open a case to review exact output destinations."
            )
            enabled = False
            tooltip = message
        elif self.active_case.status != "open":
            message = "Reopen the active case before collecting prerequisites."
            enabled = False
            tooltip = message
        elif (
            self._reviewed_plan is None
            or self._reviewed_signature != self._selection_signature()
            or self._reviewed_check_context != self._artifact_check_context_signature(plan)
            or any(
                self._artifact_check_status[item] != "Checked"
                for item in plan.selected_ids
            )
        ):
            message = "Click Review Plan before collecting prerequisites."
            enabled = False
            tooltip = message
        else:
            current_inputs = self._current_prerequisite_inputs()
            if all(
                prerequisite_id in current_inputs.get(dependent_id, {})
                for dependent_id in dependent_ids
                for prerequisite_id in self.registry.by_id[dependent_id].prerequisites
            ):
                message = "Prerequisites are collected and validated for this plan."
                enabled = False
                tooltip = message
            else:
                try:
                    previous_run_exists = (
                        self._prerequisite_run_id is not None
                        and self._pending_prerequisite_layout is not None
                        and self._pending_prerequisite_layout.run_path.exists()
                    )
                    if previous_run_exists:
                        layout = build_run_layout(
                            self._storage_parent(),
                            self.active_case,
                            plan,
                            self.registry,
                            prerequisite_ids,
                        )
                    else:
                        layout = self._layout_for_plan(plan)
                    blocker = self._prerequisite_job_blocker(prerequisite_ids, layout)
                except (ServiceError, OSError) as exc:
                    blocker = str(exc)
                enabled = not blocker
                message = (
                    f"Ready to collect prerequisites: {', '.join(prerequisite_ids)}."
                    if enabled
                    else f"Cannot collect prerequisites: {blocker}"
                )
                tooltip = blocker or message

        self.collect_prerequisite_button.setVisible(bool(dependent_ids))
        self.collect_prerequisite_button.setEnabled(enabled)
        self.collect_prerequisite_button.setToolTip(tooltip)
        self.prerequisite_status.setText(message)
        reduced_motion = (
            hasattr(self, "reduced_motion_check") and self.reduced_motion_check.isChecked()
        )
        should_pulse = enabled and not reduced_motion
        if (
            should_pulse
            and self.prerequisite_pulse.state() != QPropertyAnimation.State.Running
        ):
            self.prerequisite_pulse.start()
        elif not should_pulse:
            self.prerequisite_pulse.stop()
            self.prerequisite_pulse_effect.setOpacity(1.0)

    def review_prerequisite_collection(self) -> None:
        try:
            if self.active_case is None:
                raise ServiceError("Open or create a case before reviewing prerequisite destinations.")
            if self.active_case.status != "open":
                raise ServiceError("Reopen the active case before collecting prerequisites.")
            plan = self._current_plan()
            signature = self._selection_signature()
            if (
                self._reviewed_plan is None
                or self._reviewed_signature != signature
                or self._reviewed_check_context != self._artifact_check_context_signature(plan)
                or any(
                    self._artifact_check_status[item] != "Checked"
                    for item in plan.selected_ids
                )
            ):
                raise ServiceError("Review Plan and complete its checks before collecting prerequisites.")
            assessment = self.prerequisite_service.assess(plan.selected_ids)
            dependent_ids = tuple(
                artifact_id
                for artifact_id in plan.selected_ids
                if self.registry.by_id[artifact_id].prerequisites
            )
            if not dependent_ids:
                self._notify("No selected artifacts require prerequisites.", "info")
                return
            prerequisite_ids = tuple(
                dict.fromkeys(
                    link.prerequisite_id
                    for link in assessment.links
                )
            )
            current_inputs = self._current_prerequisite_inputs()
            if all(
                prerequisite_id in current_inputs.get(dependent_id, {})
                for dependent_id in dependent_ids
                for prerequisite_id in self.registry.by_id[dependent_id].prerequisites
            ):
                self._notify("Prerequisites are already collected and validated for this plan.", "info")
                return

            if (
                self._prerequisite_run_id is not None
                or (
                    self._pending_prerequisite_layout is not None
                    and self._pending_prerequisite_layout.run_path.exists()
                )
            ):
                self._validated_prerequisite_inputs.clear()
                self._prerequisite_results.clear()
                self._prerequisite_failures.clear()
                self._prerequisite_run_id = None
                self._prerequisite_run_signature = None
                self._pending_prerequisite_layout = None
                self._pending_prerequisite_signature = None
                self._reviewed_layout = None
                self._reviewed_signature = None
                plan = self._current_plan()
            layout = self._layout_for_plan(plan)
            blocker = self._prerequisite_job_blocker(prerequisite_ids, layout)
            case_text = (
                f"{self.active_case.reference} / {self.active_case.name}"
                if self.active_case is not None
                else "No active case"
            )
            profile_text = self.profile_combo.currentText()
            lines = [
                "PREREQUISITE SUMMARY",
                f"Case: {case_text}",
                f"Profile: {profile_text}",
                f"Required prerequisite jobs: {len(prerequisite_ids)}",
                f"Dependent artifacts: {len(dependent_ids)}",
                "",
                "SELECTED DEPENDENTS",
            ]
            lines.extend(
                f"• {artifact_id} — {self.registry.by_id[artifact_id].name}"
                for artifact_id in dependent_ids
            )
            lines.extend(["", "REQUIRED PREREQUISITES"])
            for prerequisite_id in prerequisite_ids:
                prerequisite = self.registry.by_id[prerequisite_id]
                destination = layout.prerequisite_destinations[prerequisite_id].directory
                dependents = tuple(dict.fromkeys(
                    link.dependent_id
                    for link in assessment.links
                    if link.prerequisite_id == prerequisite_id
                ))
                lines.extend(
                    [
                        f"{prerequisite_id} — {prerequisite.name}",
                        f"Required by: {', '.join(dependents)}",
                        f"Output location: {destination}",
                        "",
                    ]
                )
            if "A08" in prerequisite_ids:
                lines.extend(
                    [
                        "",
                        "IMPORTANT INFORMATION",
                        "A08 will collect the current host's registry hives and eligible user profiles. "
                        "Their profile names, SIDs, and paths will be recorded with this run.",
                        "Confirm that this is the intended source computer and profile context.",
                    ]
                )
            if "A09" in prerequisite_ids:
                lines.extend(
                    [
                        "",
                        "A09 will collect the current host's Security and System event logs for A28.",
                        "Confirm that this is the intended source computer.",
                    ]
                )
            dialog = PrerequisiteReviewDialog(
                self,
                "\n".join(lines),
                blocker or "The prerequisite jobs can run in the background.",
                can_collect=not bool(blocker),
            )
            if dialog.exec() == QDialog.DialogCode.Accepted:
                self._begin_prerequisite_collection(plan, layout, assessment)
        except (ServiceError, OSError) as exc:
            self._error(exc)

    def _begin_prerequisite_collection(
        self,
        plan: AcquisitionPlan,
        layout: RunLayout,
        assessment: Any,
    ) -> None:
        if self.active_case is None or self._prerequisite_job_active or self.active_run_id is not None:
            raise ServiceError("Prerequisite collection cannot start in the current application state.")
        if self._selection_signature() != self._pending_prerequisite_signature:
            raise ServiceError("The reviewed prerequisite selection changed. Review it again.")
        dependents_by_prerequisite: dict[str, list[str]] = {}
        for link in assessment.links:
            dependents_by_prerequisite.setdefault(link.prerequisite_id, []).append(
                link.dependent_id
            )
        prerequisite_ids = tuple(layout.prerequisite_destinations)
        blocker = self._prerequisite_job_blocker(prerequisite_ids, layout)
        if blocker:
            raise ServiceError(f"Prerequisite collection is blocked: {blocker}")
        run_path = self.run_store.create_run(
            self.active_case,
            plan,
            layout,
            storage_confirmed=self._reviewed_storage_confirmed,
            prerequisite_dependents={
                prerequisite_id: tuple(dict.fromkeys(dependents))
                for prerequisite_id, dependents in dependents_by_prerequisite.items()
            },
            prerequisites_only=True,
        )
        self.active_run_id = layout.run_id
        self.active_run_path = run_path
        self._monitor_run_id = layout.run_id
        self._prerequisite_job_active = True
        self._prerequisite_queue = list(prerequisite_ids)
        self._prerequisite_links = assessment.links
        self._prerequisite_results.clear()
        self._prerequisite_failures.clear()
        self._validated_prerequisite_inputs.clear()
        self._prerequisite_cancel_requested = False
        self._prerequisite_cancel_current = False
        self._prerequisite_completion_prompt_shown = False
        self._prerequisite_run_id = layout.run_id
        self._prerequisite_run_signature = self._selection_signature()
        self.run_stdout = {}
        self.run_stderr = {}
        self.run_logs = {}
        self._diagnostic_lines.clear()
        self.diagnostics.clear()
        self._diagnostics_run_id = layout.run_id
        self.run_cancelled = False
        self.cancel_current = False
        self.run_store.mark_prerequisite_phase_started(layout.run_id, run_path)
        self.navigate("monitor")
        self.monitor_status.setText(
            f"Collecting prerequisites for {self._readable_run_reference(layout.run_id)}."
        )
        self._update_acquisition_controls()
        self.refresh_monitor(layout.run_id)
        self._start_next_prerequisite_job()

    def _start_next_prerequisite_job(self) -> None:
        if not self._prerequisite_job_active:
            return
        if self._prerequisite_cancel_requested:
            for artifact_id in self._prerequisite_queue:
                try:
                    self.run_store.finish_prerequisite_job(
                        self.active_run_id or "",
                        self.active_run_path or Path(),
                        artifact_id,
                        "cancelled",
                        None,
                        "",
                        "Not started because prerequisite collection was cancelled.",
                    )
                except (ServiceError, OSError) as exc:
                    self._append_diagnostics(
                        f"[{artifact_id}] Could not persist cancellation: {exc}"
                    )
            self._prerequisite_queue.clear()
            self._finish_prerequisite_collection(cancelled=True)
            return
        if not self._prerequisite_queue:
            self._finish_prerequisite_collection()
            return
        artifact_id = self._prerequisite_queue.pop(0)
        run_id = self.active_run_id
        run_path = self.active_run_path
        case = self.active_case
        if run_id is None or run_path is None or case is None:
            self._prerequisite_failure_summary = "The active case or reserved run was lost."
            self._finish_prerequisite_collection(failed=True)
            return
        artifact = self.registry.by_id[artifact_id]
        layout = self._pending_prerequisite_layout
        destination = (
            layout.prerequisite_destinations.get(artifact_id)
            if layout is not None and layout.run_id == run_id
            else None
        )
        if destination is None:
            detail = f"No reserved destination exists for prerequisite {artifact_id}."
            self._prerequisite_results[artifact_id] = {
                "status": "failed_to_start",
                "error": detail,
                "inputs": {},
            }
            self._prerequisite_failures_for(artifact_id, detail)
            try:
                self.run_store.finish_prerequisite_job(
                    run_id, run_path, artifact_id, "failed_to_start", None, "", detail
                )
            except (ServiceError, OSError) as exc:
                self._append_diagnostics(
                    f"[{artifact_id}] Could not persist prerequisite status: {exc}"
                )
            QTimer.singleShot(0, self._start_next_prerequisite_job)
            return
        try:
            if artifact_id == "A09":
                write_prerequisite_context(
                    destination.directory / "custos_prerequisite_context.json",
                    run_id=run_id,
                    case_id=case.case_id,
                )
            invocation = self.collector_adapter.build_invocation(
                artifact,
                destination,
                prerequisite_job=True,
                run_id=run_id,
                case_id=case.case_id,
                case_reference=case.reference,
                profile=(
                    self._reviewed_plan.profile
                    if self._reviewed_plan is not None
                    else self.profile_combo.currentText()
                ),
            )
            self.run_store.mark_prerequisite_started(run_id, run_path, artifact_id)
        except (ServiceError, OSError, PrerequisiteInputError) as exc:
            self._prerequisite_results[artifact_id] = {
                "status": "failed_to_start",
                "error": str(exc),
                "inputs": {},
            }
            self._prerequisite_failures_for(artifact_id, str(exc))
            try:
                self.run_store.finish_prerequisite_job(
                    run_id, run_path, artifact_id, "failed_to_start", None, "", str(exc)
                )
            except (ServiceError, OSError) as record_error:
                self._append_diagnostics(
                    f"[{artifact_id}] Could not persist prerequisite status: {record_error}"
                )
            QTimer.singleShot(0, self._start_next_prerequisite_job)
            return

        process = QProcess(self)
        self.current_process = process
        self._prerequisite_process = process
        self._prerequisite_process_handled = False
        self._prerequisite_cancel_current = False
        process.setProgram(invocation.executable)
        process.setArguments(list(invocation.arguments))
        process.setWorkingDirectory(str(invocation.working_directory))
        process.setProperty(
            "custos_elevated_control_directory",
            invocation.environment.get("CUSTOS_ELEVATED_CONTROL_DIR", ""),
        )
        environment = QProcessEnvironment.systemEnvironment()
        for key, value in invocation.environment.items():
            environment.insert(key, value)
        process.setProcessEnvironment(environment)
        process.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        process.readyReadStandardOutput.connect(
            lambda: self._read_prerequisite_output(process, artifact_id, False)
        )
        process.readyReadStandardError.connect(
            lambda: self._read_prerequisite_output(process, artifact_id, True)
        )
        process.started.connect(
            lambda: self.refresh_monitor(run_id)
        )
        process.finished.connect(
            lambda code, status: self._prerequisite_process_finished(
                process, artifact_id, code, status
            )
        )
        process.errorOccurred.connect(
            lambda error: self._prerequisite_process_error(process, artifact_id, error)
        )
        self.monitor_status.setText(f"Running prerequisite {artifact_id} — {artifact.name}")
        self._append_diagnostics(
            f"[{artifact_id}] Starting prerequisite collection at {destination.directory}"
        )
        try:
            self.run_store.append_log(
                run_path,
                f"[{artifact_id}] Starting prerequisite {artifact.name} at {destination.directory}",
            )
        except ServiceError as exc:
            self._append_diagnostics(f"[{artifact_id}] Could not persist run log: {exc}")
        process.start()
        self.refresh_monitor(run_id)

    def _read_prerequisite_output(
        self,
        process: QProcess,
        artifact_id: str,
        stderr: bool,
    ) -> None:
        payload = process.readAllStandardError() if stderr else process.readAllStandardOutput()
        text = bytes(payload).decode("utf-8", errors="replace")
        if not text:
            return
        channel = self.run_stderr if stderr else self.run_stdout
        channel[artifact_id] = (channel.get(artifact_id, "") + text)[-100_000:]
        self.run_logs[artifact_id] = (
            f"[stdout]\n{self.run_stdout.get(artifact_id, '')}\n"
            f"[stderr]\n{self.run_stderr.get(artifact_id, '')}"
        )[-100_000:]
        label = "stderr" if stderr else "stdout"
        self._append_diagnostics(f"[{artifact_id} {label}] {text.rstrip()}")

    def _prerequisite_process_error(
        self,
        process: QProcess,
        artifact_id: str,
        error: QProcess.ProcessError,
    ) -> None:
        if error == QProcess.ProcessError.FailedToStart:
            self._complete_prerequisite_process(
                process,
                artifact_id,
                None,
                "failed_to_start",
                f"Process failed to start: {process.errorString()}",
            )

    def _prerequisite_process_finished(
        self,
        process: QProcess,
        artifact_id: str,
        exit_code: int,
        exit_status: QProcess.ExitStatus,
    ) -> None:
        if self._prerequisite_process_handled:
            return
        self._read_prerequisite_output(process, artifact_id, False)
        self._read_prerequisite_output(process, artifact_id, True)
        if self._prerequisite_cancel_current or self._prerequisite_cancel_requested:
            self._complete_prerequisite_process(
                process,
                artifact_id,
                exit_code,
                "cancelled",
                "Collection was cancelled; partial output was retained.",
            )
            return
        run_path = self.active_run_path
        if run_path is None:
            self._complete_prerequisite_process(
                process,
                artifact_id,
                exit_code,
                "failed_to_start",
                "The reserved run path was lost.",
            )
            return
        layout = self._pending_prerequisite_layout
        destination = (
            layout.prerequisite_destinations.get(artifact_id)
            if layout is not None and layout.run_id == self.active_run_id
            else None
        )
        if destination is None:
            detail = f"No reserved output destination exists for prerequisite {artifact_id}."
            self._prerequisite_failures_for(artifact_id, detail)
            self._complete_prerequisite_process(
                process,
                artifact_id,
                exit_code,
                "output_validation_failed",
                detail,
            )
            return
        result = self.collector_adapter.interpret_result(
            self.registry.by_id[artifact_id],
            destination,
            exit_code,
            self.run_stdout.get(artifact_id, ""),
            self.run_stderr.get(artifact_id, ""),
            crashed=exit_status == QProcess.ExitStatus.CrashExit,
        )
        status = result.status
        reason = result.reason
        validated_inputs: dict[str, dict[str, Path]] = {}
        validation_errors: list[str] = []
        if status in {"succeeded", "partial"}:
            for link in self._prerequisite_links:
                if link.prerequisite_id != artifact_id:
                    continue
                try:
                    inputs = self._validate_prerequisite_exports(
                        artifact_id,
                        destination.directory,
                        link.dependent_id,
                    )
                    validated_inputs[link.dependent_id] = inputs
                    self.run_store.record_prerequisite_validation(
                        run_path,
                        artifact_id,
                        link.dependent_id,
                        input_paths=inputs,
                    )
                    self._append_diagnostics(
                        f"[{artifact_id}] Validated prerequisite exports for {link.dependent_id}."
                    )
                except (PrerequisiteInputError, ServiceError, OSError) as exc:
                    detail = str(exc)
                    validation_errors.append(f"{link.dependent_id}: {detail}")
                    self.run_store.record_prerequisite_validation(
                        run_path, artifact_id, link.dependent_id, error=detail
                    )
                    self._prerequisite_failures[link.dependent_id] = detail
                    self._append_diagnostics(
                        f"[{artifact_id}] Exports invalid for {link.dependent_id}: {detail}"
                    )
            self._prerequisite_results[artifact_id] = {
                "status": status,
                "error": reason,
                "inputs": validated_inputs,
            }
            if not validated_inputs:
                status = "output_validation_failed"
                reason = "; ".join(validation_errors) or (
                    "No dependent artifact could validate the prerequisite exports."
                )
            elif validation_errors and status == "succeeded":
                status = "partial"
                reason = "; ".join(dict.fromkeys(filter(None, (reason, *validation_errors))))
        else:
            self._prerequisite_results[artifact_id] = {
                "status": status,
                "error": reason,
                "inputs": {},
            }
            self._prerequisite_failures_for(artifact_id, reason or status.replace("_", " "))
        plan = self._reviewed_plan or self._run_plan
        layout = self._pending_prerequisite_layout
        if (
            artifact_id in {"A08", "A09"}
            and status in {"succeeded", "partial"}
            and plan is not None
            and artifact_id in plan.selected_ids
            and layout is not None
            and layout.run_id == self.active_run_id
            and artifact_id in layout.prerequisite_destinations
        ):
            source_directory = layout.prerequisite_destinations[artifact_id].directory
            destination_directory = run_path / artifact_result_folder_name(
                self.registry.by_id[artifact_id]
            )
            publication = {
                "status": "failed",
                "source_directory": str(source_directory),
                "destination_directory": str(destination_directory),
            }
            try:
                manifest = publish_verified_prerequisite_copy(
                    source_directory,
                    destination_directory,
                    artifact_id,
                )
                publication.update(
                    status="verified",
                    file_count=len(manifest["files"]),
                    verification_manifest=str(
                        destination_directory / ".custos-prerequisite-mirror.json"
                    ),
                )
                self._append_diagnostics(
                    f"[{artifact_id}] Published verified prerequisite output to {destination_directory}."
                )
            except (OSError, PrerequisitePublicationError) as exc:
                publication["error"] = str(exc)
                self._append_diagnostics(
                    f"[{artifact_id}] Could not publish the prerequisite output folder: {exc}"
                )
            try:
                self.run_store.record_prerequisite_publication(
                    run_path,
                    artifact_id,
                    publication,
                )
            except (ServiceError, OSError) as exc:
                self._append_diagnostics(
                    f"[{artifact_id}] Could not record prerequisite publication status: {exc}"
                )

        self._complete_prerequisite_process(process, artifact_id, exit_code, status, reason)

    def _validate_prerequisite_exports(
        self,
        prerequisite_id: str,
        output_directory: Path,
        dependent_id: str,
    ) -> dict[str, Path]:
        case = self.active_case
        run_id = self.active_run_id or self._prerequisite_run_id
        if case is None or run_id is None:
            raise ServiceError("The active case or prerequisite run is unavailable.")
        layout = self._pending_prerequisite_layout
        expected_destination = (
            layout.prerequisite_destinations.get(prerequisite_id)
            if layout is not None and layout.run_id == run_id
            else None
        )
        if expected_destination is None:
            raise ServiceError(
                f"The reserved run has no destination for prerequisite {prerequisite_id}."
            )
        try:
            expected_root = expected_destination.directory.resolve(strict=True)
            supplied_root = output_directory.resolve(strict=True)
        except OSError as exc:
            raise PrerequisiteInputError(
                f"Prerequisite output directory is unavailable: {exc}"
            ) from exc
        if supplied_root != expected_root:
            raise PrerequisiteInputError(
                f"{prerequisite_id} exports are not from this run's reserved destination."
            )
        context_path = output_directory / "custos_prerequisite_context.json"
        if prerequisite_id == "A08":
            requirements = self.prerequisite_service.input_requirements(dependent_id).get("A08")
            if not isinstance(requirements, dict):
                raise ServiceError(f"{dependent_id} has no supported A08 input contract.")
            from Registry import Registry as RegistryModule

            validated = validate_a08_exports(
                output_directory,
                context_path,
                required_hives=tuple(requirements["required_hives"]),
                include_ntuser=bool(requirements["include_ntuser"]),
                include_usrclass=bool(requirements["include_usrclass"]),
                parser_factory=RegistryModule.Registry,
                expected_run_id=run_id,
                expected_case_id=case.case_id,
                expected_computer=(
                    os.environ.get("CUSTOS_SOURCE_COMPUTER")
                    or os.environ.get("COMPUTERNAME")
                    or None
                ),
            )
            for warning in validated.warnings:
                self._append_diagnostics(f"[A08] {dependent_id}: {warning}")
            inputs = {
                "A08": validated.output_directory,
                "A08_CONTEXT": validated.context_path,
            }
            inputs.update(
                {
                    f"A08_HIVE_{name}": path
                    for name, path in validated.hives.items()
                }
            )
            return inputs
        if prerequisite_id == "A09":
            requirements = self.prerequisite_service.input_requirements(dependent_id).get("A09")
            if not isinstance(requirements, tuple):
                raise ServiceError(f"{dependent_id} has no supported A09 input contract.")
            validated_a09 = validate_a09_exports(
                output_directory,
                context_path,
                requirements,
                expected_run_id=run_id,
                expected_case_id=case.case_id,
                expected_computer=(
                    os.environ.get("CUSTOS_SOURCE_COMPUTER")
                    or os.environ.get("COMPUTERNAME")
                    or None
                ),
            )
            inputs = {"A09": output_directory, "A09_CONTEXT": context_path.resolve(strict=True)}
            inputs.update(
                {
                    f"A09_EVTX_{name}": path
                    for name, path in validated_a09.items()
                }
            )
            return inputs
        raise ServiceError(f"No supported validator is registered for prerequisite {prerequisite_id}.")

    def _revalidate_prerequisite_inputs(self) -> bool:
        if self._prerequisite_run_id is None:
            return True
        current_inputs = self._current_prerequisite_inputs()
        errors: list[str] = []
        for dependent_id in self._reviewed_plan.selected_ids if self._reviewed_plan else ():
            artifact = self.registry.by_id[dependent_id]
            if not artifact.prerequisites:
                continue
            supplied = current_inputs.get(dependent_id, {})
            refreshed: dict[str, Path] = {}
            for prerequisite_id in artifact.prerequisites:
                output_directory = supplied.get(prerequisite_id)
                if output_directory is None:
                    continue
                try:
                    refreshed.update(
                        self._validate_prerequisite_exports(
                            prerequisite_id,
                            output_directory,
                            dependent_id,
                        )
                    )
                except (PrerequisiteInputError, ServiceError, OSError) as exc:
                    errors.append(f"{dependent_id}: {exc}")
                    self._prerequisite_failures[dependent_id] = str(exc)
                    self._validated_prerequisite_inputs.pop(dependent_id, None)
                    run_path = (
                        self._pending_prerequisite_layout.run_path
                        if self._pending_prerequisite_layout is not None
                        else None
                    )
                    if run_path is not None and run_path.is_dir():
                        try:
                            self.run_store.record_prerequisite_validation(
                                run_path,
                                prerequisite_id,
                                dependent_id,
                                error=str(exc),
                            )
                        except (ServiceError, OSError) as record_error:
                            self._append_diagnostics(
                                f"[{dependent_id}] Could not persist revalidation failure: {record_error}"
                            )
            if refreshed and not any(
                item.startswith(f"{dependent_id}:") for item in errors
            ):
                self._validated_prerequisite_inputs[dependent_id] = refreshed
                self._prerequisite_failures.pop(dependent_id, None)
        if errors:
            self._prerequisite_failure_summary = "; ".join(dict.fromkeys(errors))
            self._append_diagnostics(
                "Prerequisite exports changed or failed revalidation: "
                + self._prerequisite_failure_summary
            )
            return False
        return True

    def _prerequisite_failures_for(self, prerequisite_id: str, reason: str) -> None:
        for link in self._prerequisite_links:
            if link.prerequisite_id == prerequisite_id:
                self._prerequisite_failures[link.dependent_id] = reason

    def _complete_prerequisite_process(
        self,
        process: QProcess | None,
        artifact_id: str,
        exit_code: int | None,
        status: str,
        reason: str,
    ) -> None:
        if self._prerequisite_process_handled:
            return
        self._prerequisite_process_handled = True
        run_id = self.active_run_id
        run_path = self.active_run_path
        if run_id is None or run_path is None:
            return
        try:
            self.run_store.finish_prerequisite_job(
                run_id,
                run_path,
                artifact_id,
                status,
                exit_code,
                self.run_logs.get(artifact_id, ""),
                reason,
            )
        except (ServiceError, OSError) as exc:
            self._append_diagnostics(f"[{artifact_id}] Could not persist prerequisite status: {exc}")
        status_text = status.replace("_", " ").upper()
        self._append_diagnostics(
            f"[{artifact_id}] {status_text} (exit {exit_code if exit_code is not None else 'not started'})."
        )
        if reason:
            self._append_diagnostics(f"[{artifact_id}] Reason: {reason}")
        if process is not None:
            control_directory = process.property("custos_elevated_control_directory")
            if control_directory:
                try:
                    self.collector_adapter.cleanup_invocation(Path(str(control_directory)))
                except ServiceError as exc:
                    self._append_diagnostics(
                        f"[{artifact_id}] Could not clean up the collector relay: {exc}"
                    )
            process.deleteLater()
        if self._prerequisite_process is process:
            self._prerequisite_process = None
        if self.current_process is process:
            self.current_process = None
        self._prerequisite_cancel_current = False
        try:
            self.run_store.append_log(
                run_path,
                f"[{artifact_id}] {status_text}: {reason}\n{self.run_logs.get(artifact_id, '')}".rstrip(),
            )
        except ServiceError as exc:
            self._append_diagnostics(f"[{artifact_id}] Could not persist run log: {exc}")
        self.refresh_monitor(run_id)
        QTimer.singleShot(0, self._start_next_prerequisite_job)

    def _finish_prerequisite_collection(
        self,
        *,
        cancelled: bool = False,
        failed: bool = False,
    ) -> None:
        run_id = self.active_run_id
        run_path = self.active_run_path
        if run_id is None or run_path is None:
            self._prerequisite_job_active = False
            return
        self._validated_prerequisite_inputs.clear()
        self._prerequisite_failure_summary = ""
        for dependent_id in dict.fromkeys(
            link.dependent_id for link in self._prerequisite_links
        ):
            required_ids = tuple(
                dict.fromkeys(
                    link.prerequisite_id
                    for link in self._prerequisite_links
                    if link.dependent_id == dependent_id
                )
            )
            combined: dict[str, Path] = {}
            failures: list[str] = []
            for prerequisite_id in required_ids:
                result = self._prerequisite_results.get(prerequisite_id, {})
                inputs = result.get("inputs", {}).get(dependent_id, {})
                if not inputs:
                    failures.append(
                        self._prerequisite_failures.get(
                            dependent_id,
                            f"{prerequisite_id} was not collected and validated.",
                        )
                    )
                else:
                    combined.update(inputs)
            if failures:
                reason = "; ".join(dict.fromkeys(failures))
                self._prerequisite_failures[dependent_id] = reason
                self._prerequisite_failure_summary = (
                    f"{self._prerequisite_failure_summary} {dependent_id}: {reason}"
                ).strip()
            elif combined:
                self._validated_prerequisite_inputs[dependent_id] = combined
                self._prerequisite_failures.pop(dependent_id, None)

        has_validated_inputs = bool(self._validated_prerequisite_inputs)
        phase_status = "cancelled" if cancelled else (
            "prerequisites_collected" if has_validated_inputs else "failed"
        )
        try:
            self.run_store.finish_prerequisite_phase(
                run_id,
                run_path,
                phase_status,
                self._prerequisite_failure_summary,
            )
        except (ServiceError, sqlite3.Error, OSError) as exc:
            self._append_diagnostics(f"Could not finalize prerequisite phase: {exc}")
        self._prerequisite_job_active = False
        self._prerequisite_cancel_requested = False
        self.active_run_id = None
        self.active_run_path = None
        self.current_process = None
        self._prerequisite_process = None
        self._prerequisite_run_id = run_id
        self._prerequisite_run_signature = self._selection_signature()
        self.refresh_history()
        self.refresh_activity_timeline()
        self._update_dashboard_metrics()
        if cancelled:
            self._notify("Prerequisite collection cancelled; collected files and diagnostics were retained.", "warning")
        elif failed:
            self._notify("Prerequisite collection failed; affected artifacts remain blocked.", "error")
        else:
            self._notify("Prerequisite collection finished; validating and refreshing the plan.", "info")
        self.review_plan(show_dialog=False)
        if (
            self._reviewed_plan is not None
            and self._reviewed_signature == self._selection_signature()
            and self._reviewed_layout is not None
            and self._reviewed_layout.run_id == run_id
        ):
            try:
                self.run_store.update_prerequisite_blockers(
                    run_id,
                    run_path,
                    self._reviewed_plan,
                )
            except (ServiceError, sqlite3.Error, OSError) as exc:
                self._append_diagnostics(
                    f"Could not persist the refreshed prerequisite plan: {exc}"
                )
        self.refresh_monitor(run_id)
        if phase_status == "prerequisites_collected" and not cancelled and not failed:
            self._show_prerequisite_completion_prompt()

    def _show_prerequisite_completion_prompt(self) -> None:
        plan = self._reviewed_plan
        signature = self._selection_signature()
        if (
            self._prerequisite_completion_prompt_shown
            or plan is None
            or self._reviewed_layout is None
            or self._reviewed_signature != signature
            or self.active_case is None
            or self.active_case.status != "open"
            or self._prerequisite_run_id is None
            or self._prerequisite_run_signature != signature
            or self._reviewed_layout.run_id != self._prerequisite_run_id
            or not plan.scheduled_ids
            or plan.blocked
            or self._prerequisite_failures
        ):
            return
        ready_ids = set(plan.scheduled_ids).union(plan.fulfilled_ids)
        if set(plan.selected_ids).difference(ready_ids):
            return
        prerequisite_ids = tuple(
            dict.fromkeys(link.prerequisite_id for link in self._prerequisite_links)
        )
        statuses = {
            key: self._prerequisite_results.get(key, {}).get("status")
            for key in prerequisite_ids
        }
        allowed = {"succeeded", "partial"} if plan.profile == "Standard" else {"succeeded"}
        if not statuses or any(value not in allowed for value in statuses.values()):
            return
        partial_ids = [key for key, value in statuses.items() if value == "partial"]
        current_inputs = self._current_prerequisite_inputs()
        if any(
            prerequisite_id not in current_inputs.get(artifact_id, {})
            for artifact_id in plan.selected_ids
            for prerequisite_id in self.registry.by_id[artifact_id].prerequisites
        ):
            return

        self._prerequisite_completion_prompt_shown = True
        profile = plan.profile
        dialog = QMessageBox(self)
        dialog.setIcon(QMessageBox.Icon.Information)
        if profile == "Standard":
            dialog.setWindowTitle("Prerequisite Collection Completed")
            dialog.setText("Prerequisite collection completed" if partial_ids else "Prerequisites Collected Successfully")
            detail = (
                f"Partial results for {', '.join(partial_ids)}. Required inputs passed validation."
                if partial_ids else "The required prerequisite artifacts have been collected successfully."
            )
            dialog.setInformativeText(f"{detail} You can now start the Standard acquisition.")
            completed_jobs = len(statuses)
            case_reference = self.active_case.reference
            dialog.setDetailedText(
                f"Case reference: {case_reference}\n"
                f"Profile: {profile}\n"
                f"Prerequisite jobs completed: {completed_jobs}\n"
                f"Selected artifacts ready to run: {len(plan.scheduled_ids)}"
            )
            start_label = "Start Standard Acquisition"
        else:
            dialog.setWindowTitle("Prerequisites collected")
            dialog.setText("Prerequisite collection completed successfully.")
            dialog.setInformativeText(
                f"The validated prerequisite exports are ready. Start the reviewed {profile} acquisition profile now?"
            )
            start_label = (
                f"Start {profile} Acquisition"
                if profile != "Custom"
                else "Start Acquisition"
            )
        start_button = dialog.addButton(start_label, QMessageBox.ButtonRole.AcceptRole)
        later_button = dialog.addButton("Later", QMessageBox.ButtonRole.RejectRole)
        AcquisitionPlanDialog._set_button_role(start_button, "primary")
        AcquisitionPlanDialog._set_button_role(later_button, "secondary")
        dialog.exec()
        if dialog.clickedButton() is start_button:
            self.start_acquisition()

    def _current_prerequisite_inputs(self) -> dict[str, dict[str, Path]]:
        if (
            self._prerequisite_run_id is None
            or self._prerequisite_run_signature != self._selection_signature()
        ):
            return {}
        return {
            dependent_id: dict(inputs)
            for dependent_id, inputs in self._validated_prerequisite_inputs.items()
            if all(path.exists() and not path.is_symlink() for path in inputs.values())
        }

    def _current_plan(self, confirm_a09: bool = False) -> AcquisitionPlan:
        profile = self.profile_combo.currentText()
        prerequisite_inputs = self._current_prerequisite_inputs()
        plan = self.acquisition.build_plan(
            profile,
            set(self.acquisition.profiles.custom_selection),
            confirm_a09=confirm_a09,
            validated_prerequisite_inputs=prerequisite_inputs,
        )
        scheduled = list(plan.scheduled_ids)
        blocked = {item.artifact_id: item for item in plan.blocked}
        warnings = list(plan.warnings)
        fulfilled = list(plan.fulfilled_ids)
        for artifact_id in plan.selected_ids:
            artifact = self.registry.by_id[artifact_id]
            if not artifact.prerequisites and artifact.readiness_status != "blocked":
                continue
            if artifact.prerequisites:
                supplied = prerequisite_inputs.get(artifact_id, {})
                missing = [
                    prerequisite_id
                    for prerequisite_id in artifact.prerequisites
                    if prerequisite_id not in supplied
                ]
                if not missing:
                    tool_issues = self.prerequisite_service.tool_issues(artifact_id)
                    if not tool_issues:
                        continue
                    reason = (
                        "Missing runtime/tool dependency: " + "; ".join(tool_issues)
                    )
                else:
                    reason = self._prerequisite_failures.get(
                        artifact_id,
                        self.prerequisite_service.blocker_reason(artifact_id),
                    )
            else:
                details = "; ".join(artifact.blockers) or artifact.readiness_reason
                reason = f"Readiness check is blocked: {details}"
            scheduled = [item for item in scheduled if item != artifact_id]
            blocked[artifact_id] = PlannedBlock(artifact_id, reason)
            warnings.append(reason)
        collected_prerequisite_ids = {
            prerequisite_id
            for supplied in prerequisite_inputs.values()
            for prerequisite_id in supplied
            if prerequisite_id in self.registry.by_id
        }
        for artifact_id in plan.selected_ids:
            if artifact_id in collected_prerequisite_ids and artifact_id in scheduled:
                scheduled.remove(artifact_id)
                fulfilled.append(artifact_id)
        return AcquisitionPlan(
            profile=plan.profile,
            selected_ids=plan.selected_ids,
            scheduled_ids=tuple(item for item in plan.scheduled_ids if item in scheduled),
            blocked=tuple(blocked[item] for item in plan.selected_ids if item in blocked),
            warnings=tuple(dict.fromkeys(warnings)),
            requires_a09_confirmation=plan.requires_a09_confirmation and "A28" in scheduled,
            fulfilled_ids=tuple(item for item in plan.selected_ids if item in fulfilled),
        )

    def _plan_text(self, plan: AcquisitionPlan, layout: RunLayout | None = None) -> str:
        assessment = self.prerequisite_service.assess(plan.selected_ids)
        required_ids = tuple(dict.fromkeys(
            link.prerequisite_id
            for link in assessment.links
            if link.dependent_id in plan.selected_ids
        ))
        current_inputs = self._current_prerequisite_inputs()
        ready_ids = set(plan.scheduled_ids).union(plan.fulfilled_ids)
        selected_items = []
        blockers = {block.artifact_id: block.reason for block in plan.blocked}
        issues = {}
        for code, reason in blockers.items():
            issues.setdefault(reason, []).append(code)
        warnings = "".join(
            f"<p><b>{html.escape(', '.join(codes))}</b> · {html.escape(reason)}</p>"
            for reason, codes in issues.items()
        )
        for artifact_id in plan.selected_ids:
            artifact = self.registry.by_id[artifact_id]
            if artifact_id in plan.fulfilled_ids:
                status = "Collected as prerequisite"
            elif artifact_id in plan.scheduled_ids:
                status = "Ready to run"
            else:
                status = "Blocked"
            selected_items.append(
                f"<li><b>{html.escape(artifact_id)} — {html.escape(artifact.name)}</b> "
                f"<span>({status})</span></li>"
            )

        prerequisite_items = []
        for prerequisite_id in required_ids:
            prerequisite = self.registry.by_id[prerequisite_id]
            dependent_ids = tuple(dict.fromkeys(
                link.dependent_id
                for link in assessment.links
                if link.prerequisite_id == prerequisite_id
            ))
            destination = (
                layout.prerequisite_destinations.get(prerequisite_id)
                if layout is not None
                else None
            )
            validated = all(
                prerequisite_id in current_inputs.get(dependent_id, {})
                for dependent_id in dependent_ids
            )
            outcome = self._prerequisite_results.get(prerequisite_id, {}).get("status")
            if validated:
                status = "Validated for this run"
            elif prerequisite_id in self._prerequisite_results:
                status = "Collected; some required inputs remain blocked"
            else:
                status = "Collection required"
            prerequisite_items.append(
                "<li>"
                f"<b>{html.escape(prerequisite_id)} — {html.escape(prerequisite.name)}</b>"
                f"<br>Required by: {html.escape(', '.join(dependent_ids))}"
                f"<br>Collector: {html.escape(str(outcome or 'Not run'))}"
                f"<br>Status: {html.escape(status)}"
                f"<br>Output: {html.escape(str(destination.directory) if destination else 'Unavailable')}"
                "</li>"
            )

        blocked_dependents = tuple(
            item.artifact_id
            for item in plan.blocked
            if self.registry.by_id[item.artifact_id].prerequisites
        )
        if blocked_dependents:
            missing_prerequisites = tuple(dict.fromkeys(
                prerequisite_id
                for item in plan.blocked
                if item.artifact_id in blocked_dependents
                for prerequisite_id in self.registry.by_id[item.artifact_id].prerequisites
                if prerequisite_id not in current_inputs.get(item.artifact_id, {})
            ))
            if missing_prerequisites:
                names = ", ".join(
                    f"{item} — {self.registry.by_id[item].name}"
                    for item in missing_prerequisites
                )
                action = f"Collect and validate {names} before starting the blocked artifacts."
            else:
                action = "Resolve the prerequisite validation issue before starting."
        elif plan.blocked:
            action = "Resolve the selected-artifact readiness blocker before starting."
        elif len(ready_ids.intersection(plan.selected_ids)) == len(plan.selected_ids):
            action = "No additional action required."
        else:
            action = "Review the selected artifacts before starting."

        output = str(layout.run_path) if layout is not None else "Unavailable"
        case = f"{self.active_case.reference} / {self.active_case.name}" if self.active_case else "No active case"
        dependencies = ("<h3>PREREQUISITES</h3><ul>" + "".join(prerequisite_items) + "</ul>"
                        if prerequisite_items else "")
        return (
            "<h3>ACQUISITION SUMMARY</h3>"
            f"<p><b>Case:</b> {html.escape(case)}<br>"
            f"<b>Profile:</b> {html.escape(plan.profile)}<br>"
            f"<b>Selected artifacts:</b> {len(plan.selected_ids)}<br>"
            f"<b>Selected artifacts ready:</b> {len(ready_ids.intersection(plan.selected_ids))}<br>"
            f"<b>Prerequisite jobs required:</b> {len(required_ids)}</p>"
            f"{warnings}"
            "<h3>SELECTED ARTIFACTS</h3>"
            f"<ul>{''.join(selected_items) or '<li>None</li>'}</ul>"
            f"{dependencies}"
            "<h3>OUTPUT LOCATION</h3>"
            f"<p>{html.escape(output)}</p>"
            "<h3>ACTION REQUIRED</h3>"
            f"<p>{html.escape(action)}</p>"
        )

    def _show_preflight_interruption(
        self,
        plan: AcquisitionPlan,
        completed_ids: set[str],
        interrupted_id: str | None,
        error: Exception,
    ) -> None:
        logging.getLogger(__name__).error(
            "Acquisition preflight was interrupted.",
            exc_info=(type(error), error, error.__traceback__),
        )
        cancelled = isinstance(error, InterruptedError)
        outcome = "cancelled" if cancelled else "interrupted"
        detail = f"Preflight was {outcome}: {type(error).__name__}: {error}"
        for artifact_id in plan.selected_ids:
            if artifact_id in completed_ids:
                continue
            row_detail = (
                detail
                if interrupted_id is None or artifact_id == interrupted_id
                else "Not checked because preflight stopped before this artifact was checked."
            )
            self._set_artifact_check_status(artifact_id, "Not checked", row_detail)

        prior_blocks = {item.artifact_id: item.reason for item in plan.blocked}
        interrupted_plan = AcquisitionPlan(
            profile=plan.profile,
            selected_ids=plan.selected_ids,
            scheduled_ids=(),
            blocked=tuple(
                PlannedBlock(
                    artifact_id,
                    "; ".join(
                        dict.fromkeys(
                            filter(
                                None,
                                (
                                    prior_blocks.get(artifact_id),
                                    detail
                                    if interrupted_id is None or artifact_id == interrupted_id
                                    else "Plan checks did not complete; review again before starting.",
                                ),
                            )
                        )
                    ),
                )
                for artifact_id in plan.selected_ids
            ),
            warnings=tuple(dict.fromkeys((*plan.warnings, detail))),
            requires_a09_confirmation=False,
        )
        self._invalidate_plan_review()
        self.plan_summary.setPlainText(
            self._compact_acquisition_summary(
                interrupted_plan,
                action_override="Action required: Preflight was interrupted; review again.",
            )
        )
        self._update_acquisition_controls(interrupted_plan)
        self.acquisition_start_reason.setText(
            "Preflight was interrupted; review the plan again before starting."
        )
        self.statusBar().showMessage(detail, 10000)
        self._filter_artifacts()
        self._filter_catalogue()

    def review_plan(self, *, show_dialog: bool = True) -> None:
        try:
            if self.active_case is None:
                raise ServiceError("Open or create a case before reviewing an acquisition.")
            plan = self._current_plan()
            self._sync_artifact_check_context(plan)
            for artifact_id in plan.selected_ids:
                self._set_artifact_check_status(
                    artifact_id,
                    "Checking…",
                    "Preflight checks are running; no artifact collection has started.",
                )
            self.artifact_table.viewport().repaint()
            self.catalogue_table.viewport().repaint()

            check_reasons = {
                block.artifact_id: [block.reason] for block in plan.blocked
            }
            shared_errors: list[str] = []
            try:
                StorageService.validate_parent(self._storage_parent())
            except (ServiceError, OSError) as exc:
                shared_errors.append(f"Output location check failed: {exc}")

            elevation_error = ""
            if os.name == "nt" and any(
                self.registry.by_id[artifact_id].requires_elevation
                for artifact_id in plan.selected_ids
            ):
                try:
                    if not is_windows_administrator():
                        elevation_error = (
                            "Administrator access is required. Restart with launch.bat, "
                            "then review the plan again."
                        )
                except ElevationError as exc:
                    elevation_error = f"Administrator access could not be verified: {exc}"
                except Exception as exc:
                    self._show_preflight_interruption(plan, set(), None, exc)
                    return

            completed_ids: set[str] = set()
            for artifact_id in plan.selected_ids:
                reasons = check_reasons.setdefault(artifact_id, [])
                reasons.extend(shared_errors)
                if elevation_error and self.registry.by_id[artifact_id].requires_elevation:
                    reasons.append(elevation_error)
                try:
                    self.collector_adapter.preflight(self.registry.by_id[artifact_id])
                except ServiceError as exc:
                    reasons.append(str(exc))
                except Exception as exc:
                    self._show_preflight_interruption(
                        plan,
                        completed_ids,
                        artifact_id,
                        exc,
                    )
                    return

                reasons[:] = list(dict.fromkeys(reasons))
                if reasons:
                    detail = "Checks completed; blocked: " + "; ".join(reasons)
                else:
                    detail = (
                        "Checks completed. This does not mean the artifact is ready to collect "
                        "or that collection succeeded."
                    )
                self._set_artifact_check_status(artifact_id, "Checked", detail)
                completed_ids.add(artifact_id)
                self.artifact_table.viewport().repaint()
                self.catalogue_table.viewport().repaint()

            blocks = {
                block.artifact_id: block.reason for block in plan.blocked
            }
            for artifact_id, reasons in check_reasons.items():
                if reasons:
                    blocks[artifact_id] = "; ".join(reasons)
            blocked_ids = set(blocks)
            self._filter_artifacts()
            self._filter_catalogue()
            plan = AcquisitionPlan(
                profile=plan.profile,
                selected_ids=plan.selected_ids,
                scheduled_ids=tuple(
                    artifact_id
                    for artifact_id in plan.scheduled_ids
                    if artifact_id not in blocked_ids
                ),
                blocked=tuple(
                    PlannedBlock(artifact_id, blocks[artifact_id])
                    for artifact_id in plan.selected_ids
                    if artifact_id in blocks
                ),
                warnings=tuple(
                    dict.fromkeys(
                        (
                            *plan.warnings,
                            *(blocks[artifact_id] for artifact_id in plan.selected_ids if artifact_id in blocks),
                        )
                    )
                ),
                requires_a09_confirmation=plan.requires_a09_confirmation,
                fulfilled_ids=plan.fulfilled_ids,
            )
            try:
                layout = self._layout_for_plan(plan)
            except (ServiceError, OSError) as exc:
                destination_error = f"Output destination check failed: {exc}"
                for artifact_id in plan.selected_ids:
                    self._set_artifact_check_status(
                        artifact_id,
                        "Checked",
                        self._artifact_check_details[artifact_id] + f"\n{destination_error}",
                    )
                destination_blocks = tuple(
                    PlannedBlock(
                        artifact_id,
                        "; ".join(
                            dict.fromkeys(
                                filter(
                                    None,
                                    (
                                        blocks.get(artifact_id),
                                        destination_error,
                                    ),
                                )
                            )
                        ),
                    )
                    for artifact_id in plan.selected_ids
                )
                blocked_plan = AcquisitionPlan(
                    profile=plan.profile,
                    selected_ids=plan.selected_ids,
                    scheduled_ids=(),
                    blocked=destination_blocks,
                    warnings=tuple(dict.fromkeys((*plan.warnings, destination_error))),
                    requires_a09_confirmation=False,
                )
                self._invalidate_plan_review()
                self.plan_summary.setPlainText(
                    self._compact_acquisition_summary(
                        blocked_plan,
                        output_override="Unavailable.",
                        action_override="Action required: Check the output destination.",
                    )
                )
                self._update_acquisition_controls(blocked_plan)
                self.acquisition_start_reason.setText(destination_error)
                self.statusBar().showMessage(destination_error, 10000)
                self._filter_artifacts()
                self._filter_catalogue()
                return
            message = self._plan_text(plan, layout)
            if layout.requires_storage_confirmation:
                message += (
                    "<p>This case uses a legacy storage layout. Historical paths remain unchanged. "
                    "Confirm the displayed destination for this new run.</p>"
                )
            if show_dialog:
                requires_prerequisites = any(
                    self.registry.by_id[artifact_id].prerequisites
                    and not all(
                        prerequisite_id
                        in self._current_prerequisite_inputs().get(artifact_id, {})
                        for prerequisite_id in self.registry.by_id[artifact_id].prerequisites
                    )
                    for artifact_id in plan.selected_ids
                )
                dialog_action = None
                if self.active_case and self.active_case.status == "open":
                    if plan.profile == "Standard" and requires_prerequisites:
                        dialog_action = ("Check Prerequisite Policy", "prerequisites")
                    elif not plan.blocked and (plan.scheduled_ids or plan.fulfilled_ids):
                        caption = (
                            "Start Acquisition"
                            if plan.profile in {"Quick", "Standard"}
                            else "Start acquisition"
                        )
                        dialog_action = (caption, "start")
                    elif requires_prerequisites:
                        dialog_action = ("Review prerequisites", "prerequisites")
                dialog = AcquisitionPlanDialog(
                    self,
                    "Acquisition plan",
                    "",
                    message,
                    confirmation=layout.requires_storage_confirmation,
                    confirmation_action=(
                        dialog_action
                        if layout.requires_storage_confirmation
                        and plan.profile in {"Quick", "Standard"}
                        else None
                    ),
                )
                if not layout.requires_storage_confirmation and dialog_action is not None:
                    dialog.offer_action(
                        dialog_action[0],
                        dialog_action[1],
                        hide_keep_plan=plan.profile in {"Quick", "Standard"},
                    )
                if dialog.exec() != QDialog.DialogCode.Accepted:
                    dialog.deleteLater()
                    self._invalidate_plan_review()
                    self._update_selection_summary(plan, layout)
                    if layout.requires_storage_confirmation:
                        self.acquisition_start_reason.setText(
                            "The legacy storage destination was not confirmed. Review the plan again to continue."
                        )
                    return
                self._reviewed_storage_confirmed = True
                dialog.deleteLater()
            self._pending_prerequisite_layout = layout
            self._pending_prerequisite_signature = self._selection_signature()
            self._reviewed_plan = plan
            self._reviewed_layout = layout
            self._reviewed_signature = self._selection_signature()
            self._reviewed_check_context = self._artifact_check_context_signature(plan)
            if not layout.requires_storage_confirmation:
                self._reviewed_storage_confirmed = True
            self._update_selection_summary(plan, layout)
            self.audit.record(
                "acquisition.plan_reviewed",
                case_id=self.active_case.case_id if self.active_case else None,
                details={
                    "profile": plan.profile,
                    "selected": plan.selected_ids,
                    "scheduled": plan.scheduled_ids,
                    "blocked": [
                        {"artifact_id": item.artifact_id, "reason": item.reason}
                        for item in plan.blocked
                    ],
                    "run_path": str(layout.run_path),
                    "legacy_storage_confirmed": layout.requires_storage_confirmation,
                },
            )
            if show_dialog and dialog.requested_action == "start":
                self.start_acquisition()
            elif show_dialog and dialog.requested_action == "prerequisites":
                self.review_prerequisite_collection()
        except ServiceError as exc:
            self._error(exc)

    def start_acquisition(self) -> None:
        if self.active_run_id is not None:
            return
        if self.active_case is None:
            QMessageBox.warning(self, "Case required", "Open or create a case before starting an acquisition.")
            return
        if self.active_case.status != "open":
            QMessageBox.warning(self, "Case closed", "Reopen the active case before starting an acquisition.")
            return
        try:
            if self._reviewed_plan is not None and not self._revalidate_prerequisite_inputs():
                self.review_plan(show_dialog=False)
                self.acquisition_start_reason.setText(
                    "Prerequisite exports failed revalidation. Review the refreshed plan before starting."
                )
                return
            if self._reviewed_plan is not None:
                current_plan = self._current_plan()
                self._sync_artifact_check_context(current_plan)
                current_check_context = self._artifact_check_context_signature(current_plan)
                if (
                    current_check_context != self._reviewed_check_context
                    or any(
                        self._artifact_check_status[artifact_id] != "Checked"
                        for artifact_id in current_plan.selected_ids
                    )
                ):
                    self._invalidate_plan_review()
                    self._update_selection_summary()
                    self.acquisition_start_reason.setText(
                        "The reviewed checks are stale or incomplete. Review the current plan before starting."
                    )
                    return
            if (
                self._reviewed_plan is None
                or self._reviewed_layout is None
                or self._reviewed_signature != self._selection_signature()
            ):
                self._invalidate_plan_review()
                self._update_selection_summary()
                self.acquisition_start_reason.setText(
                    "The selection, case, or destination changed. Review the current plan before starting."
                )
                return
            plan = self._reviewed_plan
            layout = self._reviewed_layout
            if not plan.scheduled_ids:
                self.acquisition_start_reason.setText(
                    "No artifacts can be scheduled. Review the blocked-artifact reasons in the plan."
                )
                return
            try:
                if os.name == "nt" and not is_windows_administrator():
                    raise ServiceError(
                        "Administrator access is no longer available. Restart with launch.bat, then review the plan again."
                    )
            except ElevationError as exc:
                raise ServiceError(f"Could not verify administrator access: {exc}") from exc
            validated_parent = StorageService.validate_parent(self._storage_parent())
            if validated_parent != layout.storage_parent:
                raise ServiceError("The selected storage parent changed after review.")
            reuse_prerequisite_run = (
                self._prerequisite_run_id == layout.run_id
                and self._prerequisite_run_signature == self._selection_signature()
                and layout.run_path.is_dir()
                and not layout.run_path.is_symlink()
            )
            if (layout.run_path.exists() or layout.run_path.is_symlink()) and not reuse_prerequisite_run:
                raise ServiceError(
                    f"The reviewed run destination is no longer available: {layout.run_path}"
                )
            readiness_errors = [
                finding.detail
                for finding in self.readiness.probe(validated_parent)
                if finding.severity == "error"
            ]
            if readiness_errors:
                raise ServiceError("Readiness changed since review: " + "; ".join(readiness_errors))
            for artifact_id in plan.scheduled_ids:
                self.collector_adapter.preflight(self.registry.by_id[artifact_id])
                if self.registry.by_id[artifact_id].prerequisites and not all(
                    prerequisite_id
                    in self._current_prerequisite_inputs().get(artifact_id, {})
                    for prerequisite_id in self.registry.by_id[artifact_id].prerequisites
                ):
                    raise ServiceError(
                        f"{artifact_id} is still blocked because its prerequisite inputs are not validated."
                    )
            if not self._reviewed_storage_confirmed:
                raise ServiceError(
                    "The reviewed storage destination was not confirmed. Review the plan again before starting."
                )
            run_id = layout.run_id
            prerequisite_inputs = self._current_prerequisite_inputs()
            if reuse_prerequisite_run:
                run_path = layout.run_path
                self.run_store.update_run_plan(
                    run_id,
                    run_path,
                    plan,
                    layout,
                    prerequisite_inputs,
                )
            else:
                run_path = self.run_store.create_run(
                    self.active_case,
                    plan,
                    layout,
                    storage_confirmed=self._reviewed_storage_confirmed,
                )
            self.active_run_id = run_id
            self.active_run_path = run_path
            self._run_plan = plan
            self._run_destinations = dict(layout.destinations)
            self._run_prerequisite_inputs = prerequisite_inputs
            self._monitor_run_id = run_id
            self.run_queue = list(plan.scheduled_ids)
            self.run_logs = {}
            self.run_stdout = {}
            self.run_stderr = {}
            self._diagnostic_lines.clear()
            self.diagnostics.clear()
            self._diagnostics_run_id = run_id
            for block in plan.blocked:
                self._append_diagnostics(
                    f"[{block.artifact_id}] PREFLIGHT BLOCKED: {block.reason}"
                )
            self.run_cancelled = False
            self.cancel_current = False
            self.a09_confirmed = "A28" in plan.scheduled_ids
            self.run_store.mark_run_started(run_id, run_path)
            self.navigate("monitor")
            self.monitor_status.setText(
                f"Run {self._readable_run_reference(run_id)} is starting."
            )
            self._update_acquisition_controls()
            self.refresh_activity_timeline()
            self._start_next_job()
        except ServiceError as exc:
            self._invalidate_plan_review()
            self._update_selection_summary()
            self.acquisition_start_reason.setText(
                f"Preflight changed or failed: {exc} Review again after resolving the issue."
            )
        except OSError as exc:
            self._invalidate_plan_review()
            self._update_selection_summary()
            self.acquisition_start_reason.setText(
                f"Destination or startup preflight failed: {exc} Review again after resolving the issue."
            )
        except sqlite3.Error as exc:
            self._error(exc)

    def _start_next_job(self) -> None:
        if self.active_run_id is None or self.active_run_path is None:
            return
        if self.run_cancelled or not self.run_queue:
            self._finish_run()
            return
        artifact_id = self.run_queue.pop(0)
        self._process_handled = False
        artifact = self.registry.by_id[artifact_id]
        try:
            destination = self._run_destinations[artifact_id]
            invocation = self.collector_adapter.build_invocation(
                artifact,
                destination,
                confirm_a09=self.a09_confirmed if artifact_id == "A28" else False,
                prerequisite_inputs=self._run_prerequisite_inputs.get(artifact_id),
                run_id=self.active_run_id,
                case_id=self.active_case.case_id if self.active_case else None,
                case_reference=(
                    self.active_case.reference if self.active_case else None
                ),
                profile=self._run_plan.profile if self._run_plan else None,
            )
        except (ServiceError, OSError) as exc:
            self._complete_process(
                None,
                artifact_id,
                None,
                "preflight_blocked",
                f"Collector invocation preflight failed: {exc}",
            )
            QTimer.singleShot(0, self._start_next_job)
            return
        process = QProcess(self)
        self.current_process = process
        self._process_handled = False
        process.setProgram(invocation.executable)
        process.setArguments(list(invocation.arguments))
        process.setWorkingDirectory(str(invocation.working_directory))
        process.setProperty(
            "custos_elevated_control_directory",
            invocation.environment.get("CUSTOS_ELEVATED_CONTROL_DIR", ""),
        )
        environment = QProcessEnvironment.systemEnvironment()
        for key, value in invocation.environment.items():
            environment.insert(key, value)
        process.setProcessEnvironment(environment)
        process.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        process.readyReadStandardOutput.connect(lambda: self._read_process_output(process, artifact_id, False))
        process.readyReadStandardError.connect(lambda: self._read_process_output(process, artifact_id, True))
        process.started.connect(lambda: self._process_started(process, artifact_id, invocation.stdin_payload))
        process.finished.connect(
            lambda code, status: self._process_finished(process, artifact_id, code, status)
        )
        process.errorOccurred.connect(lambda error: self._process_error(process, artifact_id, error))
        self.monitor_status.setText(f"Running {artifact_id} — {artifact.name}")
        try:
            self.run_store.append_log(
                self.active_run_path,
                f"[{artifact_id}] Starting {artifact.name} at {destination.directory}",
            )
        except ServiceError as exc:
            self._append_diagnostics(f"[{artifact_id}] Could not persist run log: {exc}")
        process.start()
        self.refresh_monitor()

    def _process_started(self, process: QProcess, artifact_id: str, stdin_payload: str | None) -> None:
        if self.active_run_id is None or self._process_handled:
            return
        self.acquisition.mark_job_started(self.active_run_id, artifact_id)
        self._append_diagnostics(f"[{artifact_id}] Started.")
        self.refresh_monitor(self.active_run_id)
        if stdin_payload is not None:
            process.write(stdin_payload.encode("utf-8"))
        process.closeWriteChannel()

    def _read_process_output(self, process: QProcess, artifact_id: str, stderr: bool) -> None:
        payload = process.readAllStandardError() if stderr else process.readAllStandardOutput()
        text = bytes(payload).decode("utf-8", errors="replace")
        if not text:
            return
        channel = self.run_stderr if stderr else self.run_stdout
        channel[artifact_id] = (channel.get(artifact_id, "") + text)[-100_000:]
        self.run_logs[artifact_id] = (
            f"[stdout]\n{self.run_stdout.get(artifact_id, '')}\n"
            f"[stderr]\n{self.run_stderr.get(artifact_id, '')}"
        )[-100_000:]
        label = "stderr" if stderr else "stdout"
        line = f"[{artifact_id} {label}] {text.rstrip()}"
        self._append_diagnostics(line)

    def _process_error(self, process: QProcess, artifact_id: str, error: QProcess.ProcessError) -> None:
        if error == QProcess.ProcessError.FailedToStart:
            self._complete_process(
                process,
                artifact_id,
                None,
                "failed_to_start",
                f"Process failed to start: {process.errorString()}",
            )

    def _process_finished(
        self,
        process: QProcess,
        artifact_id: str,
        exit_code: int,
        exit_status: QProcess.ExitStatus,
    ) -> None:
        if self._process_handled:
            return
        self._read_process_output(process, artifact_id, False)
        self._read_process_output(process, artifact_id, True)
        cancelled = self.cancel_current or self.run_cancelled
        if cancelled:
            status = "cancelled"
            reason = "Collection was cancelled; partial output was retained."
        else:
            destination = self._run_destinations[artifact_id]
            result = self.collector_adapter.interpret_result(
                self.registry.by_id[artifact_id],
                destination,
                exit_code,
                self.run_stdout.get(artifact_id, ""),
                self.run_stderr.get(artifact_id, ""),
                crashed=exit_status == QProcess.ExitStatus.CrashExit,
            )
            status = result.status
            reason = result.reason
        self._complete_process(
            process,
            artifact_id,
            exit_code,
            status,
            reason,
        )

    def _complete_process(
        self,
        process: QProcess | None,
        artifact_id: str,
        exit_code: int | None,
        status: str,
        error_text: str,
    ) -> None:
        if self._process_handled or self.active_run_id is None:
            return
        self._process_handled = True
        try:
            self.run_store.finish_job(
                self.active_run_id,
                artifact_id,
                status,
                exit_code,
                self.run_logs.get(artifact_id, ""),
                error_text,
            )
            if self.active_run_path is not None:
                self.run_store.update_job_manifest(self.active_run_path, artifact_id, status, error_text)
        except (ServiceError, sqlite3.Error, OSError) as exc:
            self._append_diagnostics(f"[{artifact_id}] Could not persist job status: {exc}")
        status_text = status.replace("_", " ").upper()
        self._append_diagnostics(
            f"[{artifact_id}] {status_text} (exit {exit_code if exit_code is not None else 'not started'})."
        )
        if error_text:
            self._append_diagnostics(f"[{artifact_id}] Reason: {error_text}")
        if process is not None:
            control_directory = process.property("custos_elevated_control_directory")
            if control_directory:
                try:
                    self.collector_adapter.cleanup_invocation(Path(str(control_directory)))
                except ServiceError as exc:
                    self._append_diagnostics(
                        f"[{artifact_id}] Could not clean up the collector relay: {exc}"
                    )
        if self.active_run_path is not None:
            try:
                details = self.run_logs.get(artifact_id, "")
                self.run_store.append_log(
                    self.active_run_path,
                    f"[{artifact_id}] {status_text}: {error_text}\n{details}".rstrip(),
                )
            except ServiceError as exc:
                self._append_diagnostics(f"[{artifact_id}] Could not persist run log: {exc}")
        self.current_process = None
        if process is not None:
            process.deleteLater()
        self.cancel_current = False
        self.refresh_monitor()
        QTimer.singleShot(0, self._start_next_job)

    def cancel_current_job(self) -> None:
        if self.current_process is None or self.current_process.state() == QProcess.ProcessState.NotRunning:
            self._success("There is no active job to cancel.")
            return
        if self._prerequisite_job_active:
            self._prerequisite_cancel_current = True
            try:
                self._request_process_cancellation(self.current_process)
            except ServiceError as exc:
                self._prerequisite_cancel_current = False
                self._error(exc)
                return
            self._success("Cancellation requested for the current prerequisite job.")
            return
        self.cancel_current = True
        try:
            self._request_process_cancellation(self.current_process)
        except ServiceError as exc:
            self.cancel_current = False
            self._error(exc)
            return
        self._success("Cancellation requested for the current job.")

    def _request_process_cancellation(self, process: QProcess) -> None:
        control_directory = process.property("custos_elevated_control_directory")
        if control_directory:
            self.collector_adapter.request_cancel(Path(str(control_directory)))
            return
        process.terminate()
        QTimer.singleShot(
            2500,
            lambda: process.kill()
            if process.state() != QProcess.ProcessState.NotRunning
            else None,
        )

    def cancel_entire_run(self) -> None:
        if self.active_run_id is None:
            self._success("There is no active run to cancel.")
            return
        if self._prerequisite_job_active:
            self._prerequisite_cancel_requested = True
            process = self._prerequisite_process
            if process and process.state() != QProcess.ProcessState.NotRunning:
                try:
                    self._request_process_cancellation(process)
                except ServiceError as exc:
                    self._prerequisite_cancel_requested = False
                    self._error(exc)
                    return
            else:
                QTimer.singleShot(0, self._start_next_prerequisite_job)
            self._success("Prerequisite cancellation requested; completed and partial outputs are retained.")
            return
        process = self.current_process
        if process and process.state() != QProcess.ProcessState.NotRunning:
            self.cancel_current = True
            try:
                self._request_process_cancellation(process)
            except ServiceError as exc:
                self.cancel_current = False
                self._error(exc)
                return
        else:
            self.run_cancelled = True
            self.run_queue.clear()
            self._finish_run()
            self._success("Cancellation requested; completed and partial outputs are retained.")
            return
        self.run_cancelled = True
        self.run_queue.clear()
        self._success("Cancellation requested; completed and partial outputs are retained.")

    def _finish_run(self) -> None:
        run_id = self.active_run_id
        run_path = self.active_run_path
        if run_id is None or run_path is None:
            return
        with self.database.connect() as connection:
            statuses = [
                row["status"]
                for row in connection.execute("SELECT status FROM run_jobs WHERE run_id=?", (run_id,))
            ]
        successful = sum(item == "succeeded" for item in statuses)
        partial = sum(item == "partial" for item in statuses)
        failed = sum(
            item in {"failed", "preflight_blocked", "failed_to_start", "output_validation_failed"}
            for item in statuses
        )
        cancelled = sum(item == "cancelled" for item in statuses)
        blocked = len(self._run_plan.blocked) if self._run_plan is not None else 0
        if self.run_cancelled:
            status = "cancelled"
        elif statuses and successful == len(statuses) and not blocked:
            status = "succeeded"
        elif successful or partial or cancelled or blocked:
            status = "partial"
        else:
            status = "failed"
        summary = (
            f"{successful} successful, {partial} partial, {failed} failed, "
            f"{cancelled} cancelled, {blocked} preflight blocked."
        )
        if self.run_cancelled:
            skipped = sum(item == "queued" for item in statuses)
            summary += f" {skipped} queued job(s) were skipped."
        try:
            self.run_store.finish_run(run_id, run_path, status, summary)
            if self.run_cancelled:
                message = f"Acquisition cancelled ({summary})"
                tone = "warning"
            elif failed:
                message = f"Acquisition finished with failures ({summary})"
                tone = "error"
            elif partial:
                message = f"Acquisition finished with partial results ({summary})"
                tone = "warning"
            elif cancelled:
                message = f"Acquisition finished with cancelled jobs ({summary})"
                tone = "warning"
            elif blocked:
                message = f"Acquisition finished with blocked artifacts ({summary})"
                tone = "warning"
            else:
                message = f"Acquisition completed successfully ({summary})"
                tone = "success"
            self.monitor_status.setText(message)
            self._append_diagnostics(message)
            if self.stack.currentWidget() is not self.pages["monitor"]:
                self._notify(message, tone, title=self._activity_title(f"acquisition.{status}"))
        except (ServiceError, sqlite3.Error, OSError) as exc:
            self._error(exc)
        self.active_run_id = None
        self.active_run_path = None
        self._run_plan = None
        self._run_destinations = {}
        self.current_process = None
        self.refresh_history()
        self.refresh_monitor(run_id)
        self._listing_key = None
        try:
            self.refresh_output_cases(
                refresh_files=self.stack.currentWidget() is self.pages["outputs"]
            )
        except (ServiceError, sqlite3.Error, OSError) as exc:
            self._error(exc)
        self.refresh_activity_timeline()
        self._update_dashboard_metrics()
        self._invalidate_plan_review()
        self._update_selection_summary()
        self._update_acquisition_controls()

    def _append_diagnostics(self, text: str) -> None:
        if text:
            for line in text.splitlines() or [text]:
                self._diagnostic_lines.append(line[-4000:])
            self._filter_diagnostics()

    def copy_diagnostics(self) -> None:
        text = "\n".join(self._diagnostic_lines)
        if not text:
            self._success("There are no diagnostics to copy.")
            return
        QApplication.clipboard().setText(text)
        self._success("Diagnostics copied.")

    @staticmethod
    def _job_caption(job):
        code = str(job["artifact_id"]).removeprefix("PREREQUISITE:")
        name = job["artifact_name"]
        return name if name.startswith(code) else f"{code} · {name}"

    def refresh_monitor(self, run_id: str | None = None) -> None:
        if run_id is not None:
            self._monitor_run_id = run_id
        target = run_id if run_id is not None else self.active_run_id
        self.monitor_current_detail.setToolTip("")
        self.monitor_copy_path.hide()
        self.monitor_copy_path.setToolTip("")
        self.monitor_current_progress.show()
        self.monitor_current_artifact.setToolTip("Current collector")
        if target is None:
            self._monitor_run_active = False
            self._monitor_started_at = None
            self._monitor_completed_at = None
            self._monitor_state(False)
            self.monitor_metrics["queued"].set_value("0")
            self.monitor_metrics["running"].set_value("0")
            self.monitor_metrics["succeeded"].set_value("0")
            self.monitor_metrics["partial"].set_value("0")
            self.monitor_metrics["failed"].set_value("0")
            self.monitor_metrics["skipped"].set_value("0")
            self.monitor_metrics["cancelled"].set_value("0")
            self.cancel_current_button.setEnabled(False)
            self.cancel_run_button.setEnabled(False)
            self.monitor_current_artifact.setText("Waiting for acquisition")
            self.monitor_current_detail.setText("The current artifact and progress will appear here.")
            self.monitor_current_progress.setValue(0)
            self.monitor_current_progress.setToolTip(
                "Progress measures jobs processed; successful, partial, failed, and cancelled outcomes are shown separately."
            )
            return
        with self.database.connect() as connection:
            run = connection.execute("SELECT * FROM runs WHERE run_id=?", (target,)).fetchone()
            job_rows = connection.execute(
                "SELECT artifact_id, artifact_name, status, exit_code, started_at, completed_at, error_text "
                "FROM run_jobs WHERE run_id=? ORDER BY sequence",
                (target,),
            ).fetchall()
            rows: list[Any] = list(job_rows)
            events = connection.execute(
                "SELECT timestamp, severity, action, details_json, case_id, run_id FROM audit_events "
                "WHERE run_id=? ORDER BY timestamp",
                (target,),
            ).fetchall()
        if run is None:
            self._monitor_state(False)
            self._monitor_run_id = None
            return
        try:
            run_metadata = GuiRunStore._read_manifest(Path(str(run["output_path"])))
        except ServiceError as exc:
            run_metadata = {}
            self._append_diagnostics(
                f"[{target}] Could not load prerequisite jobs for the monitor: {exc}"
            )
        existing_job_ids = {str(row["artifact_id"]) for row in job_rows}
        for job in run_metadata.get("required_prerequisite_jobs", []):
            artifact_id = job.get("artifact_id")
            if not isinstance(artifact_id, str) or artifact_id in existing_job_ids:
                continue
            artifact = self.registry.by_id.get(artifact_id)
            rows.append(
                {
                    "artifact_id": f"PREREQUISITE:{artifact_id}",
                    "artifact_name": (
                        f"{artifact_id} — {artifact.name} (Prerequisite)"
                        if artifact is not None
                        else f"{artifact_id} (Prerequisite)"
                    ),
                    "status": str(job.get("status", "queued")),
                    "exit_code": job.get("exit_code"),
                    "started_at": job.get("started_at"),
                    "completed_at": job.get("completed_at"),
                    "error_text": str(job.get("error", "")),
                }
            )

        self._monitor_rows = list(rows)
        blocked_rows: list[dict[str, str]] = []
        try:
            blocked_value = json.loads(str(run["blocked_json"] or "[]"))
            if isinstance(blocked_value, list):
                blocked_rows = [
                    {
                        "artifact_id": str(item["artifact_id"]),
                        "reason": str(item.get("reason", "")),
                    }
                    for item in blocked_value
                    if isinstance(item, dict) and isinstance(item.get("artifact_id"), str)
                ]
        except json.JSONDecodeError as exc:
            self._append_diagnostics(
                f"[{target}] Could not read blocked artifacts from the run record: {exc}"
            )
        self._monitor_started_at = self._parse_timestamp(run["started_at"] or run["created_at"])
        self._monitor_completed_at = self._parse_timestamp(run["completed_at"])
        self._monitor_run_active = run["status"] in {"queued", "running"} and self.active_run_id == target
        case = self.case_service.get(run["case_id"])
        run_reference = self._readable_run_reference(str(target))
        started_text, started_tooltip = self._local_timestamp(run["started_at"] or run["created_at"])
        status_messages = {
            "failed": "Acquisition finished with failures",
            "partial": "Acquisition finished with partial results",
            "succeeded": "Acquisition completed successfully",
            "cancelled": "Acquisition cancelled",
            "prerequisites_collected": "Prerequisites collected · awaiting Start Acquisition",
        }
        summary = run["error_summary"] or ""
        status_text = status_messages.get(run["status"])
        if status_text is None:
            status_text = f"{run_reference} · {run['status'].replace('_', ' ').title()}"
        if blocked_rows:
            if run["status"] == "succeeded":
                status_text = "Acquisition completed with selected artifacts blocked"
            else:
                status_text += f" · {len(blocked_rows)} selected artifact(s) blocked before execution"
        self.monitor_status.setText(
            status_text
        )
        self.monitor_status.setToolTip(summary)
        self.monitor_run_meta.setText(
            f"{case.name} · {run['profile']} · {run_reference} · Started {started_text} UTC"
        )
        self.monitor_run_meta.setToolTip(
            f"Run reference (UTC): {run_reference}\nInternal run ID: {target}\n"
            f"Stored timestamp: {started_tooltip}\n"
            f"Output location: {run['output_path']}"
        )
        run_tone = {
            "running": "info",
            "queued": "neutral",
            "succeeded": "ready",
            "partial": "warning",
            "failed": "error",
            "cancelled": "neutral",
            "prerequisites_collected": "info",
            "blocked": "warning",
        }.get(run["status"], "neutral")
        run_badge = {
            "failed": "Finished with failures",
            "partial": "Partial results",
            "succeeded": "Successful",
        }.get(run["status"], run["status"].replace("_", " ").title())
        if blocked_rows and run["status"] == "succeeded":
            run_badge = "Completed with blocked selections"
            run_tone = "warning"
        self.monitor_run_badge.set_status(run_badge, run_tone)
        self.monitor_table.setRowCount(len(rows) + len(blocked_rows))
        counts = {
            "queued": 0,
            "running": 0,
            "succeeded": 0,
            "partial": 0,
            "failed": 0,
            "preflight_blocked": 0,
            "failed_to_start": 0,
            "output_validation_failed": 0,
            "cancelled": 0,
        }
        current_row: sqlite3.Row | None = None
        completed_count = 0
        for row_index, row in enumerate(rows):
            status = row["status"]
            if status in counts:
                counts[status] += 1
            if status in {
                "succeeded", "partial", "failed", "preflight_blocked", "failed_to_start",
                "output_validation_failed", "cancelled",
            }:
                completed_count += 1
            if current_row is None and (
                status == "running" or (status == "queued" and self._monitor_run_active)
            ):
                current_row = row
            caption = self._job_caption(row)
            details = (f"{caption}\nExit code: {row['exit_code'] if row['exit_code'] is not None else 'Unavailable'}"
                       f"\nOutput location: {run['output_path']}")
            self._set_table_item(self.monitor_table, row_index, 0, caption, row["artifact_id"], details)
            is_skipped = status == "queued" and run["status"] == "cancelled"
            status_text, status_tone = (
                ("Skipped", "neutral") if is_skipped else self._run_job_status(status)
            )
            badge = StatusBadge(status_text, status_tone)
            if row["error_text"]:
                badge.setToolTip(row["error_text"])
            self.monitor_table.setCellWidget(row_index, 1, badge)
            started, started_tip = self._local_timestamp(row["started_at"] or "")
            self._set_table_item(
                self.monitor_table, row_index, 2, started if row["started_at"] else "—",
                tooltip=f"Stored timestamp: {started_tip}" if row["started_at"] else "",
            )
            duration = self._duration_text(row["started_at"], row["completed_at"])
            self._set_table_item(self.monitor_table, row_index, 3, duration)
        for offset, blocked in enumerate(blocked_rows, start=len(rows)):
            artifact_id = blocked["artifact_id"]
            artifact = self.registry.by_id.get(artifact_id)
            name = artifact.name if artifact is not None else artifact_id
            self._set_table_item(
                self.monitor_table,
                offset,
                0,
                f"{artifact_id} · {name}",
                artifact_id,
                blocked["reason"],
            )
            status, tone, presentation_detail = (
                self._artifact_presentation(artifact_id)
                if artifact is not None
                else ("Blocked", "warning", blocked["reason"])
            )
            badge = StatusBadge(status, tone)
            badge.setToolTip("\n".join(filter(None, (blocked["reason"], presentation_detail))))
            self.monitor_table.setCellWidget(offset, 1, badge)
            self._set_table_item(self.monitor_table, offset, 2, "—", artifact_id, blocked["reason"])
            self._set_table_item(self.monitor_table, offset, 3, "Not started", artifact_id, blocked["reason"])
        for key in ("queued", "running", "succeeded", "cancelled"):
            count = 0 if key == "queued" and run["status"] == "cancelled" else counts[key]
            self.monitor_metrics[key].set_value(str(count))
        self.monitor_metrics["partial"].set_value(str(counts["partial"]))
        self.monitor_metrics["failed"].set_value(
            str(
                counts["failed"] + counts["preflight_blocked"] + counts["failed_to_start"]
                + counts["output_validation_failed"]
            )
        )
        self.monitor_metrics["skipped"].set_value(
            str(counts["queued"] if run["status"] == "cancelled" else 0)
        )
        if run["status"] == "cancelled":
            completed_count += counts["queued"]
        total = len(rows)
        self.monitor_current_progress.setValue(int(completed_count / total * 100) if total else 0)
        if run["status"] in {"succeeded", "partial"}:
            folder = str(run["output_path"] or "")
            self.monitor_current_progress.hide()
            self.monitor_current_artifact.setText("Acquisition completed")
            self.monitor_current_artifact.setToolTip("")
            self.monitor_current_detail.setText(f"Output folder: {folder or 'Unavailable'}")
            self.monitor_current_detail.setToolTip(folder)
            self.monitor_copy_path.setToolTip(folder)
            self.monitor_copy_path.setVisible(bool(folder))
        elif current_row is not None:
            self.monitor_current_artifact.setText(
                self._job_caption(current_row)
            )
            self.monitor_current_detail.setText(
                "Currently running" if current_row["status"] == "running" else "Next in the acquisition queue"
            )
        else:
            issue_row = next(
                (
                    row for row in rows
                    if row["status"] != "succeeded" and row["error_text"]
                ),
                None,
            )
            if self._monitor_run_active:
                self.monitor_current_artifact.setText("Preparing next collector")
                self.monitor_current_detail.setText(f"{completed_count} of {total} collector jobs finished.")
            elif run["status"] == "prerequisites_collected":
                self.monitor_current_artifact.setText("Prerequisites collected")
                self.monitor_current_detail.setText(
                    "Start Acquisition to run the reviewed, ready selected artifacts."
                )
            elif issue_row is not None:
                reason = str(issue_row["error_text"]).strip()
                self.monitor_current_artifact.setText(
                    self._job_caption(issue_row)
                )
                self.monitor_current_detail.setText(
                    reason if len(reason) <= 220 else reason[:217].rstrip() + "..."
                )
                self.monitor_current_detail.setToolTip(reason)
            else:
                self.monitor_current_artifact.setText(
                    "Run cancelled" if run["status"] == "cancelled" else (
                        "Acquisition finished with failures"
                        if run["status"] == "failed"
                        else "Run complete"
                    )
                )
                if run["status"] in {"failed", "partial"} and summary:
                    self.monitor_current_detail.setText(summary)
                elif run["status"] == "cancelled" and counts["queued"]:
                    self.monitor_current_detail.setText(
                        f"{counts['queued']} queued collector(s) were skipped; completed and partial outputs are retained."
                    )
                else:
                    self.monitor_current_detail.setText(f"{completed_count} of {total} collector jobs finished.")
        self.cancel_current_button.setEnabled(self._monitor_run_active and self.current_process is not None)
        self.cancel_run_button.setEnabled(self._monitor_run_active)
        self._monitor_state(True)
        self.monitor_table.fit()
        state = self.monitor_filter.currentText()
        states = sorted({self.monitor_table.cellWidget(i, 1).text() for i in range(self.monitor_table.rowCount())})
        self.monitor_filter.blockSignals(True)
        self.monitor_filter.clear()
        self.monitor_filter.addItems(["All", *states])
        self.monitor_filter.setCurrentText(state)
        self.monitor_filter.blockSignals(False)
        self._filter_jobs(self.monitor_filter.currentText())
        self.live_button.setText(f"Monitor   {completed_count}/{total}")
        self.monitor_run_meta.setText(
            self.monitor_run_meta.text() + f" · {completed_count}/{total} jobs · {self.monitor_current_progress.value()}%"
        )
        bar_color = {"succeeded": self._palette.success, "partial": self._palette.warning,
                     "cancelled": self._palette.muted, "failed": self._palette.error}.get(
                         run["status"], self._palette.accent
                     )
        self.monitor_current_progress.setStyleSheet(f"QProgressBar::chunk {{background:{bar_color}}}")
        self.live_button.setVisible(self._monitor_run_active)
        self._fit_header()
        self.run_timeline.set_events(
            [self._activity_event(event) for event in events],
            self._palette,
        )
        self._update_monitor_elapsed()
        self._update_dashboard_metrics()

    @staticmethod
    def _parse_timestamp(value: str | None) -> datetime | None:
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)

    @staticmethod
    def _run_job_status(status: str) -> tuple[str, str]:
        return {
            "queued": ("Queued", "neutral"),
            "running": ("Running", "info"),
            "succeeded": ("Successful", "ready"),
            "failed": ("Failed", "error"),
            "preflight_blocked": ("Preflight blocked", "warning"),
            "partial": ("Partial", "warning"),
            "failed_to_start": ("Failed to start", "error"),
            "output_validation_failed": ("Output validation failed", "error"),
            "cancelled": ("Cancelled", "warning"),
        }.get(status, (status.replace("_", " ").title(), "neutral"))

    @staticmethod
    def _duration_text(started_at: str | None, completed_at: str | None) -> str:
        started = MainWindow._parse_timestamp(started_at)
        if started is None:
            return "—"
        finished = MainWindow._parse_timestamp(completed_at) or datetime.now(timezone.utc)
        seconds = max(0, int((finished - started).total_seconds()))
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        return f"{hours:02}:{minutes:02}:{seconds:02}"

    def _update_monitor_elapsed(self) -> None:
        if self._monitor_started_at is None:
            self.monitor_elapsed.setText("Elapsed —")
            return
        end = self._monitor_completed_at or datetime.now(timezone.utc)
        seconds = max(0, int((end - self._monitor_started_at).total_seconds()))
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        duration = f"Elapsed {hours:02}:{minutes:02}:{seconds:02}"
        self.monitor_elapsed.setText(duration)

    def _resource_destination(self) -> tuple[Path, str]:
        if self.active_run_path is not None:
            return self.active_run_path, "Active run destination"
        if self.active_case is not None:
            return self.active_case.storage_path, "Active case destination"
        configured = self.preferences.get("storage_parent")
        if configured:
            return Path(configured), "Configured case destination"
        drive = os.environ.get("SystemDrive", "C:")
        return Path(drive + os.sep), "System drive fallback"

    def _sample_resources(self) -> None:
        now = datetime.now(timezone.utc)
        try:
            cpu = psutil.cpu_percent(interval=None)
            memory = psutil.virtual_memory().percent
            destination, _ = self._resource_destination()
            disk_free = psutil.disk_usage(str(destination)).free / (1024 ** 3)
        except (OSError, RuntimeError, sqlite3.Error, ServiceError) as exc:
            self.statusBar().showMessage(f"Resource sample unavailable: {exc}", 5000)
            return
        destination_key = str(destination.resolve())
        if destination_key != self._sampled_destination:
            self._resource_samples["disk"].clear()
            self._sampled_destination = destination_key
        for key, value in (("cpu", cpu), ("memory", memory), ("disk", disk_free)):
            self._resource_samples[key].append((now, float(value)))
        self._resource_sample_count += 1
        self._refresh_visible_charts()
        self._refresh_resource_display()
        self._update_monitor_elapsed()
        if self.active_run_id is not None and self.stack.currentWidget() is self.pages["dashboard"]:
            self._update_dashboard_metrics()

    def _refresh_visible_charts(self) -> None:
        current = self.stack.currentWidget() if hasattr(self, "stack") else None
        charts: dict[str, ResourceChart] = {}
        if current is self.pages.get("dashboard"):
            charts = self.dashboard_charts
        elif current is self.pages.get("monitor"):
            charts = self.monitor_charts
        destination, _ = self._resource_destination()
        destination_matches = str(destination.resolve()) == self._sampled_destination
        for key, chart in charts.items():
            samples = self._resource_samples[key]
            chart.set_samples(tuple(samples) if key != "disk" or destination_matches else ())

    def _refresh_resource_display(self) -> None:
        destination, label = self._resource_destination()
        destination_key = str(destination.resolve())
        latest = (
            self._resource_samples["disk"][-1][1]
            if self._resource_samples["disk"] and destination_key == self._sampled_destination
            else None
        )
        value = f"{latest:.1f} GiB" if latest is not None else "Waiting"
        for chart in (*self.dashboard_charts.values(), *self.monitor_charts.values()):
            chart.setToolTip(f"Live host measurement · {label}: {destination}")
        if hasattr(self, "dashboard_charts"):
            self.dashboard_charts["disk"].value_label.setText(value)
            self.dashboard_charts["disk"].value_label.setToolTip(f"{label}: {destination}")

    def _update_dashboard_metrics(self) -> None:
        if not hasattr(self, "dashboard_case_name"):
            return
        self.dashboard_case_status.setText(self.active_case.status.title() if self.active_case else "Choose a case")
        if self.active_case is None:
            self.dashboard_case_name.setText("No active case")
            self.dashboard_case_reference.setText("Choose or create a case to get started.")
            self.dashboard_case_reference.setToolTip("")
            latest_run = None
        else:
            self.dashboard_case_name.setText(self.active_case.name)
            self.dashboard_case_reference.setText(
                f"{self.active_case.reference}   /   {self.active_case.examiner}"
            )
            self.dashboard_case_reference.setToolTip(
                f"Evidence destination: {self.active_case.storage_path}"
            )
        with self.database.connect() as connection:
            latest_run = connection.execute(
                "SELECT run_id, profile, status, started_at, created_at, completed_at, blocked_json "
                "FROM runs WHERE case_id=? AND status IN "
                "('completed','succeeded','partial','failed','cancelled') "
                "ORDER BY COALESCE(completed_at, created_at) DESC, rowid DESC LIMIT 1",
                (self.active_case.case_id,) if self.active_case is not None else ("",),
            ).fetchone()
            latest_counts = {
                "Successful": 0,
                "Partial": 0,
                "Failed": 0,
                "Cancelled": 0,
                "Skipped": 0,
                "Blocked": 0,
            }
            if latest_run is not None:
                rows = connection.execute(
                    "SELECT status, COUNT(*) AS count FROM run_jobs WHERE run_id=? GROUP BY status",
                    (latest_run["run_id"],),
                ).fetchall()
                for row in rows:
                    mapped = {
                        "succeeded": "Successful",
                        "partial": "Partial",
                        "failed": "Failed",
                        "preflight_blocked": "Blocked",
                        "failed_to_start": "Failed",
                        "output_validation_failed": "Failed",
                        "cancelled": "Cancelled",
                        "queued": "Skipped" if latest_run["status"] == "cancelled" else None,
                    }.get(row["status"])
                    if mapped:
                        latest_counts[mapped] += int(row["count"])
                if not latest_counts["Blocked"]:
                    try:
                        blocked = json.loads(latest_run["blocked_json"] or "[]")
                        if isinstance(blocked, list):
                            latest_counts["Blocked"] = len(blocked)
                    except (TypeError, ValueError):
                        pass
        self._latest_dashboard_run = latest_run["run_id"] if latest_run else None
        self.dashboard_total.clear()
        self.dashboard_duration.clear()
        self.dashboard_latest_summary.setToolTip("")
        if latest_run is None or not sum(latest_counts.values()):
            self.dashboard_outcome_empty.setText("No recorded outcomes." if latest_run else "No runs for this case. Choose a profile to review a plan.")
            self.dashboard_latest_summary.clear()
            self.dashboard_duration.clear()
            self.dashboard_outcome_empty.show()
            self.dashboard_outcome_chart.hide()
            self.dashboard_outcome_legend.hide()
        else:
            total_latest = sum(latest_counts.values())
            started_at = latest_run["started_at"] or latest_run["created_at"]
            duration = self._duration_text(started_at, latest_run["completed_at"]) if latest_run["completed_at"] else "—"
            if duration.startswith("00:"):
                duration = f"{int(duration[3:5])}m {duration[6:]}s"
            self.dashboard_latest_summary.setText(str(latest_run["profile"]))
            self.dashboard_duration.setText(duration)
            self.dashboard_total.setText(str(total_latest))
            latest_reference = self._readable_run_reference(
                str(latest_run["run_id"])
            )
            self.dashboard_latest_summary.setToolTip(
                f"Run reference (UTC): {latest_reference}\n"
                f"Internal run ID: {latest_run['run_id']}\n"
                f"Completed {latest_run['completed_at'] or 'time unavailable'}"
            )
            self.dashboard_outcome_empty.hide()
            self.dashboard_outcome_chart.setVisible(total_latest > 0)
            self.dashboard_outcome_legend.setVisible(total_latest > 0)
            while self.dashboard_outcome_legend_layout.count():
                item = self.dashboard_outcome_legend_layout.takeAt(0)
                widget = item.widget()
                if widget is not None:
                    widget.hide()
                    widget.deleteLater()
            for label, count in latest_counts.items():
                if not count:
                    continue
                color = OutcomeDonut.COLORS[label]
                legend = QLabel(f'<span style="color:{color}">●</span> &nbsp;{label}')
                legend.setObjectName("legend")
                legend.setToolTip(f"{label} · {count}")
                legend.setAlignment(Qt.AlignmentFlag.AlignCenter)
                legend.setTextFormat(Qt.TextFormat.RichText)
                self.dashboard_outcome_legend_layout.addWidget(legend, 1)
        self.dashboard_outcome_chart.set_counts(latest_counts, self._palette if hasattr(self, "_palette") else DARK)
        if self.active_run_id is None:
            self.live_button.hide()
            self.dashboard_run_panel.hide()
        else:
            with self.database.connect() as connection:
                run_details = connection.execute(
                    "SELECT r.profile, r.started_at, r.created_at, r.output_path, c.name "
                    "FROM runs r JOIN cases c ON c.case_id=r.case_id WHERE r.run_id=?",
                    (self.active_run_id,),
                ).fetchone()
                counts = connection.execute(
                    "SELECT status, COUNT(*) AS count FROM run_jobs WHERE run_id=? GROUP BY status",
                    (self.active_run_id,),
                ).fetchall()
                jobs = connection.execute(
                    "SELECT artifact_name, status FROM run_jobs WHERE run_id=? ORDER BY sequence",
                    (self.active_run_id,),
                ).fetchall()
            totals = {row["status"]: int(row["count"]) for row in counts}
            total = sum(totals.values())
            complete = sum(
                totals.get(state, 0)
                for state in (
                    "succeeded", "partial", "failed", "preflight_blocked",
                    "failed_to_start", "output_validation_failed", "cancelled",
                )
            )
            current = next(
                (row["artifact_name"] for row in jobs if row["status"] == "running"),
                "Preparing next collector",
            )
            self.dashboard_run_panel.show()
            self.dashboard_run_label.setText(f"Collecting: {current}")
            if run_details is not None:
                started = run_details["started_at"] or run_details["created_at"]
                elapsed = self._duration_text(started, None)
                self.dashboard_run_detail.setText(
                    f"{run_details['name']} · {run_details['profile']} · "
                    f"{complete} of {total} jobs finished · Elapsed {elapsed}"
                )
                self.dashboard_run_detail.setToolTip(f"Destination: {run_details['output_path']}")
            self.dashboard_run_progress.setValue(int(complete / total * 100) if total else 0)
        self._refresh_resource_display()

    def refresh_activity_timeline(self) -> None:
        events = self.audit.query(limit=30)
        with self.database.connect() as connection:
            runs = list(
                connection.execute(
                    "SELECT c.reference, r.profile, r.started_at, r.created_at, "
                    "r.run_id, r.output_path "
                    "FROM runs r JOIN cases c ON c.case_id=r.case_id"
                )
            )
        activity_references = readable_run_references(
            (
                str(run["reference"]),
                str(run["profile"]),
                run["started_at"] or run["created_at"],
                str(run["run_id"]),
                str(run["output_path"]),
            )
            for run in runs
        )
        self._activity_run_references = {
            run_id: (
                "Run reference unavailable"
                if reference == run_id
                else reference
            )
            for run_id, reference in activity_references.items()
        }
        self.activity_timeline.set_events(
            [self._activity_event(event) for event in events[:16]],
            self._palette,
        )

    @staticmethod
    def _activity_title(action: str) -> str:

        titles = {
            "case.created": "Case created",
            "case.opened": "Case opened",
            "case.closed": "Case closed",
            "case.reopened": "Case reopened",
            "readiness.checked": "Readiness check completed",
            "acquisition.queued": "Acquisition queued",
            "acquisition.started": "Acquisition started",
            "acquisition.succeeded": "Acquisition completed",
            "acquisition.partial": "Acquisition partially completed",
            "acquisition.failed": "Acquisition failed",
            "acquisition.cancelled": "Acquisition cancelled",
            "artifact.started": "Collector started",
            "artifact.succeeded": "Collector completed",
            "artifact.failed": "Collector failed",
            "artifact.preflight_blocked": "Collector blocked at preflight",
            "artifact.failed_to_start": "Collector failed to start",
            "artifact.output_validation_failed": "Output validation failed",
            "artifact.partial": "Collector completed partially",
            "artifact.cancelled": "Collector cancelled",
        }
        return titles.get(action, action.replace(".", " ").replace("_", " ").capitalize())

    def _activity_event(self, event: sqlite3.Row) -> dict[str, str]:
        action = str(event["action"])
        details: dict[str, Any] = {}
        try:
            decoded = json.loads(event["details_json"] or "{}")
            details = decoded if isinstance(decoded, dict) else {}
        except (TypeError, json.JSONDecodeError):
            details = {}
        case_name = ""
        if event["case_id"]:
            try:
                case_name = self.case_service.get(str(event["case_id"])).name
            except ServiceError:
                case_name = str(event["case_id"])
        artifact_id = details.get("artifact_id")
        artifact_name = self.registry.by_id.get(str(artifact_id))
        context = artifact_name.name if artifact_name else case_name
        if not context and event["run_id"]:
            context = self._activity_run_references.get(
                str(event["run_id"]),
                "Acquisition reference unavailable",
            )
        return {
            "timestamp": str(event["timestamp"]),
            "severity": str(event["severity"]),
            "action": self._activity_title(action),
            "detail": context,
        }

    def _browse_latest_run(self):
        if self._latest_dashboard_run:
            self._browse_run(self._latest_dashboard_run)

    def _browse_history_run(self):
        self._browse_run(self._selected_history_run_id())

    def _browse_monitored_run(self):
        self._browse_run(self._monitor_run_id)

    def _browse_run(self, run_id):
        if not run_id:
            return
        with self.database.connect() as connection:
            record = connection.execute("SELECT case_id FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if not record:
            self._error(ServiceError("The selected acquisition record is unavailable."))
            return
        self.refresh_output_cases(refresh_files=False)
        index = self.output_case_combo.findData(record["case_id"])
        if index < 0:
            self._error(ServiceError("The recorded case is unavailable."))
            return
        self.output_case_combo.blockSignals(True)
        self.output_case_combo.setCurrentIndex(index)
        self.output_case_combo.blockSignals(False)
        self._output_case_changed(refresh_files=False, selected_run_id=run_id)
        if self.output_run_combo.currentData() != run_id:
            self._error(ServiceError("The recorded run is unavailable."))
            return
        latest_runs = self.output_discovery.list_runs(str(record["case_id"]))
        latest_run_id = latest_runs[0]["run_id"] if latest_runs else None
        self._output_context_pinned = (
            record["case_id"] != (self.active_case.case_id if self.active_case else None)
            or run_id != latest_run_id
        )
        self.navigate("outputs")
        if self._listing_key != (record["case_id"], run_id):
            self.refresh_outputs()

    def refresh_output_cases(self, *, refresh_files: bool = True) -> None:
        current = self.output_case_combo.currentData()
        current_run = self.output_run_combo.currentData()
        pinned = self._output_context_pinned
        self.output_case_combo.blockSignals(True)
        self.output_case_combo.clear()
        cases = self.output_discovery.list_cases()
        for case in cases:
            self.output_case_combo.addItem(case["name"], case["case_id"])
        preferred = (
            current
            if pinned and current
            else self.active_case.case_id
            if self.active_case
            else None
        )
        index = self.output_case_combo.findData(preferred) if preferred else -1
        self.output_case_combo.setCurrentIndex(index)
        self.output_case_combo.blockSignals(False)
        self._output_case_changed(
            refresh_files=refresh_files,
            selected_run_id=(
                current_run
                if pinned and self.output_case_combo.currentData() == current
                else None
            ),
        )
        self.outputs_empty.setVisible(not cases or not self._output_files)

    def _output_case_activated(self, *_args: Any) -> None:
        case_id = self.output_case_combo.currentData()
        self._output_context_pinned = (
            case_id != (self.active_case.case_id if self.active_case else None)
        )
        if not self._output_context_pinned and case_id:
            runs = self.output_discovery.list_runs(str(case_id))
            latest_run_id = runs[0]["run_id"] if runs else None
            if self.output_run_combo.currentData() != latest_run_id:
                self._output_case_changed(selected_run_id=latest_run_id)

    def _output_run_activated(self, *_args: Any) -> None:
        case_id = self.output_case_combo.currentData()
        run_id = self.output_run_combo.currentData()
        if not case_id or not run_id:
            return
        runs = self.output_discovery.list_runs(str(case_id))
        latest_run_id = runs[0]["run_id"] if runs else None
        self._output_context_pinned = (
            case_id != (self.active_case.case_id if self.active_case else None)
            or run_id != latest_run_id
        )

    def _output_case_changed(
        self,
        *_args: Any,
        refresh_files: bool = True,
        selected_run_id: str | None = None,
    ) -> None:
        case_id = self.output_case_combo.currentData()
        self.output_run_combo.blockSignals(True)
        self.output_run_combo.clear()
        self._output_run_references = {}
        if case_id:
            case = self.case_service.get(str(case_id))
            runs = self.output_discovery.list_runs(str(case_id))
            self._output_run_references = readable_run_references(
                (
                    case.reference,
                    str(run["profile"]),
                    run["started_at"],
                    str(run["run_id"]),
                    (
                        str(run["output_path"])
                        if "output_path" in run.keys()
                        else ""
                    ),
                )
                for run in runs
            )
            for run in runs:
                run_id = str(run["run_id"])
                reference = self._output_run_references[run_id]
                if reference == run_id:
                    reference = "Run reference unavailable"
                    self._output_run_references[run_id] = reference
                started = run["started_at"] or run["created_at"]
                started_utc, original = self._local_timestamp(str(started))
                self.output_run_combo.addItem(
                    f"{reference} · {run['status']} · {started_utc} UTC",
                    run["run_id"],
                )
                index = self.output_run_combo.count() - 1
                self.output_run_combo.setItemData(
                    index,
                    f"Run reference (UTC): {reference}\n"
                    f"Internal run ID: {run['run_id']}\n"
                    f"Stored start: {original}",
                    Qt.ItemDataRole.ToolTipRole,
                )
        run_index = self.output_run_combo.findData(selected_run_id) if selected_run_id else -1
        if run_index >= 0:
            self.output_run_combo.setCurrentIndex(run_index)
        self.output_run_combo.blockSignals(False)
        if refresh_files:
            self.refresh_outputs()
        elif self.output_run_combo.currentData() != selected_run_id:
            self._clear_output_listing()

    def _clear_output_listing(self) -> None:
        self._reader.invalidate()
        self._listing_key = None
        self._all_files = []
        self._case_details_output_cache.clear()
        self._output_groups = {}
        self._output_group_children = {}
        self._integrity_report_cache = {}
        self._output_lookup = {}
        self._unavailable = None
        self._output_files = []
        self.output_context.setText("Choose case and run")
        self.output_context.setToolTip("Browse recorded outputs")
        self.output_count_label.setText("0 records")
        self.output_record_details.set_record([])
        self.output_table.clear()
        self.output_table.hide()
        self.output_run_summary.setText("Select an acquisition run to review its outcomes.")
        self.outputs_empty.show()
        self.outputs_empty.title_label.setText("Choose a run to browse")
        self.outputs_empty.detail_label.setText(
            "Select a case and acquisition run, then use Refresh to look for collected files."
        )

    def _selected_run_path(self) -> Path | None:
        run_id = self.output_run_combo.currentData()
        case_id = self.output_case_combo.currentData()
        if not run_id or not case_id:
            return None
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT output_path FROM runs WHERE run_id=? AND case_id=?",
                (run_id, case_id),
            ).fetchone()
        return None if row is None else Path(row["output_path"])

    def _readable_run_reference(self, run_id: str) -> str:
        with self.database.connect() as connection:
            rows = list(
                connection.execute(
                    "SELECT c.reference, r.profile, r.started_at, r.created_at, "
                    "r.run_id, r.output_path "
                    "FROM runs r JOIN cases c ON c.case_id=r.case_id "
                    "WHERE r.case_id=(SELECT case_id FROM runs WHERE run_id=?)",
                    (run_id,),
                )
            )
        references = readable_run_references(
            (
                str(row["reference"]),
                str(row["profile"]),
                row["started_at"] or row["created_at"],
                str(row["run_id"]),
                str(row["output_path"]),
            )
            for row in rows
        )
        reference = references.get(run_id, "Run reference unavailable")
        return "Run reference unavailable" if reference == run_id else reference

    def _run_job_outcome_summary(self, run_id: str, case_id: str | None = None) -> str:
        with self.database.connect() as connection:
            if case_id is None:
                run = connection.execute(
                    "SELECT status, blocked_json FROM runs WHERE run_id=?",
                    (run_id,),
                ).fetchone()
            else:
                run = connection.execute(
                    "SELECT status, blocked_json FROM runs WHERE run_id=? AND case_id=?",
                    (run_id, case_id),
                ).fetchone()
            statuses = [
                row["status"]
                for row in connection.execute(
                    "SELECT status FROM run_jobs WHERE run_id=?",
                    (run_id,),
                )
            ]
        if run is None:
            raise ServiceError(f"Acquisition run {run_id} was not found.")
        try:
            blocked = json.loads(run["blocked_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise ServiceError(f"Acquisition run {run_id} has invalid blocked-artifact metadata.") from exc
        if not isinstance(blocked, list):
            raise ServiceError(f"Acquisition run {run_id} has invalid blocked-artifact metadata.")
        counts = {
            status: statuses.count(status)
            for status in {
                "succeeded", "partial", "failed", "preflight_blocked",
                "failed_to_start", "output_validation_failed", "cancelled",
                "queued", "running",
            }
        }
        failed = sum(
            counts[item]
            for item in ("failed", "preflight_blocked", "failed_to_start", "output_validation_failed")
        )
        skipped = counts["queued"] if run["status"] == "cancelled" else 0
        pending = 0 if skipped else counts["queued"]
        details = [
            f"{counts['succeeded']} successful",
            f"{counts['partial']} partial",
            f"{failed} failed",
            f"{counts['cancelled']} cancelled",
        ]
        if skipped:
            details.append(f"{skipped} skipped")
        elif pending or counts["running"]:
            details.extend((f"{counts['running']} running", f"{pending} queued"))
        if blocked:
            details.append(f"{len(blocked)} preflight blocked")
        run_status, _ = self._run_job_status(str(run["status"]))
        return f"Run status: {run_status} — {', '.join(details)}."

    def refresh_outputs(self, *_args: Any) -> None:
        self._clear_output_listing()
        case_id = self.output_case_combo.currentData()
        run_id = self.output_run_combo.currentData()
        self._listing_key = case_id, run_id
        if not case_id:
            self.output_run_summary.setText("No case selected.")
            self.outputs_empty.title_label.setText("No active case")
            self.outputs_empty.detail_label.setText(
                "Open or choose a case, then select an acquisition run to review its outputs."
            )
            return
        if not run_id:
            if not self.output_run_combo.count():
                self.output_run_summary.setText("No acquisitions recorded for this case.")
                self.outputs_empty.title_label.setText("No acquisitions recorded for this case")
                self.outputs_empty.detail_label.setText(
                    "Choose another case or run an acquisition for this case."
                )
            else:
                self.outputs_empty.title_label.setText("Choose an acquisition run")
                self.outputs_empty.detail_label.setText(
                    "Select a recorded run to review its outcomes and outputs."
                )
            return
        try:
            case = self.case_service.get(case_id)
            reference = self._output_run_references.get(
                str(run_id),
                "Run reference unavailable",
            )
            context = f"{reference}   /   Read only"
            self.output_context.setText(context.replace("&", "&&"))
            self.output_context.setToolTip(
                f"{case.name}\nRun reference (UTC): {reference}\n"
                f"Internal run ID: {run_id}\nChoose another case or run"
            )
            self._listing_summary = self._run_job_outcome_summary(str(run_id), str(case_id))
            self.output_run_summary.setText(self._listing_summary)
            path = self._selected_run_path()
            if path is None:
                raise ServiceError("The selected run is no longer available.")
            self.outputs_empty.title_label.setText("Reading recorded outputs…")
            self.outputs_empty.detail_label.setText(str(path))
            self._reader.load(path, str(run_id))
        except (ServiceError, sqlite3.Error, OSError) as exc:
            self._outputs_ready([], str(exc))

    def _outputs_ready(self, entries, error):
        if error:
            self._listing_key = None
            self.outputs_empty.title_label.setText("Could not refresh output entries")
            self.outputs_empty.detail_label.setText(f"{error}\nPress F5 to retry.")
            self.output_run_summary.setText(error)
            return
        self._all_files = entries
        self._unavailable = sum(e.status == "unavailable" for e in entries)
        warning = f" · {self._unavailable} unavailable" if self._unavailable else ""
        self.output_run_summary.setText(self._listing_summary + warning)
        self._filter_outputs()

    def _filter_outputs(self):
        if not self._listing_key or not self._listing_key[1] or self._unavailable is None:
            return
        needle = self.output_search.text().strip().casefold()
        run_id = str(self._listing_key[1])
        self._output_groups = {}
        self._output_group_children = {}
        self._output_lookup = {}
        seen_paths: dict[tuple[str, str], set[str]] = {}
        for output in self._all_files:
            artifact_key = output.artifact_id or f"UNMAPPED:{output.path.parent}".casefold()
            group_key = (run_id, artifact_key)
            group = self._output_groups.setdefault(group_key, [])
            path_key = self._output_path_key(output.path)
            if path_key not in seen_paths.setdefault(group_key, set()):
                group.append(output)
                self._output_lookup[path_key] = output
                seen_paths[group_key].add(path_key)

        self._output_files = []
        self.output_table.clear()
        self.output_table.setSortingEnabled(True)
        self.output_table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.output_record_details.set_record([])
        groups_added = 0
        for group_key, entries in sorted(
            self._output_groups.items(),
            key=lambda value: value[0][1].casefold(),
        ):
            matches = [
                output for output in entries
                if not needle or needle in " ".join(
                    (
                        output.artifact_id or "",
                        output.artifact_name or "",
                        output.display_label,
                        output.path.name,
                        str(output.path),
                        output.status or "Available",
                        output.acquisition_status or "",
                        str(output.size),
                        format_decimal_size(output.size),
                        output.error_text,
                    )
                ).casefold()
            ]
            if not matches:
                continue
            entries.sort(key=lambda output: (output.path.name.casefold(), str(output.path).casefold()))
            self._output_group_children[group_key] = matches
            self._output_files.extend(matches)
            artifact = self.registry.by_id.get(group_key[1])
            artifact_id = artifact.artifact_id if artifact is not None else "—"
            artifact_name = artifact.name if artifact is not None else (
                entries[0].artifact_name or "Recorded outputs"
            )
            outcomes = {output.acquisition_status for output in entries if output.acquisition_status}
            available = [
                output for output in entries
                if output.status != "unavailable" and not output.is_directory
            ]
            unavailable = sum(
                output.status == "unavailable" or output.is_directory
                for output in entries
            )
            if len(outcomes) == 1:
                status_text, tone = self._run_job_status(next(iter(outcomes)))
            elif outcomes:
                status_text, tone = "Mixed outcomes", "warning"
            elif available and unavailable:
                status_text, tone = "Mixed availability", "warning"
            elif available:
                status_text, tone = "Available", "ready"
            else:
                status_text, tone = "Unavailable", "error"
            total_bytes = sum(output.size for output in available)
            total_text = format_decimal_size(total_bytes) if available else "Unavailable"
            parent = OutputTreeItem(
                [
                    artifact_id,
                    artifact_name,
                    status_text,
                    total_text,
                    f"{len(entries)} files",
                ]
            )
            parent.setData(0, _OUTPUT_ROW_KIND_ROLE, "group")
            parent.setData(0, _OUTPUT_ROW_KEY_ROLE, group_key)
            parent.setData(2, Qt.ItemDataRole.UserRole + 1, tone)
            parent.setData(3, Qt.ItemDataRole.UserRole + 1, total_bytes)
            self._set_output_group_icon(parent, False)
            self.output_table.set_item_row_height(
                parent,
                self.output_table.parent_row_height,
            )
            size_tooltip = (
                f"Known size subtotal: {format_decimal_size(total_bytes)}. "
                f"Size information is unavailable for {unavailable} recorded entries."
                if unavailable and available
                else (
                    f"Size unavailable for {unavailable} recorded entries."
                    if unavailable
                    else f"Recorded size: {total_bytes:,} bytes"
                )
            )
            font = QFont(parent.font(0))
            font.setWeight(QFont.Weight.DemiBold)
            for column in range(5):
                parent.setFont(column, font)
                parent.setToolTip(
                    column,
                    f"Artifact: {artifact_id} · {artifact_name}\n"
                    f"Files: {len(entries)} ({len(available)} available, "
                    f"{unavailable} unavailable)\nRecorded size: {total_bytes:,} bytes\n"
                    f"Internal run ID: {group_key[0]}"
                )
            parent.setToolTip(3, size_tooltip)
            self.output_table.addTopLevelItem(parent)
            placeholder = OutputTreeItem(parent)
            placeholder.setText(1, "Expand to inspect recorded files")
            placeholder.setData(0, _OUTPUT_ROW_KIND_ROLE, "placeholder")
            placeholder.setFlags(Qt.ItemFlag.NoItemFlags)
            if needle:
                self._populate_output_children(parent)
                parent.setExpanded(True)
            groups_added += 1

        count = len(self._output_files)
        warning = f" · {self._unavailable} unavailable in run" if self._unavailable else ""
        self.output_count_label.setText(f"{groups_added} artifacts · {count} files{warning}")
        self.output_table.setVisible(bool(groups_added))
        self.outputs_empty.setVisible(not groups_added)
        if not groups_added:
            self.outputs_empty.title_label.setText(
                "No matching search results" if needle else "No recorded outputs for this acquisition"
            )
            self.outputs_empty.detail_label.setText(
                "Clear the search to review all recorded outputs."
                if needle
                else "Choose another run or check its recorded output location."
            )
            return
        first = self.output_table.topLevelItem(0)
        if first is not None:
            self.output_table.setCurrentItem(first)
        self.output_table.fit()
        self._show_output_details()

    @staticmethod
    def _output_path_key(path: Path) -> str:
        return os.path.normcase(os.path.abspath(os.path.normpath(str(path))))

    def _set_output_group_icon(self, item, expanded: bool) -> None:
        pixmap = svg_icon("chevron", self._palette.muted, 14).pixmap(14, 14)
        if not expanded:
            pixmap = pixmap.transformed(
                QTransform().rotate(-90),
                Qt.TransformationMode.SmoothTransformation,
            )
        item.setIcon(0, QIcon(pixmap))

    def _populate_output_children(self, item, *_args: Any) -> None:
        if item.data(0, _OUTPUT_ROW_KIND_ROLE) != "group":
            return
        self._set_output_group_icon(item, True)
        if item.childCount() and item.child(0).data(0, _OUTPUT_ROW_KIND_ROLE) != "placeholder":
            return
        item.takeChildren()
        group_key = item.data(0, _OUTPUT_ROW_KEY_ROLE)
        for output in self._output_group_children.get(group_key, []):
            artifact = self.registry.by_id.get(output.artifact_id or "")
            artifact_name = output.artifact_name or (
                artifact.name if artifact is not None else "Recorded output"
            )
            unavailable = output.status == "unavailable" or output.is_directory
            status_text = "Unavailable" if unavailable else "Available"
            tone = "error" if unavailable else "ready"
            if output.is_directory:
                inspection = "Recorded directory unavailable"
            elif unavailable:
                inspection = output.error_text or "Access unavailable"
            elif output.path.suffix.casefold() == ".raw":
                inspection = "Binary · metadata only"
            elif output.path.suffix.casefold() in (".csv", ".json"):
                inspection = "Structured data"
            elif output.path.suffix.casefold() in self.output_discovery.PREVIEW_SUFFIXES:
                inspection = "Read-only inspection"
            else:
                inspection = "Metadata only"
            display_name = output.path.name
            if output.artifact_id in {"A08", "A09"}:
                _separator, _marker, alias = output.display_label.rpartition(" — ")
                if alias:
                    display_name = alias
            child = OutputTreeItem(
                [
                    "",
                    display_name,
                    status_text,
                    format_decimal_size(output.size) if not unavailable else "Unavailable",
                    inspection,
                ]
            )
            child.setData(0, _OUTPUT_ROW_KIND_ROLE, "file")
            child.setData(0, _OUTPUT_ROW_KEY_ROLE, self._output_path_key(output.path))
            child.setData(2, Qt.ItemDataRole.UserRole + 1, tone)
            child.setData(
                3,
                Qt.ItemDataRole.UserRole + 1,
                output.size if not unavailable else -1,
            )
            tooltip = (
                f"Artifact: {artifact_name}\nFile: {output.path.name}\n"
                + (
                    f"Displayed as: {display_name}\n"
                    if display_name != output.path.name
                    else ""
                )
                + f"Path: {output.path}\nAvailability: {status_text}\n"
                f"Acquisition outcome: {output.acquisition_status or 'Not recorded'}\n"
                f"Recorded size: {output.size:,} bytes\nInspection: {inspection}"
                + (f"\n\n{output.error_text}" if output.error_text else "")
            )
            for column in range(5):
                child.setToolTip(column, tooltip)
            self.output_table.set_item_row_height(
                child,
                self.output_table.child_row_height,
            )
            item.addChild(child)
        self.output_table.fit()

    def _output_group_collapsed(self, item) -> None:
        if item.data(0, _OUTPUT_ROW_KIND_ROLE) == "group":
            self._set_output_group_icon(item, False)

    def _output_item_clicked(self, item, column: int) -> None:
        if column == 0 and item.data(0, _OUTPUT_ROW_KIND_ROLE) == "group":
            item.setExpanded(not item.isExpanded())

    def _output_item_double_clicked(self, item, _column: int) -> None:
        if item.data(0, _OUTPUT_ROW_KIND_ROLE) == "group":
            item.setExpanded(not item.isExpanded())
        else:
            self.preview_output()

    def _show_output_details(self, *_args: Any) -> None:
        item = self.output_table.currentItem()
        if item is None:
            self.output_record_details.set_record([])
            return
        if item.data(0, _OUTPUT_ROW_KIND_ROLE) == "group":
            key = item.data(0, _OUTPUT_ROW_KEY_ROLE)
            entries = self._output_groups.get(key, [])
            if not entries:
                self.output_record_details.set_record([])
                return
            artifact = self.registry.by_id.get(key[1])
            artifact_id = artifact.artifact_id if artifact is not None else "—"
            artifact_name = artifact.name if artifact is not None else (
                entries[0].artifact_name or "Recorded outputs"
            )
            available = sum(
                output.status != "unavailable" and not output.is_directory
                for output in entries
            )
            unavailable = len(entries) - available
            run_path = self._selected_run_path()
            started = profile = "Unavailable"
            evidence_path = ""
            try:
                with self.database.connect() as connection:
                    run = connection.execute(
                        "SELECT profile, started_at, output_path FROM runs WHERE run_id=?",
                        (key[0],),
                    ).fetchone()
                if run is not None:
                    profile = str(run["profile"])
                    if run["started_at"]:
                        started = self._local_timestamp(str(run["started_at"]))[0]
                    if run_path is not None:
                        evidence_path = self._artifact_output_directory(
                            run_path,
                            key[1],
                            entries,
                        )
                        if evidence_path:
                            try:
                                resolved, _metadata = (
                                    self.output_discovery.resolve_recorded_output(
                                        run_path,
                                        Path(evidence_path),
                                    )
                                )
                                evidence_path = str(resolved)
                            except ServiceError:
                                evidence_path = ""
            except sqlite3.Error as exc:
                self._error(f"Could not load acquisition details: {exc}")
            self.output_record_details.set_record(
                [
                    ("Artifact", f"{artifact_id} · {artifact_name}", "folder", "", 1),
                    ("Total Recorded Files", str(len(entries)), "layers", "", 1),
                    ("Available Files", str(available), "check", "", 1),
                    ("Recorded Outcome", item.text(2), "activity", item.data(2, Qt.ItemDataRole.UserRole + 1), 1),
                    ("Started (UTC)", started, "history", "", 1),
                    ("Acquisition Profile", profile, "download", "", 1),
                    ("Evidence Location", evidence_path, "folder", "", 1),
                ]
            )
            self.output_record_details.set_evidence_location_path(
                evidence_path,
            )
            self.output_record_details.setToolTip(f"Internal run ID: {key[0]}")
            return
        output = self._selected_output()
        if output is None:
            self.output_record_details.set_record([])
            return
        artifact = self.registry.by_id.get(output.artifact_id or "")
        artifact_name = output.artifact_name or (
            artifact.name if artifact is not None else "Recorded output"
        )
        facts, warnings = self._output_record_facts(output)
        fields = [
            ("Artifact", f"{output.artifact_id or '—'} · {artifact_name}", "folder", "", 1),
        ]
        for title, icon in (
            ("Hash Algorithm", "verified"),
            ("Recorded Hash", "verified"),
            ("Recorded Data Count", "layers"),
            ("Recorded Field Count", "info"),
            ("Collection Timestamp (UTC)", "history"),
            ("File Format", "audit"),
        ):
            value = facts.get(title)
            if value is not None:
                fields.append((title, str(value), icon, "", 1))
        fields.extend(
            [
                ("Acquisition Outcome", output.acquisition_status or "Not recorded", "activity", "", 1),
                ("Acquisition Profile", self._selected_run_profile(), "download", "", 1),
                ("Evidence Location", str(output.path), "folder", "", 1),
            ]
        )
        self.output_record_details.set_record(fields)
        evidence_path = ""
        run_path = self._selected_run_path()
        if run_path is not None and output.status != "unavailable":
            try:
                resolved, _metadata = self.output_discovery.resolve_recorded_output(
                    run_path,
                    output.path,
                )
                evidence_path = str(resolved)
            except ServiceError:
                evidence_path = ""
        self.output_record_details.set_evidence_location_path(evidence_path)
        self.output_record_details.setToolTip(
            f"Recorded size: {format_decimal_size(output.size)}"
            + (f"\nInspection limitations: {'; '.join(warnings)}" if warnings else "")
            + (f"\nOutput detail: {output.error_text}" if output.error_text else "")
        )
    def _artifact_output_directory(
        self,
        run_path: Path,
        artifact_id: str,
        entries: list[OutputFile],
    ) -> str:
        artifact = self.registry.by_id.get(artifact_id)
        if artifact is None:
            return ""
        directory_names = {
            f"{artifact.artifact_id} - {artifact.name}".casefold(),
            f"{artifact.name}_Result".casefold(),
            f"{artifact.artifact_id} {artifact.name}_Result".casefold(),
            f"{artifact.artifact_id} - {artifact.name}_Result".casefold(),
        }
        for output in entries:
            if output.status == "unavailable":
                continue
            directory = output.path if output.is_directory else output.path.parent
            for candidate in (directory, *directory.parents):
                if candidate.name.casefold() in directory_names:
                    if candidate == run_path or run_path in candidate.parents:
                        return str(candidate)
                if candidate == run_path:
                    break
        return ""

    def _selected_run_profile(self) -> str:
        run_id = self.output_run_combo.currentData()
        if not run_id:
            return "Unavailable"
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT profile FROM runs WHERE run_id=?",
                (str(run_id),),
            ).fetchone()
        return str(row["profile"]) if row is not None else "Unavailable"

    @staticmethod
    def _is_integrity_report_output(output: OutputFile) -> bool:
        compact_name = "".join(
            character
            for character in output.path.stem.casefold()
            if character.isalnum()
        )
        return (
            "integrityreport" in compact_name
            or ("hash" in compact_name and "timestampreport" in compact_name)
            or compact_name.endswith("integrity")
        )

    @staticmethod
    def _integrity_path_key(value: str) -> tuple[bool, tuple[str, ...]] | None:
        normalized = os.fsdecode(value).strip().replace("\\", "/")
        if normalized.startswith("//?/UNC/"):
            normalized = "//" + normalized[8:]
        elif normalized.startswith("//?/"):
            normalized = normalized[4:]
        if not normalized or "\x00" in normalized:
            return None
        is_absolute = normalized.startswith("/") or (
            len(normalized) >= 3
            and normalized[1] == ":"
            and normalized[2] == "/"
        )
        parts = [
            part
            for part in normalized.split("/")
            if part not in {"", "."}
        ]
        if any(part == ".." for part in parts):
            return None
        return (
            is_absolute,
            tuple(unicodedata.normalize("NFC", part).casefold() for part in parts),
        )

    def _load_integrity_report(
        self,
        report: OutputFile,
        run_path: Path,
        case_id: str,
        run_id: str,
        artifact_id: str,
    ) -> dict[str, Any]:
        if report.status == "unavailable":
            raise ServiceError(
                report.error_text or "The recorded integrity report is unavailable."
            )
        cache_key = (case_id, run_id, artifact_id, str(report.path).casefold())
        signature = self.output_discovery.output_signature(run_path, report.path)
        cached = self._integrity_report_cache.get(cache_key)
        if cached is not None and cached[0] == signature:
            return cached[1]
        document, signature = self.output_discovery.read_integrity_report(
            run_path,
            report.path,
        )
        self._integrity_report_cache[cache_key] = (signature, document)
        return document

    @staticmethod
    def _integrity_payload(
        document: dict[str, Any],
        *,
        run_id: str,
        artifact_id: str,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        document_type = document.get("document_type")
        if document_type and document_type not in {"integrity_report", "integrity"}:
            raise ServiceError("The associated JSON is not an integrity report.")
        metadata = document.get("metadata")
        if isinstance(metadata, dict):
            report_artifact_id = metadata.get("artifact_id")
            report_run_id = metadata.get("acquisition_run_id")
        else:
            report_artifact_id = document.get("artifact_id")
            report_run_id = document.get("acquisition_run_id")
        if report_artifact_id and str(report_artifact_id) != artifact_id:
            raise ServiceError("The integrity report belongs to a different artifact.")
        if report_run_id and str(report_run_id) != run_id:
            raise ServiceError("The integrity report belongs to a different acquisition run.")

        integrity = document.get("integrity")
        if not isinstance(integrity, dict):
            data = document.get("data")
            integrity = data if isinstance(data, dict) else document
        entries = integrity.get(
            "files",
            integrity.get("outputs", integrity.get("legacy_files", [])),
        )
        if isinstance(entries, dict):
            normalized_entries = []
            for recorded_path, details in entries.items():
                if isinstance(details, dict):
                    entry = dict(details)
                    entry.setdefault("relative_path", str(recorded_path))
                else:
                    entry = {"relative_path": str(recorded_path), "sha256": details}
                normalized_entries.append(entry)
            entries = normalized_entries
        if not isinstance(entries, list):
            raise ServiceError("The integrity report has unsupported file metadata.")
        return integrity, [entry for entry in entries if isinstance(entry, dict)]

    def _integrity_entry_matches(
        self,
        record: dict[str, Any],
        output: OutputFile,
        report: OutputFile,
        run_path: Path,
        entries: list[OutputFile],
    ) -> bool:
        recorded_path = record.get("relative_path") or record.get("path")
        if not isinstance(recorded_path, str) or not recorded_path:
            recorded_path = record.get("file_name")
        if not isinstance(recorded_path, str) or not recorded_path:
            return False
        recorded_key = self._integrity_path_key(recorded_path)
        if recorded_key is None:
            return False
        if recorded_key[0]:
            return recorded_key == self._integrity_path_key(str(output.path))

        candidate_keys = set()
        for base in (report.path.parent, run_path):
            try:
                relative_path = output.path.relative_to(base)
            except ValueError:
                continue
            key = self._integrity_path_key(str(relative_path))
            if key is not None:
                candidate_keys.add(key)
        if recorded_key in candidate_keys:
            return True
        if len(recorded_key[1]) != 1 or recorded_key[1][0] != output.path.name.casefold():
            return False
        same_name_count = sum(
            entry.path.name.casefold() == output.path.name.casefold()
            for entry in entries
            if not entry.is_directory and not self._is_integrity_report_output(entry)
        )
        return same_name_count == 1

    @staticmethod
    def _integrity_entry_state(
        record: dict[str, Any],
        integrity: dict[str, Any],
    ) -> tuple[str, str]:
        status = str(record.get("verification_status") or "").strip().casefold()
        status = status.replace("-", "_").replace(" ", "_")
        source_hash = record.get("source_hash")
        destination_hash = record.get("destination_hash")
        expected_hash = record.get("sha256")
        verification_hash = record.get("verification_sha256")
        comparison_flags = (
            record.get("source_copy_hash_match"),
            record.get("hash_match"),
            record.get("sha256_match"),
        )
        mismatch = (
            any(value is False for value in comparison_flags)
            or (
                isinstance(verification_hash, str)
                and isinstance(expected_hash, str)
                and verification_hash.casefold() != expected_hash.casefold()
            )
            or (
                isinstance(source_hash, str)
                and isinstance(destination_hash, str)
                and source_hash.casefold() != destination_hash.casefold()
            )
        )
        compared_equal = (
            any(value is True for value in comparison_flags)
            or (
                isinstance(verification_hash, str)
                and isinstance(expected_hash, str)
                and verification_hash.casefold() == expected_hash.casefold()
            )
            or (
                isinstance(source_hash, str)
                and isinstance(destination_hash, str)
                and source_hash.casefold() == destination_hash.casefold()
            )
        )
        error = record.get("error")
        unavailable_statuses = {
            "unavailable",
            "not_available",
            "error",
            "verification_error",
        }
        not_applicable_statuses = {
            "not_applicable",
            "not_applicable_to_file",
        }
        if mismatch or status in {
            "failed",
            "verification_failed",
            "hash_mismatch",
            "mismatch",
            "mismatched",
        }:
            state = "Verification Failed"
        elif error or status in unavailable_statuses:
            state = "Unavailable"
        elif status in not_applicable_statuses:
            state = "Not Applicable"
        elif status == "verified" or compared_equal:
            state = "Verified"
        else:
            state = "Not Verified"

        algorithm = integrity.get("hash_algorithm")
        method = record.get("verification_method") or integrity.get("verification_method")
        verified_at = (
            record.get("verification_timestamp_utc")
            or record.get("verified_at_utc")
        )
        generated_at = integrity.get("generated_at_utc")
        details = []
        if isinstance(algorithm, str) and algorithm:
            details.append(algorithm)
        if isinstance(method, str) and method:
            details.append(method)
        if isinstance(verified_at, str) and verified_at:
            details.append(f"Recorded verification time: {verified_at}.")
        elif isinstance(generated_at, str) and generated_at:
            details.append(f"Integrity report generated at {generated_at} UTC.")
        if state == "Verified":
            tooltip = (
                "Verified in the associated recorded integrity report. "
                "This is a recorded result, not a fresh verification."
            )
        elif state == "Verification Failed":
            tooltip = "The associated integrity report records a failed verification."
        elif state == "Unavailable":
            tooltip = str(error or "The report could not determine this file's integrity.")
        elif state == "Not Applicable":
            tooltip = "The associated integrity report marks this file as not applicable."
        elif expected_hash:
            tooltip = "A digest is recorded, but no confirmed comparison is recorded."
        else:
            tooltip = "No successful per-file verification result is recorded."
        if details:
            tooltip += " " + " ".join(details)
        return state, tooltip

    def _integrity_verification_facts(
        self,
        output: OutputFile,
        run_path: Path | None,
    ) -> dict[str, Any]:
        facts: dict[str, Any] = {
            "Integrity Verification": "Not Verified",
            "_integrity_tone": "neutral",
            "_integrity_tooltip": "",
        }

        def set_state(state: str, tooltip: str) -> dict[str, Any]:
            facts["Integrity Verification"] = state
            facts["_integrity_tone"] = {
                "Verified": "ready",
                "Verification Failed": "error",
                "Unavailable": "warning",
                "Not Applicable": "neutral",
                "Not Verified": "neutral",
            }[state]
            facts["_integrity_tooltip"] = tooltip
            return facts

        if output.status == "unavailable":
            return set_state(
                "Unavailable",
                output.error_text or "The selected evidence file is unavailable.",
            )
        if output.is_directory:
            return set_state("Not Applicable", "Directories are not individually hash-verified.")
        if run_path is None:
            return set_state("Unavailable", "The selected acquisition run is unavailable.")
        try:
            resolved_output, metadata = self.output_discovery.resolve_recorded_output(
                run_path,
                output.path,
            )
        except ServiceError as exc:
            return set_state("Unavailable", str(exc))
        if not stat.S_ISREG(metadata.st_mode):
            return set_state("Not Applicable", "The selected output is not a regular evidence file.")
        artifact_id = output.artifact_id or ""
        run_id = str(self.output_run_combo.currentData() or "")
        case_id = str(self.output_case_combo.currentData() or "")
        if not artifact_id or not run_id or not case_id:
            return set_state("Unavailable", "The selected case, run, or artifact identity is missing.")

        group_entries = self._output_groups.get((run_id, artifact_id), [])
        reports = [
            entry
            for entry in group_entries
            if self._is_integrity_report_output(entry)
        ]
        selected_is_report = self._is_integrity_report_output(output)
        selected_path_key = self._output_path_key(output.path)
        associated_reports = [
            report
            for report in reports
            if self._output_path_key(report.path) != selected_path_key
        ]
        if not associated_reports:
            if selected_is_report:
                return set_state(
                    "Not Applicable",
                    "Integrity reports are excluded from verification by their own report.",
                )
            return set_state(
                "Unavailable",
                "No associated integrity report is available for this artifact.",
            )

        matches: list[tuple[dict[str, Any], dict[str, Any]]] = []
        report_errors: list[str] = []
        for report in associated_reports:
            try:
                document = self._load_integrity_report(
                    report,
                    run_path,
                    case_id,
                    run_id,
                    artifact_id,
                )
                integrity, records = self._integrity_payload(
                    document,
                    run_id=run_id,
                    artifact_id=artifact_id,
                )
            except ServiceError as exc:
                report_errors.append(str(exc))
                continue
            matching_records = [
                record
                for record in records
                if self._integrity_entry_matches(
                    record,
                    output,
                    report,
                    run_path,
                    group_entries,
                )
            ]
            if len(matching_records) > 1:
                report_errors.append(
                    f"Integrity report {report.path.name} contains ambiguous entries for this file."
                )
            elif matching_records:
                matches.append((matching_records[0], integrity))

        if report_errors:
            return set_state("Unavailable", "; ".join(report_errors))
        if len(matches) > 1:
            return set_state(
                "Unavailable",
                "Multiple integrity reports contain a matching entry; association is ambiguous.",
            )
        if not matches:
            return set_state(
                "Unavailable",
                "The associated integrity report does not contain this evidence file.",
            )

        record, integrity = matches[0]
        state, tooltip = self._integrity_entry_state(record, integrity)
        algorithm = integrity.get("hash_algorithm")
        if isinstance(algorithm, str) and algorithm:
            facts["Hash Algorithm"] = algorithm
        digest = record.get("sha256")
        if isinstance(digest, str) and digest:
            facts["Recorded Hash"] = digest
        return set_state(state, tooltip)

    def _output_record_facts(self, output: OutputFile) -> tuple[dict[str, Any], list[str]]:
        warnings: list[str] = []
        run_path = self._selected_run_path()
        facts = self._integrity_verification_facts(output, run_path)
        if facts["Integrity Verification"] == "Unavailable":
            warnings.append(str(facts["_integrity_tooltip"]))
        if output.status == "unavailable" or output.is_directory:
            warnings.append(output.error_text or "The recorded output is unavailable.")
            if output.path.suffix:
                facts["File Format"] = output.path.suffix.lstrip(".").upper()
            return facts, warnings
        if output.path.suffix.casefold() != ".json":
            facts["File Format"] = output.path.suffix.lstrip(".").upper() or "Unknown"
            return facts, warnings
        if run_path is None:
            warnings.append("The selected acquisition run is unavailable.")
            facts["File Format"] = "JSON · metadata unavailable"
            return facts, warnings
        try:
            text, truncated = self.output_discovery.preview_bounded(run_path, output.path)
        except ServiceError as exc:
            warnings.append(str(exc))
            facts["File Format"] = "JSON · metadata unavailable"
            return facts, warnings
        if truncated:
            warnings.append("The bounded JSON preview was truncated; record counts are unavailable.")
            facts["File Format"] = "JSON · preview truncated"
            return facts, warnings
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            warnings.append("The selected JSON report is malformed.")
            facts["File Format"] = "JSON · malformed"
            return facts, warnings
        facts["File Format"] = "JSON"
        if not isinstance(document, dict):
            return facts, warnings

        collection = document.get("collection")
        if isinstance(collection, dict):
            timestamp = collection.get("ended_at_utc") or collection.get("started_at_utc")
            if isinstance(timestamp, str) and timestamp:
                facts["Collection Timestamp (UTC)"] = self._local_timestamp(
                    timestamp.replace("Z", "+00:00")
                )[0]
        data = document.get("data")
        records = data if isinstance(data, list) else None
        if isinstance(data, dict):
            record_keys = {
                "records", "entries", "processes", "threads", "connections",
                "history", "events", "registry_entries", "accounts", "users", "services",
            }
            candidates = [
                value for key, value in data.items()
                if key.casefold() in record_keys and isinstance(value, list)
            ]
            if len(candidates) == 1:
                records = candidates[0]
        if records is not None:
            facts["Recorded Data Count"] = len(records)
            fields = {
                name
                for record in records
                if isinstance(record, dict)
                for name in record
                if isinstance(name, str)
            }
            if fields:
                facts["Recorded Field Count"] = len(fields)
        return facts, warnings

    def _selected_output(self) -> OutputFile | None:
        item = self.output_table.currentItem()
        if item is None or item.data(0, _OUTPUT_ROW_KIND_ROLE) != "file":
            return None
        return self._output_lookup.get(item.data(0, _OUTPUT_ROW_KEY_ROLE))

    def open_output_folder(self) -> None:
        output = self._selected_output()
        run_path = self._selected_run_path()
        if run_path is None:
            return
        target = (
            output.path
            if output is not None and output.is_directory
            else output.path.parent
            if output is not None
            else run_path
        )
        try:
            try:
                resolved = self.output_discovery.resolve_output(target)
            except ServiceError:
                if target == run_path:
                    raise
                resolved = self.output_discovery.resolve_output(target.parent)
            if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(resolved))):
                raise ServiceError(f"Windows could not open this folder: {resolved}")
        except ServiceError as exc:
            self.output_preview.setPlainText(
                f"Could not open the selected output folder.\n\nTechnical details:\n{exc}"
            )

    def preview_output(self, *, properties=False) -> None:
        output = self._selected_output()
        if not output:
            return
        error = output.status == "unavailable"
        truncated = False
        text = "\n".join((
            output.artifact_id or "No recorded artifact ID",
            output.artifact_name or output.display_label,
            f"Type: {output.path.suffix or 'Unknown'}",
            f"Size: {format_decimal_size(output.size)}" if not error else "Size unavailable",
            f"Created: {self._local_file_timestamp(output.created_at)[0] if output.created_at else 'Unavailable'}",
            f"Modified: {self._local_file_timestamp(output.modified_at)[0] if output.modified_at else 'Unavailable'}",
            output.error_text or "Metadata only",
        ))
        if not properties and not error and output.path.suffix.lower() in self.output_discovery.PREVIEW_SUFFIXES:
            try:
                root = self._selected_run_path()
                if root is None:
                    raise ServiceError("The recorded output location is unavailable.")
                text, truncated = self.output_discovery.preview_bounded(root, output.path)
            except (ServiceError, OSError, sqlite3.Error) as exc:
                text, error = str(exc), True
        dialog = FileInspection(self, output, text, truncated, error, properties)
        dialog.exec()
        dialog.deleteLater()

    def copy_output_path(self) -> None:
        output = self._selected_output()
        if output is None:
            return
        QApplication.clipboard().setText(str(output.path))
        self._success("Path copied.")

    def _copy_recorded_hash(self, digest: str) -> None:
        if not digest:
            return
        button = self.output_record_details.findChild(
            QPushButton,
            "btnCopyRecordedHash",
        )
        if button is None or button.property("recordedHash") != digest:
            return
        QApplication.clipboard().setText(digest)
        copy_token = int(button.property("copyToken") or 0) + 1
        button.setProperty("copyToken", copy_token)
        button.setText("Copied")

        def restore_label(
            target=button,
            copied_digest=digest,
            expected_token=copy_token,
        ) -> None:
            if (
                target.property("recordedHash") == copied_digest
                and target.property("copyToken") == expected_token
                and target.text() == "Copied"
            ):
                target.setText("Copy")

        QTimer.singleShot(1500, restore_label)

    def _handle_output_evidence_path_action(self, action: str, path: str) -> None:
        run_path = self._selected_run_path()
        if run_path is None:
            self._error(ServiceError("The selected acquisition run is unavailable."))
            return
        try:
            resolved, metadata = self.output_discovery.resolve_recorded_output(
                run_path,
                Path(path),
            )
            if action == "open-folder":
                directory = resolved if stat.S_ISDIR(metadata.st_mode) else resolved.parent
                directory, directory_metadata = (
                    self.output_discovery.resolve_recorded_output(
                        run_path,
                        directory,
                    )
                )
                if not stat.S_ISDIR(directory_metadata.st_mode):
                    raise ServiceError(
                        f"The selected evidence folder is unavailable: {directory}"
                    )
                opened = QDesktopServices.openUrl(
                    QUrl.fromLocalFile(str(directory))
                )
                if not opened:
                    raise ServiceError(
                        f"Windows could not open this evidence folder: {directory}"
                    )
                return
            if action == "copy-path":
                QApplication.clipboard().setText(str(resolved))
                button = self.output_record_details.findChild(
                    QPushButton,
                    "btnCopyEvidencePath",
                )
                if button is not None:
                    button.setText("Copied")
                    QTimer.singleShot(1200, lambda target=button: target.setText("Copy path"))
                return
        except ServiceError as exc:
            self._error(exc)

    def refresh_history(self, case_id: str | None = None) -> None:
        self._history_loaded = True
        search = self.history_search.text().strip().casefold()
        runs = self.acquisition.query_runs(case_id, "")
        visible_runs = []
        cases = {c.case_id: c for c in self.case_service.list_cases()}
        references = readable_run_references(
            (
                cases[run["case_id"]].reference,
                str(run["profile"]),
                run["started_at"],
                str(run["run_id"]),
                str(run["output_path"]),
            )
            for run in runs
            if run["case_id"] in cases
        )
        references = {
            run_id: (
                "Run reference unavailable"
                if reference == run_id
                else reference
            )
            for run_id, reference in references.items()
        }
        self._history_run_references = references
        job_counts = {}
        with self.database.connect() as connection:
            for record in connection.execute(
                "SELECT run_id, status, COUNT(*) AS n FROM run_jobs GROUP BY run_id, status"
            ):
                job_counts.setdefault(record["run_id"], {})[record["status"]] = record["n"]
        for run in runs:
            case = cases.get(run["case_id"])
            if case is None:
                continue
            outcomes = self._run_outcome_text(run, job_counts.get(run["run_id"], {}))
            searchable = " ".join(
                (
                    case.name,
                    case.reference,
                    run["profile"],
                    run["status"],
                    run["run_id"],
                    references.get(
                        str(run["run_id"]),
                        "Run reference unavailable",
                    ),
                    run["started_at"] or run["created_at"],
                    outcomes,
                )
            ).casefold()
            if not search or search in searchable:
                visible_runs.append((run, case, outcomes))
        self._visible_history_runs = {
            str(run["run_id"]): (run, case, outcomes)
            for run, case, outcomes in visible_runs
        }
        self.history_count_label.setText(f"{len(visible_runs)} records")
        self.history_empty.title_label.setText("No matching runs" if search else "No acquisition runs yet")
        self.history_empty.detail_label.setText("Clear the search to see all runs." if search else "Review a plan to begin.")
        self.history_table.clearSelection()
        self.history_table.setCurrentCell(-1, -1)
        self.history_table.setRowCount(len(visible_runs))
        for row, (run, case, outcomes) in enumerate(visible_runs):
            self._set_table_item(self.history_table, row, 0, case.reference or case.name, run["run_id"])
            self._set_table_item(self.history_table, row, 1, run["profile"], run["run_id"])
            badge_text, badge_tone = self._run_job_status(run["status"])
            if run["status"] == "partial":
                badge_text, badge_tone = "Partial", "ready"
            status = self._set_table_item(self.history_table, row, 2, badge_text, run["run_id"], run["error_summary"] or "")
            status.setData(Qt.UserRole + 1, badge_tone)
            started = run["started_at"] or run["created_at"]
            created, original = self._local_timestamp(started)
            self._set_table_item(
                self.history_table,
                row,
                3,
                created,
                run["run_id"],
                f"Stored timestamp: {original}",
            )
            self._set_table_item(
                self.history_table,
                row,
                4,
                references.get(
                    str(run["run_id"]),
                    "Run reference unavailable",
                ),
                str(run["run_id"]),
                f"Run reference (UTC): {references.get(str(run['run_id']), 'Run reference unavailable')}\n"
                f"Full internal run ID: {run['run_id']}\nOutput: {run['output_path']}",
            )
            self._set_table_item(
                self.history_table,
                row,
                5,
                outcomes,
                str(run["run_id"]),
            )
        has_runs = bool(visible_runs)
        self.history_table.setVisible(has_runs)
        self.history_empty.setVisible(not has_runs)
        if has_runs:
            self.history_table.selectRow(0)
        self.history_table.fit()
        self.history_table.refresh_expanded_rows()

    def _selected_history_run_id(self) -> str | None:
        row = self.history_table.currentRow()
        item = self.history_table.item(row, 4) if row >= 0 else None
        return None if item is None else str(item.data(Qt.ItemDataRole.UserRole))

    @staticmethod
    def _run_outcome_text(run, counts) -> str:
        values = [
            ("successful", counts.get("succeeded", 0)),
            ("partial", counts.get("partial", 0)),
            (
                "failed",
                sum(
                    counts.get(status, 0)
                    for status in ("failed", "failed_to_start", "output_validation_failed")
                ),
            ),
            ("blocked", counts.get("preflight_blocked", 0)),
            ("cancelled", counts.get("cancelled", 0)),
        ]
        if run["status"] == "cancelled":
            values.append(("skipped", counts.get("queued", 0)))
        try:
            blocked = json.loads(run["blocked_json"] or "[]")
            if isinstance(blocked, list) and not counts.get("preflight_blocked"):
                blocked_count = len(blocked)
                if blocked_count:
                    values[3] = ("blocked", blocked_count)
        except (TypeError, json.JSONDecodeError):
            pass
        summary = [f"{count} {label}" for label, count in values if count]
        return " · ".join(summary) if summary else "No collector outcomes recorded"

    def _history_run(self) -> sqlite3.Row | None:
        run_id = self._selected_history_run_id()
        if run_id is None:
            return None
        with self.database.connect() as connection:
            return connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()

    def show_history_outcomes(self) -> None:
        run = self._history_run()
        if run is None:
            return
        with self.database.connect() as connection:
            jobs = list(
                connection.execute(
                    "SELECT artifact_id, artifact_name, status, error_text "
                    "FROM run_jobs WHERE run_id=? ORDER BY sequence",
                    (run["run_id"],),
                )
            )
        reference = self._history_run_references.get(
            str(run["run_id"]),
            "Run reference unavailable",
        )
        details = []
        for job in jobs:
            status, _tone = self._run_job_status(str(job["status"]))
            details.append(
                f"{job['artifact_id']} · {job['artifact_name']}\n"
                f"Outcome: {status}"
                + (f"\nDetails: {job['error_text']}" if job["error_text"] else "")
            )
        text = "\n\n".join(details) or "No artifact outcomes were recorded for this run."
        dialog = self._dialog(f"Outcomes · {reference}")
        viewer = QPlainTextEdit(text)
        viewer.setReadOnly(True)
        viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        dialog.layout().addWidget(viewer)
        dialog.exec()
        dialog.deleteLater()

    def open_history_run(self) -> None:
        run = self._history_run()
        if run is None:
            return
        self.navigate("monitor")
        self.refresh_monitor(run["run_id"])

    def open_history_folder(self) -> None:
        run = self._history_run()
        if run is None:
            return
        try:
            path = self.output_discovery.resolve_output(Path(run["output_path"]))
            if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):
                raise ServiceError(f"Windows could not open this path: {path}")
        except ServiceError as exc:
            self._error(exc)

    def rerun_selection(self) -> None:
        run = self._history_run()
        if run is None:
            return
        case = self.case_service.get(run["case_id"])
        if case.status != "open":
            QMessageBox.warning(self, "Case closed", "Reopen the case before rerunning a selection.")
            return
        selected = set(json.loads(run["selected_json"]))
        dialog = QDialog(self)
        dialog.setWindowTitle("Rerun Selection")
        layout = QVBoxLayout(dialog)
        preserve = QCheckBox("Preserve selected prerequisites")
        preserve.setChecked(True)
        layout.addWidget(QLabel("The previous selection will be preflighted as a new Custom run."))
        layout.addWidget(preserve)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if not preserve.isChecked():
            selected.discard("A08")
            selected.discard("A09")
        self._set_active_case(case)
        self.navigate("acquisition")
        self.profile_combo.setCurrentText("Custom")
        self.acquisition.profiles.custom_selection = selected
        self._profile_changed("Custom")
        self._success("Selection restored. Review the new plan before starting.")

    def copy_run_id(self) -> None:
        run_id = self._selected_history_run_id()
        if run_id:
            QApplication.clipboard().setText(run_id)
            self._success("Run ID copied.")

    def refresh_audit(self, *_args: Any) -> None:
        cases = {case.case_id: case.reference or case.name for case in self.case_service.list_cases()}
        query = self.audit_search.text().strip().casefold()
        events = []
        with self.database.connect() as connection:
            runs = {r["run_id"]: r for r in connection.execute("SELECT run_id,case_id,profile FROM runs")}
            cancelled_at = {}
            for job in connection.execute(
                "SELECT run_id,artifact_id FROM run_jobs WHERE status='cancelled' "
                "AND started_at IS NOT NULL ORDER BY started_at"
            ):
                cancelled_at[job["run_id"]] = job["artifact_id"]
        for event in self.audit.query("", self.audit_severity.currentText()):
            run = runs.get(event["run_id"])
            case_id = event["case_id"] or (run["case_id"] if run else None)
            reference = cases.get(case_id, case_id or "—")
            action = str(event["action"])
            title = self._activity_title(action)
            raw = event["details_json"] or "{}"
            summary = self._audit_details_summary(str(raw), action)
            if run and action in {"acquisition.started", "acquisition.cancelled"}:
                profile = str(run["profile"] or "").title()
                if action == "acquisition.cancelled":
                    target = cancelled_at.get(event["run_id"])
                    prefix = f"{profile} acquisition cancelled"
                    if target:
                        prefix += f" during {target}"
                    summary = prefix if summary == "-" else f"{prefix} · {summary}"
                elif summary == "-":
                    summary = f"{profile} acquisition started"
            utc = self._local_timestamp(event["timestamp"])[0]
            if query and query not in " ".join([reference, title, summary, utc, *map(str, event)]).casefold():
                continue
            events.append((event, reference, title, summary or "—", utc))
        self._visible_audit_events = events
        self._visible_audit_events_by_id = {
            str(event["event_id"]): event
            for event, _reference, _title, _summary, _utc in events
        }
        self.audit_table.clearSelection()
        self.audit_table.setCurrentCell(-1, -1)
        self.audit_table.setRowCount(len(events))
        for row, (event, reference, title, summary, utc) in enumerate(events):
            severity = event["severity"].lower()
            completion_badges = {
                "artifact.cancelled": ("Cancelled", "warning"),
                "acquisition.cancelled": ("Cancelled", "warning"),
                "artifact.succeeded": ("Successful", "success"),
                "acquisition.succeeded": ("Successful", "success"),
                "artifact.partial": ("Partial", "partial"),
                "acquisition.partial": ("Partial", "partial"),
            }
            if severity != "error":
                completion_badges["readiness.checked"] = ("Check", "info")
            completion = completion_badges.get(str(event["action"]))
            if completion is None:
                status_text = severity.title()
                tone = {"error": "error", "warning": "warning"}.get(severity, "info")
            else:
                status_text, tone = completion
            status = self._set_table_item(
                self.audit_table,
                row,
                1,
                status_text,
                event["event_id"],
                f"Recorded severity: {severity.title()}\n"
                f"Action: {event['action']}\nEvent ID: {event['event_id']}",
            )
            status.setData(Qt.UserRole + 1, tone)
            for col, caption, key in ((0, utc, "timestamp"), (2, title, "action"),
                                      (3, reference, "case_id"), (4, summary, "details_json")):
                tooltip = str(event[key] or caption)
                if col == 0:
                    tooltip = (
                        f"Stored UTC timestamp: {event['timestamp']}\n"
                        f"Pakistan Standard Time: {self._pakistan_timestamp(str(event['timestamp']))}"
                    )
                self._set_table_item(
                    self.audit_table,
                    row,
                    col,
                    caption,
                    event["event_id"],
                    tooltip,
                )
            self.audit_table.set_full_text(
                row,
                4,
                summary
                if action in {
                    "artifact.started",
                    "artifact.succeeded",
                    "artifact.partial",
                    "artifact.failed",
                    "acquisition.succeeded",
                    "acquisition.partial",
                }
                else str(event["details_json"] or "{}"),
            )
        self.audit_count_label.setText(f"{len(events)} records")
        self.audit_empty.setVisible(not events)
        self.audit_table.setVisible(bool(events))
        self.audit_table.fit()
        self.audit_table.refresh_expanded_rows()
        if events:
            self.audit_table.selectRow(0)

    @staticmethod
    def _audit_details_summary(raw: str, action: str = "") -> str:
        try:
            value = json.loads(raw)
        except (ValueError, TypeError):
            return raw or "—"

        if isinstance(value, dict):
            if not value:
                return "—"
            if action == "readiness.checked":
                count = value.get("visible_count")
                return f"{count} compatibility checks" if count is not None else "Compatibility check completed"
            if action in {"acquisition.plan_reviewed", "acquisition.queued"}:
                parts = [str(value["profile"])] if value.get("profile") else []
                for key in ("selected", "scheduled", "blocked"):
                    if isinstance(value.get(key), list):
                        parts.append(f"{len(value[key])} {key}")
                if parts and not value.get("error"):
                    return " · ".join(parts)
            if action.startswith("acquisition.") and isinstance(value.get("error"), str):
                if set(value) == {"error"}:
                    return value["error"].strip() or "-"
            if action == "artifact.cancelled" and value.get("artifact_id"):
                return f"Cancelled during {value['artifact_id']}"
            if action in {
                "artifact.started",
                "artifact.succeeded",
                "artifact.partial",
                "artifact.failed",
            }:
                parts = []
                artifact_id = value.get("artifact_id")
                if artifact_id is not None and str(artifact_id).strip():
                    parts.append(f"Artifact ID: {artifact_id}")
                if "exit_code" in value and value["exit_code"] is not None:
                    parts.append(f"Exit code: {value['exit_code']}")
                error = value.get("error")
                reason = value.get("reason")
                if (
                    (error is None or not str(error).strip())
                    and reason is not None
                    and str(reason).strip()
                ):
                    error = reason
                if error is not None and str(error).strip():
                    rendered_error = (
                        json.dumps(error, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
                        if isinstance(error, (dict, list))
                        else str(error)
                    )
                    parts.append(rendered_error)
                remaining = {
                    key: item
                    for key, item in value.items()
                    if key not in {"artifact_id", "exit_code", "error", "reason"}
                    and item is not None
                    and item != ""
                }
                if remaining:
                    parts.extend(
                        MainWindow._audit_key_value_summary(remaining)
                    )
                return " · ".join(parts) or "—"
            return " · ".join(MainWindow._audit_key_value_summary(value))

        if isinstance(value, list):
            return json.dumps(
                value,
                ensure_ascii=False,
                separators=(",", ":"),
            ) if value else "—"
        if value is None or value == "":
            return "—"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return str(value)

    @staticmethod
    def _audit_key_value_summary(value: dict[str, Any]) -> list[str]:
        acronyms = {
            "id": "ID",
            "utc": "UTC",
            "sha256": "SHA-256",
            "json": "JSON",
        }
        parts = []
        for key, item in value.items():
            label_parts = [
                acronyms.get(word.casefold(), word.capitalize())
                for word in str(key).replace("_", " ").split()
            ]
            label_text = " ".join(label_parts)
            if item is None or item == "":
                continue
            elif isinstance(item, (dict, list)):
                rendered = json.dumps(
                    item,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                )
            elif isinstance(item, bool):
                rendered = "Yes" if item else "No"
            else:
                rendered = str(item)
            parts.append(rendered if key == "error" else f"{label_text}: {rendered}")
        return parts

    def _audit_text(self):
        row = self.audit_table.currentRow()
        if row >= 0:
            item = self.audit_table.item(row, 0)
            event_id = str(item.data(Qt.ItemDataRole.UserRole) or "") if item else ""
            event = getattr(self, "_visible_audit_events_by_id", {}).get(event_id)
            if event is not None:
                return json.dumps(dict(event), ensure_ascii=False, indent=2)
        return ""

    def _inspect_event(self):
        text = self._audit_text()
        if text:
            dialog = self._dialog("Recorded audit event")
            viewer = QPlainTextEdit(text)
            viewer.setReadOnly(True)
            dialog.layout().addWidget(viewer)
            dialog.exec()
            dialog.deleteLater()

    def copy_audit_event(self) -> None:
        text = self._audit_text()
        if text:
            QApplication.clipboard().setText(text)
            self._success("Audit event copied.")

    def _load_preferences(self) -> None:
        values = self.preferences.all()
        controls = (
            self.theme_combo,
            self.preserve_check,
            self.notifications_check,
            self.reduced_motion_check,
            self.resource_interval,
        )
        for control in controls:
            control.blockSignals(True)
        try:
            saved_theme = str(values["theme"]).lower()
            theme_label = {"light": "Light", "dark": "Dark", "graphite": "Ember Glass", "ember_glass": "Ember Glass"}.get(saved_theme, "Light")
            self.theme_combo.setCurrentText(theme_label)
            self.preserve_check.setChecked(bool(values["preserve_prerequisites"]))
            self.notifications_check.setChecked(bool(values["notifications"]))
            self.reduced_motion_check.setChecked(bool(values["reduced_motion"]))
            seconds = int(values["resource_interval"])
            if self.resource_interval.findData(seconds) < 0:
                self.resource_interval.addItem(f"{seconds} seconds", seconds)
            self.resource_interval.setCurrentIndex(self.resource_interval.findData(seconds))
        finally:
            for control in controls:
                control.blockSignals(False)
        self._resource_timer.start(int(values["resource_interval"]) * 1000)
        if hasattr(self, "collect_prerequisite_button"):
            self._update_prerequisite_controls()

    def _storage_parent(self) -> Path:
        configured = self.preferences.get("storage_parent")
        return Path(configured) if configured else StorageService.default_parent()

    def save_preference(self, key: str, value: Any, apply_theme: bool = False) -> None:
        try:
            if apply_theme and self.preferences.get(key) == value:
                return
            self.preferences.set(key, value)
            if apply_theme:
                self._apply_theme()
            if key == "reduced_motion":
                self._update_prerequisite_controls()
            if not apply_theme:
                self._success("Preference saved.")
        except ServiceError as exc:
            self._error(exc)

    def set_resource_interval(self, value: float) -> None:
        if value == 0.5:
            self._resource_timer.start(500)
            return
        try:
            self.preferences.set("resource_interval", value)
            self._resource_timer.start(value * 1000)
            self._success("Resource refresh interval saved.")
        except ServiceError as exc:
            self._error(exc)

    def choose_storage_parent(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Choose case storage parent", str(self._storage_parent()))
        if not path:
            return
        try:
            valid = StorageService.validate_parent(Path(path))
            self.preferences.set("storage_parent", str(valid))
            self.preferences.set("storage_parent_migrated", True)
            self.audit.record("settings.storage_parent_changed", details={"path": str(valid)})
            self._invalidate_plan_review()
            self._update_selection_summary()
            self._success("Storage parent saved.")
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)


    def toggle_theme(self) -> None:
        menu = QMenu(self)
        menu.setObjectName("themeChoiceMenu")
        current = str(self.preferences.get("theme")).casefold()
        current_label = "Ember Glass" if current in {"graphite", "ember glass", "ember_glass"} else current.title()
        for label in ("Light", "Dark", "Ember Glass"):
            action = menu.addAction(label)
            action.setCheckable(True)
            action.setChecked(label == current_label)
            action.setData(label)
        anchor = self.sender()
        if not isinstance(anchor, QPushButton):
            anchor = self.theme_button
        action = menu.exec(anchor.mapToGlobal(QPoint(0, anchor.height())))
        if action is not None:
            self.set_theme(str(action.data()))

    def set_theme(self, label: str) -> None:
        preference = {"Light": "light", "Dark": "dark", "Ember Glass": "graphite"}.get(label)
        if preference is not None:
            self.save_preference("theme", preference, apply_theme=True)



    def _brand_pixmap(self, size: int, palette: Palette) -> QPixmap:
        logo_path = self.project_root / "GUI" / "resources" / "logos" / "Custos-Logo-B.svg"
        try:
            svg = logo_path.read_bytes()
            if palette is DARK or palette is GRAPHITE:
                svg = svg.replace(b"#0C203A", b"#F3F7FF")
                if palette is GRAPHITE:
                    svg = svg.replace(b"#306FE0", b"#FF956C")
                else:
                    svg = svg.replace(b"#306FE0", b"#76BCFF")
            pixmap = QPixmap(size * 3, size * 3)
            pixmap.fill(Qt.GlobalColor.transparent)
            renderer = QSvgRenderer(svg)
            painter = QPainter(pixmap)
            renderer.render(painter)
            painter.end()
            pixmap.setDevicePixelRatio(3)
            return pixmap
        except (OSError, ValueError):
            return svg_icon("shield", palette.accent, size).pixmap(size, size)

    def _apply_theme(self) -> None:
        app = QApplication.instance()
        if app is None:
            return
        theme = str(self.preferences.get("theme"))
        self.theme_combo.blockSignals(True)
        try:
            theme_label = {"light": "Light", "dark": "Dark", "graphite": "Ember Glass", "ember_glass": "Ember Glass"}.get(theme, "Light")
            self.theme_combo.setCurrentText(theme_label)
        finally:
            self.theme_combo.blockSignals(False)
        self._palette = apply_theme(app, theme)
        self._update_monitor_diagnostics_minimum_height()
        palette = self._palette
        self.setWindowIcon(QIcon(self._brand_pixmap(32, palette)))
        self.brand_icon.setPixmap(self._brand_pixmap(38, palette))
        if hasattr(self, "about_logo"):
            self.about_logo.setPixmap(self._brand_pixmap(80, palette))
        for card, role in (
            (self.monitor_metrics["queued"], "warning"),
            (self.monitor_metrics["running"], "cpu"),
            (self.monitor_metrics["succeeded"], "success"),
            (self.monitor_metrics["partial"], "warning"),
            (self.monitor_metrics["failed"], "error"),
            (self.monitor_metrics["skipped"], "muted"),
            (self.monitor_metrics["cancelled"], "warning"),
        ):
            card.set_palette(palette, role)
        for chart in (*self.dashboard_charts.values(), *self.monitor_charts.values()):
            chart.set_palette(palette)
        for record_panel in self.findChildren(RecordDetailsPanel):
            record_panel.set_palette(palette)
        if hasattr(self, "output_table"):
            for index in range(self.output_table.topLevelItemCount()):
                item = self.output_table.topLevelItem(index)
                self._set_output_group_icon(item, item.isExpanded())
        if hasattr(self, "dashboard_outcome_chart"):
            self.dashboard_outcome_chart.set_palette(palette)
        for empty_state in (
            self.dashboard_cases_empty,
            self.case_empty,
            self.artifact_empty,
            self.catalogue_empty,
            self.monitor_empty,
            self.outputs_empty,
            self.history_empty,
            self.audit_empty,
        ):
            empty_state.set_palette(palette)
        for button in self.findChildren(QPushButton):
            icon_name = button.property("iconName")
            if icon_name:
                role = button.property("buttonRole")
                if not button.isEnabled():
                    tint = palette.disabled_text
                elif role == "primary":
                    tint = palette.primary_button_text
                elif role == "danger":
                    tint = palette.error_button_text
                else:
                    tint = palette.secondary
                button.setIcon(svg_icon(str(icon_name), tint, 18))
        self._sync_sidebar()
        for line_edit in self.findChildren(QLineEdit):
            for action in line_edit.actions():
                action.setIcon(svg_icon("search", palette.muted, 16))
        for button in self.nav_buttons.values():
            tint = palette.muted
            button.setIcon(svg_icon(str(button.property("iconName")), tint, 18))
        if hasattr(self, "case_select_button"):
            self.case_select_button.setIcon(svg_icon("folder", palette.accent, 18))
        theme_label = {
            "light": "Light",
            "dark": "Dark",
            "ember_glass": "Ember Glass",
            "graphite": "Ember Glass",
        }.get(theme, "Light")
        self.theme_button.setText(theme_label)
        self._fit_header()
        self.theme_button.setAccessibleName(f"Appearance: {theme_label}")
        self.theme_button.setToolTip("Choose Light, Dark or Ember Glass appearance")

        self._refresh_visible_charts()

    def refresh_catalogue(self) -> None:
        self._refresh_artifact_check_display()
        self._filter_catalogue()

    def _filter_catalogue(self, *_args: Any) -> None:
        self._sync_artifact_check_context()
        needle = self.catalogue_search.text().strip().casefold()
        category = self.catalogue_category.currentText()
        check_status = self.catalogue_readiness.currentText()
        visible_count = 0
        for row, artifact in enumerate(self.registry.artifacts):
            status, _ = self._catalogue_review_status(artifact.artifact_id)
            visible = (
                not needle
                or needle in artifact.artifact_id.casefold()
                or needle in artifact.name.casefold()
            )
            if category != "All categories":
                visible = visible and self._artifact_category(artifact.artifact_id) == category
            if check_status != "All check statuses":
                visible = visible and status == check_status
            self.catalogue_table.setRowHidden(row, not visible)
            visible_count += int(visible)
        self.catalogue_count.setText(f"{visible_count} records")
        self.catalogue_table.setColumnHidden(2, not any(
            a.prerequisites and not self.catalogue_table.isRowHidden(i)
            for i, a in enumerate(self.registry.artifacts)
        ))
        self.catalogue_table.fit()
        self.catalogue_table.setVisible(visible_count > 0)
        self.catalogue_empty.setVisible(visible_count == 0)

    def _show_catalogue_details(self) -> None:
        row = self.catalogue_table.currentRow()
        item = self.catalogue_table.item(row, 0) if row >= 0 else None
        if item is None:
            self.catalogue_detail_name.setText("Select an artifact for details")
            self.catalogue_detail_description.clear()
            self.catalogue_technical_text.clear()
            self.catalogue_dependencies.clear()
            self.catalogue_output_text.clear()
            QTimer.singleShot(0, self._resize_catalogue_details)
            return
        artifact = self.registry.by_id[str(item.data(Qt.ItemDataRole.UserRole))]
        _, _, readiness_detail = self._artifact_presentation(artifact.artifact_id)
        self.catalogue_detail_name.setText(f"{artifact.artifact_id} · {artifact.name}")
        review_status, review_tone = self._catalogue_review_status(artifact.artifact_id)
        self.catalogue_detail_status.set_status(review_status, review_tone)
        self.catalogue_detail_status.setToolTip(
            "Checked means the artifact information was reviewed; it does not certify "
            "technical validation or collection eligibility."
        )
        details = artifact.details
        requirements = details.get("requirements", "").strip()
        requirement_items = [requirements] if requirements else []
        if artifact.requires_elevation and "admin" not in requirements.lower():
            requirement_items.append("Windows administrator approval")
        self.catalogue_detail_name.setToolTip(self._artifact_category(artifact.artifact_id))
        overview_sections = (
            ("What it collects", details.get("what") or "Description unavailable."),
            ("Source", details.get("source") or "Not documented."),
            ("Output", details.get("output") or "Not documented."),
            (
                "Requirements",
                "\n".join(f"- {item}" for item in requirement_items)
                if requirement_items
                else "None documented.",
            ),
        )
        self.catalogue_detail_description.set_formatted_text(
            "\n\n".join(
                f"{heading}\n{content}" for heading, content in overview_sections
            ),
            ("What it collects", "Source", "Output", "Requirements"),
        )
        self.catalogue_technical_text.set_formatted_text(
            self._catalogue_technical_details(artifact),
            (
                "Collection source",
                "Collection method",
                "Technical characteristics",
                "Access requirements",
                "Limitations",
            ),
        )
        self._populate_catalogue_dependencies(artifact, readiness_detail)
        self.catalogue_output_text.set_formatted_text(
            self._catalogue_output_details(artifact),
            (
                "Information collected",
                "Generated evidence",
                "Collection report",
                "Integrity report",
                "Storage",
                "Limitations",
            ),
        )
        QTimer.singleShot(0, self._resize_catalogue_details)

    @staticmethod
    def _catalogue_technical_details(artifact: Artifact) -> str:
        details = artifact.details
        requirements = details.get("requirements") or "Not specified in registered metadata."
        if artifact.requires_elevation:
            requirements += "\n- The registered artifact requires administrator approval."
        limitations = list(filter(None, (
            details.get("limitations"),
        )))
        if not limitations:
            limitations = ["No additional artifact-specific limitation is recorded in the registry."]
        method = (
            details.get("method")
            or details.get("collection_method")
            or (
                f"The registered source metadata identifies this mechanism: {details['source']}"
                if details.get("source")
                else "No collection method or mechanism is documented in registered metadata."
            )
        )
        sections = [
            f"Collection source\n{details.get('source') or 'Not specified in registered metadata.'}",
            f"Collection method\n{method}",
            f"Technical characteristics\n"
            f"{details.get('characteristics') or details.get('what') or 'Not specified in registered metadata.'}",
            f"Access requirements\n{requirements}",
            f"Limitations\n" + "\n".join(f"- {item}" for item in limitations),
        ]
        return "\n\n".join(sections)

    def _populate_catalogue_dependencies(
        self,
        artifact: Artifact,
        readiness_detail: str = "",
    ) -> None:
        details = artifact.details
        if artifact.prerequisites:
            prerequisites = []
            for prerequisite_id in artifact.prerequisites:
                prerequisite = self.registry.by_id.get(prerequisite_id)
                name = (
                    prerequisite.name
                    if prerequisite is not None
                    else "Unregistered prerequisite"
                )
                prerequisites.append(f"- {prerequisite_id} — {name}")
        else:
            prerequisites = ["No prerequisite artifact is required."]
        requirements = details.get("requirements") or "Not specified in registered metadata."
        permission = (
            "Windows administrator approval is required."
            if artifact.requires_elevation
            else "No elevation requirement is registered for this artifact."
        )
        readiness_items: list[str] = []
        for value in (readiness_detail, artifact.readiness_reason):
            clean_value = value.strip()
            if clean_value and clean_value.casefold() not in {
                existing.casefold() for existing in readiness_items
            }:
                readiness_items.append(clean_value)
        sections = [
            "Prerequisite artifacts\n" + "\n".join(prerequisites),
            f"Software and platform requirements\n{requirements}",
            f"Permission requirements\n{permission}",
        ]
        if readiness_items:
            sections.append(
                "Execution readiness\n" + "\n".join(readiness_items)
            )
        if artifact.blockers:
            sections.append(
                "Known blockers\n"
                + "\n".join(f"- {blocker}" for blocker in artifact.blockers)
            )
        self.catalogue_dependencies.set_formatted_text(
            "\n\n".join(sections),
            (
                "Prerequisite artifacts",
                "Software and platform requirements",
                "Permission requirements",
                "Execution readiness",
                "Known blockers",
            ),
        )

    def _catalogue_output_details(self, artifact: Artifact) -> str:
        details = artifact.details
        contract = artifact.output
        interface = contract.get("interface", "Not specified")
        what = details.get("what") or "Not specified in registered metadata."
        output = details.get("output") or "Not specified in registered metadata."
        collection_notes = details.get("limitations") or (
            "The registry does not specify whether this artifact produces separate integrity "
            "or collection-error records; inspect the actual run outputs and status."
        )
        if contract.get("kind") == "directory":
            generated = (
                "Generated evidence\n"
                "The collector retains its evidence files in its registered artifact output directory. "
                "The exact retained filename patterns depend on the collector implementation."
            )
        else:
            generated = (
                "Generated evidence\n"
                "The collector produces the evidence and report files described below in its "
                "registered artifact output directory."
            )
        storage_name = sanitize_windows_component(artifact.name)
        return "\n\n".join((
            f"Information collected\n{what}",
            f"{generated}",
            f"Collection report\n{output}",
            "Integrity report\n"
            "Retained evidence files are verified with SHA-256 and saved-file stability checks "
            "where the collector reports integrity information.",
            f"Storage\n"
            "{case directory}\\acquisitions\\RUN-{run-id}\\"
            f"{storage_name}_Result\\",
            f"Limitations\n{collection_notes}",
        ))

    def _filter_diagnostics(self, *_args: Any) -> None:
        needle = self.diagnostics_search.text().strip().casefold()
        lines = list(self._diagnostic_lines)
        if needle:
            lines = [line for line in lines if needle in line.casefold()]
        text = "\n".join(lines)[-200_000:]
        scroll = self.diagnostics.verticalScrollBar()
        position = scroll.value()
        self.diagnostics.setPlainText(text)
        scroll.setValue(position)

    def show_readiness(self) -> None:
        if getattr(self, "_readiness_check_dialog", None) is not None:
            dialog = self._readiness_check_dialog
            if dialog.isVisible():
                dialog.raise_()
                dialog.activateWindow()
                return
        findings = self._refresh_settings_readiness(record=True)
        dialog = ReadinessCheckDialog(
            self,
            findings,
            lambda: self._refresh_settings_readiness(record=True),
        )
        self._readiness_check_dialog = dialog
        dialog.finished.connect(
            lambda *_: setattr(self, "_readiness_check_dialog", None)
        )
        dialog.finished.connect(dialog.deleteLater)
        dialog.open()

    def _refresh_settings_readiness(self, *, record: bool = False) -> list[Any]:
        findings = self.readiness.probe(self._storage_parent())
        self._render_readiness(findings)
        has_errors = any(item.severity == "error" for item in findings)
        has_warnings = any(item.severity == "warning" for item in findings)
        if has_errors:
            self._readiness_status = "Action required"
        elif has_warnings:
            self._readiness_status = "Review"
        else:
            self._readiness_status = "No issues found"
        self.readiness_button.setText("Readiness Check")
        self.readiness_button.setToolTip("Open readiness checks")
        self._fit_header()
        if record:
            self.audit.record(
                "readiness.checked",
                severity="error" if has_errors else ("warning" if has_warnings else "info"),
                details={
                    "finding_count": len(findings),
                    "visible_count": len({f.title for f in findings}.intersection(
                        ReadinessCheckDialog._VISIBLE_CHECK_TITLES)),
                },
            )
            self.refresh_activity_timeline()
        return findings

    def open_command_palette(self) -> None:
        dialog = self._dialog("Find a page", 500)
        layout = dialog.layout()
        query = QLineEdit()
        query.setPlaceholderText("Type an action or page name")
        results = QListWidget()
        go_button = QPushButton("Go to")
        go_button.setObjectName("btnCommandPaletteGo")
        go_button.setProperty("buttonRole", "primary")
        go_button.setEnabled(False)
        go_button.setAutoDefault(False)
        actions = [
            ("Dashboard", lambda: self.navigate("dashboard")),
            ("Cases", lambda: self.navigate("cases")),
            ("Acquisition", lambda: self.navigate("acquisition")),
            ("Artifact Catalogue", lambda: self.navigate("catalogue")),
            ("Collection Monitor", lambda: self.navigate("monitor")),
            ("Collected Artifacts", lambda: self.navigate("outputs")),
            ("Acquisition History", lambda: self.navigate("history")),
            ("Audit Logs", lambda: self.navigate("audit")),
            ("Settings", lambda: self.navigate("settings")),
            ("Help", lambda: self.navigate("help")),
            ("About", lambda: self.navigate("about")),
            ("Create Case", self.create_case),
            ("Application activity", self._activity_dialog),
            ("Live host and storage", self._host_details),
            ("Collection preferences", lambda: self.navigate("settings")),
            ("Choose case and run for inspection", lambda: (self.navigate("outputs"), self.output_picker.exec())),
            ("Check Readiness", self.show_readiness),
        ]
        layout.addWidget(query)
        layout.addWidget(results)
        for title, _ in actions:
            results.addItem(title)
        def filter_actions(text: str) -> None:
            for index in range(results.count()):
                item = results.item(index)
                item.setHidden(text.casefold() not in item.text().casefold())
            results.setCurrentRow(next((i for i in range(results.count()) if not results.item(i).isHidden()), -1))
            go_button.setEnabled(results.currentItem() is not None)
        def run_selected() -> None:
            item = results.currentItem()
            if item is None:
                return
            for title, callback in actions:
                if title == item.text():
                    dialog.accept()
                    callback()
                    return
        def go_selected() -> None:
            if go_button.isEnabled():
                run_selected()
        filter_actions("")
        query.textChanged.connect(filter_actions)
        results.itemActivated.connect(lambda _item: run_selected())
        results.itemSelectionChanged.connect(
            lambda: go_button.setEnabled(results.currentItem() is not None)
        )
        results.itemClicked.connect(
            lambda _item: go_button.setEnabled(results.currentItem() is not None)
        )
        query.returnPressed.connect(run_selected)
        go_button.clicked.connect(go_selected)
        footer = QHBoxLayout()
        footer.addStretch(1)
        footer.addWidget(go_button)
        layout.addLayout(footer)
        dialog.resize(500, 470)
        query.setFocus()
        dialog.exec()
        dialog.deleteLater()

    def open_local_path(self, path: Path) -> None:
        if not path.exists():
            self._error(ServiceError(f"Local reference is missing: {path}"))
            return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):
            self._error(ServiceError(f"Windows could not open the local reference: {path}"))

    def show_use_guide(self) -> None:
        CustosUseGuideDialog(self).exec()

    def show_prerequisite_policy(self) -> None:
        PrerequisitePolicyDialog(self).exec()

    def show_about(self) -> None:
        self.navigate("about")
