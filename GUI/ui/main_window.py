from __future__ import annotations

import json
import html
import logging
import math
import os
import sqlite3
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

import psutil
from PySide6.QtCore import (
    QEasingCurve,
    QProcess,
    QProcessEnvironment,
    QPropertyAnimation,
    QSize,
    QTimer,
    Qt,
    QUrl,
)
from PySide6.QtGui import (
    QDesktopServices,
    QFont,
    QKeySequence,
    QShortcut,
    QTextCharFormat,
    QTextOption,
)
from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGraphicsOpacityEffect,
    QGroupBox,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QInputDialog,
    QProgressBar,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QSpinBox,
    QSizePolicy,
    QStackedLayout,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QToolButton,
    QVBoxLayout,
    QWidget,
)
from GUI.services.acquisition import AcquisitionPlan, AcquisitionService, PlannedBlock
from GUI.services.core import (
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
from GUI.services.gui_acquisition import (
    ArtifactDestination,
    GuiCollectorAdapter,
    GuiRunStore,
    RunLayout,
    build_run_layout,
    finalize_new_case_layout,
)
from GUI.ui.components import (
    ActivityTimeline,
    EmptyState,
    ForensicBanner,
    MetricCard,
    NotificationToast,
    ResourceChart,
    StatusBadge,
)
from GUI.ui.case_details_dialog import CaseDetailsDialog
from GUI.ui.design_tokens import (
    DARK,
    NAV_ROW_HEIGHT,
    SAMPLE_HISTORY,
    SAMPLE_INTERVAL_MS,
    Palette,
    apply_theme,
    color_for,
)
from GUI.ui.help_dialogs import CustosUseGuideDialog, PrerequisitePolicyDialog
from GUI.ui.icons import svg_icon
from GUI.ui.prerequisite_dialog import PrerequisiteReviewDialog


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
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(14)
        heading = QLabel("Case details")
        heading.setObjectName("sectionTitle")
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
        self.browse_storage.setEnabled(case is None)
        storage_row = QHBoxLayout()
        storage_row.addWidget(self.storage_parent_edit, 1)
        storage_row.addWidget(self.browse_storage)
        storage_container = QWidget()
        storage_container.setLayout(storage_row)
        form.addRow("Evidence destination", storage_container)
        self.storage_preview = QLabel()
        self.storage_preview.setObjectName("secondaryText")
        self.storage_preview.setWordWrap(True)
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


class AcquisitionPlanDialog(QDialog):
    def __init__(
        self,
        parent: QWidget,
        title: str,
        summary: str,
        details: str,
        confirmation: bool,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setSizeGripEnabled(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 14)
        layout.setSpacing(10)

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
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        if confirmation:
            yes_button = buttons.button(QDialogButtonBox.StandardButton.Yes)
            no_button = buttons.button(QDialogButtonBox.StandardButton.No)
            yes_button.setAutoDefault(False)
            no_button.setAutoDefault(False)
            no_button.setDefault(True)
        layout.addWidget(buttons)
        self.button_box = buttons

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


class PlanSummaryTextEdit(QPlainTextEdit):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)


class CatalogueDetailTextEdit(QPlainTextEdit):
    HEIGHT_LIMIT = 160
    FIELD_HEADINGS = ("What it collects:", "Source:", "Output:", "Requirements:")

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMaximumHeight(self.HEIGHT_LIMIT)
        self.textChanged.connect(self._adjust_height)

    def setPlainText(self, text: str) -> None:
        super().setPlainText(text)
        self._format_field_headings()
        self._adjust_height()

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        self._adjust_height()

    def _format_field_headings(self) -> None:
        char_format = QTextCharFormat()
        char_format.setFontWeight(QFont.Weight.Bold)
        for heading in self.FIELD_HEADINGS:
            cursor = self.document().find(heading)
            if not cursor.isNull():
                cursor.mergeCharFormat(char_format)

    def _adjust_height(self) -> None:
        content_height = 0.0
        block = self.document().firstBlock()
        while block.isValid():
            height = block.layout().boundingRect().height()
            content_height += height or self.fontMetrics().lineSpacing()
            content_height += (
                block.blockFormat().topMargin()
                + block.blockFormat().bottomMargin()
            )
            block = block.next()
        if self.document().isEmpty():
            content_height = self.fontMetrics().lineSpacing() * 3

        padding = (
            2 * self.document().documentMargin()
            + 2 * self.frameWidth()
            + 4
        )
        desired_height = math.ceil(content_height + padding)
        desired_height = min(self.HEIGHT_LIMIT, desired_height)
        self.setMinimumHeight(desired_height)
        self.setMaximumHeight(desired_height)


class MainWindow(QMainWindow):
    THEME_CYCLE = ("light", "dark", "graphite")
    NAV_GROUPS = (
        ("WORKSPACE", (("navDashboard", "Dashboard", "dashboard", "dashboard"), ("navCases", "Cases", "cases", "folder"))),
        (
            "ACQUISITION",
            (
                ("navAcquisition", "Acquisition", "acquisition", "download"),
                ("navArtifactCatalogue", "Artifact Catalogue", "catalogue", "archive"),
                ("navCollectionMonitor", "Collection Monitor", "monitor", "activity"),
                ("navCollectedArtifacts", "Collected Artifacts", "outputs", "folder_check"),
            ),
        ),
        (
            "RECORDS",
            (("navAcquisitionHistory", "Acquisition History", "history", "history"), ("navAuditLogs", "Audit Logs", "audit", "audit")),
        ),
        ("APPLICATION", (("navSettings", "Settings", "settings", "settings"), ("navHelpAbout", "Help & About", "help", "help"))),
    )
    FUTURE_MODULES = (
        ("btnFutureReports", "Reports"),
        ("btnFutureIntegrity", "Integrity Verification"),
        ("btnFutureEncryption", "Evidence Encryption"),
        ("btnFutureCustody", "Chain of Custody"),
        ("btnFutureTimeline", "Forensic Timeline"),
    )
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
        "help": "Help & About",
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
        self._artifact_check_details = {
            artifact.artifact_id: "No completed check for the current acquisition context."
            for artifact in self.registry.artifacts
        }
        self._artifact_table_rows = {
            artifact.artifact_id: row for row, artifact in enumerate(self.registry.artifacts)
        }
        self._monitor_run_active = False
        self._sidebar_collapsed = False
        self._palette: Palette
        self._build_shell()
        self._connect_actions()
        self._install_shortcuts()
        self._profile_changed(self.profile_combo.currentText())
        self._apply_theme()
        self.refresh_all()
        self.navigate("dashboard")
        psutil.cpu_percent(interval=None)

    def _build_shell(self) -> None:
        self.setWindowTitle("Custos Forensic Suite")
        self.setMinimumSize(960, 620)
        self.resize(1366, 768)
        self.setWindowIcon(svg_icon("shield", DARK.accent, 32))
        central = QWidget()
        central.setObjectName("appCanvas")
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)
        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(238)
        side_layout = QVBoxLayout(self.sidebar)
        side_layout.setContentsMargins(12, 14, 12, 6)
        side_layout.setSpacing(6)
        brand_row = QHBoxLayout()
        self.brand_icon = QLabel()
        self.brand_icon.setFixedSize(32, 32)
        self.brand_text = QLabel("Custos Forensic\nSuite")
        self.brand_text.setObjectName("brandTitle")
        brand_row.addWidget(self.brand_icon)
        brand_row.addWidget(self.brand_text, 1)
        self.collapse_button = QToolButton()
        self.collapse_button.setObjectName("btnCollapseSidebar")
        self.collapse_button.setProperty("iconName", "collapse")
        self.collapse_button.setAccessibleName("Collapse sidebar")
        self.collapse_button.setToolTip("Collapse sidebar")
        self.collapse_button.setIcon(svg_icon("collapse"))
        brand_row.addWidget(self.collapse_button)
        side_layout.addLayout(brand_row)
        navigation_scroll = QScrollArea()
        navigation_scroll.setWidgetResizable(True)
        navigation_scroll.setFrameShape(QFrame.Shape.NoFrame)
        navigation_content = QWidget()
        self.navigation_layout = QVBoxLayout(navigation_content)
        self.navigation_layout.setContentsMargins(0, 8, 0, 8)
        self.navigation_layout.setSpacing(4)
        self.nav_buttons: dict[str, QPushButton] = {}
        self._nav_group_labels: list[QLabel] = []
        for group_title, items in self.NAV_GROUPS:
            group_label = QLabel(group_title)
            group_label.setObjectName("eyebrow")
            group_label.setContentsMargins(10, 10, 0, 3)
            self.navigation_layout.addWidget(group_label)
            self._nav_group_labels.append(group_label)
            for object_name, label, page, icon_name in items:
                button = QPushButton(label)
                button.setObjectName(object_name)
                button.setProperty("iconName", icon_name)
                button.setProperty("navText", label)
                button.setIcon(svg_icon(icon_name))
                button.setIconSize(QSize(18, 18))
                button.setMinimumHeight(NAV_ROW_HEIGHT)
                button.setCheckable(True)
                button.setProperty("navPage", page)
                button.setToolTip(label)
                button.clicked.connect(lambda checked=False, target=page: self.navigate(target))
                self.nav_buttons[page] = button
                self.navigation_layout.addWidget(button)
        future_label = QLabel("FUTURE MODULES")
        future_label.setObjectName("eyebrow")
        future_label.setContentsMargins(10, 10, 0, 3)
        self.navigation_layout.addWidget(future_label)
        self._nav_group_labels.append(future_label)
        self.future_buttons: list[QPushButton] = []
        for object_name, label in self.FUTURE_MODULES:
            button = QPushButton(f"{label}  ·  Future")
            button.setObjectName(object_name)
            button.setProperty("navText", f"{label}  ·  Future")
            button.setProperty("iconName", "info")
            button.setIcon(svg_icon("info"))
            button.setIconSize(QSize(16, 16))
            button.setMinimumHeight(NAV_ROW_HEIGHT)
            button.setEnabled(False)
            button.setAccessibleDescription("Future")
            button.setToolTip("Future module — unavailable in this release")
            self.navigation_layout.addWidget(button)
            self.future_buttons.append(button)
        self.navigation_layout.addStretch(1)
        navigation_scroll.setWidget(navigation_content)
        side_layout.addWidget(navigation_scroll, 1)
        self.sidebar_footer = QLabel("Desktop Version")
        self.sidebar_footer.setObjectName("secondaryText")
        self.sidebar_footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sidebar_footer.setStyleSheet("font-size: 13px; font-weight: 500;")
        self.sidebar_footer.setContentsMargins(0, 4, 0, 4)
        self.sidebar_footer.setMinimumHeight(0)
        self.sidebar_footer.setToolTip("Desktop Version")
        side_layout.addWidget(self.sidebar_footer)
        content = QWidget()
        content.setObjectName("contentPanel")
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(22, 14, 22, 12)
        content_layout.setSpacing(12)
        top = QHBoxLayout()
        top.setSpacing(10)
        title_block = QVBoxLayout()
        title_block.setSpacing(0)
        self.page_title = QLabel("Dashboard")
        self.page_title.setObjectName("pageTitle")
        self.active_case_label = QLabel("No active case")
        self.active_case_label.setObjectName("secondaryText")
        title_block.addWidget(self.page_title)
        title_block.addWidget(self.active_case_label)
        top.addLayout(title_block, 1)
        self.case_selector = QComboBox()
        self.case_selector.setObjectName("comboActiveCase")
        self.case_selector.setMinimumWidth(170)
        self.case_selector.setMaximumWidth(260)
        top.addWidget(self.case_selector)
        self.readiness_chip = StatusBadge("Not checked", "neutral")
        self.readiness_chip.setObjectName("chipReadiness")
        self.readiness_button = QPushButton("Readiness")
        self.readiness_button.setObjectName("btnCheckReadiness")
        self.readiness_button.setProperty("iconName", "shield_check")
        self.readiness_button.setIcon(svg_icon("shield_check"))
        top.addWidget(self.readiness_chip)
        top.addWidget(self.readiness_button)
        self.command_button = QPushButton("Search")
        self.command_button.setObjectName("btnCommandPalette")
        self.command_button.setProperty("iconName", "search")
        self.command_button.setIcon(svg_icon("search"))
        top.addWidget(self.command_button)
        self.theme_button = QPushButton("Switch to Graphite")
        self.theme_button.setObjectName("btnToggleTheme")
        self.theme_button.setToolTip("Switch to Graphite theme")
        top.addWidget(self.theme_button)
        content_layout.addLayout(top)
        divider = QFrame()
        divider.setFrameShape(QFrame.Shape.HLine)
        divider.setObjectName("topDivider")
        content_layout.addWidget(divider)
        self.stack = QStackedWidget()
        stack_layout = self.stack.layout()
        if not isinstance(stack_layout, QStackedLayout):
            raise RuntimeError("The page stack must use a QStackedLayout.")
        stack_layout.setStackingMode(QStackedLayout.StackingMode.StackOne)
        self.pages: dict[str, QWidget] = {}
        self.page_descriptions: dict[str, QLabel] = {}
        for key, builder in (
            ("dashboard", self._build_dashboard),
            ("cases", self._build_cases),
            ("acquisition", self._build_acquisition),
            ("catalogue", self._build_catalogue),
            ("monitor", self._build_monitor),
            ("outputs", self._build_outputs),
            ("history", self._build_history),
            ("audit", self._build_audit),
            ("settings", self._build_settings),
            ("help", self._build_help),
        ):
            page = builder()
            self.pages[key] = page
            self.stack.addWidget(page)
        content_layout.addWidget(self.stack, 1)
        shell.addWidget(self.sidebar)
        shell.addWidget(content, 1)
        self.setCentralWidget(central)
        self.statusBar().showMessage("Ready")
        self.toast = NotificationToast(self)
        self._resource_timer = QTimer(self)
        self._resource_timer.setInterval(SAMPLE_INTERVAL_MS)
        self._resource_timer.timeout.connect(self._sample_resources)
        self._resource_timer.start()

    def _page(self, title: str, description: str) -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        root_layout = QVBoxLayout(page)
        root_layout.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        content = QWidget()
        content.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 2, 0, 0)
        layout.setSpacing(12)
        page.setProperty("pageTitle", title)
        subtitle = QLabel(description)
        subtitle.setWordWrap(True)
        subtitle.setObjectName("pageDescription")
        self.page_descriptions[title] = subtitle
        layout.addWidget(subtitle)
        scroll.setWidget(content)
        root_layout.addWidget(scroll)
        return page, layout

    @staticmethod
    def _button(text: str, object_name: str, icon_name: str | None = None, role: str | None = None) -> QPushButton:
        button = QPushButton(text)
        button.setObjectName(object_name)
        if icon_name:
            button.setIcon(svg_icon(icon_name))
            button.setProperty("iconName", icon_name)
        if role:
            button.setProperty("buttonRole", role)
        return button

    @staticmethod
    def _line_edit(object_name: str, placeholder: str = "") -> QLineEdit:
        edit = QLineEdit()
        edit.setObjectName(object_name)
        edit.setPlaceholderText(placeholder)
        return edit

    @staticmethod
    def _table(headers: list[str], object_name: str = "") -> QTableWidget:
        table = QTableWidget(0, len(headers))
        if object_name:
            table.setObjectName(object_name)
        table.setHorizontalHeaderLabels(headers)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.setShowGrid(False)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(38)
        table.horizontalHeader().setMinimumSectionSize(55)
        table.horizontalHeader().setStretchLastSection(True)
        return table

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

    @staticmethod
    def _check_status_tone(status: str) -> str:
        return {
            "Checking…": "warning",
            "Checked": "info",
        }.get(status, "neutral")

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
        for table_name, status_column in (("artifact_table", 4), ("catalogue_table", 3)):
            table = getattr(self, table_name, None)
            if not isinstance(table, QTableWidget):
                continue
            for artifact_id, row in self._artifact_table_rows.items():
                badge = table.cellWidget(row, status_column)
                if isinstance(badge, StatusBadge):
                    status = self._artifact_check_status[artifact_id]
                    badge.set_status(status, self._check_status_tone(status))
                    badge.setToolTip(self._artifact_check_tooltip(artifact_id))
        if hasattr(self, "catalogue_table"):
            self._show_catalogue_details()

    def _set_artifact_check_status(
        self,
        artifact_id: str,
        status: str,
        detail: str,
    ) -> None:
        self._artifact_check_status[artifact_id] = status
        self._artifact_check_details[artifact_id] = detail
        row = self._artifact_table_rows[artifact_id]
        for table_name, status_column in (("artifact_table", 4), ("catalogue_table", 3)):
            table = getattr(self, table_name, None)
            if not isinstance(table, QTableWidget):
                continue
            badge = table.cellWidget(row, status_column)
            if isinstance(badge, StatusBadge):
                badge.set_status(status, self._check_status_tone(status))
                badge.setToolTip(self._artifact_check_tooltip(artifact_id))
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
        local = parsed.astimezone().strftime("%b %d, %Y · %I:%M %p %Z")
        return local, value

    @staticmethod
    def _local_file_timestamp(value: float) -> tuple[str, str]:
        parsed = datetime.fromtimestamp(value).astimezone()
        return parsed.strftime("%b %d, %Y · %I:%M %p %Z"), f"Unix timestamp: {value:.3f}"

    def _build_dashboard(self) -> QWidget:
        page, layout = self._page("Dashboard", "Windows Forensic Acquisition · Case overview and live system readiness.")
        self.welcome_banner = ForensicBanner()
        banner_layout = QHBoxLayout(self.welcome_banner)
        banner_layout.setContentsMargins(22, 18, 22, 18)
        welcome_copy = QVBoxLayout()
        eyebrow = QLabel("CUSTOS FORENSIC SUITE")
        eyebrow.setObjectName("eyebrow")
        headline = QLabel("Windows Forensic Acquisition")
        headline.setStyleSheet("font-size: 23px; font-weight: 650;")
        self.welcome_case = QLabel("Create or open a case to begin an investigation.")
        self.welcome_case.setObjectName("secondaryText")
        banner_actions = QHBoxLayout()
        banner_actions.addWidget(self._button("Create Case", "btnCreateCase", "plus", "primary"))
        banner_actions.addWidget(self._button("Open Case", "btnOpenCase", "open"))
        banner_actions.addWidget(self._button("Custos Use Guide", "btnCustosUseGuide", "info"))
        banner_actions.addWidget(self._button("Refresh", "btnRefreshDashboard", "refresh"))
        welcome_copy.addWidget(eyebrow)
        welcome_copy.addWidget(headline)
        welcome_copy.addWidget(self.welcome_case)
        welcome_copy.addLayout(banner_actions)
        banner_layout.addLayout(welcome_copy, 1)
        self.welcome_mark = QLabel()
        self.welcome_mark.setFixedSize(72, 72)
        banner_layout.addWidget(self.welcome_mark)
        layout.addWidget(self.welcome_banner)

        metrics = QHBoxLayout()
        self.metric_active_case = MetricCard("ACTIVE CASE", "None", "No case selected", "folder")
        self.metric_catalogue = MetricCard("ARTIFACT CATALOGUE", "50", "12 require prerequisite review", "archive")
        self.metric_acquisition = MetricCard("ACQUISITION", "Idle", "No run in progress", "activity")
        self.metric_destination = MetricCard("DESTINATION FREE", "—", "Selected evidence destination", "disk")
        for card in (
            self.metric_active_case,
            self.metric_catalogue,
            self.metric_acquisition,
            self.metric_destination,
        ):
            card.setMinimumHeight(98)
            metrics.addWidget(card, 1)
        layout.addLayout(metrics)

        resource_heading = QLabel("Live system resources")
        resource_heading.setObjectName("sectionTitle")
        layout.addWidget(resource_heading)
        charts = QHBoxLayout()
        self.dashboard_charts = {
            "cpu": ResourceChart("System CPU", "cpu", "%", (0, 100)),
            "memory": ResourceChart("System memory used", "memory", "%", (0, 100)),
            "disk": ResourceChart("Destination free space", "disk", " GiB"),
        }
        for chart in self.dashboard_charts.values():
            chart.setMinimumWidth(195)
            chart.setMinimumHeight(150)
            charts.addWidget(chart, 1)
        layout.addLayout(charts)

        self.dashboard_run_panel = QFrame()
        self.dashboard_run_panel.setObjectName("surfaceCard")
        run_row = QHBoxLayout(self.dashboard_run_panel)
        run_copy = QVBoxLayout()
        self.dashboard_run_label = QLabel("No acquisition is running.")
        self.dashboard_run_label.setObjectName("sectionTitle")
        self.dashboard_run_detail = QLabel("")
        self.dashboard_run_detail.setObjectName("secondaryText")
        self.dashboard_run_detail.setWordWrap(True)
        self.dashboard_run_progress = QProgressBar()
        self.dashboard_run_progress.setRange(0, 100)
        self.dashboard_run_link = self._button("Monitor run", "btnDashboardMonitorRun", "activity")
        run_copy.addWidget(self.dashboard_run_label)
        run_copy.addWidget(self.dashboard_run_detail)
        run_row.addLayout(run_copy, 2)
        run_row.addWidget(self.dashboard_run_progress, 2)
        run_row.addWidget(self.dashboard_run_link)
        self.dashboard_run_panel.hide()
        layout.addWidget(self.dashboard_run_panel)

        lower = QSplitter(Qt.Orientation.Horizontal)
        recent_panel = QFrame()
        recent_panel.setObjectName("surfaceCard")
        recent_layout = QVBoxLayout(recent_panel)
        recent_header = QHBoxLayout()
        recent_title = QLabel("Recent cases")
        recent_title.setObjectName("sectionTitle")
        self.dashboard_open_case_button = self._button("Open selected", "btnDashboardOpenRecent", "open")
        recent_header.addWidget(recent_title, 1)
        recent_header.addWidget(self.dashboard_open_case_button)
        recent_layout.addLayout(recent_header)
        self.recent_cases = self._table(["Case", "Reference", "Status"], "listRecentCases")
        self.recent_cases.setMinimumHeight(132)
        self.recent_cases.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.recent_cases.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.recent_cases.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        recent_layout.addWidget(self.recent_cases, 1)
        self.dashboard_cases_empty = EmptyState(
            "folder", "No cases yet", "Create a case to start a new investigation.",
            self._button("Create Case", "btnDashboardCreateEmptyCase", "plus", "primary"),
        )
        recent_layout.addWidget(self.dashboard_cases_empty)
        self.activity_timeline = ActivityTimeline("Application activity")
        lower.addWidget(recent_panel)
        lower.addWidget(self.activity_timeline)
        lower.setMinimumHeight(220)
        lower.setStretchFactor(0, 6)
        lower.setStretchFactor(1, 5)
        layout.addWidget(lower, 1)

        self.dashboard_status = QLabel("Readiness has not been checked.")
        self.dashboard_status.setWordWrap(True)
        self.dashboard_status.hide()
        self.resource_label = QLabel("")
        self.resource_label.hide()
        return page

    def _build_cases(self) -> QWidget:
        page, layout = self._page("Cases", "Organize investigations and review their current status.")
        header_actions = QHBoxLayout()
        header_actions.addStretch(1)
        header_actions.addWidget(self._button("New Case", "btnCaseCreate", "plus", "primary"))
        header_actions.addWidget(self._button("Open Selected", "btnCaseOpen", "open"))
        layout.addLayout(header_actions)
        filters = QHBoxLayout()
        self.case_search = self._line_edit("editCaseSearch", "Search cases")
        self.case_status_filter = QComboBox()
        self.case_status_filter.setObjectName("comboCaseStatus")
        self.case_status_filter.addItems(["All statuses", "Open", "Closed"])
        filters.addWidget(self.case_search, 1)
        filters.addWidget(self.case_status_filter)
        layout.addLayout(filters)
        self.case_table = self._table(["Case", "Reference", "Examiner", "Status", "Last updated"], "tableCases")
        self.case_table.setMinimumHeight(230)
        header = self.case_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.case_table, 1)
        self.case_empty = EmptyState("folder", "No matching cases", "Create a case or clear the current filters.")
        layout.addWidget(self.case_empty)
        self.case_detail_panel = QFrame()
        self.case_detail_panel.setObjectName("detailPanel")
        detail_layout = QHBoxLayout(self.case_detail_panel)
        self.case_detail_label = QLabel("Select a case to see its details and actions.")
        self.case_detail_label.setObjectName("secondaryText")
        self.case_detail_label.setWordWrap(True)
        detail_layout.addWidget(self.case_detail_label, 1)
        self.case_edit_button = self._button("Edit", "btnCaseEdit")
        self.case_close_button = self._button("Close Case", "btnCaseClose")
        self.case_reopen_button = self._button("Reopen", "btnCaseReopen")
        self.case_history_button = self._button("View History", "btnCaseHistory")
        for button in (self.case_edit_button, self.case_close_button, self.case_reopen_button, self.case_history_button):
            detail_layout.addWidget(button)
        layout.addWidget(self.case_detail_panel)
        return page

    def _build_acquisition(self) -> QWidget:
        page, layout = self._page("Acquisition", "Choose a profile, refine the artifact selection, and review the plan.")
        self.profile_combo = QComboBox()
        self.profile_combo.setObjectName("comboProfile")
        self.profile_combo.addItems(["Quick", "Standard", "Custom"])
        self.profile_combo.hide()
        profile_row = QHBoxLayout()
        profile_row.setSpacing(10)
        self.profile_buttons: dict[str, QPushButton] = {}
        for profile, count, description, icon_name in (
            ("Quick", "12 artifacts", "Focused initial triage", "activity"),
            ("Standard", "50 artifacts", "Broad catalogue selection", "archive"),
            ("Custom", "Chosen selection", "Select specific artifacts", "filter"),
        ):
            button = QPushButton(f"{profile}\n{count} · {description}")
            button.setObjectName(f"profileCard{profile}")
            button.setProperty("buttonRole", "profile")
            button.setProperty("iconName", icon_name)
            button.setCheckable(True)
            button.setMinimumHeight(76)
            button.setIcon(svg_icon(icon_name))
            button.setToolTip(description)
            button.clicked.connect(lambda checked=False, value=profile: self.profile_combo.setCurrentText(value))
            self.profile_buttons[profile] = button
            profile_row.addWidget(button, 1)
        self.full_profile_button = self._button("Full\nFuture Release", "btnFullProfile", "info")
        self.full_profile_button.setEnabled(False)
        self.full_profile_button.setToolTip("Future Release — disabled in this release")
        self.full_profile_button.setAccessibleDescription("Future Release")
        profile_row.addWidget(self.full_profile_button, 1)
        layout.addLayout(profile_row)

        filters = QHBoxLayout()
        self.artifact_search = self._line_edit("editArtifactSearch", "Search by artifact ID or name")
        self.artifact_search.addAction(svg_icon("search"), QLineEdit.ActionPosition.LeadingPosition)
        self.category_combo = QComboBox()
        self.category_combo.setObjectName("comboArtifactCategory")
        self.category_combo.addItems(["All categories", *self.CATEGORIES.keys(), "Other"])
        self.readiness_filter = QComboBox()
        self.readiness_filter.setObjectName("comboArtifactReadiness")
        self.readiness_filter.addItems(
            ["All check statuses", "Not checked", "Checking…", "Checked"]
        )
        filters.addWidget(self.artifact_search, 2)
        filters.addWidget(self.category_combo, 1)
        filters.addWidget(self.readiness_filter, 1)
        layout.addLayout(filters)

        self.artifact_table = self._table(
            ["", "ID", "Artifact", "Category", "Check Status", "Prerequisites"],
            "tableAcquisitionArtifacts",
        )
        self.artifact_table.setMinimumHeight(260)
        self.artifact_table.setColumnWidth(0, 38)
        self.artifact_table.setColumnWidth(1, 62)
        self.artifact_table.setColumnWidth(2, 300)
        self.artifact_table.setColumnWidth(3, 125)
        self.artifact_table.setColumnWidth(4, 190)
        self.artifact_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.artifact_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.artifact_checks: dict[str, QCheckBox] = {}
        self.artifact_table.setRowCount(len(self.registry.artifacts))
        for row, artifact in enumerate(self.registry.artifacts):
            checkbox = QCheckBox()
            checkbox.setObjectName(f"artifactCheck_{artifact.artifact_id}")
            checkbox.setAccessibleName(f"Select {artifact.artifact_id} {artifact.name}")
            checkbox.setToolTip(artifact.readiness_reason or "\n".join(artifact.blockers))
            checkbox.setEnabled(False)
            self.artifact_checks[artifact.artifact_id] = checkbox
            self.artifact_table.setCellWidget(row, 0, checkbox)
            self._set_table_item(self.artifact_table, row, 1, artifact.artifact_id, artifact.artifact_id)
            self._set_table_item(self.artifact_table, row, 2, artifact.name, artifact.artifact_id)
            self._set_table_item(
                self.artifact_table, row, 3, self._artifact_category(artifact.artifact_id), artifact.artifact_id
            )
            badge = StatusBadge(self._artifact_check_status[artifact.artifact_id], "neutral")
            badge.setToolTip(self._artifact_check_tooltip(artifact.artifact_id))
            self.artifact_table.setCellWidget(row, 4, badge)
            self._set_table_item(
                self.artifact_table,
                row,
                5,
                ", ".join(artifact.prerequisites) or "—",
                artifact.artifact_id,
                (
                    "\n".join(
                        f"{prerequisite_id}: {self.prerequisite_service.dependency_reason(artifact.artifact_id, prerequisite_id)}"
                        for prerequisite_id in artifact.prerequisites
                    )
                    or "No prerequisites"
                ),
            )
            self.artifact_table.item(row, 2).setToolTip(
                f"{artifact.artifact_id} · {artifact.name}\n"
                f"{self._artifact_check_tooltip(artifact.artifact_id)}"
            )
        self.artifact_table.setSortingEnabled(False)

        body = QSplitter(Qt.Orientation.Horizontal)
        body.addWidget(self.artifact_table)
        summary_container = QFrame()
        summary_container.setObjectName("detailPanel")
        self.acquisition_plan_panel = summary_container
        summary_container.setMinimumWidth(245)
        summary_container.setMaximumWidth(340)
        summary_layout = QVBoxLayout(summary_container)
        summary_layout.setContentsMargins(8, 8, 8, 8)
        summary_layout.setSpacing(6)
        summary_title = QLabel("Acquisition Plan")
        summary_title.setObjectName("sectionTitle")
        title_font = summary_title.font()
        title_font.setBold(True)
        summary_title.setFont(title_font)
        summary_layout.addWidget(summary_title)
        self.plan_summary = PlanSummaryTextEdit()
        self.plan_summary.setObjectName("textPlanSummary")
        self.plan_summary.setReadOnly(True)
        self.plan_summary.setPlaceholderText("Select artifacts and click Review Plan.")
        self.plan_summary.setPlainText("Select artifacts and click Review Plan.")
        summary_layout.addWidget(self.plan_summary, 1)

        action_panel = QFrame()
        action_layout = QVBoxLayout(action_panel)
        action_layout.setContentsMargins(8, 4, 8, 6)
        action_layout.setSpacing(6)
        selection_actions = QHBoxLayout()
        self.select_all_button = self._button("Select All", "btnSelectAll")
        self.clear_selection_button = self._button("Clear", "btnClearSelection")
        selection_actions.addWidget(self.select_all_button)
        selection_actions.addWidget(self.clear_selection_button)
        action_layout.addLayout(selection_actions)
        self.review_plan_button = self._button("Review Plan", "btnReviewPlan", "file")
        self.collect_prerequisite_button = self._button(
            "Collect Prerequisite Artifacts",
            "btnCollectPrerequisites",
            "refresh",
        )
        self.collect_prerequisite_button.setAccessibleDescription(
            "Review required prerequisite artifacts and their current integration state."
        )
        self.prerequisite_pulse_effect = QGraphicsOpacityEffect(self.collect_prerequisite_button)
        self.collect_prerequisite_button.setGraphicsEffect(self.prerequisite_pulse_effect)
        self.prerequisite_pulse = QPropertyAnimation(
            self.prerequisite_pulse_effect,
            b"opacity",
            self,
        )
        self.prerequisite_pulse.setDuration(1800)
        self.prerequisite_pulse.setStartValue(1.0)
        self.prerequisite_pulse.setKeyValueAt(0.5, 0.88)
        self.prerequisite_pulse.setEndValue(1.0)
        self.prerequisite_pulse.setLoopCount(-1)
        self.prerequisite_pulse.setEasingCurve(QEasingCurve.Type.InOutSine)
        self.start_acquisition_button = self._button("Start Acquisition", "btnStartAcquisition", "play", "primary")
        action_layout.addWidget(self.review_plan_button)
        action_layout.addWidget(self.collect_prerequisite_button)
        self.prerequisite_status = QLabel("", action_panel)
        self.prerequisite_status.setObjectName("secondaryText")
        self.prerequisite_status.setWordWrap(True)
        self.prerequisite_status.hide()
        action_layout.addWidget(self.start_acquisition_button)
        self.acquisition_start_reason = QLabel(
            "Open an active case to start an acquisition.",
            action_panel,
        )
        self.acquisition_start_reason.setObjectName("secondaryText")
        self.acquisition_start_reason.setWordWrap(True)
        self.acquisition_start_reason.hide()
        summary_layout.addWidget(action_panel)
        body.addWidget(summary_container)
        body.setStretchFactor(0, 7)
        body.setStretchFactor(1, 3)
        layout.addWidget(body, 1)
        self.artifact_empty = EmptyState(
            "archive",
            "No matching artifacts",
            "Clear the search or filters to see the catalogue.",
            self._button("Clear filters", "btnClearArtifactFilters", "refresh"),
        )
        layout.addWidget(self.artifact_empty)
        return page

    def _build_catalogue(self) -> QWidget:
        page, layout = self._page("Artifact Catalogue", "Browse the 50 registered artifacts and their current readiness state.")
        filters = QHBoxLayout()
        self.catalogue_search = self._line_edit("editCatalogueSearch", "Search artifact ID or name")
        self.catalogue_category = QComboBox()
        self.catalogue_category.setObjectName("comboCatalogueCategory")
        self.catalogue_category.addItems(["All categories", *self.CATEGORIES.keys(), "Other"])
        self.catalogue_readiness = QComboBox()
        self.catalogue_readiness.setObjectName("comboCatalogueReadiness")
        self.catalogue_readiness.addItems(
            ["All check statuses", "Not checked", "Checking…", "Checked"]
        )
        filters.addWidget(self.catalogue_search, 2)
        filters.addWidget(self.catalogue_category, 1)
        filters.addWidget(self.catalogue_readiness, 1)
        layout.addLayout(filters)
        self.catalogue_count = QLabel("50 registered artifacts")
        self.catalogue_count.setObjectName("secondaryText")
        layout.addWidget(self.catalogue_count)
        self.catalogue_table = self._table(
            ["ID", "Artifact", "Category", "Check Status", "Prerequisites"],
            "tableCatalogue",
        )
        self.catalogue_table.setMinimumHeight(300)
        self.catalogue_table.setColumnWidth(0, 72)
        self.catalogue_table.setColumnWidth(2, 150)
        self.catalogue_table.setColumnWidth(3, 170)
        self.catalogue_table.setColumnWidth(4, 170)
        self.catalogue_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.catalogue_table, 1)
        self.catalogue_empty = EmptyState(
            "archive",
            "No matching artifacts",
            "Clear the search or filters.",
            self._button("Clear filters", "btnClearCatalogueFilters", "refresh"),
        )
        layout.addWidget(self.catalogue_empty)
        self.catalogue_details = QFrame()
        self.catalogue_details.setObjectName("detailPanel")
        detail_layout = QVBoxLayout(self.catalogue_details)
        detail_heading = QHBoxLayout()
        self.catalogue_detail_name = QLabel("Artifact Details")
        self.catalogue_detail_name.setObjectName("sectionTitle")
        self.catalogue_detail_status = StatusBadge()
        detail_heading.addWidget(self.catalogue_detail_name, 1)
        detail_heading.addWidget(self.catalogue_detail_status)
        detail_layout.addLayout(detail_heading)
        self.catalogue_detail_description = CatalogueDetailTextEdit()
        self.catalogue_detail_description.setReadOnly(True)
        self.catalogue_detail_description.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.catalogue_detail_description.setObjectName("secondaryText")
        self.catalogue_detail_description.setPlaceholderText(
            "Select an artifact to see what it collects, its source, outputs, and requirements."
        )
        detail_layout.addWidget(self.catalogue_detail_description)
        self.catalogue_readiness_notes = QLabel("Readiness notes appear here.")
        self.catalogue_readiness_notes.setWordWrap(True)
        self.catalogue_readiness_notes.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.catalogue_readiness_notes.setObjectName("secondaryText")
        detail_layout.addWidget(self.catalogue_readiness_notes)
        self.catalogue_technical = QGroupBox("Technical details")
        self.catalogue_technical.setCheckable(True)
        self.catalogue_technical.setChecked(False)
        technical_layout = QVBoxLayout(self.catalogue_technical)
        self.catalogue_technical_text = QPlainTextEdit()
        self.catalogue_technical_text.setReadOnly(True)
        self.catalogue_technical_text.setMaximumHeight(90)
        technical_layout.addWidget(self.catalogue_technical_text)
        detail_layout.addWidget(self.catalogue_technical)
        layout.addWidget(self.catalogue_details)
        return page

    def _build_monitor(self) -> QWidget:
        page, layout = self._page("Collection Monitor", "Track acquisition progress and review collection results.")
        layout.setSpacing(6)
        self.monitor_scroll = page.findChild(QScrollArea)
        if self.monitor_scroll is None:
            raise RuntimeError("The Collection Monitor page requires its scroll area.")
        self.monitor_scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.monitor_empty = EmptyState(
            "activity",
            "No acquisition is running",
            "Start an acquisition to see its queue, resource usage, and activity.",
            self._button("Go to Acquisition", "btnMonitorGoAcquisition", "download", "primary"),
        )
        layout.addWidget(self.monitor_empty, 1)
        self.monitor_content = QWidget()
        monitor_layout = QVBoxLayout(self.monitor_content)
        monitor_layout.setContentsMargins(0, 0, 0, 0)
        monitor_layout.setSpacing(4)
        run_header = QFrame()
        run_header.setObjectName("surfaceCard")
        run_header_layout = QHBoxLayout(run_header)
        run_text = QVBoxLayout()
        self.monitor_status = QLabel("No active run.")
        self.monitor_status.setObjectName("sectionTitle")
        self.monitor_status.setWordWrap(True)
        self.monitor_run_meta = QLabel("Run details will appear here.")
        self.monitor_run_meta.setObjectName("secondaryText")
        self.monitor_run_meta.setWordWrap(True)
        self.monitor_run_meta.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        run_text.addWidget(self.monitor_status)
        run_text.addWidget(self.monitor_run_meta)
        self.monitor_run_badge = StatusBadge("Idle", "neutral")
        self.monitor_elapsed = QLabel("Elapsed —")
        self.monitor_elapsed.setObjectName("secondaryText")
        run_header_layout.addLayout(run_text, 1)
        run_header_layout.addWidget(self.monitor_elapsed)
        run_header_layout.addWidget(self.monitor_run_badge)
        monitor_layout.addWidget(run_header)

        self.monitor_metrics: dict[str, MetricCard] = {}
        metric_row = QHBoxLayout()
        for key, title, icon_name in (
            ("queued", "QUEUED", "clock"),
            ("running", "RUNNING", "activity"),
            ("succeeded", "SUCCESSFUL", "check"),
            ("partial", "PARTIAL", "info"),
            ("failed", "FAILED", "info"),
            ("skipped", "SKIPPED", "info"),
            ("cancelled", "CANCELLED", "stop"),
        ):
            card = MetricCard(title, "0", "", icon_name)
            card.setMinimumHeight(64)
            card.setMinimumWidth(0)
            card.setSizePolicy(
                QSizePolicy.Policy.Ignored,
                QSizePolicy.Policy.Preferred,
            )
            card.layout().setContentsMargins(10, 7, 10, 7)
            card.layout().setSpacing(3)
            card.title_label.setWordWrap(True)
            card.title_label.setSizePolicy(
                QSizePolicy.Policy.Ignored,
                QSizePolicy.Policy.Preferred,
            )
            card.detail_label.hide()
            self.monitor_metrics[key] = card
            metric_row.addWidget(card, 1)
        monitor_layout.addLayout(metric_row)

        current_panel = QFrame()
        current_panel.setObjectName("surfaceCard")
        current_layout = QVBoxLayout(current_panel)
        current_header = QHBoxLayout()
        self.monitor_current_artifact = QLabel("Waiting for acquisition")
        self.monitor_current_artifact.setObjectName("sectionTitle")
        self.monitor_current_artifact.setWordWrap(True)
        self.monitor_current_artifact.setToolTip("Current collector")
        self.monitor_current_detail = QLabel("The current artifact and progress will appear here.")
        self.monitor_current_detail.setObjectName("secondaryText")
        self.monitor_current_detail.setWordWrap(True)
        self.monitor_current_progress = QProgressBar()
        self.monitor_current_progress.setRange(0, 100)
        self.monitor_current_progress.setValue(0)
        current_header.addWidget(self.monitor_current_artifact, 1)
        current_header.addWidget(self.monitor_current_progress)
        current_layout.addLayout(current_header)
        current_layout.addWidget(self.monitor_current_detail)
        monitor_layout.addWidget(current_panel)

        charts_row = QHBoxLayout()
        self.monitor_charts = {
            "cpu": ResourceChart("System CPU", "cpu", "%", (0, 100)),
            "memory": ResourceChart("System memory used", "memory", "%", (0, 100)),
            "disk": ResourceChart("Destination free space", "disk", " GiB"),
        }
        for chart in self.monitor_charts.values():
            chart.setMinimumHeight(100)
            chart.setMinimumWidth(0)
            chart.setSizePolicy(
                QSizePolicy.Policy.Ignored,
                QSizePolicy.Policy.Preferred,
            )
            chart.chart_view.setSizePolicy(
                QSizePolicy.Policy.Ignored,
                QSizePolicy.Policy.Expanding,
            )
            chart.value_label.setSizePolicy(
                QSizePolicy.Policy.Ignored,
                QSizePolicy.Policy.Preferred,
            )
            chart.title_label.setWordWrap(True)
            chart.title_label.setSizePolicy(
                QSizePolicy.Policy.Ignored,
                QSizePolicy.Policy.Preferred,
            )
            chart.chart_view.setMinimumHeight(44)
            chart.chart_view.setMaximumHeight(60)
            charts_row.addWidget(chart, 1)
        monitor_layout.addLayout(charts_row)

        lower = QHBoxLayout()
        lower.setSpacing(10)
        self.monitor_table = self._table(["Artifact", "State", "Started", "Duration"], "tableMonitorQueue")
        self.monitor_table.setMinimumHeight(120)
        self.monitor_table.setMaximumHeight(190)
        self.monitor_table.verticalHeader().setDefaultSectionSize(26)
        self.monitor_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.monitor_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.monitor_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.monitor_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.run_timeline = ActivityTimeline("Run activity")
        self.run_timeline.setMaximumHeight(190)
        lower.addWidget(self.monitor_table, 6)
        lower.addWidget(self.run_timeline, 4)
        monitor_layout.addLayout(lower, 1)

        controls = QVBoxLayout()
        run_controls = QHBoxLayout()
        self.cancel_current_button = self._button("Cancel current job", "btnCancelCurrentJob", "stop", "danger")
        self.cancel_run_button = self._button("Cancel entire run", "btnCancelEntireRun", "stop", "danger")
        run_controls.addWidget(self.cancel_current_button)
        run_controls.addWidget(self.cancel_run_button)
        run_controls.addStretch(1)
        controls.addLayout(run_controls)

        diagnostic_controls = QHBoxLayout()
        self.diagnostics_toggle = QCheckBox("Technical details")
        self.diagnostics_toggle.setObjectName("toggleDiagnostics")
        diagnostic_controls.addWidget(self.diagnostics_toggle)
        self.diagnostics_search = self._line_edit("editDiagnosticsSearch", "Filter diagnostics")
        self.diagnostics_search.setMinimumWidth(0)
        self.diagnostics_search.setMaximumWidth(220)
        diagnostic_controls.addWidget(self.diagnostics_search, 1)
        self.diagnostics_autoscroll = QCheckBox("Auto-scroll")
        self.diagnostics_autoscroll.setChecked(True)
        diagnostic_controls.addWidget(self.diagnostics_autoscroll)
        diagnostic_controls.addWidget(self._button("Copy Details", "btnCopyDiagnostics", "file"))
        controls.addLayout(diagnostic_controls)
        monitor_layout.addLayout(controls)
        self.diagnostics = QPlainTextEdit()
        self.diagnostics.setObjectName("textDiagnostics")
        self.diagnostics.setReadOnly(True)
        self.diagnostics.setMaximumBlockCount(1000)
        self.diagnostics.setMaximumHeight(150)
        self.diagnostics.hide()
        monitor_layout.addWidget(self.diagnostics)
        layout.addWidget(self.monitor_content, 1)
        self.monitor_content.hide()
        return page

    def _build_outputs(self) -> QWidget:
        page, layout = self._page("Collected Artifacts", "Browse files collected for a case and open the saved evidence folder.")
        row = QHBoxLayout()
        self.output_case_combo = QComboBox()
        self.output_case_combo.setObjectName("comboOutputCase")
        self.output_run_combo = QComboBox()
        self.output_run_combo.setObjectName("comboOutputRun")
        row.addWidget(self.output_case_combo, 1)
        row.addWidget(self.output_run_combo, 1)
        layout.addLayout(row)
        self.output_search = self._line_edit("editOutputSearch", "Search files")
        layout.addWidget(self.output_search)
        self.output_run_summary = QLabel("Select an acquisition run to review its outcomes.")
        self.output_run_summary.setObjectName("secondaryText")
        self.output_run_summary.setWordWrap(True)
        self.output_run_summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.output_run_summary)
        self.output_table = self._table(
            ["Artifact / file", "Full path", "Size", "Created", "Modified", "Status"],
            "tableOutputs",
        )
        self.output_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.output_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for column in (2, 3, 4, 5):
            self.output_table.horizontalHeader().setSectionResizeMode(
                column,
                QHeaderView.ResizeMode.ResizeToContents,
            )
        layout.addWidget(self.output_table, 1)
        self.outputs_empty = EmptyState(
            "folder_check",
            "No output files found",
            "Choose a case and run, or start an acquisition.",
            self._button("Go to Acquisition", "btnOutputsGoAcquisition", "download"),
        )
        layout.addWidget(self.outputs_empty)
        row = QHBoxLayout()
        for text, name in (
            ("Open Folder", "btnOpenOutputFolder"), ("Preview", "btnPreviewOutput"),
            ("Copy Path", "btnCopyOutputPath"), ("Refresh", "btnRefreshOutputs"),
        ):
            icon_name = {
                "Open Folder": "open",
                "Preview": "file",
                "Copy Path": "file",
                "Refresh": "refresh",
            }[text]
            row.addWidget(self._button(text, name, icon_name))
        layout.addLayout(row)
        self.output_preview = QPlainTextEdit()
        self.output_preview.setObjectName("textOutputPreview")
        self.output_preview.setReadOnly(True)
        self.output_preview.setMaximumHeight(160)
        self.output_preview.setPlaceholderText("Preview supported text and JSON files here.")
        layout.addWidget(self.output_preview)
        return page

    def _build_history(self) -> QWidget:
        page, layout = self._page("Acquisition History", "Review previous acquisition runs and their recorded outcomes.")
        self.history_search = self._line_edit("editHistorySearch", "Search run ID, profile, or status")
        layout.addWidget(self.history_search)
        self.history_table = self._table(["Run", "Case", "Profile", "Status", "Started"], "tableHistory")
        self.history_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.history_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.history_table, 1)
        self.history_empty = EmptyState(
            "history",
            "No acquisition runs yet",
            "Review an acquisition plan and start a run to see its history.",
            self._button("Go to Acquisition", "btnHistoryGoAcquisition", "download"),
        )
        layout.addWidget(self.history_empty)
        row = QHBoxLayout()
        for text, name in (
            ("Open Run", "btnOpenHistoryRun"), ("Open Output", "btnOpenHistoryFolder"),
            ("Rerun Selection", "btnRerunSelection"), ("Copy Run ID", "btnCopyRunId"),
        ):
            icon_name = {
                "Open Run": "activity",
                "Open Output": "open",
                "Rerun Selection": "refresh",
                "Copy Run ID": "file",
            }[text]
            row.addWidget(self._button(text, name, icon_name))
        layout.addLayout(row)
        return page

    def _build_audit(self) -> QWidget:
        page, layout = self._page("Audit Logs", "Review timestamped application and acquisition activity.")
        row = QHBoxLayout()
        self.audit_search = self._line_edit("editAuditSearch", "Search audit events")
        self.audit_severity = QComboBox()
        self.audit_severity.setObjectName("comboAuditSeverity")
        self.audit_severity.addItems(["All", "Info", "Warning", "Error"])
        row.addWidget(self.audit_search, 1)
        row.addWidget(self.audit_severity)
        row.addWidget(self._button("Refresh", "btnRefreshAudit", "refresh"))
        row.addWidget(self._button("Copy Event", "btnCopyAuditEvent", "file"))
        layout.addLayout(row)
        self.audit_table = self._table(["Time", "Severity", "Activity", "Case", "Run", "Details"], "tableAudit")
        self.audit_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.audit_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.audit_table, 1)
        self.audit_empty = EmptyState(
            "audit", "No activity recorded", "Application events will appear here as you use the suite."
        )
        layout.addWidget(self.audit_empty)
        return page

    def _build_settings(self) -> QWidget:
        page, layout = self._page("Settings", "Set display preferences and the default evidence destination.")
        form = QFormLayout()
        form.setVerticalSpacing(14)
        self.theme_combo = QComboBox()
        self.theme_combo.setObjectName("comboTheme")
        self.theme_combo.addItems(["Light", "Dark", "Graphite"])
        self.preserve_check = QCheckBox("Preserve auto-collected prerequisites when rerunning")
        self.preserve_check.setObjectName("checkPreservePrerequisites")
        self.notifications_check = QCheckBox("Enable notifications")
        self.notifications_check.setObjectName("checkNotifications")
        self.reduced_motion_check = QCheckBox("Reduce motion")
        self.reduced_motion_check.setObjectName("checkReducedMotion")
        self.resource_interval = QSpinBox()
        self.resource_interval.setObjectName("spinResourceInterval")
        self.resource_interval.setRange(1, 60)
        self.resource_interval.setSuffix(" seconds")
        self.storage_parent_label = QLabel("")
        self.storage_parent_label.setWordWrap(True)
        storage_row = QHBoxLayout()
        storage_row.addWidget(self.storage_parent_label, 1)
        storage_row.addWidget(self._button("Choose Storage Parent", "btnChooseStorageParent"))
        self.prerequisite_policy_button = self._button(
            "Prerequisite Policy",
            "btnSettingsPrerequisitePolicy",
            "info",
        )
        storage = QWidget()
        storage.setLayout(storage_row)
        form.addRow("Theme", self.theme_combo)
        form.addRow("Prerequisites", self.preserve_check)
        form.addRow("Notifications", self.notifications_check)
        form.addRow("Motion", self.reduced_motion_check)
        form.addRow("Resource refresh", self.resource_interval)
        form.addRow("Case storage", storage)
        form.addRow("Policy details", self.prerequisite_policy_button)
        settings_panel = QFrame()
        settings_panel.setObjectName("surfaceCard")
        settings_layout = QVBoxLayout(settings_panel)
        settings_layout.setContentsMargins(22, 20, 22, 20)
        heading = QLabel("Application preferences")
        heading.setObjectName("sectionTitle")
        settings_layout.addWidget(heading)
        settings_layout.addLayout(form)
        settings_layout.addStretch(1)
        layout.addWidget(settings_panel)
        layout.addStretch(1)
        return page

    def _build_help(self) -> QWidget:
        page, layout = self._page(
            "Help & About", "Local collector references, release information, and current limitations."
        )
        help_panel = QFrame()
        help_panel.setObjectName("surfaceCard")
        help_layout = QVBoxLayout(help_panel)
        help_layout.setContentsMargins(20, 18, 20, 18)
        help_title = QLabel("Custos Forensic Suite")
        help_title.setObjectName("sectionTitle")
        help_layout.addWidget(help_title)
        help_layout.addWidget(
            QLabel(
                "This provisional desktop release manages cases, reviews acquisition plans, and runs the "
                "registered Windows collectors. Successful execution does not certify that an acquisition is complete."
            )
        )
        help_actions = QHBoxLayout()
        help_actions.addWidget(self._button("Collector Guides", "linkCollectorGuides", "folder"))
        help_actions.addWidget(self._button("Prerequisite policy", "linkPrerequisitePolicy", "info"))
        help_actions.addWidget(self._button("About Custos", "btnAbout", "shield"))
        help_layout.addLayout(help_actions)
        limitations = QLabel(
            "Registry integrations remain provisional. Twelve A08-dependent artifacts are blocked in Standard. "
            "Case-level integrity verification, encryption, chain of custody, forensic timelines, and reports are future capabilities."
        )
        limitations.setObjectName("secondaryText")
        limitations.setWordWrap(True)
        help_layout.addWidget(limitations)
        layout.addWidget(help_panel)
        layout.addStretch(1)
        return page

    def _connect_actions(self) -> None:
        self.command_button.clicked.connect(self.open_command_palette)
        self.readiness_button.clicked.connect(self.show_readiness)
        self.collapse_button.clicked.connect(self.toggle_sidebar)
        self.theme_button.clicked.connect(self.toggle_theme)
        self.case_selector.currentIndexChanged.connect(self._active_case_selection_changed)
        self.findChild(QPushButton, "btnCreateCase").clicked.connect(self.create_case)
        self.findChild(QPushButton, "btnCaseCreate").clicked.connect(self.create_case)
        self.findChild(QPushButton, "btnOpenCase").clicked.connect(self._open_case_selector)
        self.dashboard_open_case_button.clicked.connect(self._open_case_selector)
        self.dashboard_cases_empty.findChild(QPushButton, "btnDashboardCreateEmptyCase").clicked.connect(self.create_case)
        self.dashboard_run_link.clicked.connect(lambda: self.navigate("monitor"))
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
        self.prerequisite_policy_button.clicked.connect(self.show_prerequisite_policy)
        self.findChild(QPushButton, "btnFullProfile").clicked.connect(self.explain_full_profile)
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
        self.diagnostics_toggle.toggled.connect(self.diagnostics.setVisible)
        self.diagnostics_search.textChanged.connect(self._filter_diagnostics)
        self.findChild(QPushButton, "btnCopyDiagnostics").clicked.connect(self.copy_diagnostics)
        self.output_case_combo.currentIndexChanged.connect(self._output_case_changed)
        self.output_run_combo.currentIndexChanged.connect(self.refresh_outputs)
        self.output_search.textChanged.connect(self.refresh_outputs)
        self.findChild(QPushButton, "btnOpenOutputFolder").clicked.connect(self.open_output_folder)
        self.findChild(QPushButton, "btnPreviewOutput").clicked.connect(self.preview_output)
        self.findChild(QPushButton, "btnCopyOutputPath").clicked.connect(self.copy_output_path)
        self.findChild(QPushButton, "btnRefreshOutputs").clicked.connect(
            lambda: self.refresh_output_cases()
        )
        self.history_search.textChanged.connect(self.refresh_history)
        self.findChild(QPushButton, "btnHistoryGoAcquisition").clicked.connect(lambda: self.navigate("acquisition"))
        self.findChild(QPushButton, "btnOpenHistoryRun").clicked.connect(self.open_history_run)
        self.findChild(QPushButton, "btnOpenHistoryFolder").clicked.connect(self.open_history_folder)
        self.findChild(QPushButton, "btnRerunSelection").clicked.connect(self.rerun_selection)
        self.findChild(QPushButton, "btnCopyRunId").clicked.connect(self.copy_run_id)
        self.audit_search.textChanged.connect(self.refresh_audit)
        self.audit_severity.currentTextChanged.connect(self.refresh_audit)
        self.findChild(QPushButton, "btnRefreshAudit").clicked.connect(self.refresh_audit)
        self.findChild(QPushButton, "btnCopyAuditEvent").clicked.connect(self.copy_audit_event)
        self.theme_combo.currentTextChanged.connect(lambda value: self.save_preference("theme", value.lower(), apply_theme=True))
        self.preserve_check.toggled.connect(lambda value: self.save_preference("preserve_prerequisites", value))
        self.notifications_check.toggled.connect(lambda value: self.save_preference("notifications", value))
        self.reduced_motion_check.toggled.connect(lambda value: self.save_preference("reduced_motion", value))
        self.resource_interval.valueChanged.connect(self.set_resource_interval)
        self.findChild(QPushButton, "btnChooseStorageParent").clicked.connect(self.choose_storage_parent)
        self.findChild(QPushButton, "linkCollectorGuides").clicked.connect(
            lambda: self.open_local_path(self.project_root / "Artifacts Collectors")
        )
        self.findChild(QPushButton, "linkPrerequisitePolicy").clicked.connect(
            self.show_prerequisite_policy
        )
        self.findChild(QPushButton, "btnAbout").clicked.connect(self.show_about)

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
            ("Ctrl+O", self.open_selected_case),
            ("Ctrl+K", self.open_command_palette),
            ("F5", self.refresh_active_page),
            ("Ctrl+R", self.show_readiness),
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
        self.page_title.setText(self.PAGE_TITLES[page])
        for key, button in self.nav_buttons.items():
            button.setChecked(key == page)
        if page == "cases":
            self.refresh_cases()
        elif page == "dashboard":
            self.refresh_recent_cases()
            self.refresh_activity_timeline()
        elif page == "outputs":
            self.refresh_output_cases(refresh_files=False)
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
        self.statusBar().showMessage(message, 5000)
        self._notify(message, "success")

    def _notify(self, message: str, tone: str = "info") -> None:
        if not self.preferences.get("notifications"):
            return
        palette = self._palette
        tone_color = color_for(palette, tone)
        icon_name = "check" if tone == "success" else ("info" if tone != "error" else "shield")
        self.toast.show_message(message, icon_name, tone_color)

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        if hasattr(self, "toast") and self.toast.isVisible():
            self.toast.reposition()

    def refresh_all(self) -> None:
        try:
            self.refresh_cases()
            self.refresh_recent_cases()
            self.refresh_catalogue()
            self.refresh_history()
            self.refresh_audit()
            self.refresh_output_cases()
            self._load_preferences()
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
            self.refresh_outputs()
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
        self.case_table.setRowCount(len(cases))
        for row, case in enumerate(cases):
            self._set_table_item(self.case_table, row, 0, case.name, case.case_id)
            self._set_table_item(self.case_table, row, 1, case.reference, case.case_id)
            self._set_table_item(self.case_table, row, 2, case.examiner, case.case_id)
            status_badge = StatusBadge(
                "Open" if case.status == "open" else "Closed",
                "ready" if case.status == "open" else "neutral",
            )
            self.case_table.setCellWidget(row, 3, status_badge)
            local_time, original_time = self._local_timestamp(case.updated_at)
            self._set_table_item(self.case_table, row, 4, local_time, case.case_id, f"Stored timestamp: {original_time}")
            if case.case_id == selected_id:
                self.case_table.selectRow(row)
        self.case_empty.setVisible(not cases)
        self.case_table.setVisible(bool(cases))
        self._update_case_buttons()

    def refresh_recent_cases(self) -> None:
        cases = self.case_service.list_cases()[:8]
        self.recent_cases.setRowCount(len(cases))
        for row, case in enumerate(cases):
            self._set_table_item(self.recent_cases, row, 0, case.name, case.case_id)
            self._set_table_item(self.recent_cases, row, 1, case.reference, case.case_id)
            status_badge = StatusBadge(
                "Open" if case.status == "open" else "Closed",
                "ready" if case.status == "open" else "neutral",
            )
            self.recent_cases.setCellWidget(row, 2, status_badge)
        self.dashboard_cases_empty.setVisible(not cases)
        self.recent_cases.setVisible(bool(cases))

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
        self.findChild(QPushButton, "btnCaseClose").setEnabled(case is not None and case.status == "open")
        self.findChild(QPushButton, "btnCaseReopen").setEnabled(case is not None and case.status == "closed")
        if case is None:
            self.case_detail_label.setText("Select a case to see its details and actions.")
        else:
            local_time, original_time = self._local_timestamp(case.updated_at)
            self.case_detail_label.setText(
                f"{case.name} · {case.reference} · {case.examiner} · {case.status.title()} · Updated {local_time}"
            )
            self.case_detail_label.setToolTip(
                f"{case.description or 'No description'}\n\nStorage: {case.storage_path}\nStored timestamp: {original_time}"
            )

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
            self.storage_parent_label.setText(str(selected_parent))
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
            snapshot = load_case_details(self.database, self.case_service, case_id)
            dialog = CaseDetailsDialog(self, snapshot)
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
        if case is None:
            self.active_case_label.setText("No active case")
            self.active_case_label.setToolTip("")
            self.welcome_case.setText("Create or open a case to begin an investigation.")
        else:
            self.active_case_label.setText(f"{case.name} · {case.status.title()}")
            self.active_case_label.setToolTip(f"{case.reference} · {case.storage_path}")
            self.welcome_case.setText(f"Active case: {case.name} · {case.reference}")
        if hasattr(self, "case_selector"):
            self.case_selector.blockSignals(True)
            index = self.case_selector.findData(case.case_id) if case else 0
            self.case_selector.setCurrentIndex(index if index >= 0 else 0)
            self.case_selector.blockSignals(False)
        self._sync_artifact_check_context()
        self._update_dashboard_metrics()
        self._update_selection_summary()
        self._refresh_visible_charts()

    def _refresh_case_selector(self) -> None:
        self.case_selector.blockSignals(True)
        self.case_selector.clear()
        self.case_selector.addItem("Select active case…", None)
        for case in self.case_service.list_cases():
            self.case_selector.addItem(f"{case.name} · {case.reference}", case.case_id)
        current = self.case_selector.findData(self.active_case.case_id) if self.active_case else 0
        self.case_selector.setCurrentIndex(current if current >= 0 else 0)
        self.case_selector.blockSignals(False)

    def _open_case_selector(self) -> None:
        try:
            cases = self.case_service.list_cases()
            if not cases:
                self.navigate("cases")
                self._success("No cases are available yet. Create a case to begin.")
                return
            labels = [
                f"{case.name} · {case.reference} [{case.case_id[:8]}]"
                for case in cases
            ]
            selected, accepted = QInputDialog.getItem(
                self,
                "Open Case",
                "Select a case to view its details:",
                labels,
                0,
                False,
            )
            if not accepted:
                return
            selected_index = labels.index(selected)
            self._show_case_details(cases[selected_index].case_id)
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)

    def _active_case_selection_changed(self, index: int) -> None:
        case_id = self.case_selector.itemData(index)
        if case_id is None:
            self._set_active_case(None)
            return
        try:
            case = self.case_service.get(str(case_id))
            if case.storage_path.is_symlink() or not case.storage_path.is_dir():
                raise ServiceError(f"Case storage is missing or moved: {case.storage_path}")
            self._set_active_case(case)
            self.audit.record("case.opened", case_id=case.case_id, details={"name": case.name})
            self.refresh_activity_timeline()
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
        self.plan_summary.setPlainText(
            self._compact_acquisition_summary(plan, layout)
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
            lines = ["SELECTED DEPENDENTS"]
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
                        f"• {prerequisite_id} — {prerequisite.name}",
                        f"  Required by: {', '.join(dependents)}",
                        f"  Output: {destination}",
                    ]
                )
            if "A08" in prerequisite_ids:
                lines.extend(
                    [
                        "",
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
        self.monitor_status.setText(f"Collecting prerequisites for run {layout.run_id}.")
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
        if phase_status == "prerequisites_collected":
            self._show_prerequisite_completion_prompt()

    def _show_prerequisite_completion_prompt(self) -> None:
        if self._prerequisite_completion_prompt_shown or self._reviewed_plan is None:
            return
        if not self._reviewed_plan.scheduled_ids:
            return
        self._prerequisite_completion_prompt_shown = True
        profile = self._reviewed_plan.profile
        start_label = (
            f"Start {profile} Acquisition"
            if profile != "Custom"
            else "Start Acquisition"
        )
        dialog = QMessageBox(self)
        dialog.setWindowTitle("Prerequisites collected")
        dialog.setIcon(QMessageBox.Icon.Information)
        dialog.setText("Prerequisite collection completed successfully.")
        dialog.setInformativeText(
            f"The validated prerequisite exports are ready. Start the reviewed {profile} acquisition profile now?"
        )
        start_button = dialog.addButton(start_label, QMessageBox.ButtonRole.AcceptRole)
        dialog.addButton("Later", QMessageBox.ButtonRole.RejectRole)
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
        return (
            "<h3>ACQUISITION SUMMARY</h3>"
            f"<p><b>Profile:</b> {html.escape(plan.profile)}<br>"
            f"<b>Selected artifacts:</b> {len(plan.selected_ids)}<br>"
            f"<b>Selected artifacts ready:</b> {len(ready_ids.intersection(plan.selected_ids))}<br>"
            f"<b>Prerequisite jobs required:</b> {len(required_ids)}</p>"
            "<h3>SELECTED ARTIFACTS</h3>"
            f"<ul>{''.join(selected_items) or '<li>None</li>'}</ul>"
            "<h3>PREREQUISITES</h3>"
            f"<ul>{''.join(prerequisite_items) or '<li>None</li>'}</ul>"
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
                dialog = AcquisitionPlanDialog(
                    self,
                    "Acquisition plan",
                    "",
                    message,
                    confirmation=layout.requires_storage_confirmation,
                )
                if dialog.exec() != QDialog.DialogCode.Accepted:
                    self._invalidate_plan_review()
                    self._update_selection_summary(plan, layout)
                    if layout.requires_storage_confirmation:
                        self.acquisition_start_reason.setText(
                            "The legacy storage destination was not confirmed. Review the plan again to continue."
                        )
                    return
                self._reviewed_storage_confirmed = True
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
            self.monitor_status.setText(f"Run {run_id} is starting.")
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
            self.statusBar().showMessage(message, 10000)
            self._notify(message, tone)
        except (ServiceError, sqlite3.Error, OSError) as exc:
            self._error(exc)
        self.active_run_id = None
        self.active_run_path = None
        self._run_plan = None
        self._run_destinations = {}
        self.current_process = None
        self.refresh_history()
        self.refresh_monitor(run_id)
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

    def refresh_monitor(self, run_id: str | None = None) -> None:
        if run_id is not None:
            self._monitor_run_id = run_id
        target = run_id if run_id is not None else self.active_run_id
        self.monitor_current_detail.setToolTip("")
        if target is None:
            self._monitor_run_active = False
            self._monitor_started_at = None
            self._monitor_completed_at = None
            self.monitor_content.hide()
            self.monitor_empty.show()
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
            self.monitor_content.hide()
            self.monitor_empty.show()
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
        self.monitor_empty.hide()
        self.monitor_content.show()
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
            status_text = f"Run {target} · {run['status'].replace('_', ' ').title()}"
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
            f"{case.name} · {run['profile']} · Started {started_text}"
        )
        self.monitor_run_meta.setToolTip(
            f"Run ID: {target}\nStored timestamp: {started_tooltip}\n"
            f"Output location: {run['output_path']}"
        )
        run_tone = {
            "running": "info",
            "queued": "warning",
            "succeeded": "ready",
            "partial": "warning",
            "failed": "error",
            "cancelled": "neutral",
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
            self._set_table_item(self.monitor_table, row_index, 0, row["artifact_name"])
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
        if current_row is not None:
            self.monitor_current_artifact.setText(
                f"{current_row['artifact_id']} · {current_row['artifact_name']}"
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
                    f"{issue_row['artifact_id']} · {issue_row['artifact_name']}"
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
        return parsed if parsed.tzinfo is not None else parsed.astimezone()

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
        finished = MainWindow._parse_timestamp(completed_at) or datetime.now().astimezone()
        seconds = max(0, int((finished - started).total_seconds()))
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        return f"{hours:02}:{minutes:02}:{seconds:02}"

    def _update_monitor_elapsed(self) -> None:
        if self._monitor_started_at is None:
            self.monitor_elapsed.setText("Elapsed —")
            return
        end = self._monitor_completed_at or datetime.now().astimezone()
        seconds = max(0, int((end - self._monitor_started_at).total_seconds()))
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        self.monitor_elapsed.setText(f"Elapsed {hours:02}:{minutes:02}:{seconds:02}")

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
        now = datetime.now().astimezone()
        try:
            cpu = psutil.cpu_percent(interval=None)
            memory = psutil.virtual_memory().percent
            destination, _ = self._resource_destination()
            disk_free = psutil.disk_usage(str(destination)).free / (1024 ** 3)
        except (OSError, RuntimeError) as exc:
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
        if self.active_run_id is not None:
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
        self.metric_destination.set_value(value, f"{label} · {destination}")
        for chart in (*self.dashboard_charts.values(), *self.monitor_charts.values()):
            chart.setToolTip(f"{label}: {destination}")

    def _update_dashboard_metrics(self) -> None:
        if not hasattr(self, "metric_active_case"):
            return
        if self.active_case is None:
            self.metric_active_case.set_value("None", "No active case")
        else:
            self.metric_active_case.set_value(
                self.active_case.name,
                f"{self.active_case.reference} · {self.active_case.status.title()}",
            )
        statuses: dict[str, int] = {}
        for artifact in self.registry.artifacts:
            label, _, _ = self._artifact_presentation(artifact.artifact_id)
            statuses[label] = statuses.get(label, 0) + 1
        self.metric_catalogue.set_value(
            str(len(self.registry.artifacts)),
            f"{statuses.get('Ready', 0)} Ready · {statuses.get('Not checked', 0)} Not checked · "
            f"{statuses.get('Integration unavailable', 0)} Integration unavailable",
        )
        if self.active_run_id is None:
            self.metric_acquisition.set_value("Idle", "No run in progress")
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
            self.metric_acquisition.set_value("Running", f"{complete} of {total} completed")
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
        self.activity_timeline.set_events(
            [self._activity_event(event) for event in events[:16]],
            self._palette,
        )

    def _activity_event(self, event: sqlite3.Row) -> dict[str, str]:
        action = str(event["action"])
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
            context = f"Run {str(event['run_id'])[:8]}"
        return {
            "timestamp": str(event["timestamp"]),
            "severity": str(event["severity"]),
            "action": titles.get(action, action.replace(".", " ").replace("_", " ").title()),
            "detail": context,
        }

    def refresh_output_cases(self, *, refresh_files: bool = True) -> None:
        current = self.output_case_combo.currentData()
        current_run = self.output_run_combo.currentData()
        self.output_case_combo.blockSignals(True)
        self.output_case_combo.clear()
        cases = self.output_discovery.list_cases()
        for case in cases:
            self.output_case_combo.addItem(case["name"], case["case_id"])
        index = self.output_case_combo.findData(current) if current else 0
        if index >= 0 and self.output_case_combo.count():
            self.output_case_combo.setCurrentIndex(index)
        self.output_case_combo.blockSignals(False)
        self._output_case_changed(
            refresh_files=refresh_files,
            selected_run_id=current_run if self.output_case_combo.currentData() == current else None,
        )
        self.outputs_empty.setVisible(not cases or not self._output_files)

    def _output_case_changed(
        self,
        *_args: Any,
        refresh_files: bool = True,
        selected_run_id: str | None = None,
    ) -> None:
        case_id = self.output_case_combo.currentData()
        self.output_run_combo.blockSignals(True)
        self.output_run_combo.clear()
        if case_id:
            for run in self.output_discovery.list_runs(str(case_id)):
                created, _ = self._local_timestamp(run["created_at"])
                self.output_run_combo.addItem(
                    f"{run['profile']} · {run['status']} · {created}",
                    run["run_id"],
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
        self._output_files = []
        self.output_table.setRowCount(0)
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
        run_id = self.output_run_combo.currentData()
        run_path: Path | None = None
        try:
            run_path = self._selected_run_path()
            self._output_files = (
                []
                if run_path is None
                else self.output_discovery.list_files(
                    run_path,
                    self.output_search.text(),
                    run_id=str(run_id) if run_id else None,
                )
            )
            self.output_run_summary.setText(
                self._run_job_outcome_summary(
                    str(run_id),
                    str(self.output_case_combo.currentData()),
                )
                if run_id and self.output_case_combo.currentData()
                else "Select an acquisition run to review its outcomes."
            )
        except (ServiceError, sqlite3.Error, OSError) as exc:
            self._output_files = []
            self.output_table.setRowCount(0)
            self.output_table.hide()
            self.outputs_empty.show()
            self.outputs_empty.title_label.setText("Could not refresh output entries")
            self.outputs_empty.detail_label.setText(
                "The selected case and run remain unchanged. Review the technical details below."
            )
            self.output_run_summary.setText(
                "Output refresh failed for the selected case and run."
            )
            self.output_preview.setPlainText(
                f"Could not refresh outputs for the recorded run path:\n{run_path or '(no selected run)'}\n\n"
                f"Technical details:\n{exc}"
            )
            return
        self.output_table.clearSelection()
        self.output_table.setCurrentCell(-1, -1)
        self.output_preview.clear()
        case_name = self.output_case_combo.currentText()
        if case_name:
            self.output_run_summary.setText(
                f"Browsing case: {case_name} (independent of the globally active case). "
                f"{self.output_run_summary.text()}"
            )
        unavailable = sum(item.status == "unavailable" for item in self._output_files)
        if unavailable:
            unavailable_label = "entry" if unavailable == 1 else "entries"
            self.output_run_summary.setText(
                self.output_run_summary.text()
                + f" {unavailable} output {unavailable_label} could not be inspected; "
                "select an unavailable row for details."
            )
        self.output_table.setRowCount(len(self._output_files))
        for row, output in enumerate(self._output_files):
            self._set_table_item(
                self.output_table,
                row,
                0,
                output.display_label or output.path.name,
                tooltip=output.path.name,
            )
            self._set_table_item(self.output_table, row, 1, str(output.path), tooltip=str(output.path))
            self._set_table_item(
                self.output_table,
                row,
                2,
                "Unavailable" if output.status == "unavailable" else f"{output.size:,} bytes",
            )
            if output.created_at is None or output.status == "unavailable":
                self._set_table_item(self.output_table, row, 3, "Unavailable")
            else:
                created, original_created = self._local_file_timestamp(output.created_at)
                self._set_table_item(
                    self.output_table,
                    row,
                    3,
                    created,
                    tooltip=f"Stored creation timestamp: {original_created}",
                )
            if output.status == "unavailable":
                self._set_table_item(
                    self.output_table,
                    row,
                    4,
                    "Unavailable",
                    tooltip=output.error_text,
                )
                badge = StatusBadge("Unavailable", "warning")
                badge.setToolTip(output.error_text)
                self.output_table.setCellWidget(row, 5, badge)
            else:
                modified, original_modified = self._local_file_timestamp(output.modified_at)
                self._set_table_item(
                    self.output_table,
                    row,
                    4,
                    modified,
                    tooltip=f"Stored modification timestamp: {original_modified}",
                )
            if output.status and output.status != "unavailable":
                status_text, status_tone = self._run_job_status(output.status)
                badge = StatusBadge(status_text, status_tone)
                if output.error_text:
                    badge.setToolTip(output.error_text)
                self.output_table.setCellWidget(row, 5, badge)
            elif output.status is None:
                self._set_table_item(self.output_table, row, 5, "—")
        has_files = bool(self._output_files)
        self.output_table.setVisible(has_files)
        self.outputs_empty.setVisible(not has_files)
        if not has_files:
            self.outputs_empty.title_label.setText(
                "No output files found" if run_path else "No acquisition runs yet"
            )
            self.outputs_empty.detail_label.setText(
                "Collected files will appear here after a run." if run_path
                else "Create or open a case and start an acquisition to browse collected files."
            )

    def _selected_output(self) -> OutputFile | None:
        row = self.output_table.currentRow()
        return self._output_files[row] if 0 <= row < len(self._output_files) else None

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
        if not target.exists() and target != run_path:
            target = target.parent
        try:
            resolved = self.output_discovery.resolve_output(target)
            if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(resolved))):
                raise ServiceError(f"Windows could not open this folder: {resolved}")
        except ServiceError as exc:
            self.output_preview.setPlainText(
                f"Could not open the selected output folder.\n\nTechnical details:\n{exc}"
            )

    def preview_output(self) -> None:
        output = self._selected_output()
        run_path = self._selected_run_path()
        if output is None or run_path is None:
            return
        if output.status == "unavailable":
            self.output_preview.setPlainText(
                "This output entry is unavailable.\n"
                f"Path: {output.path}\n\n"
                f"Technical details:\n{output.error_text}"
            )
            return
        if output.artifact_id == "A01" and output.path.suffix.casefold() == ".raw":
            created = (
                self._local_file_timestamp(output.created_at)[0]
                if output.created_at is not None
                else "Unavailable"
            )
            modified = self._local_file_timestamp(output.modified_at)[0]
            self.output_preview.setPlainText(
                "RAM image (raw) — listed by metadata only; image contents are not loaded or parsed.\n"
                f"Filename: {output.path.name}\n"
                f"Full path: {output.path}\n"
                f"Size: {output.size:,} bytes\n"
                f"Created: {created}\n"
                f"Modified: {modified}"
            )
            return
        try:
            text, truncated = self.output_discovery.preview_bounded(run_path, output.path)
            self.output_preview.setPlainText(text)
            self._success("Preview loaded." + (" Truncated to 128 KiB." if truncated else ""))
        except ServiceError as exc:
            self.output_preview.setPlainText(
                f"Preview is unavailable for the selected output.\n\nTechnical details:\n{exc}"
            )

    def copy_output_path(self) -> None:
        output = self._selected_output()
        if output is None:
            return
        QApplication.clipboard().setText(str(output.path))
        self._success("Path copied.")

    def refresh_history(self, case_id: str | None = None) -> None:
        search = self.history_search.text()
        runs = self.acquisition.query_runs(case_id, search)
        self.history_table.setRowCount(len(runs))
        for row, run in enumerate(runs):
            case = self.case_service.get(run["case_id"])
            self._set_table_item(self.history_table, row, 0, run["run_id"], run["run_id"])
            self._set_table_item(self.history_table, row, 1, case.name, run["run_id"])
            self._set_table_item(self.history_table, row, 2, run["profile"], run["run_id"])
            badge_text, badge_tone = self._run_job_status(run["status"])
            if run["status"] == "partial":
                badge_text, badge_tone = "Partial", "warning"
            badge = StatusBadge(badge_text, badge_tone)
            if run["error_summary"]:
                badge.setToolTip(run["error_summary"])
            self.history_table.setCellWidget(row, 3, badge)
            created, original = self._local_timestamp(run["created_at"])
            self._set_table_item(
                self.history_table,
                row,
                4,
                created,
                run["run_id"],
                f"Stored timestamp: {original}",
            )
        has_runs = bool(runs)
        self.history_table.setVisible(has_runs)
        self.history_empty.setVisible(not has_runs)

    def _selected_history_run_id(self) -> str | None:
        row = self.history_table.currentRow()
        item = self.history_table.item(row, 0) if row >= 0 else None
        return None if item is None else str(item.data(Qt.ItemDataRole.UserRole))

    def _history_run(self) -> sqlite3.Row | None:
        run_id = self._selected_history_run_id()
        if run_id is None:
            return None
        with self.database.connect() as connection:
            return connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()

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
        self.start_acquisition()

    def copy_run_id(self) -> None:
        run_id = self._selected_history_run_id()
        if run_id:
            QApplication.clipboard().setText(run_id)
            self._success("Run ID copied.")

    def refresh_audit(self, *_args: Any) -> None:
        events = self.audit.query(self.audit_search.text(), self.audit_severity.currentText())
        self.audit_table.setRowCount(len(events))
        for row, event in enumerate(events):
            local_time, original_time = self._local_timestamp(event["timestamp"])
            self._set_table_item(
                self.audit_table, row, 0, local_time, event["event_id"],
                f"Stored timestamp: {original_time}",
            )
            severity = str(event["severity"])
            self.audit_table.setCellWidget(
                row,
                1,
                StatusBadge(
                    severity.title(),
                    "error" if severity == "error" else ("warning" if severity == "warning" else "info"),
                ),
            )
            self._set_table_item(self.audit_table, row, 2, event["action"], event["event_id"])
            self._set_table_item(self.audit_table, row, 3, event["case_id"] or "", event["event_id"])
            self._set_table_item(self.audit_table, row, 4, event["run_id"] or "", event["event_id"])
            self._set_table_item(self.audit_table, row, 5, event["details_json"], event["event_id"])
        has_events = bool(events)
        self.audit_table.setVisible(has_events)
        self.audit_empty.setVisible(not has_events)

    def copy_audit_event(self) -> None:
        row = self.audit_table.currentRow()
        if row < 0:
            return
        values = []
        for column in range(self.audit_table.columnCount()):
            item = self.audit_table.item(row, column)
            widget = self.audit_table.cellWidget(row, column)
            values.append(widget.text() if isinstance(widget, QLabel) else (item.text() if item else ""))
        QApplication.clipboard().setText(" | ".join(values))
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
            self.theme_combo.setCurrentText(str(values["theme"]).capitalize())
            self.preserve_check.setChecked(bool(values["preserve_prerequisites"]))
            self.notifications_check.setChecked(bool(values["notifications"]))
            self.reduced_motion_check.setChecked(bool(values["reduced_motion"]))
            self.resource_interval.setValue(int(values["resource_interval"]))
        finally:
            for control in controls:
                control.blockSignals(False)
        self._resource_timer.start(int(values["resource_interval"]) * 1000)
        self.storage_parent_label.setText(str(values["storage_parent"] or StorageService.default_parent()))
        if hasattr(self, "collect_prerequisite_button"):
            self._update_prerequisite_controls()

    def _storage_parent(self) -> Path:
        configured = self.preferences.get("storage_parent")
        return Path(configured) if configured else StorageService.default_parent()

    def save_preference(self, key: str, value: Any, apply_theme: bool = False) -> None:
        try:
            self.preferences.set(key, value)
            if apply_theme:
                self._apply_theme()
            if key == "reduced_motion":
                self._update_prerequisite_controls()
            self._success("Preference saved.")
        except ServiceError as exc:
            self._error(exc)

    def set_resource_interval(self, value: int) -> None:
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
            self.storage_parent_label.setText(str(valid))
            self.audit.record("settings.storage_parent_changed", details={"path": str(valid)})
            self._invalidate_plan_review()
            self._update_selection_summary()
            self._success("Storage parent saved.")
        except (ServiceError, OSError, sqlite3.Error) as exc:
            self._error(exc)

    def toggle_sidebar(self) -> None:
        self._sidebar_collapsed = not self._sidebar_collapsed
        self.sidebar.setFixedWidth(70 if self._sidebar_collapsed else 238)
        self.brand_text.setVisible(not self._sidebar_collapsed)
        self.sidebar_footer.setVisible(not self._sidebar_collapsed)
        action = "Expand sidebar" if self._sidebar_collapsed else "Collapse sidebar"
        self.collapse_button.setToolTip(action)
        self.collapse_button.setAccessibleName(action)
        for label in self._nav_group_labels:
            label.setVisible(not self._sidebar_collapsed)
        for button in self.nav_buttons.values():
            button.setText("" if self._sidebar_collapsed else str(button.property("navText")))
            button.setStyleSheet("text-align: center; padding: 8px;" if self._sidebar_collapsed else "")
            button.setToolTip(str(button.property("navText")))
        for button in self.future_buttons:
            button.setText("" if self._sidebar_collapsed else str(button.property("navText")))
            button.setStyleSheet("text-align: center; padding: 8px;" if self._sidebar_collapsed else "")

    def toggle_theme(self) -> None:
        theme = self._next_theme(str(self.preferences.get("theme")))
        self.save_preference("theme", theme, apply_theme=True)

    @classmethod
    def _next_theme(cls, current_theme: str) -> str:
        """Advance explicit themes; automatic or unknown preferences enter at Light."""
        try:
            current_index = cls.THEME_CYCLE.index(current_theme)
        except ValueError:
            return cls.THEME_CYCLE[0]
        return cls.THEME_CYCLE[(current_index + 1) % len(cls.THEME_CYCLE)]

    def _apply_theme(self) -> None:
        app = QApplication.instance()
        if app is None:
            return
        theme = str(self.preferences.get("theme"))
        self.theme_combo.blockSignals(True)
        try:
            self.theme_combo.setCurrentText(theme.capitalize())
        finally:
            self.theme_combo.blockSignals(False)
        self._palette = apply_theme(app, theme)
        palette = self._palette
        self.setWindowIcon(svg_icon("shield", palette.accent, 32))
        self.brand_icon.setPixmap(svg_icon("shield", palette.accent, 28).pixmap(28, 28))
        self.welcome_mark.setPixmap(svg_icon("shield", palette.accent, 64).pixmap(64, 64))
        self.welcome_banner.set_palette(palette)
        for card, role in (
            (self.metric_active_case, "info"),
            (self.metric_catalogue, "purple"),
            (self.metric_acquisition, "primary"),
            (self.metric_destination, "storage"),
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
        self.collapse_button.setIcon(svg_icon("collapse", palette.secondary, 18))
        for line_edit in self.findChildren(QLineEdit):
            for action in line_edit.actions():
                action.setIcon(svg_icon("search", palette.muted, 16))
        for button in self.nav_buttons.values():
            tint = palette.navigation_text if button.isChecked() else palette.secondary
            button.setIcon(svg_icon(str(button.property("iconName")), tint, 18))
        next_theme = self._next_theme(theme).capitalize()
        self.theme_button.setText(f"Switch to {next_theme}")
        self.theme_button.setToolTip(f"Switch to {next_theme} theme")
        self.readiness_chip.style().unpolish(self.readiness_chip)
        self.readiness_chip.style().polish(self.readiness_chip)
        self._refresh_visible_charts()

    def refresh_catalogue(self) -> None:
        self.catalogue_table.setRowCount(len(self.registry.artifacts))
        for row, artifact in enumerate(self.registry.artifacts):
            self._set_table_item(self.catalogue_table, row, 0, artifact.artifact_id, artifact.artifact_id)
            self._set_table_item(self.catalogue_table, row, 1, artifact.name, artifact.artifact_id)
            self._set_table_item(
                self.catalogue_table,
                row,
                2,
                self._artifact_category(artifact.artifact_id),
                artifact.artifact_id,
            )
            status = self._artifact_check_status[artifact.artifact_id]
            badge = StatusBadge(status, self._check_status_tone(status))
            badge.setToolTip(self._artifact_check_tooltip(artifact.artifact_id))
            self.catalogue_table.setCellWidget(row, 3, badge)
            _, _, readiness_detail = self._artifact_presentation(artifact.artifact_id)
            self._set_table_item(
                self.catalogue_table,
                row,
                4,
                ", ".join(artifact.prerequisites) or "—",
                artifact.artifact_id,
                readiness_detail,
            )
        self._filter_catalogue()

    def _filter_catalogue(self, *_args: Any) -> None:
        self._sync_artifact_check_context()
        needle = self.catalogue_search.text().strip().casefold()
        category = self.catalogue_category.currentText()
        check_status = self.catalogue_readiness.currentText()
        visible_count = 0
        for row, artifact in enumerate(self.registry.artifacts):
            status = self._artifact_check_status[artifact.artifact_id]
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
        self.catalogue_count.setText(f"{visible_count} of {len(self.registry.artifacts)} artifacts")
        self.catalogue_table.setVisible(visible_count > 0)
        self.catalogue_empty.setVisible(visible_count == 0)

    def _show_catalogue_details(self) -> None:
        row = self.catalogue_table.currentRow()
        item = self.catalogue_table.item(row, 0) if row >= 0 else None
        if item is None:
            self.catalogue_detail_name.setText("Select an artifact for details")
            self.catalogue_detail_description.clear()
            self.catalogue_readiness_notes.setText("Readiness notes appear here.")
            self.catalogue_technical_text.clear()
            return
        artifact = self.registry.by_id[str(item.data(Qt.ItemDataRole.UserRole))]
        status = self._artifact_check_status[artifact.artifact_id]
        status_detail = self._artifact_check_details[artifact.artifact_id]
        tone = self._check_status_tone(status)
        _, _, readiness_detail = self._artifact_presentation(artifact.artifact_id)
        self.catalogue_detail_name.setText(f"{artifact.artifact_id} · {artifact.name}")
        self.catalogue_detail_status.set_status(status, tone)
        details = artifact.details
        requirements = details.get("requirements", "").strip()
        requirement_items = [requirements] if requirements else []
        if artifact.requires_elevation:
            requirement_items.append("Administrator rights; the GUI requests standard Windows UAC approval.")
        if artifact.prerequisites:
            requirement_items.append(f"Prerequisite artifacts: {', '.join(artifact.prerequisites)}")
        self.catalogue_detail_description.setPlainText(
            "\n".join(
                (
                    f"What it collects: {details.get('what', 'Description unavailable.')}",
                    f"Source: {details.get('source', 'Not documented.')}",
                    f"Output: {details.get('output', 'Not documented.')}",
                    f"Requirements: {'; '.join(requirement_items) if requirement_items else 'None documented.'}",
                )
            )
        )
        readiness_notes = [
            f"Check status: {status}. {status_detail}",
            f"Execution readiness: {readiness_detail}",
        ]
        if artifact.blockers:
            readiness_notes.append(f"Known blockers: {', '.join(artifact.blockers)}")
        self.catalogue_readiness_notes.setText("\n".join(readiness_notes) or "No readiness warnings.")
        self.catalogue_technical_text.setPlainText(
            f"Collector entry point: {artifact.directory}\\{artifact.entrypoint}\n"
            f"Launcher: {artifact.launcher}\n"
            f"Output contract:\n{json.dumps(artifact.output, indent=2, sort_keys=True)}"
        )

    def _filter_diagnostics(self, *_args: Any) -> None:
        needle = self.diagnostics_search.text().strip().casefold()
        lines = list(self._diagnostic_lines)
        if needle:
            lines = [line for line in lines if needle in line.casefold()]
        text = "\n".join(lines)[-200_000:]
        self.diagnostics.setPlainText(text)
        if self.diagnostics_autoscroll.isChecked():
            self.diagnostics.verticalScrollBar().setValue(self.diagnostics.verticalScrollBar().maximum())

    def show_readiness(self) -> None:
        findings = self.readiness.probe(self._storage_parent())
        text = "\n\n".join(f"{item.severity.upper()} · {item.title}\n{item.detail}" for item in findings)
        self.dashboard_status.setText(text)
        has_errors = any(item.severity == "error" for item in findings)
        has_warnings = any(item.severity == "warning" for item in findings)
        if has_errors:
            self._readiness_status = "Action required"
            self.readiness_chip.set_status("Action required", "error")
        elif has_warnings:
            self._readiness_status = "Review"
            self.readiness_chip.set_status("Review", "warning")
        else:
            self._readiness_status = "No issues found"
            self.readiness_chip.set_status("No issues found", "ready")
        QMessageBox.information(self, "Readiness findings", text)
        self.audit.record(
            "readiness.checked",
            severity="error" if has_errors else ("warning" if has_warnings else "info"),
            details={"finding_count": len(findings)},
        )
        self.refresh_activity_timeline()

    def open_command_palette(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Search actions")
        layout = QVBoxLayout(dialog)
        query = QLineEdit()
        query.setPlaceholderText("Type an action or page name")
        results = QListWidget()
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
            ("Help & About", lambda: self.navigate("help")),
            ("Create Case", self.create_case),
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
        def run_selected() -> None:
            item = results.currentItem()
            if item is None:
                return
            for title, callback in actions:
                if title == item.text():
                    dialog.accept()
                    callback()
                    return
        query.textChanged.connect(filter_actions)
        results.itemActivated.connect(lambda _item: run_selected())
        query.returnPressed.connect(run_selected)
        dialog.resize(420, 400)
        dialog.exec()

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
        QMessageBox.information(
            self,
            "About Custos",
            "Custos Forensic Suite — first desktop release.\n"
            "50 enabled artifacts; Full profile and future modules are disabled.\n"
            "Readiness is provisional. No acquisition is run by the readiness check.",
        )

    def explain_future(self) -> None:
        QMessageBox.information(self, "Future Release", "This module is not available in the first desktop release.")

    def explain_full_profile(self) -> None:
        self.explain_future()
