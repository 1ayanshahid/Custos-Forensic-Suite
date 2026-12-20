from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from GUI.services.case_details import CaseDetailsSnapshot, CaseRunDetail
from GUI.ui.components import StatusPill


class CaseDetailsDialog(QDialog):
    def __init__(self, parent: QWidget, snapshot: CaseDetailsSnapshot) -> None:
        super().__init__(parent)
        self.snapshot = snapshot
        self.action = "close"
        self.setWindowTitle(f"Case Details — {snapshot.case.name}")
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setSizeGripEnabled(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(10)

        self.details_scroll = QScrollArea()
        self.details_scroll.setObjectName("caseDetailsScroll")
        self.details_scroll.setWidgetResizable(True)
        self.details_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.details_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.details_content = QWidget()
        self.details_content.setObjectName("caseDetailsContent")
        self.details_layout = QVBoxLayout(self.details_content)
        self.details_layout.setContentsMargins(4, 4, 8, 4)
        self.details_layout.setSpacing(10)
        self.details_scroll.setWidget(self.details_content)
        layout.addWidget(self.details_scroll, 1)
        self._render_case()

        self.status_label = QLabel("")
        self.status_label.setObjectName("secondaryText")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        actions = QHBoxLayout()
        self.open_case_button = QPushButton("Open Case")
        self.open_case_button.setObjectName("btnDetailsOpenCase")
        self.open_case_button.setProperty("buttonRole", "primary")
        self.open_folder_button = QPushButton("Open Output Folder")
        self.open_folder_button.setObjectName("btnDetailsOpenOutputFolder")
        self.open_folder_button.setEnabled(snapshot.output_available)
        if not snapshot.output_available:
            self.open_folder_button.setToolTip(
                f"Case output folder is unavailable: {snapshot.case.storage_path}"
            )
        self.copy_path_button = QPushButton("Copy Path")
        self.copy_path_button.setObjectName("btnDetailsCopyPath")
        self.close_button = QPushButton("Close")
        self.close_button.setObjectName("btnDetailsClose")
        actions.addWidget(self.open_case_button)
        actions.addWidget(self.open_folder_button)
        actions.addWidget(self.copy_path_button)
        actions.addStretch(1)
        actions.addWidget(self.close_button)
        layout.addLayout(actions)

        self.open_case_button.clicked.connect(self._activate_case)
        self.open_folder_button.clicked.connect(self._open_output_folder)
        self.copy_path_button.clicked.connect(self._copy_path)
        self.close_button.clicked.connect(self.reject)

    def _render_case(self) -> None:
        case = self.snapshot.case
        case_card, case_layout = self._card("Case identity")
        case_header = QHBoxLayout()
        case_name = QLabel(case.name)
        case_name.setObjectName("sectionTitle")
        case_header.addWidget(case_name, 1)
        case_status = case.status.replace("_", " ").title()
        case_tone = "ready" if case.status == "open" else "neutral" if case.status == "closed" else "warning"
        case_header.addWidget(StatusPill(case_status, case_tone))
        case_layout.insertLayout(1, case_header)
        self._add_fields(
            case_layout,
            (
                ("Case reference", case.reference, case.reference),
                ("Examiner entered in case metadata", case.examiner or "Not recorded", case.examiner),
                ("Status", case_status, case_status),
                ("Description", case.description or "Not recorded", case.description),
            ),
        )
        self.details_layout.addWidget(case_card)

        timeline_card, timeline_layout = self._card("Case timeline")
        self._add_fields(
            timeline_layout,
            (
                ("Created", self._timestamp(case.created_at), case.created_at),
                ("Modified", self._timestamp(case.updated_at), case.updated_at),
                ("Closed", self._timestamp(self.snapshot.closed_at), self.snapshot.closed_at),
            ),
        )
        self.details_layout.addWidget(timeline_card)

        storage_card, storage_layout = self._card("Recorded storage and audit")
        output_state = "Available" if self.snapshot.output_available else "Unavailable"
        self._add_fields(
            storage_layout,
            (
                (
                    "Case output location",
                    f"{case.storage_path}\n{output_state}",
                    str(case.storage_path),
                ),
                (
                    "Recorded application audit actor(s) (USERNAME recorded at event time)",
                    ", ".join(self.snapshot.recorded_actors) or "Not recorded",
                    ", ".join(self.snapshot.recorded_actors),
                ),
            ),
        )
        self.details_layout.addWidget(storage_card)

        self.run_count_label = QLabel(f"Acquisition runs: {len(self.snapshot.runs)}")
        self.run_count_label.setObjectName("sectionTitle")
        self.details_layout.addWidget(self.run_count_label)
        if not self.snapshot.runs:
            empty_runs = QLabel("No acquisitions recorded for this case.")
            empty_runs.setObjectName("secondaryText")
            empty_runs.setWordWrap(True)
            self.details_layout.addWidget(empty_runs)
        for index, run in enumerate(self.snapshot.runs, start=1):
            self._add_run(index, run)
        self.details_layout.addStretch(1)

    def _card(self, title: str) -> tuple[QFrame, QVBoxLayout]:
        card = QFrame()
        card.setObjectName("field")
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 11, 14, 12)
        layout.setSpacing(8)
        heading = QLabel(title)
        heading.setObjectName("section")
        layout.addWidget(heading)
        return card, layout

    @staticmethod
    def _value_label(title: str, text: str, tooltip: str = "") -> QWidget:
        field = QWidget()
        layout = QVBoxLayout(field)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)
        caption = QLabel(title)
        caption.setObjectName("secondaryText")
        value = QLabel(text)
        value.setTextFormat(Qt.TextFormat.PlainText)
        value.setWordWrap(True)
        value.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        value.setToolTip(tooltip or text)
        value.setAccessibleName(title)
        layout.addWidget(caption)
        layout.addWidget(value)
        return field

    def _add_fields(
        self,
        parent_layout: QVBoxLayout,
        fields: tuple[tuple[str, str, str | None], ...],
    ) -> None:
        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(9)
        for index, (title, text, tooltip) in enumerate(fields):
            grid.addWidget(
                self._value_label(title, text, tooltip or ""),
                index // 2,
                index % 2,
            )
            grid.setColumnStretch(index % 2, 1)
        parent_layout.addLayout(grid)

    @staticmethod
    def _table(
        parent_layout: QVBoxLayout,
        accessible_name: str,
        headers: tuple[str, ...],
        rows: tuple[tuple[str, ...], ...],
        empty_text: str,
    ) -> None:
        if not rows:
            empty = QLabel(empty_text)
            empty.setObjectName("secondaryText")
            parent_layout.addWidget(empty)
            return
        table = QTableWidget(len(rows), len(headers))
        table.setAccessibleName(accessible_name)
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setWordWrap(True)
        table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        table.verticalHeader().hide()
        table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.setMinimumHeight(78)
        table.setMaximumHeight(min(190, 56 + min(len(rows), 4) * 32))
        for row_index, values in enumerate(rows):
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                table.setItem(row_index, column, item)
        parent_layout.addWidget(table)

    @staticmethod
    def _timestamp(value: str | None) -> str:
        if not value:
            return "Not recorded"
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return f"Recorded value: {value}"
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        utc = parsed.astimezone(timezone.utc)
        pkt = parsed.astimezone(timezone(timedelta(hours=5)))

        def display(moment: datetime) -> str:
            return (
                f"{moment.strftime('%d %b %Y, %I:%M:%S')} "
                f"{moment.strftime('%p').upper()}"
            )

        return f"UTC: {display(utc)}\nPKT: {display(pkt)}"

    def _add_run(self, index: int, run: CaseRunDetail) -> None:
        card = QFrame()
        card.setObjectName("field")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(14, 10, 14, 12)
        card_layout.setSpacing(8)

        header = QHBoxLayout()
        toggle = QToolButton()
        toggle.setObjectName("caseRunToggle")
        toggle.setText(f"Run {index:02} · {run.profile} · {run.run_id}")
        toggle.setAccessibleName(f"Toggle details for acquisition run {run.run_id}")
        toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        toggle.setArrowType(Qt.ArrowType.DownArrow)
        toggle.setCheckable(True)
        toggle.setChecked(True)
        toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        tone = {
            "running": "info",
            "queued": "neutral",
            "succeeded": "ready",
            "partial": "warning",
            "failed": "error",
            "cancelled": "neutral",
            "prerequisites_collected": "info",
        }.get(run.status, "warning" if "blocked" in run.status else "neutral")
        badge = StatusPill(run.status.replace("_", " ").title(), tone)
        header.addWidget(toggle, 1)
        header.addWidget(badge)
        card_layout.addLayout(header)

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(8)
        toggle.toggled.connect(body.setVisible)
        toggle.toggled.connect(
            lambda expanded, control=toggle: control.setArrowType(
                Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
            )
        )

        self._add_fields(
            body_layout,
            (
                ("Run ID", run.run_id, run.run_id),
                ("Profile", run.profile, run.profile),
                ("Created", self._timestamp(run.created_at), run.created_at),
                ("Started", self._timestamp(run.started_at), run.started_at),
                ("Completed", self._timestamp(run.completed_at), run.completed_at),
                (
                    "Run output location",
                    f"{run.output_path}\n{'Available' if run.output_available else 'Unavailable'}",
                    str(run.output_path),
                ),
            ),
        )

        counts = dict(run.counts)
        count_summary = (
            f"{counts.get('selected', 0)} selected · {counts.get('successful', 0)} successful · "
            f"{counts.get('partial', 0)} partial · {counts.get('failed', 0)} failed · "
            f"{counts.get('skipped', 0)} skipped · {counts.get('cancelled', 0)} cancelled · "
            f"{counts.get('collected', 0)} collected"
        )
        self._add_fields(
            body_layout,
            (("Recorded job counts", count_summary, count_summary),),
        )
        actors = ", ".join(run.recorded_actors) or "Not recorded"
        self._add_fields(
            body_layout,
            (("Recorded application audit actor(s)", actors, actors),),
        )

        body_layout.addWidget(self._section_heading(
            f"Selected artifacts ({counts.get('selected', len(run.selected_artifacts))})"
        ))
        self._table(
            body_layout,
            "Selected artifacts for acquisition run",
            ("Artifact ID", "Artifact"),
            tuple(run.selected_artifacts),
            "Selected artifacts were not recorded.",
        )

        body_layout.addWidget(self._section_heading("Artifact results"))
        job_rows = tuple(
            (
                f"{job.artifact_id} · {job.artifact_name}",
                job.status,
                job.destination or "Not recorded",
                "\n".join(job.output_files) or "No output files recorded",
                job.error or "—",
            )
            for job in run.jobs
        )
        self._table(
            body_layout,
            "Artifact results for acquisition run",
            ("Artifact", "Status", "Result folder", "Output files", "Error"),
            job_rows,
            "Artifact results were not recorded.",
        )

        body_layout.addWidget(self._section_heading("Prerequisite jobs"))
        prerequisite_rows = (
            tuple(
                str(prerequisite.get(key, "Not recorded"))
                for key in ("artifact_id", "artifact_name", "status", "destination")
            )
            for prerequisite in run.prerequisites or ()
        )
        self._table(
            body_layout,
            "Prerequisite jobs for acquisition run",
            ("Artifact ID", "Artifact", "Status", "Destination"),
            tuple(prerequisite_rows),
            "Not recorded." if run.prerequisites is None else "No prerequisite jobs recorded.",
        )

        if run.blocked_artifacts:
            body_layout.addWidget(self._section_heading("Selected artifacts blocked before execution"))
            self._table(
                body_layout,
                "Blocked artifacts for acquisition run",
                ("Artifact ID", "Reason"),
                tuple(
                    (item.artifact_id, item.reason or "Not recorded")
                    for item in run.blocked_artifacts
                ),
                "No blocked artifacts recorded.",
            )

        warnings = []
        if run.error_summary:
            warnings.append(("Run error", run.error_summary))
        if run.manifest_error:
            warnings.append(("Run manifest", run.manifest_error))
        warnings.extend(("Metadata warning", warning) for warning in run.data_warnings)
        if warnings:
            body_layout.addWidget(self._section_heading("Warnings and limitations"))
            for title, message in warnings:
                body_layout.addWidget(self._value_label(title, message, message))

        card_layout.addWidget(body)
        self.details_layout.addWidget(card)

    @staticmethod
    def _section_heading(text: str) -> QLabel:
        heading = QLabel(text)
        heading.setObjectName("section")
        return heading

    def _activate_case(self) -> None:
        if not self.snapshot.output_available:
            self.status_label.setText(
                f"Cannot activate case because its recorded output folder is unavailable: "
                f"{self.snapshot.case.storage_path}"
            )
            return
        self.action = "open"
        self.accept()

    def _open_output_folder(self) -> None:
        path = self.snapshot.case.storage_path
        if path.is_symlink() or not path.is_dir():
            self.status_label.setText(f"Case output folder is missing or moved: {path}")
            return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):
            self.status_label.setText(f"Windows could not open the case output folder: {path}")

    def _copy_path(self) -> None:
        QApplication.clipboard().setText(str(self.snapshot.case.storage_path))
        self.status_label.setText("Recorded case output path copied.")

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        parent = self.parentWidget()
        screen = parent.screen() if parent is not None else QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        width = min(900, available.width())
        height = min(720, available.height())
        self.setMaximumSize(available.size())
        self.setMinimumSize(min(560, width), min(420, height))
        self.resize(width, height)
        center = parent.frameGeometry().center() if parent is not None else available.center()
        frame = self.frameGeometry()
        x = min(max(center.x() - frame.width() // 2, available.left()), available.right() - frame.width() + 1)
        y = min(max(center.y() - frame.height() // 2, available.top()), available.bottom() - frame.height() + 1)
        self.move(x, y)
