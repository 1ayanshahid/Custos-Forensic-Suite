from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QTextOption
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from GUI.services.case_details import CaseDetailsSnapshot, CaseRunDetail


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
        self.details_text = QPlainTextEdit()
        self.details_text.setObjectName("textCaseDetails")
        self.details_text.setReadOnly(True)
        self.details_text.setPlainText(self._format_details(snapshot))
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

    @staticmethod
    def _display(value: str | None) -> str:
        return value if value else "Not recorded"

    @classmethod
    def _format_run(cls, run: CaseRunDetail) -> list[str]:
        counts = dict(run.counts)
        selected = ", ".join(
            f"{artifact_id} · {name}" for artifact_id, name in run.selected_artifacts
        ) or "Not recorded"
        lines = [
            f"Run {run.run_id}",
            f"  Profile: {run.profile}",
            f"  Status: {run.status}",
            f"  Created: {run.created_at}",
            f"  Started: {cls._display(run.started_at)}",
            f"  Ended: {cls._display(run.completed_at)}",
            f"  Run output location: {run.output_path}"
            + ("" if run.output_available else " (unavailable)"),
            f"  Selected artifacts ({counts.get('selected', 0)}): {selected}",
            (
                "  Counts: "
                f"{counts.get('successful', 0)} successful, {counts.get('partial', 0)} partial, "
                f"{counts.get('failed', 0)} failed, {counts.get('skipped', 0)} skipped, "
                f"{counts.get('cancelled', 0)} cancelled; "
                f"{counts.get('collected', 0)} collected"
            ),
            f"  Recorded application audit actor(s): {', '.join(run.recorded_actors) or 'Not recorded'}",
        ]
        if run.error_summary:
            lines.append(f"  Run error: {run.error_summary}")
        if run.manifest_error:
            lines.append(f"  Run manifest: {run.manifest_error}")
        for warning in run.data_warnings:
            lines.append(f"  Metadata warning: {warning}")
        lines.append("  Artifact results:")
        if not run.jobs:
            lines.append("    Not recorded")
        for job in run.jobs:
            lines.append(f"    {job.artifact_id} · {job.artifact_name}: {job.status}")
            lines.append(f"      Result folder: {job.destination or 'Not recorded'}")
            if job.output_files:
                lines.extend(f"      Output file: {path}" for path in job.output_files)
            if job.error:
                lines.append(f"      Error: {job.error}")
        lines.append("  Prerequisite jobs:")
        if run.prerequisites is None:
            lines.append("    Not recorded")
        elif not run.prerequisites:
            lines.append("    None recorded")
        else:
            for prerequisite in run.prerequisites:
                lines.append(
                    "    "
                    + " · ".join(
                        str(prerequisite.get(key, "Not recorded"))
                        for key in ("artifact_id", "artifact_name", "status", "destination")
                    )
                )
        if run.blocked_artifacts:
            lines.append("  Selected artifacts blocked before execution:")
            lines.extend(
                f"    {item.artifact_id}: {item.reason or 'Not recorded'}"
                for item in run.blocked_artifacts
            )
        return lines

    @classmethod
    def _format_details(cls, snapshot: CaseDetailsSnapshot) -> str:
        case = snapshot.case
        lines = [
            f"Case name: {case.name}",
            f"Reference: {case.reference}",
            f"Status: {case.status}",
            f"Examiner entered in case metadata: {case.examiner or 'Not recorded'}",
            f"Description: {case.description or 'Not recorded'}",
            f"Created: {case.created_at}",
            f"Modified: {case.updated_at}",
            f"Closed: {cls._display(snapshot.closed_at)}",
            f"Case output location: {case.storage_path}"
            + ("" if snapshot.output_available else " (unavailable)"),
            (
                "Recorded application audit actor(s) (USERNAME recorded at event time): "
                + (", ".join(snapshot.recorded_actors) or "Not recorded")
            ),
            "",
            f"Acquisition runs: {len(snapshot.runs)}",
        ]
        for run in snapshot.runs:
            lines.extend(["", *cls._format_run(run)])
        return "\n".join(lines)

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        parent = self.parentWidget()
        screen = parent.screen() if parent is not None else QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        width = min(780, available.width())
        height = min(650, available.height())
        self.setMaximumSize(available.size())
        self.setMinimumSize(min(500, width), min(360, height))
        self.resize(width, height)
        center = parent.frameGeometry().center() if parent is not None else available.center()
        frame = self.frameGeometry()
        x = min(max(center.x() - frame.width() // 2, available.left()), available.right() - frame.width() + 1)
        y = min(max(center.y() - frame.height() // 2, available.top()), available.bottom() - frame.height() + 1)
        self.move(x, y)
