from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QTextCharFormat, QTextCursor, QTextOption
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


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
    CONTENT = """CUSTOS USE GUIDE

Creating and opening cases
Create Case asks for a case name, reference, examiner, and output parent. The GUI creates a case record and a case folder under Collected Artifacts. The Dashboard Open Case action first presents stored cases, then opens their stored details; choose Open Case in that dialog to activate one. Existing cases retain their recorded output paths.

Choosing an output location
The selected storage parent is shown in Settings and on the reviewed plan. New runs are created under the active case's acquisitions folder. A missing or moved case output folder is reported; the application does not delete the case record or reconstruct a historical location.

Quick, Standard, and Custom
Quick selects the approved 12-artifact triage list. Standard selects all 50 registered artifacts in release order. Custom lets you select individual catalogue rows. Full is disabled in this release. A profile describes selection, not readiness: if a required tool is missing, a prerequisite export is invalid, or another preflight check fails, the artifact is blocked.

Selecting individual artifacts
Switch to Custom to toggle individual artifacts. Search, category, and readiness filters only change what is visible; they do not change the selection. Artifact details and the acquisition-plan text retain full names, blockers, and paths.

Reviewing a plan
Review Plan shows selected and schedulable artifacts, dependencies, blockers, warnings, and the proposed run/output paths. Accepting review binds that plan to the current case, selection, and destination. Changing them requires another review. Review does not start a collector.

Collecting and validating prerequisites
Collect Prerequisite Artifacts opens a dependency review showing the selected dependents, required prerequisite jobs, and exact output folders. The confirmation is enabled when those prerequisite jobs pass their own preflight checks. Confirming starts them asynchronously in the reserved run; the GUI captures process output and validates saved exports before refreshing the plan. A prerequisite failure blocks only its affected dependents.

Starting acquisition
Start Acquisition is on the Acquisition page. It runs only the reviewed, schedulable artifacts after the prerequisite exports have been validated and a final readiness check succeeds. It reuses the reserved run destination and opens Collection Monitor without a second plan-confirmation popup. Blocked artifacts are not silently treated as ready.

Collection Monitor states
The monitor shows queued/running jobs, successful, partial, failed, cancelled, and skipped outcomes, captured diagnostics, and any selected artifacts blocked before execution. A completed progress bar means the run ended, not that every artifact succeeded. Output presence alone does not certify collection completeness.

Understanding resource graphs
The CPU, memory, and destination-space charts show live operational samples. They are not forensic timelines or evidence of collector activity.

Finding and previewing results
Collected Artifacts lists outputs recorded for a selected case/run, with their full recorded paths and availability. Preview is limited to supported small text/JSON/log/CSV files. Use Open Folder or Copy Path for other outputs; missing paths are reported rather than recreated.

Acquisition history and audit logs
Acquisition History lists stored run/profile/status/time records. Audit Logs show application and investigator actions with the actor recorded at the time. Historical details are not reconstructed from the current Windows account.

Changing themes
Settings offers Light, Dark, and Graphite. The theme button cycles through the same three palettes. Reduced motion is a separate Settings preference.

Failed or partial results
Review the monitor status, per-artifact state, exit code, captured stdout/stderr, error text, and saved manifest. Partial and failed outputs remain labeled as such. A prerequisite failure or invalid export keeps affected dependents blocked; do not infer success from a zero exit code alone.
"""

    SECTION_HEADINGS = {
        "Creating and opening cases",
        "Choosing an output location",
        "Quick, Standard, and Custom",
        "Selecting individual artifacts",
        "Reviewing a plan",
        "Collecting and validating prerequisites",
        "Starting acquisition",
        "Collection Monitor states",
        "Understanding resource graphs",
        "Finding and previewing results",
        "Acquisition history and audit logs",
        "Changing themes",
        "Failed or partial results",
    }

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent, "Custos Use Guide", self.CONTENT)
        cursor = self.content_text.textCursor()
        block = self.content_text.document().firstBlock()
        while block.isValid():
            text = block.text().strip()
            char_format: QTextCharFormat | None = None
            if text == "CUSTOS USE GUIDE":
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


class PrerequisitePolicyDialog(SectionedInfoDialog):
    CONTENT = """PREREQUISITE POLICY

Why dependencies exist
Some collectors parse or query exports produced by another artifact. The registry identifies those dependencies and the acquisition planner resolves them recursively. Shared prerequisite IDs are deduplicated in the plan; dependency cycles and unknown IDs are rejected.

Current detection and route
The GUI derives prerequisite IDs from the artifact registry. A12 (Shimcache and AppCompatCache) requires the A08 SYSTEM hive; A13 (Amcache) has no A08 prerequisite. A28 requires A09 Security.evtx and System.evtx only. Other dependents receive the A08 hives and user/profile context their collectors declare. The GUI supplies exact paths from the current reserved run; an explicitly supplied but invalid path is an error, not a reason to use cached evidence.

Collection and reuse
The prerequisite review shows selected dependents, required jobs, and exact output locations under the run's Prerequisite Artifact Result folder. The inner Collect Prerequisites action is available when prerequisite jobs pass their own preflight checks. Jobs run asynchronously; compatible selected dependents share each prerequisite collection. The subsequent acquisition reuses the same reserved run and is enabled only after required exports validate.

Validation and context
A08 and A09 manifests retain their collection records, paths, sizes, and SHA-256 values. The GUI additionally records run, case, source-computer, and (for A08) profile context. Before routing exports, it checks the required manifest records, timestamps, paths, hashes, signatures, readability, and parser compatibility. A09 EVTX files are checked for readability with wevtutil. Historical exports are not assigned invented provenance.

Profiles and confirmations
The prerequisite confirmation identifies which selected artifacts need each job and confirms the current source-computer/profile context before collection. A08 captures eligible hives and profile names, SIDs, and paths. A09 captures the current host's event logs needed by A28. No automated answers are sent to interactive prompts.

Tools and blocked states
The GUI checks declared runtimes and tools independently of prerequisite readiness. A32, A34, and A35 require the configured RECmd executable and UserActivity batch; missing files are reported at their project-relative locations. Missing tools, failed collection, invalid exports, or mismatched run/case/source context keep only affected dependents blocked with a specific reason.

Failure, cancellation, and review invalidation
The GUI records prerequisite process output and exit status, validates exports before making them available, and retains partial output and diagnostics when a job fails or is cancelled. Changing the case, artifact selection, profile, output parent, or relevant source/profile context invalidates the reviewed plan and its validation results. Review Plan performs checks only; it does not start collection. Live Windows collection and cancellation behavior still require controlled runtime validation.
"""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent, "Prerequisite Policy", self.CONTENT)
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
