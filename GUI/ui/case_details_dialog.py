from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from PySide6.QtCore import QEvent, QModelIndex, Qt, QTextBoundaryFinder, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QFont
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
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from GUI.services.case_details import CaseDetailsSnapshot, CaseRunDetail
from GUI.ui.components import StatusPill
from GUI.ui.presentation import readable_run_references


class _WrappedCellDelegate(QStyledItemDelegate):
    _BREAK_INTERVAL = 8

    def initStyleOption(
        self,
        option: QStyleOptionViewItem,
        index: QModelIndex,
    ) -> None:
        super().initStyleOption(option, index)
        text = option.text
        if not text:
            return
        finder = QTextBoundaryFinder(QTextBoundaryFinder.BoundaryType.Grapheme, text)
        pieces = []
        start = 0
        clusters = 0
        while True:
            end = finder.toNextBoundary()
            if end < 0:
                break
            clusters += 1
            if clusters == self._BREAK_INTERVAL and end < len(text):
                pieces.append(text[start:end])
                start = end
                clusters = 0
        if pieces:
            pieces.append(text[start:])
            option.text = "\u200b".join(pieces)


class _ResponsiveCaseDetailsTable(QTableWidget):
    MINIMUM_ROW_HEIGHT = 52

    def __init__(
        self,
        rows: int,
        columns: int,
        *,
        width_ratios: tuple[float, ...],
        minimum_widths: tuple[int, ...],
        visible_rows: int,
        user_resizable_columns: bool = False,
    ) -> None:
        super().__init__(rows, columns)
        self._width_ratios = width_ratios
        self._minimum_widths = minimum_widths
        self._visible_rows = visible_rows
        self._layout_refresh_pending = False
        self._setting_column_widths = False
        self._user_resizable_columns = user_resizable_columns
        self._user_resized_columns = False
        self.setItemDelegate(_WrappedCellDelegate(self))
        self.horizontalHeader().sectionResized.connect(self._on_column_resized)
        QTimer.singleShot(0, self._refresh_layout)

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        self._queue_layout_refresh()

    def changeEvent(self, event: QEvent) -> None:
        super().changeEvent(event)
        if event.type() in {
            QEvent.Type.FontChange,
            QEvent.Type.ApplicationFontChange,
            QEvent.Type.StyleChange,
            QEvent.Type.ScreenChangeInternal,
        }:
            self._queue_layout_refresh()

    def _on_column_resized(self, *_args: Any) -> None:
        if not self._setting_column_widths:
            if self._user_resizable_columns:
                self._user_resized_columns = True
            self._queue_layout_refresh()

    def _queue_layout_refresh(self) -> None:
        if self._layout_refresh_pending:
            return
        self._layout_refresh_pending = True
        QTimer.singleShot(0, self._refresh_layout)

    def _refresh_layout(self) -> None:
        self._layout_refresh_pending = False
        if not (self._user_resizable_columns and self._user_resized_columns):
            available_width = max(1, self.viewport().width())
            widths = [
                max(minimum, round(available_width * ratio))
                for ratio, minimum in zip(
                    self._width_ratios,
                    self._minimum_widths,
                )
            ]
            excess = sum(widths) - available_width
            if excess > 0:
                for index in sorted(
                    range(len(widths)),
                    key=lambda column: widths[column] - self._minimum_widths[column],
                    reverse=True,
                ):
                    reduction = min(
                        excess,
                        widths[index] - self._minimum_widths[index],
                    )
                    widths[index] -= reduction
                    excess -= reduction
                    if excess == 0:
                        break
            elif excess < 0:
                widths[-1] -= excess

            self._setting_column_widths = True
            try:
                for column, width in enumerate(widths):
                    if self.columnWidth(column) != width:
                        self.setColumnWidth(column, width)
            finally:
                self._setting_column_widths = False

        self.resizeRowsToContents()
        for row_index in range(self.rowCount()):
            self.setRowHeight(
                row_index,
                max(self.MINIMUM_ROW_HEIGHT, self.rowHeight(row_index)),
            )
        self._fit_visible_height()

    def _fit_visible_height(self) -> None:
        visible_count = min(self.rowCount(), self._visible_rows)
        horizontal_height = (
            self.horizontalScrollBar().height()
            if self.horizontalScrollBar().maximum() > 0
            else 0
        )
        height = (
            max(
                self.horizontalHeader().height(),
                self.horizontalHeader().sizeHint().height(),
            )
            + sum(self.rowHeight(row) for row in range(visible_count))
            + 2 * self.frameWidth()
            + horizontal_height
        )
        self.setMinimumHeight(height)
        self.setMaximumHeight(height)


class CaseDetailsDialog(QDialog):
    def __init__(self, parent: QWidget, snapshot: CaseDetailsSnapshot) -> None:
        super().__init__(parent)
        self.snapshot = snapshot
        self._run_references = readable_run_references(
            (
                snapshot.case.reference,
                run.profile,
                run.started_at or run.created_at,
                run.run_id,
                str(run.output_path),
            )
            for run in snapshot.runs
        )
        self._run_references = {
            run_id: (
                "Run reference unavailable"
                if reference == run_id
                else reference
            )
            for run_id, reference in self._run_references.items()
        }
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
        self.details_scroll.verticalScrollBar().rangeChanged.connect(
            lambda *_args: QTimer.singleShot(0, self._fit_scoped_tables)
        )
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
        self.open_folder_button.setProperty("buttonRole", "secondary")
        self.open_folder_button.setEnabled(snapshot.output_available)
        if not snapshot.output_available:
            self.open_folder_button.setToolTip(
                f"Case output folder is unavailable: {snapshot.case.storage_path}"
            )
        self.copy_path_button = QPushButton("Copy Path")
        self.copy_path_button.setObjectName("btnDetailsCopyPath")
        self.copy_path_button.setProperty("buttonRole", "secondary")
        self.close_button = QPushButton("Close")
        self.close_button.setObjectName("btnDetailsClose")
        self.close_button.setProperty("buttonRole", "secondary")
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
        self._style_section_heading(self.run_count_label)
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
        self._style_section_heading(heading)
        layout.addWidget(heading)
        return card, layout

    @staticmethod
    def _style_section_heading(heading: QLabel) -> None:
        heading.setObjectName("caseDetailsSectionHeading")
        font = heading.font()
        font.setPixelSize(18)
        font.setWeight(QFont.Weight.DemiBold)
        heading.setFont(font)
        heading.setStyleSheet("font-size:18px;font-weight:600;")

    @staticmethod
    def _value_label(title: str, text: str, tooltip: str = "") -> QWidget:
        field = QWidget()
        layout = QVBoxLayout(field)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(5)
        caption = QLabel(title)
        caption.setObjectName("caseDetailsFieldLabel")
        caption_font = caption.font()
        caption_font.setPixelSize(13)
        caption_font.setWeight(QFont.Weight.DemiBold)
        caption.setFont(caption_font)
        caption.setStyleSheet("font-size:13px;font-weight:600;")
        value = QLabel(text)
        value.setTextFormat(Qt.TextFormat.PlainText)
        value.setWordWrap(True)
        value.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        value.setToolTip(tooltip or text)
        value.setAccessibleName(title)
        field.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        layout.addWidget(caption)
        layout.addWidget(value)
        return field

    def _add_fields(
        self,
        parent_layout: QVBoxLayout,
        fields: tuple[tuple[str, str, str | None], ...],
        *,
        full_width: tuple[str, ...] = (),
    ) -> None:
        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(14)
        row_index = 0
        column = 0
        for title, text, tooltip in fields:
            field = self._value_label(title, text, tooltip or "")
            if title in full_width:
                if column:
                    row_index += 1
                    column = 0
                grid.addWidget(
                    field,
                    row_index,
                    0,
                    1,
                    2,
                    Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft,
                )
                row_index += 1
                continue
            grid.addWidget(
                field,
                row_index,
                column,
                Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft,
            )
            grid.setColumnStretch(column, 1)
            if column:
                row_index += 1
                column = 0
            else:
                column = 1
        parent_layout.addLayout(grid)

    @staticmethod
    def _output_file_summary(job: CaseJobDetail) -> tuple[str, str]:
        def normalized(path_text: str) -> str:
            path = Path(path_text)
            if not path.is_absolute() and job.destination:
                path = Path(job.destination) / path
            return os.path.normcase(os.path.normpath(str(path)))

        discovered: dict[str, str] = {}
        for path_text in job.discovered_output_files:
            discovered.setdefault(normalized(path_text), path_text)
        recorded: dict[str, str] = {}
        for path_text in job.output_files:
            recorded.setdefault(normalized(path_text), path_text)

        if discovered:
            count = len(discovered)
            summary = f"{count} file" if count == 1 else f"{count} files"
            if job.output_discovery_error:
                summary += " · incomplete"
        elif job.output_discovery_error:
            summary = "Unavailable"
        elif recorded:
            summary = f"0 available · {len(recorded)} recorded"
        else:
            summary = "No output files recorded"

        tooltip_lines = []
        if discovered:
            tooltip_lines.append(
                f"Discovered available files ({len(discovered)}):"
            )
            names = [Path(path_text).name for path_text in discovered.values()]
            if len(names) <= 100:
                tooltip_lines.extend(names)
            else:
                tooltip_lines.extend(names[:100])
                tooltip_lines.append(
                    f"... and {len(names) - 100} more; see Collected Artifacts."
                )
        else:
            tooltip_lines.append("No physical output files were discovered.")

        unavailable_recorded = [
            path_text
            for key, path_text in recorded.items()
            if key not in discovered
        ]
        if recorded:
            tooltip_lines.append(
                f"Recorded output index: {len(recorded)} expected path(s)."
            )
        if unavailable_recorded:
            tooltip_lines.append(
                f"Recorded paths not found in discovered outputs: "
                f"{len(unavailable_recorded)}."
            )
            tooltip_lines.extend(
                Path(path_text).name for path_text in unavailable_recorded[:100]
            )
        if job.output_discovery_error:
            tooltip_lines.append(
                f"Output discovery error: {job.output_discovery_error}"
            )
        return summary, "\n".join(tooltip_lines)

    @staticmethod
    def _table(
        parent_layout: QVBoxLayout,
        accessible_name: str,
        headers: tuple[str, ...],
        rows: tuple[tuple[str, ...], ...],
        empty_text: str,
        *,
        visible_rows: int | None = None,
        column_width_ratios: tuple[float, ...] | None = None,
        minimum_column_widths: tuple[int, ...] = (),
        centered_columns: tuple[int, ...] = (),
        cell_tooltips: dict[tuple[int, int], str] | None = None,
        user_resizable_columns: bool = False,
        movable_columns: bool = False,
    ) -> None:
        if not rows:
            empty = QLabel(empty_text)
            empty.setObjectName("secondaryText")
            parent_layout.addWidget(empty)
            return
        responsive = column_width_ratios is not None
        table = (
            _ResponsiveCaseDetailsTable(
                len(rows),
                len(headers),
                width_ratios=column_width_ratios,
                minimum_widths=minimum_column_widths,
                visible_rows=visible_rows or len(rows),
                user_resizable_columns=user_resizable_columns,
            )
            if responsive
            else QTableWidget(len(rows), len(headers))
        )
        table.setObjectName("caseDetailsTable")
        table.setAccessibleName(accessible_name)
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setWordWrap(responsive)
        table.setTextElideMode(
            Qt.TextElideMode.ElideNone if responsive else Qt.TextElideMode.ElideMiddle
        )
        table.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
            if responsive
            else Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        table.setProperty("caseDetailsHorizontalScrolling", responsive)
        table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        table.setShowGrid(True)
        table.verticalHeader().hide()
        for column in centered_columns:
            header_item = table.horizontalHeaderItem(column)
            if header_item is not None:
                header_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        if visible_rows is not None:
            table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
            table.verticalHeader().setDefaultSectionSize(
                _ResponsiveCaseDetailsTable.MINIMUM_ROW_HEIGHT
                if responsive
                else max(28, table.fontMetrics().lineSpacing() + 10)
            )
            table.horizontalHeader().setStretchLastSection(False)
            table.horizontalHeader().setMinimumSectionSize(58)
            table.horizontalHeader().setSectionResizeMode(
                QHeaderView.ResizeMode.Interactive
                if user_resizable_columns
                else QHeaderView.ResizeMode.Fixed
            )
            table.horizontalHeader().setSectionsMovable(movable_columns)
            table.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        else:
            table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            for column, header in enumerate(headers):
                mode = (
                    QHeaderView.ResizeMode.ResizeToContents
                    if header in {"Status", "Artifact ID"}
                    else QHeaderView.ResizeMode.Stretch
                )
                table.horizontalHeader().setSectionResizeMode(column, mode)
            table.setMinimumHeight(78)
            table.setMaximumHeight(min(190, 56 + min(len(rows), 4) * 32))
        for row_index, values in enumerate(rows):
            for column, value in enumerate(values):
                display = value
                if responsive:
                    display = value
                elif headers[column] == "Output files" and "\n" in value:
                    display = f"{len(value.splitlines())} recorded files"
                elif "\n" in value:
                    lines = value.splitlines()
                    display = lines[0] + (" …" if len(lines) > 1 else "")
                item = QTableWidgetItem(display)
                item.setToolTip(value)
                alignment = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
                if column in centered_columns:
                    alignment = Qt.AlignmentFlag.AlignCenter
                item.setTextAlignment(alignment)
                if cell_tooltips is not None and (row_index, column) in cell_tooltips:
                    item.setToolTip(cell_tooltips[(row_index, column)])
                table.setItem(row_index, column, item)
            if visible_rows is not None:
                table.setRowHeight(
                    row_index,
                    table.verticalHeader().defaultSectionSize(),
                )
        if visible_rows is not None and not responsive:
            metrics = table.fontMetrics()
            for column, header in enumerate(headers):
                width = metrics.horizontalAdvance(header) + 24
                for row_index in range(len(rows)):
                    item = table.item(row_index, column)
                    if item is not None:
                        width = max(
                            width,
                            metrics.horizontalAdvance(item.text()) + 20,
                        )
                table.setColumnWidth(column, min(320, max(72, width)))

            def fit_table_height() -> None:
                count = min(len(rows), visible_rows)
                header_height = max(
                    table.horizontalHeader().height(),
                    table.horizontalHeader().sizeHint().height(),
                )
                visible_height = sum(table.rowHeight(index) for index in range(count))
                height = (
                    header_height
                    + visible_height
                    + 2 * table.frameWidth()
                )
                table.setMinimumHeight(height)
                table.setMaximumHeight(height)

            QTimer.singleShot(0, fit_table_height)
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
        card_layout.setSpacing(12)

        header = QHBoxLayout()
        toggle = QToolButton()
        toggle.setObjectName("caseRunToggle")
        reference = self._run_references.get(run.run_id, run.run_id)
        toggle.setText(f"Run {index:02} · {run.profile} · {reference}")
        toggle.setAccessibleName(f"Toggle details for acquisition run {reference}")
        toggle.setToolTip(f"Run reference (UTC): {reference}")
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
        body_layout.setSpacing(14)
        toggle.toggled.connect(body.setVisible)
        toggle.toggled.connect(
            lambda expanded, control=toggle: control.setArrowType(
                Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
            )
        )

        self._add_fields(
            body_layout,
            (
                ("Run Reference (UTC)", reference, reference),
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
            full_width=("Run output location",),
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
            full_width=("Recorded job counts",),
        )
        actors = ", ".join(run.recorded_actors) or "Not recorded"
        self._add_fields(
            body_layout,
            (("Recorded application audit actor(s)", actors, actors),),
            full_width=("Recorded application audit actor(s)",),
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
        output_file_tooltips: dict[tuple[int, int], str] = {}
        job_rows_list = []
        for row_index, job in enumerate(run.jobs):
            output_summary, output_tooltip = self._output_file_summary(job)
            job_rows_list.append(
                (
                    f"{job.artifact_id} · {job.artifact_name}",
                    job.status,
                    job.destination or "Not recorded",
                    output_summary,
                    job.error or "—",
                )
            )
            output_file_tooltips[(row_index, 3)] = output_tooltip
        job_rows = tuple(job_rows_list)
        self._table(
            body_layout,
            "Artifact results for acquisition run",
            ("Artifact", "Status", "Result folder", "Output files", "Error"),
            job_rows,
            "Artifact results were not recorded.",
            visible_rows=3,
            column_width_ratios=(0.22, 0.13, 0.32, 0.18, 0.15),
            minimum_column_widths=(120, 85, 160, 100, 110),
            centered_columns=(1,),
            cell_tooltips=output_file_tooltips,
            user_resizable_columns=True,
            movable_columns=True,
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
            visible_rows=2,
            column_width_ratios=(0.12, 0.23, 0.15, 0.50),
            minimum_column_widths=(70, 120, 90, 180),
            centered_columns=(0, 2),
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

        card_layout.addWidget(body)
        self.details_layout.addWidget(card)

    @staticmethod
    def _section_heading(text: str) -> QLabel:
        heading = QLabel(text)
        CaseDetailsDialog._style_section_heading(heading)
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
        QTimer.singleShot(0, self._fit_scoped_tables)

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        if hasattr(self, "details_scroll"):
            QTimer.singleShot(0, self._fit_scoped_tables)

    def _fit_scoped_tables(self) -> None:
        if not hasattr(self, "details_scroll"):
            return
        width = self.details_scroll.viewport().width()
        if width <= 0:
            return
        for table in self.findChildren(QTableWidget):
            if table.property("caseDetailsHorizontalScrolling"):
                table.setMaximumWidth(width)
